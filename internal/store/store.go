// Package store persists connections and the audit log in a local SQLite file.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver for the gateway's own store

	"github.com/slipalison/comporta/internal/model"
)

var ErrNotFound = errors.New("not found")

type Store struct {
	db     *sql.DB
	cipher *Cipher
	Path   string
	// Migration is what Open did to the schema, for the startup log.
	Migration Migration
}

// DBPath is the store file inside dataDir. A data volume from the former
// db-mcp keeps its file name, so upgrading does not lose connections or logs.
func DBPath(dataDir string) string {
	current := filepath.Join(dataDir, "comporta.db")
	legacy := filepath.Join(dataDir, "dbmcp.db")
	if _, err := os.Stat(current); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Stat(legacy); err == nil {
			return legacy
		}
	}
	return current
}

func Open(path string, c *Cipher) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	// One connection serialises writes and avoids SQLITE_BUSY; the load is
	// one row per tool call.
	db.SetMaxOpenConns(1)
	m, err := migrate(context.Background(), db, path)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, cipher: c, Path: path, Migration: m}
	if err := s.reencrypt(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("re-encrypting connection strings: %w", err)
	}
	return s, nil
}

// sealedColumn is a connection column encrypted with the cipher, with its
// two queries written out in full: no SQL is ever assembled from strings.
type sealedColumn struct {
	selectAll, update string
}

var sealedColumns = []sealedColumn{
	{"SELECT id, dsn_enc FROM connections", "UPDATE connections SET dsn_enc = ? WHERE id = ?"},
	{"SELECT id, entra_enc FROM connections", "UPDATE connections SET entra_enc = ? WHERE id = ?"},
}

// outdatedSecrets returns the sealed values of column, by id, that were not
// written in the current format. Empty values (no Entra ID) are skipped.
func (s *Store) outdatedSecrets(ctx context.Context, column sealedColumn) (map[int64]string, error) {
	rows, err := s.db.QueryContext(ctx, column.selectAll)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	old := map[int64]string{}
	for rows.Next() {
		var id int64
		var enc string
		if err := rows.Scan(&id, &enc); err != nil {
			return nil, err
		}
		if enc != "" && s.cipher.Outdated(enc) {
			old[id] = enc
		}
	}
	return old, rows.Err()
}

// reencrypt seals again, with the current key and format, every secret
// written by an older version.
func (s *Store) reencrypt(ctx context.Context) error {
	for _, column := range sealedColumns {
		old, err := s.outdatedSecrets(ctx, column)
		if err != nil {
			return err
		}
		for id, enc := range old {
			plain, err := s.cipher.Decrypt(enc)
			if err != nil {
				return err
			}
			fresh, err := s.cipher.Encrypt(plain)
			if err != nil {
				return err
			}
			if _, err := s.db.ExecContext(ctx, column.update, fresh, id); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Store) Close() error { return s.db.Close() }

const connColumns = `id, name, type, description, dsn_enc, auth, entra_enc, db_name, enabled, allow_insert,
	allow_update, allow_delete, allow_ddl, masks, max_rows, timeout_sec, created_at, updated_at`

func (s *Store) scanConnection(row interface{ Scan(...any) error }) (model.Connection, error) {
	var c model.Connection
	var dsnEnc, entraEnc, masks string
	var created, updated int64
	err := row.Scan(&c.ID, &c.Name, &c.Type, &c.Description, &dsnEnc, &c.Auth, &entraEnc, &c.Database, &c.Enabled,
		&c.AllowInsert, &c.AllowUpdate, &c.AllowDelete, &c.AllowDDL, &masks, &c.MaxRows, &c.TimeoutSec, &created, &updated)
	if err != nil {
		return c, err
	}
	c.CreatedAt, c.UpdatedAt = time.UnixMilli(created), time.UnixMilli(updated)
	if c.Masks, err = openMasks(masks); err != nil {
		return c, err
	}
	if c.DSN, err = s.cipher.Decrypt(dsnEnc); err != nil {
		return c, err
	}
	c.Entra, err = s.openEntra(entraEnc)
	return c, err
}

// openMasks reads the masks column. It never returns nil, so the API always
// sends an array and callers can range without a check.
func openMasks(stored string) ([]model.Mask, error) {
	masks := []model.Mask{}
	if stored == "" {
		return masks, nil
	}
	if err := json.Unmarshal([]byte(stored), &masks); err != nil {
		return nil, fmt.Errorf("reading the masked columns: %w", err)
	}
	if masks == nil { // the column held JSON null
		masks = []model.Mask{}
	}
	return masks, nil
}

// storeMasks is the JSON written to the masks column; nil becomes "[]".
func storeMasks(masks []model.Mask) (string, error) {
	if masks == nil {
		masks = []model.Mask{}
	}
	b, err := json.Marshal(masks)
	return string(b), err
}

// sealEntra encrypts the whole service principal, secret included, as JSON;
// a connection without one stores ”.
func (s *Store) sealEntra(e *model.Entra) (string, error) {
	if e == nil {
		return "", nil
	}
	// model.Entra hides Secret from JSON, so it is stored through its own type.
	b, err := json.Marshal(sealedEntra{e.TenantID, e.ClientID, e.Credential, e.Secret, e.Username}) // #nosec G117 -- encrypted right below
	if err != nil {
		return "", err
	}
	return s.cipher.Encrypt(string(b))
}

func (s *Store) openEntra(enc string) (*model.Entra, error) {
	if enc == "" {
		return nil, nil
	}
	plain, err := s.cipher.Decrypt(enc)
	if err != nil {
		return nil, err
	}
	var se sealedEntra
	if err := json.Unmarshal([]byte(plain), &se); err != nil {
		return nil, fmt.Errorf("reading the Entra ID settings: %w", err)
	}
	return &model.Entra{TenantID: se.TenantID, ClientID: se.ClientID, Credential: se.Credential,
		Secret: se.Secret, Username: se.Username}, nil
}

// sealedEntra is the stored form of model.Entra.
type sealedEntra struct {
	TenantID   string `json:"tenant_id"`
	ClientID   string `json:"client_id"`
	Credential string `json:"credential"`
	Secret     string `json:"secret"`
	Username   string `json:"username"`
}

// storedConnection is what a connection writes besides its plain columns.
type storedConnection struct {
	dsnEnc, entraEnc, masks string
}

// sealConnection returns the encrypted DSN and Entra ID settings and the
// masked columns as JSON.
func (s *Store) sealConnection(c *model.Connection) (storedConnection, error) {
	var sc storedConnection
	var err error
	if sc.dsnEnc, err = s.cipher.Encrypt(c.DSN); err != nil {
		return sc, err
	}
	if sc.entraEnc, err = s.sealEntra(c.Entra); err != nil {
		return sc, err
	}
	sc.masks, err = storeMasks(c.Masks)
	return sc, err
}

func (s *Store) ListConnections(ctx context.Context) ([]model.Connection, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+connColumns+" FROM connections ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []model.Connection
	for rows.Next() {
		c, err := s.scanConnection(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetConnection(ctx context.Context, id int64) (model.Connection, error) {
	c, err := s.scanConnection(s.db.QueryRowContext(ctx, "SELECT "+connColumns+" FROM connections WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNotFound
	}
	return c, err
}

func (s *Store) CreateConnection(ctx context.Context, c *model.Connection) error {
	sc, err := s.sealConnection(c)
	if err != nil {
		return err
	}
	now := time.Now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO connections (name, type, description, dsn_enc, auth, entra_enc, db_name,
		enabled, allow_insert, allow_update, allow_delete, allow_ddl, masks, max_rows, timeout_sec, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.Name, c.Type, c.Description, sc.dsnEnc, c.Auth, sc.entraEnc, c.Database, c.Enabled, c.AllowInsert, c.AllowUpdate,
		c.AllowDelete, c.AllowDDL, sc.masks, c.MaxRows, c.TimeoutSec, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return uniqueErr(err, c.Name)
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = now, now
	return nil
}

func (s *Store) UpdateConnection(ctx context.Context, c *model.Connection) error {
	sc, err := s.sealConnection(c)
	if err != nil {
		return err
	}
	c.UpdatedAt = time.Now()
	res, err := s.db.ExecContext(ctx, `UPDATE connections SET name = ?, type = ?, description = ?, dsn_enc = ?,
		auth = ?, entra_enc = ?, db_name = ?, enabled = ?, allow_insert = ?, allow_update = ?, allow_delete = ?,
		allow_ddl = ?, masks = ?, max_rows = ?, timeout_sec = ?, updated_at = ? WHERE id = ?`,
		c.Name, c.Type, c.Description, sc.dsnEnc, c.Auth, sc.entraEnc, c.Database, c.Enabled, c.AllowInsert, c.AllowUpdate,
		c.AllowDelete, c.AllowDDL, sc.masks, c.MaxRows, c.TimeoutSec, c.UpdatedAt.UnixMilli(), c.ID)
	if err != nil {
		return uniqueErr(err, c.Name)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteConnection(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM connections WHERE id = ?", id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DuplicateNameError is returned when a connection name is already taken.
type DuplicateNameError struct{ Name string }

func (e *DuplicateNameError) Error() string {
	return fmt.Sprintf("a connection named %q already exists", e.Name)
}

func uniqueErr(err error, name string) error {
	if strings.Contains(err.Error(), "UNIQUE") {
		return &DuplicateNameError{Name: name}
	}
	return err
}

func (s *Store) InsertAudit(ctx context.Context, e model.AuditEntry) error {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_log (ts, client, connection, db_type, tool, operation,
		statement, params, status, message, rows, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Time.UnixMilli(), e.Client, e.Connection, e.DBType, e.Tool, e.Operation, e.Statement, e.Params,
		e.Status, e.Message, e.Rows, e.DurationMS)
	return err
}

type AuditFilter struct {
	Connection string
	Status     string
	Operation  string
	Tool       string
	Client     string
	Search     string
	Since      time.Time
	Until      time.Time
	BeforeID   int64
	Limit      int
}

// auditQuery is fixed text: every filter is always present and switched off
// by its empty value, so no SQL is assembled at run time.
const auditQuery = `SELECT id, ts, client, connection, db_type, tool, operation, statement,
	params, status, message, rows, duration_ms FROM audit_log
	WHERE (?1 = '' OR connection = ?1)
	  AND (?2 = '' OR status = ?2)
	  AND (?3 = '' OR operation LIKE '%' || ?3 || '%')
	  AND (?4 = '' OR tool = ?4)
	  AND (?5 = '' OR client LIKE '%' || ?5 || '%')
	  AND (?6 = '' OR statement LIKE '%' || ?6 || '%' OR message LIKE '%' || ?6 || '%' OR params LIKE '%' || ?6 || '%')
	  AND (?7 = 0 OR ts >= ?7)
	  AND (?8 = 0 OR ts <= ?8)
	  AND (?9 = 0 OR id < ?9)
	ORDER BY id DESC LIMIT ?10`

func unixMilli(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]model.AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, auditQuery, f.Connection, f.Status, f.Operation, f.Tool, f.Client, f.Search,
		unixMilli(f.Since), unixMilli(f.Until), f.BeforeID, f.Limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []model.AuditEntry{}
	for rows.Next() {
		var e model.AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Client, &e.Connection, &e.DBType, &e.Tool, &e.Operation, &e.Statement,
			&e.Params, &e.Status, &e.Message, &e.Rows, &e.DurationMS); err != nil {
			return nil, err
		}
		e.Time = time.UnixMilli(ts)
		out = append(out, e)
	}
	return out, rows.Err()
}

type AuditStats struct {
	Total  int64 `json:"total"`
	OK     int64 `json:"ok"`
	Denied int64 `json:"denied"`
	Error  int64 `json:"error"`
	Stored int64 `json:"stored"`
}

func (s *Store) Stats(ctx context.Context, since time.Time) (AuditStats, error) {
	var st AuditStats
	rows, err := s.db.QueryContext(ctx, "SELECT status, COUNT(*) FROM audit_log WHERE ts >= ? AND tool != 'admin' GROUP BY status", since.UnixMilli())
	if err != nil {
		return st, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var status string
		var n int64
		if err := rows.Scan(&status, &n); err != nil {
			return st, err
		}
		st.Total += n
		switch status {
		case model.StatusOK:
			st.OK = n
		case model.StatusDenied:
			st.Denied = n
		case model.StatusError:
			st.Error = n
		}
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	err = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_log").Scan(&st.Stored)
	return st, err
}

// Activity summarises the MCP calls of one connection.
type Activity struct {
	Calls    int64     `json:"calls_24h"`
	Denied   int64     `json:"denied_24h"`
	Errors   int64     `json:"errors_24h"`
	LastCall time.Time `json:"last_call,omitzero"`
}

// ConnectionActivity returns, per connection name, the calls since the given
// time and the most recent call ever recorded. Admin UI changes are ignored.
func (s *Store) ConnectionActivity(ctx context.Context, since time.Time) (map[string]Activity, error) {
	out := map[string]Activity{}
	rows, err := s.db.QueryContext(ctx, `SELECT connection, MAX(ts),
		SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN ts >= ? AND status = ? THEN 1 ELSE 0 END),
		SUM(CASE WHEN ts >= ? AND status = ? THEN 1 ELSE 0 END)
		FROM audit_log WHERE tool != 'admin' AND connection != '' GROUP BY connection`,
		since.UnixMilli(), since.UnixMilli(), model.StatusDenied, since.UnixMilli(), model.StatusError)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var last int64
		var a Activity
		if err := rows.Scan(&name, &last, &a.Calls, &a.Denied, &a.Errors); err != nil {
			return nil, err
		}
		a.LastCall = time.UnixMilli(last)
		out[name] = a
	}
	return out, rows.Err()
}

// PurgeAudit removes entries older than the cutoff and returns how many.
func (s *Store) PurgeAudit(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM audit_log WHERE ts < ?", before.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
