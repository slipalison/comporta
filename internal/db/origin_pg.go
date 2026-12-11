package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/slipalison/comporta/internal/mask"
)

// pgRelsQuery names the relations and columns of the OIDs PostgreSQL
// reports as result column origins. $1 is a comma-separated list of OIDs.
const pgRelsQuery = `SELECT c.oid::bigint, n.nspname, c.relname, COALESCE(a.attnum, 0), COALESCE(a.attname, '')
	FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0
	WHERE c.oid = ANY(string_to_array($1, ',')::oid[])`

// pgProbe is the name of the prepared statement EXPLAIN EXECUTE reads. The
// statement is deallocated right after.
const pgProbe = "comporta_mask_probe"

// pgExplainSetup makes EXPLAIN EXECUTE plan without parameter values: the
// generic plan keeps every expression, where a custom plan with NULLs could
// fold them away.
var pgExplainSetup = []string{"BEGIN READ ONLY", "SET LOCAL plan_cache_mode = force_generic_plan"}

const maxExplainParams = 100

// pgExplainStmts[n] explains the probe with n NULL arguments. They are built
// once from constants, so no caller text is ever part of them.
var pgExplainStmts = func() []string {
	out := make([]string, maxExplainParams+1)
	for n := range out {
		args := ""
		if n > 0 {
			args = "(" + strings.TrimSuffix(strings.Repeat("NULL, ", n), ", ") + ")"
		}
		out[n] = "EXPLAIN (VERBOSE, FORMAT JSON) EXECUTE " + pgProbe + args
	}
	return out
}()

var errNotPgx = errors.New("not a pgx connection")

func pgConnOf(dc any) (*pgconn.PgConn, error) {
	c, ok := dc.(*stdlib.Conn)
	if !ok {
		return nil, errNotPgx
	}
	return c.Conn().PgConn(), nil
}

// pgDescribe prepares the statement (PostgreSQL parses and plans it without
// running it) and maps each result column's table OID and attribute number
// to names.
func (s *session) pgDescribe(ctx context.Context, query string) ([]mask.Origin, error) {
	var fields []pgconn.FieldDescription
	err := s.conn.Raw(func(dc any) error {
		pc, err := pgConnOf(dc)
		if err != nil {
			return err
		}
		sd, err := pc.Prepare(ctx, "", query, nil)
		if err != nil {
			return err
		}
		fields = sd.Fields
		return nil
	})
	if err != nil {
		return nil, err
	}
	rels, err := s.pgRelations(ctx, fields)
	if err != nil {
		return nil, err
	}
	out := make([]mask.Origin, len(fields))
	for i, f := range fields {
		out[i] = pgOrigin(f, rels)
	}
	return out, nil
}

func pgOrigin(f pgconn.FieldDescription, rels map[uint32]*pgRel) mask.Origin {
	o := mask.Origin{Name: f.Name}
	rel, ok := rels[f.TableOID]
	if f.TableOID == 0 || !ok {
		return o
	}
	o.Schema, o.Table, o.Known = rel.schema, rel.name, true
	if f.TableAttributeNumber == 0 {
		o.WholeRow = true
		return o
	}
	col, ok := rel.cols[int(f.TableAttributeNumber)]
	if !ok {
		// An attribute the catalog does not list: assume the worst.
		o.WholeRow = true
		return o
	}
	o.Column = col
	return o
}

type pgRel struct {
	schema, name string
	cols         map[int]string
}

// oidCache remembers relation names by OID for one pool. OIDs only change
// when a table is dropped and recreated, so entries live a few minutes.
type oidCache struct {
	sync.Mutex
	rels    map[uint32]*pgRel
	expires time.Time
}

const (
	oidCacheTTL  = 5 * time.Minute
	oidCacheSize = 4096
)

var oidCaches = struct {
	sync.Mutex
	m map[*sql.DB]*oidCache
}{m: map[*sql.DB]*oidCache{}}

func oidCacheFor(pool *sql.DB) *oidCache {
	oidCaches.Lock()
	defer oidCaches.Unlock()
	c := oidCaches.m[pool]
	if c == nil {
		if len(oidCaches.m) >= maxCachedCatalogs {
			clear(oidCaches.m)
		}
		c = &oidCache{}
		oidCaches.m[pool] = c
	}
	return c
}

// lookup returns the cached relations and the OIDs still to read.
func (c *oidCache) lookup(oids []uint32) (map[uint32]*pgRel, []uint32) {
	c.Lock()
	defer c.Unlock()
	if c.rels == nil || time.Now().After(c.expires) || len(c.rels) > oidCacheSize {
		c.rels, c.expires = map[uint32]*pgRel{}, time.Now().Add(oidCacheTTL)
	}
	found := map[uint32]*pgRel{}
	var missing []uint32
	for _, oid := range oids {
		if r, ok := c.rels[oid]; ok {
			found[oid] = r
		} else {
			missing = append(missing, oid)
		}
	}
	return found, missing
}

func (c *oidCache) store(rels map[uint32]*pgRel) {
	c.Lock()
	defer c.Unlock()
	for oid, r := range rels {
		c.rels[oid] = r
	}
}

func (s *session) pgRelations(ctx context.Context, fields []pgconn.FieldDescription) (map[uint32]*pgRel, error) {
	var oids []uint32
	for _, f := range fields {
		if f.TableOID != 0 {
			oids = append(oids, f.TableOID)
		}
	}
	found, missing := s.oids.lookup(oids)
	if len(missing) == 0 {
		return found, nil
	}
	read, err := s.readPgRelations(ctx, missing)
	if err != nil {
		return nil, err
	}
	s.oids.store(read)
	for oid, r := range read {
		found[oid] = r
	}
	return found, nil
}

func (s *session) readPgRelations(ctx context.Context, oids []uint32) (map[uint32]*pgRel, error) {
	list := make([]string, len(oids))
	for i, oid := range oids {
		list[i] = strconv.FormatUint(uint64(oid), 10)
	}
	rows, err := s.conn.QueryContext(ctx, pgRelsQuery, strings.Join(list, ","))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[uint32]*pgRel{}
	for rows.Next() {
		var oid uint32
		var attnum int
		var schema, name, col string
		if err := rows.Scan(&oid, &schema, &name, &attnum, &col); err != nil {
			return nil, err
		}
		r := out[oid]
		if r == nil {
			r = &pgRel{schema: schema, name: name, cols: map[int]string{}}
			out[oid] = r
		}
		if attnum > 0 {
			r.cols[attnum] = col
		}
	}
	return out, rows.Err()
}

// pgExplain returns EXPLAIN (VERBOSE, FORMAT JSON) of the statement, which
// is prepared under a fixed name and explained with EXECUTE, so the
// statement text is never pasted into another statement. Nothing runs: the
// plan is read inside a read-only transaction that is rolled back.
func (s *session) pgExplain(ctx context.Context, query string, nargs int) ([]byte, error) {
	if nargs > maxExplainParams {
		return nil, fmt.Errorf("more than %d parameters", maxExplainParams)
	}
	var out []byte
	err := s.conn.Raw(func(dc any) error {
		pc, err := pgConnOf(dc)
		if err != nil {
			return err
		}
		if _, err := pc.Prepare(ctx, pgProbe, query, nil); err != nil {
			return err
		}
		defer func() { _ = pc.Deallocate(context.WithoutCancel(ctx), pgProbe) }()
		out, err = pgExplainIn(ctx, pc, pgExplainStmts[nargs])
		return err
	})
	return out, err
}

func pgExplainIn(ctx context.Context, pc *pgconn.PgConn, stmt string) (plan []byte, err error) {
	defer func() {
		// Leave the session as database/sql expects it: outside any
		// transaction. If even that fails, have the connection discarded.
		if _, rerr := pc.Exec(context.WithoutCancel(ctx), "ROLLBACK").ReadAll(); rerr != nil {
			err = errors.Join(err, driver.ErrBadConn)
		}
	}()
	for _, q := range pgExplainSetup {
		if _, err := pc.Exec(ctx, q).ReadAll(); err != nil {
			return nil, err
		}
	}
	res, err := pc.Exec(ctx, stmt).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(res) != 1 || len(res[0].Rows) == 0 || len(res[0].Rows[0]) == 0 {
		return nil, errors.New("EXPLAIN returned no plan")
	}
	var b strings.Builder
	for _, row := range res[0].Rows {
		b.Write(row[0])
	}
	return []byte(b.String()), nil
}
