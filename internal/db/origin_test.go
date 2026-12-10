package db

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

const maskSchema = `
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, cpf TEXT, email TEXT);
CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INT, cpf TEXT, total REAL);
CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users;
CREATE VIEW v_v AS SELECT doc AS d2, name FROM v_users;
CREATE VIEW v_union AS SELECT name FROM users UNION ALL SELECT cpf FROM users;
CREATE VIEW v_safe AS SELECT id, name FROM users;
INSERT INTO users VALUES (1, 'ana', '111.111.111-11', 'ana@x'), (2, 'bia', '222.222.222-22', 'bia@x');
INSERT INTO orders VALUES (1, 1, '999', 10), (2, 2, '888', 20);`

type maskEnv struct {
	t    *testing.T
	pool *sql.DB
	pol  *mask.Policy
	db   model.DBType
}

func newMaskEnv(t *testing.T) *maskEnv {
	t.Helper()
	dir := t.TempDir()
	r := NewRegistry(filepath.Join(dir, "comporta.db"))
	t.Cleanup(r.Close)
	c := model.Connection{ID: 1, Name: "m", Type: model.SQLite, DSN: filepath.Join(dir, "m.db")}
	pool, err := r.SQL(c)
	failIf(t, err != nil, "%v", err)
	if _, err := pool.ExecContext(context.Background(), maskSchema); err != nil {
		t.Fatal(err)
	}
	return &maskEnv{t: t, pool: pool, db: model.SQLite, pol: mask.Compile([]model.Mask{{Object: "users", Field: "cpf"}})}
}

func (e *maskEnv) run(query string, write bool) (*Result, []mask.Family, error) {
	e.t.Helper()
	an, err := guard.AnalyzeSQL(e.db, query)
	failIf(e.t, err != nil, "%s: %v", query, err)
	sc, err := guard.ScanSQL(e.db, query)
	failIf(e.t, err != nil, "%s: %v", query, err)
	return RunMaskedSQL(context.Background(), e.pool, e.db, MaskedSQL{
		SQLRequest: SQLRequest{Query: query, Write: write, ReturnsRows: an.ReturnsRows, MaxRows: 100, DryRun: write},
		Policy:     e.pol, Analysis: an, Scan: sc,
	})
}

// masked runs a read and returns the names of the masked columns.
func (e *maskEnv) masked(query string) []string {
	e.t.Helper()
	res, m, err := e.run(query, false)
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	var names []string
	for i, c := range res.Columns {
		if i < len(m) && m[i] != mask.Clear {
			names = append(names, c.Name)
		}
	}
	return names
}

func (e *maskEnv) refused(query string, write bool, want string) {
	e.t.Helper()
	_, _, err := e.run(query, write)
	var r *mask.Refusal
	if !errors.As(err, &r) || !strings.Contains(r.Reason, want) {
		e.t.Fatalf("%s: want a refusal with %q, got %v", query, want, err)
	}
}

func TestMaskedSQLiteReads(t *testing.T) {
	e := newMaskEnv(t)
	cases := []struct {
		sql  string
		want []string
	}{
		{"SELECT * FROM users", []string{"cpf"}},
		{"SELECT id, cpf FROM users", []string{"cpf"}},
		{"SELECT cpf AS x FROM users", []string{"x"}},
		{"SELECT cpf x FROM main.users", []string{"x"}},
		{"WITH c AS (SELECT cpf AS a FROM users) SELECT a FROM c", []string{"a"}},
		{"SELECT a FROM (SELECT cpf AS a FROM users) t", []string{"a"}},
		{"SELECT t.* FROM (SELECT * FROM users) t", []string{"cpf"}},
		{"SELECT doc FROM v_users", []string{"doc"}},
		{"SELECT * FROM v_users", []string{"doc"}},
		{"SELECT d2, name FROM v_v", []string{"d2"}},
		{"SELECT upper(cpf) FROM users", []string{"upper(cpf)"}},
		{`SELECT upper("cpf") AS u FROM users`, []string{"u"}},
		{"SELECT upper([cpf]) AS u FROM users", []string{"u"}},
		{"SELECT upper(doc) AS u FROM v_users", []string{"u"}},
		{"SELECT max(d2) AS m FROM v_v", []string{"m"}},
		{"SELECT upper(name) AS u FROM users", nil},
		{"SELECT count(*) FROM users", nil},
		{"SELECT count(*) AS n FROM users WHERE cpf LIKE '1%'", []string{"n"}},
		{"SELECT name FROM users WHERE cpf = '111.111.111-11'", nil},
		{"SELECT name FROM users ORDER BY cpf", nil},
		{"SELECT name FROM users UNION ALL SELECT cpf FROM users", []string{"name"}},
		{"SELECT 'x' AS a UNION ALL SELECT doc FROM v_users", []string{"a"}},
		{"SELECT name FROM users INTERSECT SELECT name FROM users", nil},
		{"SELECT name FROM v_union", []string{"name"}},
		{"WITH RECURSIVE r(a) AS (SELECT cpf FROM users UNION ALL SELECT a FROM r LIMIT 3) SELECT a FROM r", []string{"a"}},
		{"SELECT json_object('c', cpf) AS j FROM users", []string{"j"}},
		{"SELECT json_object('n', name) AS j FROM users", nil},
		{"SELECT (SELECT cpf FROM users WHERE id = 1) AS s", []string{"s"}},
		{"SELECT group_concat(cpf) AS g FROM users", []string{"g"}},
		{"SELECT o.cpf FROM orders o", nil},
		{"SELECT * FROM v_safe", nil},
		{"SELECT 1 AS cpf FROM users", []string{"cpf"}},
		// Reads nothing protected: a literal named cpf is not a cpf.
		{"SELECT 1 AS cpf", nil},
		{"SELECT upper(cpf) AS x FROM orders", nil},
		{"SELECT upper(name) AS u /* cpf */ FROM users", []string{"u"}},
		{"SELECT u.name, o.total FROM users u JOIN orders o ON o.user_id = u.id", nil},
		{"SELECT u.cpf, o.cpf FROM users u JOIN orders o ON o.user_id = u.id", []string{"cpf"}},
		// Nothing marked: no describe at all.
		{"SELECT total FROM orders", nil},
	}
	for _, tc := range cases {
		if got := e.masked(tc.sql); !slices.Equal(got, tc.want) {
			t.Errorf("%s: masked %v, want %v", tc.sql, got, tc.want)
		}
	}
}

func TestMaskedSQLiteNoValueLeaks(t *testing.T) {
	e := newMaskEnv(t)
	for _, q := range []string{
		"SELECT * FROM users", "SELECT doc FROM v_users", "SELECT name FROM v_union",
		"SELECT name FROM users UNION SELECT cpf FROM users",
		"SELECT substr(doc, 1, 3) AS p FROM v_users", "SELECT d2 || '' AS x FROM v_v",
	} {
		res, m, err := e.run(q, false)
		failIf(t, err != nil, "%s: %v", q, err)
		for _, row := range res.Rows {
			for i, v := range row {
				if s, ok := v.(string); ok && strings.Contains(s, "111.111") && m[i] == mask.Clear {
					t.Errorf("%s: column %s leaks %q", q, res.Columns[i].Name, s)
				}
			}
		}
	}
}

func TestMaskedSQLiteWrites(t *testing.T) {
	e := newMaskEnv(t)
	e.refused("UPDATE users SET name = name RETURNING cpf", true, "cannot name masked columns (cpf")
	e.refused("UPDATE users SET name = cpf WHERE id = 1", true, "cannot name masked columns")
	e.refused("INSERT INTO orders (user_id, cpf) SELECT id, cpf FROM users", true, "cannot name masked columns")
	e.refused("INSERT INTO orders (user_id, total) SELECT id, length(doc) FROM v_users", true, "cannot name masked columns (doc")
	e.refused("DELETE FROM users WHERE id = 99 RETURNING *", true, "with *")
	e.refused("INSERT INTO orders SELECT * FROM users", true, "with *")
	e.refused("CREATE TABLE x AS SELECT * FROM users", true, "with *")
	e.refused("DROP VIEW v_safe", true, "DDL on v_safe")
	e.refused("ALTER TABLE users RENAME TO people", true, "DDL on users")

	res, m, err := e.run("UPDATE users SET name = 'x' WHERE id = 2 RETURNING id, name", true)
	failIf(t, err != nil || res.RowCount != 1 || slices.ContainsFunc(m, func(f mask.Family) bool { return f != mask.Clear }), "allowed write: %+v %v %v", res, m, err)
	res, _, err = e.run("INSERT INTO orders (user_id, total) VALUES (1, 5)", true)
	failIf(t, err != nil || *res.RowsAffected != 1, "plain insert: %+v %v", res, err)
	_, _, err = e.run("CREATE TABLE x AS SELECT id, name FROM users", true)
	failIf(t, err != nil, "a new table from unmasked columns: %v", err)
}

func TestMaskedSQLiteDenied(t *testing.T) {
	e := newMaskEnv(t)
	e.refused("SELECT * FROM sqlite_stat4", false, "sqlite_stat4 is not available")
}

func TestMaskedErrorsHidden(t *testing.T) {
	e := newMaskEnv(t)
	_, _, err := e.run("SELECT abs(-9223372036854775808) FROM users WHERE cpf IS NOT NULL", false)
	var h *HiddenError
	failIf(t, !errors.As(err, &h) || !strings.Contains(h.Error(), "SQLite code"), "runtime error must be hidden: %v", err)
	// Parser errors only quote the statement's own identifiers.
	_, _, err = e.run("SELECT nosuch FROM users", false)
	failIf(t, err == nil || errors.As(err, &h) || !strings.Contains(err.Error(), "no such column: nosuch"), "identifier error: %v", err)
	// A statement that touches nothing masked keeps the original message.
	_, _, err = e.run("SELECT abs(-9223372036854775808) FROM orders", false)
	failIf(t, err == nil || errors.As(err, &h), "untouched statement: %v", err)
}

func TestMaskCatalogSQLite(t *testing.T) {
	e := newMaskEnv(t)
	cat, err := MaskCatalog(context.Background(), e.pool, e.db, e.pol)
	failIf(t, err != nil, "%v", err)
	for _, name := range []string{"users", "v_users", "v_v", "v_union", "v_safe"} {
		failIf(t, !cat.Marked[name], "%s should be marked: %v", name, cat.Marked)
	}
	failIf(t, cat.Marked["orders"], "orders reads nothing masked")
	failIf(t, !cat.Tainted["v_union"] || cat.Tainted["v_users"], "tainted: %v", cat.Tainted)
	failIf(t, !cat.ColumnMasked("main", "v_users", "doc") || !cat.ColumnMasked("main", "v_v", "d2"), "derived columns: %v", cat.Policy.Rules())
	failIf(t, cat.ColumnMasked("main", "v_users", "name") || cat.ColumnMasked("main", "orders", "cpf"), "over-derived: %v", cat.Policy.Rules())
}

// A write can create objects that read masked columns under names the
// cached catalog does not know (a ClickHouse Merge table, say): the next
// call must read the catalog again.
func TestMaskCatalogForgottenAfterWrites(t *testing.T) {
	e := newMaskEnv(t)
	fp := e.pol.Fingerprint()
	_, _, err := e.run("SELECT name FROM users", false)
	failIf(t, err != nil, "%v", err)
	cat, _ := cachedCatalog(e.pool, fp)
	failIf(t, cat == nil, "a read caches the catalog")
	_, _, err = e.run("CREATE TABLE z (a int)", true)
	failIf(t, err != nil, "%v", err)
	cat, gen := cachedCatalog(e.pool, fp)
	failIf(t, cat != nil, "a write forgets the catalog")
	// A catalog read while a write ran is not kept.
	forgetCatalog(e.pool)
	storeCatalog(e.pool, fp, &mask.Catalog{}, gen)
	cat, _ = cachedCatalog(e.pool, fp)
	failIf(t, cat != nil, "a stale catalog must not be stored")
}

func TestPgSafeErrors(t *testing.T) {
	for _, c := range []struct {
		e    pgconn.PgError
		safe bool
	}{
		{pgconn.PgError{Code: "42601"}, true},
		{pgconn.PgError{Code: "42601", Detail: "x"}, false},
		{pgconn.PgError{Code: "42703"}, true},
		{pgconn.PgError{Code: "42P01", Position: 15}, true},
		// Regression: cpf::regclass quotes the stored value, without a position.
		{pgconn.PgError{Code: "42P01"}, false},
		{pgconn.PgError{Code: "42883"}, false},
		{pgconn.PgError{Code: "0A000", Position: 3}, false},
		{pgconn.PgError{Code: "22P02", Position: 3}, false},
		{pgconn.PgError{Code: "42804"}, false},
	} {
		if got := pgSafe(&c.e); got != c.safe {
			t.Errorf("%+v: safe=%v, want %v", c.e, got, c.safe)
		}
	}
}

// Regression: a rule with a schema SQLite does not report ("public"; SQLite
// calls it "main") silently matched nothing.
func TestMaskSchemaFallback(t *testing.T) {
	for _, object := range []string{"public.users", "main.users", `"Main"."USERS"`} {
		e := newMaskEnv(t)
		e.pol = mask.Compile([]model.Mask{{Object: object, Field: "cpf"}})
		if got := e.masked("SELECT cpf FROM users"); !slices.Equal(got, []string{"cpf"}) {
			t.Errorf("%s: masked %v", object, got)
		}
	}
}

func TestLexerSettings(t *testing.T) {
	for db, cases := range map[model.DBType]map[string]bool{
		model.MySQL:      {"STRICT_TRANS_TABLES,NO_ZERO_DATE": false, "NO_BACKSLASH_ESCAPES": true, "REAL_AS_FLOAT,PIPES_AS_CONCAT,ANSI_QUOTES,IGNORE_SPACE": true},
		model.Postgres:   {"on": false, "off": true},
		model.SQLServer:  {"1": false, "0": true},
		model.ClickHouse: {"clickhouse": false, "prql": true, "kusto": true},
	} {
		for v, bad := range cases {
			if got := lexerSettings[db].bad(v) != ""; got != bad {
				t.Errorf("%s %q: bad=%v, want %v", db, v, got, bad)
			}
		}
	}
}
