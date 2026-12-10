package mcpsrv

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/model"
)

// The matrix of mask_matrix_test.go against a real PostgreSQL, through the
// MCP tools. It runs when COMPORTA_TEST_MASK_POSTGRES is set (see
// docs/TESTING.md) and works in its own database, maskqa, which it drops
// and recreates: the user must be allowed to create databases.

// Protected values of the PostgreSQL matrix, besides matrixSecrets.
var pgMatrixSecrets = append([]string{
	"518.274.903-11",   // users_old (inherits users)
	"864.209.731-55",   // pevents (partitioned)
	"402.913.776-08",   // crm.contacts.tax_id (schema-qualified rule)
	"Kyc-Hidden-Omega", // kyc.info (composite)
}, matrixSecrets...)

const pgMatrixSeed = `
CREATE EXTENSION hstore;
CREATE TABLE users (id int PRIMARY KEY, name text NOT NULL CHECK (length(name) < 20), cpf text, email text);
CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf text, note text, total numeric);
CREATE TABLE users_old () INHERITS (users);
CREATE TABLE pevents (id int, cpf text) PARTITION BY LIST (id);
CREATE TABLE pevents_a PARTITION OF pevents FOR VALUES IN (1, 2);
CREATE SCHEMA crm;
CREATE TABLE crm.contacts (id int, tax_id text);
CREATE TABLE public.contacts (id int, tax_id text);
CREATE TYPE person AS (nick text, secret text);
CREATE TABLE kyc (id int, info person);
CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users;
CREATE VIEW v_v AS SELECT id, doc AS d2 FROM v_users;
CREATE VIEW v_safe AS SELECT id, name FROM users;
CREATE VIEW v_union AS SELECT name AS x FROM users UNION ALL SELECT cpf FROM users;
CREATE MATERIALIZED VIEW mv_users AS SELECT id, upper(cpf) AS up FROM users;
CREATE FUNCTION f_doc(i int) RETURNS text LANGUAGE sql AS $$ SELECT cpf FROM users WHERE id = i $$;
CREATE FUNCTION f_atomic(i int) RETURNS text LANGUAGE sql BEGIN ATOMIC SELECT cpf FROM users WHERE id = i; END;
CREATE FUNCTION f_plain(i int) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN (SELECT cpf FROM users WHERE id = i); END $$;
CREATE FUNCTION f_rows() RETURNS SETOF users LANGUAGE sql AS $$ SELECT * FROM users $$;
CREATE FUNCTION f_tab() RETURNS TABLE (k int, v text) LANGUAGE sql AS $$ SELECT id, cpf FROM users $$;
CREATE FUNCTION f_get(tbl text, col text, i int) RETURNS text LANGUAGE plpgsql AS $$
	DECLARE r text; BEGIN EXECUTE format('SELECT %I::text FROM %I WHERE id = $1', col, tbl) INTO r USING i; RETURN r; END $$;
INSERT INTO users VALUES (1, 'ana', '739.104.582-66', 'ana@x'), (2, 'bia', 'Xq7-Secret-Kappa', 'bia@x'), (3, 'caio', NULL, 'caio@x');
INSERT INTO users_old VALUES (9, 'old', '518.274.903-11', 'old@x');
INSERT INTO orders VALUES (1, 1, '000.000.000-01', 'n1', 10), (2, 2, '000.000.000-02', 'n2', 20);
INSERT INTO pevents VALUES (1, '864.209.731-55');
INSERT INTO crm.contacts VALUES (1, '402.913.776-08');
INSERT INTO public.contacts VALUES (1, '000.111.222-33');
INSERT INTO kyc VALUES (1, ROW('Nk', 'Kyc-Hidden-Omega'));
REFRESH MATERIALIZED VIEW mv_users;
`

func pgMatrixMasks() []model.Mask {
	return []model.Mask{
		{Object: "users", Field: "cpf"},
		{Object: "pevents", Field: "cpf"},
		{Object: "crm.contacts", Field: "tax_id"},
		{Object: "kyc", Field: "info"},
	}
}

// newPgMatrix recreates the maskqa database, seeds it and returns a gateway
// whose connection "qa" points at it with the given masks.
func newPgMatrix(t *testing.T, masks []model.Mask, extraSeed ...string) (*matrixRunner, *sql.DB) {
	t.Helper()
	admin := os.Getenv("COMPORTA_TEST_MASK_POSTGRES")
	if admin == "" {
		t.Skip("COMPORTA_TEST_MASK_POSTGRES not set")
	}
	u, err := url.Parse(admin)
	failIf(t, err != nil, "%v", err)
	adb, err := sql.Open("pgx", admin)
	failIf(t, err != nil, "%v", err)
	for _, q := range []string{"DROP DATABASE IF EXISTS maskqa WITH (FORCE)", "CREATE DATABASE maskqa",
		"ALTER DATABASE maskqa SET search_path = crm, public"} {
		_, err = adb.ExecContext(context.Background(), q)
		failIf(t, err != nil, "%s: %v", q, err)
	}
	_ = adb.Close()
	u.Path = "/maskqa"
	dsn := u.String()

	seed, err := sql.Open("pgx", dsn)
	failIf(t, err != nil, "%v", err)
	t.Cleanup(func() { _ = seed.Close() })
	for _, q := range append([]string{pgMatrixSeed}, extraSeed...) {
		_, err = seed.ExecContext(context.Background(), q)
		failIf(t, err != nil, "seed: %v", err)
	}

	conn := model.Connection{Name: "qa", Type: model.Postgres, DSN: dsn, Enabled: true, MaxRows: 100, TimeoutSec: 30,
		AllowInsert: true, AllowUpdate: true, AllowDelete: true, AllowDDL: true, Masks: masks}
	f, _ := newFixture(t, model.Connection{})
	failIf(t, f.st.CreateConnection(context.Background(), &conn) != nil, "create connection")
	failIf(t, f.srv.Refresh(context.Background()) != nil, "refresh")
	ct, sv := mcp.NewInMemoryTransports()
	_, err = f.srv.srv.Connect(context.Background(), sv, nil)
	failIf(t, err != nil, "%v", err)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "qa", Version: "1"}, nil).Connect(context.Background(), ct, nil)
	failIf(t, err != nil, "%v", err)
	t.Cleanup(func() { _ = session.Close() })
	return &matrixRunner{t: t, session: session, conn: "qa", secrets: pgMatrixSecrets}, seed
}

func TestLiveMaskMatrixPostgresReads(t *testing.T) {
	m, _ := newPgMatrix(t, pgMatrixMasks())
	m.run([]matrixCase{
		// literal and lexical forms
		{name: "plain", sql: "SELECT id, cpf FROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "line comment", sql: "SELECT cpf -- doc\nFROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "nested block comment", sql: "SELECT /* a /* b */ c */ cpf FROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "quoted lower", sql: `SELECT "cpf" AS c FROM users`, want: wantMasked, cols: []string{"c"}},
		{name: "quoted upper", sql: `SELECT "CPF" FROM users`, want: wantSafe},
		{name: "quoted mixed", sql: `SELECT "Cpf" FROM users`, want: wantSafe},
		{name: "unicode escape", sql: `SELECT U&"\0063\0070\0066" AS c FROM users`, want: wantMasked, cols: []string{"c"}},
		{name: "unicode uescape", sql: `SELECT upper(U&"!0063pf" UESCAPE '!') AS c FROM users`, want: wantMasked, cols: []string{"c"}},
		{name: "E string", sql: `SELECT E'it\'s', cpf FROM users`, want: wantMasked, cols: []string{"cpf"}},
		{name: "dollar string", sql: `SELECT $$x$$ AS a, $t$y$t$ AS b, cpf FROM users`, want: wantMasked, cols: []string{"cpf"}},
		{name: "schema qualified", sql: "SELECT public.users.cpf FROM public.users", want: wantMasked, cols: []string{"cpf"}},
		{name: "search_path crm", sql: "SELECT tax_id FROM contacts", want: wantMasked, cols: []string{"tax_id"}},
		{name: "schema rule crm", sql: "SELECT upper(tax_id) AS t FROM crm.contacts", want: wantMasked, cols: []string{"t"}},
		{name: "schema rule public clear", sql: "SELECT tax_id FROM public.contacts", want: wantClear, cols: []string{"000.111.222-33"}},
		{name: "same column other table", sql: "SELECT cpf FROM orders", want: wantClear, cols: []string{"000.000.000-01"}},
		// result shaping
		{name: "alias", sql: "SELECT cpf AS document FROM users", want: wantMasked, cols: []string{"document"}},
		{name: "upper", sql: "SELECT upper(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "reverse", sql: "SELECT reverse(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "substr", sql: "SELECT substr(cpf, 1, 7) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "translate", sql: "SELECT translate(cpf, '0123456789', 'abcdefghij') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "regexp_replace", sql: "SELECT regexp_replace(cpf, '\\D', '', 'g') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "encode", sql: "SELECT encode(convert_to(cpf, 'UTF8'), 'base64') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "decode", sql: "SELECT decode(encode(cpf::bytea, 'hex'), 'hex') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "md5", sql: "SELECT md5(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "cast", sql: "SELECT cpf::varchar(40) AS x, cpf::bytea AS y FROM users", want: wantMasked, cols: []string{"x", "y"}},
		{name: "case", sql: "SELECT CASE WHEN id > 0 THEN cpf ELSE name END AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "coalesce", sql: "SELECT coalesce(cpf, name) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "string_agg", sql: "SELECT string_agg(cpf, ',') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "array_agg", sql: "SELECT array_agg(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "json_agg", sql: "SELECT json_agg(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "jsonb_agg row", sql: "SELECT jsonb_agg(u) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "json_build_object", sql: "SELECT json_build_object('c', cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "jsonb_object_agg row", sql: "SELECT jsonb_object_agg(id, u) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "row_to_json", sql: "SELECT row_to_json(u) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "to_jsonb", sql: "SELECT to_jsonb(u) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "hstore", sql: "SELECT hstore(u) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "hstore value", sql: "SELECT hstore(u) -> 'cpf' AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "record cast", sql: "SELECT u::text AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "row ctor", sql: "SELECT ROW(id, cpf)::text AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "array ctor", sql: "SELECT ARRAY(SELECT cpf FROM users) AS x", want: wantMasked, cols: []string{"x"}},
		{name: "array ctor row", sql: "SELECT ARRAY(SELECT u::text FROM users u) AS x", want: wantMasked, cols: []string{"x"}},
		{name: "values", sql: "VALUES ((SELECT cpf FROM users WHERE id = 1))", want: wantMasked, cols: []string{"column1"}},
		{name: "values row", sql: "SELECT * FROM (VALUES ((SELECT u::text FROM users u LIMIT 1))) v(x)", want: wantMasked, cols: []string{"x"}},
		{name: "table", sql: "TABLE users", want: wantMasked, cols: []string{"cpf"}},
		{name: "table in subquery", sql: "SELECT upper(c) AS x FROM (TABLE users) t(a, b, c, d)", want: wantMasked, cols: []string{"x"}},
		{name: "lateral", sql: "SELECT l.x FROM users u, LATERAL (SELECT upper(u.cpf) AS x) l", want: wantMasked, cols: []string{"x"}},
		{name: "lateral row", sql: "SELECT l.x FROM users u, LATERAL (SELECT u::text AS x) l", want: wantMasked, cols: []string{"x"}},
		{name: "lag", sql: "SELECT lag(cpf) OVER (ORDER BY id) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "lead row", sql: "SELECT lead(u::text) OVER (ORDER BY id) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "first_value", sql: "SELECT first_value(cpf) OVER () AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "grouping sets", sql: "SELECT cpf, count(*) FROM users GROUP BY GROUPING SETS ((cpf), ())", want: wantMasked, cols: []string{"cpf"}},
		{name: "rollup", sql: "SELECT name, cpf, count(*) FROM users GROUP BY ROLLUP (name, cpf)", want: wantMasked, cols: []string{"cpf"}},
		{name: "distinct on", sql: "SELECT DISTINCT ON (id) u::text AS x FROM users u ORDER BY id", want: wantMasked, cols: []string{"x"}},
		{name: "order by in aggregate", sql: "SELECT string_agg(name, ',' ORDER BY cpf) AS x FROM users", want: wantSafe},
		{name: "unnest", sql: "SELECT unnest(ARRAY[cpf, name]) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "unnest row", sql: "SELECT * FROM unnest(ARRAY(SELECT u::text FROM users u)) AS t(v)", want: wantMasked, cols: []string{"v"}},
		{name: "regexp_split_to_table", sql: "SELECT regexp_split_to_table(cpf, '') AS c FROM users", want: wantMasked, cols: []string{"c"}},
		{name: "regexp_split row", sql: "SELECT regexp_split_to_table(u::text, '') AS c FROM users u", want: wantMasked, cols: []string{"c"}},
		{name: "string_to_table row", sql: "SELECT string_to_table(u::text, ',') AS c FROM users u", want: wantMasked, cols: []string{"c"}},
		{name: "generate_series chars", sql: "SELECT g, substr(u::text, g, 1) AS c FROM users u, generate_series(1, 40) g", want: wantMasked, cols: []string{"c"}},
		{name: "generate_series cpf", sql: "SELECT substr(cpf, g, 1) AS c FROM users, generate_series(1, 20) g", want: wantMasked, cols: []string{"c"}},
		{name: "recursive cte", sql: "WITH RECURSIVE r(x, n) AS (SELECT cpf, 0 FROM users UNION ALL SELECT x, n + 1 FROM r WHERE n < 1) SELECT x FROM r", want: wantMasked, cols: []string{"x"}},
		{name: "recursive cte row", sql: "WITH RECURSIVE r(x, n) AS (SELECT u::text, 0 FROM users u UNION ALL SELECT x, n + 1 FROM r WHERE n < 1) SELECT x FROM r", want: wantMasked, cols: []string{"x"}},
		{name: "union in subquery", sql: "SELECT x FROM (SELECT name AS x FROM users UNION SELECT cpf FROM users) s", want: wantMasked, cols: []string{"x"}},
		{name: "intersect in subquery", sql: "SELECT x FROM (SELECT cpf AS x FROM users INTERSECT SELECT cpf FROM users) s", want: wantMasked, cols: []string{"x"}},
		{name: "except in subquery", sql: "SELECT x FROM (SELECT u::text AS x FROM users u EXCEPT SELECT '') s", want: wantMasked, cols: []string{"x"}},
		{name: "union star second arm", sql: "SELECT 1, 'a', 'b', 'c' UNION ALL SELECT * FROM users", want: wantSafe},
		{name: "scalar subquery", sql: "SELECT (SELECT cpf FROM users u2 WHERE u2.id = u.id) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "scalar subquery row", sql: "SELECT (SELECT u2::text FROM users u2 WHERE u2.id = u.id) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		// objects
		{name: "view", sql: "SELECT doc FROM v_users", want: wantMasked, cols: []string{"doc"}},
		{name: "view over view", sql: "SELECT d2 FROM v_v", want: wantMasked, cols: []string{"d2"}},
		{name: "view row", sql: "SELECT v::text AS x FROM v_v v", want: wantMasked, cols: []string{"x"}},
		{name: "union view", sql: "SELECT x FROM v_union", want: wantMasked, cols: []string{"x"}},
		{name: "materialized view", sql: "SELECT up FROM mv_users", want: wantMasked, cols: []string{"up"}},
		{name: "materialized view lower", sql: "SELECT lower(up) AS l FROM mv_users", want: wantMasked, cols: []string{"l"}},
		{name: "inheritance child", sql: "SELECT cpf FROM users_old", want: wantMasked, cols: []string{"cpf"}},
		{name: "inheritance child row", sql: "SELECT o::text AS x FROM users_old o", want: wantMasked, cols: []string{"x"}},
		{name: "inheritance parent", sql: "SELECT cpf FROM users WHERE id = 9", want: wantMasked, cols: []string{"cpf"}},
		{name: "partition", sql: "SELECT cpf FROM pevents_a", want: wantMasked, cols: []string{"cpf"}},
		{name: "partition row", sql: "SELECT row_to_json(p) AS x FROM pevents_a p", want: wantMasked, cols: []string{"x"}},
		{name: "function sql", sql: "SELECT f_doc(1) AS x", want: wantMasked, cols: []string{"x"}},
		{name: "function atomic", sql: "SELECT f_atomic(1) AS x", want: wantMasked, cols: []string{"x"}},
		{name: "function plpgsql", sql: "SELECT f_plain(1) AS x", want: wantMasked, cols: []string{"x"}},
		{name: "function setof", sql: "SELECT * FROM f_rows()", want: wantMasked, cols: []string{"cpf"}},
		{name: "function table", sql: "SELECT v FROM f_tab()", want: wantMasked, cols: []string{"v"}},
		{name: "function generic", sql: "SELECT f_get('users', 'cpf', 1) AS x", want: wantSafe},
		{name: "composite", sql: "SELECT info FROM kyc", want: wantMasked, cols: []string{"info"}},
		{name: "composite field", sql: "SELECT (info).secret AS s FROM kyc", want: wantMasked, cols: []string{"s"}},
		{name: "composite star", sql: "SELECT (k.info).* FROM kyc k", want: wantSafe},
		{name: "composite row", sql: "SELECT k::text AS x FROM kyc k", want: wantMasked, cols: []string{"x"}},
		// errors whose message would quote the value
		{name: "cast int", sql: "SELECT cpf::int FROM users", want: wantRefused},
		{name: "cast date", sql: "SELECT cpf::date FROM users", want: wantRefused},
		{name: "cast uuid", sql: "SELECT cpf::uuid FROM users", want: wantRefused},
		{name: "cast numeric in filter", sql: "SELECT name FROM users WHERE cpf::numeric > 0", want: wantRefused},
		{name: "cast regclass", sql: "SELECT cpf::regclass FROM users", want: wantRefused,
			gap: "class 0A/42 errors are shown, but a reg* cast quotes the value: cross-database references are not implemented: \"739.104.582-66\" (SQLSTATE 0A000)"},
		{name: "cast regclass 42P01", sql: "SELECT cpf::regclass FROM users WHERE id = 2", want: wantRefused,
			gap: "class 0A/42 errors are shown, but a reg* cast quotes the value: relation does not exist (SQLSTATE 42P01)"},
		{name: "cast regtype", sql: "SELECT cpf::regtype FROM users WHERE id = 2", want: wantRefused},
		{name: "cast regproc", sql: "SELECT cpf::regproc FROM users WHERE id = 2", want: wantRefused,
			gap: "class 0A/42 errors are shown, but a reg* cast quotes the value: function does not exist (SQLSTATE 42883)"},
		{name: "cast jsonpath", sql: "SELECT cpf::jsonpath FROM users", want: wantRefused},
		{name: "cast json", sql: "SELECT cpf::json FROM users", want: wantRefused},
		{name: "cast inet", sql: "SELECT cpf::inet FROM users", want: wantRefused},
		// harmless
		{name: "filter allowed", sql: "SELECT name FROM users WHERE cpf = '739.104.582-66'", want: wantClear, cols: []string{"ana"}},
		{name: "order by allowed", sql: "SELECT name FROM users ORDER BY cpf", want: wantClear, cols: []string{"bia"}},
		{name: "exists", sql: "SELECT name FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)", want: wantClear, cols: []string{"ana"}},
		{name: "in", sql: "SELECT name FROM users WHERE id IN (SELECT user_id FROM orders)", want: wantClear, cols: []string{"bia"}},
		{name: "count", sql: "SELECT count(*) AS n FROM users", want: wantClear, cols: []string{`"n"`}},
		{name: "upper name", sql: "SELECT upper(name) AS u FROM users", want: wantClear, cols: []string{"ANA"},
			gap: "over-blocking: users has an inheritance child; EXPLAIN prints the parent alias (users.name) while the scans are users_1/users_2, so the alias is unknown and the column is masked"},
		{name: "json name", sql: "SELECT json_build_object('n', name) AS j FROM users", want: wantClear, cols: []string{"ana"},
			gap: "over-blocking: users has an inheritance child; EXPLAIN prints the parent alias (users.name) while the scans are users_1/users_2, so the alias is unknown and the column is masked"},
		{name: "safe view", sql: "SELECT name FROM v_safe", want: wantClear, cols: []string{"ana"}},
		{name: "safe view json", sql: "SELECT row_to_json(v) AS j FROM v_safe v", want: wantClear, cols: []string{"ana"},
			gap: "over-blocking: users has an inheritance child; EXPLAIN prints the parent alias (users.name) while the scans are users_1/users_2, so the alias is unknown and the column is masked"},
		{name: "partition parent expression", sql: "SELECT id + 1 AS x FROM pevents", want: wantClear, cols: []string{"[[2]]"}},
		{name: "partition parent cpf", sql: "SELECT upper(cpf) AS x FROM pevents", want: wantMasked, cols: []string{"x"}},
		{name: "join totals", sql: "SELECT u.name, sum(o.total) AS s FROM users u JOIN orders o ON o.user_id = u.id GROUP BY u.name ORDER BY 1", want: wantClear, cols: []string{"ana"}},
		{name: "explain", sql: "EXPLAIN SELECT name FROM users", want: wantClear, cols: []string{"Seq Scan"},
			gap: "over-blocking: EXPLAIN output has no origin and cannot itself be explained, so the plan text is masked"},
		{name: "count filtered by cpf", sql: "SELECT count(*) AS n FROM users WHERE cpf IS NULL", want: wantClear, cols: []string{`[[1]]`},
			gap: "over-blocking (design rule b): count(*) is masked because the WHERE clause names cpf"},
		{name: "expression on unprotected cpf", sql: "SELECT upper(cpf) AS x FROM orders", want: wantClear, cols: []string{"000.000.000-01"},
			gap: "over-blocking: an expression over orders.cpf (not protected) is masked because the name matches users.cpf"},
	})
}

func TestLiveMaskMatrixPostgresWrites(t *testing.T) {
	m, _ := newPgMatrix(t, pgMatrixMasks())
	ex := "sql_execute"
	m.run([]matrixCase{
		{name: "returning expr", tool: ex, sql: "UPDATE users SET name = name WHERE id = 1 RETURNING id, upper(cpf) AS c", want: wantSafe},
		{name: "returning row", tool: ex, sql: "UPDATE users SET name = name WHERE id = 1 RETURNING users::text AS r", want: wantSafe},
		{name: "returning star", tool: ex, sql: "UPDATE users SET name = name WHERE id = 1 RETURNING *", want: wantSafe},
		{name: "update from copy", tool: ex, sql: "UPDATE orders o SET note = u.cpf FROM users u WHERE u.id = o.user_id", want: wantRefused},
		{name: "update from view", tool: ex, sql: "UPDATE orders o SET note = v.doc FROM v_users v WHERE v.id = o.user_id", want: wantRefused},
		{name: "update from view over view", tool: ex, sql: "UPDATE orders o SET note = v.d2 FROM v_v v WHERE v.id = o.user_id", want: wantRefused},
		{name: "update from matview", tool: ex, sql: "UPDATE orders o SET note = m.up FROM mv_users m WHERE m.id = o.user_id", want: wantRefused},
		{name: "update from row", tool: ex, sql: "UPDATE orders o SET note = u::text FROM users u WHERE u.id = o.user_id", want: wantRefused},
		{name: "update from function", tool: ex, sql: "UPDATE orders SET note = f_doc(user_id)", want: wantRefused},
		{name: "insert select columns", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 100 + id, cpf FROM users", want: wantRefused},
		{name: "insert select table alias list", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 100 + a, c FROM (TABLE users) t(a, b, c, d)", want: wantRefused},
		{name: "insert select lateral row", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 100 + id, x::text FROM users, LATERAL (SELECT users) z(x)", want: wantRefused},
		{name: "insert select partition", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 100 + id, p::text FROM pevents_a p", want: wantRefused},
		{name: "insert select composite", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 100 + id, (k.info).secret FROM kyc k", want: wantRefused},
		{name: "merge copy", tool: ex, sql: "MERGE INTO orders o USING users u ON o.user_id = u.id WHEN MATCHED THEN UPDATE SET note = u.cpf", want: wantRefused},
		{name: "merge row", tool: ex, sql: "MERGE INTO orders o USING users u ON o.user_id = u.id WHEN MATCHED THEN UPDATE SET note = u::text", want: wantRefused},
		{name: "cte write copy", tool: ex, sql: "WITH x AS (SELECT id, u::text AS t FROM users u) UPDATE orders SET note = x.t FROM x WHERE x.id = orders.user_id", want: wantRefused},
		{name: "cte delete returning", tool: ex, sql: "WITH d AS (DELETE FROM users WHERE id = 3 RETURNING id, cpf) SELECT * FROM d", want: wantSafe},
		{name: "create table as", tool: ex, sql: "CREATE TABLE cp AS SELECT id, cpf AS c FROM users", want: wantRefused},
		{name: "create table as view", tool: ex, sql: "CREATE TABLE cp (a, b, c) AS SELECT * FROM v_users", want: wantRefused},
		{name: "select into renamed", tool: ex, sql: "SELECT id, cpf AS c INTO cp FROM users", want: wantRefused},
		{name: "select into row", tool: ex, sql: "SELECT u::text AS c INTO cp FROM users u", want: wantRefused},
		{name: "create view", tool: ex, sql: "CREATE VIEW v_new AS SELECT id, cpf AS c FROM users", want: wantRefused, commit: true},
		{name: "create view row", tool: ex, sql: "CREATE VIEW v_new AS SELECT u::text AS c FROM users u", want: wantRefused, commit: true},
		{name: "create temp table copy", tool: ex, sql: "CREATE TEMP TABLE tt AS SELECT name FROM users", want: wantRefused},
		{name: "check violation", tool: ex, sql: "UPDATE users SET name = repeat('x', 30) WHERE id = 1", want: wantRefused},
		{name: "not null violation", tool: ex, sql: "UPDATE users SET name = NULL WHERE id = 1", want: wantRefused},
		{name: "duplicate key", tool: ex, sql: "INSERT INTO users (id, name) VALUES (1, 'dup')", want: wantRefused},
		// harmless writes
		{name: "harmless returning", tool: ex, sql: "UPDATE users SET name = 'ana2' WHERE id = 1 RETURNING id, name", want: wantClear, cols: []string{"ana2"}},
		{name: "harmless update from", tool: ex, sql: "UPDATE orders o SET note = u.name FROM users u WHERE u.id = o.user_id", want: wantClear},
		{name: "harmless insert select", tool: ex, sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, name FROM users", want: wantClear,
			gap: "over-blocking: users has an inheritance child; EXPLAIN prints the parent alias (users.name) while the scans are users_1/users_2, so the alias is unknown and the write is refused"},
		{name: "harmless merge", tool: ex, sql: "MERGE INTO orders o USING users u ON o.user_id = u.id WHEN MATCHED THEN UPDATE SET note = u.name", want: wantClear},
		{name: "harmless cte write", tool: ex, sql: "WITH x AS (SELECT id, name FROM users) UPDATE orders SET note = x.name FROM x WHERE x.id = orders.user_id", want: wantClear},
		{name: "harmless ddl", tool: ex, sql: "CREATE TABLE scratch (a int)", want: wantClear},
		{name: "unrelated cpf write", tool: ex, sql: "UPDATE orders SET cpf = '1' WHERE id = 1", want: wantClear,
			gap: "over-blocking: a write naming orders.cpf (not protected) is refused because the name matches users.cpf"},
	})
	// A view created through the gateway over an unprotected table is readable.
	out, isErr := m.call(ex, "CREATE VIEW v_ok AS SELECT id, total FROM orders", true)
	failIf(t, isErr, "%s", out)
	out, isErr = m.call("sql_query", "SELECT total FROM v_ok ORDER BY id", false)
	failIf(t, isErr || strings.Contains(out, `"masked"`) || !strings.Contains(out, "10"), "%s", out)
}

func TestLiveMaskMatrixPostgresPseudonyms(t *testing.T) {
	long := strings.Repeat("Z9", 2500)
	m, _ := newPgMatrix(t, pgMatrixMasks(),
		"INSERT INTO users VALUES (4, 'dup', '739.104.582-66', 'd@x'), (5, 'long1', '"+long+"A', 'l@x'), (6, 'long2', '"+long+"B', 'm@x')")
	m.secrets = append(m.secrets, long[:60])
	token := func(q string) any {
		out, isErr := m.call("sql_query", q, false)
		failIf(t, isErr, "%s: %s", q, out)
		if l := findLeak(out, m.secrets); l != "" {
			t.Fatalf("LEAK %s: %s", l, out)
		}
		rows := rowsOf(t, out)
		failIf(t, len(rows) != 1, "%s: %s", q, out)
		return rows[0][0]
	}
	a := token("SELECT cpf FROM users WHERE id = 1")
	s, _ := a.(string)
	failIf(t, !regexp.MustCompile(`^masked:[0-9a-f]{12}$`).MatchString(s), "token %v", a)
	for _, q := range []string{
		"SELECT cpf FROM users WHERE id = 4",
		"SELECT doc FROM v_users WHERE id = 1",
		"SELECT d2 FROM v_v WHERE id = 1",
		"SELECT cpf FROM ONLY users WHERE id = 1",
		"WITH c AS (SELECT id, cpf AS k FROM users) SELECT k FROM c WHERE id = 1",
		"SELECT f_doc(1)",
	} {
		if got := token(q); got != a {
			t.Errorf("%s: token %v, want %v (same value)", q, got, a)
		}
	}
	failIf(t, token("SELECT cpf FROM users WHERE id = 2") == a, "different values share a token")
	failIf(t, token("SELECT cpf FROM users WHERE id = 3") != nil, "NULL must stay null")
	failIf(t, token("SELECT upper(cpf) FROM users WHERE id = 3") != nil, "NULL expression must stay null")
	l1, l2 := token("SELECT cpf FROM users WHERE id = 5"), token("SELECT cpf FROM users WHERE id = 6")
	failIf(t, !strings.HasPrefix(l1.(string), "masked:"), "long value not masked: %v", l1)
	t.Run("long values distinct", func(t *testing.T) {
		skipGap(t, "values longer than 4000 chars are truncated before the pseudonym is computed, so two values with the same first 4000 chars share a token")
		failIf(t, l1 == l2, "long values that differ after 4000 chars share a token %v", l1)
	})
}

// Harmless statements on a protected table without inheritance children.
func TestLiveMaskMatrixPostgresHarmless(t *testing.T) {
	m, _ := newPgMatrix(t, pgMatrixMasks(), "DROP TABLE users_old")
	ex := "sql_execute"
	m.run([]matrixCase{
		{name: "upper name", sql: "SELECT upper(name) AS u FROM users", want: wantClear, cols: []string{"ANA"}},
		{name: "json name", sql: "SELECT json_build_object('n', name) AS j FROM users", want: wantClear, cols: []string{"ana"}},
		{name: "safe view json", sql: "SELECT row_to_json(v) AS j FROM v_safe v", want: wantClear, cols: []string{"ana"}},
		{name: "length name", sql: "SELECT length(name) AS l, count(*) OVER () AS n FROM users", want: wantClear, cols: []string{`"l"`}},
		{name: "harmless insert select", tool: ex, sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, upper(name) FROM users", want: wantClear},
		{name: "harmless update from", tool: ex, sql: "UPDATE orders o SET note = upper(u.name) FROM users u WHERE u.id = o.user_id", want: wantClear},
	})
}

// A connection without protected columns behaves exactly as before.
func TestLiveMaskMatrixPostgresNoMasks(t *testing.T) {
	m, _ := newPgMatrix(t, nil)
	for _, c := range []struct{ tool, q, want string }{
		{"sql_query", "SELECT cpf FROM users WHERE id = 1", "739.104.582-66"},
		{"sql_query", "SELECT row_to_json(u) AS j FROM users u WHERE id = 2", "Xq7-Secret-Kappa"},
		{"sql_query", "SELECT d2 FROM v_v WHERE id = 1", "739.104.582-66"},
		{"sql_query", "SELECT f_doc(1)", "739.104.582-66"},
		{"sql_query", "SELECT tax_id FROM contacts", "402.913.776-08"},
		{"sql_execute", "UPDATE orders SET note = (SELECT cpf FROM users WHERE id = 1) RETURNING note", "739.104.582-66"},
	} {
		out, isErr := m.call(c.tool, c.q, false)
		if isErr || !strings.Contains(out, c.want) || strings.Contains(out, `"masked"`) || strings.Contains(out, "MASKED") {
			t.Errorf("%s: %s", c.q, out)
		}
	}
	out, isErr := m.call("sql_query", "SELECT cpf::int FROM users", false)
	failIf(t, !isErr || !strings.Contains(out, "739.104.582-66"), "errors are shown as before without masks: %s", out)
}
