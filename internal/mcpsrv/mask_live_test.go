package mcpsrv

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// Live tests of column masking against real servers. Each runs only when
// its variable holds a connection string to a database it may freely
// create and drop tables in (see docs/TESTING.md):
//
//	COMPORTA_TEST_MASK_POSTGRES=postgres://postgres:pass@127.0.0.1:15434/postgres?sslmode=disable
//	COMPORTA_TEST_MASK_SQLSERVER=sqlserver://sa:pass@127.0.0.1:11434?database=master&encrypt=disable
//	COMPORTA_TEST_MASK_MYSQL=mysql://root:pass@127.0.0.1:13308/app
//	COMPORTA_TEST_MASK_MARIADB=mysql://root:pass@127.0.0.1:13309/app
//	COMPORTA_TEST_MASK_CLICKHOUSE=clickhouse://app:pass@127.0.0.1:19001/app
//	COMPORTA_TEST_MASK_ORACLE=oracle://app:pass@127.0.0.1:11522/FREEPDB1
//
// Every test masks users.cpf, whose values are 111.111.111-11 and
// 222.222.222-22: no response may ever contain them.

var secretValues = []string{"111.111.111", "222.222.222"}

type liveMask struct {
	t    *testing.T
	f    *fixture
	conn model.Connection
	pool *sql.DB
}

func newLiveMask(t *testing.T, env string, dbType model.DBType, masks ...model.Mask) *liveMask {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skipf("%s not set", env)
	}
	f, _ := newFixture(t, model.Connection{})
	if len(masks) == 0 {
		masks = []model.Mask{{Object: "users", Field: "cpf"}}
	}
	conn := model.Connection{Name: "live", Type: dbType, DSN: dsn, Enabled: true, MaxRows: 50, TimeoutSec: 30,
		AllowInsert: true, AllowUpdate: true, AllowDelete: true, AllowDDL: true, Masks: masks}
	pool, err := f.srv.reg.SQL(conn)
	failIf(t, err != nil, "%v", err)
	return &liveMask{t: t, f: f, conn: conn, pool: pool}
}

// setup runs statements without masking; statements starting with "-" may
// fail (drops of objects that do not exist yet).
func (l *liveMask) setup(stmts ...string) {
	l.t.Helper()
	for _, s := range stmts {
		optional := strings.HasPrefix(s, "-")
		if _, err := l.pool.ExecContext(context.Background(), strings.TrimPrefix(s, "-")); err != nil && !optional {
			l.t.Fatalf("setup %q: %v", s, err)
		}
	}
}

func (l *liveMask) call(tool, query string, params ...any) (string, bool) {
	l.t.Helper()
	c := l.f.srv.begin(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: tool}})
	c.setConn(l.conn)
	an, err := guard.AnalyzeSQL(l.conn.Type, query)
	failIf(l.t, err != nil, "%s: %v", query, err)
	write := tool == "sql_execute" && !an.ReadOnly()
	res, err := l.f.srv.runSQL(context.Background(), c, l.conn, sqlArgs{SQL: query, Params: params, DryRun: write && l.conn.Type.Transactional()}, an, write)
	failIf(l.t, err != nil, "%v", err)
	var b strings.Builder
	for _, ct := range res.Content {
		if tc, ok := ct.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	out := b.String()
	for _, v := range secretValues {
		if strings.Contains(out, v) {
			l.t.Errorf("LEAK: %s returned %s", query, out)
		}
	}
	return out, res.IsError
}

// masked runs a read that must succeed and returns its masked columns.
func (l *liveMask) masked(query string, params ...any) []string {
	l.t.Helper()
	out, isErr := l.call("sql_query", query, params...)
	if isErr {
		l.t.Errorf("%s: %s", query, out)
		return nil
	}
	var res struct {
		Masked []string `json:"masked"`
	}
	failIf(l.t, json.Unmarshal([]byte(out), &res) != nil, "%s", out)
	return res.Masked
}

func (l *liveMask) expectMasked(cases map[string][]string) {
	l.t.Helper()
	for q, want := range cases {
		if got := l.masked(q); !slices.Equal(got, want) {
			l.t.Errorf("%s: masked %v, want %v", q, got, want)
		}
	}
}

// expectRefused checks MASKED: refusals (or, with "!", any error whose
// text contains the rest, e.g. a hidden database error).
func (l *liveMask) expectRefused(tool string, cases map[string]string) {
	l.t.Helper()
	for q, want := range cases {
		out, isErr := l.call(tool, q)
		prefixOK := strings.HasPrefix(out, "MASKED: ")
		if w, plain := strings.CutPrefix(want, "!"); plain {
			want, prefixOK = w, true
		}
		if !isErr || !prefixOK || !strings.Contains(out, want) {
			l.t.Errorf("%s: want refusal with %q, got isErr=%v %s", q, want, isErr, out)
		}
	}
}

func (l *liveMask) expectAllowed(tool string, queries ...string) {
	l.t.Helper()
	for _, q := range queries {
		if out, isErr := l.call(tool, q); isErr {
			l.t.Errorf("%s: %s", q, out)
		}
	}
}

func TestLiveMaskPostgres(t *testing.T) {
	l := newLiveMask(t, "COMPORTA_TEST_MASK_POSTGRES", model.Postgres,
		model.Mask{Object: "users", Field: "cpf"}, model.Mask{Object: "public.people", Field: "cpf"})
	l.setup(
		"-DROP VIEW IF EXISTS v_v, v_users, v_union CASCADE",
		"-DROP MATERIALIZED VIEW IF EXISTS mv_users",
		"-DROP TABLE IF EXISTS orders, users, people CASCADE",
		"-DROP FUNCTION IF EXISTS f_doc(int)",
		"CREATE TABLE users (id int PRIMARY KEY, name text, cpf text, email text)",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf text, note text, total numeric)",
		"CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users",
		"CREATE VIEW v_v AS SELECT id, doc AS d2, name FROM v_users",
		"CREATE VIEW v_union AS SELECT name FROM users UNION ALL SELECT cpf FROM users",
		"CREATE MATERIALIZED VIEW mv_users AS SELECT id, cpf AS doc FROM users",
		"CREATE FUNCTION f_doc(i int) RETURNS text LANGUAGE sql AS $$ SELECT cpf FROM users WHERE id = i $$",
		"CREATE TABLE people (id int, cpf text) PARTITION BY RANGE (id)",
		"CREATE TABLE people_1 PARTITION OF people FOR VALUES FROM (0) TO (100)",
		"INSERT INTO users VALUES (1, 'ana', '111.111.111-11', 'ana@x'), (2, 'bia', '222.222.222-22', 'bia@x')",
		"INSERT INTO orders VALUES (1, 1, '999', NULL, 10), (2, 2, '888', NULL, 20)",
		"INSERT INTO people VALUES (1, '111.111.111-11')",
		"REFRESH MATERIALIZED VIEW mv_users",
	)
	l.expectMasked(map[string][]string{
		"SELECT * FROM users":                                                                     {"cpf"},
		"SELECT cpf AS x FROM users":                                                              {"x"},
		"SELECT u.cpf FROM users u JOIN orders o ON o.user_id = u.id":                             {"cpf"},
		"SELECT o.cpf FROM orders o":                                                              nil,
		"WITH c AS (SELECT cpf AS a FROM users) SELECT a FROM c":                                  {"a"},
		"WITH c AS MATERIALIZED (SELECT cpf AS a FROM users) SELECT a FROM c":                     {"a"},
		"SELECT a FROM (SELECT cpf AS a FROM users LIMIT 5) t":                                    {"a"},
		"SELECT doc FROM v_users":                                                                 {"doc"},
		"SELECT d2, name FROM v_v":                                                                {"d2"},
		"SELECT doc FROM mv_users":                                                                {"doc"},
		"SELECT name FROM v_union":                                                                {"name"},
		"SELECT u FROM users u":                                                                   {"u"},
		"SELECT row_to_json(u) FROM users u":                                                      {"row_to_json"},
		"SELECT to_jsonb(users) FROM users":                                                       {"to_jsonb"},
		"SELECT json_agg(u) FROM users u":                                                         {"json_agg"},
		"SELECT u::text AS t FROM users u":                                                        {"t"},
		"SELECT row_to_json(v) FROM v_users v":                                                    {"row_to_json"},
		"WITH c AS (SELECT * FROM users) SELECT row_to_json(c) FROM c":                            {"row_to_json"},
		"WITH c AS (SELECT id, cpf FROM users) SELECT row_to_json(c) FROM c":                      {"row_to_json"},
		"WITH c AS (SELECT id, name FROM users) SELECT row_to_json(c) FROM c":                     nil,
		"SELECT to_jsonb(u)->>'cpf' AS k FROM users u":                                            {"k"},
		"SELECT to_jsonb(u)->>(chr(99) || 'pf') AS k FROM users u":                                {"k"},
		"SELECT k.value FROM users u, LATERAL jsonb_each_text(to_jsonb(u)) k":                     {"value"},
		"SELECT c FROM users s(a, b, c, d)":                                                       {"c"},
		"SELECT upper(c) AS x FROM users s(a, b, c, d)":                                           {"x"},
		`SELECT upper(U&"\0063pf") AS x FROM users`:                                               {"x"},
		"SELECT f_doc(1) AS x":                                                                    {"x"},
		"SELECT cpf FROM people_1":                                                                {"cpf"},
		"SELECT * FROM people":                                                                    {"cpf"},
		"SELECT upper(name) AS x FROM users":                                                      nil,
		"SELECT count(*) FROM users":                                                              nil,
		"SELECT x FROM (SELECT upper(name) AS x FROM users OFFSET 0) t":                           nil,
		"SELECT name FROM users WHERE cpf = '111.111.111-11'":                                     nil,
		"SELECT name FROM users UNION ALL SELECT doc FROM v_users":                                {"name"},
		"SELECT name FROM users UNION ALL SELECT d FROM (SELECT * FROM v_users) s(a, b, d)":       {"name"},
		"SELECT max(cpf) AS m, min(name) AS n FROM users":                                         {"m"},
		"SELECT upper(name) AS x FROM users UNION ALL SELECT upper(email) FROM users":             nil,
		"SELECT (SELECT row_to_json(u2) FROM users u2 WHERE u2.id = u.id) AS j FROM users u":      {"j"},
		"SELECT (SELECT u2::text FROM users u2 LIMIT 1) AS j":                                     {"j"},
		"SELECT (SELECT max(name) FROM users) AS m":                                               nil,
		"SELECT ARRAY(SELECT u FROM users u) AS a":                                                {"a"},
		"VALUES ((SELECT u::text FROM users u LIMIT 1))":                                          {"column1"},
		"WITH c AS MATERIALIZED (SELECT id, name, email FROM users) SELECT row_to_json(c) FROM c": nil,
		"WITH c AS MATERIALIZED (SELECT u FROM users u) SELECT row_to_json(c) FROM c":             {"row_to_json"},
		"SELECT t.x::text AS y FROM (SELECT u AS x FROM users u OFFSET 0) t":                      {"y"},
		"SELECT first_value(u) OVER () AS f FROM users u":                                         {"f"},
		"SELECT array_agg(u) AS a FROM users u":                                                   {"a"},
		"SELECT format('%s', u) AS f FROM users u":                                                {"f"},
		"SELECT jsonb_populate_record(NULL::orders, to_jsonb(u)) AS r FROM users u":               {"r"},
		"SELECT (u).cpf FROM users u":                                                             {"cpf"},
		"SELECT (s).c FROM users s(a, b, c, d)":                                                   {"c"},
		"TABLE users":                                                                             {"cpf"},
		"SELECT name FROM users u WHERE u.cpf LIKE '1%' ORDER BY cpf":                             nil,
		"WITH RECURSIVE r AS (SELECT u::text AS x FROM users u UNION ALL SELECT x FROM r WHERE false) SELECT x FROM r":          {"x"},
		"WITH RECURSIVE r AS (SELECT name AS x FROM users UNION ALL SELECT x FROM r WHERE false) SELECT x FROM r":               nil,
		"SELECT string_agg(u::text, ',') AS s FROM users u":                                                                     {"s"},
		"SELECT x FROM users u, LATERAL (SELECT u) s(x)":                                                                        {"x"},
		"SELECT json_build_object('a', u) AS j FROM users u":                                                                    {"j"},
		"SELECT translate(u::text, '0123456789', 'abcdefghij') AS t FROM users u":                                               {"t"},
		"SELECT ROW(u.*)::text AS t FROM users u":                                                                               {"t"},
		"SELECT (SELECT array_agg(x) FROM (SELECT u) s(x))::text AS t FROM users u":                                             {"t"},
		"SELECT * FROM unnest(ARRAY(SELECT u::text FROM users u)) AS t(v)":                                                      {"v"},
		"SELECT * FROM jsonb_each_text((SELECT to_jsonb(u) FROM users u LIMIT 1))":                                              {"key", "value"},
		"SELECT name, (SELECT count(*) FROM users) AS n FROM users":                                                             nil,
		"SELECT upper(name) AS x FROM users UNION ALL SELECT upper(name) FROM users u2 WHERE u2.id IN (SELECT id FROM v_users)": nil,
	})
	// A parameter does not stop the plan from being read.
	if got := l.masked("SELECT upper(name) AS x FROM users WHERE id = $1", 1); got != nil {
		t.Errorf("parameterized upper(name): %v", got)
	}
	if got := l.masked("SELECT row_to_json(u) AS j FROM users u WHERE id = $1", 1); !slices.Equal(got, []string{"j"}) {
		t.Errorf("parameterized row_to_json: %v", got)
	}
	l.expectRefused("sql_query", map[string]string{
		"SELECT * FROM pg_stats WHERE tablename = 'users'":            "pg_stats is not available",
		"SELECT query_to_xml('select * from users', true, false, '')": "query_to_xml() is not available",
		"SELECT cpf::int FROM users":                                  "!SQLSTATE 22P02",
		"SELECT 1 / 0 FROM users WHERE cpf <> ''":                     "!SQLSTATE 22012",
	})
	l.expectRefused("sql_execute", map[string]string{
		"UPDATE orders SET note = (SELECT row_to_json(u)::text FROM users u LIMIT 1)":                            "computes values from masked data",
		"UPDATE users SET name = row_to_json(users)::text":                                                       "computes values from masked data",
		"UPDATE orders SET note = (SELECT v::text FROM v_users v LIMIT 1)":                                       "computes values from masked data",
		"UPDATE users SET name = cpf":                                                                            "cannot name masked columns",
		"UPDATE users SET name = name WHERE id = 1 RETURNING users::text AS r":                                   "computes values from masked data",
		"DELETE FROM users WHERE id = 1 RETURNING to_jsonb(users) AS r":                                          "computes values from masked data",
		"MERGE INTO orders o USING users u ON o.id = u.id WHEN MATCHED THEN UPDATE SET note = u::text":           "computes values from masked data",
		"WITH x AS (SELECT u::text AS t FROM users u) INSERT INTO orders (id, note) SELECT 60, t FROM x LIMIT 1": "computes values from masked data",
		"INSERT INTO orders (id, note) VALUES (70, (SELECT string_agg(u::text, ',') FROM users u))":              "computes values from masked data",
		"UPDATE orders SET note = 'x' WHERE id = 1 RETURNING (SELECT u::text FROM users u LIMIT 1) AS r":         "computes values from masked data",
		"SELECT pg_read_file('/etc/hostname')":                                                                   "pg_read_file() is not available",
		"PREPARE p AS SELECT * FROM users":                                                                       "PREPARE is not available",
		"DECLARE c CURSOR WITH HOLD FOR SELECT * FROM users":                                                     "DECLARE is not available",
		"DO $$ BEGIN EXECUTE 'SELECT 1'; END $$":                                                                 "DO is not available",
		"CREATE FUNCTION f_x() RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN 'x'; END $$":                     "CREATE/ALTER FUNCTION",
		"INSERT INTO orders SELECT * FROM users":                                                                 "with *",
		"CREATE TABLE copy AS SELECT * FROM users":                                                               "with *",
		"ALTER TABLE users RENAME TO users2":                                                                     "DDL on users",
		"INSERT INTO users (id, name) VALUES (1, 'dup')":                                                         "!SQLSTATE 23505",
		"UPDATE orders SET note = (SELECT format('%s', u) FROM users u LIMIT 1)":                                 "computes values from masked data",
	})
	l.expectAllowed("sql_execute",
		"UPDATE users SET name = 'x' WHERE id = 1 RETURNING id, name",
		"INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, name FROM users",
		"UPDATE orders SET note = (SELECT count(*)::text FROM users)",
	)
}

func TestLiveMaskSQLServer(t *testing.T) {
	l := newLiveMask(t, "COMPORTA_TEST_MASK_SQLSERVER", model.SQLServer)
	l.setup(
		"-DROP SYNONYM s_users", "-DROP FUNCTION f_users", "-DROP VIEW v_v", "-DROP VIEW v_users", "-DROP VIEW v_inter",
		"-DROP TABLE orders", "-DROP TABLE users",
		"CREATE TABLE users (id int PRIMARY KEY, name nvarchar(50), cpf nvarchar(20), email nvarchar(50))",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf nvarchar(20), note nvarchar(max))",
		"CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users",
		"CREATE VIEW v_v AS SELECT id, doc AS d2, name FROM v_users",
		"CREATE VIEW v_inter AS SELECT name FROM users INTERSECT SELECT cpf FROM users",
		"CREATE SYNONYM s_users FOR dbo.users",
		"CREATE FUNCTION f_users() RETURNS TABLE AS RETURN SELECT id, cpf AS doc FROM users",
		"INSERT INTO users VALUES (1, 'ana', '111.111.111-11', 'ana@x'), (2, 'bia', '222.222.222-22', 'bia@x')",
		"INSERT INTO orders VALUES (1, 1, '999', NULL), (2, 2, '888', NULL)",
	)
	l.expectMasked(map[string][]string{
		"SELECT * FROM users":                                                                   {"cpf"},
		"SELECT cpf AS x FROM users":                                                            {"x"},
		"SELECT o.cpf FROM orders o":                                                            nil,
		"WITH c AS (SELECT cpf AS a FROM users) SELECT a FROM c":                                {"a"},
		"SELECT doc FROM v_users":                                                               {"doc"},
		"SELECT d2 FROM v_v":                                                                    {"d2"},
		"SELECT upper(doc) AS u FROM v_users":                                                   {"u"},
		"SELECT name FROM v_inter":                                                              {"name"},
		"SELECT * FROM users FOR JSON PATH":                                                     {"JSON_F52E2B61-18A1-11d1-B105-00805F49916B"},
		"SELECT TOP 1 * FROM v_users FOR XML AUTO":                                              {"XML_F52E2B61-18A1-11d1-B105-00805F49916B"},
		"SELECT (SELECT u.* FOR JSON PATH) AS j FROM users u":                                   {"j"},
		"SELECT cpf FROM s_users":                                                               {"cpf"},
		"SELECT * FROM s_users FOR JSON PATH":                                                   {"JSON_F52E2B61-18A1-11d1-B105-00805F49916B"},
		"SELECT doc FROM f_users()":                                                             {"doc"},
		"SELECT CASE WHEN id > 5 THEN name ELSE cpf END AS c FROM users":                        {"c"},
		"SELECT IIF(id > 5, name, cpf) AS c FROM users":                                         {"c"},
		"SELECT name FROM users INTERSECT SELECT cpf FROM users":                                {"name"},
		"SELECT upper(name) AS u FROM users":                                                    nil,
		"SELECT * FROM OPENJSON((SELECT * FROM users FOR JSON PATH))":                           {"key", "value", "type"},
		"SELECT v FROM users u CROSS APPLY (SELECT u.* FOR XML PATH) x(v)":                      {"v"},
		"SELECT v FROM users u CROSS APPLY (VALUES (u.cpf)) x(v)":                               {"v"},
		"SELECT v FROM users u CROSS APPLY (SELECT TOP 1 u.name UNION ALL SELECT u.email) x(v)": nil,
		"SELECT ISNULL(name, doc) AS c FROM v_users":                                            {"c"},
		"SELECT STRING_AGG(name, ',') AS s FROM users":                                          nil,
		"SELECT count(*) AS n FROM users":                                                       nil,
		"SELECT name FROM users WHERE cpf = '111.111.111-11'":                                   nil,
	})
	if got := l.masked("SELECT name, cpf FROM users WHERE id = @p1", 1); !slices.Equal(got, []string{"cpf"}) {
		t.Errorf("parameterized: %v", got)
	}
	l.expectRefused("sql_query", map[string]string{
		"EXEC('SELECT cp' + 'f FROM us' + 'ers')":                           "EXEC is not available",
		"EXEC sp_executesql N'SELECT name FROM users'":                      "EXEC is not available",
		"SELECT * FROM OPENQUERY(x, 'SELECT 1')":                            "openquery() is not available",
		"SELECT * FROM OPENROWSET('SQLNCLI', 'Server=.;', 'SELECT 1 AS a')": "openrowset() is not available",
		"SELECT CAST(cpf AS int) FROM users":                                "!error 245",
		"SELECT * FROM sys.dm_db_stats_histogram(1, 1)":                     "dm_db_stats_histogram is not available",
	})
	l.expectRefused("sql_execute", map[string]string{
		"UPDATE users SET name = name OUTPUT inserted.cpf WHERE id = 1":                      "cannot name masked columns",
		"INSERT INTO orders (id, note) EXEC('SELECT 9, 1')":                                  "exec is not available",
		"DELETE FROM users OUTPUT deleted.* WHERE id = 1":                                    "with *",
		"UPDATE orders SET note = (SELECT TOP 1 name FROM users FOR JSON PATH) WHERE id = 1": "FOR JSON/XML",
	})
	out, isErr := l.call("sql_execute", "UPDATE users SET name = 'x' OUTPUT inserted.id, inserted.name WHERE id = 1")
	failIf(t, isErr || strings.Contains(out, `"masked"`), "OUTPUT without masked columns: %s", out)
}

func liveMaskMySQL(t *testing.T, env string, mariadb bool) {
	l := newLiveMask(t, env, model.MySQL)
	l.setup(
		"-DROP VIEW IF EXISTS v_doc, v_names, v_star",
		"-DROP TABLE IF EXISTS orders, users",
		"CREATE TABLE users (id int PRIMARY KEY, name varchar(50), cpf varchar(20), email varchar(50))",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf varchar(20))",
		"CREATE VIEW v_doc AS SELECT id, cpf AS doc FROM users",
		"CREATE VIEW v_names AS SELECT id, name FROM users",
		"CREATE VIEW v_star AS SELECT * FROM users",
		"INSERT INTO users VALUES (1, 'ana', '111.111.111-11', 'ana@x'), (2, 'bia', '222.222.222-22', 'bia@x')",
		"INSERT INTO orders VALUES (1, 1, '999'), (2, 2, '888')",
	)
	l.expectMasked(map[string][]string{
		"SELECT * FROM users": {"cpf"},
		"SELECT u.*, o.* FROM users u JOIN orders o ON o.user_id = u.id": {"cpf", "cpf"},
		"SELECT * FROM v_names":         nil,
		"SELECT upper(name) FROM users": nil,
		"SELECT count(*) FROM users":    nil,
	})
	refusals := map[string]string{
		"SELECT name FROM (SELECT cpf AS name FROM users) t":           "cpf is masked",
		"WITH c AS (SELECT cpf AS name FROM users) SELECT name FROM c": "cpf is masked",
		"SELECT name FROM users WHERE cpf LIKE '1%'":                   "cpf is masked",
		"SELECT doc FROM v_doc":                                        "v_doc derives from masked",
		"SELECT * FROM v_star":                                         "v_star derives from masked",
		"SELECT 1, 2, 3, 4 UNION ALL SELECT * FROM users":              "UNION with *",
		"SELECT a FROM (SELECT * FROM users) t":                        "a * inside parentheses",
		"SELECT id--1, upper(cpf) FROM users":                          "cpf is masked",
		"SELECT * FROM information_schema.COLUMN_STATISTICS":           "column_statistics is not available",
		"HANDLER users OPEN":                                           "HANDLER is not available",
		"PREPARE s FROM 'SELECT 1'":                                    "PREPARE is not available",
		"CALL p()":                                                     "CALL is not available",
		"SELECT * FROM users INTO OUTFILE '/tmp/u'":                    "INTO OUTFILE is not available",
		"SELECT LOAD_FILE('/etc/hostname')":                            "load_file() is not available",
		"SELECT * FROM users NATURAL JOIN orders":                      "NATURAL JOIN",
	}
	if !mariadb {
		refusals["SELECT d FROM (SELECT * FROM users) t(a, b, c, d)"] = "a * inside parentheses"
		refusals["SELECT 1, 2, 3, 4 UNION TABLE users"] = "UNION with *"
	}
	l.expectRefused("sql_query", refusals)
	l.expectRefused("sql_execute", map[string]string{
		"INSERT INTO users (id, name) VALUES (1, 'dup')":                                "!error 1062",
		"INSERT INTO orders (id, user_id) SELECT id + 10, id FROM users WHERE cpf > ''": "cannot name masked columns",
	})
	if !mariadb {
		if got := l.masked("TABLE users"); !slices.Equal(got, []string{"cpf"}) {
			t.Errorf("TABLE users: %v", got)
		}
	}
}

func TestLiveMaskMySQL(t *testing.T)   { liveMaskMySQL(t, "COMPORTA_TEST_MASK_MYSQL", false) }
func TestLiveMaskMariaDB(t *testing.T) { liveMaskMySQL(t, "COMPORTA_TEST_MASK_MARIADB", true) }

func TestLiveMaskClickHouse(t *testing.T) {
	l := newLiveMask(t, "COMPORTA_TEST_MASK_CLICKHOUSE", model.ClickHouse)
	l.setup(
		"-DROP DICTIONARY IF EXISTS d_users", "-DROP VIEW IF EXISTS mv", "-DROP VIEW IF EXISTS v_doc",
		"-DROP TABLE IF EXISTS m_users", "-DROP TABLE IF EXISTS copy", "-DROP TABLE IF EXISTS users",
		"CREATE TABLE users (id UInt64, name String, cpf String) ENGINE = MergeTree ORDER BY id",
		"CREATE TABLE copy (d String) ENGINE = MergeTree ORDER BY d",
		"CREATE MATERIALIZED VIEW mv TO copy AS SELECT cpf AS d FROM users",
		"CREATE VIEW v_doc AS SELECT id, cpf AS doc FROM users",
		"CREATE TABLE m_users AS users ENGINE = Merge(currentDatabase(), '^users$')",
		"CREATE DICTIONARY d_users (id UInt64, cpf String) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'users')) LIFETIME(0) LAYOUT(FLAT())",
		"INSERT INTO users VALUES (1, 'ana', '111.111.111-11'), (2, 'bia', '222.222.222-22')",
	)
	l.expectMasked(map[string][]string{
		"SELECT * FROM users":                           {"cpf"},
		"SELECT * FROM m_users":                         {"cpf"},
		"SELECT name, count() FROM users GROUP BY name": nil,
		"SELECT * FROM users FORMAT JSONEachRow":        {"cpf"},
		"SELECT * EXCEPT (name) FROM users":             {"cpf"},
		"SELECT * EXCEPT (cpf) FROM users":              nil,
	})
	l.expectRefused("sql_query", map[string]string{
		"SELECT cpf FROM users":                                                 "cpf is masked",
		"SELECT tuple(*) FROM users":                                            "a * inside parentheses",
		"SELECT tuple(*) FROM m_users":                                          "a * inside parentheses",
		"SELECT COLUMNS('c.f') FROM users":                                      "COLUMNS(...)",
		"SELECT * APPLY toString FROM users":                                    "* APPLY",
		"SELECT * FROM copy":                                                    "copy derives from masked",
		"SELECT doc FROM v_doc":                                                 "v_doc derives from masked",
		"SELECT dictGet('d_users', concat('c', 'pf'), toUInt64(1))":             "dictget() reads",
		"SELECT dictGet(concat('d_u', 'sers'), concat('c', 'pf'), toUInt64(1))": "plain name",
		"SELECT * REPLACE (upper(name) AS name) FROM users":                     "* REPLACE over users",
		"SELECT * FROM d_users":                                                 "d_users derives from masked",
		"SELECT * FROM merge(currentDatabase(), '^users$')":                     "merge() is not available",
		"SELECT * FROM (SELECT * FROM users)":                                   "a * inside parentheses",
		"SELECT * REPLACE (upper(name) AS cpf) FROM users":                      "cpf is masked",
		"SELECT untuple(tuple(*)) FROM users":                                   "a * inside parentheses",
		"SELECT * FROM view(SELECT * FROM users)":                               "a * inside parentheses",
		"SELECT arrayStringConcat(array(*), ',') FROM users":                    "a * inside parentheses",
		"SELECT * FROM remote('127.0.0.1', currentDatabase(), 'users')":         "remote() is not available",
		"SELECT toInt64(name) FROM users":                                       "!ClickHouse code",
	})
}

// Regression: a proxy table that takes its structure from an unmasked table
// with a column of the same name reads users.cpf; it must be seen at once,
// not when the cached catalog expires.
func TestLiveMaskClickHouseNewProxy(t *testing.T) {
	l := newLiveMask(t, "COMPORTA_TEST_MASK_CLICKHOUSE", model.ClickHouse)
	l.setup("-DROP TABLE IF EXISTS m2", "-DROP TABLE IF EXISTS orders",
		"CREATE TABLE orders (id UInt64, name String, cpf String) ENGINE = MergeTree ORDER BY id")
	t.Cleanup(func() { l.setup("-DROP TABLE IF EXISTS m2", "-DROP TABLE IF EXISTS orders") })
	l.expectMasked(map[string][]string{"SELECT * FROM users": {"cpf"}})
	l.expectRefused("sql_execute", map[string]string{
		"CREATE TABLE m2 AS orders ENGINE = Merge(currentDatabase(), '^(us' || 'ers)$')": "merge() is not available"})
	// Buffer accepts a computed destination; it reads users.cpf by name.
	l.expectAllowed("sql_execute", "CREATE TABLE m2 AS orders ENGINE = Buffer(currentDatabase(), 'us' || 'ers', 1, 10, 100, 10000, 1000000, 10000000, 100000000)")
	l.expectMasked(map[string][]string{"SELECT * FROM m2": {"cpf"}})
	l.expectRefused("sql_query", map[string]string{"SELECT tuple(*) FROM m2": "a * inside parentheses"})
	l.expectRefused("sql_execute", map[string]string{"CREATE FUNCTION f_x AS (x) -> x": "CREATE/ALTER FUNCTION"})
}

func TestLiveMaskOracle(t *testing.T) {
	l := newLiveMask(t, "COMPORTA_TEST_MASK_ORACLE", model.Oracle)
	l.setup(
		"-DROP VIEW v_doc", "-DROP TABLE users",
		"CREATE TABLE users (id NUMBER PRIMARY KEY, name VARCHAR2(50), cpf VARCHAR2(20))",
		"CREATE VIEW v_doc AS SELECT id, cpf AS doc FROM users",
		"INSERT INTO users VALUES (1, 'ana', '111.111.111-11')",
		"INSERT INTO users VALUES (2, 'bia', '222.222.222-22')",
	)
	// Reads run in a read-only transaction, and Oracle refuses one on a
	// table whose definition is newer than its snapshot (ORA-01466, at a
	// granularity of seconds).
	time.Sleep(4 * time.Second)
	l.expectMasked(map[string][]string{"SELECT * FROM users": {"CPF"}, "SELECT name FROM users": nil,
		"SELECT u.* FROM users u FETCH FIRST 1 ROWS ONLY": {"CPF"}})
	l.expectRefused("sql_query", map[string]string{
		"SELECT JSON_OBJECT(*) FROM users":                           "a * inside parentheses",
		"SELECT JSON_OBJECT(u.*) FROM users u":                       "a * inside parentheses",
		"SELECT CURSOR(SELECT * FROM users) FROM dual":               "a * inside parentheses",
		"SELECT * FROM users MINUS SELECT * FROM users WHERE 1 = 0":  "MINUS with *",
		"SELECT DBMS_XMLGEN.GETXML('SELECT * FROM users') FROM dual": "dbms_xmlgen is not available",
		"SELECT doc FROM v_doc":                                      "v_doc derives from masked",
		`SELECT "CPF" FROM users`:                                    "cpf is masked",
		"SELECT TO_NUMBER(name) FROM users":                          "!ORA-",
		"SELECT low_value FROM all_tab_columns":                      "all_tab_columns is not available",
	})
}
