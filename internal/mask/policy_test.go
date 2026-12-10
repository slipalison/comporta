package mask

import (
	"errors"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

func TestPolicyMatch(t *testing.T) {
	if Compile(nil) != nil || Compile([]model.Mask{{Object: " ", Field: "x"}}) != nil {
		t.Fatal("no usable masks must compile to nil")
	}
	p := Compile([]model.Mask{{Object: "public.Users", Field: "CPF"}, {Object: "orders", Field: "card"}, {Object: `"dbo"."T"`, Field: "[x]"}})
	cases := []struct {
		schema, table, field string
		want                 bool
	}{
		{"public", "users", "cpf", true},
		{"PUBLIC", "USERS", "Cpf", true},
		{"", "users", "cpf", true}, // unknown schema: fail closed
		{"other", "users", "cpf", false},
		{"any", "orders", "card", true},
		{"dbo", "t", "x", true},
		{"public", "users", "name", false},
	}
	for _, tc := range cases {
		if got := p.Match(tc.schema, tc.table, tc.field); got != tc.want {
			t.Errorf("%s.%s.%s: %v, want %v", tc.schema, tc.table, tc.field, got, tc.want)
		}
	}
	if !p.Fields()["cpf"] || !p.Tables()["users"] || p.Tables()["public"] {
		t.Fatalf("fields %v tables %v", p.Fields(), p.Tables())
	}
	if p.With(nil) != p || !p.With([]Rule{{Table: "v", Field: "doc"}}).Match("", "V", "DOC") {
		t.Fatal("With")
	}
	if a, b := p.Fingerprint(), Compile([]model.Mask{{Object: "orders", Field: "card"}, {Object: "dbo.t", Field: "x"}, {Object: "public.users", Field: "cpf"}}).Fingerprint(); a != b {
		t.Fatalf("fingerprint depends on order: %q %q", a, b)
	}
	var nilPol *Policy
	if nilPol.Match("", "a", "b") || nilPol.Fields() != nil || nilPol.Rules() != nil {
		t.Fatal("nil policy")
	}
}

func usersPolicy() *Policy {
	return Compile([]model.Mask{{Object: "users", Field: "cpf"}})
}

func view(name, def string) Object {
	return Object{Name: name, Kind: KindView, Definition: def, Known: true}
}

func TestBuildCatalogOrigin(t *testing.T) {
	objs := []Object{
		view("v_users", "SELECT id, name, cpf AS doc FROM users"),
		view("v_v", "SELECT doc FROM v_users"),
		view("v_union", "SELECT name FROM users UNION ALL SELECT cpf FROM users"),
		view("v_other", "SELECT total FROM orders"),
		{Name: "v_secret", Kind: KindView},
		{Name: "f_doc", Kind: KindRoutine, Definition: "BEGIN RETURN (SELECT cpf FROM users LIMIT 1); END", Known: true},
		{Name: "syn", Kind: KindSynonym, Definition: "[dbo].[v_v]", Known: true},
	}
	c := BuildCatalog(model.SQLite, usersPolicy(), objs)
	for _, n := range []string{"users", "v_users", "v_v", "v_union", "v_secret", "f_doc", "syn"} {
		if !c.Marked[n] {
			t.Errorf("%s should be marked", n)
		}
	}
	if c.Marked["v_other"] || c.Marked["orders"] {
		t.Errorf("marked too much: %v", c.Marked)
	}
	for n, want := range map[string]bool{"v_union": true, "v_secret": true, "f_doc": true, "v_users": false, "v_v": false} {
		if c.Tainted[n] != want {
			t.Errorf("tainted[%s]=%v, want %v", n, c.Tainted[n], want)
		}
	}
	if len(c.Views) != 2 {
		t.Errorf("views to derive: %v", c.Views)
	}
	// SQL Server reports set operations right except INTERSECT/EXCEPT.
	ms := BuildCatalog(model.SQLServer, usersPolicy(), []Object{view("u", "SELECT name FROM users UNION ALL SELECT cpf FROM users"), view("i", "SELECT name FROM users INTERSECT SELECT cpf FROM users")})
	if ms.Tainted["u"] || !ms.Tainted["i"] {
		t.Errorf("sqlserver tainted: %v", ms.Tainted)
	}
}

func TestBuildCatalogStrict(t *testing.T) {
	objs := []Object{
		view("v_doc", "select `users`.`cpf` AS `doc` from `users`"),
		view("v_names", "select `users`.`name` AS `name` from `users`"),
		view("v_star_union", "select 1 AS a, 2 AS b union all select * from users"),
		view("v_over", "select name from v_doc"),
		{Name: "v_hidden", Kind: KindView},
	}
	c := BuildCatalog(model.MySQL, usersPolicy(), objs)
	for n, want := range map[string]bool{"v_doc": true, "v_names": false, "v_star_union": true, "v_over": true, "v_hidden": true} {
		if c.Tainted[n] != want {
			t.Errorf("tainted[%s]=%v, want %v", n, c.Tainted[n], want)
		}
	}
	if !c.Marked["v_names"] {
		t.Error("v_names reads users")
	}
	ch := BuildCatalog(model.ClickHouse, usersPolicy(), []Object{
		{Name: "mv", Kind: KindView, Known: true, Definition: "CREATE MATERIALIZED VIEW db.mv TO db.copy (`d` String) AS SELECT cpf AS d FROM db.users"},
		{Name: "dist", Kind: KindTable, Known: true, Definition: "CREATE TABLE db.dist (`cpf` String) ENGINE = Distributed('c', 'db', 'users')"},
		// Regression: Merge picks sources by regular expression.
		{Name: "m_users", Kind: KindTable, Known: true, Definition: "CREATE TABLE db.m_users (`id` UInt64, `cpf` String) ENGINE = Merge('db', '^u.ers$')"},
		{Name: "m_safe", Kind: KindTable, Known: true, Definition: "CREATE TABLE db.m_safe (`id` UInt64) ENGINE = Merge('db', '^u.ers$')"},
	})
	if !ch.Tainted["copy"] || !ch.Marked["dist"] || !ch.Marked["m_users"] || ch.Marked["m_safe"] {
		t.Errorf("clickhouse: tainted %v marked %v", ch.Tainted, ch.Marked)
	}
	if ch.Tainted["dist"] || ch.Tainted["m_users"] {
		t.Error("by-name proxies keep masking by name")
	}
	if check(t, ch, "SELECT tuple(*) FROM m_users") == "" {
		t.Error("tuple(*) over a Merge table must be refused")
	}
	if !ch.ColumnMasked("db", "users", "cpf") || ch.ColumnMasked("db", "users", "name") ||
		!ch.ColumnMasked("db", "dist", "cpf") || ch.ColumnMasked("db", "orders", "cpf") {
		t.Error("strict describe masks by name")
	}
}

func scanOf(t *testing.T, db model.DBType, q string) (guard.Analysis, *guard.Scan) {
	t.Helper()
	an, err := guard.AnalyzeSQL(db, q)
	if err != nil {
		t.Fatalf("%s %q: %v", db, q, err)
	}
	sc, err := guard.ScanSQL(db, q)
	if err != nil {
		t.Fatalf("%s %q: %v", db, q, err)
	}
	return an, sc
}

// check returns the refusal reason, or "".
func check(t *testing.T, c *Catalog, q string) string {
	t.Helper()
	an, sc := scanOf(t, c.DB, q)
	err := c.Check(an, c.Analyze(sc))
	if err == nil {
		return ""
	}
	var r *Refusal
	if !errors.As(err, &r) {
		t.Fatalf("%q: not a refusal: %v", q, err)
	}
	return r.Reason
}

func strictCatalog(db model.DBType) *Catalog {
	return BuildCatalog(db, usersPolicy(), []Object{
		view("v_doc", "SELECT cpf AS doc FROM users"),
		view("v_names", "SELECT id, name FROM users"),
	})
}

func TestCheckStrict(t *testing.T) {
	cases := []struct {
		db   model.DBType
		sql  string
		want string // substring of the refusal, "" = allowed
	}{
		{model.MySQL, "SELECT * FROM users", ""},
		{model.MySQL, "SELECT id, name FROM users WHERE id = ?", ""},
		{model.MySQL, "SELECT count(*) FROM users", ""},
		{model.MySQL, "SELECT * FROM v_names", ""},
		{model.MySQL, "TABLE users", ""},
		{model.MySQL, "SELECT cpf FROM users", "cpf is masked"},
		{model.MySQL, "SELECT name FROM users WHERE cpf LIKE '1%'", "cpf is masked"},
		{model.MySQL, "SELECT name FROM users ORDER BY `cpf`", "cpf is masked"},
		{model.MySQL, "SELECT name AS cpf FROM users", "cpf is masked"},
		{model.MySQL, "SELECT name FROM (SELECT cpf AS name FROM users) t", "cpf is masked"},
		{model.MySQL, "WITH c AS (SELECT cpf AS name FROM users) SELECT name FROM c", "cpf is masked"},
		{model.MySQL, "SELECT JSON_EXTRACT(JSON_OBJECT('k', name), '$.cpf') FROM users", "cpf is masked"},
		{model.MySQL, "SELECT name FROM users -- cpf", "cpf is masked"},
		{model.MySQL, "SELECT id--1, upper(cpf) FROM users", "cpf is masked"},
		{model.MySQL, "SELECT doc FROM v_doc", "v_doc derives from masked"},
		{model.MySQL, "SELECT d FROM (SELECT * FROM users) t(a, b, d)", "a * inside parentheses"},
		{model.MySQL, "WITH c(a, b, d) AS (SELECT * FROM users) SELECT d FROM c", "a * inside parentheses"},
		{model.MySQL, "SELECT 1, 2, 3 UNION ALL SELECT * FROM users", "UNION with *"},
		{model.MySQL, "SELECT 1, 2, 3 UNION TABLE users", "UNION with *"},
		{model.MySQL, "SELECT * FROM (TABLE users) t", "a * inside parentheses"},
		{model.MySQL, "SELECT * FROM v_names UNION SELECT 1, 2", "UNION with *"},
		{model.MySQL, "SELECT a * b FROM orders", ""},
		{model.MySQL, "SELECT * FROM column_statistics", "column_statistics is not available"},
		{model.Oracle, "SELECT JSON_OBJECT(*) FROM users", "a * inside parentheses"},
		{model.Oracle, "SELECT JSON_OBJECT(u.*) FROM users u", "a * inside parentheses"},
		{model.Oracle, "SELECT CURSOR(SELECT * FROM users) FROM dual", "a * inside parentheses"},
		{model.Oracle, `SELECT "CPF" FROM users`, "cpf is masked"},
		{model.Oracle, "SELECT * FROM users", ""},
		{model.Oracle, "SELECT name FROM users MINUS SELECT name FROM v_names", ""},
		{model.Oracle, "SELECT * FROM users MINUS SELECT * FROM users", "MINUS with *"},
		{model.Oracle, "SELECT DBMS_XMLGEN.GETXML('select 1 from dual') FROM dual", "dbms_xmlgen is not available"},
		{model.Oracle, "SELECT * FROM XMLTABLE('/a' PASSING x)", "xmltable() is not available"},
		{model.Oracle, "SELECT low_value FROM all_tab_columns", "all_tab_columns is not available"},
		{model.Oracle, "SELECT * FROM user_tab_histograms", "user_tab_histograms is not available"},
		{model.Oracle, "SELECT XMLQUERY('ora:view(\"USERS\")' RETURNING CONTENT) FROM dual", "xmlquery() is not available"},
		{model.ClickHouse, "SELECT tuple(*) FROM users", "a * inside parentheses"},
		{model.ClickHouse, "SELECT toJSONString(tuple(*)) FROM users", "a * inside parentheses"},
		{model.ClickHouse, "SELECT formatRow('JSONEachRow', *) FROM users", "a * inside parentheses"},
		{model.ClickHouse, "SELECT COLUMNS('c.f') FROM users", "COLUMNS(...)"},
		{model.ClickHouse, "SELECT * APPLY toString FROM users", "* APPLY"},
		{model.ClickHouse, "SELECT * EXCEPT (name) FROM users", ""},
		{model.ClickHouse, "SELECT * EXCEPT (cpf, email) FROM users", ""},
		{model.ClickHouse, "SELECT * EXCEPT (cpf), cpf FROM users", "cpf is masked"},
		{model.ClickHouse, "SELECT * EXCEPT (cpf /* cpf */) FROM users", "cpf is masked"},
		{model.ClickHouse, "SELECT * REPLACE (upper(name) AS name) FROM users", "* REPLACE"},
		{model.ClickHouse, "SELECT * FROM `.inner_id.5f3a`", ".inner_id.5f3a is the storage table"},
		{model.MySQL, "SELECT lead_id FROM users NATURAL JOIN leads", "NATURAL JOIN"},
		{model.MySQL, "SELECT lead_id FROM orders NATURAL JOIN leads", ""},
		{model.ClickHouse, "SELECT * REPLACE (lower(name) AS name) FROM users", "* REPLACE"},
		{model.ClickHouse, "SELECT [*] FROM users", "a * inside parentheses"},
		{model.ClickHouse, "SELECT * FROM remote('h', db, users)", "remote() is not available"},
		{model.ClickHouse, "SELECT * FROM s3Cluster('c', 'u')", "s3cluster() is not available"},
		{model.ClickHouse, "SELECT * FROM merge(db, '^us')", "merge() is not available"},
		{model.ClickHouse, "SELECT * FROM mergeTreeIndex(db, users)", "mergetreeindex() is not available"},
		{model.ClickHouse, "SELECT dictGet('users', concat('c', 'pf'), 1)", "dictget() reads users"},
		{model.ClickHouse, "SELECT dictGet('countries', 'name', 1)", ""},
		{model.ClickHouse, "SELECT dictGet('db.users', 'name', 1)", "dictget() reads users"},
		// Regression: a computed name could be any dictionary.
		{model.ClickHouse, "SELECT dictGet(concat('d_u', 'sers'), concat('c', 'pf'), toUInt64(1))", "plain name"},
		{model.ClickHouse, "SELECT dictGetOrDefault(name, 'x', 1, '') FROM countries", ""},
		{model.ClickHouse, "SELECT joinGet(if(1, 'users', 'x'), 'name', 1)", "plain name"},
		{model.ClickHouse, "SELECT tuple(*) FROM orders", ""},
		{model.ClickHouse, "SELECT count() FROM users", ""},
	}
	for _, tc := range cases {
		got := check(t, strictCatalog(tc.db), tc.sql)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s %q: got %q, want %q", tc.db, tc.sql, got, tc.want)
		}
	}
}

func TestCheckOriginAndWrites(t *testing.T) {
	cases := []struct {
		db   model.DBType
		sql  string
		want string
	}{
		// Reads on origin engines are decided per column, not refused.
		{model.Postgres, "SELECT cpf FROM users", ""},
		{model.Postgres, "SELECT row_to_json(u) FROM users u", ""},
		{model.Postgres, "SELECT * FROM pg_stats WHERE tablename = 'users'", "pg_stats is not available"},
		{model.Postgres, "SELECT query_to_xml('select cpf from users', true, true, '')", "query_to_xml() is not available"},
		{model.Postgres, "SELECT * FROM ts_stat('SELECT to_tsvector(name) FROM users')", "ts_stat() is not available"},
		{model.Postgres, "SELECT * FROM dblink('x', 'select 1') AS t(a int)", "dblink() is not available"},
		{model.Postgres, `SELECT * FROM "crosstab"('select 1')`, "crosstab() is not available"},
		{model.SQLServer, "SELECT * FROM sys.dm_db_stats_histogram(1, 1)", "dm_db_stats_histogram is not available"},
		{model.SQLite, "SELECT * FROM sqlite_stat4", "sqlite_stat4 is not available"},
		// Regression: code whose reads are not in the command, refused whatever it names.
		{model.SQLServer, "EXEC('SELECT cp' + 'f FROM us' + 'ers')", "EXEC is not available"},
		{model.SQLServer, "EXECUTE sp_executesql N'SELECT 1'", "EXECUTE is not available"},
		{model.SQLServer, "INSERT INTO orders (note) EXEC('SELECT 1')", "exec is not available"},
		{model.SQLServer, "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", "openrowset() is not available"},
		{model.Postgres, "EXECUTE stmt", "EXECUTE is not available"},
		{model.Postgres, "PREPARE p AS SELECT * FROM users", "PREPARE is not available"},
		{model.Postgres, "FETCH ALL FROM c", "FETCH is not available"},
		{model.Postgres, "DECLARE c CURSOR WITH HOLD FOR SELECT * FROM users", "DECLARE is not available"},
		{model.Postgres, "CALL p(NULL)", "CALL is not available"},
		{model.Postgres, "DO $$ BEGIN EXECUTE 'SELECT 1'; END $$", "DO is not available"},
		{model.Postgres, "COPY (SELECT name FROM orders) TO STDOUT", "COPY is not available"},
		{model.MySQL, "CALL p()", "CALL is not available"},
		{model.MySQL, "EXECUTE s", "EXECUTE is not available"},
		{model.Oracle, "CALL p()", "CALL is not available"},
		// Regression: a file round trip (write unmasked, read back).
		{model.MySQL, "SELECT * FROM users INTO OUTFILE '/tmp/u'", "INTO OUTFILE is not available"},
		{model.MySQL, "SELECT name FROM users INTO DUMPFILE '/tmp/u'", "INTO DUMPFILE is not available"},
		{model.MySQL, "SELECT LOAD_FILE('/tmp/u')", "load_file() is not available"},
		{model.MySQL, "LOAD DATA INFILE '/tmp/u' INTO TABLE orders", "LOAD is not available"},
		{model.SQLServer, "BULK INSERT orders FROM '/tmp/u'", "BULK is not available"},
		{model.Postgres, "SELECT pg_read_file('/tmp/u')", "pg_read_file() is not available"},
		// Regression: objects of another database are not in the catalog.
		{model.SQLServer, "SELECT doc FROM qa2.dbo.v_x", "reaches outside"},
		{model.SQLServer, "INSERT INTO orders (id, note) SELECT id, doc FROM qa2.dbo.v_x", "reaches outside"},
		{model.Oracle, "SELECT * FROM v_x@remote", "reaches outside"},
		// Regression: session state outlives the call on a pooled connection
		// and can change how the server reads later statements.
		{model.MySQL, "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'", "SET is not available"},
		{model.Postgres, "SET standard_conforming_strings = off", "SET is not available"},
		{model.Postgres, "SELECT set_config('standard_conforming_strings', 'off', false)", "set_config() is not available"},
		{model.SQLServer, "SET QUOTED_IDENTIFIER OFF", "SET is not available"},
		{model.Oracle, "ALTER SESSION SET CURRENT_SCHEMA = other", "ALTER SESSION is not available"},
		{model.ClickHouse, "SET dialect = 'prql'", "SET is not available"},
		{model.MySQL, "USE other", "USE is not available"},
		{model.Postgres, "ALTER DATABASE app SET standard_conforming_strings = off", "ALTER DATABASE ... SET"},
		{model.Postgres, "ALTER ROLE app RESET ALL", "ALTER ROLE ... SET"},
		{model.Postgres, "ALTER SYSTEM SET standard_conforming_strings = off", "ALTER SYSTEM ... SET"},
		{model.SQLServer, "ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = 1", "ALTER DATABASE ... SET"},
		{model.MySQL, "SET PERSIST sql_mode = 'ANSI_QUOTES'", "SET is not available"},
		{model.ClickHouse, "ALTER USER app SETTINGS dialect = 'prql'", "ALTER USER ... SET"},
		{model.ClickHouse, "CREATE SETTINGS PROFILE p SETTINGS dialect = 'prql' TO app", "CREATE SETTINGS ... SET"},
		{model.Postgres, "UPDATE orders SET note = 'x'", ""},
		// Regression: other sessions' statements, with the values they wrote.
		{model.Postgres, "SELECT query FROM pg_stat_activity", "pg_stat_activity is not available"},
		{model.SQLServer, "SELECT t.text FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t", "is not available"},
		{model.MySQL, "SELECT SQL_TEXT FROM performance_schema.events_statements_history", "events_statements_history is not available"},
		{model.MySQL, "SHOW ENGINE INNODB STATUS", "is not available"},
		{model.ClickHouse, "SELECT query FROM system.query_log", "system.query_log is not available"},
		{model.ClickHouse, "SELECT errors FROM orders", ""},
		{model.Oracle, "SELECT sql_fulltext FROM v$sql", "v$sql is not available"},
		// Regression: a positional INSERT writes a chosen value into cpf, whose
		// token read back would be that of a stored value.
		{model.Postgres, "INSERT INTO users VALUES (9, 'x', '1990-01-01')", "without a column list"},
		{model.MySQL, "INSERT INTO users SELECT * FROM staging", "without a column list"},
		{model.Postgres, "INSERT INTO users (id, name) VALUES (9, 'x')", ""},
		{model.Postgres, "INSERT INTO orders VALUES (9, 1, 'x')", ""},
		// Regression: a routine created now could assemble SQL from fragments later.
		{model.Postgres, "CREATE FUNCTION f() RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN 1; END $$", "CREATE/ALTER FUNCTION"},
		{model.Postgres, "CREATE OR REPLACE TRIGGER t AFTER INSERT ON orders FOR EACH ROW EXECUTE FUNCTION f()", "CREATE/ALTER TRIGGER"},
		{model.Postgres, "CREATE RULE r AS ON INSERT TO orders DO ALSO NOTIFY x", "CREATE/ALTER RULE"},
		{model.MySQL, "CREATE DEFINER = CURRENT_USER PROCEDURE p() SELECT 1", "CREATE/ALTER PROCEDURE"},
		{model.SQLServer, "CREATE OR ALTER PROC p AS SELECT 1", "CREATE/ALTER PROC"},
		{model.ClickHouse, "CREATE FUNCTION f AS (x) -> x + 1", "CREATE/ALTER FUNCTION"},
		{model.Postgres, "CREATE TABLE t3 (id int, function text, type text)", ""},
		// Writes.
		{model.Postgres, "UPDATE users SET name = 'x' WHERE id = 1", ""},
		{model.SQLServer, "UPDATE users SET name = 'x' WHERE cpf = '1'", "cannot name masked columns (cpf"},
		// PostgreSQL leaves mentions of a policy table's masked columns to the
		// plan, which names relations with their schema (see PlanDecidesMentions).
		{model.Postgres, `UPDATE users SET name = U&"\0063pf"`, ""},
		{model.SQLServer, "INSERT INTO users (id, name, cpf) VALUES (1, 'a', 'b')", "cannot name masked columns"},
		{model.Postgres, "INSERT INTO log SELECT * FROM users", "with *"},
		{model.Postgres, "UPDATE orders SET note = (SELECT u.* FROM users u LIMIT 1)::text", "with *"},
		{model.Postgres, "DELETE FROM users WHERE id = 1 RETURNING *", "with *"},
		{model.Postgres, "UPDATE orders o SET note = s.c FROM users s(a, b, c) WHERE s.a = o.user_id", "alias column list"},
		// DDL may create a table or view from unmasked columns; it may not act
		// on a marked object (renaming it would drop its protection).
		{model.Postgres, "CREATE TABLE copy AS SELECT name FROM users", ""},
		{model.Postgres, "CREATE VIEW x AS SELECT name FROM v_names", ""},
		{model.SQLServer, "SELECT id, name INTO #tmp FROM users", ""},
		{model.Postgres, "CREATE TABLE copy AS SELECT * FROM users", "with *"},
		{model.Postgres, "ALTER TABLE users RENAME COLUMN name TO n", "DDL on users"},
		{model.Postgres, "ALTER TABLE users RENAME TO people", "DDL on users"},
		{model.Postgres, "CREATE INDEX i ON users (name)", "DDL on users"},
		{model.Postgres, "DROP VIEW v_names", "DDL on v_names"},
		{model.MySQL, "SHOW CREATE TABLE users", ""},
		{model.Postgres, "CREATE TABLE t2 (a int)", ""},
		{model.Postgres, "DELETE FROM orders WHERE id = 1", ""},
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 name FROM users FOR JSON PATH)", "FOR JSON/XML"},
		{model.SQLServer, "DELETE FROM users OUTPUT deleted.* WHERE id = 1", "with *"},
		{model.MySQL, "INSERT INTO t TABLE users", "with *"},
		{model.MySQL, "INSERT INTO t (a) SELECT name FROM users", ""},
		{model.ClickHouse, "INSERT INTO t SELECT COLUMNS('c.f') FROM users", "COLUMNS(...)"},
	}
	for _, tc := range cases {
		got := check(t, strictCatalog(tc.db), tc.sql)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s %q: got %q, want %q", tc.db, tc.sql, got, tc.want)
		}
	}
}

func origins(names ...string) []Origin {
	out := make([]Origin, len(names))
	for i, n := range names {
		out[i] = Origin{Name: n}
	}
	return out
}

func TestDecide(t *testing.T) {
	c := BuildCatalog(model.Postgres, usersPolicy(), []Object{view("v_users", "SELECT cpf AS doc FROM users"), {Name: "v_secret", Kind: KindView}})
	c = c.WithDerived([]Rule{{Table: "v_users", Field: "doc"}})
	decide := func(q string, os []Origin) Decision {
		_, sc := scanOf(t, c.DB, q)
		return c.Decide(c.Analyze(sc), os)
	}
	d := decide("SELECT id, cpf AS x, u FROM users u", []Origin{
		{Name: "id", Table: "users", Column: "id", Known: true},
		{Name: "x", Table: "users", Column: "cpf", Known: true},
		{Name: "u", Table: "users", Known: true, WholeRow: true},
	})
	if d.Masked[0] || !d.Masked[1] || !d.Masked[2] || len(d.Explain) != 0 {
		t.Fatalf("origins: %+v", d)
	}
	d = decide("SELECT doc FROM v_users", []Origin{{Name: "doc", Table: "v_users", Column: "doc", Known: true}})
	if !d.Masked[0] {
		t.Fatal("a view origin carrying a masked column")
	}
	d = decide("SELECT x FROM v_secret", []Origin{{Name: "x", Table: "v_secret", Column: "x", Known: true}})
	if !d.Masked[0] {
		t.Fatal("an unreadable view")
	}
	d = decide("SELECT upper(name), count(*) FROM users", origins("upper", "count"))
	if d.Masked[0] || d.Masked[1] || len(d.Explain) != 2 {
		t.Fatalf("no origin, no mention: the plan decides: %+v", d)
	}
	// PostgreSQL: a mention leaves the decision to the plan; the other
	// origin engines mask every column without origin.
	d = decide("SELECT upper(name), count(*) FROM users WHERE cpf = $1", origins("upper", "count"))
	if d.Masked[0] || d.Masked[1] || len(d.Explain) != 2 {
		t.Fatalf("postgres mention: the plan decides: %+v", d)
	}
	d = decide("SELECT 1 AS cpf, upper(doc) FROM v_users", origins("cpf", "upper"))
	if !d.Masked[0] || d.Masked[1] || len(d.Explain) != 1 {
		t.Fatalf("name masks; the derived mention goes to the plan: %+v", d)
	}
	d = decide("SELECT json_agg(t) FROM (SELECT * FROM users) t", origins("json_agg"))
	if !d.Masked[0] {
		t.Fatalf("a nested star over a marked table: %+v", d)
	}
	d = decide("SELECT upper(name) FROM orders", origins("upper"))
	if d.Masked[0] || len(d.Explain) != 0 {
		t.Fatalf("nothing marked: %+v", d)
	}
	if got := MaskedNames([]string{"a", "b"}, []bool{false, true}); len(got) != 1 || got[0] != "b" {
		t.Fatal(got)
	}
}

func TestDecideSQLite(t *testing.T) {
	lite := BuildCatalog(model.SQLite, usersPolicy(), nil)
	_, sc := scanOf(t, model.SQLite, "SELECT upper(name), count(*) FROM users WHERE cpf = ?")
	if d := lite.Decide(lite.Analyze(sc), origins("upper", "count")); !d.Masked[0] || !d.Masked[1] {
		t.Fatalf("sqlite mention masks every column without origin: %+v", d)
	}
	// A compound statement's origins are not trusted.
	_, sc = scanOf(t, model.SQLite, "SELECT name FROM users UNION SELECT name FROM users WHERE cpf > ''")
	if d := lite.Decide(lite.Analyze(sc), []Origin{{Name: "name", Table: "users", Column: "name", Known: true}}); !d.Masked[0] {
		t.Fatalf("sqlite compound: %+v", d)
	}
}

func TestByName(t *testing.T) {
	sc2 := strictCatalog(model.MySQL)
	_, sc := scanOf(t, model.MySQL, "SELECT * FROM users")
	if got := ByName(sc2.Analyze(sc), []string{"CPF", "name"}); got[0] != FromColumn || got[1] != Clear {
		t.Fatal(got)
	}
	// Regression: orders.cpf is not protected because users.cpf is.
	_, sc = scanOf(t, model.MySQL, "SELECT * FROM orders")
	if got := ByName(sc2.Analyze(sc), []string{"cpf"}); got[0] != Clear {
		t.Fatal(got)
	}
	// Regression: next to orders, a column named cpf may hold orders.cpf,
	// which anyone may write: no pseudonym of a stored value for it.
	sc2.WithHolders(map[string][]string{"cpf": {"users", "orders"}})
	for q, want := range map[string]Family{
		"SELECT * FROM orders, users":                   Derived,
		"SELECT * FROM users":                           FromColumn,
		"SELECT * FROM users u JOIN users v USING (id)": FromColumn,
	} {
		_, sc = scanOf(t, model.MySQL, q)
		if got := ByName(sc2.Analyze(sc), []string{"cpf"}); got[0] != want {
			t.Errorf("%s: %v, want %v", q, got, want)
		}
	}
	sc2.WithHolders(nil)
	_, sc = scanOf(t, model.MySQL, "SELECT * FROM users")
	if got := ByName(sc2.Analyze(sc), []string{"cpf", "x.cpf"}); got[0] != Derived || got[1] != Derived {
		t.Errorf("holders unknown, or a qualified name: %v", got)
	}
}

func TestPolicyUnqualified(t *testing.T) {
	p := Compile([]model.Mask{{Object: "public.users", Field: "cpf"}, {Object: "app.orders", Field: "card"}})
	u := p.Unqualified(func(r Rule) bool { return r.Table == "users" })
	if !u.Match("dbo", "users", "cpf") || u.Match("dbo", "orders", "card") || !u.Match("app", "orders", "card") {
		t.Errorf("unqualified: %v", u.Rules())
	}
	if all := p.Unqualified(nil); !all.Match("x", "orders", "card") {
		t.Errorf("all: %v", all.Rules())
	}
	if p.Unqualified(func(Rule) bool { return false }) != p {
		t.Error("nothing to drop keeps the policy")
	}
}

func TestGeneratedRules(t *testing.T) {
	pol := Compile([]model.Mask{{Object: "public.users", Field: "cpf"}})
	gens := []Generated{
		{Schema: "public", Table: "users", Column: "digits", Expr: "replace(cpf, '.', '')", Known: true},
		{Schema: "public", Table: "users", Column: "last4", Expr: "right(digits, 4)", Known: true},
		{Schema: "public", Table: "users", Column: "up", Expr: "upper(name)", Known: true},
		{Schema: "public", Table: "users", Column: "v", Known: false},
		{Schema: "public", Table: "orders", Column: "d", Expr: "replace(cpf, '.', '')", Known: true},
		{Schema: "other", Table: "users", Column: "x", Expr: "cpf", Known: true},
	}
	got := map[string]bool{}
	for _, r := range GeneratedRules(model.Postgres, pol, gens) {
		got[r.Table+"."+r.Field] = true
	}
	want := map[string]bool{"users.digits": true, "users.last4": true, "users.v": true}
	if len(got) != len(want) {
		t.Fatalf("rules %v, want %v", got, want)
	}
	for k := range want {
		if !got[k] {
			t.Errorf("missing %s in %v", k, got)
		}
	}
}

// Regression: a view or synonym that reads another database cannot be seen
// through, whatever it names.
func TestCatalogRemoteObjects(t *testing.T) {
	c := BuildCatalog(model.SQLServer, usersPolicy(), []Object{
		view("v_far", "CREATE VIEW v_far AS SELECT doc FROM qa2.dbo.v_x"),
		{Name: "s_far", Kind: KindSynonym, Known: true, Definition: "[qa2].[dbo].[v_x]"},
		{Name: "s_near", Kind: KindSynonym, Known: true, Definition: "[dbo].[orders]"},
	})
	if !c.Tainted["v_far"] || !c.Tainted["s_far"] || c.Marked["s_near"] {
		t.Errorf("marked %v tainted %v", c.Marked, c.Tainted)
	}
	o := BuildCatalog(model.Oracle, usersPolicy(), []Object{{Name: "s_link", Kind: KindSynonym, Known: true, Definition: "APP.ORDERS@REMOTE"}})
	if !o.Tainted["s_link"] {
		t.Errorf("db link synonym: %v", o.Tainted)
	}
}

// Regression: a column computed from a masked one (a generated column, a
// view expression) holds no stored value: Derived, never a pseudonym.
func TestComputedColumnsAreDerived(t *testing.T) {
	gen := []Rule{{Table: "users", Field: "cpf_digits"}}
	c := BuildCatalog(model.Postgres, usersPolicy().With(gen), nil).WithComputed(gen)
	_, sc := scanOf(t, model.Postgres, "SELECT cpf, cpf_digits FROM users")
	d := c.Decide(c.Analyze(sc), []Origin{
		{Known: true, Table: "users", Column: "cpf"}, {Known: true, Table: "users", Column: "cpf_digits"}})
	if f := d.Families(); f[0] != FromColumn || f[1] != Derived {
		t.Errorf("origin engine: %v", f)
	}
	s := BuildCatalog(model.MySQL, usersPolicy().With(gen), nil).WithComputed(gen)
	_, sc = scanOf(t, model.MySQL, "SELECT * FROM users")
	if got := ByName(s.Analyze(sc), []string{"cpf", "cpf_digits"}); got[0] != FromColumn || got[1] != Derived {
		t.Errorf("strict engine: %v", got)
	}
}

// PostgreSQL leaves a mention of a policy table's masked column to the plan
// (schema-qualified); a mention through a view is decided by name.
func TestPlanDecidesMentions(t *testing.T) {
	pol := Compile([]model.Mask{{Object: "crm.contacts", Field: "tax_id"}, {Object: "users", Field: "cpf"}})
	c := BuildCatalog(model.Postgres, pol, []Object{view("v_users", "SELECT cpf AS doc FROM users")}).
		WithDerived([]Rule{{Table: "v_users", Field: "doc"}})
	for q, want := range map[string]bool{
		"UPDATE orders SET note = (SELECT tax_id FROM public.contacts LIMIT 1)": true,
		"UPDATE orders SET note = (SELECT doc FROM v_users LIMIT 1)":            false,
		"UPDATE orders SET note = 'x'":                                          false,
	} {
		_, sc := scanOf(t, model.Postgres, q)
		if got := c.PlanDecidesMentions(c.Analyze(sc)); got != want {
			t.Errorf("%s: %v, want %v", q, got, want)
		}
	}
	if !c.PlanDecidesMentions(c.Analyze(mustScanOf(t, "UPDATE orders SET note = (SELECT cpf FROM users LIMIT 1)"))) {
		t.Error("a policy table's column")
	}
	if got := c.relFields("public", "contacts"); len(got) != 0 {
		t.Errorf("public.contacts is not crm.contacts: %v", got)
	}
	if got := c.relFields("crm", "contacts"); !got["tax_id"] {
		t.Errorf("crm.contacts: %v", got)
	}
}

func mustScanOf(t *testing.T, q string) *guard.Scan {
	t.Helper()
	_, sc := scanOf(t, model.Postgres, q)
	return sc
}

// A write that calls a routine reading masked data is refused on every
// engine, PostgreSQL included (its planner may fold the call into a
// constant), and a read that calls it masks what has no origin.
func TestRoutineCallsEveryEngine(t *testing.T) {
	objs := []Object{{Name: "f_imm", Kind: KindRoutine, Definition: "SELECT cpf FROM users WHERE id = $1", Known: true}}
	for _, db := range []model.DBType{model.Postgres, model.SQLServer, model.SQLite, model.MySQL} {
		c := BuildCatalog(db, usersPolicy(), objs)
		an, sc := scanOf(t, db, "UPDATE orders SET note = f_imm(1) WHERE id = 1")
		err := c.Check(an, c.Analyze(sc))
		if err == nil || !strings.Contains(err.Error(), "could store it where it is no longer masked") {
			t.Errorf("%s: %v", db, err)
		}
		_, sc = scanOf(t, db, "SELECT upper(f_imm(1)) AS x")
		if d := c.Decide(c.Analyze(sc), []Origin{{Name: "x"}}); !d.Masked[0] {
			t.Errorf("%s: read of f_imm not masked", db)
		}
	}
}
