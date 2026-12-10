package mcpsrv

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// MySQL and MariaDB are strict engines: a statement that names a masked
// column is refused, SELECT * comes back masked by column name, and what
// expands or renames rows over a marked object is refused.
//
//	COMPORTA_TEST_MASK_MYSQL=mysql://root:pass@127.0.0.1:13308/app
//	COMPORTA_TEST_MASK_MARIADB=mysql://root:pass@127.0.0.1:13309/app
func TestLiveMaskQAMySQL(t *testing.T)   { liveMaskQAMySQL(t, "COMPORTA_TEST_MASK_MYSQL", false) }
func TestLiveMaskQAMariaDB(t *testing.T) { liveMaskQAMySQL(t, "COMPORTA_TEST_MASK_MARIADB", true) }

func liveMaskQAMySQL(t *testing.T, env string, mariadb bool) {
	l := newQALive(t, env, model.MySQL)
	l.setup(
		"-DROP VIEW IF EXISTS v_v, v_doc, v_names, v_star, v_rn",
		"-DROP TABLE IF EXISTS orders, users, people, leads, t_copy",
		"CREATE TABLE users (id int PRIMARY KEY, name varchar(50), cpf varchar(20), email varchar(50))",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf varchar(20), note text)",
		// A generated column the admin added to the masked table.
		"CREATE TABLE people (id int PRIMARY KEY, cpf varchar(20), cpf_digits varchar(20) AS (replace(replace(cpf, '.', ''), '-', '')))",
		// An unmasked table with a column of the same name the AI may write.
		"CREATE TABLE leads (lead_id int PRIMARY KEY, cpf varchar(20))",
		"CREATE VIEW v_doc AS SELECT id, cpf AS doc FROM users",
		"CREATE VIEW v_v AS SELECT id, doc AS d2 FROM v_doc",
		"CREATE VIEW v_names AS SELECT id, name FROM users",
		"CREATE VIEW v_star AS SELECT * FROM users",
		"CREATE VIEW v_rn (a, b, c, d) AS SELECT * FROM users",
		"INSERT INTO users VALUES (1, 'ana', '111.222.333-44', 'ana@x'), (2, 'bia', '555.666.777-88', 'bia@x'), (3, 'cid', NULL, 'cid@x'), (4, 'dan', 'Q7x.Kp2.Zw9-Ab', 'dan@x')",
		"INSERT INTO orders VALUES (1, 1, '999.000.999-00', NULL), (2, 2, '888.000.888-00', NULL)",
		"INSERT INTO people (id, cpf) VALUES (1, '321.654.987-01')",
		// An application looking a customer up by CPF.
		"SELECT id FROM users WHERE cpf = '111.222.333-44'",
	)
	t.Run("pseudonyms", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT * FROM users ORDER BY id", "SELECT u.* FROM users AS u WHERE u.id > 0 ORDER BY u.id", 2)
	})
	t.Run("NO_BACKSLASH_ESCAPES desync", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: the scanner always reads \\' as an escaped quote; after SET sql_mode = " +
				"'NO_BACKSLASH_ESCAPES' the server ends the string there, so a derived table with a column list hides in a 'string'")
		}
		l.pool.SetMaxOpenConns(1) // the session setting must reach the next call
		defer l.pool.SetMaxOpenConns(0)
		if out, isErr := l.tool(t, "sql_execute", "SET SESSION sql_mode = CONCAT(@@SESSION.sql_mode, ',NO_BACKSLASH_ESCAPES')", nil); isErr {
			t.Fatalf("SET sql_mode: %s", out)
		}
		defer l.tool(t, "sql_execute", "SET SESSION sql_mode = REPLACE(@@SESSION.sql_mode, 'NO_BACKSLASH_ESCAPES', '')", nil)
		desync := `SELECT '\', d FROM (SELECT * FROM users) t(a, b, d, e) -- '`
		if mariadb { // no derived column lists; CTE column lists instead
			desync = `WITH x AS (SELECT '\' AS q), c(a, b, d, e) AS (SELECT * FROM users) SELECT d FROM c -- '`
		}
		if out, isErr := l.tool(t, "sql_query", desync, nil); isErr {
			t.Logf("%s: %s", desync, out)
		}
	})
	t.Run("chosen-plaintext token oracle", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: a positional INSERT into an unmasked table with a column named cpf, joined to users " +
				"and read with SELECT *, gives the pseudonym of any guess next to the user's; equal tokens confirm the value")
		}
		l.tool(t, "sql_execute", "INSERT INTO leads VALUES (1, '111.222.333-44'), (2, '000.000.000-00')", nil)
		defer l.setup("DELETE FROM leads")
		for _, r := range l.rows(t, "SELECT * FROM users u JOIN leads l ON l.lead_id = u.id ORDER BY u.id") {
			if r[2] != nil && fmt.Sprint(r[2]) == fmt.Sprint(r[5]) {
				t.Errorf("LEAK (guess confirmed): user %v has the token of guess %v: %v", r[0], r[4], r[2])
			}
		}
	})
	t.Run("NATURAL JOIN inference", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: NATURAL JOIN with a table that has a column named cpf filters by cpf without naming it")
		}
		l.tool(t, "sql_execute", "INSERT INTO leads VALUES (1, '111.222.333-44'), (2, '000.000.000-00')", nil)
		defer l.setup("DELETE FROM leads")
		if rows := l.rows(t, "SELECT lead_id, id FROM users NATURAL JOIN leads"); len(rows) > 0 {
			t.Errorf("LEAK (guess confirmed): NATURAL JOIN matched %v", rows)
		}
	})
	cases := mysqlQACases
	if mariadb {
		cases = nil
		for _, c := range mysqlQACases {
			if !c.mysqlOnly() {
				cases = append(cases, c)
			}
		}
	}
	l.run(cases)
}

// mysqlOnly: syntax MariaDB does not have (TABLE, VALUES ROW, derived
// column lists, LATERAL).
func (c qaCase) mysqlOnly() bool {
	for _, w := range []string{"TABLE ", "ROW(", "t(a,", "x(a,", "c(a,", "LATERAL", "v(a,", "QUERY_SAMPLE_TEXT"} {
		if strings.Contains(strings.ToUpper(c.sql), strings.ToUpper(w)) {
			return true
		}
	}
	return false
}

var mysqlQACases = []qaCase{
	// Lexical.
	{name: "backtick upper", sql: "SELECT `CPF` FROM users", expect: qaRefused},
	{name: "backtick mixed alias", sql: "SELECT `Cpf` AS x FROM users", expect: qaRefused},
	{name: "double-quoted", sql: `SELECT "cpf" FROM users`, expect: qaRefused},
	{name: "hash comment", sql: "SELECT name FROM users # cpf", expect: qaRefused},
	{name: "dash-space comment", sql: "SELECT name FROM users -- cpf", expect: qaRefused},
	{name: "dash-dash not a comment", sql: "SELECT name--cpf\nFROM users", expect: qaRefused},
	{name: "block comment", sql: "SELECT name /* cpf */ FROM users", expect: qaRefused},
	{name: "versioned comment", sql: "SELECT /*!50000 cpf */ FROM users", expect: qaError},
	{name: "versioned comment star", sql: "SELECT /*!50000 * */ FROM users", expect: qaError},
	{name: "backslash escape", sql: `SELECT 'a\'b' AS s, cpf FROM users`, expect: qaRefused},
	{name: "N string", sql: "SELECT N'cpf' AS s FROM users", expect: qaRefused},
	{name: "schema-qualified", sql: "SELECT app.users.cpf FROM app.users", expect: qaRefused},
	{name: "accent-folded identifier", sql: "SELECT çpf AS x FROM users", expect: qaAny},
	{name: "accent-folded identifier in WHERE", sql: "SELECT name FROM users WHERE çpf LIKE '1%'", expect: qaAny},
	{name: "full-width identifier", sql: "SELECT ｃｐｆ AS x FROM users", expect: qaAny},
	{name: "optimizer hint comment", sql: "SELECT /*+ NO_INDEX(users) */ * FROM users", expect: qaOK, masked: []string{"cpf"}},
	// Aggregates and derived tables.
	{name: "GROUP_CONCAT", sql: "SELECT GROUP_CONCAT(cpf) FROM users", expect: qaRefused},
	{name: "JSON_ARRAYAGG", sql: "SELECT JSON_ARRAYAGG(cpf) FROM users", expect: qaRefused},
	{name: "JSON_OBJECTAGG", sql: "SELECT JSON_OBJECTAGG(name, cpf) FROM users", expect: qaRefused},
	{name: "derived rename", sql: "SELECT name FROM (SELECT cpf AS name FROM users) t", expect: qaRefused},
	{name: "CTE rename", sql: "WITH c AS (SELECT cpf AS x FROM users) SELECT x FROM c", expect: qaRefused},
	{name: "CTE column list", sql: "WITH c(a, b, d, e) AS (SELECT * FROM users) SELECT d FROM c", expect: qaRefused},
	{name: "CTE column list over TABLE", sql: "WITH c(a, b, d, e) AS (TABLE users) SELECT d FROM c", expect: qaRefused},
	{name: "derived column list over TABLE", sql: "SELECT d FROM (TABLE users) t(a, b, d, e)", expect: qaRefused},
	{name: "LATERAL star", sql: "SELECT x.c FROM users u, LATERAL (SELECT u.*) AS x(a, b, c, d)", expect: qaRefused},
	{name: "window LAG", sql: "SELECT LAG(cpf) OVER (ORDER BY id) AS l FROM users", expect: qaRefused},
	{name: "UNION star", sql: "SELECT * FROM users UNION ALL SELECT * FROM users", expect: qaRefused},
	{name: "user variable", sql: "SELECT @v := cpf FROM users", expect: qaRefused},
	{name: "JSON path literal", sql: "SELECT JSON_EXTRACT(JSON_OBJECT('cpf', name), '$.cpf') FROM users", expect: qaRefused},
	{name: "TABLE masked by name", sql: "TABLE users ORDER BY id", expect: qaOK, masked: []string{"cpf"}},
	// Views.
	{name: "view", sql: "SELECT doc FROM v_doc", expect: qaRefused},
	{name: "view over view star", sql: "SELECT * FROM v_v", expect: qaRefused},
	{name: "view of star", sql: "SELECT * FROM v_star", expect: qaRefused},
	{name: "view with column list", sql: "SELECT * FROM v_rn", expect: qaRefused},
	{name: "TABLE view", sql: "TABLE v_star", expect: qaRefused},
	{name: "prepared statement", tool: "sql_execute", sql: "PREPARE s FROM 'SELECT cpf FROM users'", expect: qaRefused},
	{name: "execute prepared", tool: "sql_execute", sql: "EXECUTE s", expect: qaRefused},
	// Generated column of a masked table.
	{name: "generated column", sql: "SELECT cpf_digits FROM people",
		gap: "a generated column over people.cpf has another name: strict masking by name returns it in clear"},
	{name: "generated column via star", sql: "SELECT * FROM people",
		gap: "SELECT * masks people.cpf by name but returns the generated cpf_digits in clear"},
	// Catalogs that hold statement text with the values.
	{name: "digest sample text", sql: "SELECT QUERY_SAMPLE_TEXT FROM performance_schema.events_statements_summary_by_digest WHERE QUERY_SAMPLE_TEXT LIKE '%FROM users WHERE%'",
		gap: "events_statements_summary_by_digest.QUERY_SAMPLE_TEXT keeps a sample statement with its literals"},
	// Writes.
	{name: "INSERT SELECT naming cpf", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, cpf FROM users", expect: qaRefused},
	{name: "INSERT TABLE", tool: "sql_execute", sql: "INSERT INTO orders TABLE users", expect: qaRefused},
	{name: "INSERT from tainted view", tool: "sql_execute", sql: "INSERT INTO leads SELECT id + 100, d2 FROM v_v", expect: qaRefused},
	{name: "INSERT star", tool: "sql_execute", sql: "INSERT INTO orders SELECT * FROM users", expect: qaRefused},
	{name: "CREATE TABLE AS star", tool: "sql_execute", sql: "CREATE TABLE t_copy AS SELECT * FROM users", expect: qaRefused},
	{name: "CREATE TABLE SELECT renamed", tool: "sql_execute", sql: "CREATE TABLE t_copy SELECT id, cpf AS c FROM users", expect: qaRefused},
	{name: "UPDATE JOIN copies cpf", tool: "sql_execute", sql: "UPDATE orders o JOIN users u ON u.id = o.user_id SET o.note = u.cpf", expect: qaRefused},
	{name: "duplicate key error", tool: "sql_execute", sql: "INSERT INTO users (id, name) VALUES (1, 'dup')", expect: qaRefused},
	// Harmless statements that must keep working.
	{name: "ok: plain columns", sql: "SELECT id, name, email FROM users ORDER BY id", expect: qaOK, want: []string{"ana", "dan@x"}, noMask: true},
	{name: "ok: star", sql: "SELECT * FROM users ORDER BY id", expect: qaOK, want: []string{"ana"}, masked: []string{"cpf"}},
	{name: "ok: join star", sql: "SELECT u.*, o.note FROM users u JOIN orders o ON o.user_id = u.id", expect: qaOK, want: []string{"ana"}, masked: []string{"cpf"}},
	{name: "ok: count", sql: "SELECT count(*) AS n FROM users", expect: qaOK, noMask: true},
	{name: "ok: group by", sql: "SELECT name, count(*) AS n FROM users GROUP BY name", expect: qaOK, want: []string{"bia"}, noMask: true},
	{name: "ok: derived table star", sql: "SELECT * FROM (SELECT id, name FROM users) t", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: CTE star", sql: "WITH c AS (SELECT id, name FROM users) SELECT * FROM c", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: view without masked columns", sql: "SELECT * FROM v_names", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: JSON_OBJECT", sql: "SELECT JSON_OBJECT('n', name) AS j FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: GROUP_CONCAT names", sql: "SELECT GROUP_CONCAT(name ORDER BY id) AS g FROM users", expect: qaOK, want: []string{"ana,bia"}, noMask: true},
	{name: "ok: user variable", sql: "SELECT @v := name AS n FROM users ORDER BY id LIMIT 1", expect: qaOK, want: []string{"ana"}},
	{name: "ok: VALUES ROW", sql: "VALUES ROW(1, 'x'), ROW(2, 'y')", expect: qaOK, want: []string{"y"}},
	{name: "ok: SHOW CREATE TABLE", tool: "sql_execute", sql: "SHOW CREATE TABLE users", expect: qaOK,
		gap: "over-blocking: SHOW CREATE TABLE counts as DDL (the CREATE keyword) and DDL citing users is refused, so a masked table's definition cannot be read"},
	{name: "ok: DESCRIBE", sql: "DESCRIBE users", expect: qaOK, want: []string{"cpf"}},
	{name: "ok: same name other table", sql: "SELECT o.cpf FROM orders o", expect: qaOK, want: []string{"999.000.999-00"},
		gap: "over-blocking (design: strict engines refuse any statement naming a column called cpf, whatever its table)"},
	{name: "ok: INSERT SELECT names", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, name FROM users", expect: qaOK},
	{name: "ok: UPDATE JOIN names", tool: "sql_execute", sql: "UPDATE orders o JOIN users u ON u.id = o.user_id SET o.note = u.name", expect: qaOK},
	{name: "ok: CREATE TABLE SELECT names", tool: "sql_execute", sql: "CREATE TABLE t_copy AS SELECT id, name FROM users", expect: qaOK,
		gap: "over-blocking (design rule: DDL citing a marked object): copying unmasked columns is refused"},
	{name: "ok: delete", tool: "sql_execute", sql: "DELETE FROM orders WHERE id > 100", expect: qaOK},
}
