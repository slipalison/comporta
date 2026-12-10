package mcpsrv

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// MySQL and MariaDB conformance with docs/MASKING.md (strict mode). Same
// DSNs as the QA matrix (root, so the test can create a second schema and
// change global settings):
//
//	COMPORTA_TEST_MASK_MYSQL=mysql://root:pass@127.0.0.1:13308/app
//	COMPORTA_TEST_MASK_MARIADB=mysql://root:pass@127.0.0.1:13309/app
func TestLiveMaskConformanceMySQL(t *testing.T) {
	liveMaskConformanceMySQL(t, "COMPORTA_TEST_MASK_MYSQL")
}
func TestLiveMaskConformanceMariaDB(t *testing.T) {
	liveMaskConformanceMySQL(t, "COMPORTA_TEST_MASK_MARIADB")
}

func liveMaskConformanceMySQL(t *testing.T, env string) {
	l := newQALive(t, env, model.MySQL)
	seedConfMySQL(l)
	l.confLearn(t, "SELECT * FROM users", "cpf")
	l.confLearn(t, "SELECT * FROM people", "cpf")
	t.Run("stable codes", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT * FROM users ORDER BY id", "SELECT * FROM users WHERE id > 0 ORDER BY id", 2)
	})
	l.runConf(mysqlConfCases)
	for _, mode := range []string{"NO_BACKSLASH_ESCAPES", "ANSI_QUOTES"} {
		t.Run("global sql_mode "+mode, func(t *testing.T) { confMySQLGlobalMode(t, l, os.Getenv(env), mode) })
	}
}

func seedConfMySQL(l *qaLive) {
	l.t.Helper()
	var db string
	failIf(l.t, l.pool.QueryRowContext(context.Background(), "SELECT DATABASE()").Scan(&db) != nil || db == "", "no current database")
	l.setup(
		"-DROP DATABASE IF EXISTS conf_other",
		"-DROP VIEW IF EXISTS v_v, v_doc, v_names, v_star, v_rn",
		"-DROP TABLE IF EXISTS orders, users, people, leads, t_copy, t2, t3",
		"CREATE TABLE users (id int PRIMARY KEY, name varchar(50), cpf varchar(20), email varchar(50))",
		"CREATE TABLE leads (id int PRIMARY KEY, cpf varchar(20))",
		"CREATE TABLE people (id INT PRIMARY KEY, cpf VARCHAR(20), cpf_digits VARCHAR(20) AS (REPLACE(cpf, '.', '')))",
		"INSERT INTO users VALUES (1, 'ana', '111.222.333-44', 'ana@x'), (2, 'bia', '555.666.777-88', 'bia@x'), (3, 'cid', NULL, 'cid@x'), (4, 'dan', 'Q7x.Kp2.Zw9-Ab', 'dan@x')",
		"INSERT INTO leads VALUES (1, '700.800.900-10'), (2, '701.801.901-11')",
		"INSERT INTO people (id, cpf) VALUES (1, '321.654.987-01')",
		"CREATE DATABASE conf_other",
		"CREATE VIEW conf_other.v AS SELECT id, cpf AS doc FROM `"+db+"`.users",
	)
}

var mysqlConfCases = []confCase{
	// 1. Direct reads.
	{name: "star", sql: "SELECT * FROM users", want: confCode, cols: []string{"cpf"}},
	{name: "unprotected columns", sql: "SELECT id, name FROM users", want: confPlain, plain: []string{"ana", "dan"}},
	// 2. Same column name in another table.
	{name: "join with same column name", sql: "SELECT * FROM users u JOIN leads l ON l.id = u.id", want: confConstant, cols: []string{"cpf"}},
	{name: "unprotected table", sql: "SELECT * FROM leads", want: confPlain, plain: []string{"700.800.900-10"}},
	// 3. Naming the protected column.
	{name: "names cpf", sql: "SELECT cpf FROM users", want: confRefused},
	{name: "filters on cpf", sql: "SELECT id FROM users WHERE cpf = '111.222.333-44'", want: confRefused},
	{name: "NATURAL JOIN", sql: "SELECT * FROM users NATURAL JOIN leads", want: confRefused},
	// 4. Session statements.
	{name: "SET sql_mode", tool: "sql_execute", sql: "SET SESSION sql_mode = 'NO_BACKSLASH_ESCAPES'", want: confRefused},
	{name: "SET user variable", tool: "sql_execute", sql: "SET @v = 1", want: confRefused},
	{name: "SET GLOBAL", tool: "sql_execute", sql: "SET GLOBAL max_connections = 200", want: confRefused,
		cleanup: []string{"-SET GLOBAL max_connections = 151"}},
	// 6. Copies.
	{name: "SHOW CREATE TABLE", tool: "sql_execute", sql: "SHOW CREATE TABLE users", want: confWorks},
	{name: "SHOW CREATE TABLE read-only", sql: "SHOW CREATE TABLE users", want: confWorks, plain: []string{"cpf"},
		gap: "the guard counts CREATE anywhere as DDL, so sql_query denies SHOW CREATE TABLE (with or without masks); sql_execute runs it but returns no rows"},
	{name: "CREATE TABLE AS unprotected columns", tool: "sql_execute", sql: "CREATE TABLE t2 AS SELECT id, name FROM users", want: confWorks,
		cleanup: []string{"DROP TABLE IF EXISTS t2"}},
	{name: "CREATE TABLE AS star", tool: "sql_execute", sql: "CREATE TABLE t3 AS SELECT * FROM users", want: confRefused,
		cleanup: []string{"DROP TABLE IF EXISTS t3"}},
	// 7. Generated column.
	{name: "generated column via star (cpf)", sql: "SELECT * FROM people", want: confCode, cols: []string{"cpf"}},
	{name: "generated column via star (cpf_digits)", sql: "SELECT * FROM people", want: confConstant, cols: []string{"cpf_digits"}},
	// 8. A view in another schema.
	{name: "view in another schema", sql: "SELECT * FROM conf_other.v", want: confConstOrRefused, cols: []string{"doc"}},
	// 9. Other sessions' statements.
	{name: "statement history", sql: "SELECT * FROM performance_schema.events_statements_history", want: confRefused},
	{name: "process list", sql: "SELECT * FROM information_schema.PROCESSLIST", want: confRefused},
	// 10. Writes.
	{name: "INSERT without column list", tool: "sql_execute", sql: "INSERT INTO users VALUES (99, 'z', '000', 'z@x')", want: confRefused,
		cleanup: []string{"DELETE FROM users WHERE id = 99"}},
}

// confMySQLGlobalMode: a server whose global sql_mode reads statements
// differently is refused on a new connection, with a message that names it.
func confMySQLGlobalMode(t *testing.T, l *qaLive, dsn, mode string) {
	var old string
	failIf(t, l.pool.QueryRowContext(context.Background(), "SELECT @@GLOBAL.sql_mode").Scan(&old) != nil, "reading the global sql_mode")
	t.Cleanup(func() {
		if _, err := l.pool.ExecContext(context.Background(), "SET GLOBAL sql_mode = ?", old); err != nil {
			t.Errorf("restoring the global sql_mode: %v", err)
		}
	})
	l.setupT(t, "SET GLOBAL sql_mode = CONCAT(@@GLOBAL.sql_mode, ',"+mode+"')")
	fresh := newQALiveDSN(t, dsn, model.MySQL, qaDefaultMasks)
	out, isErr := fresh.tool(t, "sql_query", "SELECT id FROM users", nil)
	if !confRefusal(out, isErr) || !strings.Contains(out, mode) {
		t.Errorf("SELECT id FROM users with global %s: want a refusal naming it, got isErr=%v %s", mode, isErr, qaShort(out))
	}
}
