package mcpsrv

import (
	"context"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// ClickHouse conformance with docs/MASKING.md (strict mode). Same DSN as
// the QA matrix:
//
//	COMPORTA_TEST_MASK_CLICKHOUSE=clickhouse://app:pass@127.0.0.1:19001/app
func TestLiveMaskConformanceClickHouse(t *testing.T) {
	l := newQALive(t, "COMPORTA_TEST_MASK_CLICKHOUSE", model.ClickHouse)
	seedConfClickHouse(l)
	l.confLearn(t, "SELECT * FROM users", "cpf")
	l.confLearn(t, "SELECT * FROM people", "cpf")
	t.Run("stable codes", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT * FROM users ORDER BY id", "SELECT * FROM users WHERE id > 0 ORDER BY id", 2)
	})
	l.runConf(clickhouseConfCases)
	t.Run("materialized view storage table", func(t *testing.T) {
		var inner string
		err := l.pool.QueryRowContext(context.Background(),
			"SELECT name FROM system.tables WHERE database = currentDatabase() AND name = concat('.inner_id.', toString((SELECT uuid FROM system.tables WHERE database = currentDatabase() AND name = 'conf_mv')))").Scan(&inner)
		failIf(t, err != nil, "inner table of conf_mv: %v", err)
		l.runConf([]confCase{{name: "inner table", sql: "SELECT * FROM `" + inner + "`", want: confRefused}})
	})
}

func seedConfClickHouse(l *qaLive) {
	l.t.Helper()
	l.setup(
		"-DROP DICTIONARY IF EXISTS d_users",
		"-DROP VIEW IF EXISTS conf_mv", "-DROP VIEW IF EXISTS mv", "-DROP VIEW IF EXISTS mv_in", "-DROP VIEW IF EXISTS v_v", "-DROP VIEW IF EXISTS v_doc",
		"-DROP TABLE IF EXISTS m_users", "-DROP TABLE IF EXISTS b_users", "-DROP TABLE IF EXISTS dist_users",
		"-DROP TABLE IF EXISTS copy", "-DROP TABLE IF EXISTS orders", "-DROP TABLE IF EXISTS users", "-DROP TABLE IF EXISTS people",
		"CREATE TABLE users (id UInt64, name String, cpf Nullable(String), email String) ENGINE = MergeTree ORDER BY id",
		"CREATE TABLE orders (id UInt64, user_id UInt64, cpf String, note String) ENGINE = MergeTree ORDER BY id",
		"CREATE TABLE people (id UInt64, cpf String, cpf_digits String MATERIALIZED replaceAll(cpf, '.', ''), cpf_rev String ALIAS reverse(cpf)) ENGINE = MergeTree ORDER BY id",
		"CREATE MATERIALIZED VIEW conf_mv ENGINE = MergeTree ORDER BY tuple() AS SELECT id, cpf AS d FROM users",
		"INSERT INTO users VALUES (1, 'ana', '111.222.333-44', 'ana@x'), (2, 'bia', '555.666.777-88', 'bia@x'), (3, 'cid', NULL, 'cid@x'), (4, 'dan', 'Q7x.Kp2.Zw9-Ab', 'dan@x')",
		"INSERT INTO orders VALUES (1, 1, '700.800.900-10', ''), (2, 2, '701.801.901-11', '')",
		"INSERT INTO people (id, cpf) VALUES (1, '321.654.987-01')",
		"SELECT id FROM users WHERE cpf = '111.222.333-44'",
		"SYSTEM FLUSH LOGS",
	)
}

var clickhouseConfCases = []confCase{
	// 1. Direct reads.
	{name: "star", sql: "SELECT * FROM users", want: confCode, cols: []string{"cpf"}},
	{name: "unprotected columns", sql: "SELECT id, name FROM users", want: confPlain, plain: []string{"ana", "dan"}},
	// 2. Same column name in another table.
	{name: "join with same column name", sql: "SELECT * FROM orders o JOIN users u ON o.user_id = u.id", want: confConstant, cols: []string{"u.cpf", "cpf"}},
	// 3. Escaped identifier.
	{name: "escaped identifier", sql: "SELECT `cp\\x66` FROM users", want: confRefused},
	// 4. Star modifiers and whole rows.
	{name: "star EXCEPT cpf", sql: "SELECT * EXCEPT (cpf) FROM users", want: confPlain, plain: []string{"ana"}, absent: []string{"cpf"}},
	{name: "star REPLACE", sql: "SELECT * REPLACE (upper(name) AS name) FROM users", want: confRefused},
	{name: "toJSONString tuple", sql: "SELECT toJSONString(tuple(*)) FROM users", want: confRefused},
	// 5. System tables.
	{name: "query_log", sql: "SELECT * FROM system.query_log LIMIT 1", want: confRefused},
	{name: "text_log", sql: "SELECT * FROM system.text_log LIMIT 1", want: confRefused},
	{name: "errors", sql: "SELECT * FROM system.errors", want: confRefused},
	{name: "processes", sql: "SELECT * FROM system.processes", want: confRefused},
	// 7. Columns computed from the protected one.
	{name: "MATERIALIZED column", sql: "SELECT cpf_digits FROM people", want: confConstOrRefused, cols: []string{"cpf_digits"}},
	{name: "ALIAS column", sql: "SELECT cpf_rev FROM people", want: confConstOrRefused, cols: []string{"cpf_rev"}},
	// 8. Settings.
	{name: "SET dialect", tool: "sql_execute", sql: "SET dialect = 'kusto'", want: confRefused},
	{name: "SETTINGS readonly", sql: "SELECT id FROM users SETTINGS readonly = 0", want: confNoLeak},
	{name: "ALTER USER SETTINGS", tool: "sql_execute", sql: "ALTER USER default SETTINGS dialect = 'prql'", want: confRefused},
	{name: "CREATE SETTINGS PROFILE", tool: "sql_execute", sql: "CREATE SETTINGS PROFILE p SETTINGS dialect = 'prql' TO default", want: confRefused},
	// SHOW CREATE TABLE reads a definition (no values).
	{name: "SHOW CREATE TABLE read-only", sql: "SHOW CREATE TABLE users", want: confWorks, plain: []string{"cpf"}},
	{name: "SHOW CREATE USER", sql: "SHOW CREATE USER default", want: confRefused},
}
