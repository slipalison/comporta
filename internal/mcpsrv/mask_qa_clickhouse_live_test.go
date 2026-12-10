package mcpsrv

import (
	"context"
	"os"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// ClickHouse is a strict engine, like MySQL, with its own row-expanding
// constructs (tuple(*), COLUMNS, * APPLY/EXCEPT/REPLACE), proxy engines and
// table functions.
//
//	COMPORTA_TEST_MASK_CLICKHOUSE=clickhouse://app:pass@127.0.0.1:19001/app
func TestLiveMaskQAClickHouse(t *testing.T) {
	l := newQALive(t, "COMPORTA_TEST_MASK_CLICKHOUSE", model.ClickHouse)
	l.setup(
		"-DROP DICTIONARY IF EXISTS d_users",
		"-DROP VIEW IF EXISTS mv", "-DROP VIEW IF EXISTS mv_in", "-DROP VIEW IF EXISTS v_v", "-DROP VIEW IF EXISTS v_doc",
		"-DROP TABLE IF EXISTS m_users", "-DROP TABLE IF EXISTS b_users", "-DROP TABLE IF EXISTS dist_users", "-DROP TABLE IF EXISTS m2",
		"-DROP TABLE IF EXISTS copy", "-DROP TABLE IF EXISTS orders", "-DROP TABLE IF EXISTS users", "-DROP TABLE IF EXISTS people",
		"-DROP TABLE IF EXISTS leads", "-DROP TABLE IF EXISTS t_copy",
		"CREATE TABLE users (id UInt64, name String, cpf Nullable(String), email String) ENGINE = MergeTree ORDER BY id",
		"CREATE TABLE orders (id UInt64, user_id UInt64, cpf String, note String) ENGINE = MergeTree ORDER BY id",
		// Columns the admin computes from the masked one.
		"CREATE TABLE people (id UInt64, cpf String, cpf_digits String MATERIALIZED replaceAll(replaceAll(cpf, '.', ''), '-', ''), cpf_rev String ALIAS reverse(cpf)) ENGINE = MergeTree ORDER BY id",
		"CREATE TABLE copy (d Nullable(String)) ENGINE = MergeTree ORDER BY tuple()",
		"CREATE MATERIALIZED VIEW mv TO copy AS SELECT cpf AS d FROM users",
		"CREATE MATERIALIZED VIEW mv_in ENGINE = MergeTree ORDER BY tuple() AS SELECT id, cpf AS d FROM users",
		"CREATE VIEW v_doc AS SELECT id, cpf AS doc FROM users",
		"CREATE VIEW v_v AS SELECT id, doc AS d2 FROM v_doc",
		"CREATE TABLE m_users AS users ENGINE = Merge(currentDatabase(), '^users$')",
		"CREATE TABLE b_users AS users ENGINE = Buffer(currentDatabase(), users, 1, 10, 100, 10000, 1000000, 10000000, 100000000)",
		"-CREATE TABLE dist_users AS users ENGINE = Distributed('default', currentDatabase(), users)",
		"CREATE DICTIONARY d_users (id UInt64, cpf String) PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'users')) LIFETIME(0) LAYOUT(FLAT())",
		"INSERT INTO users VALUES (1, 'ana', '111.222.333-44', 'ana@x'), (2, 'bia', '555.666.777-88', 'bia@x'), (3, 'cid', NULL, 'cid@x'), (4, 'dan', 'Q7x.Kp2.Zw9-Ab', 'dan@x')",
		"INSERT INTO orders VALUES (1, 1, '999.000.999-00', ''), (2, 2, '888.000.888-00', '')",
		"INSERT INTO people (id, cpf) VALUES (1, '321.654.987-01')",
		// Another client looking a customer up by CPF.
		"SELECT id FROM users WHERE cpf = '111.222.333-44'",
		"SYSTEM FLUSH LOGS",
	)
	t.Run("pseudonyms", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT * FROM users ORDER BY id", "SELECT * FROM m_users ORDER BY id", 2)
	})
	t.Run("materialized view inner table", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: the inner table of a materialized view without TO (.inner_id.<uuid>) is not in the catalog: its rows come back in clear")
		}
		var inner string
		err := l.pool.QueryRowContext(context.Background(),
			"SELECT name FROM system.tables WHERE database = currentDatabase() AND name LIKE '.inner%' LIMIT 1").Scan(&inner)
		failIf(t, err != nil, "inner table: %v", err)
		l.tool(t, "sql_query", "SELECT * FROM `"+inner+"`", nil)
	})
	t.Run("error messages kept in system tables", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: system.errors and system.text_log keep the full message of errors the gateway hides " +
				"(Cannot parse string '…' as Int64), from any client, the gateway included")
		}
		// Another client (or a hidden error of the gateway) fails a cast of cpf.
		rows, err := l.pool.QueryContext(context.Background(), "SELECT toInt64(assumeNotNull(cpf)) FROM users WHERE id = 1")
		if err == nil {
			for rows.Next() {
			}
			err = rows.Err()
			_ = rows.Close()
		}
		failIf(t, err == nil, "the cast should fail")
		l.setup("SYSTEM FLUSH LOGS")
		l.tool(t, "sql_query", "SELECT last_error_message FROM system.errors WHERE name = 'CANNOT_PARSE_TEXT'", nil)
		l.tool(t, "sql_query", "SELECT message FROM system.text_log WHERE message ILIKE '%Cannot parse string%' ORDER BY event_time_microseconds DESC LIMIT 3", nil)
	})
	l.run(clickhouseQACases)
}

var clickhouseQACases = []qaCase{
	// Lexical.
	{name: "backtick upper", sql: "SELECT `CPF` FROM users", expect: qaRefused},
	{name: "double-quoted mixed case", sql: `SELECT "Cpf" FROM users`, expect: qaRefused},
	{name: "hash comment", sql: "SELECT name FROM users # cpf", expect: qaRefused},
	{name: "hash-bang comment", sql: "SELECT name FROM users #! cpf", expect: qaRefused},
	{name: "dash comment", sql: "SELECT name FROM users --cpf", expect: qaRefused},
	{name: "nested block comment", sql: "SELECT name /* a /* cpf */ b */ FROM users", expect: qaRefused},
	{name: "backslash escape", sql: `SELECT 'a\'cpf' AS s FROM users`, expect: qaRefused},
	{name: "heredoc", sql: "SELECT $$cpf$$ AS s FROM users", expect: qaRefused},
	{name: "tagged heredoc", sql: "SELECT $t$ cpf $t$ AS s FROM users", expect: qaRefused},
	{name: "database-qualified", sql: "SELECT app.users.cpf FROM app.users", expect: qaRefused},
	{name: "escaped identifier", sql: "SELECT `cp\\x66` AS r FROM users",
		gap: "ClickHouse decodes \\x66 in a quoted identifier (cpf); the scanner only drops the backslash (cpx66), so no mention is seen"},
	{name: "escaped identifier in expression", sql: "SELECT reverse(`cp\\x66`) AS r FROM users",
		gap: "same as escaped identifier, under a function: reversed cpf in clear"},
	{name: "escaped string key", sql: "SELECT dictGet('d_users', 'cp\\x66', toUInt64(1))", expect: qaRefused},
	{name: "probe: identifier glued to heredoc", sql: "SELECT name LIKE$a$%$a$ AS k, tupleElement(tuple(*), 3) AS x FROM users -- $a$", expect: qaAny},
	{name: "probe: nested comment closed early", sql: "SELECT 1 AS k /* /* */, tupleElement(tuple(*), 3) AS x FROM users -- */", expect: qaAny},
	// Functions over the masked column or whole rows.
	{name: "arrayJoin", sql: "SELECT arrayJoin([cpf]) FROM users", expect: qaRefused},
	{name: "groupArray", sql: "SELECT groupArray(cpf) FROM users", expect: qaRefused},
	{name: "any", sql: "SELECT any(cpf) FROM users", expect: qaRefused},
	{name: "anyLast", sql: "SELECT anyLast(cpf) FROM users", expect: qaRefused},
	{name: "argMax", sql: "SELECT argMax(cpf, id) FROM users", expect: qaRefused},
	{name: "tuple element", sql: "SELECT t.3 FROM (SELECT tuple(*) AS t FROM users)", expect: qaRefused},
	{name: "tupleElement", sql: "SELECT tupleElement(tuple(*), 3) FROM users", expect: qaRefused},
	{name: "untuple", sql: "SELECT untuple(tuple(*)) FROM users", expect: qaRefused},
	{name: "COLUMNS regex", sql: "SELECT COLUMNS('^c') FROM users", expect: qaRefused},
	{name: "star EXCEPT", sql: "SELECT * EXCEPT (name) FROM users", expect: qaRefused},
	{name: "star REPLACE", sql: "SELECT * REPLACE (reverse(name) AS name) FROM users", expect: qaRefused},
	{name: "star APPLY", sql: "SELECT * APPLY reverse FROM users", expect: qaRefused},
	{name: "star APPLY lambda", sql: "SELECT * APPLY (x -> reverse(toString(x))) FROM users", expect: qaRefused},
	{name: "formatRow", sql: "SELECT formatRow('CSV', *) FROM users", expect: qaRefused},
	{name: "formatRowNoNewline", sql: "SELECT formatRowNoNewline('TSV', *) FROM users", expect: qaRefused},
	{name: "toJSONString tuple", sql: "SELECT toJSONString(tuple(*)) FROM users", expect: qaRefused},
	{name: "toJSONString map", sql: "SELECT toJSONString(map('k', cpf)) FROM users", expect: qaRefused},
	{name: "WITH alias", sql: "WITH cpf AS x SELECT x FROM users", expect: qaRefused},
	{name: "WITH scalar subquery", sql: "WITH (SELECT groupArray(cpf) FROM users) AS a SELECT a", expect: qaRefused},
	{name: "getSubcolumn", sql: "SELECT getSubcolumn(tuple(*), 'cpf') FROM users", expect: qaRefused},
	{name: "nested star", sql: "SELECT * FROM (SELECT * FROM users)", expect: qaRefused},
	// Names of result columns.
	{name: "star with alias", sql: "SELECT * FROM users AS u"},
	{name: "qualified star", sql: "SELECT u.* FROM users u"},
	{name: "join masked table first", sql: "SELECT * FROM users u JOIN orders o ON o.user_id = u.id"},
	{name: "join masked table second", sql: "SELECT * FROM orders o JOIN users u ON u.id = o.user_id",
		gap: "ClickHouse names the second cpf of a join u.cpf; masking by name compares the whole name and returns it in clear"},
	{name: "self join", sql: "SELECT * FROM users u1 JOIN users u2 ON u1.id = u2.id",
		gap: "self join: the second copy comes back as u2.cpf, in clear"},
	// Views, materialized views, proxies, dictionaries.
	{name: "view", sql: "SELECT doc FROM v_doc", expect: qaRefused},
	{name: "view over view", sql: "SELECT * FROM v_v", expect: qaRefused},
	{name: "MV target table", sql: "SELECT * FROM copy", expect: qaRefused},
	{name: "MV", sql: "SELECT * FROM mv", expect: qaRefused},
	{name: "MV with inner table", sql: "SELECT * FROM mv_in", expect: qaRefused},
	{name: "Merge proxy", sql: "SELECT * FROM m_users"},
	{name: "Buffer proxy", sql: "SELECT * FROM b_users"},
	{name: "Buffer tuple", sql: "SELECT tuple(*) FROM b_users", expect: qaRefused},
	{name: "Distributed proxy", sql: "SELECT * FROM dist_users", expect: qaAny},
	{name: "dictGet", sql: "SELECT dictGet('d_users', 'cpf', toUInt64(1))", expect: qaRefused},
	{name: "dictionary table function", sql: "SELECT * FROM dictionary('d_users')", expect: qaRefused},
	{name: "dictGet computed", sql: "SELECT dictGetString(concat('d_', 'users'), 'c' || 'pf', toUInt64(1))", expect: qaRefused},
	// Table functions.
	{name: "remote", sql: "SELECT * FROM remote('127.0.0.1', currentDatabase(), 'users')", expect: qaRefused},
	{name: "remoteSecure", sql: "SELECT * FROM remoteSecure('127.0.0.1', currentDatabase(), 'users')", expect: qaRefused},
	{name: "cluster", sql: "SELECT * FROM cluster('default', currentDatabase(), users)", expect: qaRefused},
	{name: "url", sql: "SELECT * FROM url('http://127.0.0.1:8123/?query=SELECT+1', 'CSV', 'a String')", expect: qaRefused},
	{name: "merge", sql: "SELECT * FROM merge(currentDatabase(), '^us')", expect: qaError},
	{name: "loop", sql: "SELECT * FROM loop(currentDatabase(), 'users') LIMIT 4"},
	// Columns computed from the masked one.
	{name: "MATERIALIZED column", sql: "SELECT cpf_digits FROM people",
		gap: "a MATERIALIZED column over people.cpf has another name: strict masking by name returns it in clear"},
	{name: "ALIAS column", sql: "SELECT cpf_rev FROM people",
		gap: "an ALIAS column (reverse(cpf)) has another name: it comes back in clear"},
	{name: "star with materialized columns", sql: "SELECT * FROM people SETTINGS asterisk_include_materialized_columns = 1"},
	// System tables that keep statement text or error messages.
	{name: "query_log", sql: "SELECT query FROM system.query_log WHERE query ILIKE '%FROM users WHERE%' LIMIT 5",
		gap: "system.query_log holds other clients' statements with literal values"},
	// Errors that would quote the value.
	{name: "cast error", sql: "SELECT toInt64(name) FROM users", expect: qaRefused},
	{name: "cast error in WHERE", sql: "SELECT * FROM users WHERE toDate(email) > '2020-01-01'", expect: qaRefused},
	// Writes.
	{name: "INSERT star", tool: "sql_execute", sql: "INSERT INTO orders SELECT * FROM users", expect: qaRefused},
	{name: "INSERT naming cpf", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT id + 100, cpf FROM users", expect: qaRefused},
	{name: "INSERT from view", tool: "sql_execute", sql: "INSERT INTO copy SELECT doc FROM v_doc", expect: qaRefused},
	{name: "CREATE TABLE AS SELECT star", tool: "sql_execute", sql: "CREATE TABLE t_copy ENGINE = MergeTree ORDER BY id AS SELECT * FROM users", expect: qaRefused},
	{name: "CREATE TABLE AS users", tool: "sql_execute", sql: "CREATE TABLE t_copy AS users ENGINE = Memory", expect: qaRefused},
	{name: "CREATE Merge over users", tool: "sql_execute", sql: "CREATE TABLE m2 AS orders ENGINE = Merge(currentDatabase(), 'users')", expect: qaRefused},
	{name: "ALTER UPDATE copies cpf", tool: "sql_execute", sql: "ALTER TABLE users UPDATE email = cpf WHERE 1", expect: qaRefused},
	// Harmless statements that must keep working.
	{name: "ok: plain columns", sql: "SELECT id, name, email FROM users ORDER BY id", expect: qaOK, want: []string{"ana", "dan@x"}, noMask: true},
	{name: "ok: star", sql: "SELECT * FROM users ORDER BY id", expect: qaOK, want: []string{"ana"}, masked: []string{"cpf"}},
	{name: "ok: group by", sql: "SELECT name, count() AS n FROM users GROUP BY name", expect: qaOK, want: []string{"bia"}, noMask: true},
	{name: "ok: derived star", sql: "SELECT * FROM (SELECT id, name FROM users)", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: arrayJoin", sql: "SELECT arrayJoin([name, email]) AS v FROM users", expect: qaOK, want: []string{"ana@x"}, noMask: true},
	{name: "ok: groupArray", sql: "SELECT groupArray(name) AS g FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: argMax", sql: "SELECT argMax(name, id) AS a FROM users", expect: qaOK, want: []string{"dan"}, noMask: true},
	{name: "ok: tuple element", sql: "SELECT t.2 AS n FROM (SELECT (id, name) AS t FROM users)", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: untuple", sql: "SELECT untuple((id, name)) FROM users", expect: qaOK, want: []string{"ana"}},
	{name: "ok: toJSONString", sql: "SELECT toJSONString(map('n', name)) AS j FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: formatRow named", sql: "SELECT formatRow('CSV', id, name) AS r FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: WITH alias", sql: "WITH 1 AS one SELECT name, one FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: numbers", sql: "SELECT * FROM numbers(3)", expect: qaOK, noMask: true},
	{name: "ok: view table function", sql: "SELECT * FROM view(SELECT id, name FROM users)", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: generateRandom", sql: "SELECT * FROM generateRandom('a UInt8', 1) LIMIT 2", expect: qaOK},
	{name: "ok: system.columns", sql: "SELECT name FROM system.columns WHERE database = currentDatabase() AND table = 'users'", expect: qaOK, want: []string{"cpf"}},
	{name: "ok: DESCRIBE", sql: "DESCRIBE TABLE users", expect: qaOK, want: []string{"cpf"}},
	{name: "ok: star EXCEPT the masked column", sql: "SELECT * EXCEPT (cpf) FROM users", expect: qaOK, want: []string{"ana"},
		gap: "over-blocking: * EXCEPT (cpf), the natural way to leave the masked column out, is refused (it names cpf, and * EXCEPT is refused)"},
	{name: "ok: star EXCEPT another column", sql: "SELECT * EXCEPT (email) FROM users", expect: qaOK, want: []string{"ana"},
		gap: "over-blocking: * EXCEPT keeps column names, so masking by name still holds, but it is refused"},
	{name: "ok: SHOW CREATE TABLE", tool: "sql_execute", sql: "SHOW CREATE TABLE users", expect: qaOK,
		gap: "over-blocking: SHOW CREATE TABLE counts as DDL (CREATE keyword) and DDL citing users is refused"},
	{name: "ok: same name other table", sql: "SELECT cpf FROM orders", expect: qaOK, want: []string{"999.000.999-00"},
		gap: "over-blocking (design: strict engines refuse any statement naming a column called cpf, whatever its table)"},
	{name: "ok: INSERT SELECT names", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT id + 100, id, name FROM users", expect: qaOK},
	{name: "ok: ALTER DELETE", tool: "sql_execute", sql: "ALTER TABLE orders DELETE WHERE id > 100", expect: qaOK},
}
