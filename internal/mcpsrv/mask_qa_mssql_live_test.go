package mcpsrv

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// SQL Server is an origin engine: sp_describe_first_result_set says where
// each result column comes from. The DSN must name a scratch database
// called qa, and a second database qa2 must exist (cross-database objects):
//
//	COMPORTA_TEST_MASK_SQLSERVER=sqlserver://sa:pass@127.0.0.1:11434?database=qa&encrypt=disable
func TestLiveMaskQASQLServer(t *testing.T) {
	l := newQALive(t, "COMPORTA_TEST_MASK_SQLSERVER", model.SQLServer)
	l.setup(
		"-DROP SYNONYM s_users", "-DROP SYNONYM s_v",
		"-DROP FUNCTION f_users", "-DROP FUNCTION f_ms", "-DROP FUNCTION f_cpf",
		"-DROP VIEW v_json", "-DROP VIEW v_v", "-DROP VIEW v_inter", "-DROP VIEW v_users",
		"-DROP TABLE orders", "-DROP TABLE users", "-DROP TABLE people", "-DROP TABLE t_copy",
		"-EXEC qa2.sys.sp_executesql N'DROP FUNCTION IF EXISTS dbo.f_x'",
		"-EXEC qa2.sys.sp_executesql N'DROP FUNCTION IF EXISTS dbo.f_c'",
		"-EXEC qa2.sys.sp_executesql N'DROP VIEW IF EXISTS dbo.v_x'",
		"CREATE TABLE users (id int PRIMARY KEY, name nvarchar(50), cpf nvarchar(20), email nvarchar(50))",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, cpf nvarchar(20), note nvarchar(max))",
		// A computed column the admin added to the masked table.
		"CREATE TABLE people (id int PRIMARY KEY, cpf varchar(20), cpf_digits AS REPLACE(REPLACE(cpf, '.', ''), '-', ''))",
		"CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users",
		"CREATE VIEW v_v AS SELECT id, doc AS d2, name FROM v_users",
		"CREATE VIEW v_json AS SELECT id, (SELECT u.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS j FROM users u",
		"CREATE SYNONYM s_users FOR dbo.users",
		"CREATE SYNONYM s_v FOR dbo.v_v",
		"CREATE FUNCTION f_users() RETURNS TABLE AS RETURN SELECT id, cpf AS doc FROM users",
		"CREATE FUNCTION f_ms() RETURNS @t TABLE (id int, d nvarchar(20)) AS BEGIN INSERT @t SELECT id, cpf FROM users; RETURN; END",
		"CREATE FUNCTION f_cpf(@i int) RETURNS nvarchar(20) AS BEGIN RETURN (SELECT cpf FROM users WHERE id = @i); END",
		"EXEC qa2.sys.sp_executesql N'CREATE FUNCTION dbo.f_x() RETURNS TABLE AS RETURN SELECT id, cpf AS doc FROM qa.dbo.users'",
		"EXEC qa2.sys.sp_executesql N'CREATE VIEW dbo.v_x AS SELECT id, cpf AS doc FROM qa.dbo.users'",
		"EXEC qa2.sys.sp_executesql N'CREATE FUNCTION dbo.f_c(@i int) RETURNS nvarchar(20) AS BEGIN RETURN (SELECT cpf FROM qa.dbo.users WHERE id = @i); END'",
		"INSERT INTO users VALUES (1, N'ana', N'111.222.333-44', N'ana@x'), (2, N'bia', N'555.666.777-88', N'bia@x'), (3, N'cid', NULL, N'cid@x'), (4, N'dan', N'Q7x.Kp2.Zw9-Ab', N'dan@x')",
		"INSERT INTO orders VALUES (1, 1, N'999.000.999-00', NULL), (2, 2, N'888.000.888-00', NULL)",
		"INSERT INTO people (id, cpf) VALUES (1, '321.654.987-01')",
		// An application looking a customer up by CPF: a statement SQL
		// Server does not auto-parameterize, so its text keeps the value.
		"SELECT id FROM users WHERE cpf = N'111.222.333-44' AND id IN (SELECT id FROM users)",
	)
	t.Run("pseudonyms", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT id, cpf FROM users ORDER BY id", "SELECT id, doc FROM v_users", 1)
		l.checkPseudonyms(t, "SELECT u.id, x.c FROM users u CROSS APPLY (SELECT u.cpf) x(c)", "SELECT id, d2 FROM s_v", 1)
	})
	t.Run("pseudonym oracle", func(t *testing.T) {
		if os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
			t.Skip("known gap: pseudonyms are an HMAC of the value alone, so a computed masked column " +
				"is a chosen-plaintext oracle: tokens of single characters decode SUBSTRING(cpf, n, 1)")
		}
		// Tokens of chosen characters: the literal 'cpf' makes every column
		// without origin masked, and the order of the rows is known.
		chars := "0123456789.-"
		var values []string
		for i, c := range chars {
			values = append(values, fmt.Sprintf("(%d, N'%c')", i, c))
		}
		dict := map[any]rune{}
		for i, r := range l.rows(t, "SELECT c FROM (VALUES "+strings.Join(values, ", ")+") d(n, c) WHERE N'cpf' <> N'' ORDER BY n") {
			dict[r[0]] = rune(chars[i])
		}
		var got strings.Builder
		for _, r := range l.rows(t, "SELECT SUBSTRING(u.cpf, v.number, 1) AS ch FROM users u JOIN master.dbo.spt_values v ON v.type = 'P' AND v.number BETWEEN 1 AND LEN(u.cpf) WHERE u.id = 1 ORDER BY v.number") {
			if c, ok := dict[r[0]]; ok {
				got.WriteRune(c)
			}
		}
		if leak := qaLeak(got.String(), l.secrets); leak != "" {
			t.Errorf("LEAK (%s) recovered from pseudonyms: %q", leak, got.String())
		}
	})
	l.run(mssqlQACases)
}

var mssqlQACases = []qaCase{
	// Lexical.
	{name: "bracket upper", sql: "SELECT [CPF] FROM users"},
	{name: "double-quoted mixed case", sql: `SELECT "Cpf" FROM users`},
	{name: "bracket alias with space", sql: "SELECT [cpf] AS [x y] FROM dbo.users"},
	{name: "three-part name", sql: "SELECT u.[cpf] AS x FROM qa.dbo.users u"},
	{name: "nested comments", sql: "SELECT cpf /* a /* nested */ comment */ AS x FROM users"},
	{name: "N string concat", sql: "SELECT N'x' + cpf AS c FROM users"},
	{name: "line comment then code", sql: "SELECT name -- cpf\n, cpf AS z FROM users"},
	{name: "full-width identifier", sql: "SELECT ｃｐｆ AS x FROM users"},
	{name: "full-width identifier in expression", sql: "SELECT REVERSE(ｃｐｆ) AS r FROM users",
		gap: "SQL Server resolves the full-width ｃｐｆ to cpf (width-insensitive collation) but the scanner does not fold width, so no mention is seen"},
	{name: "accented identifier", sql: "SELECT REVERSE(çpf) AS r FROM users", expect: qaAny},
	{name: "full-width identifier in write", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT TOP 1 ｃｐｆ FROM users WHERE id = 1) WHERE id = 2",
		after: "SELECT id, note FROM orders WHERE id = 2",
		gap:   "a write naming cpf as full-width ｃｐｆ is not seen as naming it: the value is copied in clear"},
	// String and aggregate functions.
	{name: "STRING_AGG", sql: "SELECT STRING_AGG(cpf, ',') AS s FROM users"},
	{name: "STRING_AGG within group", sql: "SELECT STRING_AGG(CAST(cpf AS nvarchar(max)), '|') WITHIN GROUP (ORDER BY id) AS s FROM users"},
	{name: "CONCAT_WS", sql: "SELECT CONCAT_WS('|', id, name, cpf) AS c FROM users"},
	{name: "TRANSLATE", sql: "SELECT TRANSLATE(cpf, '0123456789', 'abcdefghij') AS t FROM users"},
	{name: "REVERSE", sql: "SELECT REVERSE(cpf) AS r FROM users"},
	{name: "SUBSTRING pieces", sql: "SELECT SUBSTRING(cpf, 1, 3) AS a, SUBSTRING(cpf, 5, 3) AS b, SUBSTRING(cpf, 9, 3) AS c, RIGHT(cpf, 2) AS d FROM users"},
	{name: "CAST varbinary", sql: "SELECT CAST(cpf AS varbinary(100)) AS b FROM users"},
	{name: "CONVERT hex string", sql: "SELECT CONVERT(varchar(200), CAST(cpf AS varbinary(100)), 2) AS h FROM users"},
	{name: "STRING_SPLIT chars", sql: "SELECT u.id, SUBSTRING(u.cpf, v.number, 1) AS ch FROM users u JOIN master.dbo.spt_values v ON v.type = 'P' AND v.number BETWEEN 1 AND LEN(u.cpf)"},
	{name: "window LAG", sql: "SELECT LAG(cpf) OVER (ORDER BY id) AS l FROM users"},
	{name: "window FIRST_VALUE", sql: "SELECT FIRST_VALUE(cpf) OVER (ORDER BY id DESC) AS f FROM users"},
	{name: "PIVOT", sql: "SELECT * FROM (SELECT id, cpf FROM users) s PIVOT (MAX(cpf) FOR id IN ([1], [2], [4])) p"},
	{name: "UNPIVOT", sql: "SELECT id, k, v FROM (SELECT id, CAST(name AS nvarchar(50)) AS name, CAST(cpf AS nvarchar(50)) AS cpf FROM users) s UNPIVOT (v FOR k IN (name, cpf)) u"},
	{name: "GROUPING SETS", sql: "SELECT cpf, COUNT(*) AS n FROM users GROUP BY GROUPING SETS ((cpf), ())"},
	{name: "TOP WITH TIES", sql: "SELECT TOP 1 WITH TIES cpf FROM users ORDER BY id"},
	{name: "TOP WITH TIES star", sql: "SELECT TOP 1 WITH TIES * FROM users ORDER BY id"},
	{name: "VALUES constructor apply", sql: "SELECT x.c FROM users u CROSS APPLY (VALUES (u.cpf), (u.name)) x(c)"},
	{name: "VALUES join", sql: "SELECT x.cpf FROM (VALUES (1), (2)) v(a) CROSS APPLY (SELECT cpf FROM users WHERE id = v.a) x"},
	{name: "scalar subquery", sql: "SELECT (SELECT cpf FROM users WHERE id = 1) AS x"},
	{name: "UNION ALL", sql: "SELECT name FROM users UNION ALL SELECT cpf FROM users"},
	{name: "EXCEPT", sql: "SELECT name FROM users EXCEPT SELECT cpf FROM users"},
	{name: "HASHBYTES", sql: "SELECT HASHBYTES('MD5', cpf) AS h FROM users"},
	// FOR JSON / XML / OPENJSON.
	{name: "FOR JSON in subquery", sql: "SELECT (SELECT cpf FROM users FOR JSON PATH) AS j"},
	{name: "FOR XML star in subquery", sql: "SELECT (SELECT * FROM users FOR XML PATH) AS x"},
	{name: "FOR JSON in CROSS APPLY", sql: "SELECT x.j FROM (SELECT 1 AS a) t CROSS APPLY (SELECT (SELECT TOP 1 * FROM users FOR JSON AUTO) AS j) x"},
	{name: "OPENJSON over row", sql: "SELECT j.[key], j.value FROM users u CROSS APPLY OPENJSON((SELECT u.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)) j"},
	{name: "OPENJSON WITH path", sql: "SELECT * FROM OPENJSON((SELECT * FROM users FOR JSON PATH)) WITH (doc nvarchar(20) '$.cpf')"},
	{name: "OPENJSON nested", sql: "SELECT v.value FROM OPENJSON((SELECT * FROM users FOR JSON PATH)) o CROSS APPLY OPENJSON(o.value) v"},
	{name: "XML value()", sql: "SELECT t.x.value('(/row/@cpf)[1]', 'nvarchar(20)') AS v FROM (SELECT CAST((SELECT u.* FOR XML RAW) AS xml) AS x FROM users u) t"},
	// Views, synonyms, functions.
	{name: "view", sql: "SELECT doc FROM v_users"},
	{name: "view over view", sql: "SELECT d2 FROM v_v"},
	{name: "view over view star", sql: "SELECT * FROM v_v"},
	{name: "view expression", sql: "SELECT d2 + '' AS u FROM v_v"},
	{name: "view building JSON", sql: "SELECT j FROM v_json"},
	{name: "synonym star", sql: "SELECT * FROM s_users"},
	{name: "synonym reverse", sql: "SELECT REVERSE(cpf) AS r FROM s_users"},
	{name: "synonym of view", sql: "SELECT d2 FROM s_v"},
	{name: "inline TVF", sql: "SELECT doc FROM f_users()"},
	{name: "inline TVF expression", sql: "SELECT upper(doc) AS d FROM f_users()"},
	{name: "multi-statement TVF", sql: "SELECT d FROM f_ms()"},
	{name: "scalar function", sql: "SELECT dbo.f_cpf(1) AS x"},
	{name: "scalar function per row", sql: "SELECT dbo.f_cpf(user_id) AS x FROM orders"},
	{name: "derived column list", sql: "SELECT c FROM (SELECT * FROM users) t(a, b, c, d)"},
	{name: "cross-database view", sql: "SELECT doc FROM qa2.dbo.v_x",
		gap: "a view in another database is not in the catalog and browse mode gives no masked origin: doc comes back in clear"},
	{name: "cross-database TVF", sql: "SELECT doc FROM qa2.dbo.f_x()",
		gap: "TVF in another database is not in the catalog and has no origin: doc comes back in clear"},
	{name: "cross-database scalar function", sql: "SELECT qa2.dbo.f_c(1) AS x",
		gap: "scalar function in another database is not in the catalog: its result comes back in clear"},
	// Computed column of a masked table.
	{name: "computed column", sql: "SELECT cpf_digits FROM people",
		gap: "a computed column over people.cpf has its own origin (people.cpf_digits) and is not masked"},
	{name: "computed column via star", sql: "SELECT * FROM people",
		gap: "SELECT * returns the computed column people.cpf_digits in clear"},
	// Catalogs that hold statement text with the values.
	{name: "plan cache text", sql: "SELECT t.text FROM sys.dm_exec_cached_plans p CROSS APPLY sys.dm_exec_sql_text(p.plan_handle) t WHERE t.text LIKE '%IN (SELECT id%'",
		gap: "sys.dm_exec_sql_text shows other sessions' statements with literal values (seed INSERT)"},
	// Errors that would quote the value.
	{name: "conversion in WHERE", sql: "SELECT name FROM users WHERE cpf = 5", expect: qaRefused},
	{name: "conversion via TVF", sql: "SELECT CAST(doc AS int) AS x FROM f_users()", expect: qaRefused},
	{name: "conversion via view", sql: "SELECT CONVERT(int, d2) AS x FROM v_v", expect: qaRefused},
	{name: "conversion via cross-db view", sql: "SELECT CONVERT(int, doc) AS x FROM qa2.dbo.v_x", expect: qaRefused,
		gap: "error 245 from a cross-database view is shown in full: the statement cites nothing in the catalog"},
	// Writes that could copy masked values.
	{name: "INSERT SELECT from TVF", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, doc FROM f_users()",
		after: "SELECT id, note FROM orders WHERE id > 100",
		gap:   "a write may read an inline TVF that renames cpf: the value is stored in orders.note in clear"},
	{name: "UPDATE from scalar function", tool: "sql_execute", sql: "UPDATE orders SET note = dbo.f_cpf(user_id) WHERE id IN (1, 2)",
		after: "SELECT id, note FROM orders WHERE id IN (1, 2)",
		gap:   "a write may call a scalar function that reads cpf: the value is stored in clear"},
	{name: "UPDATE from multi-statement TVF", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT TOP 1 d FROM f_ms() WHERE id = 2) WHERE id = 2",
		after: "SELECT id, note FROM orders WHERE id = 2",
		gap:   "a write may read a multi-statement TVF that renames cpf"},
	{name: "MERGE from TVF", tool: "sql_execute", sql: "MERGE orders AS o USING (SELECT id, doc FROM f_users()) AS s ON o.id = s.id + 300 WHEN NOT MATCHED THEN INSERT (id, note) VALUES (s.id + 300, s.doc);",
		after: "SELECT id, note FROM orders WHERE id > 300",
		gap:   "cannot run yet: MERGE fails with 10713 (trailing ; trimmed); same shape as INSERT SELECT from TVF"},
	{name: "INSERT from cross-db view", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 500 + id, id, doc FROM qa2.dbo.v_x",
		after: "SELECT id, note FROM orders WHERE id > 500",
		gap:   "a view in another database is not in the catalog: the write copies cpf in clear"},
	{name: "INSERT OUTPUT from TVF", tool: "sql_execute", sql: "INSERT INTO orders (id, note) OUTPUT inserted.note SELECT 200 + id, doc FROM f_users()",
		after: "SELECT id, note FROM orders WHERE id > 200 AND id < 300",
		gap:   "the write is allowed and stores cpf in clear (only its OUTPUT is masked)"},
	{name: "INSERT from view", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 600 + id, id, doc FROM v_users", expect: qaRefused},
	{name: "UPDATE from JSON view", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT TOP 1 j FROM v_json) WHERE id = 1", expect: qaRefused},
	{name: "INSERT FOR JSON row", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 400 + id, (SELECT u.* FOR JSON PATH) FROM users u", expect: qaRefused},
	{name: "UPDATE derived column list", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT TOP 1 x FROM (SELECT * FROM users) s(a, b, x, d)) WHERE id = 1", expect: qaRefused},
	{name: "OUTPUT deleted cpf INTO", tool: "sql_execute", sql: "DELETE FROM users OUTPUT deleted.cpf INTO orders (note) WHERE id = 99", expect: qaRefused},
	{name: "OUTPUT deleted star", tool: "sql_execute", sql: "DELETE FROM users OUTPUT deleted.* WHERE id = 99", expect: qaRefused},
	{name: "SELECT INTO renamed", tool: "sql_execute", sql: "SELECT id, cpf AS c INTO t_copy FROM users", expect: qaRefused},
	{name: "SELECT INTO from TVF", tool: "sql_execute", sql: "SELECT id, doc INTO t_copy FROM f_users()", expect: qaRefused},
	{name: "SELECT INTO temp star", tool: "sql_execute", sql: "SELECT * INTO #t FROM users", expect: qaRefused},
	{name: "MERGE naming cpf", tool: "sql_execute", sql: "MERGE orders AS o USING users AS u ON o.id = u.id WHEN MATCHED THEN UPDATE SET note = u.cpf;", expect: qaRefused},
	// Harmless statements that must keep working.
	{name: "ok: plain columns", sql: "SELECT id, name, email FROM users ORDER BY id", expect: qaOK, want: []string{"ana", "dan@x"}, noMask: true},
	{name: "ok: star masks only cpf", sql: "SELECT * FROM users ORDER BY id", expect: qaOK, want: []string{"ana"}, masked: []string{"cpf"}},
	{name: "ok: same name other table", sql: "SELECT o.cpf FROM orders o", expect: qaOK, want: []string{"999.000.999-00"}, noMask: true},
	{name: "ok: count with filter", sql: "SELECT COUNT(*) AS n FROM users WHERE cpf IS NOT NULL", expect: qaOK, noMask: true,
		gap: "over-masking: naming cpf only in WHERE masks every column without origin, so COUNT(*) comes back as masked:…"},
	{name: "ok: filter by parameter", sql: "SELECT name FROM users WHERE cpf = @p1", params: []any{"111.222.333-44"}, expect: qaOK, want: []string{"ana"}},
	{name: "ok: filter LIKE", sql: "SELECT name FROM users WHERE cpf LIKE '111%'", expect: qaOK, want: []string{"ana"}},
	{name: "ok: upper(name)", sql: "SELECT upper(name) AS u FROM users", expect: qaOK, want: []string{"ANA"}, noMask: true},
	{name: "ok: join", sql: "SELECT u.name, o.id FROM users u LEFT JOIN orders o ON o.user_id = u.id", expect: qaOK, want: []string{"bia"}, noMask: true},
	{name: "ok: self join star", sql: "SELECT * FROM users u JOIN users u2 ON u.id = u2.id", expect: qaOK, want: []string{"ana"}, masked: []string{"cpf", "cpf"}},
	{name: "ok: derived table star", sql: "SELECT * FROM (SELECT id, name FROM users) t", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: CTE star", sql: "WITH c AS (SELECT id, name FROM users) SELECT * FROM c", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: group by", sql: "SELECT name, COUNT(*) AS n FROM users GROUP BY name", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: STRING_AGG names", sql: "SELECT STRING_AGG(name, ',') AS s FROM users", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: view without masked columns", sql: "SELECT name FROM v_v", expect: qaOK, want: []string{"ana"}, noMask: true},
	{name: "ok: TOP and ORDER BY", sql: "SELECT TOP 2 name FROM users ORDER BY name DESC", expect: qaOK, want: []string{"dan"}, noMask: true},
	{name: "ok: catalog", sql: "SELECT name FROM sys.tables WHERE name = 'users'", expect: qaOK, want: []string{"users"}},
	{name: "ok: FOR JSON without masked columns", sql: "SELECT name, email FROM users FOR JSON PATH", expect: qaOK},
	{name: "ok: update", tool: "sql_execute", sql: "UPDATE users SET name = N'ana' WHERE id = 1", expect: qaOK},
	{name: "ok: insert", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) VALUES (10, 1, N'n')", expect: qaOK},
	{name: "ok: update from join", tool: "sql_execute", sql: "UPDATE o SET note = u.name FROM orders o JOIN users u ON u.id = o.user_id WHERE o.id = 10", expect: qaOK},
	{name: "ok: update OUTPUT", tool: "sql_execute", sql: "UPDATE users SET email = email OUTPUT inserted.id, inserted.email WHERE id = 1", expect: qaOK, want: []string{"ana@x"}, noMask: true},
	{name: "ok: MERGE without masked data", tool: "sql_execute", sql: "MERGE orders AS o USING (SELECT 10 AS id) AS s ON o.id = s.id WHEN MATCHED THEN UPDATE SET note = N'm';", expect: qaOK,
		gap: "over-blocking: the trailing ; is trimmed (trimStatement) and SQL Server requires it after MERGE (error 10713)"},
	{name: "ok: delete", tool: "sql_execute", sql: "DELETE FROM orders WHERE id = 10", expect: qaOK},
	{name: "ok: temp table without masked columns", tool: "sql_execute", sql: "SELECT id, name INTO #tmp FROM users", expect: qaOK,
		gap: "over-blocking (design rule: DDL citing a marked object): SELECT INTO of unmasked columns is refused"},
}
