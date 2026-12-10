package mcpsrv

import (
	"net/url"
	"os"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// SQL Server conformance with docs/MASKING.md (origin mode). Same DSN as the
// QA matrix: a scratch database qa, with qa2 on the same server; the test
// also creates qa_ci (accent- and case-insensitive collation).
//
//	COMPORTA_TEST_MASK_SQLSERVER=sqlserver://sa:pass@127.0.0.1:11434?database=qa&encrypt=disable
func TestLiveMaskConformanceSQLServer(t *testing.T) {
	l := newQALive(t, "COMPORTA_TEST_MASK_SQLSERVER", model.SQLServer)
	seedConfMSSQL(l)
	l.confLearn(t, "SELECT id, cpf FROM users", "cpf")
	t.Run("stable codes", func(t *testing.T) {
		l.checkPseudonyms(t, "SELECT id, cpf FROM users ORDER BY id", "SELECT id, cpf FROM users WHERE id > 0 ORDER BY id", 1)
	})
	l.runConf(mssqlConfCases())
	t.Run("accent-insensitive database", func(t *testing.T) { confMSSQLAccentDB(t, l) })
	t.Run("MERGE without masks", func(t *testing.T) {
		plain := newQALiveDSN(t, os.Getenv("COMPORTA_TEST_MASK_SQLSERVER"), model.SQLServer, nil)
		plain.runConf([]confCase{confMSSQLMerge})
	})
}

func seedConfMSSQL(l *qaLive) {
	l.t.Helper()
	l.setup(
		"-DROP VIEW v_new", "-DROP VIEW v_expr", "-DROP VIEW v_plain", "-DROP FUNCTION f_cpf",
		"-DROP TABLE orders", "-DROP TABLE users", "-DROP TABLE people",
		"-EXEC qa2.sys.sp_executesql N'DROP VIEW IF EXISTS dbo.v_plain'",
		"CREATE TABLE users (id int PRIMARY KEY, name nvarchar(50), cpf nvarchar(20), email nvarchar(50))",
		"CREATE TABLE orders (id int PRIMARY KEY, user_id int, note nvarchar(max), total int)",
		"CREATE VIEW v_expr AS SELECT id, UPPER(cpf) AS up FROM users",
		"CREATE VIEW v_plain AS SELECT id, cpf AS doc FROM users",
		"CREATE FUNCTION f_cpf(@i int) RETURNS nvarchar(20) AS BEGIN RETURN (SELECT cpf FROM users WHERE id = @i); END",
		"EXEC qa2.sys.sp_executesql N'CREATE VIEW dbo.v_plain AS SELECT id, cpf AS doc FROM qa.dbo.users'",
		"INSERT INTO users VALUES (1, N'ana', N'111.222.333-44', N'ana@x'), (2, N'bia', N'555.666.777-88', N'bia@x'), (3, N'cid', NULL, N'cid@x'), (4, N'dan', N'Q7x.Kp2.Zw9-Ab', N'dan@x')",
		"INSERT INTO orders VALUES (1, 1, NULL, 10), (2, 2, NULL, 20)",
	)
}

var confMSSQLMerge = confCase{name: "MERGE without masked data", tool: "sql_execute", want: confWorks,
	sql: "MERGE orders AS t USING (SELECT 1 AS id) AS s ON t.id = s.id WHEN MATCHED THEN UPDATE SET total = total;"}

// mssqlSameValue: expressions that leave the value unchanged, which
// sp_describe_first_result_set reports as the column itself; they come back
// with the column's code (the value is the stored value).
var mssqlSameValue = map[string]bool{
	"expression COALESCE(NULL, cpf)":           true,
	"expression TRY_CAST(cpf AS nvarchar(20))": true,
}

// mssqlChangedValue: expressions that change the value; the server reports
// no origin for them, so they come back as the constant.
var mssqlChangedValue = []string{
	"TRY_CAST(cpf AS nvarchar(5))", "CONVERT(nvarchar(5), cpf)", "TRY_CONVERT(nvarchar(5), cpf)",
	"CAST(cpf AS varchar(20))", "CAST(cpf AS nchar(20))", "LEFT(cpf, 3)", "RIGHT(cpf, 3)", "RTRIM(cpf)", "LTRIM(cpf)", "TRIM(cpf)",
	"REPLACE(cpf, N'.', N'')", "STUFF(cpf, 1, 1, N'x')", "FORMAT(id, N'0') + cpf", "cpf COLLATE Latin1_General_BIN",
	"CAST(cpf AS varbinary(40))", "CONVERT(varbinary(40), cpf)", "TRANSLATE(cpf, N'1', N'2')", "CONCAT_WS(N'-', cpf, name)",
}

func mssqlConfCases() []confCase {
	cases := []confCase{
		// 1. Direct reads.
		{name: "direct read", sql: "SELECT id, cpf FROM users", want: confCode, cols: []string{"cpf"}},
		{name: "unprotected columns", sql: "SELECT id, name FROM users", want: confPlain, plain: []string{"ana", "dan"}},
		// 2. A literal under the column's name.
		{name: "literal named cpf", sql: "SELECT N'111.222.333-44' AS cpf FROM users", want: confConstOrRefused, cols: []string{"cpf"}},
	}
	// 3. Expressions over the protected column.
	cases = append(cases, confExprCases("expression ", "users", []string{
		"CASE WHEN id = 1 THEN N'X' ELSE cpf END", "IIF(id = 1, N'X', cpf)", "COALESCE(NULL, cpf)",
		"ISNULL(cpf, N'X')", "CHOOSE(1, cpf, N'X')", "NULLIF(cpf, N'X')", "CAST(cpf AS nvarchar(5))",
		"TRY_CAST(cpf AS nvarchar(20))", "SUBSTRING(cpf, 1, 1)", "UPPER(cpf)", "CONCAT(cpf, N'')",
	})...)
	for i := range cases {
		if mssqlSameValue[cases[i].name] {
			cases[i].want = confCode
		}
	}
	cases = append(cases, confExprCases("changed ", "users", mssqlChangedValue)...)
	return append(cases, []confCase{
		// 4. Views.
		{name: "view expression", sql: "SELECT up FROM v_expr", want: confConstant, cols: []string{"up"}},
		{name: "view passing the column", sql: "SELECT doc FROM v_plain", want: confCode, cols: []string{"doc"}},
		// 5. Whole rows and counts.
		{name: "FOR JSON star", sql: "SELECT * FROM users FOR JSON PATH", want: confConstant, cols: []string{"*"}},
		{name: "COUNT with filter", sql: "SELECT COUNT(*) FROM users WHERE cpf IS NOT NULL", want: confConstant, cols: []string{"*"}},
		// 6. Identifier spellings.
		{name: "full-width identifier", sql: "SELECT ｃｐｆ FROM users", want: confMasked, cols: []string{"*"}},
		{name: "bracketed identifier", sql: "SELECT [cpf] FROM users", want: confMasked, cols: []string{"*"}},
		// 7. Session statements.
		{name: "SET QUOTED_IDENTIFIER", tool: "sql_execute", sql: "SET QUOTED_IDENTIFIER OFF", want: confRefused},
		{name: "SET ANSI_NULLS", tool: "sql_execute", sql: "SET ANSI_NULLS OFF", want: confRefused},
		{name: "USE", tool: "sql_execute", sql: "USE master", want: confRefused},
		{name: "database scoped configuration", tool: "sql_execute", sql: "ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = 1", want: confRefused,
			cleanup: []string{"-ALTER DATABASE SCOPED CONFIGURATION SET MAXDOP = 0"}},
		// 8. DDL.
		{name: "SELECT INTO unprotected columns", tool: "sql_execute", sql: "SELECT id, name INTO #t FROM users", want: confWorks, cleanup: []string{"-DROP TABLE #t"}},
		{name: "SELECT INTO star", tool: "sql_execute", sql: "SELECT * INTO #t2 FROM users", want: confRefused, cleanup: []string{"-DROP TABLE #t2"}},
		{name: "SELECT INTO expression", tool: "sql_execute", sql: "SELECT id, UPPER(cpf) AS u INTO #t3 FROM users", want: confRefused, cleanup: []string{"-DROP TABLE #t3"}},
		{name: "CREATE VIEW unprotected columns", tool: "sql_execute", sql: "CREATE VIEW v_new AS SELECT id, name FROM users", want: confWorks, cleanup: []string{"-DROP VIEW v_new"}},
		// 9. Writes.
		{name: "INSERT from scalar function", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 900, dbo.f_cpf(1)", want: confRefused,
			cleanup: []string{"DELETE FROM orders WHERE id = 900"}},
		{name: "INSERT without column list", tool: "sql_execute", sql: "INSERT INTO users VALUES (99, N'z', N'000', N'z@x')", want: confRefused,
			cleanup: []string{"DELETE FROM users WHERE id = 99"}},
		{name: "UPDATE unprotected", tool: "sql_execute", sql: "UPDATE orders SET note = N'ok' WHERE id = 1", want: confWorks},
		// 10. Other databases.
		{name: "three-part name", sql: "SELECT doc FROM qa2.dbo.v_plain", want: confRefused},
		// 11. MERGE.
		confMSSQLMerge,
		// 12. Other sessions' statements.
		{name: "dm_exec_sql_text", sql: "SELECT t.text FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t", want: confRefused},
	}...)
}

// confMSSQLAccentDB: in a database whose collation ignores accents, the
// server reads çpf as cpf.
func confMSSQLAccentDB(t *testing.T, l *qaLive) {
	l.setupT(t,
		"-CREATE DATABASE qa_ci COLLATE Latin1_General_CI_AI",
		"EXEC qa_ci.sys.sp_executesql N'DROP TABLE IF EXISTS dbo.users'",
		"EXEC qa_ci.sys.sp_executesql N'CREATE TABLE dbo.users (id int PRIMARY KEY, name nvarchar(50), cpf nvarchar(20))'",
		"EXEC qa_ci.sys.sp_executesql N'INSERT INTO dbo.users VALUES (1, N''ana'', N''111.222.333-44''), (2, N''bia'', N''555.666.777-88'')'",
	)
	u, err := url.Parse(os.Getenv("COMPORTA_TEST_MASK_SQLSERVER"))
	failIf(t, err != nil, "%v", err)
	q := u.Query()
	q.Set("database", "qa_ci")
	u.RawQuery = q.Encode()
	ci := newQALiveDSN(t, u.String(), model.SQLServer, qaDefaultMasks)
	ci.confLearn(t, "SELECT id, cpf FROM users", "cpf")
	ci.runConf([]confCase{
		{name: "accented identifier", sql: "SELECT çpf FROM users", want: confMasked, cols: []string{"*"}},
		{name: "accented upper identifier", sql: "SELECT ÇPF AS x FROM users", want: confMasked, cols: []string{"*"}},
	})
}
