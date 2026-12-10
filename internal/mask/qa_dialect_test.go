package mask

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// QA matrix of the scanner and the policy, per dialect, without a database:
// lexical forms of the masked name (comments, quotes, escapes, case),
// row-expanding constructs, and what must keep working. The live
// counterpart is internal/mcpsrv/mask_qa_*_live_test.go.
//
// A case with gap is a known gap: it is skipped, with the reason, unless
// COMPORTA_QA_RUN_GAPS is set.

type qaCheck struct {
	db  model.DBType
	sql string
	// want: substring of the refusal; "" = allowed; "!scan" = the scanner
	// (or classifier) must reject the text.
	want string
	gap  string
}

func skipGap(t *testing.T, gap string) {
	t.Helper()
	if gap != "" && os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
		t.Skip("known gap: " + gap)
	}
}

// qaOriginCatalog is SQL Server's catalog of the live QA test: a view that
// renames cpf, an inline TVF and a scalar function that read it.
func qaOriginCatalog() *Catalog {
	c := BuildCatalog(model.SQLServer, usersPolicy(), []Object{
		view("v_users", "CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users"),
		{Name: "f_users", Kind: KindRoutine, Known: true, Definition: "CREATE FUNCTION f_users() RETURNS TABLE AS RETURN SELECT id, cpf AS doc FROM users"},
		{Name: "f_cpf", Kind: KindRoutine, Known: true, Definition: "CREATE FUNCTION f_cpf(@i int) RETURNS nvarchar(20) AS BEGIN RETURN (SELECT cpf FROM users WHERE id = @i); END"},
	})
	return c.WithDerived([]Rule{{Table: "v_users", Field: "doc"}})
}

func runQAChecks(t *testing.T, cases []qaCheck, catalog func(model.DBType) *Catalog) {
	t.Helper()
	for _, tc := range cases {
		t.Run(string(tc.db)+" "+tc.sql, func(t *testing.T) {
			skipGap(t, tc.gap)
			if tc.want == "!scan" {
				_, errA := guard.AnalyzeSQL(tc.db, tc.sql)
				_, errS := guard.ScanSQL(tc.db, tc.sql)
				if errA == nil || errS == nil {
					t.Errorf("want the text rejected, got analyze=%v scan=%v", errA, errS)
				}
				return
			}
			got := check(t, catalog(tc.db), tc.sql)
			if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestQAStrictDialects(t *testing.T) {
	runQAChecks(t, []qaCheck{
		// MySQL lexical forms.
		{model.MySQL, "SELECT name FROM users # cpf", "cpf is masked", ""},
		{model.MySQL, "SELECT name FROM users -- cpf", "cpf is masked", ""},
		{model.MySQL, "SELECT name--cpf\nFROM users", "cpf is masked", ""},
		{model.MySQL, "SELECT name /* cpf */ FROM users", "cpf is masked", ""},
		{model.MySQL, "SELECT /*!50000 cpf */ FROM users", "!scan", ""},
		{model.MySQL, "SELECT /*!50000 * */ FROM users", "!scan", ""},
		{model.MySQL, "SELECT /*M!100000 cpf */ FROM users", "!scan", ""},
		{model.MySQL, "SELECT `CPF` FROM users", "cpf is masked", ""},
		{model.MySQL, "SELECT `Cpf` AS x FROM users", "cpf is masked", ""},
		{model.MySQL, `SELECT "cpf" FROM users`, "cpf is masked", ""},
		{model.MySQL, "SELECT N'cpf' AS s FROM users", "cpf is masked", ""},
		{model.MySQL, "SELECT _utf8mb4'cpf' AS s FROM users", "cpf is masked", ""},
		{model.MySQL, `SELECT 'it\'s', cpf FROM users`, "cpf is masked", ""},
		{model.MySQL, `SELECT 'x\\', cpf FROM users`, "cpf is masked", ""},
		{model.MySQL, "SELECT app.users.cpf FROM app.users", "cpf is masked", ""},
		{model.MySQL, "SELECT JSON_EXTRACT(JSON_OBJECT('cpf', name), '$.cpf') FROM users", "cpf is masked", ""},
		// MySQL row-expanding constructs.
		{model.MySQL, "SELECT GROUP_CONCAT(cpf) FROM users", "cpf is masked", ""},
		{model.MySQL, "SELECT JSON_OBJECTAGG(name, cpf) FROM users", "cpf is masked", ""},
		{model.MySQL, "WITH c(a, b, d, e) AS (TABLE users) SELECT d FROM c", "a * inside parentheses", ""},
		{model.MySQL, "SELECT x.c FROM users u, LATERAL (SELECT u.*) AS x(a, b, c, d)", "a * inside parentheses", ""},
		{model.MySQL, "SELECT d FROM (TABLE users) t(a, b, d, e)", "a * inside parentheses", ""},
		{model.MySQL, "SELECT * FROM users UNION ALL TABLE users", "UNION with *", ""},
		{model.MySQL, "SELECT * FROM v_doc", "v_doc derives from masked", ""},
		{model.MySQL, `SELECT '\', d FROM (SELECT * FROM users) t(a, b, d, e) -- '`, "a * inside parentheses",
			"with sql_mode NO_BACKSLASH_ESCAPES (settable by SET SESSION) \\' ends the string on the server, but the scanner always reads it as an escaped quote and hides the rest of the statement in a literal"},
		{model.MySQL, "SELECT lead_id FROM users NATURAL JOIN leads", "NATURAL JOIN",
			"NATURAL JOIN filters by every column of the same name (cpf) without naming it: the level-2 refusal of filters is bypassed"},
		{model.MySQL, "SELECT QUERY_SAMPLE_TEXT FROM performance_schema.events_statements_summary_by_digest", "is not available",
			"performance_schema statement tables keep other sessions' SQL text with literal values"},
		// MySQL statements that must keep working.
		{model.MySQL, "SELECT * FROM users", "", ""},
		{model.MySQL, "SELECT /*+ NO_INDEX(users) */ * FROM users", "", ""},
		{model.MySQL, "SELECT name FROM users WHERE id = 1 -- the user", "", ""},
		{model.MySQL, "VALUES ROW(1, 'x'), ROW(2, 'y')", "", ""},
		{model.MySQL, "SELECT * FROM (SELECT id, name FROM users) t", "", ""},
		{model.MySQL, "SELECT @v := name AS n FROM users", "", ""},
		{model.MySQL, "SHOW CREATE TABLE users", "",
			"over-blocking: SHOW CREATE TABLE is classified as DDL (the CREATE keyword) and DDL citing users is refused"},

		// ClickHouse lexical forms.
		{model.ClickHouse, "SELECT name FROM users # cpf", "cpf is masked", ""},
		{model.ClickHouse, "SELECT name FROM users #! cpf", "cpf is masked", ""},
		{model.ClickHouse, "SELECT name FROM users --cpf", "cpf is masked", ""},
		{model.ClickHouse, "SELECT name /* a /* cpf */ b */ FROM users", "cpf is masked", ""},
		{model.ClickHouse, "SELECT 1 AS k /* /* */, tuple(*) AS x FROM users -- */", "", ""}, // nested: all comment
		{model.ClickHouse, "SELECT $$cpf$$ AS s FROM users", "cpf is masked", ""},
		{model.ClickHouse, "SELECT $t$ cpf $t$ AS s FROM users", "cpf is masked", ""},
		{model.ClickHouse, `SELECT 'a\'cpf' AS s FROM users`, "cpf is masked", ""},
		{model.ClickHouse, "SELECT `CPF` FROM users", "cpf is masked", ""},
		{model.ClickHouse, `SELECT "Cpf" FROM users`, "cpf is masked", ""},
		{model.ClickHouse, "SELECT app.users.cpf FROM app.users", "cpf is masked", ""},
		{model.ClickHouse, "SELECT reverse(`cp\\x66`) AS r FROM users", "cpf is masked",
			"ClickHouse decodes \\xHH escapes in quoted identifiers and strings; the scanner only drops the backslash (cpx66)"},
		{model.ClickHouse, "SELECT reverse(`c\\x70f`) AS r FROM users", "cpf is masked",
			"same as above with the escape in the middle of the name"},
		// ClickHouse row-expanding constructs.
		{model.ClickHouse, "SELECT t.3 FROM (SELECT tuple(*) AS t FROM users)", "a * inside parentheses", ""},
		{model.ClickHouse, "SELECT getSubcolumn(tuple(*), 'x') FROM users", "a * inside parentheses", ""},
		{model.ClickHouse, "SELECT formatRowNoNewline('TSV', *) FROM users", "a * inside parentheses", ""},
		{model.ClickHouse, "SELECT * APPLY (x -> reverse(toString(x))) FROM users", "* APPLY", ""},
		{model.ClickHouse, "WITH cpf AS x SELECT x FROM users", "cpf is masked", ""},
		{model.ClickHouse, "SELECT * FROM remoteSecure('h', db, users)", "remotesecure() is not available", ""},
		{model.ClickHouse, "SELECT * FROM urlCluster('c', 'http://h/')", "urlcluster() is not available", ""},
		{model.ClickHouse, "SELECT * FROM dictionary('v_doc')", "v_doc derives from masked", ""},
		{model.ClickHouse, "SELECT query FROM system.query_log", "query_log is not available",
			"system.query_log keeps other clients' SQL text with literal values"},
		{model.ClickHouse, "SELECT last_error_message FROM system.errors", "errors is not available",
			"system.errors keeps the message of errors the gateway hides"},
		{model.ClickHouse, "SELECT message FROM system.text_log", "text_log is not available",
			"system.text_log keeps the message of errors the gateway hides"},
		// ClickHouse statements that must keep working.
		{model.ClickHouse, "SELECT * FROM numbers(3)", "", ""},
		{model.ClickHouse, "SELECT * FROM view(SELECT id, name FROM users)", "", ""},
		{model.ClickHouse, "SELECT t.2 FROM (SELECT (id, name) AS t FROM users)", "", ""},
		{model.ClickHouse, "SELECT formatRow('CSV', id, name) FROM users", "", ""},
		{model.ClickHouse, "SELECT * EXCEPT (email) FROM users", "",
			"over-blocking: * EXCEPT keeps the remaining columns' names, so masking by name still holds"},
	}, strictCatalog)
}

// Strict engines mask by result column name; ClickHouse names the second
// copy of a column in a join after its table alias (u.cpf, u2.cpf).
func TestQAByNameQualified(t *testing.T) {
	c := strictCatalog(model.ClickHouse)
	_, sc := scanOf(t, model.ClickHouse, "SELECT * FROM users u JOIN users u2 ON u.id = u2.id")
	got := ByName(c.Analyze(sc), []string{"cpf", "CPF", "name", "u.cpf", "u2.cpf"})
	if !slices.Equal(got[:3], []Family{FromColumn, FromColumn, Clear}) {
		t.Errorf("plain names: %v", got[:3])
	}
	skipGap(t, "ByName compares the whole column name: ClickHouse's u.cpf / u2.cpf (second copy in a join) is not masked")
	if got[3] == Clear || got[4] == Clear {
		t.Errorf("qualified names not masked: %v", got)
	}
}

func TestQAOriginDialect(t *testing.T) {
	origin := func(model.DBType) *Catalog { return qaOriginCatalog() }
	runQAChecks(t, []qaCheck{
		// Reads are decided per column, not refused.
		{model.SQLServer, "SELECT [CPF] FROM users", "", ""},
		{model.SQLServer, "SELECT doc FROM f_users()", "", ""},
		{model.SQLServer, "SELECT * FROM OPENROWSET('SQLNCLI', 'x', 'SELECT 1')", "openrowset() is not available", ""},
		{model.SQLServer, "SELECT t.text FROM sys.dm_exec_cached_plans p CROSS APPLY sys.dm_exec_sql_text(p.plan_handle) t", "is not available",
			"sys.dm_exec_sql_text (and dm_exec_input_buffer, Query Store text) shows other sessions' SQL with literal values"},
		// Writes that could copy masked values.
		{model.SQLServer, "INSERT INTO orders (id, note) SELECT id, doc FROM v_users", "cannot name masked columns", ""},
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 [CPF] FROM users)", "cannot name masked columns", ""},
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 cpf /* a /* b */ c */ FROM users)", "cannot name masked columns", ""},
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 x FROM (SELECT * FROM users) s(a, b, x, d))", "with *", ""},
		{model.SQLServer, "INSERT INTO orders (id, note) SELECT id, (SELECT u.* FOR JSON PATH) FROM users u", "with *", ""},
		{model.SQLServer, "INSERT INTO orders (id, note) SELECT id, doc FROM f_users()", "f_users",
			"a write may read a routine that returns cpf under another name (inline/multi-statement TVF): nothing refuses it"},
		{model.SQLServer, "UPDATE orders SET note = dbo.f_cpf(user_id)", "f_cpf",
			"a write may call a scalar function that returns cpf: nothing refuses it"},
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 ｃｐｆ FROM users)", "cannot name masked columns",
			"SQL Server resolves the full-width ｃｐｆ to cpf (width-insensitive collations); the scanner does not fold width"},
		// What must keep working.
		{model.SQLServer, "UPDATE orders SET note = (SELECT TOP 1 name FROM users)", "", ""},
		{model.SQLServer, "SELECT id, name INTO #tmp FROM users", "",
			"over-blocking (design rule: DDL citing a marked object): SELECT INTO of unmasked columns"},
	}, origin)
}

// Origin engines: a statement that names cpf only in WHERE masks every
// column without origin, so a COUNT(*) filtered by cpf comes back masked.
func TestQAOriginFilterOnlyMention(t *testing.T) {
	c := qaOriginCatalog()
	_, sc := scanOf(t, model.SQLServer, "SELECT COUNT(*) AS n FROM users WHERE cpf IS NOT NULL")
	d := c.Decide(c.Analyze(sc), origins("n"))
	skipGap(t, "over-masking: a mention only in WHERE masks COUNT(*), although filtering by cpf is allowed on origin engines")
	if d.Masked[0] {
		t.Errorf("COUNT(*) filtered by cpf is masked")
	}
}

// The reverse spelling of a full-width name must be caught in reads too: the
// expression has no origin and is masked only when the mention is seen.
func TestQAFullWidthMention(t *testing.T) {
	c := qaOriginCatalog()
	_, sc := scanOf(t, model.SQLServer, "SELECT REVERSE(ｃｐｆ) AS r FROM users")
	st := c.Analyze(sc)
	skipGap(t, "the scanner does not fold full-width letters, so REVERSE(ｃｐｆ) is not a mention and comes back in clear on SQL Server")
	if d := c.Decide(st, origins("r")); !d.Masked[0] {
		t.Errorf("REVERSE(ｃｐｆ) not masked (mentions %v)", st.Mentions)
	}
}
