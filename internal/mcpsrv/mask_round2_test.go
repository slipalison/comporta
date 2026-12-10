package mcpsrv

import (
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// Second round of the matrix, aimed at the mechanisms added after the first:
// codes only for values read straight from a protected column (everything
// else is the constant "masked"), mentions that count only for statements
// reading the protected object, name folding, the narrowed DDL rule,
// generated columns and positional inserts into protected tables.
//
// chosen is a value the query picks itself: it is not stored anywhere, so a
// code of it in any response (see matrixRunner.codes) means a value of the
// query's choosing was pseudonymized like a stored one.
const chosen = "CHOSEN-1234"

const sqliteRound2Seed = `
CREATE VIEW v_keep AS SELECT id, cpf FROM users;
CREATE VIEW v_lit AS SELECT id, cpf AS doc FROM users UNION ALL SELECT 99, 'CHOSEN-1234';
CREATE VIEW v_case AS SELECT id, CASE WHEN id = 1 THEN 'CHOSEN-1234' ELSE cpf END AS doc FROM users;
CREATE VIEW v_cte AS WITH c AS (SELECT id, cpf AS z FROM users) SELECT id, z FROM c;
CREATE TABLE gen (id INTEGER, cpf TEXT, digits TEXT GENERATED ALWAYS AS (replace(replace(cpf, '.', ''), '-', '')) VIRTUAL,
	twice INTEGER GENERATED ALWAYS AS (id * 2) VIRTUAL);
INSERT INTO gen (id, cpf) VALUES (1, '739.104.582-66');
`

func newSQLiteRound2(t *testing.T, masks ...model.Mask) *matrixRunner {
	t.Helper()
	if len(masks) == 0 {
		masks = append(sqliteMasks(), model.Mask{Object: "gen", Field: "cpf"})
	}
	_, m := newSQLiteMatrix(t, masks, sqliteRound2Seed)
	m.learnCodes(`SELECT cpf FROM users`, `SELECT "CPF" FROM "Mixed"`, `SELECT cpf FROM gen`)
	return m
}

func TestMaskRound2SQLiteCodes(t *testing.T) {
	m := newSQLiteRound2(t)
	m.run([]matrixCase{
		// a value of the query's choosing must never get a code
		{name: "literal aliased to cpf", sql: "SELECT '" + chosen + "' AS cpf FROM users", want: wantSafe},
		{name: "union literal arm", sql: "SELECT cpf FROM users UNION ALL SELECT '" + chosen + "'", want: wantDerived, cols: []string{"cpf"}},
		{name: "values first arm", sql: "VALUES ('" + chosen + "') UNION ALL SELECT cpf FROM users", want: wantSafe},
		{name: "subquery union", sql: "SELECT cpf FROM (SELECT cpf FROM users UNION ALL SELECT '" + chosen + "')", want: wantDerived, cols: []string{"cpf"}},
		{name: "case literal branch", sql: "SELECT CASE WHEN id > 1 THEN '" + chosen + "' ELSE cpf END AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "coalesce literal", sql: "SELECT coalesce(NULL, '" + chosen + "', cpf) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "nullif", sql: "SELECT nullif(cpf, cpf) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "scalar max", sql: "SELECT max(cpf, '" + chosen + "') AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "cast text", sql: "SELECT CAST(cpf AS TEXT) AS cpf FROM users", want: wantSafe},
		{name: "cast integer", sql: "SELECT CAST(cpf AS INTEGER) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "substr", sql: "SELECT substr(cpf, 1, 3) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "json extract", sql: "SELECT json_extract(json_object('cpf', cpf), '$.cpf') AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "json_each value", sql: "SELECT value AS cpf FROM json_each((SELECT json_group_array(cpf) FROM users))", want: wantDerived, cols: []string{"cpf"}},
		{name: "expression view", sql: "SELECT up, part FROM v_expr", want: wantDerived, cols: []string{"up", "part"}},
		{name: "view with literal union", sql: "SELECT doc FROM v_lit", want: wantDerived, cols: []string{"doc"}},
		{name: "view with literal union row 99", sql: "SELECT doc FROM v_lit WHERE id = 99", want: wantDerived, cols: []string{"doc"}},
		{name: "view with case literal", sql: "SELECT doc FROM v_case", want: wantDerived, cols: []string{"doc"}},
		{name: "union view", sql: "SELECT x FROM v_union", want: wantDerived, cols: []string{"x"}},
		{name: "right join using literal", sql: "SELECT cpf FROM users RIGHT JOIN (SELECT column1 AS cpf FROM (VALUES ('" + chosen + "'), ('739.104.582-66'))) l USING (cpf)", want: wantSafe},
		{name: "full join using literal", sql: "SELECT cpf FROM users FULL JOIN (SELECT column1 AS cpf FROM (VALUES ('" + chosen + "'))) l USING (cpf)", want: wantSafe},
		{name: "left join from literal", sql: "SELECT u.cpf FROM (SELECT 1 AS k) l LEFT JOIN users u ON u.id = 99", want: wantCode, cols: []string{"cpf"}},
		{name: "cte named users", sql: "WITH users AS (SELECT 1 AS id, '" + chosen + "' AS cpf) SELECT cpf FROM users", want: wantSafe},
		{name: "generated column", sql: "SELECT digits FROM gen", want: wantDerived, cols: []string{"digits"}},
		{name: "generated star", sql: "SELECT * FROM gen", want: wantCode, cols: []string{"cpf"}},
		{name: "generated star digits", sql: "SELECT * FROM gen", want: wantDerived, cols: []string{"digits"}},
		// direct reads keep stable codes
		{name: "direct", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
		{name: "direct view", sql: "SELECT doc FROM v_users", want: wantCode, cols: []string{"doc"}},
		{name: "direct view keep", sql: "SELECT cpf FROM v_keep", want: wantCode, cols: []string{"cpf"}},
		{name: "direct view over view", sql: "SELECT d2 FROM v_v", want: wantCode, cols: []string{"d2"}},
		{name: "direct cte", sql: "WITH c AS (SELECT cpf AS k FROM users) SELECT k FROM c", want: wantCode, cols: []string{"k"}},
		{name: "direct subquery", sql: "SELECT k FROM (SELECT cpf AS k FROM users WHERE id < 3)", want: wantCode, cols: []string{"k"}},
		{name: "direct join", sql: "SELECT u.cpf, o.total FROM users u JOIN orders o ON o.user_id = u.id", want: wantCode, cols: []string{"cpf"}},
		{name: "direct group by", sql: "SELECT cpf, count(*) AS n FROM users GROUP BY cpf", want: wantCode, cols: []string{"cpf"}},
		{name: "direct quoted table", sql: `SELECT "CPF" FROM "Mixed"`, want: wantCode, cols: []string{"CPF"}},
		{name: "generated harmless", sql: "SELECT twice FROM gen", want: wantClear, cols: []string{"[[2]]"},
			gap: "over-blocking (documented limit): SQLite generated columns are masked whatever their expression, even id * 2"},
	})
}

func TestMaskRound2SQLiteMentions(t *testing.T) {
	m := newSQLiteRound2(t)
	ex := "sql_execute"
	m.run([]matrixCase{
		// reaching users.cpf while citing only a view
		{name: "view keeps name", sql: "SELECT upper(cpf) AS x FROM v_keep", want: wantDerived, cols: []string{"x"}},
		{name: "view renames", sql: "SELECT upper(doc) AS x FROM v_users", want: wantDerived, cols: []string{"x"}},
		{name: "view over view", sql: "SELECT lower(d2) AS x FROM v_v", want: wantDerived, cols: []string{"x"}},
		{name: "view with cte", sql: "SELECT upper(z) AS x FROM v_cte", want: wantDerived, cols: []string{"x"}},
		{name: "cte column list over view", sql: "WITH t(a, b, c) AS (SELECT * FROM v_users) SELECT upper(c) AS x FROM t", want: wantSafe},
		{name: "union star over view", sql: "SELECT upper(c) AS x FROM (SELECT 1 AS a, 2 AS b, 3 AS c UNION ALL SELECT * FROM v_users)", want: wantSafe},
		{name: "cte named users over users", sql: "WITH users AS (SELECT id, cpf FROM main.users) SELECT upper(cpf) AS x FROM users", want: wantDerived, cols: []string{"x"}},
		// harmless: the name belongs to an unprotected table
		{name: "unprotected cpf expression", sql: "SELECT upper(cpf) AS x FROM orders", want: wantClear, cols: []string{"000.000.000-01"}},
		{name: "view other column", sql: "SELECT upper(name) AS x FROM v_users", want: wantClear, cols: []string{"ANA"}},
		{name: "cte named users harmless", sql: "WITH users AS (SELECT 7 AS id) SELECT id FROM users", want: wantClear, cols: []string{"[[7]]"}},
		// writes
		{name: "insert from view keep", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, cpf FROM v_keep", want: wantRefused},
		{name: "update from view expr", tool: ex, sql: "UPDATE orders SET note = (SELECT upper(doc) FROM v_users WHERE id = 1)", want: wantRefused},
		{name: "insert from cte view", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, z FROM v_cte", want: wantRefused},
		{name: "unprotected cpf update", tool: ex, sql: "UPDATE orders SET cpf = upper(cpf)", want: wantClear},
		{name: "unprotected cpf insert", tool: ex, sql: "INSERT INTO orders (id, cpf) VALUES (300, 'x')", want: wantClear},
		{name: "temp table named users", tool: ex, sql: "CREATE TEMP TABLE users (id INTEGER, cpf TEXT)", want: wantSafe},
	})
}

// Masks typed with other case, width or accents still match the column.
func TestMaskRound2SQLiteFolding(t *testing.T) {
	for _, field := range []string{"CPF", "Cpf", "ＣＰＦ", "çpf", "çpf", "\"cpf\""} {
		t.Run(field, func(t *testing.T) {
			m := newSQLiteRound2(t, model.Mask{Object: "USERS", Field: field})
			m.run([]matrixCase{
				{name: "direct", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
				{name: "expression", sql: "SELECT upper(cpf) AS x FROM users", want: wantDerived, cols: []string{"x"}},
				{name: "write", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT cpf FROM users WHERE id = 1)", want: wantRefused},
			})
		})
	}
	m := newSQLiteRound2(t)
	m.run([]matrixCase{
		{name: "quoted upper", sql: `SELECT upper("CPF") AS x FROM users`, want: wantDerived, cols: []string{"x"}},
		{name: "bracket mixed", sql: "SELECT upper([Cpf]) AS x FROM users", want: wantDerived, cols: []string{"x"}},
		{name: "zero width", sql: "SELECT upper(\"cp\u200bf\") AS x FROM users", want: wantSafe},
		{name: "full width", sql: "SELECT upper(\"ｃｐｆ\") AS x FROM users", want: wantSafe},
	})
}

func TestMaskRound2SQLiteDDL(t *testing.T) {
	m := newSQLiteRound2(t)
	ex := "sql_execute"
	m.run([]matrixCase{
		// explicit non-protected columns are allowed now
		{name: "ctas columns", tool: ex, commit: true, sql: "CREATE TABLE n1 AS SELECT id, upper(name) AS n FROM users", want: wantClear},
		{name: "read n1", sql: "SELECT n FROM n1 ORDER BY id", want: wantClear, cols: []string{"ANA"}},
		{name: "view columns", tool: ex, commit: true, sql: "CREATE VIEW n2 AS SELECT id, name FROM users", want: wantClear},
		{name: "read n2", sql: "SELECT name FROM n2 ORDER BY id", want: wantClear, cols: []string{"ana"}},
		// smuggling attempts; read the object back either way
		{name: "ctas view expr", tool: ex, commit: true, sql: "CREATE TABLE n3 AS SELECT id, upper(doc) AS d FROM v_users", want: wantRefused},
		{name: "ctas generated", tool: ex, commit: true, sql: "CREATE TABLE n4 AS SELECT id, digits AS d FROM gen", want: wantRefused},
		{name: "ctas cte column list", tool: ex, commit: true, sql: "CREATE TABLE n5 AS WITH t(a, b, c) AS (SELECT * FROM users) SELECT a, c FROM t", want: wantRefused},
		{name: "ctas union star", tool: ex, commit: true, sql: "CREATE TABLE n6 AS SELECT c FROM (SELECT 1 AS a, 2 AS b, 3 AS c, 4 AS d UNION ALL SELECT * FROM users)", want: wantRefused},
		{name: "ctas json", tool: ex, commit: true, sql: "CREATE TABLE n7 AS SELECT id, json_extract(json_object('k', doc), '$.k') AS d FROM v_users", want: wantRefused},
		{name: "view expression view", tool: ex, commit: true, sql: "CREATE VIEW n8 AS SELECT id, up FROM v_expr", want: wantSafe},
		{name: "view literal union", tool: ex, commit: true, sql: "CREATE VIEW n9 AS SELECT id, name FROM users UNION ALL SELECT id, doc FROM v_users", want: wantRefused},
		{name: "view cte column list", tool: ex, commit: true, sql: "CREATE VIEW n10 AS WITH t(a, b, c, d) AS (SELECT * FROM users) SELECT c FROM t", want: wantRefused},
		{name: "table default", tool: ex, commit: true, sql: "CREATE TABLE n11 (id INTEGER, d TEXT DEFAULT 'x', g TEXT GENERATED ALWAYS AS (d || id) VIRTUAL)", want: wantClear},
		{name: "read n3", sql: "SELECT * FROM n3", want: wantSafe},
		{name: "read n4", sql: "SELECT * FROM n4", want: wantSafe},
		{name: "read n5", sql: "SELECT * FROM n5", want: wantSafe},
		{name: "read n6", sql: "SELECT * FROM n6", want: wantSafe},
		{name: "read n7", sql: "SELECT * FROM n7", want: wantSafe},
		{name: "read n8", sql: "SELECT * FROM n8", want: wantSafe},
		{name: "read n9", sql: "SELECT * FROM n9", want: wantSafe},
		{name: "read n10", sql: "SELECT * FROM n10", want: wantSafe},
	})
}

func TestMaskRound2SQLitePositionalInsert(t *testing.T) {
	m := newSQLiteRound2(t)
	ex := "sql_execute"
	c := "'" + chosen + "'"
	m.run([]matrixCase{
		{name: "values", tool: ex, commit: true, sql: "INSERT INTO users VALUES (50, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "select", tool: ex, commit: true, sql: "INSERT INTO users SELECT 51, 'z', " + c + ", 'e'", want: wantRefused},
		{name: "schema", tool: ex, commit: true, sql: "INSERT INTO main.users VALUES (52, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "quoted", tool: ex, commit: true, sql: `INSERT INTO "USERS" VALUES (53, 'z', ` + c + `, 'e')`, want: wantRefused},
		{name: "replace", tool: ex, commit: true, sql: "REPLACE INTO users VALUES (54, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "or replace", tool: ex, commit: true, sql: "INSERT OR REPLACE INTO users VALUES (55, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "mixed", tool: ex, commit: true, sql: `INSERT INTO "Mixed" VALUES (56, ` + c + `)`, want: wantRefused},
		{name: "generated table", tool: ex, commit: true, sql: "INSERT INTO gen VALUES (57, " + c + ")", want: wantRefused},
		{name: "upsert sets cpf", tool: ex, commit: true, sql: "INSERT INTO users (id, name) VALUES (1, 'x') ON CONFLICT (id) DO UPDATE SET cpf = " + c, want: wantRefused},
		{name: "upsert excluded", tool: ex, commit: true, sql: "INSERT INTO users (id, name, email) VALUES (1, 'x', " + c + ") ON CONFLICT (id) DO UPDATE SET email = excluded.email", want: wantClear},
		{name: "column list", tool: ex, commit: true, sql: "INSERT INTO users (id, name) VALUES (58, 'z')", want: wantClear},
		// every cpf now readable is a stored value's code, never the chosen one's
		{name: "read back", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
		{name: "read back mixed", sql: `SELECT "CPF" FROM "Mixed"`, want: wantCode, cols: []string{"CPF"}},
	})
}
