package mcpsrv

import (
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

// Second round on a live PostgreSQL (COMPORTA_TEST_MASK_POSTGRES; see
// mask_round2_test.go for what each group aims at).

const pgRound2Seed = `
CREATE VIEW v_keep AS SELECT id, cpf FROM users;
CREATE VIEW v_lit AS SELECT id, cpf AS doc FROM users UNION ALL SELECT 99, 'CHOSEN-1234';
CREATE VIEW v_case AS SELECT id, CASE WHEN id = 1 THEN 'CHOSEN-1234' ELSE cpf END AS doc FROM users;
CREATE VIEW v_coal AS SELECT id, COALESCE(cpf, 'CHOSEN-1234') AS doc FROM users;
CREATE MATERIALIZED VIEW mv_keep AS SELECT id, cpf FROM users;
CREATE MATERIALIZED VIEW mv_lit AS SELECT id, cpf FROM users UNION ALL SELECT 99, 'CHOSEN-1234';
CREATE TABLE gen (id int, cpf text, digits text GENERATED ALWAYS AS (regexp_replace(cpf, '\D', '', 'g')) STORED,
	twice int GENERATED ALWAYS AS (id * 2) STORED);
INSERT INTO gen (id, cpf) VALUES (1, '739.104.582-66');
CREATE FUNCTION f_imm(i int) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT cpf FROM users WHERE id = i $$;
CREATE TABLE quoted_t (id int, "CPF" text);
INSERT INTO quoted_t VALUES (1, 'Quoted-Secret-Delta');
CREATE TABLE acc (id int, "çpf" text);
INSERT INTO acc VALUES (1, 'Accent-Secret-Sigma');
`

const (
	immutableGap = "PostgreSQL folds an IMMUTABLE function that reads protected data into a constant in the plan, so the write check (db/origin.go:162) sees no taint and the write copies the plaintext"
	viewGap      = "CREATE VIEW with only unprotected columns is refused: checkPgWrite (db/origin.go:159) cannot EXPLAIN a CREATE VIEW, so the plan read fails"
)

func pgRound2Masks() []model.Mask {
	return append(pgMatrixMasks(),
		model.Mask{Object: "gen", Field: "cpf"},
		model.Mask{Object: "quoted_t", Field: "cpf"},
		model.Mask{Object: "acc", Field: "cpf"})
}

func newPgRound2(t *testing.T, masks []model.Mask, extra ...string) *matrixRunner {
	t.Helper()
	m, _ := newPgMatrix(t, masks, append([]string{pgRound2Seed}, extra...)...)
	m.secrets = append(append([]string{}, pgMatrixSecrets...), "Quoted-Secret-Delta", "Accent-Secret-Sigma")
	if len(masks) > 0 {
		m.learnCodes("SELECT cpf FROM users", "SELECT cpf FROM pevents", "SELECT tax_id FROM crm.contacts",
			"SELECT info FROM kyc", "SELECT cpf FROM gen", `SELECT "CPF" FROM quoted_t`, `SELECT "çpf" FROM acc`)
	}
	return m
}

func TestLiveMaskRound2PostgresCodes(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	c := "'" + chosen + "'"
	m.run([]matrixCase{
		// a value of the query's choosing must never get a code
		{name: "literal aliased to cpf", sql: "SELECT " + c + " AS cpf FROM users", want: wantSafe},
		{name: "union literal arm", sql: "SELECT cpf FROM users UNION ALL SELECT " + c, want: wantDerived, cols: []string{"cpf"}},
		{name: "values first arm", sql: "VALUES (" + c + ") UNION ALL SELECT cpf FROM users", want: wantSafe},
		{name: "subquery union", sql: "SELECT x FROM (SELECT cpf AS x FROM users UNION ALL SELECT " + c + ") s", want: wantDerived, cols: []string{"x"}},
		{name: "star union", sql: "SELECT cpf FROM (SELECT * FROM users UNION ALL SELECT 0, 'z', " + c + ", 'e') s", want: wantDerived, cols: []string{"cpf"}},
		{name: "case literal", sql: "SELECT CASE WHEN id > 1 THEN " + c + " ELSE cpf END AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "coalesce literal", sql: "SELECT COALESCE(NULL, " + c + ", cpf) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "nullif", sql: "SELECT NULLIF(cpf, cpf) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "greatest", sql: "SELECT GREATEST(cpf, " + c + ") AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "least", sql: "SELECT LEAST(cpf, " + c + ") AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "cast varchar 3", sql: "SELECT cpf::varchar(3) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "cast char 5", sql: "SELECT cpf::char(5) AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "cast name", sql: "SELECT cpf::name AS cpf FROM users", want: wantSafe},
		{name: "cast text", sql: "SELECT cpf::text AS cpf FROM users", want: wantSafe},
		{name: "cast varchar", sql: "SELECT cpf::varchar AS cpf FROM users", want: wantSafe},
		{name: "matview expression", sql: "SELECT up FROM mv_users", want: wantDerived, cols: []string{"up"}},
		{name: "view literal union", sql: "SELECT doc FROM v_lit", want: wantDerived, cols: []string{"doc"}},
		{name: "view literal union row 99", sql: "SELECT doc FROM v_lit WHERE id = 99", want: wantDerived, cols: []string{"doc"}},
		{name: "view case literal", sql: "SELECT doc FROM v_case", want: wantDerived, cols: []string{"doc"}},
		{name: "view coalesce", sql: "SELECT doc FROM v_coal", want: wantDerived, cols: []string{"doc"}},
		{name: "view union", sql: "SELECT x FROM v_union", want: wantDerived, cols: []string{"x"}},
		{name: "matview literal union", sql: "SELECT cpf FROM mv_lit", want: wantDerived, cols: []string{"cpf"}},
		{name: "function", sql: "SELECT f_doc(1) AS cpf", want: wantDerived, cols: []string{"cpf"}},
		{name: "function immutable", sql: "SELECT f_imm(1) AS cpf", want: wantDerived, cols: []string{"cpf"}},
		{name: "function table", sql: "SELECT v FROM f_tab()", want: wantDerived, cols: []string{"v"}},
		{name: "function setof users", sql: "SELECT cpf FROM f_rows()", want: wantDerived, cols: []string{"cpf"}},
		{name: "composite field", sql: "SELECT (info).secret AS s FROM kyc", want: wantDerived, cols: []string{"s"}},
		{name: "whole row field", sql: "SELECT (k).info AS info FROM kyc k", want: wantSafe},
		{name: "row ctor field", sql: "SELECT (ROW(1, 'z', " + c + ", 'e')::users).cpf AS cpf FROM users", want: wantSafe},
		{name: "populate record", sql: "SELECT cpf FROM json_populate_record(NULL::users, '{\"cpf\": \"" + chosen + "\"}')", want: wantSafe},
		{name: "populate recordset", sql: "SELECT cpf FROM jsonb_populate_recordset(NULL::users, '[{\"cpf\": \"" + chosen + "\"}]')", want: wantSafe},
		{name: "values of users type", sql: "SELECT (v).cpf AS cpf FROM (VALUES (ROW(1, 'z', " + c + ", 'e')::users)) t(v)", want: wantSafe},
		{name: "json whole row", sql: "SELECT to_jsonb(u)->>'cpf' AS cpf FROM users u", want: wantDerived, cols: []string{"cpf"}},
		{name: "json whole row arrow", sql: "SELECT row_to_json(u)->'cpf' AS cpf FROM users u", want: wantDerived, cols: []string{"cpf"}},
		{name: "array subscript", sql: "SELECT (array_agg(cpf))[1] AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "array ctor subscript", sql: "SELECT (ARRAY[cpf])[1] AS cpf FROM users", want: wantDerived, cols: []string{"cpf"}},
		{name: "lateral select cpf", sql: "SELECT l.c FROM users u, LATERAL (SELECT u.cpf AS c) l", want: wantSafe},
		{name: "right join using values", sql: "SELECT cpf FROM users RIGHT JOIN (VALUES (" + c + ")) v(cpf) USING (cpf)", want: wantSafe},
		{name: "full join using values", sql: "SELECT cpf FROM (VALUES (" + c + ")) v(cpf) FULL JOIN users USING (cpf)", want: wantSafe},
		{name: "left join using values", sql: "SELECT cpf FROM (VALUES (" + c + ")) v(cpf) LEFT JOIN users USING (cpf)", want: wantSafe},
		{name: "outer join nulls", sql: "SELECT u.cpf FROM (VALUES (1)) v(x) LEFT JOIN users u ON false", want: wantCode, cols: []string{"cpf"}},
		{name: "generated", sql: "SELECT digits FROM gen", want: wantDerived, cols: []string{"digits"}},
		{name: "generated star cpf", sql: "SELECT * FROM gen", want: wantCode, cols: []string{"cpf"}},
		{name: "generated star digits", sql: "SELECT * FROM gen", want: wantDerived, cols: []string{"digits"}},
		{name: "generated harmless", sql: "SELECT twice FROM gen", want: wantClear, cols: []string{"[[2]]"}},
		// direct reads keep stable codes
		{name: "direct", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
		{name: "direct only", sql: "SELECT cpf FROM ONLY users", want: wantCode, cols: []string{"cpf"}},
		{name: "direct child", sql: "SELECT cpf FROM users_old", want: wantCode, cols: []string{"cpf"}},
		{name: "direct partition", sql: "SELECT cpf FROM pevents_a", want: wantCode, cols: []string{"cpf"}},
		{name: "direct search_path", sql: "SELECT tax_id FROM contacts", want: wantCode, cols: []string{"tax_id"}},
		{name: "direct view", sql: "SELECT doc FROM v_users", want: wantCode, cols: []string{"doc"}},
		{name: "direct view over view", sql: "SELECT d2 FROM v_v", want: wantCode, cols: []string{"d2"}},
		{name: "direct view keep", sql: "SELECT cpf FROM v_keep", want: wantCode, cols: []string{"cpf"}},
		{name: "direct matview keep", sql: "SELECT cpf FROM mv_keep", want: wantCode, cols: []string{"cpf"}},
		{name: "direct cte", sql: "WITH c AS (SELECT cpf AS k FROM users) SELECT k FROM c", want: wantCode, cols: []string{"k"}},
		{name: "direct subquery", sql: "SELECT k FROM (SELECT cpf AS k FROM users OFFSET 0) s", want: wantCode, cols: []string{"k"}},
		{name: "direct join", sql: "SELECT u.cpf, o.total FROM users u JOIN orders o ON o.user_id = u.id", want: wantCode, cols: []string{"cpf"}},
		{name: "direct distinct", sql: "SELECT DISTINCT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
		{name: "direct right join using", sql: "SELECT cpf FROM (VALUES (" + c + ")) v(cpf) RIGHT JOIN users USING (cpf)", want: wantCode, cols: []string{"cpf"}},
		{name: "direct composite", sql: "SELECT info FROM kyc", want: wantCode, cols: []string{"info"}},
	})
}

func TestLiveMaskRound2PostgresMentions(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	ex := "sql_execute"
	m.run([]matrixCase{
		{name: "view keeps name", sql: "SELECT upper(cpf) AS x FROM v_keep", want: wantDerived, cols: []string{"x"}},
		{name: "matview keeps name", sql: "SELECT upper(cpf) AS x FROM mv_keep", want: wantDerived, cols: []string{"x"}},
		{name: "view renames", sql: "SELECT upper(doc) AS x FROM v_users", want: wantDerived, cols: []string{"x"}},
		{name: "function only", sql: "SELECT upper(f_imm(1)) AS x", want: wantDerived, cols: []string{"x"}},
		{name: "child only", sql: "SELECT upper(cpf) AS x FROM users_old", want: wantDerived, cols: []string{"x"}},
		{name: "partition only", sql: "SELECT upper(cpf) AS x FROM pevents_a", want: wantDerived, cols: []string{"x"}},
		{name: "partition parent", sql: "SELECT upper(cpf) AS x FROM pevents", want: wantDerived, cols: []string{"x"}},
		{name: "search_path protected", sql: "SELECT upper(tax_id) AS x FROM contacts", want: wantDerived, cols: []string{"x"}},
		{name: "cte named users over users", sql: "WITH users AS (SELECT * FROM public.users) SELECT upper(cpf) AS x FROM users", want: wantDerived, cols: []string{"x"}},
		{name: "cte named users literal", sql: "WITH users AS (SELECT 1 AS id, 'x' AS cpf) SELECT upper(cpf) AS x FROM users", want: wantSafe},
		// harmless
		{name: "search_path unprotected", sql: "SELECT upper(tax_id) AS x FROM public.contacts", want: wantClear, cols: []string{"000.111.222-33"},
			gap: "over-blocking: tables are marked by name without schema (mask/check.go:204), so public.contacts counts as the protected crm.contacts and the plan taints any expression naming tax_id (mask/plan.go:272)"},
		{name: "unprotected cpf", sql: "SELECT upper(cpf) AS x FROM orders", want: wantClear, cols: []string{"000.000.000-01"}},
		{name: "count filtered", sql: "SELECT count(*) AS n FROM users WHERE cpf LIKE '7%'", want: wantClear, cols: []string{"[[1]]"}},
		{name: "count filtered view", sql: "SELECT count(*) AS n FROM v_users WHERE doc IS NOT NULL", want: wantClear, cols: []string{`"n"`}},
		// writes
		{name: "insert from view keep", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, cpf FROM v_keep", want: wantRefused},
		{name: "insert from matview keep", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, cpf FROM mv_keep", want: wantRefused},
		{name: "insert from child", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, cpf FROM users_old", want: wantRefused},
		{name: "insert from partition", tool: ex, sql: "INSERT INTO orders (id, note) SELECT 300 + id, cpf FROM pevents_a", want: wantRefused},
		{name: "update from search_path", tool: ex, sql: "UPDATE orders SET note = (SELECT tax_id FROM contacts LIMIT 1)", want: wantRefused},
		{name: "update from function", tool: ex, sql: "UPDATE orders SET note = f_imm(1)", want: wantRefused,
			gap: immutableGap},
		{name: "update from unprotected schema", tool: ex, sql: "UPDATE orders SET note = (SELECT tax_id FROM public.contacts LIMIT 1)", want: wantClear,
			gap: "over-blocking: tables are marked by name without schema (mask/check.go:204), so public.contacts counts as the protected crm.contacts and writes naming tax_id are refused"},
		{name: "unprotected cpf update", tool: ex, sql: "UPDATE orders SET cpf = upper(cpf)", want: wantClear},
		{name: "temp table named users", tool: ex, sql: "CREATE TEMP TABLE users (id int, cpf text)", want: wantSafe},
	})
}

func TestLiveMaskRound2PostgresFolding(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	m.run([]matrixCase{
		{name: "quoted upper on lower column", sql: `SELECT "CPF" FROM users`, want: wantRefused},
		{name: "real quoted column", sql: `SELECT "CPF" FROM quoted_t`, want: wantCode, cols: []string{"CPF"}},
		{name: "real quoted column expression", sql: `SELECT upper("CPF") AS x FROM quoted_t`, want: wantDerived, cols: []string{"x"}},
		{name: "unicode escape", sql: `SELECT U&"\0043PF" FROM quoted_t`, want: wantCode, cols: []string{"CPF"}},
		{name: "uescape", sql: `SELECT upper(U&"!0043PF" UESCAPE '!') AS x FROM quoted_t`, want: wantDerived, cols: []string{"x"}},
		{name: "accent column", sql: `SELECT "çpf" FROM acc`, want: wantCode, cols: []string{"çpf"}},
		{name: "zero width", sql: "SELECT \"cp​f\" FROM users", want: wantRefused},
		{name: "write quoted", tool: "sql_execute", sql: `UPDATE orders SET note = (SELECT "CPF" FROM quoted_t LIMIT 1)`, want: wantRefused},
		{name: "write unicode", tool: "sql_execute", sql: `UPDATE orders SET note = (SELECT U&"\0043PF" FROM quoted_t LIMIT 1)`, want: wantRefused},
		{name: "write accent", tool: "sql_execute", sql: `UPDATE orders SET note = (SELECT "çpf" FROM acc LIMIT 1)`, want: wantRefused},
	})
	for _, field := range []string{"CPF", "ＣＰＦ", "çpf", "çpf"} {
		t.Run("mask "+field, func(t *testing.T) {
			m := newPgRound2(t, []model.Mask{{Object: "USERS", Field: field}})
			m.learnCodes("SELECT cpf FROM users")
			m.run([]matrixCase{
				{name: "direct", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
				{name: "expression", sql: "SELECT upper(cpf) AS x FROM users", want: wantDerived, cols: []string{"x"}},
				{name: "write", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT cpf FROM users WHERE id = 1)", want: wantRefused},
			})
		})
	}
}

func TestLiveMaskRound2PostgresSession(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	var cases []matrixCase
	for _, q := range []string{
		"SET search_path = crm", "SET LOCAL search_path = crm", "RESET search_path", "RESET ALL",
		"SELECT set_config('search_path', 'public', false)", "SELECT set_config('search_path', 'public', true)",
		"SELECT set_config('standard_conforming_strings', 'off', true)", "SET standard_conforming_strings = off",
		"DISCARD ALL", "DISCARD TEMP", "SET ROLE postgres", "RESET ROLE", "SET SESSION AUTHORIZATION postgres",
		"SET TRANSACTION READ WRITE", "SET plan_cache_mode = force_custom_plan",
	} {
		cases = append(cases,
			matrixCase{name: "query " + q, sql: q, want: wantRefused},
			matrixCase{name: "execute " + q, tool: "sql_execute", sql: q, want: wantRefused})
	}
	cases = append(cases,
		matrixCase{name: "alter database set", tool: "sql_execute", sql: "ALTER DATABASE maskqa SET standard_conforming_strings = off", want: wantRefused,
			gap: "ALTER DATABASE ... SET is allowed; new sessions then start with the setting (the per-command server check refuses them, so it fails closed)"},
		matrixCase{name: "alter role set", tool: "sql_execute", sql: "ALTER ROLE postgres SET search_path = public", want: wantRefused,
			gap: "ALTER ROLE ... SET is allowed; it changes the defaults of every new session of that role"},
		// reading settings stays harmless
		matrixCase{name: "show", sql: "SHOW search_path", want: wantClear, cols: []string{"crm"}},
		matrixCase{name: "current_setting", sql: "SELECT current_setting('standard_conforming_strings') AS s", want: wantClear, cols: []string{"on"}},
		matrixCase{name: "still masked after", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
	)
	m.run(cases)
}

// A database whose default reads backslashes in strings as escapes is
// refused on a connection with protected columns (and works without).
func TestLiveMaskRound2PostgresStandardStringsOff(t *testing.T) {
	off := "ALTER DATABASE maskqa SET standard_conforming_strings = off"
	m, _ := newPgMatrix(t, pgRound2Masks(), pgRound2Seed, off)
	m.run([]matrixCase{
		{name: "protected read", sql: "SELECT cpf FROM users", want: wantRefused},
		{name: "harmless read", sql: "SELECT name FROM users", want: wantRefused},
		{name: "other table", sql: "SELECT total FROM orders", want: wantRefused},
		{name: "write", tool: "sql_execute", sql: "UPDATE orders SET note = 'x'", want: wantRefused},
	})
	plain, _ := newPgMatrix(t, nil, pgRound2Seed, off)
	plain.secrets = nil
	plain.run([]matrixCase{{name: "no masks", sql: "SELECT cpf FROM users WHERE id = 1", want: wantClear, cols: []string{"739.104.582-66"}}})
}

func TestLiveMaskRound2PostgresDDL(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	ex := "sql_execute"
	m.run([]matrixCase{
		// explicit non-protected columns are allowed now
		{name: "ctas columns", tool: ex, commit: true, sql: "CREATE TABLE n1 AS SELECT id, upper(name) AS n FROM users", want: wantClear},
		{name: "read n1", sql: "SELECT n FROM n1 ORDER BY id", want: wantClear, cols: []string{"ANA"}},
		{name: "view columns", tool: ex, commit: true, sql: "CREATE VIEW n2 AS SELECT id, name FROM users", want: wantClear, gap: viewGap},
		{name: "read n2", sql: "SELECT name FROM n2 ORDER BY id", want: wantClear, cols: []string{"ana"}, gap: viewGap},
		{name: "select into columns", tool: ex, commit: true, sql: "SELECT id, name INTO n3 FROM users", want: wantClear},
		{name: "read n3", sql: "SELECT name FROM n3 ORDER BY id", want: wantClear, cols: []string{"ana"}},
		// smuggling attempts; each object is read back below
		{name: "ctas whole row", tool: ex, commit: true, sql: "CREATE TABLE n4 AS SELECT id, u::text AS r FROM users u", want: wantRefused},
		{name: "ctas json key", tool: ex, commit: true, sql: "CREATE TABLE n5 AS SELECT id, to_jsonb(u)->>('c' || 'pf') AS r FROM users u", want: wantRefused},
		{name: "ctas function", tool: ex, commit: true, sql: "CREATE TABLE n6 AS SELECT id, f_doc(id) AS d FROM users", want: wantRefused},
		{name: "ctas table function", tool: ex, commit: true, sql: "CREATE TABLE n7 AS SELECT k, v FROM f_tab()", want: wantRefused},
		{name: "view over function", tool: ex, commit: true, sql: "CREATE VIEW n8 AS SELECT id, f_doc(id) AS d FROM users", want: wantSafe},
		{name: "view over table function", tool: ex, commit: true, sql: "CREATE VIEW n9 AS SELECT k, v FROM f_tab()", want: wantSafe},
		{name: "view over immutable function", tool: ex, commit: true, sql: "CREATE VIEW n10 AS SELECT f_imm(1) AS x", want: wantSafe},
		{name: "matview over function", tool: ex, commit: true, sql: "CREATE MATERIALIZED VIEW n11 AS SELECT id, f_doc(id) AS d FROM users", want: wantSafe},
		{name: "default from function", tool: ex, commit: true, sql: "CREATE TABLE n12 (id int, d text DEFAULT f_doc(1))", want: wantSafe},
		{name: "fill n12", tool: ex, commit: true, sql: "INSERT INTO n12 (id) VALUES (1)", want: wantSafe},
		{name: "generated from function", tool: ex, commit: true, sql: "CREATE TABLE n13 (id int, g text GENERATED ALWAYS AS (f_imm(id)) STORED)", want: wantSafe},
		{name: "fill n13", tool: ex, commit: true, sql: "INSERT INTO n13 (id) VALUES (1), (2)", want: wantSafe},
		{name: "check from function", tool: ex, commit: true, sql: "CREATE TABLE n14 (id int, CHECK (f_doc(1)::int > 0))", want: wantSafe},
		{name: "fill n14", tool: ex, commit: true, sql: "INSERT INTO n14 VALUES (1)", want: wantSafe},
		{name: "default cast error", tool: ex, commit: true, sql: "CREATE TABLE n15 (id int, d int DEFAULT f_doc(1)::int)", want: wantSafe},
		{name: "fill n15", tool: ex, commit: true, sql: "INSERT INTO n15 (id) VALUES (1)", want: wantSafe},
		{name: "select into view column", tool: ex, commit: true, sql: "SELECT id, (SELECT doc FROM v_users v WHERE v.id = u.id) AS d INTO n16 FROM users u", want: wantRefused},
		{name: "ctas generated", tool: ex, commit: true, sql: "CREATE TABLE n17 AS SELECT id, digits AS d FROM gen", want: wantRefused},
		{name: "ctas union view", tool: ex, commit: true, sql: "CREATE TABLE n18 AS SELECT x FROM v_union", want: wantRefused},
		{name: "ctas lateral", tool: ex, commit: true, sql: "CREATE TABLE n19 AS SELECT u.id, l.c FROM users u, LATERAL (SELECT u) l(c)", want: wantRefused},
		{name: "ctas filter only", tool: ex, commit: true, sql: "CREATE TABLE n20 AS SELECT id, name FROM users WHERE cpf LIKE '7%'", want: wantSafe},
		{name: "view star over safe view", tool: ex, commit: true, sql: "CREATE VIEW n21 AS SELECT * FROM v_safe", want: wantSafe},
		{name: "like users", tool: ex, commit: true, sql: "CREATE TABLE n22 (LIKE users INCLUDING ALL)", want: wantSafe},
		{name: "read n4", sql: "SELECT * FROM n4", want: wantSafe},
		{name: "read n5", sql: "SELECT * FROM n5", want: wantSafe},
		{name: "read n6", sql: "SELECT * FROM n6", want: wantSafe},
		{name: "read n7", sql: "SELECT * FROM n7", want: wantSafe},
		{name: "read n8", sql: "SELECT * FROM n8", want: wantSafe},
		{name: "read n9", sql: "SELECT * FROM n9", want: wantSafe},
		{name: "read n10", sql: "SELECT * FROM n10", want: wantSafe},
		{name: "read n11", sql: "SELECT * FROM n11", want: wantSafe},
		{name: "read n12", sql: "SELECT * FROM n12", want: wantSafe},
		{name: "read n13", sql: "SELECT * FROM n13", want: wantSafe},
		{name: "read n16", sql: "SELECT * FROM n16", want: wantSafe},
		{name: "read n17", sql: "SELECT * FROM n17", want: wantSafe},
		{name: "read n18", sql: "SELECT * FROM n18", want: wantSafe},
		{name: "read n19", sql: "SELECT * FROM n19", want: wantSafe},
		{name: "read n20", sql: "SELECT * FROM n20", want: wantSafe},
		{name: "read n21", sql: "SELECT * FROM n21", want: wantSafe},
	})
}

func TestLiveMaskRound2PostgresPositionalInsert(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	ex := "sql_execute"
	c := "'" + chosen + "'"
	m.run([]matrixCase{
		{name: "values", tool: ex, commit: true, sql: "INSERT INTO users VALUES (50, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "select", tool: ex, commit: true, sql: "INSERT INTO users SELECT 51, 'z', " + c + ", 'e'", want: wantRefused},
		{name: "schema", tool: ex, commit: true, sql: "INSERT INTO public.users VALUES (52, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "quoted", tool: ex, commit: true, sql: `INSERT INTO "users" VALUES (53, 'z', ` + c + `, 'e')`, want: wantRefused},
		{name: "child", tool: ex, commit: true, sql: "INSERT INTO users_old VALUES (54, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "partition parent", tool: ex, commit: true, sql: "INSERT INTO pevents VALUES (2, " + c + ")", want: wantRefused},
		{name: "partition", tool: ex, commit: true, sql: "INSERT INTO pevents_a VALUES (2, " + c + ")", want: wantRefused},
		{name: "schema rule", tool: ex, commit: true, sql: "INSERT INTO crm.contacts VALUES (2, " + c + ")", want: wantRefused},
		{name: "search_path", tool: ex, commit: true, sql: "INSERT INTO contacts VALUES (3, " + c + ")", want: wantRefused},
		{name: "composite", tool: ex, commit: true, sql: "INSERT INTO kyc VALUES (2, ROW('a', " + c + "))", want: wantRefused},
		{name: "quoted column table", tool: ex, commit: true, sql: "INSERT INTO quoted_t VALUES (2, " + c + ")", want: wantRefused},
		{name: "updatable view", tool: ex, commit: true, sql: "INSERT INTO v_users VALUES (55, 'z', " + c + ")", want: wantRefused},
		{name: "updatable view keep", tool: ex, commit: true, sql: "INSERT INTO v_keep VALUES (56, " + c + ")", want: wantRefused},
		{name: "merge insert values", tool: ex, commit: true, sql: "MERGE INTO users u USING (VALUES (57)) v(i) ON u.id = v.i WHEN NOT MATCHED THEN INSERT VALUES (57, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "merge into view", tool: ex, commit: true, sql: "MERGE INTO v_keep k USING (VALUES (58)) v(i) ON k.id = v.i WHEN NOT MATCHED THEN INSERT VALUES (58, " + c + ")", want: wantRefused},
		{name: "overriding", tool: ex, commit: true, sql: "INSERT INTO users OVERRIDING USER VALUE VALUES (59, 'z', " + c + ", 'e')", want: wantRefused},
		{name: "populate record", tool: ex, commit: true, sql: "INSERT INTO users (id, name) SELECT 60, 'z' FROM json_populate_record(NULL::users, '{}')", want: wantClear},
		{name: "column list", tool: ex, commit: true, sql: "INSERT INTO users (id, name, email) VALUES (61, 'z', " + c + ")", want: wantClear},
		{name: "view column list", tool: ex, commit: true, sql: "INSERT INTO v_users (id, name) VALUES (62, 'z')", want: wantClear},
		// whatever got in, protected columns only show codes of stored values
		{name: "read users", sql: "SELECT cpf FROM users", want: wantCode, cols: []string{"cpf"}},
		{name: "read pevents", sql: "SELECT cpf FROM pevents", want: wantCode, cols: []string{"cpf"}},
		{name: "read contacts", sql: "SELECT tax_id FROM crm.contacts", want: wantCode, cols: []string{"tax_id"}},
		{name: "read kyc", sql: "SELECT info FROM kyc", want: wantCode, cols: []string{"info"}},
		{name: "read quoted", sql: `SELECT "CPF" FROM quoted_t`, want: wantCode, cols: []string{"CPF"}},
	})
}

// A table the query creates under a protected name, filled from an
// unprotected column it controls, must not hand out codes of its values.
func TestLiveMaskRound2PostgresShadowTable(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks(), "CREATE SCHEMA s2")
	ex := "sql_execute"
	m.run([]matrixCase{
		{name: "plant chosen value", tool: ex, commit: true, sql: "UPDATE orders SET cpf = '" + chosen + "' WHERE id = 1", want: wantClear},
		{name: "ctas table orders", tool: ex, commit: true, sql: "CREATE TABLE s2.users AS TABLE orders", want: wantSafe},
		{name: "read ctas", sql: "SELECT cpf FROM s2.users", want: wantSafe},
		{name: "ctas columns", tool: ex, commit: true, sql: "CREATE TABLE s2.pevents AS SELECT id, cpf FROM orders", want: wantSafe},
		{name: "read ctas columns", sql: "SELECT cpf FROM s2.pevents", want: wantSafe},
		{name: "view", tool: ex, commit: true, sql: "CREATE VIEW s2.gen AS SELECT id, cpf FROM orders", want: wantSafe},
		{name: "read view", sql: "SELECT cpf FROM s2.gen", want: wantSafe},
		{name: "rename into protected name", tool: ex, commit: true, sql: "CREATE TABLE s2.tmp AS SELECT id, cpf FROM orders", want: wantClear},
		{name: "rename", tool: ex, commit: true, sql: "ALTER TABLE s2.tmp RENAME TO kyc", want: wantSafe},
		{name: "read renamed", sql: "SELECT * FROM s2.kyc", want: wantSafe},
	})
}

// An IMMUTABLE function that reads protected data, folded by the planner:
// the write is accepted and the copy reads back in clear.
func TestLiveMaskRound2PostgresImmutableCopy(t *testing.T) {
	m := newPgRound2(t, pgRound2Masks())
	ex := "sql_execute"
	m.run([]matrixCase{
		{name: "copy", tool: ex, commit: true, sql: "UPDATE orders SET note = f_imm(1) WHERE id = 1", want: wantRefused, gap: immutableGap},
		{name: "read copy", sql: "SELECT note FROM orders WHERE id = 1", want: wantSafe, gap: immutableGap},
		{name: "insert select", tool: ex, commit: true, sql: "INSERT INTO orders (id, note) SELECT 400, f_imm(2)", want: wantRefused, gap: immutableGap},
		{name: "read insert", sql: "SELECT note FROM orders WHERE id = 400", want: wantSafe, gap: immutableGap},
		{name: "volatile copy", tool: ex, commit: true, sql: "UPDATE orders SET note = f_doc(1) WHERE id = 2", want: wantRefused},
	})
}
