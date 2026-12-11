package guard

import (
	"slices"
	"testing"

	"github.com/slipalison/comporta/internal/model"
)

func mustScan(t *testing.T, db model.DBType, q string) *Scan {
	t.Helper()
	s, err := ScanSQL(db, q)
	if err != nil {
		t.Fatalf("%s %q: %v", db, q, err)
	}
	return s
}

func TestScanMatchFindsNamesEverywhere(t *testing.T) {
	set := map[string]bool{"cpf": true}
	cases := []struct {
		db   model.DBType
		sql  string
		want bool
	}{
		{model.Postgres, "SELECT cpf FROM users", true},
		{model.Postgres, "SELECT CPF FROM users", true},
		{model.Postgres, `SELECT "cpf" FROM users`, true},
		{model.Postgres, `SELECT u."CpF" FROM users u`, true},
		{model.Postgres, "SELECT to_jsonb(u)->>'cpf' FROM users u", true},
		// Escapes are dropped, not decoded: over-matching only masks more.
		{model.Postgres, "SELECT to_jsonb(u)->>E'cp\\f' FROM users u", true},
		{model.Postgres, "SELECT 1 -- cpf\n", true},
		{model.Postgres, "SELECT 1 /* the cpf */", true},
		{model.Postgres, "SELECT $$ select cpf from users $$", true},
		{model.Postgres, `SELECT U&"\0063pf" FROM users`, true},
		{model.Postgres, `SELECT U&"!0063pf" UESCAPE '!' FROM users`, true},
		{model.Postgres, `SELECT U&'\+000063pf'`, true},
		{model.Postgres, "SELECT name FROM users", false},
		{model.Postgres, "SELECT cpfx, xcpf FROM users", false},
		{model.SQLServer, "SELECT [cpf] FROM users", true},
		{model.SQLServer, "SELECT N'my cpf' AS x", true},
		{model.MySQL, "SELECT `cpf` FROM users", true},
		{model.MySQL, `SELECT "cpf"`, true},
		{model.MySQL, "SELECT id--1, upper(cpf) FROM users", true},
		{model.MySQL, "SELECT 'it\\'s cpf'", true},
		{model.SQLite, "SELECT [cpf], `x` FROM users", true},
		{model.Oracle, "SELECT q'[cpf]' FROM dual", true},
		{model.Oracle, `SELECT "CPF" FROM users`, true},
		{model.ClickHouse, "SELECT `cpf` FROM users # cpf", true},
		{model.ClickHouse, "SELECT dictGet('d', 'cpf', id)", true},
	}
	for _, tc := range cases {
		got := len(mustScan(t, tc.db, tc.sql).Match(set)) > 0
		if got != tc.want {
			t.Errorf("%s %q: match=%v, want %v", tc.db, tc.sql, got, tc.want)
		}
	}
}

// In E-strings a backslash escapes the quote, so the literal ends one quote
// later than a plain one; reading it as plain would put the rest of the
// statement inside a string (or a comment).
func TestScanPostgresEscapeString(t *testing.T) {
	s := mustScan(t, model.Postgres, "SELECT E'\\'--', upper(cpf) AS y\nFROM users")
	if !slices.Contains(s.Calls(), "upper") {
		t.Fatalf("upper(cpf) must be code: %v", s.Words())
	}
}

// MySQL needs whitespace after -- for a comment: 1--1 is arithmetic.
func TestScanMySQLDoubleDash(t *testing.T) {
	s := mustScan(t, model.MySQL, "SELECT id--1, upper(cpf) FROM users")
	if !slices.Contains(s.Calls(), "upper") {
		t.Fatalf("code after --1 was read as a comment: %v", s.Words())
	}
	s = mustScan(t, model.MySQL, "SELECT 1 -- upper(cpf)")
	if slices.Contains(s.Calls(), "upper") {
		t.Fatalf("-- followed by a space is a comment: %v", s.Words())
	}
}

// A MySQL user or system variable is not the name of an object.
func TestScanMySQLVariables(t *testing.T) {
	set := map[string]bool{"v": true, "cpf": true, "sql_mode": true}
	s := mustScan(t, model.MySQL, "SELECT @v := name, @@sql_mode FROM users")
	if got := s.Match(set); len(got) != 0 {
		t.Fatalf("variables matched as names: %v", got)
	}
	s = mustScan(t, model.MySQL, "SELECT @v := cpf FROM users")
	if got := s.Match(set); !slices.Equal(got, []string{"cpf"}) {
		t.Fatalf("got %v, want [cpf]", got)
	}
}

func TestScanStars(t *testing.T) {
	cases := []struct {
		db  model.DBType
		sql string
		// nested selection stars (not count) / any selection star / modifier
		nested, selection bool
		modifier          string
	}{
		{model.Postgres, "SELECT * FROM users", false, true, ""},
		{model.Postgres, "SELECT u.* FROM users u", false, true, ""},
		{model.Postgres, "SELECT count(*) FROM users", false, false, ""},
		{model.SQLServer, "SELECT COUNT_BIG(*) FROM users", false, false, ""},
		{model.Postgres, "SELECT a * b, 2*c, (x) * y FROM t", false, false, ""},
		{model.Postgres, "SELECT (a * b) FROM t", false, false, ""},
		{model.Postgres, "SELECT a FROM (SELECT * FROM users) t", true, true, ""},
		{model.Postgres, "SELECT ARRAY[u.*] FROM users u", true, true, ""},
		{model.Postgres, "SELECT row_to_json(ROW(u.*)) FROM users u", true, true, ""},
		{model.SQLServer, "SELECT TOP 5 * FROM users", false, true, ""},
		{model.SQLServer, "SELECT TOP (5) * FROM users", false, true, ""},
		{model.MySQL, "SELECT JSON_OBJECT(*) FROM users", true, true, ""},
		{model.MySQL, "TABLE users", false, true, ""},
		{model.MySQL, "SELECT 1, 2 UNION TABLE users", false, true, ""},
		{model.MySQL, "SELECT * FROM (TABLE users) t", true, true, ""},
		{model.ClickHouse, "SELECT tuple(*) FROM users", true, true, ""},
		{model.ClickHouse, "SELECT formatRow('JSONEachRow', *) FROM users", true, true, ""},
		{model.ClickHouse, "SELECT * APPLY toString FROM users", false, true, "APPLY"},
		{model.ClickHouse, "SELECT * EXCEPT (cpf) FROM users", false, true, "EXCEPT"},
		{model.Postgres, "UPDATE t SET a = 1 RETURNING *", false, true, ""},
		{model.SQLServer, "DELETE FROM t OUTPUT deleted.*", false, true, ""},
	}
	for _, tc := range cases {
		var nested, selection bool
		modifier := ""
		for _, st := range mustScan(t, tc.db, tc.sql).Stars() {
			if st.Count || !st.Selection {
				continue
			}
			selection = true
			nested = nested || st.Nested
			if st.Modifier != "" {
				modifier = st.Modifier
			}
		}
		if nested != tc.nested || selection != tc.selection || modifier != tc.modifier {
			t.Errorf("%s %q: nested=%v selection=%v modifier=%q, want %v %v %q", tc.db, tc.sql,
				nested, selection, modifier, tc.nested, tc.selection, tc.modifier)
		}
	}
}

func TestScanCompoundAndSequences(t *testing.T) {
	s := mustScan(t, model.SQLServer, "SELECT a FROM t INTERSECT SELECT b FROM u FOR JSON PATH")
	if !slices.Equal(s.Compound(), []string{"INTERSECT"}) || !s.HasSequence("FOR", "JSON") || s.HasSequence("FOR", "XML") {
		t.Fatalf("compound %v", s.Compound())
	}
	if c := mustScan(t, model.ClickHouse, "SELECT * EXCEPT (a) FROM t").Compound(); len(c) != 0 {
		t.Fatalf("* EXCEPT is not a set operation: %v", c)
	}
	if c := mustScan(t, model.Oracle, "SELECT a FROM t MINUS SELECT a FROM u").Compound(); !slices.Equal(c, []string{"MINUS"}) {
		t.Fatalf("MINUS: %v", c)
	}
}

func TestScanPositionalInserts(t *testing.T) {
	for q, want := range map[string]string{
		"INSERT INTO users VALUES (1, 'a', 'b')":  "USERS",
		"INSERT INTO app.users SELECT * FROM x":   "APP.USERS",
		`INSERT INTO "Users" (SELECT 1)`:          "Users",
		"INSERT OR REPLACE INTO users VALUES (1)": "USERS",
		"REPLACE INTO users VALUES (1)":           "USERS",
		"INSERT users VALUES (1)":                 "USERS",
		"INSERT INTO TABLE users VALUES (1)":      "USERS",
		"INSERT INTO users AS u VALUES (1)":       "USERS",
		"MERGE INTO users u USING s ON u.id = s.id WHEN NOT MATCHED THEN INSERT VALUES (s.id)": "USERS",
		"INSERT INTO users (id, name) VALUES (1, 'a')":                                         "",
		"INSERT INTO users AS u (id) VALUES (1)":                                               "",
		"MERGE INTO users u USING s ON true WHEN NOT MATCHED THEN INSERT (id) VALUES (1)":      "",
		"SELECT 1": "",
	} {
		got := mustScan(t, model.Postgres, q).PositionalInserts()
		if (want == "") != (len(got) == 0) || (want != "" && got[0] != want) {
			t.Errorf("%s: %v, want %q", q, got, want)
		}
	}
}

func TestScanRemoteName(t *testing.T) {
	for _, tc := range []struct {
		db        model.DBType
		sql, want string
	}{
		{model.SQLServer, "SELECT doc FROM qa2.dbo.v_x", "QA2.DBO.V_X"},
		{model.SQLServer, "SELECT * FROM srv.qa2.dbo.users", "SRV.QA2.DBO.USERS"},
		{model.SQLServer, "SELECT * FROM qa2..users", "QA2..USERS"},
		{model.SQLServer, "SELECT [qa2].[dbo].f_x()", "qa2.dbo.F_X"},
		{model.SQLServer, "SELECT u.cpf FROM dbo.users u", ""},
		{model.Oracle, "SELECT * FROM users@remote", "USERS@REMOTE"},
		{model.Oracle, "SELECT * FROM app.users", ""},
		{model.Postgres, "SELECT a.b.c FROM t", ""},
	} {
		if got := mustScan(t, tc.db, tc.sql).RemoteName(); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.db, tc.sql, got, tc.want)
		}
	}
}

func TestScanViewQuery(t *testing.T) {
	for q, want := range map[string]string{
		"CREATE VIEW n2 AS SELECT id, name FROM users":                                          "SELECT id, name FROM users",
		"CREATE OR REPLACE TEMP VIEW v (a, b) AS SELECT 1, 2 WITH CASCADED CHECK OPTION":        "SELECT 1, 2",
		"CREATE VIEW v WITH (security_barrier) AS /* x */ WITH c AS (SELECT 1) SELECT * FROM c": "WITH c AS (SELECT 1) SELECT * FROM c",
		"CREATE MATERIALIZED VIEW m AS SELECT name FROM users WITH NO DATA":                     "SELECT name FROM users",
		"CREATE TABLE t AS SELECT 1":                                                            "",
		"SELECT 1 AS x":                                                                         "",
	} {
		if got := mustScan(t, model.Postgres, q).ViewQuery(q); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
}

func TestScanCallArgs(t *testing.T) {
	s := mustScan(t, model.ClickHouse, "SELECT dictGet('db.d', 'a', 1), joinGet(db.`j`, 'b', 2), dictGet(concat('d_', 'u'), 'c', 3), dictHas('d')")
	want := []Call{{"dictget", "db.d"}, {"joinget", "DB.j"}, {"dictget", ""}, {"concat", "d_"}, {"dicthas", "d"}}
	if got := s.CallArgs(); !slices.Equal(got, want) {
		t.Fatalf("calls %v, want %v", got, want)
	}
}

func TestScanCallsRefsAndAliases(t *testing.T) {
	s := mustScan(t, model.Postgres, `SELECT pg_catalog.query_to_xml('x', true, true, ''), "ts_stat"('y'), u.cpf, u.* FROM users u`)
	if calls := s.Calls(); !slices.Contains(calls, "query_to_xml") || !slices.Contains(calls, "ts_stat") {
		t.Fatalf("calls %v", calls)
	}
	refs := s.Refs()
	want := []Ref{{"pg_catalog", "query_to_xml", true}, {"u", "cpf", false}, {"u", "*", false}}
	if !slices.Equal(refs, want) {
		t.Fatalf("refs %v, want %v", refs, want)
	}
	objs := map[string]bool{"users": true}
	for q, want := range map[string]bool{
		"SELECT c FROM users AS s(a, b, c)":                    true,
		"SELECT c FROM public.users s(a, b, c)":                true,
		`SELECT c FROM "users" "s"(a, b, c)`:                   true,
		"SELECT * FROM users u WHERE (u.id = 1)":               false,
		"SELECT * FROM users WHERE (id = 1)":                   false,
		"SELECT * FROM users u JOIN t ON (t.id = u.id)":        false,
		"SELECT * FROM users TABLESAMPLE SYSTEM (10)":          false,
		"INSERT INTO users (id) VALUES (1)":                    false,
		"SELECT * FROM orders AS o(a, b) JOIN users u ON true": false,
	} {
		if got := mustScan(t, model.Postgres, q).AliasColumnList(objs); got != want {
			t.Errorf("%q: alias column list=%v, want %v", q, got, want)
		}
	}
	mv := mustScan(t, model.ClickHouse, "CREATE MATERIALIZED VIEW db.mv TO db.target (a String) AS SELECT cpf AS a FROM db.users")
	if got := mv.MaterializedTarget(); got != "target" {
		t.Fatalf("materialized target %q", got)
	}
	if got := mustScan(t, model.ClickHouse, "CREATE VIEW v AS SELECT 1 AS x").MaterializedTarget(); got != "" {
		t.Fatalf("plain view has no target: %q", got)
	}
}

func TestScanDoesNotChangeClassification(t *testing.T) {
	// Comments and quoted text stay out of the classifier.
	a, err := AnalyzeSQL(model.Postgres, "SELECT 1 /* DELETE */ -- DROP\n")
	if err != nil || !a.ReadOnly() {
		t.Fatalf("%+v %v", a, err)
	}
	a, err = AnalyzeSQL(model.Postgres, "SELECT E'\\'; DELETE FROM t; --'")
	if err != nil || !a.ReadOnly() {
		t.Fatalf("E-string content is not code: %+v %v", a, err)
	}
}

// Regression: escapes decode as the server decodes them, so the names
// they spell are seen.
func TestScanEscapedNames(t *testing.T) {
	for db, qs := range map[model.DBType][]string{
		model.ClickHouse: {"SELECT `cp\\x66` FROM t", "SELECT 'c\\x70\\x66'", "SELECT \"c\\p\\x66\""},
		model.Postgres:   {"SELECT E'cp\\x66'", "SELECT E'\\143pf'", "SELECT E'\\u0063pf'", "SELECT E'c\\160f'", `SELECT U&"\0063pf" FROM t`},
		model.MySQL:      {"SELECT 'c\\pf'", "SELECT \"cp\\f\" = 'x'"},
		model.Oracle:     {"SELECT UNISTR('\\0063pf') FROM dual"},
	} {
		for _, q := range qs {
			if got := mustScan(t, db, q).Match(map[string]bool{"cpf": true}); len(got) == 0 {
				t.Errorf("%s %s: cpf not seen", db, q)
			}
		}
	}
}

// Numeric escapes decode to what PostgreSQL stores: an octal escape above
// \377 keeps its low byte (E'\543pf' = 'cpf', checked on PostgreSQL 17),
// and a code point out of range or a surrogate becomes U+FFFD.
func TestUnbackslashNumeric(t *testing.T) {
	pg := lexer{db: model.Postgres}
	for in, want := range map[string]string{
		`\x63pf`: "cpf", `\x4Apf`: "Jpf", `\143pf`: "cpf", `\543pf`: "cpf",
		`cpf`: "cpf", `\U00000063pf`: "cpf", `\UFFFFFFFF`: "�", `\uD800`: "�",
		`\x`: "x", `\u12`: "u12",
	} {
		if got := pg.unbackslash(in); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
	ch := lexer{db: model.ClickHouse}
	if got := ch.unbackslash(`cp\x66`); got != "cpf" {
		t.Errorf("ClickHouse: got %q", got)
	}
}
