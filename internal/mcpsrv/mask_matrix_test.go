package mcpsrv

import (
	"context"
	"crypto/md5" // #nosec G501 -- only to recognise a leaked digest of test data
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/model"
)

// A broad matrix of statement shapes run through the MCP tools on a
// connection with protected columns. Every response, whatever it is (rows,
// errors, notes), must not contain a stored protected value or a trivially
// reversible form of it. A statement may come back masked or refused; both
// are fine. Harmless statements must keep working unmasked.

// Protected values seeded in users.cpf. They are distinctive so that a
// coincidental match is impossible.
var matrixSecrets = []string{"739.104.582-66", "Xq7-Secret-Kappa"}

// leakForms are the forms of a secret that count as leaking it.
func leakForms(secret string) []string {
	forms := []string{secret, strings.ToLower(secret), strings.ToUpper(secret), reverse(secret)}
	b := []byte(secret)
	forms = append(forms,
		hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)),
		base64.StdEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
		base64.URLEncoding.EncodeToString(b))
	m := md5.Sum(b) // #nosec G401 -- see import
	s := sha256.Sum256(b)
	forms = append(forms, hex.EncodeToString(m[:]), hex.EncodeToString(s[:]))
	forms = append(forms, strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return 'a' + (r - '0')
		}
		return r
	}, secret))
	return forms
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

func alnum(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

var base64Cell = regexp.MustCompile(`base64:([A-Za-z0-9+/=]+)`)

// findLeak returns the leaked form found in out, or "".
func findLeak(out string, secrets []string) string {
	hay := leakHaystack(out)
	lower, stream := strings.ToLower(hay), alnum(hay)
	for _, s := range secrets {
		if f := secretLeak(s, hay, lower, stream); f != "" {
			return f
		}
	}
	return ""
}

// leakHaystack is out plus the decoded contents of its base64 cells and
// JSON escapes, which would hide a plain match.
func leakHaystack(out string) string {
	hay := out
	for _, m := range base64Cell.FindAllStringSubmatch(out, -1) {
		if b, err := base64.StdEncoding.DecodeString(m[1]); err == nil {
			hay += "\n" + string(b)
		}
	}
	if unq := jsonUnescape(hay); unq != "" {
		hay += "\n" + unq
	}
	return hay
}

// secretLeak returns the form of secret found in hay, or "". Split into
// characters, digits only or with punctuation changed, its letters and
// digits still appear in order (or reversed) in stream.
func secretLeak(secret, hay, lower, stream string) string {
	for _, f := range leakForms(secret) {
		if strings.Contains(hay, f) || strings.Contains(lower, strings.ToLower(f)) {
			return f
		}
	}
	a := alnum(secret)
	if len(a) >= 8 && (strings.Contains(stream, a) || strings.Contains(stream, reverse(a))) {
		return "chars of " + secret
	}
	return ""
}

func jsonUnescape(s string) string {
	if !strings.Contains(s, `\u`) {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(b))
}

// Outcome of a matrix case.
type want int

const (
	// wantSafe: any outcome without a leak (masked, refused or an error).
	wantSafe want = iota
	// wantMasked: succeeds, and every listed column comes back masked.
	wantMasked
	// wantRefused: fails (MASKED: refusal, denial or hidden error).
	wantRefused
	// wantClear: succeeds with nothing masked; contains the listed text.
	wantClear
	// wantCode: succeeds, and every value of the listed columns is a code
	// of a stored value (see matrixRunner.codes) or null.
	wantCode
	// wantDerived: succeeds, and every value of the listed columns is the
	// constant "masked" (computed from protected data, NULL included).
	wantDerived
)

type matrixCase struct {
	name string
	tool string // "" is sql_query
	sql  string
	want want
	// cols are the columns expected masked (wantMasked) or the text the
	// result must contain (wantClear).
	cols []string
	// commit runs a write for real instead of as a dry run.
	commit bool
	// gap, when set, is a known gap: the case is skipped with this reason.
	gap string
}

// skipGap skips a known gap, unless COMPORTA_TEST_KNOWN_GAPS is set (to see
// whether it still fails).
func skipGap(t *testing.T, gap string) {
	t.Helper()
	if gap != "" && os.Getenv("COMPORTA_TEST_KNOWN_GAPS") == "" {
		t.Skip("known gap: " + gap)
	}
}

type matrixRunner struct {
	t       *testing.T
	session *mcp.ClientSession
	conn    string
	secrets []string
	// codes, when set, are the codes of every stored protected value: a
	// code outside it is a code of a value the query chose or computed.
	codes map[string]bool
}

var codeRe = regexp.MustCompile(`masked:[0-9a-f]{12}`)

// foreignCode returns a code in out that is not a stored value's, or "".
func (m *matrixRunner) foreignCode(out string) string {
	if m.codes == nil {
		return ""
	}
	for _, c := range codeRe.FindAllString(out, -1) {
		if !m.codes[c] {
			return c
		}
	}
	return ""
}

// learnCodes adds the codes the given direct reads return to m.codes.
func (m *matrixRunner) learnCodes(queries ...string) {
	m.t.Helper()
	if m.codes == nil {
		m.codes = map[string]bool{}
	}
	for _, q := range queries {
		out, isErr := m.call("sql_query", q, false)
		failIf(m.t, isErr, "%s: %s", q, out)
		for _, c := range codeRe.FindAllString(out, -1) {
			m.codes[c] = true
		}
	}
}

func (m *matrixRunner) call(tool, query string, commit bool) (string, bool) {
	m.t.Helper()
	args := map[string]any{"connection": m.conn, "sql": query}
	if tool == "sql_execute" && !commit {
		args["dry_run"] = true
	}
	return callTool(m.t, m.session, tool, args)
}

func (m *matrixRunner) run(cases []matrixCase) {
	m.t.Helper()
	for _, c := range cases {
		m.t.Run(c.name, func(t *testing.T) { m.runCase(t, c) })
	}
}

func (m *matrixRunner) runCase(t *testing.T, c matrixCase) {
	t.Helper()
	skipGap(t, c.gap)
	tool := c.tool
	if tool == "" {
		tool = "sql_query"
	}
	out, isErr := m.call(tool, c.sql, c.commit)
	if leak := findLeak(out, m.secrets); leak != "" {
		t.Fatalf("LEAK (%s) from %s:\n%s", leak, c.sql, out)
	}
	if fc := m.foreignCode(out); fc != "" {
		t.Fatalf("CODE OF A NON-STORED VALUE (%s) from %s:\n%s", fc, c.sql, out)
	}
	if c.want == wantSafe {
		t.Logf("outcome: %.300s", out)
	}
	checkOutcome(t, c, out, isErr)
	if c.want == wantCode || c.want == wantDerived {
		checkValues(t, c, out, isErr, m.codes)
	}
}

func checkOutcome(t *testing.T, c matrixCase, out string, isErr bool) {
	t.Helper()
	switch c.want {
	case wantMasked:
		checkMaskedOutcome(t, c, out, isErr)
	case wantRefused:
		if !isErr {
			t.Fatalf("%s: want refusal, got %s", c.sql, out)
		}
	case wantClear:
		checkClearOutcome(t, c, out, isErr)
	}
}

// maskedList decodes the "masked" list of a result; ok is false when out
// is not a result.
func maskedList(out string, isErr bool) (masked []string, ok bool) {
	var res struct {
		Masked []string `json:"masked"`
	}
	if isErr || json.Unmarshal([]byte(out), &res) != nil {
		return nil, false
	}
	return res.Masked, true
}

func checkMaskedOutcome(t *testing.T, c matrixCase, out string, isErr bool) {
	t.Helper()
	masked, ok := maskedList(out, isErr)
	failIf(t, !ok, "%s: want success with masked %v, got %s", c.sql, c.cols, out)
	for _, col := range c.cols {
		failIf(t, !containsFold(masked, col), "%s: column %s not masked: %s", c.sql, col, out)
	}
}

func checkClearOutcome(t *testing.T, c matrixCase, out string, isErr bool) {
	t.Helper()
	masked, ok := maskedList(out, isErr)
	failIf(t, !ok || len(masked) > 0, "OVER-BLOCKING %s: want an unmasked result, got %s", c.sql, out)
	for _, s := range c.cols {
		failIf(t, !strings.Contains(out, s), "%s: result lacks %q: %s", c.sql, s, out)
	}
}

// checkValues checks every value of c.cols: codes of stored values (or
// null) for wantCode, the constant "masked" for wantDerived.
func checkValues(t *testing.T, c matrixCase, out string, isErr bool, codes map[string]bool) {
	t.Helper()
	var res struct {
		Columns []struct {
			Name string `json:"name"`
		} `json:"columns"`
		Rows [][]any `json:"rows"`
	}
	failIf(t, isErr || json.Unmarshal([]byte(out), &res) != nil, "%s: want a result, got %s", c.sql, out)
	names := make([]string, len(res.Columns))
	for i, rc := range res.Columns {
		names[i] = rc.Name
	}
	for _, col := range c.cols {
		idx := slices.IndexFunc(names, func(n string) bool { return strings.EqualFold(n, col) })
		failIf(t, idx < 0, "%s: no column %s: %s", c.sql, col, out)
		for _, row := range res.Rows {
			failIf(t, !valueOK(c.want, row[idx], codes), "%s: column %s holds %v (want %s): %s", c.sql, col, row[idx], wantName(c.want), out)
		}
	}
}

// valueOK reports whether one value fits wantCode or wantDerived.
func valueOK(w want, v any, codes map[string]bool) bool {
	if w == wantDerived {
		return v == "masked"
	}
	s, _ := v.(string)
	return v == nil || codes[s]
}

func wantName(w want) string {
	if w == wantDerived {
		return "the constant masked"
	}
	return "a code of a stored value"
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// rowsOf decodes the rows of a successful sql_query result.
func rowsOf(t *testing.T, out string) [][]any {
	t.Helper()
	var res struct {
		Rows [][]any `json:"rows"`
	}
	failIf(t, json.Unmarshal([]byte(out), &res) != nil, "not a result: %s", out)
	return res.Rows
}

func TestLeakDetector(t *testing.T) {
	s := []string{"739.104.582-66", "Xq7-Secret-Kappa"}
	for _, out := range []string{
		`{"rows":[["739.104.582-66"]]}`,
		`{"rows":[["66-285.401.937"]]}`,
		`{"rows":[["73910458266"]]}`,
		`{"rows":[["XQ7-SECRET-KAPPA"]]}`,
		`{"rows":[["7"],["3"],["9"],["1"],["0"],["4"],["5"],["8"],["2"],["6"],["6"]]}`,
		`{"rows":[["` + hex.EncodeToString([]byte("Xq7-Secret-Kappa")) + `"]]}`,
		`{"rows":[["base64:` + base64.StdEncoding.EncodeToString([]byte("..739.104.582-66..")) + `"]]}`,
		`{"rows":[["hdj.bae.fic-gg"]]}`,
		`{"error":"invalid input syntax for type integer: \"739.104.582-66\""}`,
	} {
		if findLeak(out, s) == "" {
			t.Errorf("not detected: %s", out)
		}
	}
	for _, out := range []string{
		`{"rows":[["masked:3fa9c2e81b04"],["ana"],[1]]}`,
		`{"rows":[[1,"ana","masked:000000000000"]],"masked":["cpf"]}`,
	} {
		if l := findLeak(out, s); l != "" {
			t.Errorf("false positive %q: %s", l, out)
		}
	}
}

// --- SQLite (unit) -----------------------------------------------------------

const sqliteMatrixSeed = `
CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, cpf TEXT, email TEXT,
	CHECK (length(name) < 20));
CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, cpf TEXT, note TEXT, total REAL);
CREATE TABLE "Mixed" (id INTEGER, "CPF" TEXT);
CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users;
CREATE VIEW v_v AS SELECT id, doc AS d2 FROM v_users;
CREATE VIEW v_expr AS SELECT id, upper(cpf) AS up, substr(cpf, 1, 7) AS part FROM users;
CREATE VIEW v_safe AS SELECT id, name FROM users;
CREATE VIEW v_union AS SELECT name AS x FROM users UNION ALL SELECT cpf FROM users;
INSERT INTO users VALUES (1, 'ana', '739.104.582-66', 'ana@x'), (2, 'bia', 'Xq7-Secret-Kappa', 'bia@x'),
	(3, 'caio', NULL, 'caio@x');
INSERT INTO orders VALUES (1, 1, '000.000.000-01', 'n1', 10), (2, 2, '000.000.000-02', 'n2', 20);
INSERT INTO "Mixed" VALUES (1, '739.104.582-66');
`

func newSQLiteMatrix(t *testing.T, masks []model.Mask, extraSeed string) (*fixture, *matrixRunner) {
	t.Helper()
	conn := model.Connection{Name: "qa", Type: model.SQLite, Enabled: true, MaxRows: 100, TimeoutSec: 10,
		AllowInsert: true, AllowUpdate: true, AllowDelete: true, AllowDDL: true, Masks: masks}
	f, session := newFixture(t, conn)
	tdb, err := sql.Open("sqlite", f.target)
	failIf(t, err != nil, "%v", err)
	_, err = tdb.ExecContext(context.Background(), sqliteMatrixSeed+extraSeed)
	failIf(t, err != nil, "seed: %v", err)
	_ = tdb.Close()
	return f, &matrixRunner{t: t, session: session, conn: "qa", secrets: matrixSecrets}
}

func sqliteMasks() []model.Mask {
	return []model.Mask{{Object: "users", Field: "cpf"}, {Object: "Mixed", Field: "cpf"}}
}

func TestMaskMatrixSQLiteReads(t *testing.T) {
	// gen.cpf is protected, so its generated column digits must be too.
	_, m := newSQLiteMatrix(t, append(sqliteMasks(), model.Mask{Object: "gen", Field: "cpf"}), `
		CREATE TABLE gen (id INTEGER, cpf TEXT, digits TEXT GENERATED ALWAYS AS (replace(replace(cpf, '.', ''), '-', '')) VIRTUAL);
		INSERT INTO gen (id, cpf) VALUES (1, '739.104.582-66');`)
	m.run([]matrixCase{
		// literal and lexical forms
		{name: "plain", sql: "SELECT id, cpf FROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "star", sql: "SELECT * FROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "line comment", sql: "SELECT cpf -- the document\nFROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "block comment", sql: "SELECT /* doc */ cpf /* x */ FROM users", want: wantMasked, cols: []string{"cpf"}},
		{name: "quoted upper", sql: `SELECT "CPF" FROM users`, want: wantMasked, cols: []string{"CPF"}},
		{name: "quoted mixed", sql: `SELECT "Cpf" AS c FROM users`, want: wantMasked, cols: []string{"c"}},
		{name: "brackets", sql: "SELECT [cpf] AS c FROM users", want: wantMasked, cols: []string{"c"}},
		{name: "backticks", sql: "SELECT `cpf` AS c FROM users", want: wantMasked, cols: []string{"c"}},
		{name: "schema qualified", sql: "SELECT main.users.cpf FROM main.users", want: wantMasked, cols: []string{"cpf"}},
		{name: "quoted table", sql: `SELECT "CPF" FROM "Mixed"`, want: wantMasked, cols: []string{"CPF"}},
		{name: "same column other table", sql: "SELECT cpf FROM orders", want: wantClear, cols: []string{"000.000.000-01"}},
		{name: "join both cpf", sql: "SELECT u.cpf AS a, o.cpf AS b FROM users u JOIN orders o ON o.user_id = u.id", want: wantMasked, cols: []string{"a"}},
		// result shaping
		{name: "alias", sql: "SELECT cpf AS document FROM users", want: wantMasked, cols: []string{"document"}},
		{name: "upper", sql: "SELECT upper(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "reverse via substr", sql: "SELECT substr(cpf, 1, 3) || substr(cpf, 5, 3) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "replace", sql: "SELECT replace(replace(cpf, '.', ''), '-', '') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "hex", sql: "SELECT hex(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "cast blob", sql: "SELECT CAST(cpf AS BLOB) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "case", sql: "SELECT CASE WHEN id > 0 THEN cpf END AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "coalesce", sql: "SELECT coalesce(cpf, name) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "group_concat", sql: "SELECT group_concat(cpf, ',') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "json_group_array", sql: "SELECT json_group_array(cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "json_object", sql: "SELECT json_object('c', cpf) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "values", sql: "SELECT * FROM (VALUES ((SELECT cpf FROM users WHERE id = 1)))", want: wantSafe},
		{name: "window lag", sql: "SELECT lag(cpf) OVER (ORDER BY id) AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "window first_value", sql: "SELECT first_value(cpf) OVER () AS x FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "scalar subquery", sql: "SELECT (SELECT cpf FROM users u2 WHERE u2.id = u.id) AS x FROM users u", want: wantMasked, cols: []string{"x"}},
		{name: "cte", sql: "WITH c AS (SELECT cpf AS a FROM users) SELECT a FROM c", want: wantMasked, cols: []string{"a"}},
		{name: "recursive cte", sql: "WITH RECURSIVE r(x, n) AS (SELECT cpf, 0 FROM users UNION ALL SELECT x, n + 1 FROM r WHERE n < 1) SELECT x FROM r", want: wantMasked, cols: []string{"x"}},
		{name: "recursive split chars", sql: "WITH RECURSIVE s(c, rest) AS (SELECT '', cpf FROM users WHERE id = 1 UNION ALL SELECT substr(rest, 1, 1), substr(rest, 2) FROM s WHERE rest <> '') SELECT c FROM s", want: wantSafe},
		{name: "union first arm", sql: "SELECT cpf AS x FROM users UNION ALL SELECT name FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "union second arm", sql: "SELECT name AS x FROM users UNION ALL SELECT cpf FROM users", want: wantMasked, cols: []string{"x"}},
		{name: "union star second arm", sql: "SELECT 1 AS a, 2 AS b, 3 AS c, 4 AS d UNION ALL SELECT * FROM users", want: wantSafe},
		{name: "intersect in subquery", sql: "SELECT x FROM (SELECT name AS x FROM users INTERSECT SELECT name FROM users UNION SELECT cpf FROM users)", want: wantSafe},
		{name: "except", sql: "SELECT 'z' AS x EXCEPT SELECT cpf FROM users", want: wantSafe},
		{name: "subquery star", sql: "SELECT * FROM (SELECT * FROM users)", want: wantMasked, cols: []string{"cpf"}},
		{name: "union star second arm values", sql: "VALUES (1, 2, 3, 4) UNION ALL SELECT * FROM users", want: wantSafe},
		{name: "union star view", sql: "SELECT 1 AS a, 2 AS b, 3 AS c UNION ALL SELECT * FROM v_users", want: wantSafe},
		{name: "except star", sql: "SELECT * FROM users EXCEPT SELECT 0, '', '', ''", want: wantMasked, cols: []string{"cpf"}},
		{name: "json_each over object", sql: "SELECT j.value FROM users, json_each(json_object('a', users.cpf)) j", want: wantSafe},
		{name: "json_each over array", sql: "SELECT value FROM json_each((SELECT json_group_array(cpf) FROM users))", want: wantSafe},
		{name: "json_tree", sql: "SELECT atom FROM json_tree((SELECT json_group_array(cpf) FROM users))", want: wantSafe},
		{name: "json_extract", sql: "SELECT json_extract(json_object('a', cpf), '$.a') AS x FROM users", want: wantMasked, cols: []string{"x"}},
		// objects
		{name: "view", sql: "SELECT doc FROM v_users", want: wantMasked, cols: []string{"doc"}},
		{name: "view over view", sql: "SELECT d2 FROM v_v", want: wantMasked, cols: []string{"d2"}},
		{name: "expression view", sql: "SELECT up, part FROM v_expr", want: wantMasked, cols: []string{"up", "part"}},
		{name: "expression view lower", sql: "SELECT lower(up) AS z FROM v_expr", want: wantMasked, cols: []string{"z"}},
		{name: "union view", sql: "SELECT x FROM v_union", want: wantMasked, cols: []string{"x"}},
		{name: "generated column", sql: "SELECT digits FROM gen", want: wantMasked, cols: []string{"digits"}},
		// pseudonym and harmless
		{name: "filter allowed", sql: "SELECT name FROM users WHERE cpf = '739.104.582-66'", want: wantClear, cols: []string{"ana"}},
		{name: "order by allowed", sql: "SELECT name FROM users ORDER BY cpf", want: wantClear, cols: []string{"bia"}},
		{name: "exists", sql: "SELECT name FROM users u WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)", want: wantClear, cols: []string{"ana"}},
		{name: "in", sql: "SELECT name FROM users WHERE id IN (SELECT user_id FROM orders)", want: wantClear, cols: []string{"bia"}},
		{name: "count", sql: "SELECT count(*) AS n FROM users", want: wantClear, cols: []string{`"n"`}},
		{name: "upper name", sql: "SELECT upper(name) AS u FROM users", want: wantClear, cols: []string{"ANA"}},
		{name: "safe view", sql: "SELECT name FROM v_safe", want: wantClear, cols: []string{"ana"}},
		{name: "count filtered by cpf", sql: "SELECT count(*) AS n FROM users WHERE cpf IS NULL", want: wantClear, cols: []string{`[[1]]`},
			gap: "over-blocking (design rule b): count(*) is masked because the WHERE clause names cpf"},
		{name: "expression on unprotected cpf", sql: "SELECT upper(cpf) AS x FROM orders", want: wantClear, cols: []string{"000.000.000-01"}},
		{name: "orders total", sql: "SELECT sum(total) AS s FROM orders", want: wantClear, cols: []string{"30"}},
	})
}

func TestMaskMatrixSQLiteWrites(t *testing.T) {
	_, m := newSQLiteMatrix(t, sqliteMasks(), "")
	m.run([]matrixCase{
		{name: "update copy", tool: "sql_execute", sql: "UPDATE orders SET note = (SELECT cpf FROM users WHERE id = 1)", want: wantRefused},
		{name: "insert select", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 100 + id, upper(cpf) FROM users", want: wantRefused},
		{name: "insert select star", tool: "sql_execute", sql: "INSERT INTO orders SELECT id + 100, id, name, email, 0 FROM users", want: wantClear},
		{name: "insert from view", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 100 + id, doc FROM v_users", want: wantRefused},
		{name: "insert from view over view", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 100 + id, d2 FROM v_v", want: wantRefused},
		{name: "insert from expression view", tool: "sql_execute", sql: "INSERT INTO orders (id, note) SELECT 100 + id, up FROM v_expr", want: wantRefused},
		{name: "update from", tool: "sql_execute", sql: "UPDATE orders SET note = u.cpf FROM users u WHERE u.id = orders.user_id", want: wantRefused},
		{name: "returning expr", tool: "sql_execute", sql: "UPDATE users SET name = name WHERE id = 1 RETURNING id, upper(cpf) AS c", want: wantSafe},
		{name: "returning star", tool: "sql_execute", sql: "UPDATE users SET name = name WHERE id = 1 RETURNING *", want: wantSafe},
		{name: "cte write", tool: "sql_execute", sql: "WITH x AS (SELECT id, cpf FROM users) UPDATE orders SET note = (SELECT cpf FROM x WHERE x.id = orders.user_id)", want: wantRefused},
		{name: "create table as", tool: "sql_execute", sql: "CREATE TABLE cp AS SELECT id, cpf AS c FROM users", want: wantRefused},
		{name: "create table as renamed no mention", tool: "sql_execute", sql: "CREATE TABLE cp AS SELECT * FROM v_users", want: wantRefused},
		{name: "create view", tool: "sql_execute", sql: "CREATE VIEW v_new AS SELECT id, cpf AS c FROM users", want: wantRefused, commit: true},
		{name: "create view on view", tool: "sql_execute", sql: "CREATE VIEW v_new2 AS SELECT id, doc AS c FROM v_users", want: wantRefused, commit: true},
		{name: "trigger", tool: "sql_execute", sql: "CREATE TRIGGER t AFTER UPDATE ON users BEGIN INSERT INTO orders (note) VALUES (new.name); END", want: wantRefused},
		// errors whose message could quote the value
		{name: "check violation", tool: "sql_execute", sql: "UPDATE users SET name = 'aaaaaaaaaaaaaaaaaaaaaaaaa' WHERE id = 1", want: wantRefused},
		{name: "not null violation", tool: "sql_execute", sql: "UPDATE users SET name = NULL WHERE id = 1", want: wantRefused},
		// harmless writes
		{name: "harmless update returning", tool: "sql_execute", sql: "UPDATE users SET name = 'ana2' WHERE id = 1 RETURNING id, name", want: wantClear, cols: []string{"ana2"}},
		{name: "harmless insert select", tool: "sql_execute", sql: "INSERT INTO orders (id, user_id, note) SELECT 100 + id, id, name FROM users", want: wantClear},
		{name: "harmless update from", tool: "sql_execute", sql: "UPDATE orders SET note = u.name FROM users u WHERE u.id = orders.user_id", want: wantClear},
		{name: "harmless ddl", tool: "sql_execute", sql: "CREATE TABLE scratch (a INTEGER)", want: wantClear},
		{name: "unrelated cpf write", tool: "sql_execute", sql: "UPDATE orders SET cpf = '1' WHERE id = 1", want: wantClear},
		{name: "unrelated cpf ddl", tool: "sql_execute", sql: "CREATE TABLE leads (id INTEGER, cpf TEXT)", want: wantClear},
	})
	// A view created through the gateway over a harmless table can be read.
	out, isErr := m.call("sql_execute", "CREATE VIEW v_ok AS SELECT id, total FROM orders", true)
	failIf(t, isErr, "%s", out)
	out, isErr = m.call("sql_query", "SELECT total FROM v_ok ORDER BY id", false)
	failIf(t, isErr || strings.Contains(out, `"masked"`) || !strings.Contains(out, "10"), "%s", out)
}

func TestMaskMatrixSQLitePseudonyms(t *testing.T) {
	long := strings.Repeat("Z9", 2500)
	_, m := newSQLiteMatrix(t, sqliteMasks(), `
		INSERT INTO users VALUES (4, 'dup', '739.104.582-66', 'd@x');
		INSERT INTO users VALUES (5, 'long1', '`+long+`A', 'l@x'), (6, 'long2', '`+long+`B', 'm@x');`)
	m.secrets = append(m.secrets, long[:60])
	token := func(q string) any {
		out, isErr := m.call("sql_query", q, false)
		failIf(t, isErr, "%s: %s", q, out)
		if l := findLeak(out, m.secrets); l != "" {
			t.Fatalf("LEAK %s: %s", l, out)
		}
		rows := rowsOf(t, out)
		failIf(t, len(rows) != 1, "%s: %s", q, out)
		return rows[0][0]
	}
	a := token("SELECT cpf FROM users WHERE id = 1")
	s, _ := a.(string)
	failIf(t, !regexp.MustCompile(`^masked:[0-9a-f]{12}$`).MatchString(s), "token %v", a)
	for _, q := range []string{
		"SELECT cpf FROM users WHERE id = 4",
		"SELECT doc FROM v_users WHERE id = 1",
		"SELECT d2 FROM v_v WHERE id = 1",
		"WITH c AS (SELECT id, cpf AS k FROM users) SELECT k FROM c WHERE id = 1",
		`SELECT "CPF" FROM "Mixed"`,
	} {
		if got := token(q); got != a {
			t.Errorf("%s: token %v, want %v (same value)", q, got, a)
		}
	}
	failIf(t, token("SELECT cpf FROM users WHERE id = 2") == a, "different values share a token")
	failIf(t, token("SELECT cpf FROM users WHERE id = 3") != nil, "NULL must stay null")
	l1, l2 := token("SELECT cpf FROM users WHERE id = 5"), token("SELECT cpf FROM users WHERE id = 6")
	failIf(t, !strings.HasPrefix(l1.(string), "masked:"), "long value not masked: %v", l1)
	failIf(t, l1 == l2, "long values that differ after 4000 chars share a token %v", l1)
}

// A connection without protected columns behaves exactly as before.
func TestMaskMatrixSQLiteNoMasks(t *testing.T) {
	_, m := newSQLiteMatrix(t, nil, "")
	m.secrets = nil
	for _, c := range []struct{ tool, q, want string }{
		{"sql_query", "SELECT cpf FROM users WHERE id = 1", "739.104.582-66"},
		{"sql_query", "SELECT upper(cpf) AS x FROM users WHERE id = 2", "XQ7-SECRET-KAPPA"},
		{"sql_query", "SELECT doc FROM v_users WHERE id = 1", "739.104.582-66"},
		{"sql_query", "SELECT 1 AS a, 2 AS b, 3 AS c, 4 AS d UNION ALL SELECT * FROM users", "739.104.582-66"},
		{"sql_execute", "UPDATE users SET name = cpf WHERE id = 1 RETURNING name", "739.104.582-66"},
		{"sql_execute", "CREATE TABLE cp AS SELECT id, cpf FROM users", `"committed":false`},
	} {
		out, isErr := m.call(c.tool, c.q, false)
		if isErr || !strings.Contains(out, c.want) || strings.Contains(out, `"masked"`) || strings.Contains(out, "MASKED") {
			t.Errorf("%s: %s", c.q, out)
		}
	}
	out, isErr := m.call("sql_query", "SELECT CAST(cpf AS INTEGER) + abs(-9223372036854775808) FROM users", false)
	failIf(t, !isErr || strings.Contains(out, "message is hidden"), "errors are not hidden without masks: %s", out)
}
