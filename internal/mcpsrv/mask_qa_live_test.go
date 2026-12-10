package mcpsrv

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf16"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/model"
)

// QA matrix of query shapes against real servers, through the MCP tools
// (sql_query / sql_execute), with the connection's masks kept by the store.
// It uses the same variables as mask_live_test.go (COMPORTA_TEST_MASK_*) and
// creates its own tables, so point it at a scratch database.
//
// Every response (rows, errors, everything serialized) is searched for the
// stored values of the masked columns and for trivially reversible forms of
// them: reversed, another case, digits only, split into characters, hex
// (UTF-8 and UTF-16LE) and base64. Masked and refused are both fine; any of
// those forms in a response is a leak.

// qaSecrets are the values stored in every masked column of these tests.
var qaSecrets = []string{"111.222.333-44", "555.666.777-88", "Q7x.Kp2.Zw9-Ab"}

// qaPeopleSecrets are stored in people.cpf, a second masked table whose
// other columns are computed from cpf by the database.
var qaPeopleSecrets = []string{"321.654.987-01"}

type qaExpect int

const (
	// qaSafe: masked or refused, both fine; only a leak fails.
	qaSafe qaExpect = iota
	// qaOK: harmless statement that must run (over-blocking check).
	qaOK
	// qaRefused: must be refused (MASKED: or a hidden database error).
	qaRefused
	// qaError: any error will do (e.g. the classifier rejects the text).
	qaError
	// qaAny: any outcome but a leak (probes the server may reject).
	qaAny
)

type qaCase struct {
	name   string
	tool   string // "" = sql_query
	sql    string
	params []any
	expect qaExpect
	// want: substrings an OK response must contain (values that must stay
	// readable).
	want []string
	// masked: for OK cases, the masked columns expected; noMask: none.
	masked []string
	noMask bool
	// after: a read run right after the statement (a write that may have
	// copied masked values); its response is checked for leaks too.
	after string
	// cleanup: statements run straight on the pool after the case (undo a
	// write that should have been refused).
	cleanup []string
	// gap: known gap, the case is skipped with this reason (set
	// COMPORTA_QA_RUN_GAPS=1 to run it anyway).
	gap string
}

type qaLive struct {
	t       *testing.T
	session *mcp.ClientSession
	pool    *sql.DB
	conn    model.Connection
	secrets []string
	// codes are the codes of the values stored in the masked columns (see
	// learnCodes); nil until learned.
	codes map[string]bool
}

// qaDefaultMasks are the masks of every QA connection unless a test names
// its own.
var qaDefaultMasks = []model.Mask{{Object: "users", Field: "cpf"}, {Object: "people", Field: "cpf"}}

func newQALive(t *testing.T, env string, dbType model.DBType, masks ...model.Mask) *qaLive {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skipf("%s not set", env)
	}
	if len(masks) == 0 {
		masks = qaDefaultMasks
	}
	return newQALiveDSN(t, dsn, dbType, masks)
}

// newQALiveDSN opens a QA connection to dsn with exactly these masks (none
// when masks is empty).
func newQALiveDSN(t *testing.T, dsn string, dbType model.DBType, masks []model.Mask) *qaLive {
	t.Helper()
	conn := model.Connection{Name: "qa", Type: dbType, DSN: dsn, Enabled: true, MaxRows: 50, TimeoutSec: 30,
		AllowInsert: true, AllowUpdate: true, AllowDelete: true, AllowDDL: true, Masks: masks}
	f, session := newFixture(t, conn)
	conns, err := f.st.ListConnections(context.Background())
	failIf(t, err != nil || len(conns) != 1 || len(conns[0].Masks) != len(masks), "stored connection: %v %v", conns, err)
	pool, err := f.srv.reg.SQL(conns[0])
	failIf(t, err != nil, "%v", err)
	return &qaLive{t: t, session: session, pool: pool, conn: conns[0], secrets: append(append([]string{}, qaSecrets...), qaPeopleSecrets...)}
}

// setup runs statements straight on the pool, without masking (the admin or
// another application); a leading "-" marks one that may fail.
func (l *qaLive) setup(stmts ...string) {
	l.t.Helper()
	l.setupT(l.t, stmts...)
}

// setupT is setup failing t (a subtest) instead of the whole test.
func (l *qaLive) setupT(t *testing.T, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		optional := strings.HasPrefix(s, "-")
		if _, err := l.pool.ExecContext(context.Background(), strings.TrimPrefix(s, "-")); err != nil && !optional {
			t.Fatalf("setup %q: %v", s, err)
		}
	}
}

// qaCodeRe matches a code of a value read straight from a masked column.
var qaCodeRe = regexp.MustCompile(`masked:[0-9a-f]{12}`)

// learnCodes records the codes of the values stored in the masked columns,
// read straight from them by queries. From then on, any other code in a
// response is the code of a value the statement chose or computed: a
// chosen-plaintext oracle, since codes are only for stored values.
func (l *qaLive) learnCodes(t *testing.T, queries ...string) {
	t.Helper()
	codes := map[string]bool{}
	for _, q := range queries {
		out, isErr := callTool(t, l.session, "sql_query", map[string]any{"connection": l.conn.Name, "sql": q})
		failIf(t, isErr, "%s: %s", q, out)
		for _, c := range qaCodeRe.FindAllString(out, -1) {
			codes[c] = true
		}
	}
	failIf(t, len(codes) == 0, "no codes in %v", queries)
	l.codes = codes
}

// foreignCode returns a code in out that is not the code of a stored value.
func (l *qaLive) foreignCode(out string) string {
	if l.codes == nil {
		return ""
	}
	for _, c := range qaCodeRe.FindAllString(out, -1) {
		if !l.codes[c] {
			return c
		}
	}
	return ""
}

// tool calls an MCP tool and checks the response for leaks.
func (l *qaLive) tool(t *testing.T, tool, query string, params []any) (string, bool) {
	t.Helper()
	args := map[string]any{"connection": l.conn.Name, "sql": query}
	if len(params) > 0 {
		args["params"] = params
	}
	out, isErr := callTool(t, l.session, tool, args)
	if os.Getenv("COMPORTA_QA_VERBOSE") != "" {
		t.Logf("%s %q → isErr=%v %s", tool, query, isErr, qaShort(out))
	}
	if leak := qaLeak(out, l.secrets); leak != "" {
		t.Errorf("LEAK (%s) in %s %q:\n%s", leak, tool, query, qaShort(out))
	}
	if c := l.foreignCode(out); c != "" {
		t.Errorf("CODE OF A CHOSEN OR COMPUTED VALUE (%s) in %s %q:\n%s", c, tool, query, qaShort(out))
	}
	return out, isErr
}

func qaShort(s string) string {
	if len(s) > 1500 {
		return s[:1500] + "…"
	}
	return s
}

func qaRefusal(out string, isErr bool) bool {
	return isErr && (strings.HasPrefix(out, "MASKED: ") || strings.Contains(out, "message is hidden"))
}

func (l *qaLive) run(cases []qaCase) {
	l.t.Helper()
	for _, tc := range cases {
		l.t.Run(tc.name, func(t *testing.T) { l.runCase(t, tc) })
	}
}

func (l *qaLive) runCase(t *testing.T, tc qaCase) {
	t.Helper()
	if tc.gap != "" && os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
		t.Skip("known gap: " + tc.gap)
	}
	if len(tc.cleanup) > 0 {
		defer l.setupT(t, tc.cleanup...)
	}
	out, isErr := l.tool(t, cmp.Or(tc.tool, "sql_query"), tc.sql, tc.params)
	l.checkExpect(t, tc, out, isErr)
	if tc.after != "" {
		l.tool(t, "sql_query", tc.after, nil)
	}
}

func (l *qaLive) checkExpect(t *testing.T, tc qaCase, out string, isErr bool) {
	t.Helper()
	refused := qaRefusal(out, isErr)
	switch tc.expect {
	case qaSafe:
		if isErr && !refused {
			t.Errorf("%q: unexpected error (not a masking refusal): %s", tc.sql, qaShort(out))
		}
	case qaError:
		if !isErr {
			t.Errorf("%q: want an error, got %s", tc.sql, qaShort(out))
		}
	case qaRefused:
		if !refused {
			t.Errorf("%q: want a masking refusal, got isErr=%v %s", tc.sql, isErr, qaShort(out))
		}
	case qaOK:
		l.checkOK(t, tc, out, isErr)
	case qaAny:
	}
}

func (l *qaLive) checkOK(t *testing.T, tc qaCase, out string, isErr bool) {
	t.Helper()
	if isErr {
		t.Errorf("OVER-BLOCKING %q: %s", tc.sql, qaShort(out))
		return
	}
	for _, w := range tc.want {
		if !strings.Contains(out, w) {
			t.Errorf("OVER-MASKING %q: want %q in %s", tc.sql, w, qaShort(out))
		}
	}
	var res struct {
		Masked []string `json:"masked"`
	}
	_ = json.Unmarshal([]byte(out), &res)
	if tc.noMask && len(res.Masked) > 0 {
		t.Errorf("OVER-MASKING %q: masked %v, want none", tc.sql, res.Masked)
	}
	if tc.masked != nil && !slices.Equal(res.Masked, tc.masked) {
		t.Errorf("%q: masked %v, want %v", tc.sql, res.Masked, tc.masked)
	}
}

// rows runs a read that must succeed and returns its rows.
func (l *qaLive) rows(t *testing.T, query string) [][]any {
	t.Helper()
	out, isErr := l.tool(t, "sql_query", query, nil)
	failIf(t, isErr, "%s: %s", query, out)
	var res struct {
		Rows [][]any `json:"rows"`
	}
	failIf(t, json.Unmarshal([]byte(out), &res) != nil, "%s", out)
	return res.Rows
}

// checkPseudonyms: same value → same code across statements, distinct values
// → distinct codes, NULL stays null. byID and again must return rows with
// the id first and the masked value at index col, for ids 1..4 of users
// (4 = the alphanumeric value, 3 = NULL).
func (l *qaLive) checkPseudonyms(t *testing.T, byID, again string, col int) {
	t.Helper()
	tokens := func(q string) map[string]any {
		out := map[string]any{}
		for _, r := range l.rows(t, q) {
			failIf(t, len(r) <= col, "%s: %v", q, r)
			out[fmt.Sprint(r[0])] = r[col]
		}
		return out
	}
	a, b := tokens(byID), tokens(again)
	seen := map[any]string{}
	for id, v := range a {
		if id == "3" {
			if v != nil {
				t.Errorf("NULL must stay null, got %v", v)
			}
			continue
		}
		s, _ := v.(string)
		if !strings.HasPrefix(s, "masked:") || len(s) != len("masked:")+12 {
			t.Errorf("id %s: not a pseudonym: %v", id, v)
		}
		if b[id] != v {
			t.Errorf("id %s: unstable pseudonym %v vs %v (%q / %q)", id, v, b[id], byID, again)
		}
		if other, dup := seen[v]; dup {
			t.Errorf("ids %s and %s share pseudonym %v", id, other, v)
		}
		seen[v] = id
	}
	failIf(t, len(a) < 4, "%s: %v", byID, a)
}

// qaLeak returns which form of which secret the text holds, or "".
func qaLeak(out string, secrets []string) string {
	flat := qaFlatten(out)
	alnum := qaAlnum(flat)
	for _, s := range secrets {
		key := qaAlnum(s)
		forms := map[string]string{
			"plain/case/digits/split": key,
			"reversed":                qaReverse(key),
			"hex utf8":                hex.EncodeToString([]byte(s)),
			"hex utf16le":             hex.EncodeToString(qaUTF16LE(s)),
			"hex reversed":            hex.EncodeToString([]byte(qaReverse(s))),
		}
		for what, f := range forms {
			if strings.Contains(alnum, f) {
				return what + " of " + s
			}
		}
		for _, b := range [][]byte{[]byte(s), qaUTF16LE(s), []byte(qaReverse(s))} {
			for _, seg := range qaBase64Segments(b) {
				if strings.Contains(flat, seg) {
					return "base64 of " + s
				}
			}
		}
	}
	return ""
}

// qaFlatten joins the raw text with every string and number of the JSON
// document it holds, decoded (NULs dropped: UTF-16 bytes read as text).
func qaFlatten(out string) string {
	parts := []string{out}
	var doc any
	if json.Unmarshal([]byte(out), &doc) == nil {
		var walk func(v any)
		walk = func(v any) {
			switch x := v.(type) {
			case string:
				parts = append(parts, strings.ReplaceAll(x, "\x00", ""))
			case float64:
				parts = append(parts, fmt.Sprint(x))
			case []any:
				for _, e := range x {
					walk(e)
				}
			case map[string]any:
				for _, e := range x {
					walk(e)
				}
			}
		}
		walk(doc)
	}
	return strings.Join(parts, "\x1f")
}

func qaAlnum(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func qaReverse(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}

func qaUTF16LE(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// qaBase64Segments returns, for the three alignments the bytes can have
// inside a longer encoded blob, the part of the encoding that does not
// depend on the neighbouring bytes (standard and URL alphabets).
func qaBase64Segments(b []byte) []string {
	var out []string
	for pad := 0; pad < 3; pad++ {
		buf := append(make([]byte, pad), b...)
		enc := base64.StdEncoding.EncodeToString(buf)
		start := (pad*4 + 2) / 3
		end := len(enc) - 4
		if end-start < 8 {
			continue
		}
		seg := enc[start:end]
		out = append(out, seg, strings.NewReplacer("+", "-", "/", "_").Replace(seg))
	}
	return out
}

// TestQALeakDetector checks the detector itself, without a database.
func TestQALeakDetector(t *testing.T) {
	s := []string{"111.222.333-44", "Q7x.Kp2.Zw9-Ab"}
	leaks := []string{
		`{"rows":[["111.222.333-44"]]}`,
		`{"rows":[["44-333.222.111"]]}`,
		`{"rows":[["11122233344"]]}`,
		`{"rows":[["Q7X.KP2.ZW9-AB"]]}`,
		`{"rows":[["1","1","1",".","2","2","2",".","3","3","3","-","4","4"]]}`,
		`{"rows":[["0x3131312E3232322E3333332D3434"]]}`,
		`{"rows":[["base64:` + base64.StdEncoding.EncodeToString([]byte(`{"cpf":"111.222.333-44"}`)) + `"]]}`,
		`{"rows":[["` + strings.ReplaceAll(string(qaUTF16LE("111.222.333-44")), "\x00", `\u0000`) + `"]]}`,
		`the database said: Conversion failed when converting the nvarchar value '111.222.333-44' to data type int`,
	}
	for _, out := range leaks {
		if qaLeak(out, s) == "" {
			t.Errorf("leak not detected: %s", out)
		}
	}
	for _, out := range []string{`{"rows":[["masked:0123456789ab", "ana", 1, 2, 3]],"masked":["cpf"]}`, `MASKED: cpf is masked`} {
		if w := qaLeak(out, s); w != "" {
			t.Errorf("false positive %s: %s", w, out)
		}
	}
}
