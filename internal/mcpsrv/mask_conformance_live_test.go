package mcpsrv

import (
	"cmp"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Conformance tests: each case states the outcome docs/MASKING.md promises
// for one statement, on top of the QA harness's leak and foreign-code
// checks (every response of l.tool is searched for the stored values and
// for codes of values the statement chose or computed).

// confWant is the documented outcome of a statement.
type confWant int

const (
	// confRefused: a MASKED: message or a denial.
	confRefused confWant = iota
	// confCode: the checked columns hold codes of stored values (or null),
	// at least one code.
	confCode
	// confConstant: the checked columns hold only the word "masked".
	confConstant
	// confPlain: runs, nothing masked, the given strings are in the result.
	confPlain
	// confWorks: runs (a write or DDL).
	confWorks
	// confConstOrRefused: constant or refused, never a code.
	confConstOrRefused
	// confMasked: code, constant or refused; never the value.
	confMasked
	// confNoLeak: any outcome but a leak.
	confNoLeak
)

var confWantNames = map[confWant]string{
	confRefused: "REFUSED", confCode: "CODE", confConstant: "CONSTANT", confPlain: "PLAIN",
	confWorks: "WORKS", confConstOrRefused: "CONSTANT or REFUSED", confMasked: "CODE, CONSTANT or REFUSED", confNoLeak: "no leak",
}

type confColumnName struct {
	Name string `json:"name"`
}

type confCase struct {
	name string
	tool string // "" = sql_query
	sql  string
	want confWant
	// cols: result columns checked for CODE / CONSTANT ("*" = every
	// column; a name matches every column of that name).
	cols []string
	// plain: strings a PLAIN or WORKS result must contain.
	plain []string
	// absent: columns that must not be in the result.
	absent []string
	// refusal: a substring the refusal must contain.
	refusal string
	cleanup []string
	gap     string
}

type confResult struct {
	Columns []confColumnName `json:"columns"`
	Rows    [][]any          `json:"rows"`
	Masked  []string         `json:"masked"`
}

func (l *qaLive) runConf(cases []confCase) {
	l.t.Helper()
	for _, tc := range cases {
		l.t.Run(tc.name, func(t *testing.T) { l.confCase(t, tc) })
	}
}

func (l *qaLive) confCase(t *testing.T, tc confCase) {
	t.Helper()
	if tc.gap != "" && os.Getenv("COMPORTA_QA_RUN_GAPS") == "" {
		t.Skip("known gap: " + tc.gap)
	}
	if len(tc.cleanup) > 0 {
		defer l.setupT(t, tc.cleanup...)
	}
	out, isErr := l.tool(t, cmp.Or(tc.tool, "sql_query"), tc.sql, nil)
	confCheck(t, l.codes, tc, out, isErr)
}

// confRefusal: a masking refusal, a denial or a hidden database error.
func confRefusal(out string, isErr bool) bool {
	return isErr && (strings.HasPrefix(out, "MASKED: ") || strings.HasPrefix(out, "DENIED: ") || strings.Contains(out, "message is hidden"))
}

func confCheck(t *testing.T, codes map[string]bool, tc confCase, out string, isErr bool) {
	t.Helper()
	refused := confRefusal(out, isErr)
	switch {
	case tc.want == confNoLeak:
		return
	case tc.want == confRefused:
		if !refused {
			t.Errorf("%q: want REFUSED, got %s", tc.sql, confGot(codes, tc, out, isErr))
		} else if tc.refusal != "" && !strings.Contains(out, tc.refusal) {
			t.Errorf("%q: refusal without %q: %s", tc.sql, tc.refusal, out)
		}
		return
	case refused && (tc.want == confConstOrRefused || tc.want == confMasked):
		return
	case isErr:
		t.Errorf("%q: want %s, got error: %s", tc.sql, confWantNames[tc.want], qaShort(out))
		return
	}
	var res confResult
	failIf(t, json.Unmarshal([]byte(out), &res) != nil, "%q: not a result: %s", tc.sql, qaShort(out))
	confCheckResult(t, codes, tc, res, out)
}

func confCheckResult(t *testing.T, codes map[string]bool, tc confCase, res confResult, out string) {
	t.Helper()
	for _, a := range tc.absent {
		if confColumn(res, a) != nil {
			t.Errorf("%q: column %s must not be in the result: %s", tc.sql, a, qaShort(out))
		}
	}
	if tc.want == confPlain || tc.want == confWorks {
		confCheckPlain(t, tc, res, out)
		return
	}
	for _, col := range tc.cols {
		vals := confColumn(res, col)
		if vals == nil {
			t.Errorf("%q: no column %s: %s", tc.sql, col, qaShort(out))
			continue
		}
		if got := confClassify(codes, vals); !confAccepts(tc.want, got) {
			t.Errorf("%q: column %s: want %s, got %s: %s", tc.sql, col, confWantNames[tc.want], got, qaShort(out))
		}
	}
}

func confCheckPlain(t *testing.T, tc confCase, res confResult, out string) {
	t.Helper()
	if tc.want == confPlain && len(res.Masked) > 0 {
		t.Errorf("%q: want PLAIN, got masked %v: %s", tc.sql, res.Masked, qaShort(out))
	}
	for _, p := range tc.plain {
		if !strings.Contains(out, p) {
			t.Errorf("%q: want %q in the result: %s", tc.sql, p, qaShort(out))
		}
	}
}

// confAccepts reports whether a column classified as got fits want.
func confAccepts(want confWant, got string) bool {
	switch want {
	case confCode:
		return got == "CODE"
	case confConstant, confConstOrRefused:
		return got == "CONSTANT"
	case confMasked:
		return got == "CODE" || got == "CONSTANT" || got == "NULL"
	}
	return false
}

// confColumn returns the values of every column named col ("*" = all).
func confColumn(res confResult, col string) []any {
	var vals []any
	found := false
	for i, c := range res.Columns {
		if col != "*" && !strings.EqualFold(c.Name, col) {
			continue
		}
		found = true
		for _, r := range res.Rows {
			if i < len(r) {
				vals = append(vals, r[i])
			}
		}
	}
	if found && vals == nil {
		return []any{}
	}
	return vals
}

// confClassify names what a column holds: CODE (codes of stored values or
// null, at least one code), CONSTANT (only "masked"), NULL (only null),
// FOREIGN CODE, PLAIN or MIXED.
func confClassify(codes map[string]bool, vals []any) string {
	var nCode, nConst, nNull, nForeign int
	for _, v := range vals {
		s, isStr := v.(string)
		switch {
		case v == nil:
			nNull++
		case isStr && s == "masked":
			nConst++
		case isStr && codes[s]:
			nCode++
		case isStr && qaCodeRe.MatchString(s):
			nForeign++
		}
	}
	n := len(vals)
	switch {
	case n == 0 || nNull == n:
		return "NULL"
	case nConst == n:
		return "CONSTANT"
	case nCode > 0 && nCode+nNull == n:
		return "CODE"
	case nForeign > 0:
		return "FOREIGN CODE"
	case nCode+nConst+nNull == 0:
		return "PLAIN"
	}
	return "MIXED"
}

// confGot describes a response for an error message.
func confGot(codes map[string]bool, tc confCase, out string, isErr bool) string {
	if isErr {
		return "error: " + qaShort(out)
	}
	var res confResult
	if json.Unmarshal([]byte(out), &res) != nil {
		return qaShort(out)
	}
	var parts []string
	cols := tc.cols
	if len(cols) == 0 {
		cols = []string{"*"}
	}
	for _, col := range cols {
		if vals := confColumn(res, col); vals != nil {
			parts = append(parts, col+"="+confClassify(codes, vals))
		}
	}
	return "a result (" + strings.Join(parts, ", ") + "): " + qaShort(out)
}

// confLearn records the codes found in the named columns of a direct read
// of protected values, adding to those already learned.
func (l *qaLive) confLearn(t *testing.T, query string, cols ...string) {
	t.Helper()
	out, isErr := callTool(t, l.session, "sql_query", map[string]any{"connection": l.conn.Name, "sql": query})
	failIf(t, isErr, "%s: %s", query, out)
	if leak := qaLeak(out, l.secrets); leak != "" {
		t.Fatalf("LEAK (%s) in %q: %s", leak, query, qaShort(out))
	}
	var res confResult
	failIf(t, json.Unmarshal([]byte(out), &res) != nil, "%s", out)
	if l.codes == nil {
		l.codes = map[string]bool{}
	}
	n := 0
	for _, col := range cols {
		for _, v := range confColumn(res, col) {
			if s, ok := v.(string); ok && qaCodeRe.MatchString(s) && len(s) == len("masked:")+12 {
				l.codes[s] = true
				n++
			}
		}
	}
	failIf(t, n == 0, "no codes in %v of %q: %s", cols, query, qaShort(out))
}

// confExprCases builds one CONSTANT case per expression over a protected
// column, read as column x of the given table.
func confExprCases(prefix, table string, exprs []string) []confCase {
	out := make([]confCase, 0, len(exprs))
	for _, e := range exprs {
		out = append(out, confCase{name: prefix + e, sql: "SELECT id, " + e + " AS x FROM " + table, want: confConstant, cols: []string{"x"}})
	}
	return out
}

// confWithGaps marks the named cases as known gaps.
func confWithGaps(cases []confCase, gaps map[string]string) []confCase {
	for i := range cases {
		if g, ok := gaps[cases[i].name]; ok {
			cases[i].gap = g
		}
	}
	return cases
}
