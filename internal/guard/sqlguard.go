// Package guard classifies SQL statements into the operations they perform so
// the gateway can enforce per-connection permissions before anything reaches
// the database.
//
// The classifier is deliberately conservative: anything it cannot positively
// identify as a read is treated as DDL/admin. It is the first of three layers;
// reads additionally run inside a read-only (or rolled back) transaction, and
// the database user itself should only have the grants it needs.
package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/slipalison/comporta/internal/model"
)

type Analysis struct {
	// Ops lists the permissions the statement needs besides select. Empty
	// means the statement is a plain read.
	Ops []model.Op
	// Leading is the first keyword of the statement (upper case).
	Leading string
	// ReturnsRows is true for reads and for writes with RETURNING / OUTPUT.
	ReturnsRows bool
}

func (a Analysis) ReadOnly() bool { return len(a.Ops) == 0 }

// Operation is a short label for the audit log.
func (a Analysis) Operation() string {
	if a.ReadOnly() {
		return string(model.OpSelect)
	}
	parts := make([]string, len(a.Ops))
	for i, op := range a.Ops {
		parts[i] = string(op)
	}
	return strings.Join(parts, "+")
}

type tokKind int

const (
	tkWord tokKind = iota
	tkSemicolon
	tkLParen
	tkDot
	tkOther
	tkRParen
	tkComma
	tkStar
	tkLBracket // [ or { where they are not quotes
	tkRBracket
	tkString  // '...', $$...$$, q'[...]': text is the content
	tkIdent   // "...", `...`, [...]: text is the content
	tkComment // text is the comment body
)

type token struct {
	kind tokKind
	text string // upper-cased for words; the content for quoted text and comments
	// unicode marks a PostgreSQL U&'...' or U&"..." whose \XXXX escapes
	// are decoded later (they may be followed by UESCAPE).
	unicode bool
	// pos is where the token starts in the statement.
	pos int
	// raw is the content with the backslashes of escapes only dropped
	// (\x66 as x66), when that differs from text: names are looked for in
	// both, in case the server decodes an escape differently.
	raw string
}

var readLeaders = []string{"SELECT", "WITH", "SHOW", "EXPLAIN", "DESCRIBE", "DESC", "VALUES", "TABLE", "("}

// Keywords that need DDL/admin permission wherever they appear.
var adminAnywhere = []string{
	"CREATE", "ALTER", "DROP", "GRANT", "REVOKE", "DENY",
	"EXEC", "EXECUTE", "CALL",
	"OPENQUERY", "OPENROWSET", "OPENDATASOURCE",
}

// T-SQL lets statements follow each other without a separator, so for SQL
// Server these are checked anywhere in the text, not only at the start.
var mssqlAdminAnywhere = []string{
	"BEGIN", "COMMIT", "ROLLBACK", "SAVE", "USE", "DBCC", "KILL", "SHUTDOWN",
	"BACKUP", "RESTORE", "RECONFIGURE", "BULK", "WAITFOR", "SETUSER", "REVERT",
	"CHECKPOINT", "DECLARE", "GOTO",
}

// AnalyzeSQL tokenizes the query for the given dialect and returns the
// operations it needs. Exactly one statement is accepted.
func AnalyzeSQL(dbType model.DBType, query string) (Analysis, error) {
	toks, err := tokenize(dbType, query)
	if err != nil {
		return Analysis{}, err
	}
	var stmts [][]token
	var cur []token
	for _, t := range toks {
		if t.kind == tkSemicolon {
			if len(cur) > 0 {
				stmts = append(stmts, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		stmts = append(stmts, cur)
	}
	switch len(stmts) {
	case 0:
		return Analysis{}, errors.New("empty SQL statement")
	case 1:
	default:
		return Analysis{}, fmt.Errorf("only one SQL statement per call is allowed (found %d separated by ';')", len(stmts))
	}
	if err := forbidden(dbType, stmts[0]); err != nil {
		return Analysis{}, err
	}
	return analyze(dbType, stmts[0]), nil
}

// forbidden rejects statements no permission can allow. In SQLite, ATTACH
// opens any file the gateway can read as a second schema, including the
// gateway's own database, where a connection could rewrite its permissions.
func forbidden(dbType model.DBType, toks []token) error {
	if dbType != model.SQLite {
		return nil
	}
	for i, t := range toks {
		if t.kind == tkWord && (t.text == "ATTACH" || t.text == "DETACH") && (i == 0 || toks[i-1].kind != tkDot) {
			return fmt.Errorf("%s is not allowed: a connection only reaches its own database file", t.text)
		}
	}
	return nil
}

func analyze(dbType model.DBType, toks []token) Analysis {
	leading := leadingKeyword(toks)
	ops, seen := keywordOps(dbType, toks)
	statementOps(dbType, leading, seen, ops)

	var list []model.Op
	for _, op := range []model.Op{model.OpInsert, model.OpUpdate, model.OpDelete, model.OpDDL} {
		if ops[op] {
			list = append(list, op)
		}
	}
	return Analysis{
		Ops:         list,
		Leading:     leading,
		ReturnsRows: len(list) == 0 || seen["RETURNING"] || (dbType == model.SQLServer && seen["OUTPUT"]),
	}
}

func leadingKeyword(toks []token) string {
	switch toks[0].kind {
	case tkLParen:
		return "("
	case tkWord:
		return toks[0].text
	}
	return ""
}

// keywordOps marks the operations that keywords require wherever they appear,
// and returns every keyword seen.
func keywordOps(dbType model.DBType, toks []token) (map[model.Op]bool, map[string]bool) {
	ops := map[model.Op]bool{}
	seen := map[string]bool{}
	for i, t := range toks {
		// a.update / schema.delete are identifiers, not keywords
		if t.kind != tkWord || (i > 0 && toks[i-1].kind == tkDot) {
			continue
		}
		seen[t.text] = true
		// INSERT(...), REPLACE(...), TRUNCATE(...) are MySQL functions
		nextParen := i+1 < len(toks) && toks[i+1].kind == tkLParen
		for _, op := range keywordWrites(t.text, nextParen) {
			ops[op] = true
		}
		if showCreateRead(dbType, toks, i) {
			continue
		}
		if slices.Contains(adminAnywhere, t.text) || (dbType == model.SQLServer && slices.Contains(mssqlAdminAnywhere, t.text)) {
			ops[model.OpDDL] = true
		}
	}
	return ops, seen
}

// showCreateRead: the CREATE at i is that of SHOW CREATE [TEMPORARY] TABLE
// or SHOW CREATE VIEW (MySQL, MariaDB, ClickHouse), a read of the object's
// definition. Other SHOW CREATE forms stay DDL: SHOW CREATE USER can show
// authentication hashes.
func showCreateRead(dbType model.DBType, toks []token, i int) bool {
	if (dbType != model.MySQL && dbType != model.ClickHouse) || i != 1 || toks[0].kind != tkWord || toks[0].text != "SHOW" || toks[i].text != "CREATE" {
		return false
	}
	next := func(k int) string {
		if k < len(toks) && toks[k].kind == tkWord {
			return toks[k].text
		}
		return ""
	}
	obj := next(2)
	if obj == "TEMPORARY" && dbType == model.ClickHouse {
		obj = next(3)
	}
	return obj == "TABLE" || obj == "VIEW"
}

// keywordWrites is what a single write keyword requires.
func keywordWrites(kw string, nextParen bool) []model.Op {
	switch {
	case kw == "INSERT" && !nextParen:
		return []model.Op{model.OpInsert}
	case kw == "UPDATE" && !nextParen:
		return []model.Op{model.OpUpdate}
	case kw == "DELETE":
		return []model.Op{model.OpDelete}
	case kw == "MERGE":
		return []model.Op{model.OpInsert, model.OpUpdate, model.OpDelete}
	case kw == "TRUNCATE" && !nextParen:
		return []model.Op{model.OpDelete, model.OpDDL}
	}
	return nil
}

// statementOps adds what the statement as a whole requires: SELECT INTO,
// T-SQL SET, and the leading keyword.
func statementOps(dbType model.DBType, leading string, seen map[string]bool, ops map[model.Op]bool) {
	// SELECT ... INTO creates a table (or a file / variable in MySQL).
	if seen["INTO"] && !seen["INSERT"] && !seen["MERGE"] && leading != "REPLACE" {
		ops[model.OpInsert], ops[model.OpDDL] = true, true
	}
	// T-SQL: a SET outside UPDATE ... SET changes session state.
	if dbType == model.SQLServer && seen["SET"] && !seen["UPDATE"] && !seen["MERGE"] {
		ops[model.OpDDL] = true
	}
	switch {
	case slices.Contains(readLeaders, leading):
	case leading == "INSERT", leading == "UPDATE", leading == "DELETE", leading == "MERGE":
	case leading == "REPLACE": // REPLACE INTO deletes the conflicting row, then inserts
		ops[model.OpInsert], ops[model.OpDelete] = true, true
	case leading == "UPSERT":
		ops[model.OpInsert], ops[model.OpUpdate] = true, true
	default: // SET, BEGIN, COPY, LOAD, DO, VACUUM, PRAGMA, ATTACH, LOCK, ... or unknown
		ops[model.OpDDL] = true
	}
}

func isWordStart(dbType model.DBType, c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= 0x80 {
		return true
	}
	// @var, @@ROWCOUNT, #temp are identifiers in T-SQL; @var and
	// @@sql_mode are variables in MySQL, never the name of an object
	return dbType == model.SQLServer && (c == '@' || c == '#') || dbType == model.MySQL && c == '@'

}

func isWordChar(dbType model.DBType, c byte) bool {
	return isWordStart(dbType, c) || c >= '0' && c <= '9' || c == '$'
}

// tokenize strips comments, string literals and quoted identifiers following
// the rules of each dialect. Getting these rules exactly right matters: if the
// tokenizer thought a region was a literal while the database executes it as
// code, a write could slip past the classifier.
func tokenize(dbType model.DBType, s string) ([]token, error) {
	all, err := lexAll(dbType, s)
	if err != nil {
		return nil, err
	}
	toks := all[:0:0]
	for _, t := range all {
		if t.kind != tkComment {
			toks = append(toks, t)
		}
	}
	return toks, nil
}

// lexAll is tokenize keeping the comments, which the masking scanner reads.
func lexAll(dbType model.DBType, s string) ([]token, error) {
	l := lexer{db: dbType, s: s}
	var toks []token
	for i := 0; i < len(s); {
		next, tok, err := l.next(i)
		if err != nil {
			return nil, err
		}
		if tok != nil {
			t := *tok
			t.pos = i
			toks = append(toks, t)
		}
		i = next
	}
	return toks, nil
}

// lexer reads one token (or one skipped region) at a time.
type lexer struct {
	db model.DBType
	s  string
}

var other = &token{kind: tkOther}

// next reads what starts at i and returns where the following one starts,
// with the token read, or nil for whitespace.
func (l lexer) next(i int) (int, *token, error) {
	c := l.s[i]
	if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
		return i + 1, nil, nil
	}
	if end, tok, ok, err := l.comment(i); ok {
		return end, tok, err
	}
	if end, tok, ok, err := l.prefixedString(i); ok {
		return end, tok, err
	}
	if closing, ok := l.quote(c); ok {
		end, err := skipQuoted(l.s, i, closing, l.backslashEscapes(c))
		if err != nil {
			return 0, nil, err
		}
		return end, l.quoted(c, i, end, l.backslashEscapes(c)), nil
	}
	switch {
	case (c == '$' && (l.db == model.Postgres || l.db == model.ClickHouse)):
		return l.dollar(i)
	case l.db == model.Oracle && l.oracleQuote(i) > 0:
		return l.oracleString(i)
	case isWordStart(l.db, c):
		j := l.span(i+1, func(b byte) bool { return isWordChar(l.db, b) })
		return j, &token{kind: tkWord, text: strings.ToUpper(l.s[i:j])}, nil
	case c >= '0' && c <= '9':
		return l.span(i+1, func(b byte) bool { return isWordChar(l.db, b) || b == '.' }), other, nil
	}
	return i + 1, punctuation(c), nil
}

func (l lexer) at(i int, prefix string) bool { return strings.HasPrefix(l.s[i:], prefix) }

// comment reads a line or block comment starting at i; ok is false when
// none starts there.
func (l lexer) comment(i int) (end int, tok *token, ok bool, err error) {
	switch {
	case l.lineComment(i):
		end = l.skipLine(i)
	case l.at(i, "/*"):
		if end, err = l.skipBlock(i); err != nil {
			return 0, nil, true, err
		}
	default:
		return 0, nil, false, nil
	}
	return end, &token{kind: tkComment, text: l.s[i:end]}, true, nil
}

// oracleString reads an Oracle q'[...]' literal starting at i.
func (l lexer) oracleString(i int) (int, *token, error) {
	end, err := l.skipOracleQuote(i)
	if err != nil {
		return 0, nil, err
	}
	start := i + l.oracleQuote(i) + 1
	return end, &token{kind: tkString, text: l.s[start : end-2]}, nil
}

// lineComment reports whether a comment running to the end of the line
// starts at i. MySQL only treats -- as a comment when whitespace (or the end)
// follows: "1--1" is 1 - (-1) there, and reading it as a comment would hide
// code from the classifier.
func (l lexer) lineComment(i int) bool {
	if l.at(i, "--") {
		if l.db != model.MySQL || i+2 >= len(l.s) {
			return true
		}
		n := l.s[i+2]
		return n == ' ' || n == '\t' || n == '\n' || n == '\r' || n == '\f' || n == '\v' || n < ' '
	}
	return l.s[i] == '#' && (l.db == model.MySQL || l.db == model.ClickHouse)
}

// prefixedString reads PostgreSQL E'...' (backslash escapes) and U&'...' /
// U&"..." (unicode escapes). Without this, an escaped quote in E'...' would
// end the literal too early and the rest of the statement would be misread.
func (l lexer) prefixedString(i int) (int, *token, bool, error) {
	if l.db != model.Postgres {
		return 0, nil, false, nil
	}
	c := l.s[i]
	switch {
	case (c == 'E' || c == 'e') && l.at(i+1, "'"):
		end, err := skipQuoted(l.s, i+1, '\'', true)
		if err != nil {
			return 0, nil, true, err
		}
		return end, l.quoted('\'', i+1, end, true), true, nil
	case (c == 'U' || c == 'u') && (l.at(i+1, "&'") || l.at(i+1, "&\"")):
		q := l.s[i+2]
		end, err := skipQuoted(l.s, i+2, q, false)
		if err != nil {
			return 0, nil, true, err
		}
		tok := l.quoted(q, i+2, end, false)
		tok.unicode = true
		return end, tok, true, nil
	}
	return 0, nil, false, nil
}

// quoted builds the token of a quoted region [start, end): its content with
// doubled quotes (and backslash escapes, where they apply) undone.
func (l lexer) quoted(open byte, start, end int, backslash bool) *token {
	closing, _ := l.quote(open)
	if closing == 0 {
		closing = open
	}
	body := l.s[start+1 : end-1]
	body = strings.ReplaceAll(body, string([]byte{closing, closing}), string(closing))
	raw := ""
	if backslash && strings.Contains(body, "\\") {
		raw = strings.ReplaceAll(strings.ReplaceAll(body, "\\\\", "\x00"), "\\", "")
		raw = strings.ReplaceAll(raw, "\x00", "\\")
		body = l.unbackslash(body)
	}
	kind := tkIdent
	if open == '\'' || (open == '"' && l.db == model.MySQL) {
		kind = tkString
	}
	if l.db == model.Oracle && kind == tkString && strings.Contains(body, "\\") {
		raw = unescapeUnicode(body, '\\') // what UNISTR('\0063pf') makes of it
	}
	return &token{kind: kind, text: body, raw: raw}
}

// unbackslash decodes the backslash escapes of a literal or quoted name as
// the server does, so that the names inside are seen: ClickHouse reads
// `cp\x66` as cpf, PostgreSQL E'\x63pf' and E'\143pf' too.
func (l lexer) unbackslash(s string) string {
	if !strings.Contains(s, "\\") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		if n := l.numericEscape(s[i:], &b); n > 0 {
			i += n - 1
			continue
		}
		if c, ok := simpleEscapes[l.db][s[i]]; ok {
			b.WriteByte(c)
		} else {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// simpleEscapes are each dialect's one-letter escapes; any other \c is c
// (MySQL keeps \% and \_ as two characters, which changes no name).
var simpleEscapes = map[model.DBType]map[byte]byte{
	model.MySQL:      {'0': 0, 'b': 8, 'n': '\n', 'r': '\r', 't': '\t', 'Z': 26},
	model.ClickHouse: {'0': 0, 'a': 7, 'b': 8, 'f': 12, 'n': '\n', 'r': '\r', 't': '\t', 'v': 11},
	model.Postgres:   {'b': 8, 'f': 12, 'n': '\n', 'r': '\r', 't': '\t'},
}

// escapeForm is a numeric escape: an optional lead letter, then min to max
// digits in base.
type escapeForm struct {
	lead     byte
	base     uint32
	min, max int
}

var numericEscapes = map[model.DBType][]escapeForm{
	model.ClickHouse: {{'x', 16, 2, 2}},
	model.Postgres:   {{'x', 16, 1, 2}, {'u', 16, 4, 4}, {'U', 16, 8, 8}, {0, 8, 1, 3}},
}

// numericEscape decodes the escape after a backslash at the start of s when
// it is numeric (ClickHouse \xHH; PostgreSQL \xH[H], \ooo, \uXXXX,
// \UXXXXXXXX) and returns how many bytes it used, or 0.
func (l lexer) numericEscape(s string, b *strings.Builder) int {
	for _, f := range numericEscapes[l.db] {
		if n := f.decode(s, b); n > 0 {
			return n
		}
	}
	return 0
}

func (f escapeForm) decode(s string, b *strings.Builder) int {
	start := 0
	if f.lead != 0 {
		if s[0] != f.lead {
			return 0
		}
		start = 1
	}
	end := start
	for end < len(s) && end-start < f.max && digitIn(s[end], f.base) {
		end++
	}
	if end-start < f.min {
		return 0
	}
	var v uint32 // at most eight hex digits: they fit
	for _, c := range []byte(s[start:end]) {
		v = v*f.base + digitValue(c)
	}
	if f.lead == 'u' || f.lead == 'U' {
		r := unicode.ReplacementChar // what WriteRune writes for any value out of range
		if v <= unicode.MaxRune {
			r = rune(v) // #nosec G115 -- v <= unicode.MaxRune
		}
		b.WriteRune(r)
		return end
	}
	// At most two hex or three octal digits. An octal escape above \377
	// keeps its low byte, as PostgreSQL's lexer does.
	b.WriteByte(byte(v)) // #nosec G115 -- the low byte, on purpose
	return end
}

// digitValue is the value of a digit digitIn accepted.
func digitValue(c byte) uint32 {
	if c <= '9' {
		return uint32(c - '0')
	}
	return uint32((c|0x20)-'a') + 10
}

func digitIn(c byte, base uint32) bool {
	switch {
	case c >= '0' && c <= '7':
		return true
	case c == '8' || c == '9':
		return base == 16
	}
	c |= 0x20
	return base == 16 && c >= 'a' && c <= 'f'
}

// span returns the first index from i whose byte does not satisfy ok.
func (l lexer) span(i int, ok func(byte) bool) int {
	for i < len(l.s) && ok(l.s[i]) {
		i++
	}
	return i
}

func (l lexer) skipLine(i int) int {
	return l.span(i, func(b byte) bool { return b != '\n' })
}

// backslashEscapes reports whether \ escapes the next character inside a
// literal opened by c: MySQL in '...' and "...", ClickHouse in every quote.
func (l lexer) backslashEscapes(c byte) bool {
	switch l.db {
	case model.MySQL:
		return c == '\'' || c == '"'
	case model.ClickHouse:
		return true
	}
	return false
}

// oracleQuote returns the length of an Oracle alternative-quote opener at i
// (q' or nq', any case), or 0. q'[it's]' is a string whose delimiter is [ ].
func (l lexer) oracleQuote(i int) int {
	for _, prefix := range []string{"q'", "nq'"} {
		if len(l.s)-i > len(prefix) && strings.EqualFold(l.s[i:i+len(prefix)], prefix) {
			return len(prefix)
		}
	}
	return 0
}

// skipOracleQuote skips q'<d>...<d>'. The closing delimiter is the pair of
// [ { ( < and the same character otherwise.
func (l lexer) skipOracleQuote(i int) (int, error) {
	start := i + l.oracleQuote(i)
	open := l.s[start]
	closing := map[byte]byte{'[': ']', '{': '}', '(': ')', '<': '>'}[open]
	if closing == 0 {
		closing = open
	}
	end := strings.Index(l.s[start+1:], string(closing)+"'")
	if end < 0 {
		return 0, fmt.Errorf("unterminated q-quoted string starting at position %d", i)
	}
	return start + 1 + end + 2, nil
}

// skipBlock skips a /* comment */. Postgres, SQL Server and ClickHouse nest them; MySQL
// executable comments (/*! ... */) run as code and are refused.
func (l lexer) skipBlock(i int) (int, error) {
	if l.db == model.MySQL && (l.at(i, "/*!") || l.at(i, "/*M!")) {
		return 0, errors.New("MySQL executable comments (/*! ... */) are not allowed")
	}
	nested := l.db == model.Postgres || l.db == model.SQLServer || l.db == model.ClickHouse
	depth := 1
	for i += 2; i < len(l.s) && depth > 0; {
		switch {
		case l.at(i, "*/"):
			depth--
			i += 2
		case nested && l.at(i, "/*"):
			depth++
			i += 2
		default:
			i++
		}
	}
	if depth > 0 {
		return 0, errors.New("unterminated /* comment")
	}
	return i, nil
}

// quote returns the closing character when c opens a string or a quoted
// identifier in this dialect.
func (l lexer) quote(c byte) (byte, bool) {
	switch {
	case c == '\'' || c == '"':
		return c, true
	case c == '`' && (l.db == model.MySQL || l.db == model.SQLite || l.db == model.ClickHouse):
		return '`', true
	case c == '[' && (l.db == model.SQLServer || l.db == model.SQLite):
		return ']', true
	}
	return 0, false
}

// dollar reads $1 (a parameter) or $tag$...$tag$ (a dollar-quoted string).
func (l lexer) dollar(i int) (int, *token, error) {
	j := l.span(i+1, func(b byte) bool { return isWordChar(l.db, b) && b != '$' })
	isParam := j > i+1 && l.s[i+1] >= '0' && l.s[i+1] <= '9'
	if j >= len(l.s) || l.s[j] != '$' || isParam {
		return j, other, nil
	}
	tag := l.s[i : j+1]
	end := strings.Index(l.s[j+1:], tag)
	if end < 0 {
		return 0, nil, errors.New("unterminated dollar-quoted string")
	}
	return j + 1 + end + len(tag), &token{kind: tkString, text: l.s[j+1 : j+1+end]}, nil
}

var punctuationKinds = map[byte]tokKind{
	';': tkSemicolon, '(': tkLParen, ')': tkRParen, '.': tkDot, ',': tkComma, '*': tkStar,
	'[': tkLBracket, '{': tkLBracket, ']': tkRBracket, '}': tkRBracket,
}

func punctuation(c byte) *token {
	if k, ok := punctuationKinds[c]; ok {
		return &token{kind: k, text: string(c)}
	}
	return &token{kind: tkOther, text: string(c)}
}

// skipQuoted returns the index just after the closing quote. A doubled
// closing quote is an escaped quote in every dialect.
func skipQuoted(s string, start int, closing byte, backslashEscapes bool) (int, error) {
	for i := start + 1; i < len(s); i++ {
		switch {
		case backslashEscapes && s[i] == '\\':
			i++
		case s[i] == closing:
			if i+1 < len(s) && s[i+1] == closing {
				i++
				continue
			}
			return i + 1, nil
		}
	}
	return 0, fmt.Errorf("unterminated quoted text starting at position %d", start)
}
