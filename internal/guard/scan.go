package guard

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/slipalison/comporta/internal/model"
)

// Keywords the scanner looks for in several places.
const (
	kwSelect  = "SELECT"
	kwInto    = "INTO"
	kwReplace = "REPLACE"
	kwTable   = "TABLE"
	kwValues  = "VALUES"
	kwExcept  = "EXCEPT"
)

// Scan is what the column-masking policy needs to know about one statement.
// It reuses the classifier's lexer, so a region the database reads as code is
// also code here.
//
// Names are collected generously on purpose: besides words and quoted
// identifiers, the words inside string literals and comments count too. A
// name hidden in a literal can still reach a column (JSON keys, dynamic SQL),
// and if the lexer and the database ever disagreed on where a literal or a
// comment ends, the name would still be seen. Over-matching only masks or
// refuses more; under-matching would leak.
type Scan struct {
	db    model.DBType
	toks  []token // code tokens: comments dropped, unicode escapes decoded
	names map[string]bool
	// counts: how many times each name was added; excepted: how many of
	// those come from a ClickHouse * EXCEPT (...) list, which only leaves
	// columns out.
	counts, excepted map[string]int
}

// Star is one * in the statement.
type Star struct {
	// Nested: inside ( [ or {, i.e. in a function call, subquery or array.
	Nested bool
	// Count: count(*) or count_big(*), which reads no column value.
	Count bool
	// Selection: a select-list star (or a TABLE statement), not a multiplication.
	Selection bool
	// Modifier is the ClickHouse keyword that follows (APPLY, EXCEPT,
	// REPLACE, ...) or "".
	Modifier string
}

// Ref is a qualified reference seen in the text: qualifier.name, with Name
// "*" for a whole row (t.*).
type Ref struct {
	Qualifier, Name string
	// Call: the name is called as a function (schema.func(...)).
	Call bool
}

// ScanSQL lexes one statement for the masking policy.
func ScanSQL(dbType model.DBType, query string) (*Scan, error) {
	all, err := lexAll(dbType, query)
	if err != nil {
		return nil, err
	}
	s := &Scan{db: dbType, names: map[string]bool{}, counts: map[string]int{}, excepted: map[string]int{}}
	for i := 0; i < len(all); i++ {
		t := all[i]
		if t.unicode {
			t.text, i = decodeUnicode(all, i)
		}
		addNames(t, func(n string) { s.names[n] = true; s.counts[n]++ })
		if t.kind != tkComment {
			s.toks = append(s.toks, t)
		}
	}
	if dbType == model.ClickHouse {
		for _, i := range s.exceptLists() {
			addNames(s.toks[i], func(n string) { s.excepted[n]++ })
		}
	}
	return s, nil
}

// exceptLists returns the names of the ClickHouse * EXCEPT lists made only
// of plain column names: * EXCEPT cpf, * EXCEPT [STRICT] (cpf, email).
func (s *Scan) exceptLists() []int {
	var out []int
	for i, t := range s.toks {
		if t.kind != tkStar || s.word(i+1) != kwExcept {
			continue
		}
		j := i + 2
		if s.word(j) == "STRICT" {
			j++
		}
		if s.isName(j) {
			out = append(out, j)
		} else if s.kind(j) == tkLParen {
			out = append(out, s.nameList(j+1)...)
		}
	}
	return out
}

// nameList returns the indexes of a list of plain names "a, b)" starting at
// i, or nil when anything else is in it.
func (s *Scan) nameList(i int) []int {
	var names []int
	for k := i; s.isName(k); k += 2 {
		names = append(names, k)
		switch s.kind(k + 1) {
		case tkRParen:
			return names
		case tkComma:
		default:
			return nil
		}
	}
	return nil
}

// MatchOutsideExcept is Match without the names that appear only in
// ClickHouse * EXCEPT lists.
func (s *Scan) MatchOutsideExcept(set map[string]bool) []string {
	var out []string
	for _, n := range s.Match(set) {
		if s.counts[n] > s.excepted[n] {
			out = append(out, n)
		}
	}
	return out
}

// MatchOutsideRefs is Match over the code tokens (comments left out),
// without the names written as a column of one of quals (q.name), and, with
// bare, without the unqualified names that are not called (column names of
// an expression over a single relation).
func (s *Scan) MatchOutsideRefs(set, quals map[string]bool, bare bool) []string {
	found := map[string]bool{}
	for i, t := range s.toks {
		if s.isName(i) && i >= 2 && s.kind(i-1) == tkDot && s.isName(i-2) && quals[Fold(s.toks[i-2].text)] {
			continue
		}
		if bare && s.bareName(i) {
			continue
		}
		addNames(t, func(n string) {
			if set[n] {
				found[n] = true
			}
		})
	}
	return slices.Sorted(maps.Keys(found))
}

// BareNames returns the unqualified, uncalled names of the statement
// (the column names of an expression over a single relation).
func (s *Scan) BareNames() []string {
	var out []string
	for i, t := range s.toks {
		if s.bareName(i) {
			out = append(out, Fold(t.text))
		}
	}
	return out
}

func (s *Scan) bareName(i int) bool {
	return s.isName(i) && s.kind(i-1) != tkDot && s.kind(i+1) != tkDot && s.kind(i+1) != tkLParen
}

// MatchBeforeSelect returns, sorted, the names of set (folded) written as
// names before the statement's first SELECT: the objects a DDL statement
// acts on (ALTER TABLE users, CREATE INDEX ON users), as opposed to those
// its query reads (CREATE TABLE t AS SELECT ... FROM users).
func (s *Scan) MatchBeforeSelect(set map[string]bool) []string {
	found := map[string]bool{}
	for i, t := range s.toks {
		if t.kind == tkWord && t.text == kwSelect {
			break
		}
		if n := Fold(t.text); s.isName(i) && set[n] {
			found[n] = true
		}
	}
	return slices.Sorted(maps.Keys(found))
}

// decodeUnicode decodes a PostgreSQL U&'...' token, honouring a UESCAPE 'c'
// clause after it, and returns the index of the last token consumed.
func decodeUnicode(all []token, i int) (string, int) {
	esc := byte('\\')
	next := i
	if j := nextCode(all, i); j > 0 && all[j].kind == tkWord && all[j].text == "UESCAPE" {
		if k := nextCode(all, j); k > 0 && all[k].kind == tkString && len(all[k].text) == 1 {
			esc, next = all[k].text[0], k
		}
	}
	return unescapeUnicode(all[i].text, esc), next
}

func nextCode(all []token, i int) int {
	for j := i + 1; j < len(all); j++ {
		if all[j].kind != tkComment {
			return j
		}
	}
	return -1
}

// unescapeUnicode turns \XXXX and \+XXXXXX (with esc instead of \) into the
// characters they stand for; a doubled esc is the esc character itself.
func unescapeUnicode(s string, esc byte) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != esc {
			b.WriteByte(s[i])
			continue
		}
		width := 4
		start := i + 1
		switch {
		case i+1 < len(s) && s[i+1] == esc:
			b.WriteByte(esc)
			i++
			continue
		case i+1 < len(s) && s[i+1] == '+':
			width, start = 6, i+2
		}
		if start+width > len(s) {
			b.WriteByte(s[i])
			continue
		}
		r, err := strconv.ParseUint(s[start:start+width], 16, 32)
		if err != nil || r > unicode.MaxRune {
			b.WriteByte(s[i])
			continue
		}
		b.WriteRune(rune(r)) // #nosec G115 -- bounded by unicode.MaxRune above
		i = start + width - 1
	}
	return b.String()
}

func addNames(t token, add func(string)) {
	switch t.kind {
	case tkWord:
		add(Fold(t.text))
	case tkString, tkIdent, tkComment:
		addText(t.text, add)
		if t.raw != "" {
			addText(t.raw, add)
		}
	}
}

// addText adds the names in a literal, quoted name or comment: the whole
// text and every word in it.
func addText(text string, add func(string)) {
	if whole := Fold(strings.TrimSpace(text)); whole != "" && utf8.RuneCountInString(whole) <= 256 {
		add(whole)
	}
	for _, w := range literalWords(text) {
		add(w)
	}
}

// literalWords splits text into lower-case identifier-like words.
func literalWords(text string) []string {
	return strings.FieldsFunc(Fold(text), func(r rune) bool {
		return r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

// Match returns, sorted, the names of set (lower case) that the statement
// mentions anywhere: as a word, a quoted identifier, or a word inside a
// literal or a comment.
func (s *Scan) Match(set map[string]bool) []string {
	var out []string
	small, big := set, s.names
	if len(big) < len(small) {
		small, big = big, small
	}
	for n := range small {
		if big[n] {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// Calls returns the lower-case names called as functions: a word or a quoted
// identifier followed by "(".
func (s *Scan) Calls() []string {
	var out []string
	for _, i := range s.callIndexes() {
		out = append(out, Fold(s.toks[i].text))
	}
	return out
}

// Call is a function call and its first argument, when that argument is a
// plain name: a string literal or an identifier, optionally qualified
// ('db.t', db.t; unquoted words upper case). Name is empty when the
// argument is anything else.
type Call struct {
	Func, Name string
}

// CallArgs returns every call with its first argument (see Call).
func (s *Scan) CallArgs() []Call {
	var out []Call
	for _, fn := range s.callIndexes() {
		out = append(out, Call{Func: Fold(s.toks[fn].text), Name: s.plainArg(fn + 2)})
	}
	return out
}

func (s *Scan) callIndexes() []int {
	var out []int
	for i, t := range s.toks {
		if (t.kind == tkWord || t.kind == tkIdent) && s.kind(i+1) == tkLParen {
			out = append(out, i)
		}
	}
	return out
}

// plainArg reads a name argument starting at i, or "".
func (s *Scan) plainArg(i int) string {
	var parts []string
	for ; ; i += 2 {
		k := s.kind(i)
		if k != tkString && k != tkWord && k != tkIdent {
			return ""
		}
		parts = append(parts, s.toks[i].text)
		if s.kind(i+1) != tkDot {
			break
		}
	}
	if end := s.kind(i + 1); end != tkComma && end != tkRParen {
		return ""
	}
	return strings.Join(parts, ".")
}

// Words that may sit between INSERT (or REPLACE) and its target.
var insertNoise = map[string]bool{
	kwInto: true, kwTable: true, "OVERWRITE": true, "IGNORE": true, "LOW_PRIORITY": true, "DELAYED": true,
	"HIGH_PRIORITY": true, "OR": true, kwReplace: true, "ROLLBACK": true, "ABORT": true, "FAIL": true,
}

// PositionalInserts returns the targets (as written, possibly qualified) of
// the INSERTs that give no column list, so that their values land in the
// table's columns by position: INSERT INTO t VALUES (...), INSERT INTO t
// SELECT ..., MERGE ... WHEN NOT MATCHED THEN INSERT VALUES (...).
func (s *Scan) PositionalInserts() []string {
	var out []string
	for i, t := range s.toks {
		if t.kind != tkWord || (t.text != "INSERT" && (t.text != kwReplace || s.word(i+1) != kwInto)) {
			continue
		}
		j := i + 1
		for s.kind(j) == tkWord && insertNoise[s.toks[j].text] {
			j++
		}
		if target, ok := s.positionalTarget(j); ok {
			out = append(out, target)
		}
	}
	return out
}

// positionalTarget reads an INSERT's target at j and whether a column list
// follows it. A MERGE's INSERT has no target of its own: its table is the
// MERGE's.
func (s *Scan) positionalTarget(j int) (string, bool) {
	switch {
	case s.word(j) == kwValues || s.word(j) == "DEFAULT":
		return s.mergeTarget(), true
	case s.kind(j) == tkLParen:
		return "", false
	}
	start := j
	for s.kind(j+1) == tkDot {
		j += 2
	}
	target := s.name(start, j)
	if target == "" {
		return "", false
	}
	j++
	if s.word(j) == "AS" {
		j += 2
	}
	if s.kind(j) != tkLParen {
		return target, true
	}
	// INSERT INTO t (SELECT ...) is a query in parentheses, not a list.
	w := s.word(j + 1)
	return target, w == kwSelect || w == "WITH" || w == kwValues || w == kwTable
}

func (s *Scan) mergeTarget() string {
	for i, t := range s.toks {
		if t.kind == tkWord && t.text == "MERGE" {
			j := i + 1
			if s.word(j) == kwInto {
				j++
			}
			start := j
			for s.kind(j+1) == tkDot {
				j += 2
			}
			return s.name(start, j)
		}
	}
	return ""
}

// name joins the identifiers of a dotted name from start to end, or "".
func (s *Scan) name(start, end int) string {
	var parts []string
	for k := start; k <= end; k += 2 {
		if kk := s.kind(k); kk != tkWord && kk != tkIdent {
			return ""
		}
		parts = append(parts, s.toks[k].text)
	}
	return strings.Join(parts, ".")
}

// Verb returns the statement's first code word, upper case, or "".
func (s *Scan) Verb() string {
	if len(s.toks) == 0 || s.toks[0].kind != tkWord {
		return ""
	}
	return s.toks[0].text
}

// RemoteName returns the first name that reaches outside the connection's
// database, as written, or "": on SQL Server a name of three or four parts
// (db.schema.object, server.db.schema.object, db..object); on Oracle a name
// with a database link (users@link). Column names of three parts
// (schema.table.column) count too.
func (s *Scan) RemoteName() string {
	for i := range s.toks {
		switch s.db {
		case model.SQLServer:
			if n, end := s.dottedParts(i); n >= 3 {
				return s.span(i, end)
			}
		case model.Oracle:
			if t := s.toks[i]; t.kind == tkOther && t.text == "@" && i > 0 && s.isName(i-1) && s.isName(i+1) {
				return s.toks[i-1].text + "@" + s.toks[i+1].text
			}
		}
	}
	return ""
}

// dottedParts counts the parts of the dotted name that starts at i (an
// empty part, as in db..t, counts) and returns where it ends; 0 when i does
// not start one.
func (s *Scan) dottedParts(i int) (int, int) {
	if !s.isName(i) || (i > 0 && s.kind(i-1) == tkDot) {
		return 0, i
	}
	n, j := 1, i
	for s.kind(j+1) == tkDot {
		j++
		n++
		if s.isName(j + 1) {
			j++
		}
	}
	return n, j
}

func (s *Scan) isName(i int) bool { k := s.kind(i); return k == tkWord || k == tkIdent }

func (s *Scan) span(from, to int) string {
	var b strings.Builder
	for k := from; k <= to && k < len(s.toks); k++ {
		b.WriteString(s.toks[k].text)
	}
	return b.String()
}

// ViewQuery returns the query of a CREATE [OR REPLACE] [TEMP] [MATERIALIZED]
// VIEW statement, the text after its AS (without a trailing WITH CHECK
// OPTION or WITH [NO] DATA), or "" for any other statement. query must be
// the text the scan was made from.
func (s *Scan) ViewQuery(query string) string {
	view := s.viewWord()
	if view < 0 {
		return ""
	}
	start, end, depth := -1, len(query), 0
	for i := view + 1; i < len(s.toks); i++ {
		switch s.kind(i) {
		case tkLParen, tkLBracket:
			depth++
		case tkRParen, tkRBracket:
			depth--
		case tkWord:
			switch {
			case depth == 0 && start < 0 && s.toks[i].text == "AS" && i+1 < len(s.toks):
				start = s.toks[i+1].pos
			case depth == 0 && start >= 0 && s.toks[i].text == "WITH" && viewTrailer(s.word(i+1)):
				end = s.toks[i].pos
			}
		}
	}
	if start < 0 || start >= end {
		return ""
	}
	return strings.TrimSpace(query[start:end])
}

// viewWord is the index of VIEW in CREATE [OR REPLACE] [TEMP] [MATERIALIZED]
// VIEW, or -1.
func (s *Scan) viewWord() int {
	if s.Verb() != "CREATE" {
		return -1
	}
	for i := 1; i < len(s.toks) && i < 6 && s.kind(i) == tkWord; i++ {
		if s.toks[i].text == "VIEW" {
			return i
		}
	}
	return -1
}

// viewTrailer: the word after WITH that starts a view's trailing clause.
func viewTrailer(w string) bool {
	return w == "CHECK" || w == "CASCADED" || w == "LOCAL" || w == "NO" || w == "DATA"
}

// Word returns the i-th code token when it is a word (upper case), or "".
func (s *Scan) Word(i int) string { return s.word(i) }

// Words returns the code words, upper case, and quoted identifiers, as
// written. String literals and comments are not included.
func (s *Scan) Words() []string {
	var out []string
	for _, t := range s.toks {
		if t.kind == tkWord || t.kind == tkIdent {
			out = append(out, t.text)
		}
	}
	return out
}

// Literals returns the content of every string literal.
func (s *Scan) Literals() []string {
	var out []string
	for _, t := range s.toks {
		if t.kind == tkString {
			out = append(out, t.text)
		}
	}
	return out
}

func (s *Scan) kind(i int) tokKind {
	if i < 0 || i >= len(s.toks) {
		return -1
	}
	return s.toks[i].kind
}

func (s *Scan) word(i int) string {
	if s.kind(i) != tkWord {
		return ""
	}
	return s.toks[i].text
}

// Stars lists every * of the statement. A TABLE statement (TABLE users, as
// MySQL and PostgreSQL allow, also inside a subquery or after UNION) reads
// like SELECT * and is reported as a selection star too.
func (s *Scan) Stars() []Star {
	var out []Star
	depth := 0
	for i, t := range s.toks {
		switch t.kind {
		case tkLParen, tkLBracket:
			depth++
		case tkRParen, tkRBracket:
			depth = max(depth-1, 0)
		case tkStar:
			out = append(out, Star{
				Nested:    depth > 0,
				Count:     s.isCountStar(i),
				Selection: s.isSelectionStar(i),
				Modifier:  starModifier(s.word(i + 1)),
			})
		case tkWord:
			if s.isTableStatement(i) {
				out = append(out, Star{Nested: depth > 0, Selection: true})
			}
		}
	}
	return out
}

func (s *Scan) isCountStar(i int) bool {
	w := s.word(i - 2)
	return s.kind(i-1) == tkLParen && s.kind(i+1) == tkRParen && (w == "COUNT" || w == "COUNT_BIG")
}

// Keywords after which a * is a select-list star.
var starBefore = map[string]bool{kwSelect: true, "DISTINCT": true, "ALL": true, "RETURNING": true, "OUTPUT": true}

// Star modifiers (ClickHouse * APPLY/EXCEPT/REPLACE, DuckDB-style EXCLUDE,
// RENAME, LIKE): they change which columns a star returns or what they hold.
var starModifiers = map[string]bool{
	"APPLY": true, kwExcept: true, kwReplace: true, "EXCLUDE": true, "RENAME": true, "LIKE": true, "ILIKE": true,
}

// Keywords that can follow a select-list star but never a multiplication
// (besides the star modifiers).
var starAfter = map[string]bool{
	"FROM": true, kwInto: true, "FOR": true, "WHERE": true, "UNION": true,
	"INTERSECT": true, "MINUS": true, "ORDER": true, "GROUP": true, "LIMIT": true, "FETCH": true,
	"OFFSET": true, "WINDOW": true, "HAVING": true, "SETTINGS": true, "FORMAT": true,
}

// isSelectionStar tells a select-list star from a multiplication by its
// neighbours. When in doubt it says selection: that only refuses more.
func (s *Scan) isSelectionStar(i int) bool {
	switch s.kind(i - 1) {
	case tkComma, tkLParen, tkLBracket, tkDot, -1:
		return true
	case tkWord:
		if starBefore[s.toks[i-1].text] {
			return true
		}
	}
	switch s.kind(i + 1) {
	case tkComma, tkRParen, tkRBracket, tkSemicolon, -1:
		return true
	case tkWord:
		w := s.toks[i+1].text
		return starAfter[w] || starModifiers[w]
	}
	return false
}

func starModifier(next string) string {
	if starModifiers[next] {
		return next
	}
	return ""
}

// Keywords before TABLE that make it part of DDL or a command, not a TABLE
// statement.
var tableAfter = map[string]bool{
	"CREATE": true, "TEMPORARY": true, "TEMP": true, "UNLOGGED": true, "GLOBAL": true, "LOCAL": true,
	"FOREIGN": true, "EXTERNAL": true, kwReplace: true, "ALTER": true, "DROP": true, "TRUNCATE": true,
	"LOCK": true, kwInto: true, "RENAME": true, "ANALYZE": true, "OPTIMIZE": true, "CHECK": true,
	"REPAIR": true, "FLUSH": true, "SHOW": true, "ON": true, "ATTACH": true, "DETACH": true,
	"EXISTS": true, "CHECKSUM": true, "DESCRIBE": true, "DESC": true, "UNDROP": true,
}

// isTableStatement reports a TABLE keyword that reads a whole table
// (TABLE users, also after UNION, inside a subquery or after INSERT INTO t).
// Any TABLE that is not plainly DDL counts: a false match only refuses more.
func (s *Scan) isTableStatement(i int) bool {
	if s.toks[i].text != kwTable || s.kind(i+1) == tkLParen || s.kind(i-1) == tkDot {
		return false
	}
	return s.kind(i-1) != tkWord || !tableAfter[s.toks[i-1].text]
}

// Compound returns the set operators the statement uses (UNION, INTERSECT,
// EXCEPT, MINUS), upper case. ClickHouse's "* EXCEPT (col)" is not one.
func (s *Scan) Compound() []string {
	var out []string
	for i, t := range s.toks {
		if t.kind != tkWord || s.kind(i-1) == tkDot || s.kind(i-1) == tkStar {
			continue
		}
		switch t.text {
		case "UNION", "INTERSECT", kwExcept, "MINUS":
			if !slices.Contains(out, t.text) {
				out = append(out, t.text)
			}
		}
	}
	return out
}

// HasSequence reports whether the code words appear one right after the
// other, e.g. HasSequence("FOR", "JSON").
func (s *Scan) HasSequence(words ...string) bool {
	for i := 0; i+len(words) <= len(s.toks); i++ {
		ok := true
		for j, w := range words {
			if s.word(i+j) != w {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Refs returns the qualified references (a.b and a.*) in the text, with
// the qualifier and the name lower case. In a.b.c only b.c is returned.
func (s *Scan) Refs() []Ref {
	var out []Ref
	for i, t := range s.toks {
		if t.kind != tkDot || i == 0 {
			continue
		}
		q := s.toks[i-1]
		if q.kind != tkWord && q.kind != tkIdent {
			continue
		}
		switch n := s.kind(i + 1); n {
		case tkWord, tkIdent:
			out = append(out, Ref{Qualifier: Fold(q.text), Name: Fold(s.toks[i+1].text),
				Call: s.kind(i+2) == tkLParen})
		case tkStar:
			out = append(out, Ref{Qualifier: Fold(q.text), Name: "*"})
		}
	}
	return out
}

// Keywords that can follow a table name or alias without being an alias
// followed by a column list.
var notAlias = map[string]bool{
	"WHERE": true, "ON": true, "USING": true, "AND": true, "OR": true, "NOT": true, "IN": true,
	"EXISTS": true, kwValues: true, kwSelect: true, "SET": true, "WITH": true, "LATERAL": true,
	"RETURNING": true, "TABLESAMPLE": true, "SYSTEM": true, "BERNOULLI": true, "JOIN": true,
	"FROM": true, "AS": true, "DEFAULT": true, "OVERRIDING": true, "PARTITION": true,
}

// AliasColumnList reports whether one of the objects (lower-case names) is
// given an alias with a column list, as in "FROM users AS u(a, b, c)". The
// list renames the columns by position without naming them, so masked
// columns could come out under other names.
func (s *Scan) AliasColumnList(objects map[string]bool) bool {
	for i, t := range s.toks {
		if (t.kind != tkWord && t.kind != tkIdent) || !objects[Fold(t.text)] {
			continue
		}
		j := i + 1
		if s.word(j) == "AS" {
			j++
		}
		alias := s.kind(j) == tkIdent || (s.kind(j) == tkWord && !notAlias[s.toks[j].text])
		if alias && s.kind(j+1) == tkLParen {
			return true
		}
	}
	return false
}

// MaterializedTarget returns the lower-case name after TO in a ClickHouse
// "CREATE MATERIALIZED VIEW v TO target AS SELECT ...", or "".
func (s *Scan) MaterializedTarget() string {
	for i, t := range s.toks {
		if t.kind == tkWord && t.text == "AS" {
			return ""
		}
		if t.kind != tkWord || t.text != "TO" {
			continue
		}
		name := ""
		for j := i + 1; s.kind(j) == tkWord || s.kind(j) == tkIdent || s.kind(j) == tkDot; j++ {
			if s.kind(j) != tkDot {
				name = Fold(s.toks[j].text)
			}
		}
		return name
	}
	return ""
}
