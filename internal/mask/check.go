package mask

import (
	"fmt"
	"slices"
	"strings"

	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/model"
)

// RefusalPrefix starts every message of a statement refused to protect
// masked columns.
const RefusalPrefix = "MASKED: "

// Refusal is a statement the masking policy does not let through. Reason is
// written for the AI: what is wrong and how to rewrite the statement.
type Refusal struct {
	Reason string
}

func (r *Refusal) Error() string { return r.Reason }

func refuse(format string, args ...any) *Refusal {
	return &Refusal{Reason: fmt.Sprintf(format, args...)}
}

func list(names []string) string { return strings.Join(names, ", ") }

// Functions that run SQL given as text or read data from outside the
// database: the gateway cannot check what they read. A trailing * matches a
// prefix.
var deniedCalls = map[model.DBType][]string{
	model.Postgres: {"query_to_xml*", "table_to_xml*", "cursor_to_xml*", "schema_to_xml*", "database_to_xml*",
		"dblink*", "ts_stat", "ts_rewrite", "crosstab*", "connectby", "pg_mcv_list_items",
		"pg_read_file", "pg_read_binary_file", "lo_import", "lo_export"},
	model.MySQL:     {"load_file"},
	model.Oracle:    {"xmlquery", "xmltable", "sys_xmlgen"},
	model.SQLServer: {"openrowset", "openquery", "opendatasource"},
	model.ClickHouse: {"remote", "remotesecure", "cluster", "clusterallreplicas", "url", "urlcluster", "file",
		"filecluster", "s3*", "hdfs*", "mysql", "postgresql", "jdbc", "odbc", "executable", "input", "merge",
		"azureblobstorage*", "gcs*", "iceberg*", "deltalake*", "hudi*", "mongodb", "redis", "sqlite",
		"mergetreeindex", "mergetreeprojection"},
}

// Statements that run stored or textual code, or read through server-side
// state another call set up (prepared statements, cursors): what they read
// is not in the command, so on a connection with masked columns they are
// refused whatever they name.
var deniedVerbs = map[string]bool{
	"EXEC": true, "EXECUTE": true, "CALL": true, "PREPARE": true, "DO": true, "BEGIN": true,
	"DECLARE": true, "FETCH": true, "MOVE": true, "COPY": true, "HANDLER": true,
	// Files: LOAD DATA and BULK INSERT read them; ATTACH (ClickHouse; the
	// guard already refuses SQLite's) brings tables in from elsewhere.
	"LOAD": true, "BULK": true, "ATTACH": true,
}

// Words that write a result to a server file, unmasked, on every engine
// (SELECT ... INTO OUTFILE / DUMPFILE).
var fileWords = []string{"outfile", "dumpfile"}

// Objects with a body of code: created on a connection with masks, a
// function could assemble its SQL from fragments at run time, and calling
// it later would read masked columns unseen.
var routineObjects = map[string]bool{
	"FUNCTION": true, "PROCEDURE": true, "PROC": true, "TRIGGER": true, "RULE": true, "EVENT": true,
	"PACKAGE": true, "AGGREGATE": true, "LIBRARY": true, "JAVA": true, "TYPE": true,
}

// routineDDL returns the kind of routine a CREATE or ALTER statement makes,
// or "". Only the first words are looked at (CREATE OR REPLACE, CREATE
// DEFINER = x, CREATE OR ALTER, CREATE TEMP), so that a column named like
// one further on does not count.
func routineDDL(sc *guard.Scan) string {
	if v := sc.Verb(); v != "CREATE" && v != "ALTER" && v != "REPLACE" {
		return ""
	}
	words := sc.Words()
	for _, w := range words[1:min(len(words), 8)] {
		if routineObjects[w] {
			return w
		}
		if w == "TABLE" || w == "VIEW" || w == "INDEX" || w == "SCHEMA" || w == "DATABASE" {
			return ""
		}
	}
	return ""
}

// Packages that run SQL given as text, and catalogs that hold sample values
// of columns (statistics, histograms, full-text index words). A leading *
// matches a suffix.
var deniedNames = map[model.DBType][]string{
	model.Postgres:  {"pg_stats", "pg_statistic", "pg_stats_ext", "pg_stats_ext_exprs", "pg_statistic_ext_data"},
	model.SQLServer: {"dm_db_stats_histogram", "column_store_segments", "exec", "execute", "sp_executesql"},
	model.MySQL:     {"column_statistics", "column_stats", "innodb_ft_index_cache", "innodb_ft_index_table"},
	model.SQLite:    {"sqlite_stat3", "sqlite_stat4"},
	model.Oracle: {"dbms_xmlgen", "dbms_sql", "dbms_xmlquery", "*_tab_col_statistics", "*_part_col_statistics",
		"*_subpart_col_statistics", "*_histograms", "*_tab_columns", "*_tab_cols"},
}

// ClickHouse functions that read a table named in a string: refused when
// that table (a dictionary or Join table) has masked columns, or when its
// name is computed (concat('d_u', 'sers')) and could be any table.
var namedTableCalls = []string{"dictget*", "joinget*", "dicthas", "dictisin", "dictgethierarchy", "dictgetchildren", "dictgetdescendants"}

func (c *Catalog) checkNamedTables(st *Statement) error {
	for _, call := range st.Scan.CallArgs() {
		if !matchAny(namedTableCalls, call.Func) {
			continue
		}
		if call.Name == "" {
			return refuse("%s() is only available with the table written as a plain name on a connection with masked columns: a computed name could be a table with masked columns.", call.Func)
		}
		if _, name := splitObject(call.Name); c.Marked[name] {
			return refuse("%s() reads %s, which has masked columns, by name. JOIN the table instead, without naming the masked columns.", call.Func, name)
		}
	}
	return nil
}

func matchPattern(pattern, name string) bool {
	switch {
	case strings.HasSuffix(pattern, "*"):
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	case strings.HasPrefix(pattern, "*"):
		return strings.HasSuffix(name, strings.TrimPrefix(pattern, "*"))
	}
	return name == pattern
}

func matchAny(patterns []string, name string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool { return matchPattern(p, name) })
}

// Statement is one statement seen through the catalog.
type Statement struct {
	Scan *guard.Scan
	// StarOverMarked: a selection * in a statement that reads a marked
	// object. Where origins cannot be trusted (a SQLite compound select
	// takes the first arm's names and origins), every column may carry a
	// masked value.
	StarOverMarked bool
	// Fields are the masked names that count for this statement (see
	// Catalog.fieldsFor).
	Fields map[string]bool
	// Ambiguous (strict engines): masked names that another object the
	// statement cites also has, so a result column with that name may
	// not come from the masked column.
	Ambiguous map[string]bool
	// Mentions are the masked column names (derived ones included) the
	// statement names anywhere.
	Mentions []string
	// Cites are the marked objects it names.
	Cites []string
	// CitesTainted: it names an object the gateway cannot see through.
	CitesTainted bool
	// RowRisk: it builds whole rows or renames columns by position over a
	// marked object (a * in a function or subquery, FOR JSON/XML, an alias
	// column list), so masked values can come out without being named.
	RowRisk bool
}

// Analyze relates a statement to the catalog.
func (c *Catalog) Analyze(sc *guard.Scan) *Statement {
	st := &Statement{Scan: sc, Cites: sc.Match(c.Marked)}
	st.Fields = c.fieldsFor(st.Cites)
	st.Ambiguous = c.ambiguous(sc, st.Fields)
	st.StarOverMarked = len(st.Cites) > 0 && selectionStar(sc)
	st.Mentions = sc.Match(st.Fields)
	st.CitesTainted = len(sc.Match(c.Tainted)) > 0
	if len(st.Cites) > 0 {
		st.RowRisk = nestedSelectionStar(sc) || sc.HasSequence("FOR", "JSON") || sc.HasSequence("FOR", "XML") ||
			sc.AliasColumnList(c.Marked)
	}
	return st
}

// Touches reports whether the statement can reach masked data at all; when
// it cannot, it runs exactly as on a connection without masks.
func (st *Statement) Touches() bool { return len(st.Mentions) > 0 || len(st.Cites) > 0 }

func nestedSelectionStar(sc *guard.Scan) bool {
	return slices.ContainsFunc(sc.Stars(), func(s guard.Star) bool { return s.Nested && s.Selection && !s.Count })
}

func selectionStar(sc *guard.Scan) bool {
	return slices.ContainsFunc(sc.Stars(), func(s guard.Star) bool { return s.Selection && !s.Count })
}

// strictRowExpansion describes, or returns "", a construct that expands or
// renames whole rows, which name-based masking cannot follow: a * inside
// parentheses (JSON_OBJECT(*), tuple(*), a subquery), ClickHouse COLUMNS(...)
// and * APPLY/EXCEPT/REPLACE, or a set operation with * (columns are named
// after the first arm).
func strictRowExpansion(sc *guard.Scan) string {
	for _, s := range sc.Stars() {
		switch {
		case s.Count || !s.Selection:
		case s.Modifier != "":
			return "* " + s.Modifier
		case s.Nested:
			return "a * inside parentheses (a function such as JSON_OBJECT(*) or tuple(*), or a subquery)"
		}
	}
	if slices.Contains(sc.Calls(), "columns") {
		return "COLUMNS(...)"
	}
	if ops := sc.Compound(); len(ops) > 0 && selectionStar(sc) {
		return list(ops) + " with *"
	}
	return ""
}

// Check applies the rules that need no database round trip. It returns a
// *Refusal, or nil when the statement may run.
func (c *Catalog) Check(an guard.Analysis, st *Statement) error {
	if r := c.checkDenied(st); r != nil {
		return r
	}
	if !an.ReadOnly() {
		if r := c.checkWrite(an, st); r != nil {
			return r
		}
	}
	if c.Strict() {
		return c.checkStrict(st)
	}
	return nil
}

func (c *Catalog) checkDenied(st *Statement) error {
	if v := st.Scan.Verb(); deniedVerbs[v] {
		return refuse("%s is not available on a connection with masked columns: it runs code or reads results that are not in the command (procedures, dynamic SQL, prepared statements, cursors), which the gateway cannot check. Write the query itself.", v)
	}
	for _, fn := range st.Scan.Calls() {
		if matchAny(deniedCalls[c.DB], fn) {
			return refuse("%s() is not available on a connection with masked columns: it runs SQL given as text or reads data from outside the database, which the gateway cannot check. Query the tables directly.", fn)
		}
	}
	if c.DB == model.ClickHouse {
		if err := c.checkNamedTables(st); err != nil {
			return err
		}
	}
	return c.checkDeniedWords(st)
}

func (c *Catalog) checkDeniedWords(st *Statement) error {
	for _, w := range st.Scan.Words() {
		lw := strings.ToLower(w)
		if matchAny(deniedNames[c.DB], lw) {
			return refuse("%s is not available on a connection with masked columns: it runs SQL given as text or holds sample values of columns (statistics, histograms, index contents).", lw)
		}
		if matchAny(fileWords, lw) {
			return refuse("INTO %s is not available on a connection with masked columns: it writes the result to a server file, where it is not masked.", strings.ToUpper(lw))
		}
	}
	if c.DB == model.Oracle && slices.ContainsFunc(st.Scan.Literals(), func(l string) bool {
		return strings.Contains(strings.ToLower(l), "ora:view")
	}) {
		return refuse("ora:view is not available on a connection with masked columns: it reads tables named in text, which the gateway cannot check.")
	}
	return nil
}

// positionalInsert returns the first table with masked columns that the
// statement inserts into without a column list, or "". Such a write sets
// the masked column to a value of the caller's choosing, which reading it
// back would pseudonymize as a stored value.
func (c *Catalog) positionalInsert(st *Statement) string {
	for _, t := range st.Scan.PositionalInserts() {
		if _, name := splitObject(t); c.Policy.Tables()[name] {
			return name
		}
	}
	return ""
}

// checkWrite keeps writes and DDL from copying masked values somewhere they
// are no longer masked.
func (c *Catalog) checkWrite(an guard.Analysis, st *Statement) error {
	if obj := routineDDL(st.Scan); obj != "" {
		return refuse("CREATE/ALTER %s is not allowed on a connection with masked columns: its body can build SQL at run time that reads masked columns where the gateway cannot see it.", obj)
	}
	if t := c.positionalInsert(st); t != "" {
		return refuse("an INSERT into %s without a column list would write values into its masked columns by position. List the columns you write, without the masked ones.", t)
	}
	if len(st.Mentions) > 0 {
		return refuse("writes and DDL cannot name masked columns (%s, also in strings and comments): the value would be copied where it is no longer masked. Remove them from the command.", list(st.Mentions))
	}
	if len(st.Cites) == 0 {
		return nil
	}
	if slices.Contains(an.Ops, model.OpDDL) {
		return refuse("DDL that names %s is not allowed: it has masked columns (or reads them), and DDL could copy or expose them.", list(st.Cites))
	}
	if selectionStar(st.Scan) {
		return refuse("a write that reads %s with * could copy masked columns into another table. List the columns explicitly, without the masked ones.", list(st.Cites))
	}
	if st.RowRisk {
		return refuse("this write builds whole rows or renames columns by position (FOR JSON/XML, an alias column list) over %s, which has masked columns, and could copy them where they are no longer masked. List the columns explicitly, without the masked ones.", list(st.Cites))
	}
	return nil
}

// checkStrict is the whole policy of engines that cannot trace columns.
func (c *Catalog) checkStrict(st *Statement) error {
	label := c.DB.Info().Label
	if len(st.Mentions) > 0 {
		return refuse("%s is masked, and %s does not report where result columns come from, so a command that names a masked column is refused (anywhere: select list, WHERE, ORDER BY, aliases, strings, comments). Remove %s from the command; SELECT * still works and returns masked columns as masked:… codes.",
			list(st.Mentions), label, list(st.Mentions))
	}
	if tainted := st.Scan.Match(c.Tainted); len(tainted) > 0 {
		return refuse("%s derives from masked columns in a way the gateway cannot follow (or its definition cannot be read), and %s does not report where result columns come from. Query the base tables instead, without naming the masked columns.",
			list(tainted), label)
	}
	if len(st.Cites) == 0 {
		return nil
	}
	if what := strictRowExpansion(st.Scan); what != "" {
		return refuse("%s over %s, which has masked columns, can return them under other names, and %s does not report where result columns come from. List the columns you need (without the masked ones), or use a plain SELECT * at the top level.",
			what, list(st.Cites), label)
	}
	return nil
}
