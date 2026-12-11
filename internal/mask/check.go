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

// Statements that change the session's state. On a connection with masked
// columns they are refused: pooled connections keep that state across
// calls, and some of it changes how the server reads the next statement
// (MySQL's sql_mode NO_BACKSLASH_ESCAPES, PostgreSQL's
// standard_conforming_strings, SQL Server's QUOTED_IDENTIFIER), which
// would hide part of it from the gateway.
const verbAlter = "ALTER"

var sessionVerbs = map[string]bool{"SET": true, "RESET": true, "USE": true, "DISCARD": true, "SETUSER": true, "REVERT": true}

// Functions that change session settings.
var sessionCalls = map[model.DBType][]string{model.Postgres: {"set_config"}}

// Views and functions that show the text of statements other sessions ran,
// with the values they wrote (or plans and logs holding them): refused on a
// connection with masked columns. statementTextNames are matched as words;
// statementTextQualified, too generic to match alone, only after their
// schema (system.errors, performance_schema.threads).
var statementTextNames = map[model.DBType][]string{
	model.Postgres: {"pg_stat_activity", "pg_stat_statements*", "pg_stat_get_activity", "pg_stat_get_backend_activity"},
	model.SQLServer: {"dm_exec_sql_text", "dm_exec_input_buffer", "dm_exec_query_plan*", "dm_exec_text_query_plan",
		"dm_exec_query_statistics_xml", "dm_exec_requests", "dm_exec_sessions", "query_store_query_text", "query_store_plan",
		"fn_get_sql", "syscacheobjects", "dm_xe_session_targets", "fn_xe_*", "fn_trace_gettable", "fn_get_audit_file*",
		"fn_dblog", "fn_dump_dblog", "dm_db_page_info"},
	model.MySQL: {"events_statements_*", "prepared_statements_instances", "user_variables_by_thread", "processlist",
		"x$processlist", "general_log", "slow_log", "statement_analysis", "x$statement_analysis", "statements_with_*",
		"x$statements_with_*", "binlog", "relaylog"},
	model.Oracle: {"v$sql*", "gv$sql*", "v$session*", "gv$session*", "v$open_cursor", "gv$open_cursor", "dba_hist_sql*",
		"cdb_hist_sql*", "v$logmnr*", "gv$logmnr*", "*_audit_trail"},
}

var statementTextQualified = map[model.DBType]map[string][]string{
	model.MySQL: {"performance_schema": {"threads"}, "sys": {"session", "x$session"}},
	model.ClickHouse: {"system": {"query_log", "query_thread_log", "query_views_log", "text_log", "errors", "error_log",
		"processes", "session_log", "asynchronous_insert_log", "asynchronous_inserts", "query_cache",
		"opentelemetry_span_log", "mutations", "crash_log"}},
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
	if v := sc.Verb(); v != "CREATE" && v != verbAlter && v != "REPLACE" {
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
	// Routines: the routines it names that read masked data (and synonyms
	// of them). PostgreSQL may fold an IMMUTABLE one into a constant, so
	// its plan does not show what it returns.
	Routines []string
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
	st.Mentions = sc.MatchOutsideExcept(st.Fields)
	st.CitesTainted = len(sc.Match(c.Tainted)) > 0
	st.Routines = sc.Match(c.routines)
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
		case s.Modifier == "EXCEPT":
			// Only leaves columns out; the rest keep their names, so masking
			// by name still holds.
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
	// SHOW CREATE TABLE is classified as DDL for its CREATE, but only reads
	// the definition.
	if !an.ReadOnly() && st.Scan.Verb() != "SHOW" {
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
	if r := c.checkSession(st); r != nil {
		return r
	}
	if n := st.Scan.RemoteName(); n != "" {
		return refuse("%s reaches outside the connection's database, whose masked columns and views the gateway cannot see, so it is not available on a connection with masked columns. Use names of this database (schema.object at most).", n)
	}
	if r := c.checkStatementText(st); r != nil {
		return r
	}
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

// Objects whose settings become the defaults of future sessions (ALTER
// DATABASE ... SET, ALTER ROLE ... SET, ALTER SYSTEM, ClickHouse users,
// roles and settings profiles).
var defaultsObjects = map[string]bool{"DATABASE": true, "ROLE": true, "USER": true, "SYSTEM": true, "LOGIN": true, "SETTINGS": true, "PROFILE": true}

// defaultsChange returns the statement's leading words when it changes the
// settings future sessions start with, or "".
func defaultsChange(sc *guard.Scan) string {
	v, obj := sc.Verb(), sc.Word(1)
	if (v != verbAlter && v != "CREATE") || !defaultsObjects[obj] {
		return ""
	}
	for _, w := range []string{"SET", "RESET", "SETTINGS", "SCOPED", "PROFILE"} {
		if sc.HasSequence(w) {
			return v + " " + obj
		}
	}
	return ""
}

func (c *Catalog) checkSession(st *Statement) error {
	sc := st.Scan
	if what := defaultsChange(sc); what != "" {
		return refuse("%s ... SET is not available on a connection with masked columns: it changes the settings new sessions start with, which can change how the server reads statements.", what)
	}
	v := sc.Verb()
	if !sessionVerbs[v] && (v != verbAlter || sc.Word(1) != "SESSION") {
		for _, fn := range sc.Calls() {
			if matchAny(sessionCalls[c.DB], fn) {
				return refuse("%s() is not available on a connection with masked columns: session settings outlive the call on a pooled connection and can change how later statements are read.", fn)
			}
		}
		return nil
	}
	if v == verbAlter {
		v = verbAlter + " SESSION"
	}
	return refuse("%s is not available on a connection with masked columns: session settings outlive the call on a pooled connection and can change how later statements are read. Write the query without it.", v)
}

func (c *Catalog) checkStatementText(st *Statement) error {
	const why = "%s is not available on a connection with masked columns: it shows statements other sessions ran, with the values they wrote."
	for _, w := range st.Scan.Words() {
		if lw := guard.Fold(w); matchAny(statementTextNames[c.DB], lw) {
			return refuse(why, lw)
		}
	}
	if c.DB == model.MySQL && st.Scan.HasSequence("INNODB", "STATUS") {
		return refuse(why, "SHOW ENGINE INNODB STATUS")
	}
	for _, r := range st.Scan.Refs() {
		if matchAny(statementTextQualified[c.DB][r.Qualifier], r.Name) {
			return refuse(why, r.Qualifier+"."+r.Name)
		}
	}
	return nil
}

func (c *Catalog) checkDeniedWords(st *Statement) error {
	for _, w := range st.Scan.Words() {
		lw := guard.Fold(w)
		if matchAny(deniedNames[c.DB], lw) {
			return refuse("%s is not available on a connection with masked columns: it runs SQL given as text or holds sample values of columns (statistics, histograms, index contents).", lw)
		}
		if c.DB == model.ClickHouse && strings.HasPrefix(lw, ".inner") {
			return refuse("%s is the storage table of a materialized view, which the gateway does not follow; query the materialized view itself.", lw)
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
	if len(st.Mentions) > 0 && !c.PlanDecidesMentions(st) {
		return refuse("writes and DDL cannot name masked columns (%s, also in strings and comments): the value would be copied where it is no longer masked. Remove them from the command.", list(st.Mentions))
	}
	if len(st.Cites) == 0 {
		return nil
	}
	if t := st.Scan.Match(c.Tainted); len(t) > 0 && c.DB != model.Postgres {
		return refuse("a write that reads %s, whose masked data the gateway cannot follow (or whose definition it cannot read), could store it where it is no longer masked. Read the base tables directly, without the masked columns.", list(t))
	}
	if len(st.Routines) > 0 {
		return refuse("a write that calls %s, a routine that returns masked data, could store it where it is no longer masked; the gateway cannot see what a routine returns (PostgreSQL may even fold its call into a constant). Read the tables directly, without the masked columns.", list(st.Routines))
	}
	if targets := st.Scan.MatchBeforeSelect(c.Marked); len(targets) > 0 && slices.Contains(an.Ops, model.OpDDL) {
		return refuse("DDL on %s is not allowed: it has masked columns (or reads them), and changing it (renaming, altering, indexing, granting) could drop or bypass their protection. Creating a new table or view from its unmasked columns works.", list(targets))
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
	if st.Scan.HasSequence("NATURAL") {
		return refuse("NATURAL JOIN over %s joins on every column of the same name, masked ones included, without naming them; %s does not report where result columns come from. Join with ON or USING on columns you name.", list(st.Cites), label)
	}
	if what := strictRowExpansion(st.Scan); what != "" {
		return refuse("%s over %s, which has masked columns, can return them under other names, and %s does not report where result columns come from. List the columns you need (without the masked ones), or use a plain SELECT * at the top level.",
			what, list(st.Cites), label)
	}
	return nil
}
