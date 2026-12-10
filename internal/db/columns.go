package db

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/slipalison/comporta/internal/model"
)

// ColumnRef is one column of a table or view, as the admin UI offers it to
// be masked. Object is "schema.table" ("table" on SQLite, "database.table"
// on ClickHouse, "OWNER.TABLE" on Oracle), the same text a model.Mask holds.
type ColumnRef struct {
	Object    string `json:"object"`
	Field     string `json:"field"`
	Type      string `json:"type"`
	Suggested bool   `json:"suggested"`
}

// ColumnList is the answer of ListColumns. Truncated is true when more
// columns matched than the limit allowed.
type ColumnList struct {
	Columns   []ColumnRef `json:"columns"`
	Truncated bool        `json:"truncated"`
}

const (
	// columnsTimeout bounds the catalog read when the caller set no
	// tighter deadline: a huge catalog must not hold an admin request.
	columnsTimeout = 20 * time.Second
	// maxCatalogColumns caps how many catalog rows are read before
	// filtering, so a database with a vast schema cannot exhaust memory.
	maxCatalogColumns = 50000
)

// catalogQueries lists every column of the user's tables and views, system
// schemas excluded, as rows of (schema, table, column, type). The schema is
// empty where the object name has no schema part. They are fixed text: nothing
// the caller sends is ever part of the SQL, the search runs in Go.
var catalogQueries = map[model.DBType]string{
	// pg_catalog rather than information_schema: much faster on big
	// catalogs, and partitions are listed once, as their parent.
	model.Postgres: `SELECT n.nspname, c.relname, a.attname, format_type(a.atttypid, a.atttypmod)
		FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
		JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
		WHERE a.attnum > 0 AND NOT a.attisdropped
		  AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition
		  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
		  AND n.nspname NOT LIKE 'pg\_toast%' AND n.nspname NOT LIKE 'pg\_temp\_%'
		ORDER BY 1, 2, a.attnum`,
	model.SQLServer: `SELECT s.name, o.name, c.name, t.name
		FROM sys.columns c
		JOIN sys.objects o ON o.object_id = c.object_id
		JOIN sys.schemas s ON s.schema_id = o.schema_id
		JOIN sys.types t ON t.user_type_id = c.user_type_id
		WHERE o.type IN ('U', 'V') AND o.is_ms_shipped = 0
		  AND s.name NOT IN ('sys', 'INFORMATION_SCHEMA')
		ORDER BY s.name, o.name, c.column_id`,
	model.MySQL: `SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE
		FROM information_schema.COLUMNS
		WHERE TABLE_SCHEMA NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')
		ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION`,
	model.SQLite: `SELECT '', m.name, p.name, p.type
		FROM sqlite_master m JOIN pragma_table_info(m.name) p
		WHERE m.type IN ('table', 'view') AND m.name NOT LIKE 'sqlite\_%' ESCAPE '\'
		ORDER BY m.name, p.cid`,
	// oracle_maintained (12c+) leaves out SYS, SYSTEM, XDB and the rest;
	// BIN$ names are dropped tables in the recycle bin.
	model.Oracle: `SELECT c.owner, c.table_name, c.column_name, c.data_type
		FROM all_tab_columns c
		JOIN all_users u ON u.username = c.owner
		WHERE u.oracle_maintained = 'N' AND c.table_name NOT LIKE 'BIN$%'
		ORDER BY c.owner, c.table_name, c.column_id`,
	model.ClickHouse: `SELECT database, table, name, type
		FROM system.columns
		WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') AND database != ''
		ORDER BY database, table, position`,
}

// ListColumns reads the catalog of an SQL database and returns the columns
// whose field or object contains q (case- and accent-insensitive), at most
// limit of them: suggested ones first, then by object and field. The read
// goes through RunSQL, so it is read-only like any query of the AI.
func ListColumns(ctx context.Context, pool *sql.DB, dbType model.DBType, q string, limit int) (*ColumnList, error) {
	query, ok := catalogQueries[dbType]
	if !ok {
		return nil, errNoColumns(dbType)
	}
	ctx, cancel := context.WithTimeout(ctx, columnsTimeout)
	defer cancel()
	res, err := RunSQL(ctx, pool, dbType, SQLRequest{Query: query, MaxRows: maxCatalogColumns})
	if err != nil {
		return nil, err
	}
	return filterColumns(res.Rows, q, limit, res.Truncated), nil
}

func errNoColumns(t model.DBType) error {
	return fmt.Errorf("listing columns is not available for %s", t)
}

// filterColumns turns catalog rows into the sorted, searched and limited
// list. catalogTruncated means the catalog itself had more rows than read.
func filterColumns(rows [][]any, q string, limit int, catalogTruncated bool) *ColumnList {
	needle := foldText(strings.TrimSpace(q))
	out := &ColumnList{Columns: []ColumnRef{}, Truncated: catalogTruncated}
	for _, row := range rows {
		if len(row) < 4 {
			continue
		}
		ref := ColumnRef{Object: objectName(cell(row[0]), cell(row[1])), Field: cell(row[2]), Type: cell(row[3])}
		if needle != "" && !strings.Contains(foldText(ref.Field), needle) && !strings.Contains(foldText(ref.Object), needle) {
			continue
		}
		ref.Suggested = SensitiveColumnName(ref.Field)
		out.Columns = append(out.Columns, ref)
	}
	slices.SortStableFunc(out.Columns, func(a, b ColumnRef) int {
		if a.Suggested != b.Suggested {
			if a.Suggested {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(a.Object, b.Object), cmp.Compare(a.Field, b.Field))
	})
	if limit > 0 && len(out.Columns) > limit {
		out.Columns, out.Truncated = out.Columns[:limit], true
	}
	return out
}

func objectName(schema, table string) string {
	if schema == "" {
		return table
	}
	return schema + "." + table
}

// cell is a catalog value as text; drivers return names as string or []byte,
// which RunSQL already turned into strings.
func cell(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// sensitiveTerms are the name parts that make a column a suggestion to mask.
// A term matches a whole part of the name (see nameParts), never a piece of
// one: "rg" marks rg_number but not "charge", "ip" marks ip_address but not
// "description". Multi-part terms (api_key) match consecutive parts.
var sensitiveTerms = [][]string{
	{"cpf"}, {"cnpj"}, {"rg"}, {"ssn"}, {"sin"}, {"nif"}, {"pis"}, {"nis"},
	{"email"}, {"mail"}, {"phone"}, {"telefone"}, {"fone"}, {"celular"}, {"mobile"}, {"whatsapp"},
	{"password"}, {"passwd"}, {"senha"}, {"pwd"}, {"secret"}, {"segredo"}, {"token"}, {"apikey"}, {"api", "key"},
	{"card"}, {"cartao"}, {"ccnumber"}, {"cvv"}, {"iban"}, {"conta"}, {"account"}, {"agencia"},
	{"birth"}, {"birthday"}, {"nascimento"}, {"dob"},
	{"address"}, {"endereco"}, {"logradouro"}, {"cep"}, {"zipcode"}, {"zip"}, {"postal"},
	{"salary"}, {"salario"}, {"passport"}, {"passaporte"}, {"mother"}, {"mae"},
	{"ip"}, {"geo"}, {"latitude"}, {"longitude"},
}

// SensitiveColumnName reports whether a column name looks like it holds
// personal or secret data, so the admin UI suggests masking it.
func SensitiveColumnName(name string) bool {
	parts := nameParts(name)
	for i := range parts {
		for _, term := range sensitiveTerms {
			if matchesAt(parts, i, term) {
				return true
			}
		}
	}
	return false
}

// matchesAt reports whether term's parts appear in parts starting at i. The
// last part may also be a plural ("emails", "addresses").
func matchesAt(parts []string, i int, term []string) bool {
	if i+len(term) > len(parts) {
		return false
	}
	last := len(term) - 1
	for j, t := range term {
		p := parts[i+j]
		if p != t && (j != last || !isPlural(p, t)) {
			return false
		}
	}
	return true
}

func isPlural(word, term string) bool {
	return word == term+"s" || word == term+"es"
}

// nameParts splits a column name into lower-case, unaccented words: on any
// character that is not a letter or digit, between a lower-case letter and
// an upper-case one (emailAddress), before the last capital of an acronym
// (HTTPServer → http, server) and between letters and digits (phone2).
func nameParts(name string) []string {
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, foldText(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && len(cur) > 0 && wordBoundary(runes, i) {
			flush()
		}
		cur = append(cur, r)
	}
	flush()
	return parts
}

// wordBoundary reports whether a new word starts at runes[i], given that
// runes[i-1] belongs to the current word.
func wordBoundary(runes []rune, i int) bool {
	prev, r := runes[i-1], runes[i]
	switch {
	case unicode.IsDigit(prev) != unicode.IsDigit(r):
		return true
	case unicode.IsLower(prev) && unicode.IsUpper(r):
		return true
	case unicode.IsUpper(prev) && unicode.IsUpper(r):
		// The capital before a lower-case letter starts a word: HTTPServer.
		return i+1 < len(runes) && unicode.IsLower(runes[i+1])
	}
	return false
}

// accents maps accented Latin letters, as found in Portuguese, Spanish and
// French names, to their base letter. Enough for column names; it avoids a
// Unicode normalisation dependency.
var accents = map[rune]rune{
	'á': 'a', 'à': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a',
	'é': 'e', 'è': 'e', 'ê': 'e', 'ë': 'e',
	'í': 'i', 'ì': 'i', 'î': 'i', 'ï': 'i',
	'ó': 'o', 'ò': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o',
	'ú': 'u', 'ù': 'u', 'û': 'u', 'ü': 'u',
	'ç': 'c', 'ñ': 'n', 'ý': 'y', 'ÿ': 'y',
}

// foldText lower-cases s and removes the accents, for comparisons.
func foldText(s string) string {
	return strings.Map(func(r rune) rune {
		r = unicode.ToLower(r)
		if base, ok := accents[r]; ok {
			return base
		}
		return r
	}, s)
}

// ListColumns opens a throwaway pool for c, like Test, reads its catalog
// and closes the pool. The connection may be unsaved or edited in the form,
// so the registry's pools are neither used nor changed.
func (r *Registry) ListColumns(ctx context.Context, c model.Connection, q string, limit int) (*ColumnList, error) {
	if !c.Type.IsSQL() {
		return nil, errNoColumns(c.Type)
	}
	if err := r.Validate(c); err != nil {
		return nil, err
	}
	h, err := r.open(c)
	if err != nil {
		return nil, err
	}
	defer h.close()
	if h.prime != nil {
		if err := h.prime(ctx); err != nil {
			return nil, err
		}
	}
	return ListColumns(ctx, h.sql, c.Type, q, limit)
}
