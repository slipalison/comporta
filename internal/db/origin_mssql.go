package db

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/slipalison/comporta/internal/mask"
)

// mssqlDescribeQuery asks SQL Server for the first result set of a statement
// without running it. Browse mode 1 resolves views to their base tables. The
// statement travels as a parameter, never as part of this text.
const mssqlDescribeQuery = `EXEC sp_describe_first_result_set @tsql = @p1, @params = @p2, @browse_information_mode = 1`

// mssqlDescribe returns the origin of each visible result column; browse
// mode adds hidden key columns, which are skipped.
func (s *session) mssqlDescribe(ctx context.Context, query string, args []any) ([]mask.Origin, error) {
	rows, err := s.conn.QueryContext(ctx, mssqlDescribeQuery, query, mssqlParamDecl(args))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	idx := map[string]int{}
	for i, c := range cols {
		idx[c] = i
	}
	for _, need := range []string{"is_hidden", "name", "source_schema", "source_table", "source_column"} {
		if _, ok := idx[need]; !ok {
			return nil, fmt.Errorf("sp_describe_first_result_set returned no %s column", need)
		}
	}
	var out []mask.Origin
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		if hidden, _ := vals[idx["is_hidden"]].(bool); hidden {
			continue
		}
		text := func(name string) string { return describeText(vals[idx[name]]) }
		o := mask.Origin{Name: text("name"), Schema: text("source_schema"), Table: text("source_table"), Column: text("source_column")}
		o.Known = o.Table != "" && o.Column != ""
		out = append(out, o)
	}
	return out, rows.Err()
}

func describeText(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	}
	return ""
}

// mssqlParamDecl declares @p1..@pN for sp_describe_first_result_set from the
// arguments' Go types, so a statement that uses them can be described.
func mssqlParamDecl(args []any) sql.NullString {
	if len(args) == 0 {
		return sql.NullString{}
	}
	decl := make([]string, len(args))
	for i, a := range args {
		decl[i] = fmt.Sprintf("@p%d %s", i+1, mssqlType(a))
	}
	return sql.NullString{String: strings.Join(decl, ", "), Valid: true}
}

func mssqlType(v any) string {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint8, uint16, uint32:
		return "bigint"
	case float32, float64:
		return "float"
	case bool:
		return "bit"
	case time.Time:
		return "datetime2"
	case []byte:
		return "varbinary(max)"
	}
	return "nvarchar(max)"
}
