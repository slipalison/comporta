package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ClickHouse/clickhouse-go/v2"
	mssql "github.com/microsoft/go-mssqldb"

	"github.com/slipalison/comporta/internal/model"
)

// jsonNumberRe is the JSON grammar for a number.
var jsonNumberRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)

// MaxCellChars truncates very large text values so one row cannot flood the
// LLM context.
const MaxCellChars = 4000

type Column struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

type Result struct {
	Columns      []Column `json:"columns,omitempty"`
	Rows         [][]any  `json:"rows,omitempty"`
	RowCount     int      `json:"row_count"`
	Truncated    bool     `json:"truncated,omitempty"`
	RowsAffected *int64   `json:"rows_affected,omitempty"`
	Committed    *bool    `json:"committed,omitempty"`
	// Masked names the result columns whose values were replaced by
	// pseudonyms (see Connection.Masks).
	Masked []string `json:"masked,omitempty"`
	// full holds the uncut value of cells cut at MaxCellChars, when the
	// request asked for it.
	full map[[2]int]any
}

// FullValue returns a cell's value before it was cut at MaxCellChars: a
// pseudonym must come from the whole value, or two long values sharing
// their first characters would get the same one.
func (r *Result) FullValue(row, col int) any {
	if v, ok := r.full[[2]int{row, col}]; ok {
		return v
	}
	return r.Rows[row][col]
}

func (r *Result) keepFull(row, col int, v any) {
	if r.full == nil {
		r.full = map[[2]int]any{}
	}
	r.full[[2]int{row, col}] = v
}

// cut reports a value jsonValue shortened: only cut text is longer than
// MaxCellChars (structured values that long come back as text).
func cut(v any) bool {
	s, ok := v.(string)
	return ok && len(s) > MaxCellChars
}

type SQLRequest struct {
	Query       string
	Args        []any
	Write       bool // false: read-only transaction, always rolled back
	ReturnsRows bool
	DryRun      bool // run the write and roll it back
	MaxRows     int
	// KeepFull keeps the whole value of every cell cut at MaxCellChars
	// (see Result.FullValue). Only masked statements pay for it.
	KeepFull bool
}

// ErrNoDryRun is returned for dry_run on an engine without transactions.
var ErrNoDryRun = errors.New("dry_run is not available: this database has no transactions to roll back")

// querier is what RunSQL needs from a *sql.Tx or a *sql.DB.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// executor is a pool or one connection of it (*sql.DB, *sql.Conn).
type executor interface {
	querier
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// RunSQL executes one statement. On transactional engines it runs inside a
// transaction, and reads are always rolled back (READ ONLY where the engine
// offers it), so a write hidden inside a "read" cannot persist even if the
// classifier missed it. ClickHouse has no transactions: its reads run with
// the server setting readonly=1 instead.
func RunSQL(ctx context.Context, pool *sql.DB, dbType model.DBType, req SQLRequest) (*Result, error) {
	return runOn(ctx, pool, dbType, req)
}

// runOn is RunSQL on a pool or on one connection (masking describes the
// statement on the connection that then runs it).
func runOn(ctx context.Context, pool executor, dbType model.DBType, req SQLRequest) (*Result, error) {
	if !dbType.Transactional() {
		return runWithoutTx(ctx, pool, req)
	}
	opts := &sql.TxOptions{}
	if !req.Write && (dbType == model.Postgres || dbType == model.MySQL) {
		opts.ReadOnly = true
	}
	tx, err := pool.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }() // no-op after a commit

	// Oracle's driver refuses TxOptions.ReadOnly; the statement does the same.
	if !req.Write && dbType == model.Oracle {
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			return nil, err
		}
	}
	res, err := execute(ctx, tx, req)
	switch {
	case err != nil:
		return nil, err
	case !req.Write:
		return res, nil
	}
	return commitWrite(tx, req, res)
}

// commitWrite commits a write, or leaves it to the deferred rollback for a
// dry run, and says which in the result.
func commitWrite(tx *sql.Tx, req SQLRequest, res *Result) (*Result, error) {
	committed := false
	if !req.DryRun {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		committed = true
	}
	res.Committed = &committed
	return res, nil
}

func runWithoutTx(ctx context.Context, pool querier, req SQLRequest) (*Result, error) {
	if req.DryRun {
		return nil, ErrNoDryRun
	}
	if !req.Write {
		ctx = clickhouse.Context(ctx, clickhouse.WithSettings(clickhouse.Settings{"readonly": 1}))
	}
	res, err := execute(ctx, pool, req)
	if err != nil {
		return nil, err
	}
	if req.Write {
		committed := true
		res.Committed = &committed
	}
	return res, nil
}

func execute(ctx context.Context, q querier, req SQLRequest) (*Result, error) {
	if !req.Write || req.ReturnsRows {
		rows, err := q.QueryContext(ctx, req.Query, req.Args...)
		if err != nil {
			return nil, err
		}
		return collect(rows, req.MaxRows, req.KeepFull)
	}
	r, err := q.ExecContext(ctx, req.Query, req.Args...)
	if err != nil {
		return nil, err
	}
	n, _ := r.RowsAffected()
	return &Result{RowsAffected: &n}, nil
}

// addRow converts a scanned row into JSON values and appends it, keeping
// the uncut value of cells that were truncated when keepFull is set.
func (res *Result) addRow(vals []any, types []*sql.ColumnType, keepFull bool) {
	for i, v := range vals {
		vals[i] = jsonValue(v, types[i].DatabaseTypeName())
		if keepFull && cut(vals[i]) {
			res.keepFull(len(res.Rows), i, cellValue(v, types[i].DatabaseTypeName(), 0))
		}
	}
	res.Rows = append(res.Rows, vals)
}

func collect(rows *sql.Rows, maxRows int, keepFull bool) (*Result, error) {
	defer func() { _ = rows.Close() }()
	types, err := rows.ColumnTypes()
	if err != nil {
		return nil, err
	}
	res := &Result{Columns: make([]Column, len(types)), Rows: [][]any{}}
	for i, t := range types {
		res.Columns[i] = Column{Name: t.Name(), Type: strings.ToLower(t.DatabaseTypeName())}
	}
	for rows.Next() {
		if len(res.Rows) >= maxRows {
			res.Truncated = true
			break
		}
		vals := make([]any, len(types))
		ptrs := make([]any, len(types))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		res.addRow(vals, types, keepFull)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	res.RowCount = len(res.Rows)
	return res, nil
}

// jsonValue turns driver values into something encoding/json renders well.
func jsonValue(v any, dbTypeName string) any { return cellValue(v, dbTypeName, MaxCellChars) }

// cellValue is jsonValue with text cut at limit bytes (no cut when limit
// is 0: a masked value is hashed whole, see Result.FullValue).
func cellValue(v any, dbTypeName string, limit int) any {
	switch x := v.(type) {
	case nil, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return x
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Sprint(x)
		}
		return x
	case float32:
		return cellValue(float64(x), dbTypeName, limit)
	case string:
		// Oracle's driver returns NUMBER as text; keep every digit, as a number.
		if strings.EqualFold(dbTypeName, "NUMBER") && jsonNumberRe.MatchString(x) {
			return json.Number(x)
		}
		return truncateAt(x, limit)
	case []byte:
		return bytesValue(x, dbTypeName, limit)
	case time.Time:
		return x.Format(time.RFC3339Nano)
	default:
		return otherValue(v, dbTypeName, limit)
	}
}

func bytesValue(x []byte, dbTypeName string, limit int) any {
	if strings.EqualFold(dbTypeName, "UNIQUEIDENTIFIER") && len(x) == 16 {
		var u mssql.UniqueIdentifier
		if u.Scan(x) == nil {
			return u.String()
		}
	}
	if utf8.Valid(x) {
		return truncateAt(string(x), limit)
	}
	return truncateAt("base64:"+base64.StdEncoding.EncodeToString(x), limit)
}

// otherValue handles what drivers like ClickHouse's return besides the
// database/sql basics: pointers for Nullable columns, arrays, maps, decimals.
func otherValue(v any, dbTypeName string, limit int) any {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		return cellValue(rv.Elem().Interface(), dbTypeName, limit)
	}
	switch rv.Kind() {
	case reflect.Slice, reflect.Array, reflect.Map, reflect.Struct:
		if b, err := json.Marshal(v); err == nil && (limit == 0 || len(b) <= limit) {
			return json.RawMessage(b)
		}
	}
	if s, ok := v.(fmt.Stringer); ok {
		return truncateAt(s.String(), limit)
	}
	return truncateAt(fmt.Sprint(v), limit)
}

func truncate(s string) string { return truncateAt(s, MaxCellChars) }

func truncateAt(s string, limit int) string {
	if limit == 0 || len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("…[truncated %d bytes]", len(s)-cut)
}
