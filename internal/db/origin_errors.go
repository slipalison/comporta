package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	chproto "github.com/ClickHouse/clickhouse-go/v2/lib/proto"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/sijms/go-ora/v2/network"
	sqlite "modernc.org/sqlite"
)

// HiddenError replaces a database error whose message could quote masked
// values (PostgreSQL's invalid input syntax for type integer: "123.456.789-00",
// a duplicate key detail, a conversion error...). Only the error code is
// kept.
type HiddenError struct {
	Code string
}

func (e *HiddenError) Error() string {
	code := e.Code
	if code == "" {
		code = "without a code"
	}
	return fmt.Sprintf("the database returned an error (%s); its message is hidden because the command reads masked columns and database messages can quote stored values. Check casts, types and constraints, or rewrite the command.", code)
}

// Error codes whose messages only name identifiers or syntax, never values.
// Each is raised while the statement is parsed and analysed, before any row
// is read, so it can only quote the statement's own text.
var (
	// PostgreSQL: syntax error, undefined or ambiguous column, grouping
	// error, invalid column reference, read-only transaction, cancelled.
	// Not class 42 or 0A as a whole: a cast of a stored value to regclass or
	// regproc fails with 42P01, 42883 or 0A000 and quotes the value.
	pgSafeStates = []string{"42601", "42703", "42702", "42803", "42P10", "25006", "57014"}
	// Undefined table and function are useful to the AI, and safe when the
	// error points into the statement: parse analysis sets a position, a
	// cast evaluated on a stored value does not.
	pgSafeWithPosition = []string{"42P01", "42883"}
	// SQL Server: syntax (102, 156), invalid or ambiguous column or object
	// (207, 208, 209, 4104), grouping (8120), read-only database (3906).
	mssqlSafe = []int32{102, 156, 207, 208, 209, 4104, 8120, 3906}
	// MySQL: unknown column, syntax, unknown table, ambiguous column.
	mysqlSafe = []uint16{1054, 1064, 1146, 1052}
	// SQLite has one code for every logic error, so its parser's messages
	// are recognised by their text instead.
	sqliteSafe = regexp.MustCompile(`^SQL logic error: (no such column: |no such table: |ambiguous column name: |near "[^"]*": syntax error)`)
)

// hideError returns err, or a HiddenError when its message could quote a
// masked value. Context and connection errors carry no data and pass.
func hideError(err error) error {
	if err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) {
		return err
	}
	code, safe := errorCode(err)
	if safe {
		return err
	}
	return &HiddenError{Code: code}
}

// pgSafe: a syntax error with a DETAIL could describe more than the
// statement; the codes in pgSafeWithPosition need a position.
func pgSafe(pe *pgconn.PgError) bool {
	switch {
	case pe.Code == "42601":
		return pe.Detail == ""
	case slices.Contains(pgSafeWithPosition, pe.Code):
		return pe.Position > 0
	}
	return slices.Contains(pgSafeStates, pe.Code)
}

// errorCode extracts the driver's error code and whether the message is
// safe to show.
func errorCode(err error) (string, bool) {
	var pe *pgconn.PgError
	var me mssql.Error
	var mye *mysql.MySQLError
	var se *sqlite.Error
	var oe *network.OracleError
	var ce *chproto.Exception
	switch {
	case errors.As(err, &pe):
		return "SQLSTATE " + pe.Code, pgSafe(pe)
	case errors.As(err, &me):
		return "error " + strconv.Itoa(int(me.Number)), slices.Contains(mssqlSafe, me.Number)
	case errors.As(err, &mye):
		return "error " + strconv.Itoa(int(mye.Number)), slices.Contains(mysqlSafe, mye.Number)
	case errors.As(err, &se):
		return "SQLite code " + strconv.Itoa(se.Code()), sqliteSafe.MatchString(se.Error())
	case errors.As(err, &oe):
		return fmt.Sprintf("ORA-%05d", oe.ErrCode), false
	case errors.As(err, &ce):
		return "ClickHouse code " + strconv.Itoa(int(ce.Code)), false
	}
	return "", false
}
