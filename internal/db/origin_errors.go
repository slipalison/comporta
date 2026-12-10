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
	"strings"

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
var (
	// PostgreSQL: class 42 (syntax, undefined objects), 0A (feature not
	// supported), query cancelled, read-only transaction.
	pgSafeStates = []string{"57014", "25006"}
	mssqlSafe    = []int32{102, 156, 207, 208, 209, 4104, 8120, 3906}
	mysqlSafe    = []uint16{1054, 1064, 1146, 1052}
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
		safe := strings.HasPrefix(pe.Code, "42") || strings.HasPrefix(pe.Code, "0A") || slices.Contains(pgSafeStates, pe.Code)
		return "SQLSTATE " + pe.Code, safe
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
