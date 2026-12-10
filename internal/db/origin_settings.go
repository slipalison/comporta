package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
)

// lexerSetting is a server setting that changes how statements are read.
// The gateway reads statements one way; when the server would read them
// another (a backslash that no longer escapes a quote), part of a statement
// could hide from the masking checks.
type lexerSetting struct {
	query string
	// bad returns what is wrong with the value read, or "".
	bad func(value string) string
}

var lexerSettings = map[model.DBType]lexerSetting{
	model.MySQL: {`SELECT @@SESSION.sql_mode`, func(v string) string {
		for _, mode := range []string{"NO_BACKSLASH_ESCAPES", "ANSI_QUOTES"} {
			if strings.Contains(strings.ToUpper(v), mode) {
				return "its sql_mode includes " + mode
			}
		}
		return ""
	}},
	model.Postgres: {`SELECT current_setting('standard_conforming_strings')`, func(v string) string {
		if v != "on" {
			return "standard_conforming_strings is " + v
		}
		return ""
	}},
	model.SQLServer: {`SELECT CAST(SESSIONPROPERTY('QUOTED_IDENTIFIER') AS varchar(4))`, func(v string) string {
		if v != "1" {
			return "QUOTED_IDENTIFIER is OFF"
		}
		return ""
	}},
	model.ClickHouse: {`SELECT toString(getSetting('dialect'))`, func(v string) string {
		if v != "clickhouse" {
			return "its dialect setting is " + v
		}
		return ""
	}},
}

// checkLexerSettings refuses to run anything on a connection with masked
// columns when the server would read statements differently from the
// gateway. It runs on the connection the statement will use, every time:
// a role or database default can change a new connection's settings.
func (s *session) checkLexerSettings(ctx context.Context) error {
	ls, ok := lexerSettings[s.dbType]
	if !ok {
		return nil
	}
	var v sql.NullString
	if err := s.conn.QueryRowContext(ctx, ls.query).Scan(&v); err != nil {
		if errors.Is(err, ctx.Err()) {
			return err
		}
		return &mask.Refusal{Reason: fmt.Sprintf("the gateway could not read the server settings that decide how statements are read (%v), so it cannot check statements on this connection with masked columns.", hideError(err))}
	}
	if why := ls.bad(v.String); why != "" {
		return &mask.Refusal{Reason: "the server reads statements differently from the gateway on this connection (" + why + "), so part of a statement could escape the masking checks. Ask the administrator to change that setting for the connection's user."}
	}
	return nil
}
