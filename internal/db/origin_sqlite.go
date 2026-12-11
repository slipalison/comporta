package db

import (
	"context"
	"errors"

	sqlite "modernc.org/sqlite"

	"github.com/slipalison/comporta/internal/mask"
)

var errNoColumnInfo = errors.New("the SQLite driver cannot describe result columns")

type columnInfoer interface {
	ColumnInfo(query string) ([]sqlite.ColumnInfo, error)
}

// sqliteDescribe compiles the statement without running it and reads each
// result column's source table and column (SQLite resolves views itself).
func (s *session) sqliteDescribe(ctx context.Context, query string) ([]mask.Origin, error) {
	var info []sqlite.ColumnInfo
	err := s.conn.Raw(func(dc any) error {
		ci, ok := dc.(columnInfoer)
		if !ok {
			return errNoColumnInfo
		}
		var err error
		info, err = ci.ColumnInfo(query)
		return err
	})
	if err != nil {
		return nil, err
	}
	out := make([]mask.Origin, len(info))
	realTables := map[[2]string]bool{}
	for i, c := range info {
		known := c.TableName != "" && c.OriginName != ""
		if known {
			if known, err = s.sqliteRealTable(ctx, realTables, c.DatabaseName, c.TableName); err != nil {
				return nil, err
			}
		}
		out[i] = mask.Origin{Name: c.Name, Schema: c.DatabaseName, Table: c.TableName, Column: c.OriginName, Known: known}
	}
	return out, nil
}

// sqliteRealTable reports whether an origin names a table or view of the
// schema. SQLite also reports table-valued functions as origins
// (json_each(json_object('a', cpf)) has origin json_each.value), whose
// columns can hold anything: those have no origin.
func (s *session) sqliteRealTable(ctx context.Context, seen map[[2]string]bool, schema, table string) (bool, error) {
	k := [2]string{schema, table}
	if v, ok := seen[k]; ok {
		return v, nil
	}
	var n int
	err := s.conn.QueryRowContext(ctx, sqliteTableQuery, schema, table).Scan(&n)
	seen[k] = n > 0
	return n > 0, err
}

const sqliteTableQuery = `SELECT count(*) FROM pragma_table_list
	WHERE schema = ? AND name = ? COLLATE NOCASE AND type IN ('table', 'view', 'virtual')`
