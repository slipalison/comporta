package db

import (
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
func (s *session) sqliteDescribe(query string) ([]mask.Origin, error) {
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
	for i, c := range info {
		out[i] = mask.Origin{Name: c.Name, Schema: c.DatabaseName, Table: c.TableName, Column: c.OriginName,
			Known: c.TableName != "" && c.OriginName != ""}
	}
	return out, nil
}
