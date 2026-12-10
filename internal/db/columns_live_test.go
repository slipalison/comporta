package db

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/slipalison/comporta/internal/model"
)

// TestLiveListColumns reads the catalog of real servers. Each engine runs
// only when its variable holds a connection string to a database the test
// may create a table and a view in, e.g.
//
//	COMPORTA_TEST_POSTGRES=postgres://app:pass@127.0.0.1:5432/shop?sslmode=disable
//	COMPORTA_TEST_SQLSERVER=sqlserver://sa:pass@127.0.0.1:1433?database=master&encrypt=disable
//	COMPORTA_TEST_MYSQL=mysql://app:pass@127.0.0.1:3306/shop (MySQL or MariaDB)
//	COMPORTA_TEST_CLICKHOUSE=clickhouse://app:pass@127.0.0.1:9000/shop
//	COMPORTA_TEST_ORACLE=oracle://app:pass@127.0.0.1:1521/FREEPDB1
func TestLiveListColumns(t *testing.T) {
	engines := []struct {
		env    string
		dbType model.DBType
		engine string // table options after the column list
	}{
		{"COMPORTA_TEST_POSTGRES", model.Postgres, ""},
		{"COMPORTA_TEST_SQLSERVER", model.SQLServer, ""},
		{"COMPORTA_TEST_MYSQL", model.MySQL, ""},
		{"COMPORTA_TEST_CLICKHOUSE", model.ClickHouse, " ENGINE = Memory"},
		{"COMPORTA_TEST_ORACLE", model.Oracle, ""},
	}
	for _, e := range engines {
		t.Run(string(e.dbType), func(t *testing.T) {
			dsn := os.Getenv(e.env)
			if dsn == "" {
				t.Skipf("%s not set", e.env)
			}
			liveListColumns(t, model.Connection{ID: 1, Name: "live", Type: e.dbType, DSN: dsn}, e.engine)
		})
	}
}

func liveListColumns(t *testing.T, c model.Connection, engine string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	r := NewRegistry(t.TempDir() + "/comporta.db")
	defer r.Close()
	pool, err := r.SQL(c)
	failIf(t, err != nil, "%v", err)
	drop := func() {
		_, _ = pool.ExecContext(ctx, "DROP VIEW masklive_contacts")
		_, _ = pool.ExecContext(ctx, "DROP TABLE masklive_users")
	}
	drop()
	defer drop()
	for _, ddl := range []string{
		"CREATE TABLE masklive_users (id INT, cpf VARCHAR(20), user_email VARCHAR(100), description VARCHAR(100))" + engine,
		"CREATE VIEW masklive_contacts AS SELECT id, user_email FROM masklive_users",
	} {
		_, err := pool.ExecContext(ctx, ddl)
		failIf(t, err != nil, "%s: %v", ddl, err)
	}

	got, err := r.ListColumns(ctx, c, ColumnQuery{Q: "MaskLive", Limit: 300})
	failIf(t, err != nil, "%v", err)
	var labels []string
	for _, col := range got.Columns {
		labels = append(labels, strings.ToLower(col.Field)+"@"+col.Object)
		failIf(t, col.Type == "", "no type: %+v", col)
	}
	t.Logf("%s: %q", c.Type, labels)
	failIf(t, len(got.Columns) != 6 || got.Truncated, "columns: %+v", got)
	// Suggested first: the view's user_email, then the table's cpf and
	// user_email; description is not suggested.
	suggested := 0
	for _, col := range got.Columns {
		if col.Suggested {
			suggested++
		}
		failIf(t, strings.EqualFold(col.Field, "description") && col.Suggested, "description suggested")
		failIf(t, !strings.Contains(strings.ToLower(col.Object), "masklive_"), "object: %+v", col)
	}
	failIf(t, suggested != 3 || !got.Columns[0].Suggested || got.Columns[3].Suggested, "suggested: %+v", got.Columns)

	// The search is a bound pattern: "_" is literal, so "user_e" finds
	// user_email and nothing like "userXe".
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "USER_E", Limit: 300})
	failIf(t, err != nil || len(got.Columns) != 2, "underscore: %+v %v", got, err)
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "50%'", Limit: 300})
	failIf(t, err != nil || len(got.Columns) != 0, "quote and percent: %+v %v", got, err)

	// Masks matching no column, judged on the whole catalog.
	masks := []model.Mask{{Object: "MASKLIVE_USERS", Field: "Cpf"}, {Object: "masklive_users", Field: "rg"}, {Object: "nowhere.masklive_users", Field: "cpf"}}
	got, err = r.ListColumns(ctx, c, ColumnQuery{Q: "description", Masks: masks})
	failIf(t, err != nil || got.Missing == nil || !slices.Equal(*got.Missing, masks[1:]), "missing: %+v %v", got, err)

	// No system schema shows up in a full listing.
	all, err := r.ListColumns(ctx, c, ColumnQuery{})
	failIf(t, err != nil, "%v", err)
	for _, col := range all.Columns {
		schema, _, _ := strings.Cut(strings.ToLower(col.Object), ".")
		failIf(t, slices.Contains([]string{"pg_catalog", "information_schema", "sys", "mysql", "performance_schema", "system"}, schema),
			"system object listed: %+v", col)
	}
}
