package mcpsrv

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/db"
	"github.com/slipalison/comporta/internal/guard"
	"github.com/slipalison/comporta/internal/mask"
	"github.com/slipalison/comporta/internal/model"
	"github.com/slipalison/comporta/internal/store"
)

const maskTables = `CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, cpf TEXT);
	CREATE VIEW v_users AS SELECT id, name, cpf AS doc FROM users;
	INSERT INTO users VALUES (1, 'ana', '111.111.111-11'), (2, 'bia', '222.222.222-22');`

func maskedConn(target string) model.Connection {
	return model.Connection{Name: "m", Type: model.SQLite, DSN: target, Enabled: true, MaxRows: 100, TimeoutSec: 10,
		AllowInsert: true, AllowUpdate: true, AllowDDL: true, Masks: []model.Mask{{Object: "users", Field: "cpf"}}}
}

func newMaskFixture(t *testing.T) (*fixture, model.Connection) {
	t.Helper()
	f, _ := newFixture(t, model.Connection{})
	tdb, err := sql.Open("sqlite", f.target)
	failIf(t, err != nil, "%v", err)
	_, err = tdb.ExecContext(context.Background(), maskTables)
	failIf(t, err != nil, "%v", err)
	_ = tdb.Close()
	return f, maskedConn(f.target)
}

// runDirect runs a statement through runSQL with a connection that carries
// masks (the store of this branch does not keep them yet).
func runDirect(t *testing.T, f *fixture, conn model.Connection, tool, query string, write bool) (string, bool) {
	t.Helper()
	c := f.srv.begin(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: tool}})
	c.setConn(conn)
	c.entry.Statement = query
	an, err := guard.AnalyzeSQL(conn.Type, query)
	failIf(t, err != nil, "%v", err)
	c.entry.Operation = an.Operation()
	res, err := f.srv.runSQL(context.Background(), c, conn, sqlArgs{Connection: conn.Name, SQL: query, DryRun: write}, an, write)
	failIf(t, err != nil, "%v", err)
	var b strings.Builder
	for _, ct := range res.Content {
		if tc, ok := ct.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func lastAudit(t *testing.T, st *store.Store) model.AuditEntry {
	t.Helper()
	entries, err := st.ListAudit(context.Background(), store.AuditFilter{Limit: 1})
	failIf(t, err != nil || len(entries) == 0, "audit: %v %v", entries, err)
	return entries[0]
}

func TestMaskedQueryReturnsPseudonyms(t *testing.T) {
	f, conn := newMaskFixture(t)
	out, isErr := runDirect(t, f, conn, "sql_query", "SELECT id, name, cpf AS x FROM users ORDER BY id", false)
	failIf(t, isErr || strings.Contains(out, "111.111") || !strings.Contains(out, `"masked":["x"]`) || !strings.Contains(out, `"ana"`), "%s", out)
	var res struct {
		Rows [][]any `json:"rows"`
	}
	failIf(t, json.Unmarshal([]byte(out), &res) != nil, "%s", out)
	token, _ := res.Rows[0][2].(string)
	failIf(t, !strings.HasPrefix(token, "masked:") || len(token) != len("masked:")+12, "token %q", token)
	e := lastAudit(t, f.st)
	failIf(t, e.Status != model.StatusOK || e.Message != "masked columns: x", "audit %+v", e)

	// The same value gives the same token, whatever the query calls it.
	out, _ = runDirect(t, f, conn, "sql_query", "SELECT doc FROM v_users WHERE id = 1", false)
	failIf(t, !strings.Contains(out, token), "token must be stable: %s vs %s", out, token)

	// A query that touches nothing masked is not annotated.
	out, _ = runDirect(t, f, conn, "sql_query", "SELECT count(*) AS n FROM users", false)
	failIf(t, strings.Contains(out, `"masked"`), "%s", out)
	failIf(t, lastAudit(t, f.st).Message != "", "no note without masking")
}

func TestMaskedRefusalIsAuditedAsDenied(t *testing.T) {
	f, conn := newMaskFixture(t)
	out, isErr := runDirect(t, f, conn, "sql_execute", "UPDATE users SET name = cpf WHERE id = 1", true)
	failIf(t, !isErr || !strings.HasPrefix(out, "MASKED: "), "%s", out)
	e := lastAudit(t, f.st)
	failIf(t, e.Status != model.StatusDenied || !strings.HasPrefix(e.Message, "MASKED: writes and DDL"), "audit %+v", e)
}

func TestMaskedErrorMessageHidden(t *testing.T) {
	f, conn := newMaskFixture(t)
	out, isErr := runDirect(t, f, conn, "sql_query", "SELECT abs(-9223372036854775808) FROM users WHERE cpf <> ''", false)
	failIf(t, !isErr || !strings.Contains(out, "message is hidden"), "%s", out)
}

func TestConnectionWithoutMasksUnchanged(t *testing.T) {
	f, conn := newMaskFixture(t)
	conn.Masks = nil
	out, isErr := runDirect(t, f, conn, "sql_query", "SELECT cpf FROM users WHERE id = 1", false)
	failIf(t, isErr || !strings.Contains(out, "111.111.111-11") || strings.Contains(out, `"masked"`), "%s", out)
}

func TestDescribeMaskedColumn(t *testing.T) {
	f, conn := newMaskFixture(t)
	pool, err := f.srv.reg.SQL(conn)
	failIf(t, err != nil, "%v", err)
	for object, want := range map[string]map[string]bool{
		"users":   {"id": false, "name": false, "cpf": true},
		"v_users": {"id": false, "name": false, "doc": true},
	} {
		res, err := db.DescribeSQL(context.Background(), pool, conn.Type, "", object)
		failIf(t, err != nil, "%v", err)
		addMaskedColumn(context.Background(), pool, conn, object, res)
		last := len(res.Columns) - 1
		failIf(t, res.Columns[last].Name != "masked", "columns %v", res.Columns)
		for _, row := range res.Rows {
			name, _ := row[1].(string)
			if row[last] != want[name] {
				t.Errorf("%s.%s: masked=%v, want %v", object, name, row[last], want[name])
			}
		}
	}
	// Without masks describe_schema is unchanged.
	conn.Masks = nil
	res, _ := db.DescribeSQL(context.Background(), pool, conn.Type, "", "users")
	n := len(res.Columns)
	addMaskedColumn(context.Background(), pool, conn, "users", res)
	failIf(t, len(res.Columns) != n, "no masks: %v", res.Columns)
}

// Through the MCP tools, once the store keeps a connection's masks.
func TestMaskedThroughTools(t *testing.T) {
	f, conn := newMaskFixture(t)
	if err := f.st.CreateConnection(context.Background(), &conn); err != nil {
		t.Fatal(err)
	}
	conns, err := f.st.ListConnections(context.Background())
	failIf(t, err != nil || len(conns) != 1, "%v %v", conns, err)
	if len(conns[0].Masks) == 0 {
		t.Skip("the store does not keep masks yet (migration 4 comes with the core change)")
	}
	if err := f.srv.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	ct, sv := mcp.NewInMemoryTransports()
	if _, err := f.srv.srv.Connect(context.Background(), sv, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(context.Background(), ct, nil)
	failIf(t, err != nil, "%v", err)
	defer func() { _ = session.Close() }()
	out, isErr := callTool(t, session, "sql_query", map[string]any{"connection": "m", "sql": "SELECT * FROM users"})
	failIf(t, isErr || strings.Contains(out, "111.111") || !strings.Contains(out, `"masked":["cpf"]`), "%s", out)
	out, isErr = callTool(t, session, "describe_schema", map[string]any{"connection": "m", "object": "users"})
	failIf(t, isErr || !strings.Contains(out, `"masked"`), "%s", out)
}

// Regression: a value the query chooses must never get the token of a
// stored value, or a dictionary of guesses could be looked up.
func TestMaskedChosenValueNeverMatchesStoredToken(t *testing.T) {
	f, conn := newMaskFixture(t)
	stored := func(q string) string {
		out, isErr := runDirect(t, f, conn, "sql_query", q, false)
		failIf(t, isErr, "%s: %s", q, out)
		var res struct {
			Rows [][]any `json:"rows"`
		}
		failIf(t, json.Unmarshal([]byte(out), &res) != nil || len(res.Rows) == 0, "%s", out)
		s, _ := res.Rows[0][0].(string)
		return s
	}
	storedToken := stored("SELECT cpf FROM users WHERE id = 1")
	failIf(t, storedToken != stored("SELECT doc FROM v_users WHERE id = 1"), "a view keeps the column's token")
	for _, q := range []string{
		"SELECT '111.111.111-11' AS cpf FROM users WHERE id = 1",
		"SELECT cpf FROM (SELECT '111.111.111-11' AS cpf FROM users) WHERE 1",
		"SELECT '111.111.111-11' AS cpf FROM users UNION ALL SELECT cpf FROM users WHERE 0",
		"SELECT coalesce(NULL, '111.111.111-11') AS cpf FROM users WHERE id = 1",
		"SELECT cpf FROM users WHERE id = 1 UNION ALL SELECT '111.111.111-11'",
	} {
		got := stored(q)
		failIf(t, got != mask.DerivedValue, "%s: want %q, got %s", q, mask.DerivedValue, got)
		failIf(t, got == storedToken, "%s: a chosen value got the stored token %s", q, got)
	}
}
