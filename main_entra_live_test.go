package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/slipalison/comporta/internal/entramock"
)

// The whole chain on a real Comporta process (run, as main starts it): the
// admin API saves Entra ID connections, the MCP endpoint runs queries on
// them, and the tokens come from internal/entramock reached the way a
// deployment reaches a private cloud: AZURE_AUTHORITY_HOST, SSL_CERT_FILE
// and COMPORTA_ENTRA_DISABLE_INSTANCE_DISCOVERY. It needs the databases of
// docs/live-entra.sh and runs the parts whose variables are set.
func TestLiveEntraGateway(t *testing.T) {
	pg, my, rd := os.Getenv("COMPORTA_TEST_ENTRA_POSTGRES"), os.Getenv("COMPORTA_TEST_ENTRA_MARIADB"), os.Getenv("COMPORTA_TEST_ENTRA_REDIS")
	if my == "" {
		my = os.Getenv("COMPORTA_TEST_ENTRA_MYSQL")
	}
	if pg == "" && my == "" && rd == "" {
		t.Skip("COMPORTA_TEST_ENTRA_* not set (docs/live-entra.sh)")
	}
	user, oid := os.Getenv("COMPORTA_TEST_ENTRA_USER"), os.Getenv("COMPORTA_TEST_ENTRA_OBJECT_ID")
	g := startLiveGateway(t)

	if pg != "" {
		g.m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_TOKEN1") })
		g.create("shop_pg", "postgres", pg, user)
		out, isErr := g.call(g.session(), "sql_query", map[string]any{"connection": "shop_pg",
			"sql": "SELECT current_user AS who, customer FROM orders WHERE total > $1 ORDER BY id", "params": []any{5}})
		if isErr || !strings.Contains(out, `"`+user+`"`) || !strings.Contains(out, `"ana"`) {
			t.Fatalf("sql_query on PostgreSQL: %s", out)
		}
	}
	if my != "" {
		g.m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_MYSQL_TOKEN") })
		g.create("shop_my", "mysql", my, user)
		out, isErr := g.call(g.session(), "sql_query", map[string]any{"connection": "shop_my",
			"sql": "SELECT CURRENT_USER() AS who, customer FROM orders WHERE total > ? ORDER BY id", "params": []any{5}})
		if isErr || !strings.Contains(out, `"`+user+`@%"`) || !strings.Contains(out, `"ana"`) {
			t.Fatalf("sql_query on MySQL: %s", out)
		}
	}
	if rd != "" {
		g.m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_REDIS_TOKEN2") })
		g.create("cache", "redis", rd, oid)
		g.redisReadOnly()
	}

	// Entra refuses: the connection test shows the AADSTS line, not
	// azidentity's multi-line report.
	switch {
	case pg != "":
		g.refusedSecret("postgres", pg, user)
	case rd != "":
		g.refusedSecret("redis", rd, oid)
	default:
		g.refusedSecret("mysql", my, user)
	}
	g.auditedSavedSecret()
	g.allThroughTheMock()
}

const (
	liveTenant   = "contoso.onmicrosoft.com"
	liveClientID = "11111111-2222-3333-4444-555555555555"
	liveSecret   = "live~secret~value"
	liveMCPToken = "live-entra-0123456789"
)

// liveGateway is a Comporta process started by run, with its Entra ID
// tokens from a mock.
type liveGateway struct {
	t    *testing.T
	ctx  context.Context
	base string
	m    *entramock.Server
	http *http.Client
}

func startLiveGateway(t *testing.T) *liveGateway {
	m, err := entramock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.SetTenant(liveTenant)
	m.AllowSecret(liveClientID, liveSecret)

	// Trust the mock next to the databases' test CA. Go reads SSL_CERT_FILE
	// when it first verifies a certificate, which in this test binary is
	// after this point.
	roots := filepath.Join(t.TempDir(), "roots.pem")
	ca, _ := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err := os.WriteFile(roots, append(append(ca, '\n'), m.CertPEM()...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", roots)
	t.Setenv("AZURE_AUTHORITY_HOST", m.AuthorityHost())
	t.Setenv("COMPORTA_ENTRA_DISABLE_INSTANCE_DISCOVERY", "true")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	t.Setenv("COMPORTA_ADDR", addr)
	t.Setenv("COMPORTA_DATA_DIR", t.TempDir())
	t.Setenv("COMPORTA_ADMIN_PASSWORD", "x")
	t.Setenv("COMPORTA_MCP_TOKEN", liveMCPToken)
	t.Setenv("COMPORTA_SECRET_KEY", "frase de teste")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run returned %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("run did not stop")
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for healthcheck() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server did not become healthy")
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &liveGateway{t: t, ctx: ctx, base: "http://" + addr, m: m,
		http: &http.Client{Transport: bearer{liveMCPToken, http.DefaultTransport}, Timeout: 30 * time.Second}}
}

// api calls the admin API and returns the status, the JSON object and the
// raw body.
func (g *liveGateway) api(method, path string, body any) (int, map[string]any, string) {
	g.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(g.ctx, method, g.base+path, bytes.NewReader(b))
	req.SetBasicAuth("admin", "x")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(res.Body)
	var out map[string]any
	_ = json.Unmarshal(buf.Bytes(), &out)
	return res.StatusCode, out, buf.String()
}

func liveEntraBody(username string) map[string]any {
	return map[string]any{"tenant_id": liveTenant, "client_id": liveClientID, "credential": "secret", "secret": liveSecret, "username": username}
}

// create saves an Entra ID connection, tests it by id, and checks that the
// saved secret does not follow it to another host.
func (g *liveGateway) create(name, typ, dsn, username string) {
	t := g.t
	t.Helper()
	status, out, raw := g.api(http.MethodPost, "/api/connections", map[string]any{"name": name, "type": typ, "dsn": dsn,
		"enabled": true, "max_rows": 50, "timeout_sec": 20, "auth": "entra", "entra": liveEntraBody(username)})
	if status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("create %s: %d %s", name, status, raw)
	}
	if strings.Contains(raw, liveSecret) {
		t.Fatalf("the API must not return the client secret: %s", raw)
	}
	id, _ := out["id"].(float64)
	// The saved connection, tested by id: DSN and secret come from the store.
	if _, res, raw := g.api(http.MethodPost, "/api/test", map[string]any{"id": id, "type": typ}); res["ok"] != true {
		t.Fatalf("test %s by id: %s", name, raw)
	}
	// Pointed at another host, the saved secret stays behind.
	other := strings.Replace(dsn, "127.0.0.1", "localhost", 1)
	if _, res, raw := g.api(http.MethodPost, "/api/test", map[string]any{"id": id, "type": typ, "dsn": other}); res["code"] != "entra_secret_required" {
		t.Fatalf("test %s by id at another host: %s", name, raw)
	}
}

func (g *liveGateway) session() *mcp.ClientSession {
	g.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "live", Version: "1"}, nil)
	s, err := c.Connect(g.ctx, &mcp.StreamableClientTransport{Endpoint: g.base + "/mcp", HTTPClient: g.http, DisableStandaloneSSE: true}, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = s.Close() })
	return s
}

func (g *liveGateway) call(s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
	g.t.Helper()
	res, err := s.CallTool(g.ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		g.t.Fatalf("%s: %v", tool, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

// redisReadOnly reads through redis_query and has a write denied.
func (g *liveGateway) redisReadOnly() {
	t := g.t
	s := g.session()
	out, isErr := g.call(s, "redis_query", map[string]any{"connection": "cache", "command": "GET", "args": []any{"user:1"}})
	if isErr || !strings.Contains(out, `"value":"ana"`) {
		t.Fatalf("redis_query: %s", out)
	}
	out, isErr = g.call(s, "redis_query", map[string]any{"connection": "cache", "command": "SET", "args": []any{"user:1", "x"}})
	if !isErr || !strings.Contains(out, "DENIED") {
		t.Fatalf("a write through redis_query must be denied: %s", out)
	}
}

func (g *liveGateway) refusedSecret(typ, dsn, username string) {
	g.m.Fail(&entramock.ErrInvalidSecret)
	_, res, raw := g.api(http.MethodPost, "/api/test", map[string]any{"type": typ, "dsn": dsn, "auth": "entra", "entra": liveEntraBody(username)})
	g.m.Fail(nil)
	msg, _ := res["error"].(string)
	if res["ok"] != false || !strings.HasPrefix(msg, "Entra ID: could not get a token: AADSTS7000215: Invalid client secret provided.") ||
		strings.ContainsAny(msg, "\r\n") || strings.Contains(msg, "Trace ID") || strings.Contains(msg, liveSecret) {
		g.t.Fatalf("test with a refused secret: %s", raw)
	}
}

// auditedSavedSecret: the tests by id signed in with the saved secret, and
// the audit log says so without it.
func (g *liveGateway) auditedSavedSecret() {
	if _, _, raw := g.api(http.MethodGet, "/api/audit?operation=connection.test_saved_entra_secret", nil); !strings.Contains(raw, "saved Entra ID secret") || strings.Contains(raw, liveSecret) {
		g.t.Fatalf("audit of the tests with the saved secret: %s", raw)
	}
}

// allThroughTheMock: every token came from the mock, and instance
// discovery was off.
func (g *liveGateway) allThroughTheMock() {
	var tokens int
	for _, r := range g.m.Requests() {
		if strings.Contains(r.Path, "/discovery/instance") {
			g.t.Fatalf("instance discovery must be off: %+v", r)
		}
		if r.GrantType == "client_credentials" && r.Status == http.StatusOK {
			tokens++
		}
	}
	if tokens == 0 {
		g.t.Fatal("no token was issued by the mock")
	}
}

// bearer adds the MCP token to every request.
type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}
