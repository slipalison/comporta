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
	const (
		tenant   = "contoso.onmicrosoft.com"
		clientID = "11111111-2222-3333-4444-555555555555"
		secret   = "live~secret~value"
	)
	m, err := entramock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.SetTenant(tenant)
	m.AllowSecret(clientID, secret)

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
	const mcpToken = "live-entra-0123456789"
	t.Setenv("COMPORTA_ADDR", addr)
	t.Setenv("COMPORTA_DATA_DIR", t.TempDir())
	t.Setenv("COMPORTA_ADMIN_PASSWORD", "x")
	t.Setenv("COMPORTA_MCP_TOKEN", mcpToken)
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
	base := "http://" + addr
	deadline := time.Now().Add(10 * time.Second)
	for healthcheck() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("server did not become healthy")
		}
		time.Sleep(50 * time.Millisecond)
	}

	api := func(method, path string, body any) (int, map[string]any, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(b))
		req.SetBasicAuth("admin", "x")
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(res.Body)
		var out map[string]any
		_ = json.Unmarshal(buf.Bytes(), &out)
		return res.StatusCode, out, buf.String()
	}
	entra := func(username string) map[string]any {
		return map[string]any{"tenant_id": tenant, "client_id": clientID, "credential": "secret", "secret": secret, "username": username}
	}
	create := func(name, typ, dsn, username string) float64 {
		t.Helper()
		status, out, raw := api(http.MethodPost, "/api/connections", map[string]any{"name": name, "type": typ, "dsn": dsn,
			"enabled": true, "max_rows": 50, "timeout_sec": 20, "auth": "entra", "entra": entra(username)})
		if status != http.StatusCreated && status != http.StatusOK {
			t.Fatalf("create %s: %d %s", name, status, raw)
		}
		if strings.Contains(raw, secret) {
			t.Fatalf("the API must not return the client secret: %s", raw)
		}
		id, _ := out["id"].(float64)
		// The saved connection, tested by id: DSN and secret come from the store.
		if _, res, raw := api(http.MethodPost, "/api/test", map[string]any{"id": id, "type": typ}); res["ok"] != true {
			t.Fatalf("test %s by id: %s", name, raw)
		}
		// Pointed at another host, the saved secret stays behind.
		other := strings.Replace(dsn, "127.0.0.1", "localhost", 1)
		if _, res, raw := api(http.MethodPost, "/api/test", map[string]any{"id": id, "type": typ, "dsn": other}); res["code"] != "entra_secret_required" {
			t.Fatalf("test %s by id at another host: %s", name, raw)
		}
		return id
	}

	httpClient := &http.Client{Transport: bearer{mcpToken, http.DefaultTransport}, Timeout: 30 * time.Second}
	session := func() *mcp.ClientSession {
		t.Helper()
		c := mcp.NewClient(&mcp.Implementation{Name: "live", Version: "1"}, nil)
		s, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: base + "/mcp", HTTPClient: httpClient, DisableStandaloneSSE: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	call := func(s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		var b strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				b.WriteString(tc.Text)
			}
		}
		return b.String(), res.IsError
	}

	if pg != "" {
		m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_TOKEN1") })
		create("shop_pg", "postgres", pg, user)
		out, isErr := call(session(), "sql_query", map[string]any{"connection": "shop_pg",
			"sql": "SELECT current_user AS who, customer FROM orders WHERE total > $1 ORDER BY id", "params": []any{5}})
		if isErr || !strings.Contains(out, `"`+user+`"`) || !strings.Contains(out, `"ana"`) {
			t.Fatalf("sql_query on PostgreSQL: %s", out)
		}
	}
	if my != "" {
		m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_MYSQL_TOKEN") })
		create("shop_my", "mysql", my, user)
		out, isErr := call(session(), "sql_query", map[string]any{"connection": "shop_my",
			"sql": "SELECT CURRENT_USER() AS who, customer FROM orders WHERE total > ? ORDER BY id", "params": []any{5}})
		if isErr || !strings.Contains(out, `"`+user+`@%"`) || !strings.Contains(out, `"ana"`) {
			t.Fatalf("sql_query on MySQL: %s", out)
		}
	}
	if rd != "" {
		m.SetTokenFunc(func(string, int) string { return os.Getenv("COMPORTA_TEST_ENTRA_REDIS_TOKEN2") })
		create("cache", "redis", rd, oid)
		s := session()
		out, isErr := call(s, "redis_query", map[string]any{"connection": "cache", "command": "GET", "args": []any{"user:1"}})
		if isErr || !strings.Contains(out, `"value":"ana"`) {
			t.Fatalf("redis_query: %s", out)
		}
		out, isErr = call(s, "redis_query", map[string]any{"connection": "cache", "command": "SET", "args": []any{"user:1", "x"}})
		if !isErr || !strings.Contains(out, "DENIED") {
			t.Fatalf("a write through redis_query must be denied: %s", out)
		}
	}

	// Entra refuses: the connection test shows the AADSTS line, not
	// azidentity's multi-line report.
	dsn, typ, username := pg, "postgres", user
	if dsn == "" {
		dsn, typ, username = rd, "redis", oid
		if dsn == "" {
			dsn, typ = my, "mysql"
		}
	}
	m.Fail(&entramock.ErrInvalidSecret)
	_, res, raw := api(http.MethodPost, "/api/test", map[string]any{"type": typ, "dsn": dsn, "auth": "entra", "entra": entra(username)})
	m.Fail(nil)
	msg, _ := res["error"].(string)
	if res["ok"] != false || !strings.HasPrefix(msg, "Entra ID: could not get a token: AADSTS7000215: Invalid client secret provided.") ||
		strings.ContainsAny(msg, "\r\n") || strings.Contains(msg, "Trace ID") || strings.Contains(msg, secret) {
		t.Fatalf("test with a refused secret: %s", raw)
	}

	// The tests by id signed in with the saved secret: audited, without it.
	if _, _, raw := api(http.MethodGet, "/api/audit?operation=connection.test_saved_entra_secret", nil); !strings.Contains(raw, "saved Entra ID secret") || strings.Contains(raw, secret) {
		t.Fatalf("audit of the tests with the saved secret: %s", raw)
	}

	// Everything went to the mock, and instance discovery was off.
	var tokens int
	for _, r := range m.Requests() {
		if strings.Contains(r.Path, "/discovery/instance") {
			t.Fatalf("instance discovery must be off: %+v", r)
		}
		if r.GrantType == "client_credentials" && r.Status == http.StatusOK {
			tokens++
		}
	}
	if tokens == 0 {
		t.Fatal("no token was issued by the mock")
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
