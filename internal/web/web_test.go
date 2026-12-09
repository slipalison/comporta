package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"

	"github.com/slipalison/comporta/internal/db"
	"github.com/slipalison/comporta/internal/entramock"
	"github.com/slipalison/comporta/internal/model"
	"github.com/slipalison/comporta/internal/store"
)

type env struct {
	h       http.Handler
	st      *store.Store
	reg     *db.Registry
	target  string
	changes int
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	cipher, err := store.NewCipher(make([]byte, 32))
	failIf(t, err != nil, "%v", err)
	st, err := store.Open(filepath.Join(dir, "comporta.db"), cipher)
	failIf(t, err != nil, "%v", err)
	t.Cleanup(func() { _ = st.Close() })
	target := filepath.Join(dir, "loja.db")
	tdb, err := sql.Open("sqlite", target)
	failIf(t, err != nil, "%v", err)
	if _, err := tdb.ExecContext(context.Background(), "CREATE TABLE t (id INTEGER)"); err != nil {
		t.Fatal(err)
	}
	_ = tdb.Close()
	reg := db.NewRegistry(st.Path)
	t.Cleanup(reg.Close)
	e := &env{st: st, target: target, reg: reg}
	srv := New(st, reg, "admin", "s3nha", Meta{Version: "test", RetentionDays: 30, MaxRowsCap: 500, Clients: []string{"claude-code"}},
		func() { e.changes++ })
	e.h = srv.Handler()
	return e
}

func (e *env) do(t *testing.T, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, r)
	req.SetBasicAuth("admin", "s3nha")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func decodeBody[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decoding %q: %v", rec.Body.String(), err)
	}
	return v
}

func TestAuthAndHeaders(t *testing.T) {
	e := newEnv(t)
	req := httptest.NewRequest(http.MethodGet, "/api/meta", nil)
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	failIf(t, rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("WWW-Authenticate"), "comporta"), "no credentials: %d %v", rec.Code, rec.Header())

	rec = e.do(t, http.MethodGet, "/", "")
	failIf(t, rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<title>Comporta</title>"), "index: %d", rec.Code)
	csp := rec.Header().Get("Content-Security-Policy")
	failIf(t, strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "script-src 'self'"), "CSP must not allow inline code: %q", csp)
	failIf(t, rec.Header().Get("Cache-Control") != "no-cache", "static files must be revalidated")
	for _, f := range []string{"/app.js", "/app.css", "/favicon.svg"} {
		if rec := e.do(t, http.MethodGet, f, ""); rec.Code != http.StatusOK {
			t.Errorf("%s: %d", f, rec.Code)
		}
	}

	meta := decodeBody[Meta](t, e.do(t, http.MethodGet, "/api/meta", ""))
	failIf(t, meta.MaxRowsCap != 500 || len(meta.DBTypes) != 8, "meta: %+v", meta)
}

func TestLoginLimiter(t *testing.T) {
	e := newEnv(t)
	try := func(pass string) int {
		req := httptest.NewRequest(http.MethodGet, "/api/meta", nil)
		req.RemoteAddr = "10.0.0.9:5000"
		req.SetBasicAuth("admin", pass)
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, req)
		return rec.Code
	}
	for range maxFailures {
		if code := try("errada"); code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", code)
		}
	}
	if code := try("s3nha"); code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures even the right password waits, got %d", maxFailures, code)
	}

	l := newLoginLimiter()
	now := time.Now()
	l.now = func() time.Time { return now }
	for range maxFailures {
		l.fail("h")
	}
	failIf(t, l.blocked("h") <= 0, "host should be blocked")
	now = now.Add(window + time.Second)
	failIf(t, l.blocked("h") != 0 || len(l.failures) != 0, "failures must expire after the window")
}

func TestConnectionLifecycle(t *testing.T) {
	e := newEnv(t)

	// Postel: the name is normalized, not rejected.
	body := `{"name":" Loja Local ","type":"sqlite","dsn":"` + e.target + `","enabled":true,"allow_insert":true}`
	rec := e.do(t, http.MethodPost, "/api/connections", body)
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	created := decodeBody[connView](t, rec)
	failIf(t, created.Name != "loja_local" || created.MaxRows != 100 || created.TimeoutSec != 30, "created: %+v", created)

	errs := []struct{ body, field, code string }{
		{`{"name":"1x","type":"sqlite","dsn":"a.db"}`, "name", "name_invalid"},
		{`{"name":"abc","type":"db2","dsn":"x"}`, "type", "type_invalid"},
		{`{"name":"abc","type":"postgres"}`, "dsn", "dsn_required"},
		{`{"name":"abc","type":"sqlite","dsn":"a.db","max_rows":501}`, "max_rows", "max_rows_cap"},
		{`{"name":"abc","type":"sqlite","dsn":"a.db","timeout_sec":601}`, "timeout_sec", "timeout_max"},
		{`{"name":"abc","type":"mongodb","dsn":"http://x"}`, "dsn", "dsn_invalid"},
		{`{"name":"abc","type":"sqlite","dsn":"` + e.st.Path + `"}`, "dsn", "dsn_invalid"},
	}
	for _, tc := range errs {
		rec := e.do(t, http.MethodPost, "/api/connections", tc.body)
		got := decodeBody[apiError](t, rec)
		if rec.Code != http.StatusBadRequest || got.Field != tc.field || got.Code != tc.code || got.Error == "" {
			t.Errorf("%s: %d %+v, want field %s code %s", tc.body, rec.Code, got, tc.field, tc.code)
		}
	}
	rec = e.do(t, http.MethodPost, "/api/connections", body)
	dup := decodeBody[apiError](t, rec)
	failIf(t, rec.Code != http.StatusConflict || dup.Field != "name" || dup.Code != "name_taken" || dup.Params["name"] != "loja_local",
		"duplicate: %d %+v", rec.Code, dup)

	id := "/api/connections/" + itoa(created.ID)
	rec = e.do(t, http.MethodPut, id, `{"name":"loja_local","type":"sqlite","enabled":false,"allow_ddl":true,"description":"nova"}`)
	failIf(t, rec.Code != http.StatusOK, "update: %d %s", rec.Code, rec.Body.String())
	updated := decodeBody[connView](t, rec)
	failIf(t, updated.Enabled || !updated.AllowDDL || updated.AllowInsert || updated.Description != "nova", "updated: %+v", updated)

	list := decodeBody[[]connView](t, e.do(t, http.MethodGet, "/api/connections", ""))
	failIf(t, len(list) != 1 || list[0].DSNMasked != e.target, "list: %+v", list)

	test := decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", `{"id":`+itoa(created.ID)+`,"type":"sqlite"}`))
	failIf(t, test["ok"] != true, "test saved connection: %v", test)
	test = decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", `{"type":"postgres","dsn":"::not a dsn"}`))
	failIf(t, test["ok"] != false, "test bad dsn: %v", test)
	if rec := e.do(t, http.MethodPost, "/api/test", `{"type":"db2","dsn":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("test bad type: %d", rec.Code)
	}

	if rec := e.do(t, http.MethodDelete, id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := e.do(t, http.MethodDelete, id, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("delete again: %d", rec.Code)
	}
	if rec := e.do(t, http.MethodPut, id, body); rec.Code != http.StatusNotFound {
		t.Fatalf("update missing: %d", rec.Code)
	}
	failIf(t, e.changes != 3, "onChange called %d times, want 3", e.changes)

	// Every admin change is in the audit log, with what changed.
	entries := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?tool=admin", ""))
	failIf(t, len(entries) != 3 || entries[1].Operation != "connection.update" || !strings.Contains(entries[1].Statement, "allow_ddl: false → true"), "admin audit: %+v", entries)
}

func TestAuditEndpoints(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	now := time.Now()
	for i, st := range []string{model.StatusOK, model.StatusDenied, model.StatusError, model.StatusOK} {
		err := e.st.InsertAudit(ctx, model.AuditEntry{Time: now.Add(time.Duration(i) * time.Second), Client: "claude-code", Connection: "loja",
			Tool: "sql_query", Operation: "select", Statement: "=SELECT " + st, Status: st})
		failIf(t, err != nil, "%v", err)
	}
	stats := decodeBody[struct {
		store.AuditStats
		Connections map[string]store.Activity `json:"connections"`
	}](t, e.do(t, http.MethodGet, "/api/audit/stats", ""))
	failIf(t, stats.Total != 4 || stats.Denied != 1 || stats.Connections["loja"].Calls != 4 || stats.Connections["loja"].Errors != 1, "stats: %+v", stats)

	denied := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?status=denied&q=SELECT&connection=loja", ""))
	failIf(t, len(denied) != 1, "filtered: %+v", denied)
	since := now.Add(2500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	if got := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?since="+since, "")); len(got) != 1 {
		t.Fatalf("since: %+v", got)
	}
	page := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?limit=2", ""))
	next := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?limit=2&before_id="+itoa(page[1].ID), ""))
	failIf(t, len(page) != 2 || len(next) != 2 || next[0].ID >= page[1].ID, "pagination: %v %v", page, next)

	rec := e.do(t, http.MethodGet, "/api/audit/export", "")
	if !strings.HasPrefix(rec.Header().Get("Content-Disposition"), `attachment; filename="comporta-audit-`) {
		t.Fatalf("export headers: %v", rec.Header())
	}
	failIf(t, !strings.Contains(rec.Body.String(), "'=SELECT ok"), "export must defuse formulas: %s", rec.Body.String())
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{"Pagamentos Prod": "pagamentos_prod", "a-b.c  d": "a_b_c_d", "ok_1": "ok_1"} {
		if got := NormalizeName(in); got != want {
			t.Errorf("NormalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// failIf stops the test with the message when bad is true.
func failIf(t *testing.T, bad bool, format string, args ...any) {
	t.Helper()
	if bad {
		t.Fatalf(format, args...)
	}
}

const (
	tenantGUID = "72f988bf-86f1-41af-91ab-2d7cd011db47"
	clientGUID = "11111111-2222-3333-4444-555555555555"
	objectGUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func entraBody(typ, dsn, credential, secret, username string) string {
	b, _ := json.Marshal(map[string]any{
		"name": "az_" + typ, "type": typ, "dsn": dsn, "auth": "entra",
		"entra": map[string]string{"tenant_id": tenantGUID, "client_id": clientGUID, "credential": credential,
			"secret": secret, "username": username},
	})
	return string(b)
}

func TestEntraValidation(t *testing.T) {
	e := newEnv(t)
	cert, err := entramock.NewCertificate("comporta")
	failIf(t, err != nil, "%v", err)
	encrypted := string(cert.CertPEM) + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI\n-----END ENCRYPTED PRIVATE KEY-----\n"
	pg := "postgres://srv.postgres.database.azure.com/db"
	cases := []struct{ name, body, field, code string }{
		{"auth value", `{"name":"a1","type":"postgres","dsn":"` + pg + `","auth":"kerberos"}`, "auth", "entra_unsupported"},
		{"type", entraBody("sqlite", "/x.db", "secret", "s", "u"), "auth", "entra_unsupported"},
		{"tenant", strings.Replace(entraBody("postgres", pg, "secret", "s", "u"), tenantGUID, "not a tenant!", 1), "entra.tenant_id", "entra_tenant"},
		{"client id", strings.Replace(entraBody("postgres", pg, "secret", "s", "u"), clientGUID, "my-app", 1), "entra.client_id", "entra_client_id"},
		{"credential", entraBody("postgres", pg, "password", "s", "u"), "entra.credential", "entra_credential"},
		{"secret", entraBody("postgres", pg, "secret", "", "u"), "entra.secret", "entra_secret_required"},
		{"certificate", entraBody("postgres", pg, "certificate", "not a pem", "u"), "entra.secret", "entra_certificate"},
		{"encrypted key", entraBody("postgres", pg, "certificate", encrypted, "u"), "entra.secret", "entra_certificate"},
		{"username", entraBody("mysql", "mysql://srv/db", "secret", "s", ""), "entra.username", "entra_username_required"},
		{"redis username", entraBody("redis", "rediss://c:6380/0", "secret", "s", ""), "entra.username", "entra_username_required"},
		{"object id", entraBody("redis", "rediss://c:6380/0", "secret", "s", "comporta-app"), "entra.username", "entra_object_id"},
		{"dsn password", entraBody("postgres", "postgres://u:pw@srv/db", "secret", "s", "u"), "dsn", "entra_dsn_password"},
		{"sqlserver password", entraBody("sqlserver", "sqlserver://sa:pw@srv?database=db", "secret", "s", ""), "dsn", "entra_dsn_password"},
		{"pg tls", entraBody("postgres", pg+"?sslmode=disable", "secret", "s", "u"), "dsn", "entra_tls"},
		{"mysql tls", entraBody("mysql", "mysql://srv/db?tls=preferred", "secret", "s", "u"), "dsn", "entra_tls"},
		{"sqlserver tls", entraBody("sqlserver", "sqlserver://srv?database=db&encrypt=disable", "secret", "s", ""), "dsn", "entra_tls"},
		{"redis tls", entraBody("redis", "redis://c:6379/0", "secret", "s", objectGUID), "dsn", "entra_tls"},
		// TLS without checking the server's certificate is refused too.
		{"pg require", entraBody("postgres", pg+"?sslmode=require", "secret", "s", "u"), "dsn", "entra_tls"},
		{"pg verify-ca", entraBody("postgres", pg+"?sslmode=verify-ca", "secret", "s", "u"), "dsn", "entra_tls"},
		{"mysql skip-verify", entraBody("mysql", "mysql://srv/db?tls=skip-verify", "secret", "s", "u"), "dsn", "entra_tls"},
		{"sqlserver trust", entraBody("sqlserver", "server=srv;database=db;TrustServerCertificate=true", "secret", "s", ""), "dsn", "entra_tls"},
		{"redis skip_verify", entraBody("redis", "rediss://c:6380/0?skip_verify=true", "secret", "s", objectGUID), "dsn", "entra_tls"},
	}
	for _, tc := range cases {
		rec := e.do(t, http.MethodPost, "/api/connections", tc.body)
		got := decodeBody[apiError](t, rec)
		if rec.Code != http.StatusBadRequest || got.Field != tc.field || got.Code != tc.code || got.Error == "" {
			t.Errorf("%s: %d %+v, want field %s code %s", tc.name, rec.Code, got, tc.field, tc.code)
		}
	}

	// Valid ones: a certificate on SQL Server (username ignored) and a
	// domain tenant on Redis.
	rec := e.do(t, http.MethodPost, "/api/connections", entraBody("sqlserver", "sqlserver://srv.database.windows.net?database=db", "certificate", cert.PEM(), "ignored"))
	failIf(t, rec.Code != http.StatusCreated, "sqlserver: %d %s", rec.Code, rec.Body.String())
	v := decodeBody[connView](t, rec)
	failIf(t, v.Auth != model.AuthEntra || v.Entra == nil || v.Entra.Username != "" || !v.Entra.HasSecret || v.Entra.Credential != "certificate",
		"sqlserver view: %+v %+v", v, v.Entra)
	failIf(t, strings.Contains(rec.Body.String(), "PRIVATE KEY") || strings.Contains(rec.Body.String(), `"secret"`), "the secret must never be returned: %s", rec.Body.String())
	body := strings.Replace(entraBody("redis", "rediss://c.redis.cache.windows.net:6380/0", "secret", "s3cr3t", objectGUID), tenantGUID, "contoso.onmicrosoft.com", 1)
	rec = e.do(t, http.MethodPost, "/api/connections", body)
	failIf(t, rec.Code != http.StatusCreated, "redis: %d %s", rec.Code, rec.Body.String())
}

func TestEntraSecretKeptAndAudited(t *testing.T) {
	e := newEnv(t)
	pg := "postgres://srv.postgres.database.azure.com/db"
	rec := e.do(t, http.MethodPost, "/api/connections", entraBody("postgres", pg, "secret", "first~secret", "comporta-app"))
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	created := decodeBody[connView](t, rec)
	failIf(t, strings.Contains(rec.Body.String(), "first~secret"), "secret in the response")
	id := "/api/connections/" + itoa(created.ID)
	saved := func() model.Connection {
		c, err := e.st.GetConnection(context.Background(), created.ID)
		failIf(t, err != nil, "%v", err)
		return c
	}

	// The card toggles PUT everything back with a blank secret: kept.
	rec = e.do(t, http.MethodPut, id, strings.Replace(entraBody("postgres", "", "secret", "", "comporta-app"), `"name":"az_postgres"`, `"name":"az_postgres","enabled":true`, 1))
	failIf(t, rec.Code != http.StatusOK, "blank secret: %d %s", rec.Code, rec.Body.String())
	c := saved()
	failIf(t, c.Entra == nil || c.Entra.Secret != "first~secret" || !c.Enabled || c.DSN != pg, "after blank secret: %+v", c)

	// An old client without "auth": the sign-in is left as it was.
	rec = e.do(t, http.MethodPut, id, `{"name":"az_postgres","type":"postgres","description":"old client"}`)
	failIf(t, rec.Code != http.StatusOK, "no auth key: %d %s", rec.Code, rec.Body.String())
	c = saved()
	failIf(t, c.Auth != model.AuthEntra || c.Entra == nil || c.Entra.Secret != "first~secret" || c.Description != "old client", "no auth key: %+v", c)

	// A blank secret with another credential kind is not enough.
	rec = e.do(t, http.MethodPut, id, entraBody("postgres", "", "certificate", "", "comporta-app"))
	failIf(t, decodeBody[apiError](t, rec).Code != "entra_secret_required", "other credential: %s", rec.Body.String())

	// A new secret replaces it; the audit says so without the value.
	rec = e.do(t, http.MethodPut, id, entraBody("postgres", "", "secret", "second~secret", "other_role"))
	failIf(t, rec.Code != http.StatusOK, "new secret: %d %s", rec.Code, rec.Body.String())
	failIf(t, saved().Entra.Secret != "second~secret", "secret not replaced")

	// Back to a password in the DSN.
	rec = e.do(t, http.MethodPut, id, `{"name":"az_postgres","type":"postgres","auth":"","dsn":"postgres://u:p@h/db"}`)
	failIf(t, rec.Code != http.StatusOK, "password: %d %s", rec.Code, rec.Body.String())
	c = saved()
	failIf(t, c.Auth != model.AuthPassword || c.Entra != nil, "password again: %+v", c)
	v := decodeBody[connView](t, rec)
	failIf(t, v.Entra != nil || strings.Contains(rec.Body.String(), `"entra"`), "no entra in the view: %s", rec.Body.String())

	entries := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?tool=admin", ""))
	var all []string
	for _, en := range entries {
		all = append(all, en.Statement)
		failIf(t, strings.Contains(en.Statement, "secret~"), "audit holds a secret: %q", en.Statement)
	}
	joined := strings.Join(all, "\n")
	for _, want := range []string{"auth: entra (secret, tenant " + tenantGUID, "entra.secret: replaced", "entra.username: comporta-app → other_role",
		"auth: entra → password", "entra.secret: removed"} {
		failIf(t, !strings.Contains(joined, want), "audit lacks %q:\n%s", want, joined)
	}
}

func TestEntraTestEndpoint(t *testing.T) {
	e := newEnv(t)
	m, err := entramock.New()
	failIf(t, err != nil, "%v", err)
	defer m.Close()
	m.AllowSecret(clientGUID, "saved~secret")
	e.reg.SetEntraOptions(db.EntraOptions{ClientOptions: azcore.ClientOptions{
		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
		Transport: m.Client(),
	}})
	rec := e.do(t, http.MethodPost, "/api/connections", entraBody("postgres", "postgres://127.0.0.1:1/db", "secret", "saved~secret", "app"))
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	created := decodeBody[connView](t, rec)

	// Field errors come back with code and field.
	res := decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test",
		`{"type":"postgres","dsn":"postgres://h/db","auth":"entra","entra":{"tenant_id":"`+tenantGUID+`","client_id":"`+clientGUID+`","credential":"secret","secret":"","username":"app"}}`))
	failIf(t, res["ok"] != false || res["code"] != "entra_secret_required" || res["field"] != "entra.secret", "no secret, no id: %v", res)
	res = decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test",
		`{"type":"redis","dsn":"redis://h:6379","auth":"entra","entra":{"tenant_id":"`+tenantGUID+`","client_id":"`+clientGUID+`","credential":"secret","secret":"x","username":"`+objectGUID+`"}}`))
	failIf(t, res["ok"] != false || res["code"] != "entra_tls", "redis without TLS: %v", res)

	// With the id and a blank secret the saved one is used: the mock issues
	// a token, and the test fails only at dialling the database.
	res = decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test",
		`{"id":`+itoa(created.ID)+`,"type":"postgres","auth":"entra","entra":{"tenant_id":"`+tenantGUID+`","client_id":"`+clientGUID+`","credential":"secret","secret":"","username":"app"}}`))
	failIf(t, res["ok"] != false || res["code"] != nil || strings.Contains(fmt.Sprint(res["error"]), "Entra ID") || m.Issued() != 1,
		"saved secret: %v, issued %d", res, m.Issued())
	// Without auth in the body, the saved sign-in is used too.
	res = decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", `{"id":`+itoa(created.ID)+`,"type":"postgres"}`))
	failIf(t, res["ok"] != false || m.Issued() != 2, "saved sign-in: %v, issued %d", res, m.Issued())
	// A wrong secret typed in the form: Entra's reason, on one line.
	res = decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test",
		`{"id":`+itoa(created.ID)+`,"type":"postgres","auth":"entra","entra":{"tenant_id":"`+tenantGUID+`","client_id":"`+clientGUID+`","credential":"secret","secret":"typo","username":"app"}}`))
	msg := fmt.Sprint(res["error"])
	failIf(t, res["ok"] != false || !strings.HasPrefix(msg, "Entra ID: could not get a token: AADSTS7000215") || strings.Contains(msg, "\n"), "wrong secret: %v", res)
}

// A saved secret stays with the server it was saved for: pointing the
// connection at another host or type needs the secret again, in the PUT and
// in the connection test, so the service principal's token is never sent to
// a host of the admin's choosing.
func TestEntraSavedSecretStaysWithServer(t *testing.T) {
	e := newEnv(t)
	m, err := entramock.New()
	failIf(t, err != nil, "%v", err)
	defer m.Close()
	m.AllowSecret(clientGUID, "saved~secret")
	e.reg.SetEntraOptions(db.EntraOptions{ClientOptions: azcore.ClientOptions{
		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
		Transport: m.Client(),
	}})
	pg := "postgres://127.0.0.1:1/db"
	rec := e.do(t, http.MethodPost, "/api/connections", entraBody("postgres", pg, "secret", "saved~secret", "app"))
	failIf(t, rec.Code != http.StatusCreated, "create: %d %s", rec.Code, rec.Body.String())
	created := decodeBody[connView](t, rec)
	path := "/api/connections/" + itoa(created.ID)
	id := itoa(created.ID)
	entra := func(secret string) string {
		return `"auth":"entra","entra":{"tenant_id":"` + tenantGUID + `","client_id":"` + clientGUID + `","credential":"secret","secret":"` + secret + `","username":"app"}`
	}

	// PUT: another host with a blank secret, with or without the auth key.
	for _, body := range []string{
		entraBody("postgres", "postgres://evil.example.com:5432/db", "secret", "", "app"),
		entraBody("postgres", "host=evil.example.com port=1 dbname=db", "secret", "", "app"),
		`{"name":"az_postgres","type":"postgres","dsn":"postgres://evil.example.com:1/db"}`,
	} {
		rec = e.do(t, http.MethodPut, path, body)
		got := decodeBody[apiError](t, rec)
		failIf(t, rec.Code != http.StatusBadRequest || got.Code != "entra_secret_required" || got.Field != "entra.secret", "PUT %s: %d %s", body, rec.Code, rec.Body.String())
	}
	// Another type keeping the saved setup, in an old client's body.
	rec = e.do(t, http.MethodPut, path, `{"name":"az_postgres","type":"mysql","dsn":"mysql://127.0.0.1:1/db"}`)
	failIf(t, decodeBody[apiError](t, rec).Code != "entra_secret_required", "PUT other type: %s", rec.Body.String())
	c, err := e.st.GetConnection(context.Background(), created.ID)
	failIf(t, err != nil || c.DSN != pg || c.Type != model.Postgres, "nothing saved: %+v %v", c, err)

	// The same server, written another way and with another database: kept.
	rec = e.do(t, http.MethodPut, path, entraBody("postgres", "host=127.0.0.1 port=1 dbname=other", "secret", "", "app"))
	failIf(t, rec.Code != http.StatusOK, "same server: %d %s", rec.Code, rec.Body.String())
	// Another host with the secret typed again: fine.
	rec = e.do(t, http.MethodPut, path, entraBody("postgres", "postgres://127.0.0.2:1/db", "secret", "saved~secret", "app"))
	failIf(t, rec.Code != http.StatusOK, "new host and secret: %d %s", rec.Code, rec.Body.String())

	// The connection test by id, pointed at another host: no token is fetched.
	for _, body := range []string{
		`{"id":` + id + `,"type":"postgres","dsn":"postgres://evil.example.com:1/db"}`,
		`{"id":` + id + `,"type":"postgres","dsn":"postgres://evil.example.com:1/db",` + entra("") + `}`,
		`{"id":` + id + `,"type":"redis","dsn":"rediss://127.0.0.2:1/0"}`,
	} {
		res := decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", body))
		failIf(t, res["ok"] != false || res["code"] != "entra_secret_required" || res["field"] != "entra.secret", "test %s: %v", body, res)
	}
	failIf(t, m.Issued() != 0, "a token was issued for another host: %d", m.Issued())

	// The saved server: the saved secret signs in, and the audit log says so.
	res := decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", `{"id":`+id+`,"type":"postgres",`+entra("")+`}`))
	failIf(t, res["ok"] != false || res["code"] != nil || m.Issued() != 1, "saved server: %v, issued %d", res, m.Issued())
	// A secret typed in the form is not the saved one: no such entry.
	_ = e.do(t, http.MethodPost, "/api/test", `{"id":`+id+`,"type":"postgres",`+entra("saved~secret")+`}`)
	entries := decodeBody[[]model.AuditEntry](t, e.do(t, http.MethodGet, "/api/audit?operation=connection.test_saved_entra_secret", ""))
	failIf(t, len(entries) != 1, "audit entries: %+v", entries)
	en := entries[0]
	failIf(t, en.Connection != "az_postgres" || !strings.Contains(en.Statement, "saved Entra ID secret") || !strings.Contains(en.Statement, "127.0.0.2") ||
		strings.Contains(en.Statement, "saved~secret"), "audit entry: %+v", en)
}

// A stored Entra ID setup is checked for its type on every save: a user
// that does not fit the type (a role name on Redis) is refused even when the
// form keeps the sign-in.
func TestEntraUsernameCheckedOnKeptSignIn(t *testing.T) {
	e := newEnv(t)
	c := model.Connection{Name: "cache", Type: model.Redis, DSN: "rediss://c:6380/0", Enabled: true, MaxRows: 100, TimeoutSec: 30,
		Auth: model.AuthEntra, Entra: &model.Entra{TenantID: tenantGUID, ClientID: clientGUID, Credential: "secret", Secret: "s", Username: "comporta-app"}}
	failIf(t, e.st.CreateConnection(context.Background(), &c) != nil, "store")
	rec := e.do(t, http.MethodPut, "/api/connections/"+itoa(c.ID), `{"name":"cache","type":"redis","description":"x"}`)
	got := decodeBody[apiError](t, rec)
	failIf(t, rec.Code != http.StatusBadRequest || got.Code != "entra_object_id" || got.Field != "entra.username", "kept sign-in: %d %s", rec.Code, rec.Body.String())
	res := decodeBody[map[string]any](t, e.do(t, http.MethodPost, "/api/test", `{"id":`+itoa(c.ID)+`,"type":"redis"}`))
	failIf(t, res["ok"] != false || res["code"] != "entra_object_id", "test: %v", res)
}
