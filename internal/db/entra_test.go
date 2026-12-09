package db

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/alicebob/miniredis/v2"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/auth"

	"github.com/slipalison/comporta/internal/entramock"
	"github.com/slipalison/comporta/internal/model"
)

const (
	testTenant   = "contoso.onmicrosoft.com"
	testClientID = "11111111-2222-3333-4444-555555555555"
	testSecret   = "s3cr3t~value"
	testObjectID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func newMock(t *testing.T) *entramock.Server {
	t.Helper()
	m, err := entramock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.SetTenant(testTenant)
	m.AllowSecret(testClientID, testSecret)
	return m
}

func mockOptions(m *entramock.Server) EntraOptions {
	return EntraOptions{ClientOptions: azcore.ClientOptions{
		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
		Transport: m.Client(),
	}}
}

func mockRegistry(t *testing.T, m *entramock.Server) *Registry {
	t.Helper()
	r := NewRegistry("")
	r.SetEntraOptions(mockOptions(m))
	t.Cleanup(r.Close)
	return r
}

func secretEntra(user string) *model.Entra {
	return &model.Entra{TenantID: testTenant, ClientID: testClientID, Credential: model.EntraSecret, Secret: testSecret, Username: user}
}

func entraConn(typ model.DBType, dsn string, e *model.Entra) model.Connection {
	return model.Connection{ID: 1, Name: "x", Type: typ, DSN: dsn, Auth: model.AuthEntra, Entra: e}
}

// tokenScopes lists the resource scopes of the successful token requests.
func tokenScopes(m *entramock.Server) []string {
	var out []string
	for _, r := range m.Requests() {
		if r.GrantType != "" && r.Status == http.StatusOK {
			out = append(out, r.Scope)
		}
	}
	return out
}

func ctxTimeout(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestEntraScopes(t *testing.T) {
	want := map[model.DBType]string{
		model.SQLServer: "https://database.windows.net/.default",
		model.Postgres:  "https://ossrdbms-aad.database.windows.net/.default",
		model.MySQL:     "https://ossrdbms-aad.database.windows.net/.default",
		model.Redis:     "https://redis.azure.com/.default",
		model.SQLite:    "",
	}
	for typ, scope := range want {
		if got := entraScope(typ); got != scope {
			t.Errorf("%s: %q, want %q", typ, got, scope)
		}
	}
}

// Every supported type asks Entra for its own audience, with the secret
// and with the certificate.
func TestEntraTokenPerType(t *testing.T) {
	m := newMock(t)
	cert, err := entramock.NewCertificate("comporta")
	if err != nil {
		t.Fatal(err)
	}
	const certClient = "22222222-2222-3333-4444-555555555555"
	if err := m.AllowCertificate(certClient, cert.CertPEM); err != nil {
		t.Fatal(err)
	}
	r := mockRegistry(t, m)
	for _, e := range []*model.Entra{
		secretEntra("u"),
		{TenantID: testTenant, ClientID: certClient, Credential: model.EntraCertificate, Secret: cert.PEM(), Username: "u"},
	} {
		for _, typ := range []model.DBType{model.SQLServer, model.Postgres, model.MySQL, model.Redis} {
			checkTokenFor(t, m, r, e, typ)
		}
	}
}

// checkTokenFor gets a token for typ with e and checks the mock saw a
// request for the type's scope with e's credential kind.
func checkTokenFor(t *testing.T, m *entramock.Server, r *Registry, e *model.Entra, typ model.DBType) {
	t.Helper()
	before := len(m.Requests())
	tok, err := r.entraToken(entraConn(typ, "", e))
	if err != nil {
		t.Fatal(err)
	}
	got, err := tok.token(ctxTimeout(t))
	if err != nil || !strings.HasPrefix(got, "mock-token-") {
		t.Fatalf("%s/%s: %q %v", e.Credential, typ, got, err)
	}
	last := m.Requests()[len(m.Requests())-1]
	if len(m.Requests()) == before || last.Scope != entraScope(typ) || last.Credential != e.Credential {
		t.Errorf("%s/%s: logged %+v", e.Credential, typ, last)
	}
}

// The token is cached by the credential of the pool while it is valid for
// more than 5 minutes, and fetched again after that.
func TestEntraTokenCachedAndRefreshed(t *testing.T) {
	m := newMock(t)
	r := mockRegistry(t, m)
	tok, err := r.entraToken(entraConn(model.Postgres, "", secretEntra("u")))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if got, err := tok.token(ctxTimeout(t)); err != nil || got != "mock-token-1" {
			t.Fatalf("cached token: %q %v", got, err)
		}
	}
	m.SetExpiresIn(4 * time.Minute) // inside MSAL's 5-minute window: never cached
	tok2, _ := r.entraToken(entraConn(model.Postgres, "", secretEntra("u")))
	a, _ := tok2.token(ctxTimeout(t))
	b, _ := tok2.token(ctxTimeout(t))
	if a != "mock-token-2" || b != "mock-token-3" || m.Issued() != 3 {
		t.Fatalf("near expiry a new token is fetched: %q %q, issued %d", a, b, m.Issued())
	}
}

func TestEntraErrorReadable(t *testing.T) {
	m := newMock(t)
	r := mockRegistry(t, m)
	wrong := secretEntra("u")
	wrong.Secret = "nope"
	tok, _ := r.entraToken(entraConn(model.Postgres, "", wrong))
	_, err := tok.token(ctxTimeout(t))
	want := "Entra ID: could not get a token: AADSTS7000215: Invalid client secret provided."
	var te *EntraTokenError
	if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "\n") ||
		strings.Contains(err.Error(), "Trace ID") || !errors.As(err, &te) || errors.Unwrap(err) == nil {
		t.Fatalf("got %q", err)
	}
	if strings.Contains(err.Error(), "nope") {
		t.Fatal("the secret must not appear in the error")
	}

	// Through the pool: the PostgreSQL login fails with the same message.
	m.Fail(&entramock.ErrInvalidSecret)
	err = r.Test(ctxTimeout(t), entraConn(model.Postgres, "postgres://127.0.0.1:1/db", secretEntra("app")))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("Test: %v", err)
	}

	// Not an AADSTS answer: the first line, without the troubleshooting link.
	plain := entraError(errors.New("ClientSecretCredential: unable to resolve an endpoint: dial tcp: refused. To troubleshoot, visit https://aka.ms/azsdk/go/identity/troubleshoot#client-secret\nmore"))
	if plain.Error() != "Entra ID: could not get a token: ClientSecretCredential: unable to resolve an endpoint: dial tcp: refused" {
		t.Fatalf("plain: %q", plain)
	}
}

func TestEntraDSNChecks(t *testing.T) {
	cases := []struct {
		typ  model.DBType
		dsn  string
		want error
	}{
		{model.Postgres, "postgres://app:pw@h/db", ErrEntraDSNPassword},
		{model.Postgres, "postgres://h/db?password=pw", ErrEntraDSNPassword},
		{model.Postgres, "host=h dbname=db password=pw", ErrEntraDSNPassword},
		{model.Postgres, "postgres://h/db?sslmode=disable", ErrEntraTLS},
		{model.Postgres, "postgres://h/db?sslmode=prefer", ErrEntraTLS},
		{model.Postgres, "host=h dbname=db sslmode=allow", ErrEntraTLS},
		{model.Postgres, "postgres://h/db?sslmode=verify-full", nil},
		{model.Postgres, "host=h dbname=db", nil},
		// The server's certificate must be verified for its name.
		{model.Postgres, "postgres://h/db?sslmode=require", ErrEntraTLS},
		{model.Postgres, "postgres://h/db?sslmode=verify-ca", ErrEntraTLS},
		{model.Postgres, "host=h dbname=db sslmode=require", ErrEntraTLS},
		{model.Postgres, "postgres://h/db?ssl=true", nil}, // pgx reads sslmode=require from ssl=true, but the added verify-full wins
		// Judged on what pgx does: it takes the last of a repeated key.
		{model.Postgres, "host=h dbname=db sslmode=verify-full sslmode=disable", ErrEntraTLS},
		{model.Postgres, "host=h dbname=db sslmode=verify-full sslmode=require", ErrEntraTLS},
		{model.Postgres, "host=h dbname=db sslmode=require sslmode=verify-full", nil},
		{model.Postgres, "postgres://h/db?sslmode=verify-full&sslmode=prefer", ErrEntraTLS},
		{model.Postgres, "postgres://h,h2/db?sslmode=verify-full", nil},
		{model.MySQL, "mysql://app:pw@h/db", ErrEntraDSNPassword},
		{model.MySQL, "app:pw@tcp(h:3306)/db", ErrEntraDSNPassword},
		{model.MySQL, "mysql://h/db?tls=false", ErrEntraTLS},
		{model.MySQL, "mysql://h/db?tls=preferred", ErrEntraTLS},
		{model.MySQL, "mysql://h/db", nil},
		{model.MySQL, "mysql://h/db?tls=skip-verify", ErrEntraTLS},
		{model.MySQL, "mysql://h/db?tls=SKIP-VERIFY", ErrEntraTLS},
		{model.MySQL, "tcp(h:3306)/db?tls=skip-verify", ErrEntraTLS},
		{model.MySQL, "mysql://h/db?tls=0", ErrEntraTLS},
		{model.MySQL, "mysql://h/db?tls=true", nil},
		{model.SQLServer, "sqlserver://sa:pw@h?database=db", ErrEntraDSNPassword},
		{model.SQLServer, "server=h;user id=sa;password=pw;database=db", ErrEntraDSNPassword},
		{model.SQLServer, "sqlserver://h?database=db&encrypt=disable", ErrEntraTLS},
		{model.SQLServer, "sqlserver://h?database=db&encrypt=false", ErrEntraTLS},
		{model.SQLServer, "sqlserver://h?database=db", nil},
		{model.SQLServer, "sqlserver://h?database=db&TrustServerCertificate=true", ErrEntraTLS},
		{model.SQLServer, "sqlserver://h?database=db&encrypt=true&trustservercertificate=yes", ErrEntraTLS},
		{model.SQLServer, "server=h;database=db;TrustServerCertificate=True", ErrEntraTLS},
		{model.SQLServer, "server=h;database=db;encrypt=true;Trust Server Certificate=1", ErrEntraTLS},
		{model.SQLServer, "odbc:server=h;database=db;encrypt=yes;trustservercertificate=t", ErrEntraTLS},
		{model.SQLServer, "sqlserver://h?database=db&encrypt=strict&TrustServerCertificate=true", nil}, // strict always verifies
		{model.SQLServer, "server=h;database=db;TrustServerCertificate=false", nil},
		// hostnameincertificate would accept a certificate for another name.
		{model.SQLServer, "sqlserver://h?database=db&hostnameincertificate=evil.example.com", ErrEntraTLS},
		{model.SQLServer, "server=h;database=db;HostNameInCertificate=evil.example.com", ErrEntraTLS},
		{model.SQLServer, "sqlserver://h?database=db&hostnameincertificate=H", nil},
		{model.Redis, "redis://h:6379/0", ErrEntraTLS},
		{model.Redis, "rediss://:pw@h:6380/0", ErrEntraDSNPassword},
		{model.Redis, "rediss://h:6380/0", nil},
		{model.Redis, "rediss://h:6380/0?skip_verify=true", ErrEntraTLS},
		{model.Redis, "unix:///tmp/redis.sock", ErrEntraTLS},
		{model.SQLite, "/x.db", ErrEntraUnsupported},
	}
	r := NewRegistry("")
	for _, tc := range cases {
		user := "u"
		if tc.typ == model.Redis {
			user = testObjectID
		}
		err := r.Validate(entraConn(tc.typ, tc.dsn, secretEntra(user)))
		if (tc.want == nil && err != nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s %q: %v, want %v", tc.typ, tc.dsn, err, tc.want)
		}
	}
	if err := r.Validate(entraConn(model.Postgres, "postgres://h/db", nil)); !errors.Is(err, ErrEntraMissing) {
		t.Errorf("no settings: %v", err)
	}
	// A TLS config name nobody registered is refused by the driver.
	if err := r.Validate(entraConn(model.MySQL, "mysql://h/db?tls=custom", secretEntra("u"))); err == nil {
		t.Error("an unregistered tls config name must be refused")
	}
	c := entraConn(model.Postgres, "postgres://h/db", secretEntra("u"))
	c.Auth = "kerberos"
	if err := r.Validate(c); err == nil {
		t.Error("an unknown auth method must be refused")
	}
}

func TestEntraTLSDefaults(t *testing.T) {
	// Without sslmode PostgreSQL gets verify-full: TLS, the certificate
	// checked for the host name, no plain text fallback.
	pg, err := postgresEntraConfig("postgres://h:5432/db")
	if err != nil || pg.TLSConfig == nil || pg.TLSConfig.InsecureSkipVerify || pg.TLSConfig.ServerName != "h" || len(pg.Fallbacks) != 0 {
		t.Fatalf("postgres without sslmode must use verify-full: %+v %v", pg, err)
	}
	pgKV, err := postgresEntraConfig("host=h dbname=db")
	if err != nil || pgKV.TLSConfig == nil || pgKV.TLSConfig.InsecureSkipVerify || pgKV.TLSConfig.ServerName != "h" || len(pgKV.Fallbacks) != 0 {
		t.Fatalf("postgres key/value: %v", err)
	}
	my, err := mysqlEntraConfig("mysql://h/db?multiStatements=true")
	if err != nil || my.TLSConfig != "true" || !my.AllowCleartextPasswords || my.AllowFallbackToPlaintext || my.MultiStatements {
		t.Fatalf("mysql: %+v %v", my, err)
	}
	ms, err := sqlserverEntraConfig("sqlserver://h?database=db")
	if err != nil || ms.Encryption != msdsn.EncryptionRequired || ms.TLSConfig == nil || ms.TLSConfig.InsecureSkipVerify || ms.TrustServerCertificate {
		t.Fatalf("sqlserver URL: %+v %v", ms, err)
	}
	ms, err = sqlserverEntraConfig("server=h;database=db")
	if err != nil || ms.Encryption != msdsn.EncryptionRequired {
		t.Fatalf("sqlserver ADO: %+v %v", ms, err)
	}
	ms, err = sqlserverEntraConfig("sqlserver://h?database=db&encrypt=strict")
	if err != nil || ms.Encryption != msdsn.EncryptionStrict {
		t.Fatalf("sqlserver strict: %+v %v", ms, err)
	}
}

// The hooks put the current token and the configured user in every new
// connection's login.
func TestEntraLoginHooks(t *testing.T) {
	m := newMock(t)
	r := mockRegistry(t, m)

	tok, _ := r.entraToken(entraConn(model.Postgres, "", secretEntra("comporta-app")))
	cc, err := postgresEntraConfig("postgres://ignored@h/db")
	if err != nil {
		t.Fatal(err)
	}
	if err := pgBeforeConnect(tok, "comporta-app")(ctxTimeout(t), cc); err != nil || cc.User != "comporta-app" || cc.Password != "mock-token-1" {
		t.Fatalf("pgx: user %q password %q %v", cc.User, cc.Password, err)
	}

	mc, err := mysqlEntraConfig("mysql://h/db")
	if err != nil {
		t.Fatal(err)
	}
	if err := mysqlBeforeConnect(tok, "aad_user")(ctxTimeout(t), mc); err != nil || mc.User != "aad_user" || mc.Passwd != "mock-token-1" {
		t.Fatalf("mysql: user %q password %q %v", mc.User, mc.Passwd, err)
	}
}

// Through Registry.Test (the pool the gateway uses): the token is fetched
// before the database is dialled, with the audience of the type.
func TestEntraPoolsFetchTokenOnConnect(t *testing.T) {
	m := newMock(t)
	r := mockRegistry(t, m)
	for _, c := range []model.Connection{
		entraConn(model.Postgres, "postgres://127.0.0.1:1/db", secretEntra("app")),
		entraConn(model.MySQL, "mysql://127.0.0.1:1/db", secretEntra("app")),
	} {
		before := len(tokenScopes(m))
		err := r.Test(ctxTimeout(t), c)
		if err == nil || strings.Contains(err.Error(), "Entra ID") {
			t.Fatalf("%s: want a dial error after a good token, got %v", c.Type, err)
		}
		if scopes := tokenScopes(m); len(scopes) != before+1 || scopes[len(scopes)-1] != entraScope(c.Type) {
			t.Fatalf("%s: scopes %v", c.Type, scopes)
		}
	}
	// SQL Server asks for the token during the TDS login, after the server
	// answers; here the pool is only checked to open.
	h, err := r.open(entraConn(model.SQLServer, "sqlserver://127.0.0.1:1?database=db", secretEntra("")))
	if err != nil || h.sql == nil {
		t.Fatalf("sqlserver pool: %v", err)
	}
	h.close()
}

func TestEntraFingerprint(t *testing.T) {
	a := entraConn(model.Postgres, "postgres://h/db", secretEntra("u"))
	b := a
	e := *a.Entra
	e.Secret = "rotated"
	b.Entra = &e
	plain := a
	plain.Auth, plain.Entra = model.AuthPassword, nil
	if fingerprint(a) == fingerprint(b) || fingerprint(a) == fingerprint(plain) {
		t.Fatal("a new secret or another auth method must open a new pool")
	}
	if strings.Contains(fingerprint(a), testSecret) {
		t.Fatal("the fingerprint must not hold the secret")
	}
}

// listener records what the Redis credentials push.
type listener struct {
	mu   sync.Mutex
	next []auth.Credentials
	errs []error
}

func (l *listener) OnNext(c auth.Credentials) { l.mu.Lock(); l.next = append(l.next, c); l.mu.Unlock() }
func (l *listener) OnError(err error)         { l.mu.Lock(); l.errs = append(l.errs, err); l.mu.Unlock() }
func (l *listener) count() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.next), len(l.errs)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestRedisCredentialsRefreshBeforeExpiry(t *testing.T) {
	m := newMock(t)
	m.SetExpiresIn(4*time.Minute + time.Second) // refresh ~1 s from now (lead 4 min)
	r := mockRegistry(t, m)
	tok, _ := r.entraToken(entraConn(model.Redis, "", secretEntra(testObjectID)))
	logs := &logRecorder{}
	p := newRedisCredentials(tok, testObjectID, redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Millisecond, retry: 50 * time.Millisecond}, logs.logger())
	defer p.Close()

	l := &listener{}
	creds, unsubscribe, err := p.Subscribe(l)
	if err != nil {
		t.Fatal(err)
	}
	if u, pw := creds.BasicAuth(); u != testObjectID || pw != "mock-token-1" {
		t.Fatalf("first credentials %q %q", u, pw)
	}
	waitFor(t, "the refreshed token", func() bool { n, _ := l.count(); return n >= 1 })
	l.mu.Lock()
	first := l.next[0]
	l.mu.Unlock()
	if u, pw := first.BasicAuth(); u != testObjectID || pw != "mock-token-2" {
		t.Fatalf("refreshed credentials %q %q", u, pw)
	}

	// A failed refresh is logged and retried.
	m.Fail(&entramock.ErrInvalidSecret)
	waitFor(t, "the refresh error", func() bool { return logs.count("could not refresh") >= 1 })
	m.Fail(nil)
	n, _ := l.count()
	waitFor(t, "recovery", func() bool { k, _ := l.count(); return k > n })

	// Without listeners the loop stops; Close is idempotent.
	_ = unsubscribe()
	waitFor(t, "the loop to stop", func() bool { p.mu.Lock(); defer p.mu.Unlock(); return !p.running })
	p.Close()
	p.Close()
	if _, _, err := p.Subscribe(l); err == nil {
		t.Fatal("subscribing to closed credentials must fail")
	}
}

// recConn records what the client writes, to see the AUTH commands.
type recConn struct {
	net.Conn
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (c recConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

// A Redis client from the registry signs in with the Object ID and the
// token over TLS, and sends AUTH with the next token before the first one
// expires.
func TestRedisEntraEndToEnd(t *testing.T) {
	m := newMock(t)
	m.SetExpiresIn(4*time.Minute + time.Second)
	r := mockRegistry(t, m)
	r.redisRefresh = redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Millisecond, retry: 50 * time.Millisecond}
	mr, written := tlsMiniredis(t, r)
	// Each token becomes the password Redis accepts as soon as it is issued.
	m.SetTokenFunc(func(_ string, n int) string {
		tok := fmt.Sprintf("tok-%d", n)
		mr.RequireUserAuth(testObjectID, tok)
		return tok
	})
	c := entraConn(model.Redis, "rediss://127.0.0.1:"+mr.Port()+"/0", secretEntra(testObjectID))
	if err := r.Test(ctxTimeout(t), c); err != nil {
		t.Fatalf("Test: %v", err)
	}
	client, err := r.Redis(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Set(ctxTimeout(t), "k", "v", 0).Err(); err != nil {
		t.Fatalf("SET after sign-in: %v", err)
	}
	if !strings.Contains(written(), testObjectID) || !strings.Contains(written(), "tok-") {
		t.Fatalf("the sign-in must carry the object id and the token: %q", written())
	}
	issued := m.Issued()
	// The refresh pushes the next token; go-redis re-authenticates the
	// connection when it is next idle in the pool.
	waitFor(t, "a new token", func() bool { return m.Issued() > issued })
	next := fmt.Sprintf("tok-%d", m.Issued())
	waitFor(t, "AUTH with the new token", func() bool {
		_ = client.Get(ctxTimeout(t), "k").Err()
		return strings.Contains(written(), next)
	})
	if v, err := client.Get(ctxTimeout(t), "k").Result(); err != nil || v != "v" {
		t.Fatalf("GET after re-auth: %q %v", v, err)
	}
}

// logRecorder keeps the messages logged through its logger.
type logRecorder struct {
	mu   sync.Mutex
	msgs []string
}

func (r *logRecorder) logger() *slog.Logger { return slog.New(recHandler{r}) }

func (r *logRecorder) count(substr string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, m := range r.msgs {
		if strings.Contains(m, substr) {
			n++
		}
	}
	return n
}

func (r *logRecorder) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.msgs, "\n")
}

type recHandler struct{ r *logRecorder }

func (recHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h recHandler) Handle(_ context.Context, rec slog.Record) error {
	var b strings.Builder
	b.WriteString(rec.Message)
	rec.Attrs(func(a slog.Attr) bool { fmt.Fprintf(&b, " %s=%v", a.Key, a.Value); return true })
	h.r.mu.Lock()
	h.r.msgs = append(h.r.msgs, b.String())
	h.r.mu.Unlock()
	return nil
}
func (h recHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h recHandler) WithGroup(string) slog.Handler      { return h }

// The user is checked for the type inside validateEntra, so a saved Entra
// ID setup kept across a change of type is checked again.
func TestEntraUsernamePerType(t *testing.T) {
	r := NewRegistry("")
	cases := []struct {
		typ  model.DBType
		dsn  string
		user string
		want error
	}{
		{model.Postgres, "postgres://h/db", "", ErrEntraUsername},
		{model.Postgres, "postgres://h/db", "comporta-app", nil},
		{model.MySQL, "mysql://h/db", "  ", ErrEntraUsername},
		{model.Redis, "rediss://h:6380/0", "", ErrEntraUsername},
		{model.Redis, "rediss://h:6380/0", "comporta-app", ErrEntraObjectID}, // a PostgreSQL role kept on Redis
		{model.Redis, "rediss://h:6380/0", testObjectID, nil},
		{model.SQLServer, "sqlserver://h?database=db", "", nil}, // the token says who the app is
		{model.SQLServer, "sqlserver://h?database=db", "ignored", nil},
	}
	for _, tc := range cases {
		err := r.Validate(entraConn(tc.typ, tc.dsn, secretEntra(tc.user)))
		if (tc.want == nil && err != nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s user %q: %v, want %v", tc.typ, tc.user, err, tc.want)
		}
	}
}

func TestServerOfConnectionString(t *testing.T) {
	cases := []struct {
		typ  model.DBType
		a, b string
		same bool
	}{
		// PostgreSQL: URL and key=value, the default port, host case.
		{model.Postgres, "postgres://srv.postgres.database.azure.com/db", "postgres://SRV.postgres.database.azure.com:5432/other?sslmode=verify-full", true},
		{model.Postgres, "postgres://srv.postgres.database.azure.com/db", "host=srv.postgres.database.azure.com dbname=db port=5432", true},
		{model.Postgres, "postgres://srv.postgres.database.azure.com/db", "postgres://evil.example.com/db", false},
		{model.Postgres, "postgres://srv/db", "postgres://srv:5433/db", false},
		{model.Postgres, "host=srv dbname=db", "host=srv host=evil dbname=db", false}, // pgx takes the last host
		{model.Postgres, "postgres://srv/db", "postgres://srv,evil/db", false},        // a fallback host
		{model.Postgres, "postgres://srv/db", "postgres://srv/db?host=evil", false},
		// MySQL: URL and the driver's DSN form.
		{model.MySQL, "mysql://srv.mysql.database.azure.com/db", "tcp(srv.mysql.database.azure.com:3306)/db?tls=true", true},
		{model.MySQL, "mysql://srv.mysql.database.azure.com:3306/db", "mysql://evil.example.com:3306/db", false},
		{model.MySQL, "tcp(srv:3306)/db", "tcp(srv:3307)/db", false},
		// SQL Server: URL, ADO and odbc forms, default port, instance.
		{model.SQLServer, "sqlserver://srv.database.windows.net?database=db", "server=srv.database.windows.net;database=other", true},
		{model.SQLServer, "sqlserver://srv.database.windows.net?database=db", "server=tcp:srv.database.windows.net,1433;database=db", true},
		{model.SQLServer, "sqlserver://srv.database.windows.net?database=db", "odbc:server=srv.database.windows.net;database=db", true},
		{model.SQLServer, "sqlserver://srv.database.windows.net?database=db", "server=evil.example.com;database=db", false},
		{model.SQLServer, "sqlserver://srv?database=db", "sqlserver://srv/inst?database=db", false},
		{model.SQLServer, "sqlserver://srv?database=db", "sqlserver://srv?database=db&failoverpartner=evil", false},
		// Redis: the URL, its default port.
		{model.Redis, "rediss://cache.redis.cache.windows.net:6380/0", "rediss://cache.redis.cache.windows.net:6380/1", true},
		{model.Redis, "rediss://cache:6379/0", "rediss://cache/0", true},
		{model.Redis, "rediss://cache.redis.cache.windows.net:6380/0", "rediss://evil.example.com:6380/0", false},
		// Unparseable is never the same.
		{model.Redis, "rediss://cache:6380/0", "rediss://cache:notaport/0", false},
	}
	for _, tc := range cases {
		if got := SameEntraServer(tc.typ, tc.a, tc.typ, tc.b); got != tc.same {
			sa, ea := EntraServer(tc.typ, tc.a)
			sb, eb := EntraServer(tc.typ, tc.b)
			t.Errorf("%s %q vs %q: same=%v, want %v (%q %v / %q %v)", tc.typ, tc.a, tc.b, got, tc.same, sa, ea, sb, eb)
		}
	}
	if SameEntraServer(model.Postgres, "postgres://h/db", model.MySQL, "postgres://h/db") {
		t.Error("another type is never the same server")
	}
	if _, err := EntraServer(model.SQLite, "/x.db"); err == nil {
		t.Error("a type without Entra ID has no server to compare")
	}
}

// The refresh loop decides "no listeners, stop" and marks itself stopped in
// one critical section: a connection that subscribes right after that
// decision starts a new loop and gets its refreshes.
func TestRedisRefreshLoopStopRace(t *testing.T) {
	m := newMock(t)
	m.SetExpiresIn(4*time.Minute + time.Second) // first refresh due in ~1 s
	r := mockRegistry(t, m)
	tok, _ := r.entraToken(entraConn(model.Redis, "", secretEntra(testObjectID)))
	p := newRedisCredentials(tok, testObjectID, redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Millisecond, retry: 50 * time.Millisecond}, nil)
	defer p.Close()

	late := &listener{}
	subscribed := make(chan error, 1)
	var once sync.Once
	p.afterStop = func() {
		// The loop has just seen no listeners: a connection subscribes now.
		once.Do(func() {
			_, _, err := p.Subscribe(late)
			subscribed <- err
		})
	}
	first := &listener{}
	_, unsubscribe, err := p.Subscribe(first)
	if err != nil {
		t.Fatal(err)
	}
	_ = unsubscribe() // the loop finds no one at its first refresh
	select {
	case err := <-subscribed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the loop did not stop")
	}
	waitFor(t, "a refresh for the connection that subscribed as the loop stopped", func() bool { n, _ := late.count(); return n >= 1 })
}

// A failed refresh is logged once, not handed to every connection (go-redis
// logs each one it gets).
func TestRedisRefreshFailureLoggedOnce(t *testing.T) {
	m := newMock(t)
	m.SetExpiresIn(4*time.Minute + time.Second)
	r := mockRegistry(t, m)
	tok, _ := r.entraToken(entraConn(model.Redis, "", secretEntra(testObjectID)))
	logs := &logRecorder{}
	p := newRedisCredentials(tok, testObjectID, redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Millisecond, retry: time.Hour}, logs.logger())
	defer p.Close()
	ls := []*listener{{}, {}, {}}
	for _, l := range ls {
		if _, _, err := p.Subscribe(l); err != nil {
			t.Fatal(err)
		}
	}
	m.Fail(&entramock.ErrInvalidSecret)
	waitFor(t, "the refresh failure", func() bool { return logs.count("could not refresh") >= 1 })
	time.Sleep(100 * time.Millisecond)
	if n := logs.count("could not refresh"); n != 1 || !strings.Contains(logs.all(), "AADSTS7000215") {
		t.Fatalf("one failure, %d log lines: %s", n, logs.all())
	}
	for i, l := range ls {
		if _, e := l.count(); e != 0 {
			t.Fatalf("listener %d got %d errors: the failure goes to the log once", i, e)
		}
	}
}

// tlsMiniredis is a Redis over TLS with a certificate for 127.0.0.1, and a
// registry hook that trusts it and records what the client writes.
func tlsMiniredis(t *testing.T, r *Registry) (*miniredis.Miniredis, func() string) {
	t.Helper()
	cert, err := entramock.NewServerCertificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	mr, err := miniredis.RunTLS(&tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Cert.Raw}))
	var mu sync.Mutex
	wire := &bytes.Buffer{}
	r.redisHook = func(o *redis.Options) {
		o.TLSConfig.RootCAs = roots
		tlsCfg := o.TLSConfig.Clone()
		o.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &tls.Dialer{Config: tlsCfg}
			conn, err := d.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return recConn{conn, &mu, wire}, nil
		}
	}
	return mr, func() string { mu.Lock(); defer mu.Unlock(); return wire.String() }
}

// The first Redis token is fetched within the connection test's context:
// a slow Entra does not hold the test past its timeout.
func TestRedisFirstTokenHonoursContext(t *testing.T) {
	m := newMock(t)
	m.SetTokenFunc(func(string, int) string { time.Sleep(3 * time.Second); return "late" })
	r := mockRegistry(t, m)
	mr, _ := tlsMiniredis(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := r.Test(ctx, entraConn(model.Redis, "rediss://127.0.0.1:"+mr.Port()+"/0", secretEntra(testObjectID)))
	if took := time.Since(start); err == nil || took > 2*time.Second {
		t.Fatalf("Test took %v (%v); the 300 ms context must bound the token fetch", took, err)
	}
}

// A connection that fails to re-authenticate with the next token shows in
// Comporta's log, with the connection's name and without the token.
func TestRedisReauthFailureLogged(t *testing.T) {
	m := newMock(t)
	m.SetExpiresIn(4*time.Minute + time.Second)
	r := mockRegistry(t, m)
	r.redisRefresh = redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Millisecond, retry: 50 * time.Millisecond}
	logs := &logRecorder{}
	r.logger = logs.logger()
	mr, written := tlsMiniredis(t, r)
	// Only the first token is ever accepted by the server.
	m.SetTokenFunc(func(_ string, n int) string {
		tok := fmt.Sprintf("tok-%d", n)
		if n == 1 {
			mr.RequireUserAuth(testObjectID, tok)
		}
		return tok
	})
	c := entraConn(model.Redis, "rediss://127.0.0.1:"+mr.Port()+"/0", secretEntra(testObjectID))
	c.Name = "cache_azure"
	client, err := r.Redis(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Ping(ctxTimeout(t)).Err(); err != nil {
		t.Fatalf("first sign-in: %v", err)
	}
	waitFor(t, "the failed re-authentication in the log", func() bool {
		_ = client.Ping(ctxTimeout(t)).Err()
		return logs.count("re-authentication") >= 1
	})
	if all := logs.all(); !strings.Contains(all, "cache_azure") || strings.Contains(all, "tok-") {
		t.Fatalf("log: %s", all)
	}
	if !strings.Contains(written(), "tok-2") {
		t.Fatal("the client never sent AUTH with the second token")
	}
}

// The connection string the form shows as the example for Entra ID passes
// the Entra ID checks of its type.
func TestEntraDSNExamplesValid(t *testing.T) {
	r := NewRegistry("")
	for typ, info := range model.DBTypes {
		if !info.Entra {
			continue
		}
		user := "comporta-app"
		if typ == model.Redis {
			user = testObjectID
		}
		if err := r.Validate(entraConn(typ, info.EntraDSNExample, secretEntra(user))); err != nil {
			t.Errorf("%s example %q: %v", typ, info.EntraDSNExample, err)
		}
	}
}

// The server a saved secret is tied to is the one the sign-in connects to:
// both come from the same parse, even for strings two parsers read
// differently. (pgx ends the user info at the first '@' before a '/', so
// the first string below is legit.example.com to pgx and evil.example.com
// to net/url, which used to re-encode it when adding sslmode.)
func TestEntraServerIsWhereItConnects(t *testing.T) {
	cases := []struct {
		typ model.DBType
		dsn string
	}{
		{model.Postgres, "postgres://evil.example.com?a=@legit.example.com:5432/db"},
		{model.Postgres, "postgres://evil.example.com?a=@legit.example.com:5432/db?application_name=x"},
		{model.Postgres, "postgres://legit.example.com/db?"},
		{model.Postgres, "postgres://u@legit.example.com,evil.example.com:5433/db"},
		{model.Postgres, "host=legit.example.com dbname=db"},
		{model.MySQL, "mysql://legit.example.com:3306/db?tls=true"},
		{model.MySQL, "tcp(legit.example.com:3306)/db"},
		{model.SQLServer, "sqlserver://evil.example.com?a=@legit.example.com"},
		{model.SQLServer, "sqlserver://legit.example.com?database=db#frag"},
		{model.SQLServer, "server=legit.example.com;database=db"},
		{model.Redis, "rediss://u@legit.example.com:6380/0"},
	}
	for _, tc := range cases {
		got, err := EntraServer(tc.typ, tc.dsn)
		if want := strings.Join(entraConnectsTo(t, tc.typ, tc.dsn), ","); err != nil || got != want {
			t.Errorf("%s %q: compared %q (%v), connects to %q", tc.typ, tc.dsn, got, err, want)
		}
	}
	// The case from the review: against a saved legit.example.com it is the
	// same server, and that is where the pool goes.
	cfg, err := postgresEntraConfig("postgres://evil.example.com?a=@legit.example.com:5432/db")
	if err != nil || cfg.Host != "legit.example.com" || !SameEntraServer(model.Postgres, "postgres://legit.example.com:5432/db", model.Postgres, "postgres://evil.example.com?a=@legit.example.com:5432/db") {
		t.Fatalf("host %q %v", cfg.Host, err)
	}
}

// entraConnectsTo lists the servers in the config the sign-in connects with.
func entraConnectsTo(t *testing.T, typ model.DBType, dsn string) []string {
	t.Helper()
	var hosts []string
	switch typ {
	case model.Postgres:
		cfg, err := postgresEntraConfig(dsn)
		if err != nil {
			t.Fatalf("%q: %v", dsn, err)
		}
		hosts = append(hosts, hostPort(cfg.Host, strconv.Itoa(int(cfg.Port))))
		for _, f := range cfg.Fallbacks {
			hosts = append(hosts, hostPort(f.Host, strconv.Itoa(int(f.Port))))
		}
	case model.MySQL:
		cfg, err := mysqlEntraConfig(dsn)
		if err != nil {
			t.Fatalf("%q: %v", dsn, err)
		}
		hosts = append(hosts, cfg.Net+":"+strings.ToLower(cfg.Addr))
	case model.SQLServer:
		p, err := sqlserverEntraConfig(dsn)
		if err != nil {
			t.Fatalf("%q: %v", dsn, err)
		}
		hosts = append(hosts, hostPort(p.Host, strconv.FormatUint(cmp.Or(p.Port, 1433), 10)))
	case model.Redis:
		opts, err := redisEntraOptions(dsn)
		if err != nil {
			t.Fatalf("%q: %v", dsn, err)
		}
		hosts = append(hosts, opts.Network+":"+strings.ToLower(opts.Addr))
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}

func TestWithPGSSLMode(t *testing.T) {
	cases := map[string]string{
		"postgres://h/db":                   "postgres://h/db?sslmode=verify-full",
		"postgres://h/db?":                  "postgres://h/db?sslmode=verify-full",
		"postgres://h/db?a=1":               "postgres://h/db?a=1&sslmode=verify-full",
		"postgres://h/db?a=1&":              "postgres://h/db?a=1&sslmode=verify-full",
		"postgres://h/db?sslmode=disable":   "postgres://h/db?sslmode=disable",
		"postgres://h/db?%73slmode=disable": "postgres://h/db?%73slmode=disable",
		"postgres://u?x@h/db":               "postgres://u?x@h/db?sslmode=verify-full",
		"postgres://h/db?a=b%26c":           "postgres://h/db?a=b%26c&sslmode=verify-full",
		"host=h dbname=db":                  "host=h dbname=db sslmode=verify-full",
		"host=h dbname=db SSLMode=require":  "host=h dbname=db SSLMode=require",
	}
	for in, want := range cases {
		if got := withPGSSLMode(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
