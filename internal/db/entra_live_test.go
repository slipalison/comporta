package db

import (
	"context"
	"errors"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/go-sql-driver/mysql"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/redis/go-redis/v9"

	"github.com/slipalison/comporta/internal/entramock"
	"github.com/slipalison/comporta/internal/model"
)

// Live tests of the Microsoft Entra ID sign-in against real servers. The
// Entra side is internal/entramock; each database takes the token the mock
// issues as the password, over TLS verified against a test CA. They run only
// when their variables are set, by docs/live-entra.sh (see docs/TESTING.md):
//
//	docs/live-entra.sh up && set -a && . ~/.cache/comporta-live-entra/env && set +a
//	go test ./internal/db/ -run LiveEntra -v

// liveEntraEnv returns the connection string in env, skipping the test when
// it is not set, and the variables it needs, failing when one is missing.
func liveEntraEnv(t *testing.T, env string, need ...string) (string, map[string]string) {
	t.Helper()
	dsn := os.Getenv(env)
	if dsn == "" {
		t.Skipf("%s not set (docs/live-entra.sh)", env)
	}
	vals := map[string]string{}
	for _, n := range need {
		v := os.Getenv(n)
		if v == "" {
			t.Fatalf("%s is set but %s is not: load the env file docs/live-entra.sh writes", env, n)
		}
		vals[n] = v
	}
	return dsn, vals
}

// liveMock is a mock that hands out token for every request.
func liveMock(t *testing.T, token string) *entramock.Server {
	t.Helper()
	m := newMock(t)
	m.SetTokenFunc(func(string, int) string { return token })
	return m
}

func assertScopes(t *testing.T, m *entramock.Server, want string) {
	t.Helper()
	got := tokenScopes(m)
	if len(got) == 0 {
		t.Fatalf("no token was issued; requests: %+v", m.Requests())
	}
	for _, s := range got {
		if s != want {
			t.Fatalf("token requested for %q, want %q", s, want)
		}
	}
}

func queryRow(t *testing.T, r *Registry, c model.Connection, q string, dest ...any) {
	t.Helper()
	pool, err := r.SQL(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRowContext(ctxTimeout(t), q).Scan(dest...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// PostgreSQL: the role (named like the service principal's display name)
// has the token as its password; pg_hba asks for it in clear text and only
// over TLS, the way Azure Database for PostgreSQL does.
func TestLiveEntraPostgres(t *testing.T) {
	dsn, env := liveEntraEnv(t, "COMPORTA_TEST_ENTRA_POSTGRES", "COMPORTA_TEST_ENTRA_USER", "COMPORTA_TEST_ENTRA_TOKEN1")
	user, token := env["COMPORTA_TEST_ENTRA_USER"], env["COMPORTA_TEST_ENTRA_TOKEN1"]
	m := liveMock(t, token)
	r := mockRegistry(t, m)
	c := entraConn(model.Postgres, dsn, secretEntra(user))

	if err := r.Test(ctxTimeout(t), c); err != nil {
		t.Fatalf("Test: %v", err)
	}
	var who string
	var ssl bool
	queryRow(t, r, c, "SELECT current_user, ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", &who, &ssl)
	if who != user || !ssl {
		t.Fatalf("signed in as %q, ssl=%v; want %q over TLS", who, ssl, user)
	}
	var customer string
	queryRow(t, r, c, "SELECT customer FROM orders ORDER BY id LIMIT 1", &customer)
	if customer != "ana" {
		t.Fatalf("orders: %q", customer)
	}
	assertScopes(t, m, scopeOSSRDBMS)

	t.Run("certificate credential", func(t *testing.T) { livePostgresCertificate(t, m, r, dsn, user) })
	t.Run("token the server does not accept", func(t *testing.T) {
		bad := liveMock(t, "eyJ0eXAiOiJKV1QifQ.not-this-role.s1gn")
		err := mockRegistry(t, bad).Test(ctxTimeout(t), c)
		if err == nil || !strings.Contains(err.Error(), `password authentication failed for user "`+user+`"`) {
			t.Fatalf("want the server's refusal, got %v", err)
		}
	})
	t.Run("Entra refuses the secret", func(t *testing.T) { liveEntraRefuses(t, m, c) })
	t.Run("wrong scope", func(t *testing.T) { liveWrongScope(t, r, c) })
}

func livePostgresCertificate(t *testing.T, m *entramock.Server, r *Registry, dsn, user string) {
	cert, err := entramock.NewCertificate("comporta-live")
	if err != nil {
		t.Fatal(err)
	}
	const certClient = "33333333-2222-3333-4444-555555555555"
	if err := m.AllowCertificate(certClient, cert.CertPEM); err != nil {
		t.Fatal(err)
	}
	e := &model.Entra{TenantID: testTenant, ClientID: certClient, Credential: model.EntraCertificate, Secret: cert.PEM(), Username: user}
	if err := r.Test(ctxTimeout(t), entraConn(model.Postgres, dsn, e)); err != nil {
		t.Fatalf("Test with the certificate: %v", err)
	}
	last := m.Requests()[len(m.Requests())-1]
	if last.ClientID != certClient || last.Credential != "certificate" || last.Status != 200 {
		t.Fatalf("the mock saw %+v", last)
	}
}

func liveEntraRefuses(t *testing.T, m *entramock.Server, c model.Connection) {
	m.Fail(&entramock.ErrInvalidSecret)
	defer m.Fail(nil)
	err := mockRegistry(t, m).Test(ctxTimeout(t), c)
	var te *EntraTokenError
	if !errors.As(err, &te) || !strings.Contains(err.Error(), "AADSTS7000215: Invalid client secret provided.") || strings.Contains(err.Error(), "\n") {
		t.Fatalf("want a one-line AADSTS error, got %q", err)
	}
}

// liveWrongScope: what Comporta asks for is checked by the caller; this
// shows the mock would refuse anything else, so a passing test means the
// scope was right.
func liveWrongScope(t *testing.T, r *Registry, c model.Connection) {
	tok, err := r.entraToken(c)
	if err != nil {
		t.Fatal(err)
	}
	for scope, code := range map[string]string{
		"https://ossrdbms-aad.database.windows.net": "AADSTS1002012",
		"https://management.azure.com/.default":     "AADSTS500011",
	} {
		_, err := tok.cred.GetToken(ctxTimeout(t), policy.TokenRequestOptions{Scopes: []string{scope}})
		if err == nil || !strings.Contains(entraError(err).Error(), code) {
			t.Errorf("%s: want %s, got %v", scope, code, err)
		}
	}
}

// MySQL 8.4: a caching_sha2_password user whose password is the token, TLS
// required by the server and verified by the client (tls=true and the test
// CA in SSL_CERT_FILE). MySQL keeps such passwords up to 256 characters, so
// this token is shorter than a real one.
func TestLiveEntraMySQL(t *testing.T) {
	dsn, env := liveEntraEnv(t, "COMPORTA_TEST_ENTRA_MYSQL", "COMPORTA_TEST_ENTRA_USER", "COMPORTA_TEST_ENTRA_MYSQL_TOKEN")
	user := env["COMPORTA_TEST_ENTRA_USER"]
	m := liveMock(t, env["COMPORTA_TEST_ENTRA_MYSQL_TOKEN"])
	r := mockRegistry(t, m)
	c := entraConn(model.MySQL, dsn, secretEntra(user))
	if err := r.Test(ctxTimeout(t), c); err != nil {
		t.Fatalf("Test: %v", err)
	}
	var who, cipher string
	queryRow(t, r, c, "SELECT CURRENT_USER(), (SELECT VARIABLE_VALUE FROM performance_schema.session_status WHERE VARIABLE_NAME = 'Ssl_cipher')", &who, &cipher)
	if who != user+"@%" || cipher == "" {
		t.Fatalf("signed in as %q with cipher %q", who, cipher)
	}
	var n int
	queryRow(t, r, c, "SELECT COUNT(*) FROM orders", &n)
	if n != 2 {
		t.Fatalf("orders: %d", n)
	}
	assertScopes(t, m, scopeOSSRDBMS)

	bad := liveMock(t, "eyJ0eXAiOiJKV1QifQ.not-this-user.s1gn")
	if err := mockRegistry(t, bad).Test(ctxTimeout(t), c); err == nil || !strings.Contains(err.Error(), "Access denied for user '"+user+"'") {
		t.Fatalf("want the server's refusal, got %v", err)
	}
}

// MariaDB with the PAM plugin in cleartext mode: the server asks the client
// for mysql_clear_password, as Azure Database for MySQL does for an Entra
// token. Comporta answers it (AllowCleartextPasswords, over TLS); a plain
// driver without that option refuses to, which shows the server really
// asked for cleartext.
func TestLiveEntraMariaDBCleartext(t *testing.T) {
	dsn, env := liveEntraEnv(t, "COMPORTA_TEST_ENTRA_MARIADB", "COMPORTA_TEST_ENTRA_USER", "COMPORTA_TEST_ENTRA_MYSQL_TOKEN")
	user, token := env["COMPORTA_TEST_ENTRA_USER"], env["COMPORTA_TEST_ENTRA_MYSQL_TOKEN"]
	m := liveMock(t, token)
	r := mockRegistry(t, m)
	c := entraConn(model.MySQL, dsn, secretEntra(user))
	if err := r.Test(ctxTimeout(t), c); err != nil {
		t.Fatalf("Test: %v", err)
	}
	var who, cipher string
	queryRow(t, r, c, "SELECT CURRENT_USER(), (SELECT VARIABLE_VALUE FROM information_schema.SESSION_STATUS WHERE VARIABLE_NAME = 'Ssl_cipher')", &who, &cipher)
	if who != user+"@%" || cipher == "" {
		t.Fatalf("signed in as %q with cipher %q", who, cipher)
	}
	assertScopes(t, m, scopeOSSRDBMS)

	cfg, err := mysqlConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.User, cfg.Passwd, cfg.AllowCleartextPasswords = user, token, false
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Connect(ctxTimeout(t)); !errors.Is(err, mysql.ErrCleartextPassword) {
		t.Fatalf("without AllowCleartextPasswords the driver must refuse the server's cleartext request, got %v", err)
	}
}

// redisStats reads the server's counters of AUTH calls and of refused
// sign-ins.
type redisStats struct{ authCalls, authFailed, denied int }

var (
	cmdstatAuthRe = regexp.MustCompile(`cmdstat_auth:calls=(\d+).*?rejected_calls=(\d+),failed_calls=(\d+)`)
	deniedAuthRe  = regexp.MustCompile(`acl_access_denied_auth:(\d+)`)
)

func readRedisStats(t *testing.T, admin *redis.Client) redisStats {
	t.Helper()
	info, err := admin.Info(ctxTimeout(t), "commandstats", "stats").Result()
	if err != nil {
		t.Fatal(err)
	}
	var s redisStats
	if m := cmdstatAuthRe.FindStringSubmatch(info); m != nil {
		calls, _ := strconv.Atoi(m[1])
		rejected, _ := strconv.Atoi(m[2])
		failed, _ := strconv.Atoi(m[3])
		s.authCalls, s.authFailed = calls, rejected+failed
	}
	if m := deniedAuthRe.FindStringSubmatch(info); m != nil {
		s.denied, _ = strconv.Atoi(m[1])
	}
	return s
}

func waitLong(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", d, what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Redis: TLS only, an ACL user named by the Object ID. The streaming
// re-auth is proven on a real server: the pooled connection signs in with
// token 1, token 1 is then removed from the ACL, and before the (short)
// token expires Comporta sends AUTH with token 2 on that same connection.
// Redis does not drop a signed-in connection when its password is removed,
// so the proof is the server's own counters: an AUTH call more, no AUTH
// failure, same client id, still answering. Azure would drop the connection
// at expiry instead; that part is Azure's and is not reproduced here.
func TestLiveEntraRedis(t *testing.T) {
	dsn, env := liveEntraEnv(t, "COMPORTA_TEST_ENTRA_REDIS", "COMPORTA_TEST_ENTRA_REDIS_ADMIN", "COMPORTA_TEST_ENTRA_OBJECT_ID",
		"COMPORTA_TEST_ENTRA_REDIS_TOKEN1", "COMPORTA_TEST_ENTRA_REDIS_TOKEN2")
	oid, tok1, tok2 := env["COMPORTA_TEST_ENTRA_OBJECT_ID"], env["COMPORTA_TEST_ENTRA_REDIS_TOKEN1"], env["COMPORTA_TEST_ENTRA_REDIS_TOKEN2"]
	admin, adminOpts := liveRedisAdmin(t, env["COMPORTA_TEST_ENTRA_REDIS_ADMIN"], oid, tok1, tok2)

	m := newMock(t)
	// 20 s: inside MSAL's 5-minute window, so every refresh fetches a new
	// token, and the credentials refresh halfway, after 10 s.
	m.SetExpiresIn(20 * time.Second)
	var revoked atomic.Bool
	m.SetTokenFunc(func(_ string, n int) string {
		switch {
		case revoked.Load():
			return "eyJ0eXAiOiJKV1QifQ.revoked.s1gn"
		case n == 1:
			return tok1
		}
		return tok2
	})
	r := mockRegistry(t, m)
	// One connection, so the one that signed in with token 1 is the one
	// every later command runs on: its client id must not change.
	r.redisHook = func(o *redis.Options) { o.PoolSize = 1 }
	c := entraConn(model.Redis, dsn, secretEntra(oid))
	client, err := r.Redis(c)
	if err != nil {
		t.Fatal(err)
	}
	id := liveRedisSignedIn(t, client, m, oid)

	// Token 1 stops being accepted.
	liveRedisRevoke(t, admin, adminOpts, oid, tok1)
	after := liveRedisReauth(t, admin, client, m, id)

	// Control: a re-auth with a token Redis does not know shows up in the
	// same counters, so the check above would have caught a wrong token.
	revoked.Store(true)
	waitLong(t, "the refused re-auth", 45*time.Second, func() bool {
		_ = client.Get(ctxTimeout(t), "user:1").Err()
		return readRedisStats(t, admin).denied > after.denied
	})

	t.Run("token not in the ACL", func(t *testing.T) {
		bad := liveMock(t, "eyJ0eXAiOiJKV1QifQ.unknown.s1gn")
		err := mockRegistry(t, bad).Test(ctxTimeout(t), c)
		if err == nil || !strings.Contains(err.Error(), "WRONGPASS invalid username-password pair") {
			t.Fatalf("want Redis's refusal, got %v", err)
		}
	})
}

// liveRedisAdmin connects as the admin and makes both tokens valid, at the
// start and again at the end for the next run.
func liveRedisAdmin(t *testing.T, adminURL, oid, tok1, tok2 string) (*redis.Client, *redis.Options) {
	adminOpts, err := redis.ParseURL(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	admin := redis.NewClient(adminOpts)
	t.Cleanup(func() { _ = admin.Close() })
	restore := func() {
		if err := admin.Do(context.Background(), "ACL", "SETUSER", oid, "on", ">"+tok1, ">"+tok2).Err(); err != nil {
			t.Errorf("restoring the ACL: %v", err)
		}
	}
	restore()
	t.Cleanup(restore)
	return admin, adminOpts
}

// liveRedisSignedIn checks the first sign-in (the Object ID, token 1, the
// Redis scope) and returns the connection's client id.
func liveRedisSignedIn(t *testing.T, client *redis.Client, m *entramock.Server, oid string) int64 {
	ctx := ctxTimeout(t)
	if who, err := client.Do(ctx, "ACL", "WHOAMI").Text(); err != nil || who != oid {
		t.Fatalf("ACL WHOAMI: %q %v", who, err)
	}
	id, err := client.ClientID(ctx).Result()
	if err != nil {
		t.Fatal(err)
	}
	if m.Issued() != 1 {
		t.Fatalf("the first connection should have used token 1; issued %d", m.Issued())
	}
	assertScopes(t, m, scopeRedis)
	return id
}

// liveRedisRevoke removes token 1 from the ACL and checks a new sign-in
// with it is refused.
func liveRedisRevoke(t *testing.T, admin *redis.Client, adminOpts *redis.Options, oid, tok1 string) {
	ctx := ctxTimeout(t)
	if err := admin.Do(ctx, "ACL", "SETUSER", oid, "<"+tok1).Err(); err != nil {
		t.Fatal(err)
	}
	probe := redis.NewClient(&redis.Options{Addr: adminOpts.Addr, TLSConfig: adminOpts.TLSConfig, Username: oid, Password: tok1})
	err := probe.Ping(ctx).Err()
	_ = probe.Close()
	if err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Fatalf("token 1 must be refused once removed from the ACL, got %v", err)
	}
}

// liveRedisReauth waits for AUTH with token 2 on the pooled connection and
// checks it succeeded on that same connection.
func liveRedisReauth(t *testing.T, admin, client *redis.Client, m *entramock.Server, id int64) redisStats {
	ctx := ctxTimeout(t)
	before := readRedisStats(t, admin)
	waitLong(t, "AUTH with token 2 on the pooled connection", 45*time.Second, func() bool {
		// go-redis re-authenticates a connection while it is idle in the
		// pool; using it lets the pool hook run.
		if err := client.Get(ctxTimeout(t), "user:1").Err(); err != nil {
			t.Logf("GET while waiting: %v", err)
		}
		return readRedisStats(t, admin).authCalls > before.authCalls
	})
	after := readRedisStats(t, admin)
	if after.authFailed != before.authFailed || after.denied != before.denied {
		t.Fatalf("the re-auth must succeed, and only token 2 is valid now: before %+v after %+v", before, after)
	}
	if m.Issued() < 2 {
		t.Fatalf("issued %d tokens", m.Issued())
	}
	if got, err := client.ClientID(ctx).Result(); err != nil || got != id {
		t.Fatalf("the same connection must keep working: client id %d -> %d (%v)", id, got, err)
	}
	if v, err := client.Get(ctx, "user:1").Result(); err != nil || v != "ana" {
		t.Fatalf("GET after the re-auth: %q %v", v, err)
	}
	return after
}

// SQL Server cannot validate an Entra token without Azure (or Azure Arc),
// so this only proves Comporta's side: the token comes from Entra for the
// database.windows.net audience and goes in the login, over TLS verified
// against the test CA, and the refusal is the server's.
func TestLiveEntraSQLServer(t *testing.T) {
	dsn, env := liveEntraEnv(t, "COMPORTA_TEST_ENTRA_SQLSERVER", "COMPORTA_TEST_ENTRA_TOKEN1")
	m := liveMock(t, env["COMPORTA_TEST_ENTRA_TOKEN1"])
	r := mockRegistry(t, m)
	c := entraConn(model.SQLServer, dsn, secretEntra(""))
	err := r.Test(ctxTimeout(t), c)
	t.Logf("SQL Server answered: %v", err)
	if err == nil {
		t.Fatal("SQL Server outside Azure cannot accept an Entra token; the login should fail")
	}
	var te *EntraTokenError
	if errors.As(err, &te) {
		t.Fatalf("the failure must be the server's, not getting the token: %v", err)
	}
	assertScopes(t, m, scopeSQLServer)
	var se mssql.Error
	if !errors.As(err, &se) {
		t.Fatalf("want a SQL Server error (the server refused the login), got %T: %v", err, err)
	}
	t.Logf("SQL Server error %d: %s", se.Number, se.Message)
}
