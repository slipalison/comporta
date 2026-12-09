package db

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/microsoft/go-mssqldb/msdsn"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/auth"

	"github.com/slipalison/comporta/internal/model"
)

// EntraOptions configures how service principals reach Microsoft Entra ID.
// The zero value is production: the Azure public cloud, or the authority in
// AZURE_AUTHORITY_HOST (sovereign clouds), which azidentity reads itself.
// Tests and the live harness point it at internal/entramock.
type EntraOptions struct {
	ClientOptions azcore.ClientOptions
	// DisableInstanceDiscovery skips MSAL's metadata request to
	// login.microsoftonline.com: for private clouds and local mocks only.
	DisableInstanceDiscovery bool
}

// Access token audiences of the Azure databases.
const (
	scopeSQLServer = "https://database.windows.net/.default"
	// Azure Database for PostgreSQL and for MySQL share the OSS RDBMS audience.
	scopeOSSRDBMS = "https://ossrdbms-aad.database.windows.net/.default"
	scopeRedis    = "https://redis.azure.com/.default"
)

func entraScope(t model.DBType) string {
	switch t {
	case model.SQLServer:
		return scopeSQLServer
	case model.Postgres, model.MySQL:
		return scopeOSSRDBMS
	case model.Redis:
		return scopeRedis
	}
	return ""
}

// Validation errors of an Entra ID connection, for the UI to map to fields.
var (
	ErrEntraUnsupported = errors.New("this database type does not support Microsoft Entra ID sign-in")
	ErrEntraMissing     = errors.New("the Microsoft Entra ID settings are missing")
	ErrEntraDSNPassword = errors.New("with Microsoft Entra ID the connection string must not have a user or password: the access token is the password")
	ErrEntraTLS         = errors.New("the connection must use TLS with the server's certificate verified: Microsoft Entra ID sends the access token as the password")
	ErrEntraUsername    = errors.New("enter the database user created for the service principal")
	ErrEntraObjectID    = errors.New("on Redis the user is the Object ID of the service principal: a GUID")
	ErrEntraCertificate = errors.New("the certificate must be a PEM with the certificate and its unencrypted RSA private key")
)

// CheckEntraCertificate reports whether pemData is usable as a certificate
// credential: at least one certificate and the RSA private key that matches
// the first one, not encrypted (Comporta has nowhere to keep a passphrase).
func CheckEntraCertificate(pemData string) error {
	_, _, err := parseEntraCertificate(pemData)
	return err
}

func parseEntraCertificate(pemData string) ([]*x509.Certificate, *rsa.PrivateKey, error) {
	certs, key, err := azidentity.ParseCertificates([]byte(pemData), nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrEntraCertificate, err)
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		// MSAL signs the client assertion with PS256.
		return nil, nil, fmt.Errorf("%w: the private key is not RSA", ErrEntraCertificate)
	}
	pub, ok := certs[0].PublicKey.(*rsa.PublicKey)
	if !ok || !pub.Equal(&rsaKey.PublicKey) {
		return nil, nil, fmt.Errorf("%w: the private key does not belong to the certificate", ErrEntraCertificate)
	}
	return certs, rsaKey, nil
}

func newEntraCredential(e *model.Entra, o EntraOptions) (azcore.TokenCredential, error) {
	if e == nil {
		return nil, ErrEntraMissing
	}
	switch e.Credential {
	case model.EntraSecret:
		return azidentity.NewClientSecretCredential(e.TenantID, e.ClientID, e.Secret,
			&azidentity.ClientSecretCredentialOptions{ClientOptions: o.ClientOptions, DisableInstanceDiscovery: o.DisableInstanceDiscovery})
	case model.EntraCertificate:
		certs, key, err := parseEntraCertificate(e.Secret)
		if err != nil {
			return nil, err
		}
		return azidentity.NewClientCertificateCredential(e.TenantID, e.ClientID, certs, key,
			&azidentity.ClientCertificateCredentialOptions{ClientOptions: o.ClientOptions, DisableInstanceDiscovery: o.DisableInstanceDiscovery})
	}
	return nil, fmt.Errorf("unknown Entra ID credential %q: use %q or %q", e.Credential, model.EntraSecret, model.EntraCertificate)
}

// entraToken gets access tokens for one database. The credential caches
// them (in memory, per handle) and fetches a new one when the cached token
// is within 5 minutes of expiring.
type entraToken struct {
	cred  azcore.TokenCredential
	scope string
}

func (t entraToken) get(ctx context.Context) (azcore.AccessToken, error) {
	tok, err := t.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{t.scope}})
	if err != nil {
		return tok, entraError(err)
	}
	return tok, nil
}

// token is the shape the SQL Server driver asks for.
func (t entraToken) token(ctx context.Context) (string, error) {
	tok, err := t.get(ctx)
	return tok.Token, err
}

// EntraTokenError is a failure to get an access token. Its message is the
// useful line of azidentity's multi-line report (the AADSTS code and text);
// the full error is still reachable with errors.Unwrap.
type EntraTokenError struct {
	Msg string
	Err error
}

func (e *EntraTokenError) Error() string { return "Entra ID: could not get a token: " + e.Msg }
func (e *EntraTokenError) Unwrap() error { return e.Err }

var (
	// In azidentity's report the response body is indented JSON, so the
	// description ends at its closing quote or at its escaped \r\n.
	aadstsRe       = regexp.MustCompile(`AADSTS\d+:[^"\\\r\n]*`)
	troubleshootRe = regexp.MustCompile(`\.?\s*To troubleshoot, visit \S+`)
)

func entraError(err error) error {
	msg := err.Error()
	if m := aadstsRe.FindString(msg); m != "" {
		msg = m
	} else {
		msg, _, _ = strings.Cut(msg, "\n")
		msg = troubleshootRe.ReplaceAllString(msg, "")
	}
	return &EntraTokenError{Msg: strings.TrimSpace(msg), Err: err}
}

func isURL(dsn string) bool {
	scheme, _, ok := strings.Cut(dsn, "://")
	return ok && !strings.ContainsAny(scheme, " =;")
}

// An Entra ID connection string is parsed once, by its driver, into the
// config Comporta connects with. The TLS checks and the server a saved
// secret is tied to (EntraServer) are read from that same config: a second
// parser (net/url, say) could see another host in the same string. Defaults
// are added as text for the same reason, never by re-encoding the string.

var (
	pgKVSSLMode  = regexp.MustCompile(`(?i)(?:^|\s)sslmode\s*=`)
	pgKVPassword = regexp.MustCompile(`(?i)(?:^|\s)password\s*=`)
)

const pgVerifyFull = "sslmode=verify-full"

// postgresEntraParse is the config pgx connects with: the connection string
// with sslmode=verify-full added when it sets no sslmode.
func postgresEntraParse(dsn string) (*pgx.ConnConfig, error) {
	return pgx.ParseConfig(withPGSSLMode(dsn))
}

// withPGSSLMode adds sslmode=verify-full to a connection string that has no
// sslmode. In a URL the query is found the way pgx finds it: after the user
// info, which pgx ends at the first '@' before any '/'.
func withPGSSLMode(dsn string) string {
	if !isURL(dsn) {
		if pgKVSSLMode.MatchString(dsn) {
			return dsn
		}
		return strings.TrimSpace(dsn) + " " + pgVerifyFull
	}
	_, rest, _ := strings.Cut(dsn, "://")
	if i := strings.IndexAny(rest, "@/"); i >= 0 && rest[i] == '@' {
		rest = rest[i+1:]
	}
	_, query, hasQuery := strings.Cut(rest, "?")
	switch {
	case !hasQuery:
		return dsn + "?" + pgVerifyFull
	case pgQueryHas(query, "sslmode"):
		return dsn
	case query == "" || strings.HasSuffix(query, "&"):
		return dsn + pgVerifyFull
	}
	return dsn + "&" + pgVerifyFull
}

func pgQueryHas(query, key string) bool {
	for pair := range strings.SplitSeq(query, "&") {
		k, _, _ := strings.Cut(pair, "=")
		if k, err := url.QueryUnescape(k); err == nil && k == key {
			return true
		}
	}
	return false
}

// pgHasPassword reports a password in the connection string. Only to tell
// the user: the token replaces any password before each sign-in.
func pgHasPassword(dsn string) bool {
	if !isURL(dsn) {
		return pgKVPassword.MatchString(dsn)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return false
	}
	_, has := u.User.Password()
	return has || u.Query().Has("password")
}

// postgresEntraConfig parses a PostgreSQL connection string for Entra ID:
// no password, and TLS with the server's certificate checked against its
// host name (sslmode=verify-full, added when sslmode is not set). The token
// is a bearer credential: sent to a server that is not checked, whoever sits
// in the middle could use it.
func postgresEntraConfig(dsn string) (*pgx.ConnConfig, error) {
	if pgHasPassword(dsn) {
		return nil, ErrEntraDSNPassword
	}
	cfg, err := postgresEntraParse(dsn)
	if err != nil {
		return nil, err
	}
	// Judged on what pgx will do, not on the text: a repeated key, a quoted
	// value or a service file all end up here.
	if !pgVerifiesServer(&cfg.Config) {
		return nil, fmt.Errorf("%w: use sslmode=verify-full, so the server's certificate is checked", ErrEntraTLS)
	}
	return cfg, nil
}

// pgVerifiesServer reports whether every attempt pgx makes (the host and its
// fallbacks) is over TLS with the certificate verified for the host name.
// verify-full is the only mode that does: disable has no TLS, allow and
// prefer fall back to plain text, require and verify-ca skip the name check.
func pgVerifiesServer(cfg *pgconn.Config) bool {
	if cfg.TLSConfig == nil || cfg.TLSConfig.InsecureSkipVerify {
		return false
	}
	for _, f := range cfg.Fallbacks {
		if f.TLSConfig == nil || f.TLSConfig.InsecureSkipVerify {
			return false
		}
	}
	return true
}

// pgBeforeConnect signs every new PostgreSQL connection in with a current
// token: Azure checks it only at login, so an open connection outlives it.
func pgBeforeConnect(tok entraToken, user string) func(context.Context, *pgx.ConnConfig) error {
	return func(ctx context.Context, cc *pgx.ConnConfig) error {
		t, err := tok.get(ctx)
		if err != nil {
			return err
		}
		cc.User, cc.Password = user, t.Token
		return nil
	}
}

// mysqlEntraConfig parses a MySQL connection string for Entra ID: no
// password, TLS on with the server's certificate verified (tls=true when it
// is not set). Azure takes the token through the cleartext auth plugin,
// allowed here only because TLS is.
func mysqlEntraConfig(dsn string) (*mysql.Config, error) {
	cfg, err := mysqlConfig(dsn)
	if err != nil {
		return nil, err
	}
	if cfg.Passwd != "" {
		return nil, ErrEntraDSNPassword
	}
	if cfg.TLSConfig == "" {
		cfg.TLSConfig = "true"
		cfg.TLS = nil // NewConnector builds it from TLSConfig, with the server name
	} else if cfg.TLS == nil || cfg.TLS.InsecureSkipVerify || cfg.AllowFallbackToPlaintext {
		// tls=false, preferred (plain text fallback) and skip-verify. The
		// driver refuses a name no one registered with RegisterTLSConfig,
		// and Comporta registers none.
		return nil, fmt.Errorf("%w: tls=%s (use tls=true, or leave it out)", ErrEntraTLS, cfg.TLSConfig)
	}
	cfg.AllowFallbackToPlaintext = false
	cfg.AllowCleartextPasswords = true
	return cfg, nil
}

func mysqlBeforeConnect(tok entraToken, user string) func(context.Context, *mysql.Config) error {
	return func(ctx context.Context, cfg *mysql.Config) error {
		t, err := tok.get(ctx)
		if err != nil {
			return err
		}
		cfg.User, cfg.Passwd = user, t.Token
		return nil
	}
}

// sqlserverEntraParse is the config the SQL Server driver connects with:
// the connection string with encrypt=true added when it has no encrypt
// (without it the driver also trusts any certificate).
func sqlserverEntraParse(dsn string) (msdsn.Config, error) {
	p, err := msdsn.Parse(dsn)
	if err != nil {
		return p, err
	}
	if _, ok := p.Parameters[msdsn.Encrypt]; ok {
		return p, nil
	}
	return msdsn.Parse(withMSSQLEncrypt(dsn))
}

func withMSSQLEncrypt(dsn string) string {
	const encrypt = msdsn.Encrypt + "=true"
	if !isURL(dsn) { // ADO (key=value;...) and odbc:
		return strings.TrimRight(strings.TrimSpace(dsn), ";") + ";" + encrypt
	}
	// The driver reads a URL with net/url: the query ends at a fragment.
	base, frag, hasFrag := strings.Cut(dsn, "#")
	switch {
	case !strings.Contains(base, "?"):
		base += "?" + encrypt
	case strings.HasSuffix(base, "?") || strings.HasSuffix(base, "&"):
		base += encrypt
	default:
		base += "&" + encrypt
	}
	if hasFrag {
		base += "#" + frag
	}
	return base
}

// sqlserverEntraConfig parses a SQL Server connection string for Entra ID:
// no user or password (the token carries the identity), encrypted
// (encrypt=true when it is not set) and the server's certificate verified
// for the server's name.
func sqlserverEntraConfig(dsn string) (msdsn.Config, error) {
	p, err := sqlserverEntraParse(dsn)
	if err != nil {
		return p, err
	}
	if p.User != "" || p.Password != "" {
		return p, ErrEntraDSNPassword
	}
	return p, mssqlVerifiesServer(p)
}

// mssqlVerifiesServer judges the TLS settings as the driver read them,
// whatever the spelling (TrustServerCertificate, "trust server
// certificate", yes, 1...). A pinned serverCertificate still checks the
// certificate; hostnameincertificate would accept one issued for another
// name, so it must be the server's own.
func mssqlVerifiesServer(p msdsn.Config) error {
	switch {
	case p.Encryption != msdsn.EncryptionRequired && p.Encryption != msdsn.EncryptionStrict:
		return fmt.Errorf("%w: encrypt=%s (use true or strict, or leave it out)", ErrEntraTLS, p.Parameters[msdsn.Encrypt])
	case p.TrustServerCertificate || p.TLSConfig == nil:
		return fmt.Errorf("%w: TrustServerCertificate=true skips checking the server's certificate (leave it out)", ErrEntraTLS)
	case !strings.EqualFold(p.TLSConfig.ServerName, p.Host):
		return fmt.Errorf("%w: hostnameincertificate=%s accepts a certificate issued for another name (leave it out)", ErrEntraTLS, p.TLSConfig.ServerName)
	}
	return nil
}

// redisEntraParse is the config go-redis connects with.
func redisEntraParse(dsn string) (*redis.Options, error) { return redis.ParseURL(dsn) }

// redisEntraOptions parses a Redis URL for Entra ID: rediss:// (Azure Redis
// only takes TLS) with the certificate verified, and no password.
func redisEntraOptions(dsn string) (*redis.Options, error) {
	opts, err := redisEntraParse(dsn)
	if err != nil {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(dsn)), "rediss://") {
			return nil, fmt.Errorf("%w: use a rediss:// URL", ErrEntraTLS)
		}
		return nil, err
	}
	if opts.TLSConfig == nil {
		return nil, fmt.Errorf("%w: use a rediss:// URL", ErrEntraTLS)
	}
	if opts.TLSConfig.InsecureSkipVerify {
		return nil, fmt.Errorf("%w: skip_verify turns off the server's certificate check (leave it out)", ErrEntraTLS)
	}
	if opts.Password != "" {
		return nil, ErrEntraDSNPassword
	}
	return opts, nil
}

// validateEntra checks an Entra ID connection without reaching Entra or the
// database.
func validateEntra(c model.Connection) error {
	if !c.Type.SupportsEntra() {
		return ErrEntraUnsupported
	}
	if c.Entra == nil {
		return ErrEntraMissing
	}
	if c.Entra.Credential == model.EntraCertificate {
		if err := CheckEntraCertificate(c.Entra.Secret); err != nil {
			return err
		}
	}
	var err error
	switch c.Type {
	case model.Postgres:
		_, err = postgresEntraConfig(c.DSN)
	case model.MySQL:
		_, err = mysqlEntraConfig(c.DSN)
	case model.SQLServer:
		_, err = sqlserverEntraConfig(c.DSN)
	case model.Redis:
		_, err = redisEntraOptions(c.DSN)
	}
	if err != nil {
		return err
	}
	return checkEntraUsername(c.Type, c.Entra.Username)
}

var objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// checkEntraUsername checks the user for the type, every time the
// connection is validated: a saved Entra ID setup kept across a change of
// type is checked for the new one. SQL Server takes no user (the token says
// who the app is); PostgreSQL and MySQL need the database user; Redis the
// Object ID of the service principal.
func checkEntraUsername(t model.DBType, user string) error {
	user = strings.TrimSpace(user)
	switch t {
	case model.SQLServer:
		return nil
	case model.Redis:
		if user == "" {
			return fmt.Errorf("%w: the Object ID of the service principal", ErrEntraUsername)
		}
		if !objectIDRe.MatchString(user) {
			return ErrEntraObjectID
		}
	default:
		if user == "" {
			return ErrEntraUsername
		}
	}
	return nil
}

// entraToken returns the token source for a connection, with a credential
// of its own: the token cache lives in it, one per pool.
func (r *Registry) entraToken(c model.Connection) (entraToken, error) {
	r.entraMu.Lock()
	o := r.entra
	r.entraMu.Unlock()
	cred, err := newEntraCredential(c.Entra, o)
	if err != nil {
		return entraToken{}, err
	}
	return entraToken{cred: cred, scope: entraScope(c.Type)}, nil
}

// openEntra opens a pool that signs in with Entra ID access tokens.
func (r *Registry) openEntra(c model.Connection) (*handle, error) {
	if err := validateEntra(c); err != nil {
		return nil, err
	}
	tok, err := r.entraToken(c)
	if err != nil {
		return nil, err
	}
	user := strings.TrimSpace(c.Entra.Username)
	switch c.Type {
	case model.Postgres:
		return openEntraPostgres(c.DSN, tok, user)
	case model.MySQL:
		return openEntraMySQL(c.DSN, tok, user)
	case model.SQLServer:
		return openEntraSQLServer(c.DSN, tok)
	case model.Redis:
		return r.openEntraRedis(c, tok, user)
	}
	return nil, ErrEntraUnsupported
}

func openEntraPostgres(dsn string, tok entraToken, user string) (*handle, error) {
	cfg, err := postgresEntraConfig(dsn)
	if err != nil {
		return nil, err
	}
	return &handle{sql: sqlPool(stdlib.OpenDB(*cfg, stdlib.OptionBeforeConnect(pgBeforeConnect(tok, user))))}, nil
}

func openEntraMySQL(dsn string, tok entraToken, user string) (*handle, error) {
	cfg, err := mysqlEntraConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.User = user
	if err := cfg.Apply(mysql.BeforeConnect(mysqlBeforeConnect(tok, user))); err != nil {
		return nil, err
	}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return &handle{sql: sqlPool(sql.OpenDB(conn))}, nil
}

func openEntraSQLServer(dsn string, tok entraToken) (*handle, error) {
	p, err := sqlserverEntraConfig(dsn)
	if err != nil {
		return nil, err
	}
	conn, err := mssql.NewSecurityTokenConnector(p, tok.token)
	if err != nil {
		return nil, err
	}
	return &handle{sql: sqlPool(sql.OpenDB(conn))}, nil
}

func (r *Registry) openEntraRedis(c model.Connection, tok entraToken, user string) (*handle, error) {
	opts, err := redisEntraOptions(c.DSN)
	if err != nil {
		return nil, err
	}
	creds := newRedisCredentials(tok, user, r.redisRefresh, r.log())
	redisDefaults(opts)
	opts.Username, opts.Password = "", ""
	opts.StreamingCredentialsProvider = creds
	if r.redisHook != nil {
		r.redisHook(opts)
	}
	client := redis.NewClient(opts)
	client.AddHook(reauthLog{log: r.log(), name: c.Name})
	return &handle{redis: client, prime: creds.Prime, closers: []func(){creds.Close}}, nil
}

// entraFingerprint identifies the sign-in settings, secret included, by a
// digest so the registry does not keep another copy of the secret.
func entraFingerprint(c model.Connection) string {
	if c.Auth != model.AuthEntra || c.Entra == nil {
		return string(c.Auth)
	}
	e := c.Entra
	sum := sha256.Sum256([]byte(strings.Join([]string{e.TenantID, e.ClientID, e.Credential, e.Secret, e.Username}, "\x00")))
	return string(c.Auth) + ":" + hex.EncodeToString(sum[:])
}

// redisRefresh is when the Redis credentials fetch the next token.
type redisRefresh struct {
	// lead: Azure Redis drops a connection whose token expires, unless it is
	// sent AUTH with a new one first; it asks for at least 3 minutes ahead.
	// 4 minutes is also inside MSAL's 5-minute window, so the credential
	// returns a new token instead of the cached one.
	lead time.Duration
	// floor is the shortest wait between refreshes (for tokens that live
	// less than lead) and retry the wait after a failed one.
	floor, retry time.Duration
}

var defaultRedisRefresh = redisRefresh{lead: 4 * time.Minute, floor: 10 * time.Second, retry: 15 * time.Second}

// redisCredentials is a go-redis StreamingCredentialsProvider: every pooled
// connection subscribes; before the token expires a new one is fetched and
// pushed to them, and go-redis sends AUTH <object id> <token> on each one
// (when it is idle) so Azure does not close it.
type redisCredentials struct {
	tok      entraToken
	username string
	timing   redisRefresh
	log      *slog.Logger

	mu        sync.Mutex
	listeners map[auth.CredentialsListener]struct{}
	last      auth.Credentials // the latest token, while it is fresh enough to hand out
	expires   time.Time
	running   bool
	done      chan struct{}
	closed    bool

	afterStop func() // tests: runs when the refresh loop has decided to stop
}

func newRedisCredentials(tok entraToken, username string, timing redisRefresh, log *slog.Logger) *redisCredentials {
	if timing == (redisRefresh{}) {
		timing = defaultRedisRefresh
	}
	if log == nil {
		log = slog.Default()
	}
	return &redisCredentials{tok: tok, username: username, timing: timing, log: log,
		listeners: map[auth.CredentialsListener]struct{}{}, done: make(chan struct{})}
}

// fetch gets a token within ctx: the credential's cached one while it has
// more than 5 minutes left.
func (p *redisCredentials) fetch(ctx context.Context) (auth.Credentials, error) {
	t, err := p.tok.get(ctx)
	if err != nil {
		return nil, err
	}
	creds := auth.NewBasicCredentials(p.username, t.Token)
	p.mu.Lock()
	p.last, p.expires = creds, t.ExpiresOn
	p.mu.Unlock()
	return creds, nil
}

// Prime fetches the first token within ctx (the connection test's timeout):
// go-redis subscribes without a context, and Subscribe then hands out this
// token instead of fetching one.
func (p *redisCredentials) Prime(ctx context.Context) error {
	_, err := p.fetch(ctx)
	return err
}

// current is the latest token while it is not yet due for refresh.
func (p *redisCredentials) current() auth.Credentials {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.last != nil && time.Until(p.expires) > p.timing.lead {
		return p.last
	}
	return nil
}

func (p *redisCredentials) Subscribe(l auth.CredentialsListener) (auth.Credentials, auth.UnsubscribeFunc, error) {
	creds := p.current()
	if creds == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		var err error
		if creds, err = p.fetch(ctx); err != nil {
			return nil, nil, err
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, nil, errors.New("redis: Entra ID credentials closed")
	}
	p.listeners[l] = struct{}{}
	if !p.running {
		p.running = true
		go p.refreshLoop()
	}
	unsubscribe := func() error {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.listeners, l)
		return nil
	}
	return creds, unsubscribe, nil
}

// Close stops the refreshes; the client is closing.
func (p *redisCredentials) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed {
		p.closed = true
		close(p.done)
	}
}

// nextRefresh is how long to wait before fetching the next token.
func (p *redisCredentials) nextRefresh() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	wait := time.Until(p.expires.Add(-p.timing.lead))
	if wait < p.timing.floor {
		// A token that lives less than lead: refresh halfway to expiry.
		wait = max(p.timing.floor, time.Until(p.expires)/2)
	}
	return wait
}

// listenersOrStop returns the subscribed connections or, when there are
// none, marks the loop stopped. Both in one critical section: a Subscribe
// either lands before (and is returned) or sees running false and starts a
// new loop.
func (p *redisCredentials) listenersOrStop() []auth.CredentialsListener {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.listeners) == 0 {
		p.running = false
		return nil
	}
	out := make([]auth.CredentialsListener, 0, len(p.listeners))
	for l := range p.listeners {
		out = append(out, l)
	}
	return out
}

func (p *redisCredentials) refreshLoop() {
	wait := p.nextRefresh()
	for {
		select {
		case <-p.done:
			return
		case <-time.After(wait):
		}
		listeners := p.listenersOrStop()
		if listeners == nil {
			// No connection left: stop until the next one subscribes.
			if p.afterStop != nil {
				p.afterStop()
			}
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		creds, err := p.fetch(ctx)
		cancel()
		if err != nil {
			// Logged once here, not handed to each connection: go-redis would
			// log it once per connection. The connections keep the current
			// token until it expires; the refresh is retried before that.
			p.log.Warn("Redis: could not refresh the Entra ID token; retrying", "retry", p.timing.retry, "err", err)
			wait = p.timing.retry
			continue
		}
		for _, l := range listeners {
			l.OnNext(creds)
		}
		wait = p.nextRefresh()
	}
}

// reauthLog reports in Comporta's log a Redis connection that failed to
// re-authenticate with a new token. go-redis runs that AUTH through the
// client's hooks and only prints the failure with its own logger; the first
// sign-in goes in the HELLO handshake, and its failure reaches the caller.
type reauthLog struct {
	log  *slog.Logger
	name string
}

func (reauthLog) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h reauthLog) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err != nil && cmd.Name() == "auth" {
			// Never the arguments: the token is one of them.
			h.log.Warn("Redis: re-authentication with a new Entra ID token failed", "connection", h.name, "err", err)
		}
		return err
	}
}

func (reauthLog) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
