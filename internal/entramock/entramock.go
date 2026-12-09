// Package entramock is a local stand-in for the Microsoft Entra ID endpoints
// that MSAL (behind azidentity) calls for a service principal: tenant
// discovery, instance discovery and the v2.0 token endpoint, over TLS.
//
// It checks what Entra checks for the client credentials grant (grant type,
// client id, scope, the client secret or the signature of the certificate
// assertion) and answers with Entra's error format, so the code under test
// sees the same messages it would see from login.microsoftonline.com. The
// token it issues is whatever TokenFunc returns: a test database can take it
// as a password.
//
// Point azidentity at it with:
//
//	azidentity.ClientSecretCredentialOptions{ClientOptions: azcore.ClientOptions{
//		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
//		Transport: m.Client(),
//	}}
//
// Client routes every host to the mock, so instance discovery (which goes to
// login.microsoftonline.com unless DisableInstanceDiscovery is set) is served
// here too and nothing leaves the machine.
package entramock

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Scopes of the Azure databases Comporta signs in to; the mock accepts these
// unless AllowScope adds others.
var DefaultScopes = []string{
	"https://database.windows.net/.default",
	"https://ossrdbms-aad.database.windows.net/.default",
	"https://redis.azure.com/.default",
}

const assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Failure is an Entra error response. Code is the AADSTS number.
type Failure struct {
	Status  int    // HTTP status, 400 or 401
	Error   string // OAuth error, e.g. invalid_client
	Code    int    // AADSTS code, e.g. 7000215
	Message string // without the AADSTS prefix
}

// Errors Entra returns, for Fail and for the mock's own checks.
var (
	ErrInvalidSecret     = Failure{http.StatusUnauthorized, "invalid_client", 7000215, "Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID, for a secret added to app '%s'."}
	ErrUnknownClient     = Failure{http.StatusBadRequest, "unauthorized_client", 700016, "Application with identifier '%s' was not found in the directory 'mock'. This can happen if the application has not been installed by the administrator of the tenant or consented to by any user in the tenant."}
	ErrUnknownTenant     = Failure{http.StatusBadRequest, "invalid_request", 90002, "Tenant '%s' not found. Check to make sure you have the correct tenant ID and are signing into the correct cloud."}
	ErrBadGrant          = Failure{http.StatusBadRequest, "unsupported_grant_type", 70003, "The app requested an unsupported grant type '%s'."}
	ErrBadScope          = Failure{http.StatusBadRequest, "invalid_scope", 1002012, "The provided value for scope %s is not valid. Client credential flows must have a scope value with /.default suffixed to the resource identifier (application ID URI)."}
	ErrUnknownResource   = Failure{http.StatusBadRequest, "invalid_resource", 500011, "The resource principal named %s was not found in the tenant named mock."}
	ErrNoCredential      = Failure{http.StatusUnauthorized, "invalid_client", 7000216, "'client_assertion', 'client_secret' or 'request' is required for the 'client_credentials' grant type."}
	ErrBadAssertion      = Failure{http.StatusUnauthorized, "invalid_client", 700027, "Client assertion failed signature validation. %s"}
	ErrExpiredAssertion  = Failure{http.StatusUnauthorized, "invalid_client", 700024, "Client assertion is not within its valid time range. %s"}
	ErrAssertionAudience = Failure{http.StatusUnauthorized, "invalid_client", 700021, "Client assertion application identifier doesn't match 'client_id' parameter. %s"}
)

// Request is one call the mock received. Secrets are never recorded.
type Request struct {
	Time       time.Time
	Method     string
	Path       string
	Tenant     string
	GrantType  string
	ClientID   string
	Scope      string // the resource scope, without openid/profile/offline_access
	Credential string // "secret", "certificate" or ""
	Status     int
	Error      string // AADSTS code on failure, e.g. "AADSTS7000215"
}

// httpsScheme starts the URLs the mock hands out: MSAL takes only https.
const httpsScheme = "https://"

// Server is a running mock. All methods are safe for concurrent use.
type Server struct {
	srv  *httptest.Server
	cert Certificate

	mu        sync.Mutex
	tenant    string
	secrets   map[string]string
	certs     map[string]*x509.Certificate
	scopes    []string
	tokenFunc func(scope string, n int) string
	expiresIn time.Duration
	failure   *Failure
	issued    int
	requests  []Request
}

// New starts a mock on 127.0.0.1 with a fresh self-signed certificate.
// Call Close when done.
func New() (*Server, error) {
	cert, err := newCertificate("entramock", []string{"localhost", "login.microsoftonline.com", "login.microsoft.com"},
		[]net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback})
	if err != nil {
		return nil, err
	}
	m := &Server{
		cert:      cert,
		secrets:   map[string]string{},
		certs:     map[string]*x509.Certificate{},
		scopes:    slices.Clone(DefaultScopes),
		expiresIn: time.Hour,
		tokenFunc: func(scope string, n int) string { return fmt.Sprintf("mock-token-%d", n) },
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /common/discovery/instance", m.instanceDiscovery)
	mux.HandleFunc("GET /{tenant}/v2.0/.well-known/openid-configuration", m.openIDConfiguration)
	mux.HandleFunc("POST /{tenant}/oauth2/v2.0/token", m.token)
	m.srv = httptest.NewUnstartedServer(mux)
	tlsCert, err := tls.X509KeyPair(cert.CertPEM, cert.KeyPEM)
	if err != nil {
		return nil, err
	}
	m.srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	m.srv.StartTLS()
	return m, nil
}

// Close stops the server.
func (m *Server) Close() { m.srv.Close() }

// URL is the base URL, https://127.0.0.1:<port>.
func (m *Server) URL() string { return m.srv.URL }

// AuthorityHost is the value for cloud.Configuration.ActiveDirectoryAuthorityHost
// (or AZURE_AUTHORITY_HOST).
func (m *Server) AuthorityHost() string { return m.srv.URL + "/" }

// CertPEM is the server's certificate, for clients that must trust it
// (e.g. SSL_CERT_FILE for a Comporta process in a live test).
func (m *Server) CertPEM() []byte { return m.cert.CertPEM }

// Client is an HTTP client that trusts the mock and sends every request to
// it, whatever the host. It satisfies azcore's policy.Transporter.
func (m *Server) Client() *http.Client {
	base := m.srv.Client().Transport.(*http.Transport).Clone()
	addr := m.srv.Listener.Addr().String()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}
	base.DialTLSContext = nil
	return &http.Client{Transport: base, Timeout: 30 * time.Second}
}

// SetTenant makes the mock answer only for this tenant (a GUID or a domain);
// any other gets AADSTS90002. Empty, the default, accepts every tenant.
func (m *Server) SetTenant(tenant string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenant = tenant
}

// AllowSecret registers an app that authenticates with a client secret.
func (m *Server) AllowSecret(clientID, secret string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[clientID] = secret
}

// AllowCertificate registers an app that authenticates with the certificate
// in certPEM (the first CERTIFICATE block; a private key is ignored).
func (m *Server) AllowCertificate(clientID string, certPEM []byte) error {
	for {
		var block *pem.Block
		block, certPEM = pem.Decode(certPEM)
		if block == nil {
			return errors.New("entramock: no CERTIFICATE block")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		if _, ok := cert.PublicKey.(*rsa.PublicKey); !ok {
			return errors.New("entramock: only RSA certificates are supported")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		m.certs[clientID] = cert
		return nil
	}
}

// AllowScope accepts another resource scope ("<resource>/.default").
func (m *Server) AllowScope(scope string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scopes = append(m.scopes, scope)
}

// SetTokenFunc sets how access tokens are made: scope is the resource scope
// requested and n counts the tokens issued, from 1.
func (m *Server) SetTokenFunc(f func(scope string, n int) string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokenFunc = f
}

// SetExpiresIn sets the lifetime reported for new tokens (default 1 hour).
// MSAL treats a token that expires within 5 minutes as already expired, so a
// lifetime under 5 minutes makes every call fetch a new token.
func (m *Server) SetExpiresIn(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expiresIn = d
}

// Fail makes every token request fail with f; nil goes back to normal.
// Message may hold one %s, filled with the client id.
func (m *Server) Fail(f *Failure) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failure = f
}

// Requests returns a copy of the request log.
func (m *Server) Requests() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.requests)
}

// Issued is how many tokens the mock handed out.
func (m *Server) Issued() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.issued
}

func (m *Server) log(r Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r.Time = time.Now()
	m.requests = append(m.requests, r)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (m *Server) tenantOK(tenant string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tenant == "" || strings.EqualFold(m.tenant, tenant)
}

// instanceDiscovery answers https://login.microsoftonline.com/common/discovery/instance,
// which MSAL calls for an authority host it does not know, unless instance
// discovery is disabled.
func (m *Server) instanceDiscovery(w http.ResponseWriter, r *http.Request) {
	m.log(Request{Method: r.Method, Path: r.URL.Path, Status: http.StatusOK})
	authz, err := url.Parse(r.URL.Query().Get("authorization_endpoint"))
	if err != nil || authz.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_instance",
			"error_description": "AADSTS50049: Unknown or invalid instance."})
		return
	}
	tenant, _, _ := strings.Cut(strings.TrimPrefix(authz.Path, "/"), "/")
	host := authz.Host
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant_discovery_endpoint": httpsScheme + host + "/" + tenant + "/v2.0/.well-known/openid-configuration",
		"api-version":               "1.1",
		"metadata": []map[string]any{{
			"preferred_network": host, "preferred_cache": host, "aliases": []string{host},
		}},
	})
}

func (m *Server) openIDConfiguration(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("tenant")
	if !m.tenantOK(tenant) {
		m.fail(w, Request{Method: r.Method, Path: r.URL.Path, Tenant: tenant}, ErrUnknownTenant, tenant)
		return
	}
	m.log(Request{Method: r.Method, Path: r.URL.Path, Tenant: tenant, Status: http.StatusOK})
	base := httpsScheme + r.Host + "/" + tenant
	writeJSON(w, http.StatusOK, map[string]any{
		"token_endpoint":                        base + "/oauth2/v2.0/token",
		"authorization_endpoint":                base + "/oauth2/v2.0/authorize",
		"issuer":                                base + "/v2.0",
		"jwks_uri":                              base + "/discovery/v2.0/keys",
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt", "client_secret_basic"},
		"response_types_supported":              []string{"code", "id_token", "code id_token", "id_token token"},
		"tenant_region_scope":                   "SA",
	})
}

// fail writes an Entra error and logs it. arg fills the %s in the message.
func (m *Server) fail(w http.ResponseWriter, req Request, f Failure, arg string) {
	msg := f.Message
	if strings.Contains(msg, "%s") {
		msg = fmt.Sprintf(msg, arg)
	}
	req.Status, req.Error = f.Status, fmt.Sprintf("AADSTS%d", f.Code)
	m.log(req)
	now := time.Now().UTC()
	trace, corr := randomID(), randomID()
	writeJSON(w, f.Status, map[string]any{
		"error": f.Error,
		"error_description": fmt.Sprintf("AADSTS%d: %s\r\nTrace ID: %s\r\nCorrelation ID: %s\r\nTimestamp: %s",
			f.Code, msg, trace, corr, now.Format("2006-01-02 15:04:05Z")),
		"error_codes":    []int{f.Code},
		"timestamp":      now.Format("2006-01-02 15:04:05Z"),
		"trace_id":       trace,
		"correlation_id": corr,
		"error_uri":      fmt.Sprintf("https://login.microsoftonline.com/error?code=%d", f.Code),
	})
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// resourceScope drops the OIDC scopes MSAL always adds and returns the one
// resource scope left, or "" when there is not exactly one.
func resourceScope(raw string) string {
	var out []string
	for s := range strings.FieldsSeq(raw) {
		switch s {
		case "openid", "profile", "offline_access":
		default:
			out = append(out, s)
		}
	}
	if len(out) != 1 {
		return strings.Join(out, " ")
	}
	return out[0]
}

func (m *Server) token(w http.ResponseWriter, r *http.Request) {
	tenant := r.PathValue("tenant")
	req := Request{Method: r.Method, Path: r.URL.Path, Tenant: tenant}
	if err := r.ParseForm(); err != nil {
		m.fail(w, req, Failure{http.StatusBadRequest, "invalid_request", 900144, "The request body must contain the following parameter: 'grant_type'."}, "")
		return
	}
	req.GrantType = r.PostForm.Get("grant_type")
	req.ClientID = r.PostForm.Get("client_id")
	req.Scope = resourceScope(r.PostForm.Get("scope"))
	switch {
	case r.PostForm.Get("client_assertion") != "":
		req.Credential = "certificate"
	case r.PostForm.Get("client_secret") != "":
		req.Credential = "secret"
	}

	m.mu.Lock()
	failure := m.failure
	secret, hasSecret := m.secrets[req.ClientID]
	cert, hasCert := m.certs[req.ClientID]
	scopeOK := slices.Contains(m.scopes, req.Scope)
	m.mu.Unlock()

	switch {
	case failure != nil:
		m.fail(w, req, *failure, req.ClientID)
		return
	case !m.tenantOK(tenant):
		m.fail(w, req, ErrUnknownTenant, tenant)
		return
	case req.GrantType != "client_credentials":
		m.fail(w, req, ErrBadGrant, req.GrantType)
		return
	case !hasSecret && !hasCert:
		m.fail(w, req, ErrUnknownClient, req.ClientID)
		return
	case !strings.HasSuffix(req.Scope, "/.default"):
		m.fail(w, req, ErrBadScope, req.Scope)
		return
	case !scopeOK:
		m.fail(w, req, ErrUnknownResource, strings.TrimSuffix(req.Scope, "/.default"))
		return
	}

	switch req.Credential {
	case "secret":
		if !hasSecret || subtle.ConstantTimeCompare([]byte(secret), []byte(r.PostForm.Get("client_secret"))) != 1 {
			m.fail(w, req, ErrInvalidSecret, req.ClientID)
			return
		}
	case "certificate":
		if r.PostForm.Get("client_assertion_type") != assertionType {
			m.fail(w, req, Failure{http.StatusBadRequest, "invalid_request", 50027, "Invalid client_assertion_type '%s'."}, r.PostForm.Get("client_assertion_type"))
			return
		}
		if !hasCert {
			m.fail(w, req, ErrBadAssertion, "No certificate is registered for the application.")
			return
		}
		endpoint := httpsScheme + r.Host + r.URL.Path
		if f, detail := verifyAssertion(r.PostForm.Get("client_assertion"), cert, req.ClientID, endpoint); f != nil {
			m.fail(w, req, *f, detail)
			return
		}
	default:
		m.fail(w, req, ErrNoCredential, "")
		return
	}

	m.mu.Lock()
	m.issued++
	token := m.tokenFunc(req.Scope, m.issued)
	expires := int(m.expiresIn.Seconds())
	m.mu.Unlock()
	req.Status = http.StatusOK
	m.log(req)
	writeJSON(w, http.StatusOK, map[string]any{
		"token_type":     "Bearer",
		"expires_in":     expires,
		"ext_expires_in": expires,
		"access_token":   token,
	})
}

// assertionHeader and assertionClaims are the parts of a client assertion
// Entra checks.
type assertionHeader struct {
	Alg     string `json:"alg"`
	X5tS256 string `json:"x5t#S256"`
}

type assertionClaims struct {
	Aud string `json:"aud"`
	Iss string `json:"iss"`
	Sub string `json:"sub"`
	Exp int64  `json:"exp"`
	Nbf int64  `json:"nbf"`
	Jti string `json:"jti"`
}

// verifyAssertion checks a client assertion the way Entra does for a
// certificate credential, as MSAL signs it for an Entra authority: PS256,
// the header naming the registered certificate by its SHA-256 thumbprint
// (x5t#S256), and claims for this client and this token endpoint, within
// their validity. (MSAL uses RS256 with the SHA-1 x5t only for ADFS and
// dSTS, which the mock does not stand in for.)
func verifyAssertion(jwt string, cert *x509.Certificate, clientID, endpoint string) (*Failure, string) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return &ErrBadAssertion, "The assertion is not a JWS."
	}
	var header assertionHeader
	var claims assertionClaims
	if err := decodeSegment(parts[0], &header); err != nil {
		return &ErrBadAssertion, "The header cannot be read."
	}
	if err := decodeSegment(parts[1], &claims); err != nil {
		return &ErrBadAssertion, "The claims cannot be read."
	}
	if f, d := verifySignature(header, parts, cert); f != nil {
		return f, d
	}
	return verifyClaims(claims, clientID, endpoint)
}

func verifySignature(header assertionHeader, parts []string, cert *x509.Certificate) (*Failure, string) {
	if header.X5tS256 == "" {
		return &ErrBadAssertion, "The header has no x5t#S256."
	}
	if !sameThumbprint(header.X5tS256, thumbprint(cert)) {
		return &ErrBadAssertion, "The key was not found (x5t#S256 does not match a registered certificate)."
	}
	if header.Alg != "PS256" {
		return &ErrBadAssertion, fmt.Sprintf("Unsupported algorithm %q.", header.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return &ErrBadAssertion, "The signature is not base64url."
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	pub := cert.PublicKey.(*rsa.PublicKey)
	if rsa.VerifyPSS(pub, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) != nil {
		return &ErrBadAssertion, "Invalid signature."
	}
	return nil, ""
}

func verifyClaims(claims assertionClaims, clientID, endpoint string) (*Failure, string) {
	now := time.Now().Unix()
	const skew = 300
	switch {
	case claims.Iss != clientID || claims.Sub != clientID:
		return &ErrAssertionAudience, fmt.Sprintf("iss %q and sub %q must be the client id.", claims.Iss, claims.Sub)
	case claims.Aud != endpoint:
		return &ErrBadAssertion, fmt.Sprintf("The audience %q is not the token endpoint %q.", claims.Aud, endpoint)
	case claims.Exp == 0 || claims.Exp < now-skew:
		return &ErrExpiredAssertion, "The assertion has expired."
	case claims.Nbf > now+skew:
		return &ErrExpiredAssertion, "The assertion is not valid yet."
	case claims.Jti == "":
		return &ErrBadAssertion, "The assertion has no jti."
	}
	return nil, ""
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// sameThumbprint compares a thumbprint as MSAL writes it (standard base64)
// or as RFC 7515 defines it (base64url).
func sameThumbprint(got string, want []byte) bool {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(got); err == nil && subtle.ConstantTimeCompare(b, want) == 1 {
			return true
		}
	}
	return false
}
