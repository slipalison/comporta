package entramock

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

const (
	tenant   = "contoso.onmicrosoft.com"
	clientID = "11111111-2222-3333-4444-555555555555"
	pgScope  = "https://ossrdbms-aad.database.windows.net/.default"
)

func newMock(t *testing.T) *Server {
	t.Helper()
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func clientOptions(m *Server) azcore.ClientOptions {
	return azcore.ClientOptions{
		Cloud:     cloud.Configuration{ActiveDirectoryAuthorityHost: m.AuthorityHost()},
		Transport: m.Client(),
	}
}

func getToken(t *testing.T, cred azcore.TokenCredential, scope string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{scope}})
	return tok.Token, err
}

func TestSecretCredential(t *testing.T) {
	m := newMock(t)
	m.SetTenant(tenant)
	m.AllowSecret(clientID, "right~secret")
	m.SetTokenFunc(func(scope string, n int) string { return scope + "#" + string(rune('0'+n)) })

	cred, err := azidentity.NewClientSecretCredential(tenant, clientID, "right~secret",
		&azidentity.ClientSecretCredentialOptions{ClientOptions: clientOptions(m), DisableInstanceDiscovery: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := getToken(t, cred, pgScope)
	if err != nil || tok != pgScope+"#1" {
		t.Fatalf("token %q, %v", tok, err)
	}
	// Cached: a 1 hour token is not requested again.
	if tok, err = getToken(t, cred, pgScope); err != nil || tok != pgScope+"#1" || m.Issued() != 1 {
		t.Fatalf("second call %q %v, issued %d", tok, err, m.Issued())
	}
	var paths []string
	for _, r := range m.Requests() {
		paths = append(paths, r.Method+" "+r.Path)
		if strings.Contains(r.Path, "token") && (r.Credential != "secret" || r.Scope != pgScope || r.ClientID != clientID || r.GrantType != "client_credentials") {
			t.Errorf("token request logged as %+v", r)
		}
	}
	want := "GET /" + tenant + "/v2.0/.well-known/openid-configuration,POST /" + tenant + "/oauth2/v2.0/token"
	if strings.Join(paths, ",") != want {
		t.Errorf("requests %v, want %s", paths, want)
	}

	bad, _ := azidentity.NewClientSecretCredential(tenant, clientID, "wrong",
		&azidentity.ClientSecretCredentialOptions{ClientOptions: clientOptions(m), DisableInstanceDiscovery: true})
	_, err = getToken(t, bad, pgScope)
	var afe *azidentity.AuthenticationFailedError
	if !errors.As(err, &afe) || afe.RawResponse.StatusCode != http.StatusUnauthorized || !strings.Contains(err.Error(), "AADSTS7000215") {
		t.Fatalf("wrong secret: %v", err)
	}
	other, _ := azidentity.NewClientSecretCredential("fabrikam.onmicrosoft.com", clientID, "right~secret",
		&azidentity.ClientSecretCredentialOptions{ClientOptions: clientOptions(m), DisableInstanceDiscovery: true})
	if _, err = getToken(t, other, pgScope); err == nil || !strings.Contains(err.Error(), "AADSTS90002") {
		t.Fatalf("wrong tenant: %v", err)
	}
}

// Without DisableInstanceDiscovery MSAL asks login.microsoftonline.com about
// the authority first; Client sends that to the mock as well.
func TestInstanceDiscovery(t *testing.T) {
	m := newMock(t)
	m.AllowSecret(clientID, "s")
	cred, err := azidentity.NewClientSecretCredential(tenant, clientID, "s",
		&azidentity.ClientSecretCredentialOptions{ClientOptions: clientOptions(m)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := getToken(t, cred, "https://redis.azure.com/.default"); err != nil {
		t.Fatal(err)
	}
	reqs := m.Requests()
	if len(reqs) < 3 || reqs[0].Path != "/common/discovery/instance" || reqs[len(reqs)-1].Status != http.StatusOK {
		t.Fatalf("requests: %+v", reqs)
	}
}

func TestCertificateCredential(t *testing.T) {
	m := newMock(t)
	c, err := NewCertificate("comporta-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AllowCertificate(clientID, []byte(c.PEM())); err != nil {
		t.Fatal(err)
	}
	certs, key, err := azidentity.ParseCertificates([]byte(c.PEM()), nil)
	if err != nil {
		t.Fatal(err)
	}
	opts := &azidentity.ClientCertificateCredentialOptions{ClientOptions: clientOptions(m), DisableInstanceDiscovery: true}
	cred, err := azidentity.NewClientCertificateCredential(tenant, clientID, certs, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := getToken(t, cred, "https://database.windows.net/.default"); err != nil || tok != "mock-token-1" {
		t.Fatalf("token %q %v", tok, err)
	}
	if r := m.Requests()[1]; r.Credential != "certificate" || r.Status != http.StatusOK {
		t.Fatalf("logged %+v", r)
	}

	// Another key, same client: the thumbprint does not match.
	other, _ := NewCertificate("other")
	certs2, key2, _ := azidentity.ParseCertificates([]byte(other.PEM()), nil)
	cred2, _ := azidentity.NewClientCertificateCredential(tenant, clientID, certs2, key2, opts)
	if _, err := getToken(t, cred2, "https://database.windows.net/.default"); err == nil || !strings.Contains(err.Error(), "AADSTS700027") {
		t.Fatalf("unregistered certificate: %v", err)
	}
	// azidentity refuses a certificate with someone else's key, so the
	// signature check is exercised with hand-made assertions.
	endpoint := "https://login.example/t/oauth2/v2.0/token"
	now := time.Now().Unix()
	claims := map[string]any{"aud": endpoint, "iss": clientID, "sub": clientID, "exp": now + 600, "nbf": now, "jti": "1"}
	s256, _ := thumbprints(c.Cert)
	x5t := base64.StdEncoding.EncodeToString(s256)
	if f, d := verifyAssertion(sign(t, c.Key, x5t, claims), c.Cert, clientID, endpoint); f != nil {
		t.Fatalf("valid assertion refused: %s", d)
	}
	if f, d := verifyAssertion(sign(t, other.Key, x5t, claims), c.Cert, clientID, endpoint); f == nil || d != "Invalid signature." {
		t.Fatalf("forged signature: %v %s", f, d)
	}
	claims["aud"] = "https://elsewhere/token"
	if f, _ := verifyAssertion(sign(t, c.Key, x5t, claims), c.Cert, clientID, endpoint); f == nil {
		t.Fatal("wrong audience accepted")
	}
	claims["aud"], claims["exp"] = endpoint, now-3600
	if f, _ := verifyAssertion(sign(t, c.Key, x5t, claims), c.Cert, clientID, endpoint); f == nil || f.Code != 700024 {
		t.Fatalf("expired assertion: %v", f)
	}
	claims["exp"], claims["iss"] = now+600, "someone-else"
	if f, _ := verifyAssertion(sign(t, c.Key, x5t, claims), c.Cert, clientID, endpoint); f == nil || f.Code != 700021 {
		t.Fatalf("wrong issuer: %v", f)
	}
}

// sign makes a PS256 client assertion with the given thumbprint header.
func sign(t *testing.T, key *rsa.PrivateKey, x5t string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	signing := enc(map[string]string{"alg": "PS256", "typ": "JWT", "x5t#S256": x5t}) + "." + enc(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestChecksAndFailureMode(t *testing.T) {
	m := newMock(t)
	m.AllowSecret(clientID, "s")
	opts := &azidentity.ClientSecretCredentialOptions{ClientOptions: clientOptions(m), DisableInstanceDiscovery: true}
	cred, _ := azidentity.NewClientSecretCredential(tenant, clientID, "s", opts)
	if _, err := getToken(t, cred, "https://storage.azure.com/.default"); err == nil || !strings.Contains(err.Error(), "AADSTS500011") {
		t.Fatalf("unknown resource: %v", err)
	}
	if _, err := getToken(t, cred, "https://database.windows.net/user_impersonation"); err == nil || !strings.Contains(err.Error(), "AADSTS1002012") {
		t.Fatalf("scope without /.default: %v", err)
	}
	unknown, _ := azidentity.NewClientSecretCredential(tenant, "99999999-2222-3333-4444-555555555555", "s", opts)
	if _, err := getToken(t, unknown, pgScope); err == nil || !strings.Contains(err.Error(), "AADSTS700016") {
		t.Fatalf("unknown client: %v", err)
	}
	m.Fail(&Failure{http.StatusBadRequest, "invalid_client", 7000222, "The provided client secret keys for app '%s' are expired."})
	if _, err := getToken(t, cred, pgScope); err == nil || !strings.Contains(err.Error(), "AADSTS7000222: The provided client secret keys for app '"+clientID+"' are expired.") {
		t.Fatalf("failure mode: %v", err)
	}
	m.Fail(nil)
	m.SetExpiresIn(2 * time.Minute)
	for range 2 {
		if _, err := getToken(t, cred, pgScope); err != nil {
			t.Fatal(err)
		}
	}
	if m.Issued() != 2 {
		t.Fatalf("short-lived tokens must not be cached by MSAL: issued %d", m.Issued())
	}
	if err := m.AllowCertificate(clientID, []byte("nothing")); err == nil {
		t.Fatal("a PEM without a certificate must be refused")
	}
}
