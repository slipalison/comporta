package entramock

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- x5t is defined as the SHA-1 thumbprint (RFC 7515); used only to match it
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// Certificate is a self-signed certificate and its RSA private key, as an
// app registration would hold for certificate credentials.
type Certificate struct {
	CertPEM []byte
	KeyPEM  []byte // unencrypted PKCS#8 ("PRIVATE KEY")
	Cert    *x509.Certificate
	Key     *rsa.PrivateKey
}

// PEM is the certificate followed by its private key: the form Comporta
// takes for a certificate credential.
func (c Certificate) PEM() string { return string(c.CertPEM) + string(c.KeyPEM) }

// NewCertificate generates a self-signed RSA certificate for tests.
func NewCertificate(commonName string) (Certificate, error) {
	return newCertificate(commonName, nil, nil)
}

func newCertificate(commonName string, dnsNames []string, ips []net.IP) (Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return Certificate{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Certificate{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Certificate{}, err
	}
	return Certificate{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
		Cert:    cert,
		Key:     key,
	}, nil
}

// thumbprints returns the SHA-256 (x5t#S256) and SHA-1 (x5t) digests of the
// certificate, the values a client assertion's header names it by.
func thumbprints(cert *x509.Certificate) (s256, s1 []byte) {
	a := sha256.Sum256(cert.Raw)
	b := sha1.Sum(cert.Raw) // #nosec G401 -- see the import
	return a[:], b[:]
}

// NewServerCertificate generates a self-signed certificate valid for the
// given host names and IP addresses, for test servers (a TLS Redis, say).
func NewServerCertificate(hosts ...string) (Certificate, error) {
	var names []string
	var ips []net.IP
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			names = append(names, h)
		}
	}
	cn := "entramock"
	if len(hosts) > 0 {
		cn = hosts[0]
	}
	return newCertificate(cn, names, ips)
}
