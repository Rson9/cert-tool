package site

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/config"
)

func testCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "api.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestReusableCertificate(t *testing.T) {
	cfg := &config.Config{CertDir: t.TempDir()}
	domain := "api.example.com"
	certPath, keyPath := CertFilePaths(cfg.CertDir, domain)
	certPEM := testCertPEM(t, time.Now().Add(48*time.Hour))
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	meta := &acme.CertMeta{
		Domain:      domain,
		SANs:        []string{"www.example.com"},
		DNSProvider: "cloudflare",
		IssuedAt:    time.Now(),
		CertURL:     "https://example.test/cert/1",
	}
	if err := acme.SaveCertMeta(cfg.CertDir, meta); err != nil {
		t.Fatal(err)
	}

	spec := SiteSpec{Domain: domain, SANs: []string{"www.example.com"}, DNSProvider: "cloudflare"}
	if _, _, _, ok := reusableCertificate(cfg, spec, certPath, keyPath); !ok {
		t.Fatal("matching certificate should be reusable")
	}

	// SAN or provider changes must force re-issuance.
	spec.SANs = []string{"other.example.com"}
	if _, _, _, ok := reusableCertificate(cfg, spec, certPath, keyPath); ok {
		t.Error("certificate with different SANs must not be reused")
	}
	spec.SANs = []string{"www.example.com"}
	spec.Staging = true
	if _, _, _, ok := reusableCertificate(cfg, spec, certPath, keyPath); ok {
		t.Error("certificate with different staging flag must not be reused")
	}

	// Expired certificates must force re-issuance.
	expired := testCertPEM(t, time.Now().Add(-time.Hour))
	if err := os.WriteFile(certPath, expired, 0644); err != nil {
		t.Fatal(err)
	}
	spec.Staging = false
	if _, _, _, ok := reusableCertificate(cfg, spec, certPath, keyPath); ok {
		t.Error("expired certificate must not be reused")
	}
}

func TestSiteSpecNormalize(t *testing.T) {
	cfg := &config.Config{BaseDomain: "example.com", DefaultPort: 8080}

	spec := SiteSpec{Domain: "api"}
	if err := spec.Normalize(cfg); err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	if spec.Domain != "api.example.com" {
		t.Errorf("short domain not expanded: %q", spec.Domain)
	}
	if spec.Upstream != "http://127.0.0.1:8080" {
		t.Errorf("default upstream = %q", spec.Upstream)
	}

	wildcard := SiteSpec{Domain: "*.example.com"}
	if err := wildcard.Normalize(cfg); err == nil {
		t.Error("wildcard without DNS provider should fail")
	}
	wildcard.DNSProvider = "cloudflare"
	if err := wildcard.Normalize(cfg); err != nil {
		t.Errorf("wildcard with DNS provider should pass: %v", err)
	}

	injection := SiteSpec{Domain: "api.example.com", Upstream: "http://x; include /etc/passwd"}
	if err := injection.Normalize(cfg); err == nil {
		t.Error("injected upstream should be rejected")
	}
}

func TestReusableWildcard(t *testing.T) {
	cfg := &config.Config{CertDir: t.TempDir()}
	wildcard := "*.example.com"
	certPath, keyPath := CertFilePaths(cfg.CertDir, wildcard)
	if err := os.WriteFile(certPath, testCertPEM(t, time.Now().Add(48*time.Hour)), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := acme.SaveCertMeta(cfg.CertDir, &acme.CertMeta{
		Domain: wildcard, IssuedAt: time.Now(), CertURL: "https://example.test/wildcard",
	}); err != nil {
		t.Fatal(err)
	}

	spec := SiteSpec{Domain: "api.example.com"}
	if got, _, _, ok := reusableWildcard(cfg, spec); !ok || got != wildcard {
		t.Fatalf("reusableWildcard = (%q, %v), want (%q, true)", got, ok, wildcard)
	}

	// SANs covered by the same wildcard are fine.
	spec.SANs = []string{"www.example.com"}
	if _, _, _, ok := reusableWildcard(cfg, spec); !ok {
		t.Error("wildcard should cover sibling SAN")
	}

	// A SAN outside the wildcard forces a dedicated certificate.
	spec.SANs = []string{"www.other.com"}
	if _, _, _, ok := reusableWildcard(cfg, spec); ok {
		t.Error("wildcard must not be reused when a SAN is outside it")
	}

	// Deeper subdomain needs *.b.example.com, not *.example.com.
	if _, _, _, ok := reusableWildcard(cfg, SiteSpec{Domain: "a.b.example.com"}); ok {
		t.Error("*.example.com must not cover a.b.example.com")
	}

	// Staging mismatch or expired wildcard disables reuse.
	spec = SiteSpec{Domain: "api.example.com", Staging: true}
	if _, _, _, ok := reusableWildcard(cfg, spec); ok {
		t.Error("staging mismatch must not reuse production wildcard")
	}
	spec.Staging = false
	if err := os.WriteFile(certPath, testCertPEM(t, time.Now().Add(-time.Hour)), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := reusableWildcard(cfg, spec); ok {
		t.Error("expired wildcard must not be reused")
	}
}

func TestWildcardCovers(t *testing.T) {
	cases := []struct {
		wildcard, domain string
		want             bool
	}{
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", "example.com", false},
		{"*.example.com", "api.other.com", false},
	}
	for _, c := range cases {
		if got := wildcardCovers(c.wildcard, c.domain); got != c.want {
			t.Errorf("wildcardCovers(%q, %q) = %v, want %v", c.wildcard, c.domain, got, c.want)
		}
	}
}
