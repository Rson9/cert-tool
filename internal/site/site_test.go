package site

import (
	"testing"

	"github.com/Rson9/cert-tool/internal/config"
)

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
