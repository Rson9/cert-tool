package command

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/site"
)

func writeConf(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		CertDir:      t.TempDir(),
		NginxConfDir: t.TempDir(),
		WebrootDir:   t.TempDir(),
		Email:        "admin@example.com",
		BaseDomain:   "example.com",
		DefaultPort:  8080,
	}
}

func TestLoadManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cert-tool.yml")
	content := `email: admin@example.com
base_domain: example.com
default_port: 3000
dns_provider: cloudflare
sites:
  - domain: api
  - domain: foo.bar.com
    upstream: http://10.0.0.2:5000
  - domain: "*.example.com"
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	manifest, err := loadManifest(path)
	if err != nil {
		t.Fatalf("loadManifest failed: %v", err)
	}
	if len(manifest.Sites) != 3 {
		t.Fatalf("expected 3 sites, got %d", len(manifest.Sites))
	}
	if manifest.Sites[1].Upstream != "http://10.0.0.2:5000" {
		t.Errorf("site upstream = %q", manifest.Sites[1].Upstream)
	}
	// Manifest-level defaults propagate to sites.
	if manifest.Sites[0].DNSProvider != "cloudflare" {
		t.Errorf("default dns_provider not applied: %q", manifest.Sites[0].DNSProvider)
	}

	// Duplicate domains (after short-name expansion) must be rejected.
	dupPath := filepath.Join(dir, "dup.yml")
	dup := `email: admin@example.com
base_domain: example.com
sites:
  - domain: api
  - domain: api.example.com
`
	if err := os.WriteFile(dupPath, []byte(dup), 0644); err != nil {
		t.Fatal(err)
	}
	m, err := loadManifest(dupPath)
	if err != nil {
		t.Fatalf("loadManifest failed: %v", err)
	}
	cfg := &config.Config{BaseDomain: m.BaseDomain, Email: m.Email, DefaultPort: 8080}
	seen := map[string]bool{}
	duplicate := false
	for i := range m.Sites {
		if err := m.Sites[i].Normalize(cfg); err != nil {
			t.Fatalf("normalize failed: %v", err)
		}
		if seen[m.Sites[i].Domain] {
			duplicate = true
		}
		seen[m.Sites[i].Domain] = true
	}
	if !duplicate {
		t.Error("expected duplicate detection after expansion")
	}
}

func TestBuildPlan(t *testing.T) {
	cfg := testConfig(t)

	// Current state: one managed site with a changed upstream, one managed site
	// that will be deleted, and one foreign config that must never be touched.
	writeConf(t, cfg.NginxConfDir, "api.example.com.conf", "# Managed by cert-tool\n"+
		"server {\n    server_name api.example.com;\n    location / { proxy_pass http://127.0.0.1:9999; }\n}\n")
	writeConf(t, cfg.NginxConfDir, "gone.example.com.conf", "# Managed by cert-tool\n"+
		"server {\n    server_name gone.example.com;\n    location / { proxy_pass http://127.0.0.1:1; }\n}\n")
	writeConf(t, cfg.NginxConfDir, "foreign.conf", "# someone else's config\n"+
		"server {\n    server_name legacy.example.org;\n    location / { proxy_pass http://127.0.0.1:2; }\n}\n")

	manifest := &Manifest{
		Email:      "admin@example.com",
		BaseDomain: "example.com",
		Sites: []site.SiteSpec{
			{Domain: "api", Port: 9999},             // unchanged
			{Domain: "foo.bar.com", Port: 5000},     // create
			{Domain: "new.example.com", Port: 8080}, // create
		},
	}

	cfg.DefaultPort = 8080
	for i := range manifest.Sites {
		if err := manifest.Sites[i].Normalize(cfg); err != nil {
			t.Fatalf("normalize failed: %v", err)
		}
	}

	plan, err := buildPlan(cfg, manifest)
	if err != nil {
		t.Fatalf("buildPlan failed: %v", err)
	}

	if len(plan.Create) != 2 {
		t.Errorf("create = %v, want 2 entries", plan.Create)
	}
	if len(plan.Update) != 0 {
		t.Errorf("update = %v, want none (api upstream is unchanged)", plan.Update)
	}
	if len(plan.Unchanged) != 1 || plan.Unchanged[0].Domain != "api.example.com" {
		t.Errorf("unchanged = %v, want [api.example.com]", plan.Unchanged)
	}
	if len(plan.Delete) != 1 || plan.Delete[0] != "gone.example.com" {
		t.Errorf("delete = %v, want [gone.example.com] (foreign.conf must never appear)", plan.Delete)
	}
}

func TestCurrentManagedSitesIgnoresUnmanaged(t *testing.T) {
	cfg := testConfig(t)
	writeConf(t, cfg.NginxConfDir, "managed.conf", "# Managed by cert-tool\n"+
		"server {\n    server_name a.example.com;\n    location / { proxy_pass http://127.0.0.1:1; }\n}\n")
	writeConf(t, cfg.NginxConfDir, "other.conf",
		"server {\n    server_name b.example.com;\n    location / { proxy_pass http://127.0.0.1:2; }\n}\n")
	writeConf(t, cfg.NginxConfDir, config.ChallengeConfName, "server {}\n")
	writeConf(t, cfg.NginxConfDir, config.MapConfName, "map $http_upgrade $x {}\n")

	sites, err := currentManagedSites(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) != 1 {
		t.Fatalf("expected exactly 1 managed site, got %v", sites)
	}
	if _, ok := sites["a.example.com"]; !ok {
		t.Errorf("managed site missing: %v", sites)
	}
}

func TestBuildPlanDetectsSpecChanges(t *testing.T) {
	cfg := testConfig(t)
	writeConf(t, cfg.NginxConfDir, "api.example.com.conf", "# Managed by cert-tool\n"+
		"server {\n    server_name api.example.com;\n    location / { proxy_pass http://127.0.0.1:8080; }\n}\n")

	// Matching site without SAN/provider/staging is unchanged.
	manifest := &Manifest{
		BaseDomain: "example.com",
		Sites:      []site.SiteSpec{{Domain: "api", Port: 8080}},
	}
	for i := range manifest.Sites {
		if err := manifest.Sites[i].Normalize(cfg); err != nil {
			t.Fatal(err)
		}
	}
	plan, err := buildPlan(cfg, manifest)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Unchanged) != 1 || len(plan.Update) != 0 {
		t.Fatalf("base manifest should be unchanged, got update=%v unchanged=%v", plan.Update, plan.Unchanged)
	}

	// Changing SANs must trigger an update (the nginx config has no SAN yet).
	withSAN := &Manifest{
		BaseDomain: "example.com",
		Sites:      []site.SiteSpec{{Domain: "api", Port: 8080, SANs: []string{"www.example.com"}}},
	}
	if err := withSAN.Sites[0].Normalize(cfg); err != nil {
		t.Fatal(err)
	}
	plan, err = buildPlan(cfg, withSAN)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Update) != 1 {
		t.Fatalf("SAN change must update, got %+v", plan)
	}

	// Changing DNS provider or staging must trigger an update even with the
	// same domain, upstream and SANs.
	if err := acme.SaveCertMeta(cfg.CertDir, &acme.CertMeta{
		Domain: "api.example.com", DNSProvider: "cloudflare", Staging: false, IssuedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	withDNS := &Manifest{
		BaseDomain: "example.com",
		Sites:      []site.SiteSpec{{Domain: "api", Port: 8080, DNSProvider: "cloudflare"}},
	}
	if err := withDNS.Sites[0].Normalize(cfg); err != nil {
		t.Fatal(err)
	}
	plan, err = buildPlan(cfg, withDNS)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Unchanged) != 1 {
		t.Fatalf("matching DNS provider should be unchanged, got %+v", plan)
	}
	withStaging := &Manifest{
		BaseDomain: "example.com",
		Sites:      []site.SiteSpec{{Domain: "api", Port: 8080, DNSProvider: "cloudflare", Staging: true}},
	}
	if err := withStaging.Sites[0].Normalize(cfg); err != nil {
		t.Fatal(err)
	}
	plan, err = buildPlan(cfg, withStaging)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Update) != 1 {
		t.Fatalf("staging change must update, got %+v", plan)
	}
}

func TestCurrentManagedSitesReadsSANs(t *testing.T) {
	cfg := testConfig(t)
	writeConf(t, cfg.NginxConfDir, "api.example.com.conf", "# Managed by cert-tool\n"+
		"server {\n    server_name api.example.com www.example.com;\n    location / { proxy_pass http://127.0.0.1:8080; }\n}\n")
	sites, err := currentManagedSites(cfg)
	if err != nil {
		t.Fatal(err)
	}
	state, ok := sites["api.example.com"]
	if !ok {
		t.Fatalf("site missing: %+v", sites)
	}
	if !sameDomainList(state.SANs, []string{"www.example.com"}) {
		t.Errorf("SANs = %v, want [www.example.com]", state.SANs)
	}
}

func TestAppliedChangesCountsOnlyCommittedChanges(t *testing.T) {
	plan := &applyPlan{
		Create: []site.SiteSpec{{Domain: "new.example.com"}},
		Update: []site.SiteSpec{{Domain: "up.example.com"}},
	}
	if appliedChanges(plan, 0) != 2 {
		t.Fatalf("appliedChanges = %d, want 2", appliedChanges(plan, 0))
	}
	if appliedChanges(plan, 1) != 3 {
		t.Fatalf("appliedChanges with removal = %d, want 3", appliedChanges(plan, 1))
	}
	if appliedChanges(&applyPlan{}, 0) != 0 {
		t.Fatal("empty plan must report 0 changes")
	}
}
