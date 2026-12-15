package site

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/nginx"
	"github.com/Rson9/cert-tool/internal/sysutil"
)

// SiteSpec is the desired state of one HTTPS site. It is used by the
// imperative "cert add" command and by the declarative "cert apply" manifest.
type SiteSpec struct {
	Domain      string   `yaml:"domain"`
	Upstream    string   `yaml:"upstream"`
	Port        int      `yaml:"port,omitempty"`
	DNSProvider string   `yaml:"dns_provider,omitempty"`
	SANs        []string `yaml:"sans,omitempty"`
	Staging     bool     `yaml:"staging,omitempty"`
}

// ProvisionResult reports what happened to one site during a batch run.
type ProvisionResult struct {
	Domain string
	Action string // "created", "updated", "unchanged"
	Expiry string
	Err    error
}

// normalize validates the spec and fills derived fields (expanded domain,
// upstream URL).
func (s *SiteSpec) Normalize(cfg *config.Config) error {
	if !nginx.ValidDomainSpec(s.Domain) {
		return fmt.Errorf("invalid domain %q (only letters, digits, hyphens, dots and a leading '*.' wildcard are allowed)", s.Domain)
	}
	if !strings.Contains(s.Domain, ".") && strings.TrimSpace(cfg.BaseDomain) == "" {
		return fmt.Errorf("%q is not a fully qualified domain and no base domain is configured", s.Domain)
	}

	// Expand short subdomains against the base domain.
	_, full := nginx.ParseDomain(s.Domain, cfg.BaseDomain)
	s.Domain = full
	s.DNSProvider = strings.ToLower(strings.TrimSpace(s.DNSProvider))

	for i, san := range s.SANs {
		if !nginx.ValidDomainSpec(san) {
			return fmt.Errorf("invalid SAN %q", san)
		}
		_, fullSAN := nginx.ParseDomain(san, cfg.BaseDomain)
		s.SANs[i] = fullSAN
	}

	upstream := nginx.ResolveUpstream(s.Port, s.Upstream, cfg.DefaultPort)
	if !nginx.ValidUpstream(upstream) {
		return fmt.Errorf("invalid upstream %q (expected host[:port], http(s)://host[:port][/path] or unix:/path/to.sock)", upstream)
	}
	s.Upstream = upstream

	if IsWildcard(s.Domain) && s.DNSProvider == "" {
		return fmt.Errorf("wildcard domain %q requires DNS-01: add --dns <provider> (or dns_provider in the manifest)", s.Domain)
	}
	return nil
}

// IsWildcard reports whether the domain covers a whole subdomain tree.
func IsWildcard(domain string) bool {
	return strings.HasPrefix(domain, "*.")
}

// CertFilePaths returns the certificate and key paths for a domain.
func CertFilePaths(certDir, domain string) (certPath, keyPath string) {
	base := filepath.Join(certDir, nginx.CertBaseName(domain))
	return base + ".pem", base + ".key"
}

// SiteConfPath returns the nginx config path for a domain.
func SiteConfPath(cfg *config.Config, domain string) string {
	return filepath.Join(cfg.NginxConfDir, nginx.CertBaseName(domain)+".conf")
}

// ==========================================
// Provisioning pipeline
// ==========================================

// ProvisionSite creates or updates one site end to end:
// certificate issuance (HTTP-01/DNS-01) → cert install → nginx config →
// config validation. It is safe to run for multiple sites concurrently since
// every site only touches its own files; shared files are handled by the
// caller (ensureSharedConfigs) before workers start.
func ProvisionSite(cfg *config.Config, spec SiteSpec, accountDir string) ProvisionResult {
	result := ProvisionResult{Domain: spec.Domain}

	confPath := SiteConfPath(cfg, spec.Domain)
	certPath, keyPath := CertFilePaths(cfg.CertDir, spec.Domain)
	metaPath := acme.MetaPath(cfg.CertDir, spec.Domain)

	existed := false
	if _, err := os.Stat(confPath); err == nil {
		existed = true
	}

	// Reuse an existing certificate when it already covers exactly the
	// requested domains and was obtained the same way. This keeps manifest
	// updates that only change the upstream from burning ACME rate limits.
	var certPEM, keyPEM []byte
	var certURL string
	reused := false
	if c, k, u, ok := reusableCertificate(cfg, spec, certPath, keyPath); ok {
		certPEM, keyPEM, certURL, reused = c, k, u, true
		fmt.Printf("   [%s] reusing existing certificate...\n", spec.Domain)
	} else {
		fmt.Printf("   [%s] requesting certificate...\n", spec.Domain)
		resource, err := acme.ObtainCertificate(acme.IssueRequest{
			Domains:     append([]string{spec.Domain}, spec.SANs...),
			DNSProvider: spec.DNSProvider,
			WebrootDir:  cfg.WebrootDir,
			Email:       cfg.Email,
			AccountDir:  accountDir,
			Staging:     spec.Staging,
		})
		if err != nil {
			result.Err = err
			return result
		}
		certPEM, keyPEM, certURL = resource.Certificate, resource.PrivateKey, resource.CertURL
	}

	// Snapshot everything this call may change so any failure restores the
	// site to its previous working state.
	backups := []fileBackup{
		snapshotFile(keyPath, 0600),
		snapshotFile(certPath, 0644),
		snapshotFile(metaPath, 0644),
		snapshotFile(confPath, 0644),
	}
	rollback := func() { restoreFiles(backups) }

	if !reused {
		// 2. Install certificate and key (atomic writes).
		if err := sysutil.WritePrivilegedFile(keyPath, keyPEM, 0600); err != nil {
			rollback()
			result.Err = fmt.Errorf("cannot write private key: %w", err)
			return result
		}
		if err := sysutil.WritePrivilegedFile(certPath, certPEM, 0644); err != nil {
			rollback()
			result.Err = fmt.Errorf("cannot write certificate: %w", err)
			return result
		}

		// 3. Persist issuance metadata (used by unattended renewal).
		meta := &acme.CertMeta{
			Domain:      spec.Domain,
			SANs:        spec.SANs,
			DNSProvider: spec.DNSProvider,
			Staging:     spec.Staging,
			IssuedAt:    time.Now().UTC(),
			CertURL:     certURL,
		}
		if err := acme.SaveCertMeta(cfg.CertDir, meta); err != nil {
			rollback()
			result.Err = fmt.Errorf("cannot write certificate metadata: %w", err)
			return result
		}
	}

	// 4. Render the nginx reverse proxy configuration.
	ipv6 := nginx.IPv6Available()
	configData := nginx.NginxConfig{
		FullDomain:  spec.Domain,
		ServerNames: serverNames(spec),
		CertPath:    certPath,
		KeyPath:     keyPath,
		UpstreamURL: spec.Upstream,
		WebrootDir:  cfg.WebrootDir,
		ListenSSL:   nginx.SSLListenDirectiveFor(ipv6),
		IPv6:        ipv6,
	}
	if err := nginx.RenderToFile("nginx", nginx.NginxTemplate, confPath, configData); err != nil {
		rollback()
		result.Err = fmt.Errorf("cannot write nginx configuration: %w", err)
		return result
	}

	// 5. Validate the nginx configuration before it is reloaded.
	nginxBin, err := sysutil.FindNginx()
	if err != nil {
		rollback()
		result.Err = err
		return result
	}
	if out, err := sysutil.RunPrivilegedOutput(nginxBin, "-t"); err != nil {
		rollback()
		result.Err = fmt.Errorf("nginx config test failed: %v\n%s", err, out)
		return result
	}

	if existed {
		result.Action = "updated"
	} else {
		result.Action = "created"
	}
	if expiry, err := acme.CertPEMExpiry(certPEM); err == nil {
		result.Expiry = expiry.UTC().Format("2006-01-02")
	}
	return result
}

// serverNames returns the primary domain followed by its SANs, deduplicated.
func serverNames(spec SiteSpec) string {
	seen := map[string]bool{}
	names := []string{}
	for _, name := range append([]string{spec.Domain}, spec.SANs...) {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	return strings.Join(names, " ")
}

// reusableCertificate reports whether the installed certificate already
// matches spec and is still valid.
func reusableCertificate(cfg *config.Config, spec SiteSpec, certPath, keyPath string) (certPEM, keyPEM []byte, certURL string, ok bool) {
	meta := acme.LoadCertMeta(cfg.CertDir, spec.Domain)
	if meta == nil || meta.Domain != spec.Domain {
		return nil, nil, "", false
	}
	if meta.DNSProvider != spec.DNSProvider || meta.Staging != spec.Staging {
		return nil, nil, "", false
	}
	if !sameDomainSet(meta.SANs, spec.SANs) {
		return nil, nil, "", false
	}
	expiry, err := acme.CertNotAfter(certPath)
	if err != nil || !expiry.After(time.Now()) {
		return nil, nil, "", false
	}
	certPEM, err = sysutil.ReadFilePrivileged(certPath)
	if err != nil || len(certPEM) == 0 {
		return nil, nil, "", false
	}
	keyPEM, err = sysutil.ReadFilePrivileged(keyPath)
	if err != nil || len(keyPEM) == 0 {
		return nil, nil, "", false
	}
	return certPEM, keyPEM, meta.CertURL, true
}

// sameDomainSet compares two domain lists ignoring order.
func sameDomainSet(a, b []string) bool {
	as := append([]string(nil), a...)
	bs := append([]string(nil), b...)
	sort.Strings(as)
	sort.Strings(bs)
	if len(as) != len(bs) {
		return false
	}
	for i := range as {
		if as[i] != bs[i] {
			return false
		}
	}
	return true
}

// fileBackup stores the previous contents of a file touched by provisioning.
type fileBackup struct {
	path    string
	data    []byte
	mode    os.FileMode
	existed bool
}

func snapshotFile(path string, mode os.FileMode) fileBackup {
	if _, err := os.Stat(path); err != nil {
		return fileBackup{path: path, mode: mode}
	}
	data, err := sysutil.ReadFilePrivileged(path)
	if err != nil {
		return fileBackup{path: path, mode: mode}
	}
	return fileBackup{path: path, data: data, mode: mode, existed: true}
}

func restoreFiles(backups []fileBackup) {
	for _, b := range backups {
		if b.existed {
			_ = sysutil.WritePrivilegedFile(b.path, b.data, b.mode)
		} else {
			_ = sysutil.RemovePrivilegedFile(b.path)
		}
	}
}

// PreflightHTTP01 checks that the domain can actually complete an HTTP-01
// challenge through this nginx setup. If a foreign server block already serves
// the domain, the challenge request would hit that block and fail — better to
// say so up front than to burn ACME rate limit on a doomed attempt.
func PreflightHTTP01(cfg *config.Config, spec SiteSpec) error {
	if spec.DNSProvider != "" {
		return nil // DNS-01 does not depend on this server's nginx
	}
	dump, err := nginx.ConfigDump()
	if err != nil {
		return nil // nginx missing — provisioning reports the real error later
	}
	if path := nginx.FindServerNameConflict(dump, spec.Domain, SiteConfPath(cfg, spec.Domain)); path != "" {
		return fmt.Errorf("domain %q is already served by an existing nginx server block (%s);\n"+
			"     the HTTP-01 challenge would be answered by that block and fail. Either disable that\n"+
			"     server block, or use DNS-01 which does not need port 80: cert add %s --dns <provider>",
			spec.Domain, path, spec.Domain)
	}
	return nil
}

// RemoveSite deletes everything belonging to a domain: nginx config,
// certificate, key and metadata.
func RemoveSite(cfg *config.Config, domain string) error {
	confPath := SiteConfPath(cfg, domain)
	if _, err := os.Stat(confPath); err != nil {
		// Also accept removal by short subdomain (expanded against the base domain).
		_, full := nginx.ParseDomain(domain, cfg.BaseDomain)
		candidate := SiteConfPath(cfg, full)
		if _, err := os.Stat(candidate); err == nil {
			confPath, domain = candidate, full
		}
	}
	if _, err := os.Stat(confPath); err != nil {
		return fmt.Errorf("no configuration found for %s", domain)
	}

	if err := sysutil.RemovePrivilegedFile(confPath); err != nil {
		return err
	}
	certPath, keyPath := CertFilePaths(cfg.CertDir, domain)
	_ = sysutil.RemovePrivilegedFile(certPath)
	_ = sysutil.RemovePrivilegedFile(keyPath)
	_ = sysutil.RemovePrivilegedFile(acme.MetaPath(cfg.CertDir, domain))
	return nil
}
