package command

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/nginx"
	"github.com/Rson9/cert-tool/internal/site"
	"github.com/Rson9/cert-tool/internal/state"
	"github.com/Rson9/cert-tool/internal/sysutil"
	"github.com/Rson9/cert-tool/internal/ui"
)

// ==========================================
// Shared helpers
// ==========================================

const (
	// defaultSitesEnabledDir is where Debian/Ubuntu keep their enabled server
	// blocks. It is matched by the conventional `include sites-enabled/*;`.
	defaultSitesEnabledDir = "/etc/nginx/sites-enabled"

	// disabledSitesDir backs up distro default sites that conflict with the
	// ACME challenge endpoint. It must live outside every nginx include glob
	// (sites-enabled/*, conf.d/*.conf, …): renaming a file in place leaves it
	// loaded by `include sites-enabled/*;`, so it keeps answering HTTP-01 with
	// its own 404 page.
	disabledSitesDir = "/etc/cert-tool/disabled-sites"
)

// ensureSharedConfigs makes sure the shared ACME challenge server and the
// WebSocket upgrade map are in place, and resolves conflicts with the default
// "welcome" sites shipped by distributions. It is designed to coexist with a
// pre-existing nginx setup: foreign server blocks are never rewritten and the
// challenge endpoint only claims the port 80 default_server when free.
func ensureSharedConfigs(cfg *config.Config) error {
	// 1. Move conflicting distro default sites out of the nginx include path
	// (back up, never delete, and record the move so 'cert uninstall' can
	// restore it).
	if err := disableConflictingDefaultSites(cfg, defaultSitesEnabledDir, disabledSitesDir); err != nil {
		return err
	}

	// 2. Shared upgrade map (referenced by every generated site config).
	mapConfPath := filepath.Join(cfg.NginxConfDir, config.MapConfName)
	if _, err := os.Stat(mapConfPath); err != nil {
		if err := nginx.RenderToFile("upgrade-map", nginx.UpgradeMapTemplate, mapConfPath, nil); err != nil {
			return err
		}
	}

	// 3. Shared ACME HTTP-01 challenge endpoint. Claim the port 80
	// default_server only when nothing else does — never hijack an existing
	// setup (a duplicate default_server prevents nginx from starting).
	challengeConfPath := filepath.Join(cfg.NginxConfDir, config.ChallengeConfName)
	challengeData := nginx.ChallengeConfig{WebrootDir: cfg.WebrootDir, DefaultServer: " default_server", IPv6: nginx.IPv6Available()}
	if dump, err := nginx.ConfigDump(); err == nil {
		if nginx.HasDefaultServerOnPort80(dump, challengeConfPath) {
			challengeData.DefaultServer = ""
		}
	}
	if err := nginx.RenderToFile("challenge", nginx.ChallengeTemplate, challengeConfPath, challengeData); err != nil {
		return err
	}

	// 3b. Shared HTTPS default server: reject TLS handshakes for domains that
	// match no site, so removed/unknown wildcard domains cannot fall back to
	// another site's certificate/content. Only claim 443 default_server when
	// no foreign config already uses it, and skip on nginx without
	// ssl_reject_handshake.
	defaultConfPath := filepath.Join(cfg.NginxConfDir, config.DefaultTLSConfName)
	if !nginx.SSLRejectHandshakeSupported() {
		_ = sysutil.RemovePrivilegedFile(defaultConfPath)
	} else {
		claimDefault := true
		if dump, err := nginx.ConfigDump(); err == nil {
			if nginx.HasDefaultServerOnPort(dump, "443", defaultConfPath) {
				claimDefault = false
			}
		}
		if claimDefault {
			data := nginx.DefaultTLSConfig{IPv6: nginx.IPv6Available()}
			if err := nginx.RenderToFile("default-tls", nginx.DefaultTLSTemplate, defaultConfPath, data); err != nil {
				return err
			}
		} else {
			// Stale file from an earlier run would now duplicate the foreign
			// default_server; remove it.
			_ = sysutil.RemovePrivilegedFile(defaultConfPath)
		}
	}

	// 4. Make sure this nginx actually loads the tool's config directory —
	// otherwise generated configs would silently never take effect.
	if err := verifyConfDirLoaded(cfg, challengeConfPath); err != nil {
		return err
	}

	return sysutil.ReloadNginx()
}

// disableConflictingDefaultSites moves distro "welcome" server blocks out of
// the nginx include path. Debian/Ubuntu load every file in sites-enabled/ via
// `include sites-enabled/*;`, so renaming the file in place (for example to
// default.disabled-by-cert-tool) does not disable it: nginx keeps loading it
// and it keeps answering HTTP-01 challenges with its own 404 page.
//
// Files are backed up under disabledDir and the move is recorded so that
// 'cert uninstall' can restore the original site.
func disableConflictingDefaultSites(cfg *config.Config, sitesEnabledDir, disabledDir string) error {
	// original is the path nginx used to load the file from (used to restore
	// it on uninstall); path is where it currently lives.
	candidates := []struct{ path, original string }{
		// Current Debian/Ubuntu default site.
		{filepath.Join(sitesEnabledDir, "default"), filepath.Join(sitesEnabledDir, "default")},
		// Legacy layout: earlier cert-tool versions renamed the file in place,
		// which `include sites-enabled/*;` still loads.
		{filepath.Join(sitesEnabledDir, "default.disabled-by-cert-tool"), filepath.Join(sitesEnabledDir, "default")},
		// RHEL-style default site, plus the .bak sibling left by older versions.
		{filepath.Join(cfg.NginxConfDir, "default.conf"), filepath.Join(cfg.NginxConfDir, "default.conf")},
		{filepath.Join(cfg.NginxConfDir, "default.conf.bak"), filepath.Join(cfg.NginxConfDir, "default.conf")},
	}

	var pending []struct{ path, original string }
	for _, c := range candidates {
		if _, err := os.Stat(c.path); err == nil {
			pending = append(pending, c)
		}
	}
	if len(pending) == 0 {
		return nil
	}

	if err := state.EnsureTrackedDir(disabledDir, 0700); err != nil {
		return err
	}

	for _, c := range pending {
		dest := uniqueDisabledPath(disabledDir, filepath.Base(c.original))
		if err := moveFile(c.path, dest); err != nil {
			return fmt.Errorf("cannot move %s out of the nginx include path: %w", c.path, err)
		}
		fmt.Printf("   %s disabling conflicting default site -> %s\n", ui.Yellow("Note:"), dest)
		state.RecordMove(c.original, dest)
	}
	return nil
}

// uniqueDisabledPath returns a non-existing path inside dir for name.
func uniqueDisabledPath(dir, name string) string {
	dest := filepath.Join(dir, name)
	for i := 1; ; i++ {
		if _, err := os.Stat(dest); err != nil {
			return dest
		}
		dest = filepath.Join(dir, fmt.Sprintf("%s.%d", name, i))
	}
}

// moveFile renames a file, falling back to sudo for root-owned locations.
func moveFile(from, to string) error {
	if err := os.Rename(from, to); err == nil {
		return nil
	}
	return sysutil.RunPrivileged("mv", from, to)
}

// verifyConfDirLoaded checks that nginx includes the tool's config directory.
func verifyConfDirLoaded(cfg *config.Config, probePath string) error {
	dump, err := nginx.ConfigDump()
	if err != nil {
		return nil // nginx missing — a later config test gives a clearer error
	}
	if !nginx.ConfDirIsIncluded(dump, probePath) {
		return fmt.Errorf("your nginx configuration does not load %s (add `include %s/*.conf;` to the http block of your nginx.conf)", cfg.NginxConfDir, cfg.NginxConfDir)
	}
	return nil
}

// ==========================================
// Command: cert add
// ==========================================

func HandleAdd(args []string, cfg *config.Config) {
	spec := site.SiteSpec{}
	customDomain := cfg.BaseDomain
	extraSANs := []string{}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-p" || arg == "--port":
			if i+1 < len(args) {
				p, _ := strconv.Atoi(args[i+1])
				if p > 0 && p <= 65535 {
					spec.Port = p
				}
				i++
			}
		case strings.HasPrefix(arg, "-p=") || strings.HasPrefix(arg, "--port="):
			p, _ := strconv.Atoi(arg[strings.Index(arg, "=")+1:])
			if p > 0 && p <= 65535 {
				spec.Port = p
			}
		case arg == "-u" || arg == "--upstream":
			if i+1 < len(args) {
				spec.Upstream = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "-u=") || strings.HasPrefix(arg, "--upstream="):
			spec.Upstream = arg[strings.Index(arg, "=")+1:]
		case arg == "-d" || arg == "--domain":
			if i+1 < len(args) {
				customDomain = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "-d=") || strings.HasPrefix(arg, "--domain="):
			customDomain = arg[strings.Index(arg, "=")+1:]
		case arg == "--dns":
			if i+1 < len(args) {
				spec.DNSProvider = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--dns="):
			spec.DNSProvider = arg[strings.Index(arg, "=")+1:]
		case arg == "--san":
			if i+1 < len(args) {
				extraSANs = append(extraSANs, args[i+1])
				i++
			}
		case arg == "--staging":
			spec.Staging = true
		case !strings.HasPrefix(arg, "-") && spec.Domain == "":
			spec.Domain = arg
		}
	}

	if spec.Domain == "" {
		fmt.Println(ui.Red("Error: please provide a domain or subdomain"))
		fmt.Println("Usage: cert add <domain|subdomain> [-p <port>] [-u <upstream>] [-d <base-domain>] [--dns <provider>] [--san <domain>] [--staging]")
		os.Exit(1)
	}

	// Expand short subdomains against the base domain.
	if !strings.Contains(spec.Domain, ".") && customDomain == "" {
		fmt.Printf("%s %q is not a fully qualified domain and no base domain is configured\n", ui.Red("Error:"), spec.Domain)
		fmt.Printf("Provide a full domain (e.g. cert add %s.example.com) or set a base domain with -d / 'cert config set domain example.com'\n", spec.Domain)
		os.Exit(1)
	}
	_, fullDomain := nginx.ParseDomain(spec.Domain, customDomain)
	spec.Domain = fullDomain
	for _, san := range extraSANs {
		_, fullSAN := nginx.ParseDomain(san, customDomain)
		spec.SANs = append(spec.SANs, fullSAN)
	}

	if err := spec.Normalize(cfg); err != nil {
		fmt.Printf("%s %v\n", ui.Red("Error:"), err)
		os.Exit(1)
	}

	// An e-mail is optional but recommended (CA expiry reminders).
	if cfg.Email == "" {
		fmt.Printf("%s no ACME e-mail configured — you will not receive expiry reminders (optional: cert config set email you@example.com)\n", ui.Yellow("Note:"))
	} else if !nginx.ValidEmail(cfg.Email) {
		fmt.Printf("%s invalid ACME e-mail address configured (current: %q)\n", ui.Red("Error:"), cfg.Email)
		os.Exit(1)
	}

	fmt.Println(ui.Yellow("=================================================="))
	fmt.Printf("Setting up: %s\n", ui.Cyan(ui.Bold(spec.Domain)))
	fmt.Printf("Proxy target: %s\n", ui.Cyan(spec.Upstream))
	if spec.DNSProvider != "" {
		fmt.Printf("Challenge: DNS-01 (%s)\n", ui.Cyan(spec.DNSProvider))
	} else {
		fmt.Println("Challenge: HTTP-01 (shared webroot)")
	}
	fmt.Println(ui.Yellow("=================================================="))

	// Refuse to overwrite an existing site silently.
	if _, err := os.Stat(site.SiteConfPath(cfg, spec.Domain)); err == nil {
		fmt.Printf("%s configuration already exists: %s\n", ui.Red("Error:"), site.SiteConfPath(cfg, spec.Domain))
		fmt.Printf("To reconfigure it, remove it first: cert remove %s\n", spec.Domain)
		os.Exit(1)
	}

	fmt.Print("1. Preparing directories and ACME challenge endpoint... ")
	if err := state.EnsureTrackedDir(cfg.CertDir, 0755); err != nil {
		fmt.Printf("%s %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	if err := state.EnsureTrackedDir(cfg.WebrootDir, 0755); err != nil {
		fmt.Printf("%s %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	if err := ensureSharedConfigs(cfg); err != nil {
		fmt.Printf("%s failed to set up the ACME challenge endpoint: %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	fmt.Println(ui.Green("done"))

	// Coexistence check: if a foreign nginx server block already answers for
	// this domain, HTTP-01 cannot succeed — fail fast with alternatives.
	if err := site.PreflightHTTP01(cfg, spec); err != nil {
		fmt.Printf("%s %v\n", ui.Red("Error:"), err)
		os.Exit(1)
	}

	fmt.Println("2. Issuing certificate and generating the nginx configuration...")
	result := site.ProvisionSite(cfg, spec, acme.DefaultAccountDir)
	if result.Err != nil {
		fmt.Printf("%s %v\n", ui.Red("failed:"), result.Err)
		fmt.Println(ui.Yellow("Hint: for HTTP-01 the domain's DNS A record must point to this server and port 80 must be reachable; for DNS-01 check the provider credentials"))
		os.Exit(1)
	}

	fmt.Print("3. Reloading nginx... ")
	if err := sysutil.ReloadNginx(); err != nil {
		fmt.Printf("%s %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	fmt.Println(ui.Green("done"))

	fmt.Print("4. Ensuring automatic renewal (daily cron job)... ")
	if err := installRenewalCron(); err != nil {
		fmt.Printf("%s %v\n", ui.Yellow("warning:"), err)
	} else {
		fmt.Println(ui.Green("done"))
	}

	fmt.Println()
	fmt.Printf("%s HTTPS reverse proxy for %s is ready! (valid until %s)\n", ui.Green(ui.Bold("✅")), ui.Cyan(ui.Bold(spec.Domain)), result.Expiry)
	fmt.Println()
	fmt.Println("Quick test:")
	fmt.Printf("  curl -I https://%s\n", spec.Domain)
}

// ==========================================
// Command: cert remove
// ==========================================

func HandleRemove(args []string, cfg *config.Config) {
	if len(args) == 0 {
		fmt.Println(ui.Red("Error: please provide the domain or subdomain to remove"))
		os.Exit(1)
	}

	raw := strings.ToLower(strings.TrimSpace(args[0]))
	if !nginx.ValidDomainSpec(raw) {
		fmt.Printf("%s invalid domain name %q\n", ui.Red("Error:"), args[0])
		os.Exit(1)
	}
	_, fullDomain := nginx.ParseDomain(raw, cfg.BaseDomain)

	fmt.Println(ui.Yellow("Removing HTTPS configuration and certificate for " + fullDomain + "..."))

	if err := site.RemoveSite(cfg, fullDomain); err != nil {
		fmt.Printf("%s %v\n", ui.Red("Error:"), err)
		os.Exit(1)
	}

	fmt.Println()
	fmt.Println("1. Nginx configuration removed")
	fmt.Println("2. Certificate, key and metadata removed")

	fmt.Print("3. Reloading nginx... ")
	_ = sysutil.ReloadNginx()
	fmt.Println(ui.Green("done"))

	fmt.Println()
	fmt.Printf("%s HTTPS configuration for %s has been removed.\n", ui.Green(ui.Bold("✅")), fullDomain)
}

// ==========================================
// Command: cert list
// ==========================================

func HandleList(cfg *config.Config) {
	fmt.Println(ui.Yellow(ui.Bold("Configured HTTPS sites:")))
	fmt.Println()

	entries, err := os.ReadDir(cfg.NginxConfDir)
	if err != nil {
		fmt.Printf("%s cannot read nginx config directory %s: %v\n", ui.Red("Error:"), cfg.NginxConfDir, err)
		return
	}

	found := false
	serverNameRegex := regexp.MustCompile(`server_name\s+([^;]+);`)
	proxyPassRegex := regexp.MustCompile(`proxy_pass\s+([^;]+);`)

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		if entry.Name() == config.ChallengeConfName || entry.Name() == config.MapConfName || entry.Name() == config.DefaultTLSConfName || entry.Name() == "default.conf" {
			continue
		}

		confPath := filepath.Join(cfg.NginxConfDir, entry.Name())
		contentBytes, err := os.ReadFile(confPath)
		if err != nil {
			continue
		}
		content := string(contentBytes)

		serverNames := serverNameRegex.FindAllStringSubmatch(content, -1)
		fullDomain := ""
		if len(serverNames) > 0 && len(serverNames[0]) > 1 {
			names := strings.Fields(strings.TrimSpace(serverNames[0][1]))
			if len(names) > 0 && names[0] != "_" {
				fullDomain = names[0]
			}
		}
		if fullDomain == "" {
			fullDomain = strings.TrimSuffix(entry.Name(), ".conf")
		}

		upstream := "unknown upstream"
		passMatches := proxyPassRegex.FindAllStringSubmatch(content, -1)
		if len(passMatches) > 0 && len(passMatches[0]) > 1 {
			upstream = strings.TrimSpace(passMatches[0][1])
		}

		certPath, _ := site.CertFilePaths(cfg.CertDir, fullDomain)
		if meta := acme.LoadCertMeta(cfg.CertDir, fullDomain); meta != nil && meta.ReusedFrom != "" {
			certPath, _ = site.CertFilePaths(cfg.CertDir, meta.ReusedFrom)
		}
		if _, err := os.Stat(certPath); err == nil {
			cmd := exec.Command("openssl", "x509", "-in", certPath, "-noout", "-enddate")
			output, err := cmd.Output()
			if err == nil {
				dateStr := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(output)), "notAfter="))
				expiry := certExpiry(dateStr)
				if expiry != nil {
					days := int(time.Until(*expiry).Hours() / 24)
					fmt.Printf("  %s %-30s -> %-24s (valid until %s, %d days left)\n", ui.Green("✓"), ui.Cyan(fullDomain), upstream, dateStr, days)
				} else {
					fmt.Printf("  %s %-30s -> %-24s (valid until %s)\n", ui.Green("✓"), ui.Cyan(fullDomain), upstream, dateStr)
				}
			} else {
				fmt.Printf("  %s %-30s -> %-24s (certificate present)\n", ui.Green("✓"), ui.Cyan(fullDomain), upstream)
			}
		} else {
			fmt.Printf("  %s %-30s -> %-24s (%s)\n", ui.Red("✗"), ui.Cyan(fullDomain), upstream, ui.Red("certificate file missing"))
		}
		found = true
	}

	if !found {
		fmt.Println("  (no sites configured yet)")
	}
}

// certExpiry parses an OpenSSL notAfter date such as "Jan 2 15:04:05 2026 GMT".
func certExpiry(dateStr string) *time.Time {
	normalized := strings.Join(strings.Fields(dateStr), " ")
	if t, err := time.Parse("Jan 2 15:04:05 2006 MST", normalized); err == nil {
		return &t
	}
	return nil
}

// ==========================================
// Command: cert test
// ==========================================

// firstHTTPStatus extracts the first non-empty response or HTTP status line
// from curl output.
func firstHTTPStatus(output []byte) string {
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "HTTP/") {
			return line
		}
	}
	for _, line := range strings.Split(string(output), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return "(empty response)"
}

func HandleTest(args []string, cfg *config.Config) {
	if len(args) == 0 {
		fmt.Println(ui.Red("Error: please provide the domain or subdomain to test"))
		os.Exit(1)
	}
	if !nginx.ValidDomainSpec(args[0]) {
		fmt.Printf("%s invalid domain name %q\n", ui.Red("Error:"), args[0])
		os.Exit(1)
	}

	subdomain, fullDomain := nginx.ParseDomain(args[0], cfg.BaseDomain)
	fmt.Println(ui.Yellow("=================================================="))
	fmt.Printf("Testing HTTPS setup: %s\n", ui.Cyan(ui.Bold(fullDomain)))
	fmt.Println(ui.Yellow("=================================================="))
	fmt.Println()

	// 1. nginx configuration syntax.
	fmt.Println("1. Nginx configuration syntax:")
	nginxBin, err := sysutil.FindNginx()
	if err != nil {
		fmt.Printf("   %s %v\n", ui.Red("✗"), err)
	} else {
		if out, err := sysutil.RunPrivilegedOutput(nginxBin, "-t"); err != nil {
			fmt.Printf("   %s syntax error: %v\n   %s\n", ui.Red("✗"), err, out)
		} else {
			fmt.Printf("   %s nginx configuration is valid\n", ui.Green("✓"))
		}
	}
	fmt.Println()

	// 2. HTTPS connectivity: local nginx via SNI (works before DNS propagates)
	// and the public endpoint (validates DNS + certificate chain).
	fmt.Println("2. HTTPS connectivity:")
	localOK := false
	if !site.IsWildcard(fullDomain) {
		localCmd := exec.Command("curl", "-skI", "--connect-timeout", "5",
			"--resolve", fullDomain+":443:127.0.0.1", "https://"+fullDomain)
		localOut, localErr := localCmd.CombinedOutput()
		if localErr != nil {
			fmt.Printf("   %s local nginx (127.0.0.1:443, SNI %s): %v\n", ui.Red("✗"), fullDomain, localErr)
			if len(localOut) > 0 {
				fmt.Printf("   %s\n", strings.TrimSpace(string(localOut)))
			}
		} else {
			fmt.Printf("   %s local nginx (127.0.0.1:443, SNI %s): %s\n",
				ui.Green("✓"), fullDomain, firstHTTPStatus(localOut))
			localOK = true
		}
	}
	cmd := exec.Command("curl", "-I", "--connect-timeout", "5", "https://"+fullDomain)
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Printf("   %s public HTTPS request failed: %v\n", ui.Red("✗"), err)
		if len(output) > 0 {
			fmt.Printf("   %s\n", strings.TrimSpace(string(output)))
		}
		if localOK {
			fmt.Printf("   %s local nginx serves HTTPS; check DNS, firewall/CDN or certificate trust for public access\n", ui.Yellow("Note:"))
		}
	} else {
		fmt.Printf("   %s public HTTPS response: %s\n", ui.Green("✓"), firstHTTPStatus(output))
	}
	fmt.Println()

	// 3. Upstream backend health.
	confPath := site.SiteConfPath(cfg, fullDomain)
	if _, err := os.Stat(confPath); err != nil {
		confPath = site.SiteConfPath(cfg, subdomain)
	}

	upstream := ""
	if data, err := os.ReadFile(confPath); err == nil {
		re := regexp.MustCompile(`proxy_pass\s+([^;]+);`)
		m := re.FindStringSubmatch(string(data))
		if len(m) > 1 {
			upstream = strings.TrimSpace(m[1])
		}
	}
	if upstream == "" {
		upstream = fmt.Sprintf("http://127.0.0.1:%d", cfg.DefaultPort)
	}

	fmt.Printf("3. Backend service (%s):\n", ui.Cyan(upstream))
	var testCmd *exec.Cmd
	if strings.HasPrefix(upstream, "unix:") {
		// Probe unix sockets through curl's --unix-socket support.
		socketPath := strings.TrimPrefix(upstream, "unix:")
		testCmd = exec.Command("curl", "-s", "-I", "--connect-timeout", "3", "--unix-socket", socketPath, "http://localhost/")
	} else {
		testCmd = exec.Command("curl", "-s", "-I", "--connect-timeout", "3", upstream)
	}
	testOut, err := testCmd.CombinedOutput()
	if err != nil {
		fmt.Printf("   %s backend not reachable: %v (check that the upstream service is running)\n", ui.Red("✗"), err)
		if len(testOut) > 0 {
			fmt.Printf("   %s\n", strings.TrimSpace(string(testOut)))
		}
	} else {
		firstLine := ""
		for _, line := range strings.Split(string(testOut), "\n") {
			if strings.TrimSpace(line) != "" {
				firstLine = strings.TrimSpace(line)
				break
			}
		}
		if firstLine != "" {
			fmt.Printf("   %s backend is reachable: %s\n", ui.Green("✓"), firstLine)
		} else {
			fmt.Printf("   %s backend is reachable (connection established)\n", ui.Green("✓"))
		}
	}
}

// ==========================================
// Command: cert check
// ==========================================

func HandleCheck(cfg *config.Config) {
	fmt.Println(ui.Yellow(ui.Bold("Environment & dependency check:")))
	fmt.Println()

	allPassed := true

	// 1. nginx
	fmt.Print("  [1] Nginx: ")
	if nginxPath, err := sysutil.FindNginx(); err != nil {
		fmt.Printf("%s (not installed or not in PATH)\n", ui.Red("✗"))
		allPassed = false
	} else {
		out, _ := exec.Command(nginxPath, "-v").CombinedOutput()
		ver := strings.TrimSpace(string(out))
		fmt.Printf("%s (%s: %s)\n", ui.Green("✓"), nginxPath, ver)
	}

	// 2. ACME account
	fmt.Print("  [2] ACME account: ")
	keyPath := filepath.Join(acme.DefaultAccountDir, acme.AccountKeyFile)
	if _, err := os.Stat(keyPath); err == nil {
		fmt.Printf("%s (%s)\n", ui.Green("✓"), keyPath)
	} else {
		fmt.Printf("%s (will be created on first certificate request)\n", ui.Yellow("!"))
	}

	// 3. OpenSSL
	fmt.Print("  [3] OpenSSL: ")
	if opensslPath, err := exec.LookPath("openssl"); err != nil {
		fmt.Printf("%s (not installed)\n", ui.Red("✗"))
		allPassed = false
	} else {
		out, _ := exec.Command(opensslPath, "version").CombinedOutput()
		fmt.Printf("%s (%s)\n", ui.Green("✓"), strings.TrimSpace(string(out)))
	}

	// 4. curl
	fmt.Print("  [4] Curl: ")
	if _, err := exec.LookPath("curl"); err != nil {
		fmt.Printf("%s (not installed)\n", ui.Red("✗"))
		allPassed = false
	} else {
		fmt.Printf("%s ready\n", ui.Green("✓"))
	}

	// 5. Privileges
	fmt.Print("  [5] Privileges: ")
	if sysutil.IsRoot() {
		fmt.Printf("%s (running as root)\n", ui.Green("✓"))
	} else {
		cmd := exec.Command("sudo", "-n", "whoami")
		if err := cmd.Run(); err != nil {
			fmt.Printf("%s (running as a regular user, commands will prompt for sudo)\n", ui.Yellow("!"))
		} else {
			fmt.Printf("%s (passwordless sudo works)\n", ui.Green("✓"))
		}
	}

	// 6. Renewal cron
	fmt.Print("  [6] Renewal cron: ")
	if _, err := os.Stat(renewalCronPath); err == nil {
		fmt.Printf("%s (%s)\n", ui.Green("✓"), renewalCronPath)
	} else {
		fmt.Printf("%s (will be installed on the next 'cert add' or 'cert init')\n", ui.Yellow("!"))
	}

	// 7. Working directories
	fmt.Println()
	fmt.Println("  Directory status:")
	dirs := []struct {
		desc string
		path string
	}{
		{"certificate dir", cfg.CertDir},
		{"nginx config dir", cfg.NginxConfDir},
		{"ACME webroot", cfg.WebrootDir},
		{"ACME account dir", acme.DefaultAccountDir},
	}

	for _, d := range dirs {
		fmt.Printf("    %-18s (%s): ", d.desc, d.path)
		if _, err := os.Stat(d.path); os.IsNotExist(err) {
			fmt.Printf("%s\n", ui.Yellow("missing (will be created automatically)"))
		} else {
			fmt.Printf("%s\n", ui.Green("ok"))
		}
	}

	fmt.Println()
	fmt.Println("  Current settings:")
	fmt.Printf("    base domain    : %s\n", ui.Cyan(cfg.BaseDomain))
	fmt.Printf("    default port   : %d\n", cfg.DefaultPort)
	fmt.Printf("    ACME e-mail    : %s\n", ui.Cyan(cfg.Email))

	fmt.Println()
	fmt.Println("  Supported DNS-01 providers: " + ui.Cyan(strings.Join(acme.DNSProviderNames(), ", ")))

	fmt.Println()
	if allPassed {
		fmt.Println(ui.Green(ui.Bold("✅ All core dependencies are available!")))
	} else {
		fmt.Println(ui.Red(ui.Bold("❌ Some dependencies are missing. Run 'cert init' to install them automatically.")))
	}
}

// ==========================================
// Command: cert dns
// ==========================================

func HandleDNS(args []string) {
	fmt.Println(ui.Yellow(ui.Bold("Supported DNS-01 providers:")))
	fmt.Println()
	names := acme.DNSProviderNames()
	sort.Strings(names)
	for _, name := range names {
		info := acme.DNSProviders[name]
		fmt.Printf("  %-14s %s\n", ui.Cyan(name), info.Description)
		fmt.Printf("  %-14s credentials: %s\n", "", info.Credentials)
	}
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  cert add '*.example.com' --dns cloudflare    # wildcard certificate via DNS-01")
	fmt.Println("  cert add api --dns manual                    # any provider, guided TXT record")
}

// ==========================================
// Command: cert install
// ==========================================

func HandleInstall() {
	fmt.Println(ui.Yellow("Installing cert to the system PATH..."))

	execPath := sysutil.BinaryPath()
	targetPath := "/usr/local/bin/cert"
	if execPath == targetPath {
		fmt.Printf("%s already installed at %s\n", ui.Green("✓"), targetPath)
		return
	}

	fmt.Print("Copying to " + targetPath + "... ")
	if err := sysutil.RunPrivileged("install", "-m", "755", execPath, targetPath); err != nil {
		fmt.Printf("%s %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	fmt.Println(ui.Green("done"))

	fmt.Println()
	fmt.Printf("%s cert has been installed to %s\n", ui.Green(ui.Bold("✅")), targetPath)
	fmt.Println("You can now use it from anywhere: cert help")
}

// ==========================================
// Command: cert init
// ==========================================

func HandleInit(args []string, cfg *config.Config) {
	fmt.Println(ui.Yellow(ui.Bold("==================================================")))
	fmt.Println(ui.Yellow(ui.Bold("Initializing server environment...")))
	fmt.Println(ui.Yellow(ui.Bold("==================================================")))
	fmt.Println()

	// Parse optional arguments (both "-d example.com" and "-d=example.com").
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-d" || arg == "--domain":
			if i+1 < len(args) {
				cfg.BaseDomain = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "-d=") || strings.HasPrefix(arg, "--domain="):
			cfg.BaseDomain = arg[strings.Index(arg, "=")+1:]
		case arg == "-e" || arg == "--email":
			if i+1 < len(args) {
				cfg.Email = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "-e=") || strings.HasPrefix(arg, "--email="):
			cfg.Email = arg[strings.Index(arg, "=")+1:]
		case arg == "-p" || arg == "--port":
			if i+1 < len(args) {
				p, _ := strconv.Atoi(args[i+1])
				if p > 0 && p <= 65535 {
					cfg.DefaultPort = p
				}
				i++
			}
		case strings.HasPrefix(arg, "-p=") || strings.HasPrefix(arg, "--port="):
			p, _ := strconv.Atoi(arg[strings.Index(arg, "=")+1:])
			if p > 0 && p <= 65535 {
				cfg.DefaultPort = p
			}
		case arg == "--webroot":
			if i+1 < len(args) {
				cfg.WebrootDir = args[i+1]
				i++
			}
		case strings.HasPrefix(arg, "--webroot="):
			cfg.WebrootDir = arg[strings.Index(arg, "=")+1:]
		}
	}

	// Validate user-provided settings before they reach config files or shells.
	cfg.BaseDomain = strings.ToLower(strings.TrimSpace(cfg.BaseDomain))
	if cfg.BaseDomain != "" && !nginx.ValidDomainLike(cfg.BaseDomain) {
		fmt.Printf("%s invalid base domain %q\n", ui.Red("Error:"), cfg.BaseDomain)
		os.Exit(1)
	}
	if cfg.Email == "" && cfg.BaseDomain != "" {
		cfg.Email = "admin@" + cfg.BaseDomain
	}
	if cfg.Email != "" && !nginx.ValidEmail(cfg.Email) {
		fmt.Printf("%s invalid ACME e-mail address: %q\n", ui.Red("Error:"), cfg.Email)
		os.Exit(1)
	}
	if cfg.Email == "" {
		fmt.Printf("%s no ACME e-mail configured — expiry reminders are disabled (optional: cert init -e you@example.com)\n", ui.Yellow("Note:"))
	}

	// 1. Install system packages.
	fmt.Println("1. Checking and installing OS dependencies (nginx, openssl, curl, cron)...")
	pm := sysutil.DetectPackageManager()
	if pm != nil {
		fmt.Printf("   detected package manager: %s\n", ui.Cyan(pm.Name))
		if len(pm.UpdateCmd) > 0 {
			fmt.Print("   refreshing package index... ")
			_ = sysutil.RunPrivileged(pm.UpdateCmd[0], pm.UpdateCmd[1:]...)
			fmt.Println(ui.Green("done"))
		}

		installArgs := append(pm.InstallCmd[1:], pm.Packages...)
		fmt.Printf("   installing required packages (%s)... ", strings.Join(pm.Packages, ", "))
		// Snapshot which packages are absent NOW, before installing them:
		// 'cert uninstall' will only ever remove these.
		missing := []string{}
		for _, pkg := range pm.Packages {
			if !sysutil.IsPackageInstalled(pm, pkg) {
				missing = append(missing, pkg)
			}
		}
		if err := sysutil.RunPrivileged(pm.InstallCmd[0], installArgs...); err != nil {
			fmt.Printf("%s (ignored, some packages may already be installed: %v)\n", ui.Yellow("warning"), err)
		} else {
			if len(missing) > 0 {
				state := state.LoadState()
				state.PackagesInstalled = missing
				_ = state.Save()
			}
			fmt.Println(ui.Green("done"))
		}
	} else {
		fmt.Printf("   %s unknown package manager, skipping automatic package installation. Make sure nginx/curl/openssl are available\n", ui.Yellow("Note:"))
	}

	// 2. Enable and start nginx (snapshot pre-existing service state first, so
	// 'cert uninstall' can restore it).
	fmt.Print("2. Enabling and starting nginx... ")
	wasEnabled := sysutil.ServiceIsEnabled("nginx")
	wasActive := sysutil.ServiceIsActive("nginx")
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = sysutil.RunPrivileged("systemctl", "enable", "nginx")
		_ = sysutil.RunPrivileged("systemctl", "start", "nginx")
	} else if _, err := exec.LookPath("rc-service"); err == nil {
		_ = sysutil.RunPrivileged("rc-update", "add", "nginx")
		_ = sysutil.RunPrivileged("rc-service", "nginx", "start")
	}
	if !wasEnabled || !wasActive {
		state := state.LoadState()
		if !wasEnabled {
			state.NginxEnabledByUs = true
		}
		if !wasActive {
			state.NginxStartedByUs = true
		}
		_ = state.Save()
	}
	fmt.Println(ui.Green("done"))

	// 3. Create working directories and the ACME account key.
	fmt.Println("3. Creating working directories and the ACME account key...")
	for _, dir := range []string{cfg.CertDir, cfg.NginxConfDir, cfg.WebrootDir, acme.DefaultAccountDir} {
		fmt.Printf("   creating %s... ", dir)
		if err := state.EnsureTrackedDir(dir, 0755); err != nil {
			fmt.Printf("%s %v\n", ui.Red("failed:"), err)
			os.Exit(1)
		}
		fmt.Println(ui.Green("done"))
	}
	if err := sysutil.EnsureDir(acme.DefaultAccountDir, 0700); err != nil {
		fmt.Printf("%s cannot create account directory: %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}
	if _, err := acme.LoadOrCreateAccountKey(acme.DefaultAccountDir); err != nil {
		fmt.Printf("%s cannot create ACME account key: %v\n", ui.Red("failed:"), err)
		os.Exit(1)
	}

	// 4. Deploy the shared ACME challenge endpoint.
	fmt.Println("4. Configuring the shared nginx ACME challenge endpoint...")
	if err := ensureSharedConfigs(cfg); err != nil {
		fmt.Printf("   %s %v\n", ui.Yellow("warning:"), err)
	} else {
		fmt.Println("   " + ui.Green("done"))
	}

	// 5. Save the global configuration.
	fmt.Print("5. Saving configuration... ")
	_ = config.SaveConfig(cfg, config.GlobalConfigPath)
	fmt.Println(ui.Green("done (file: " + config.GlobalConfigPath + ")"))

	// 6. Install cert to the system PATH (before cron so the job points at
	// the installed binary rather than a temporary build path).
	fmt.Println("6. Installing cert to the system PATH...")
	HandleInstall()

	// 7. Install the daily renewal cron job.
	fmt.Print("7. Installing the daily certificate renewal cron job... ")
	if err := installRenewalCron(); err != nil {
		fmt.Printf("%s %v\n", ui.Yellow("warning:"), err)
	} else {
		fmt.Println(ui.Green("done (" + renewalCronPath + ")"))
	}

	fmt.Println()
	fmt.Println(ui.Green(ui.Bold("🎉 Server environment initialized!")))
	fmt.Println()
	fmt.Println("Active settings:")
	fmt.Printf("  base domain    : %s\n", ui.Cyan(cfg.BaseDomain))
	fmt.Printf("  default port   : %d\n", cfg.DefaultPort)
	fmt.Printf("  ACME webroot   : %s\n", ui.Cyan(cfg.WebrootDir))
	fmt.Println()
	fmt.Println("Next steps, for example:")
	fmt.Printf("  cert add test           # HTTPS for test.%s, proxying to port %d\n", cfg.BaseDomain, cfg.DefaultPort)
	fmt.Printf("  cert apply -f cert-tool.yml   # or manage all sites declaratively\n")
}
