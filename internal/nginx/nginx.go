package nginx

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	"github.com/Rson9/cert-tool/internal/sysutil"
)

// ManagedMarker marks nginx configs created by this tool. Only files with this
// marker are ever modified or deleted by "cert apply --prune".
const ManagedMarker = "Managed by cert-tool"

// CertBaseName maps a domain to a filesystem-safe name (wildcards included).
func CertBaseName(domain string) string {
	return strings.ReplaceAll(domain, "*", "_wildcard")
}

// RenderToFile renders a template into a temp file and copies it to destPath
// with safe permissions.
func RenderToFile(name, tmplBody, destPath string, data interface{}) error {
	tmpl, err := template.New(name).Parse(tmplBody)
	if err != nil {
		return fmt.Errorf("template error: %w", err)
	}

	tmp, err := os.CreateTemp("", "cert-tool-*.conf")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if err := tmpl.Execute(tmp, data); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	return sysutil.WritePrivilegedFile(destPath, mustReadFile(tmp.Name()), 0644)
}

func mustReadFile(path string) []byte {
	data, _ := os.ReadFile(path)
	return data
}

// ConfigDump returns the fully expanded nginx configuration (`nginx -T`).
func ConfigDump() (string, error) {
	nginxBin, err := sysutil.FindNginx()
	if err != nil {
		return "", err
	}
	return sysutil.RunPrivilegedOutput(nginxBin, "-T")
}

// ==========================================
// Nginx templates & data structures
// ==========================================

// NginxConfig holds the data used to render the per-site Nginx config.
type NginxConfig struct {
	FullDomain  string
	ServerNames string // primary domain plus any SANs
	CertPath    string
	KeyPath     string
	UpstreamURL string
	UpstreamTLS bool // upstream is https:// — enable SNI
	WebrootDir  string
	ListenSSL   string // TLS listen directives (adapted to the installed nginx version)
	IPv6        bool
}

const NginxTemplate = `# Managed by cert-tool. Manual changes may be overwritten by "cert add".
# Site: {{.FullDomain}}

server {
    listen 80;
{{if .IPv6}}    listen [::]:80;
{{end}}    server_name {{.ServerNames}};

    # ACME HTTP-01 challenge (needed so certificate renewal keeps working)
    location /.well-known/acme-challenge/ {
        root {{.WebrootDir}};
    }

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    {{.ListenSSL}}
    server_name {{.ServerNames}};

    ssl_certificate     {{.CertPath}};
    ssl_certificate_key {{.KeyPath}};

    ssl_session_cache   shared:cert_tool_ssl:10m;
    ssl_session_timeout 1d;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
    ssl_prefer_server_ciphers off;

    client_max_body_size 100m;

    location / {
        proxy_pass {{.UpstreamURL}};
{{if .UpstreamTLS}}        # HTTPS upstream: send SNI so virtual-hosted backends handshake
        proxy_ssl_server_name on;
        proxy_ssl_name $proxy_host;
{{end}}        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket / upgrade support (safe for plain HTTP traffic too)
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $cert_tool_connection_upgrade;

        # Long timeouts keep idle WebSocket connections alive
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
`

// ChallengeConfig holds the data used to render the shared ACME challenge
// endpoint. DefaultServer is only claimed when port 80 has no other
// default_server, so an existing nginx setup is never hijacked.
type ChallengeConfig struct {
	WebrootDir    string
	DefaultServer string // " default_server" or ""
	IPv6          bool
}

const ChallengeTemplate = `# Managed by cert-tool. Shared ACME HTTP-01 challenge endpoint.
server {
    listen 80{{.DefaultServer}};
{{if .IPv6}}    listen [::]:80{{.DefaultServer}};
{{end}}    server_name _;

    location /.well-known/acme-challenge/ {
        root {{.WebrootDir}};
    }

    location / {
        return 404;
    }
}
`

// UpgradeMapTemplate defines a shared map used by every site config so that
// WebSocket upgrades work while ordinary HTTP requests get "close".
const UpgradeMapTemplate = `# Managed by cert-tool. Shared WebSocket "Connection" header map.
map $http_upgrade $cert_tool_connection_upgrade {
    default upgrade;
    ''      close;
}
`

// DefaultTLSConfig holds the data used to render the shared unknown-domain
// rejection server block on port 443.
type DefaultTLSConfig struct {
	IPv6 bool
}

// DefaultTLSTemplate rejects TLS handshakes for domain names that do not match
// any configured site, so removed/unknown domains cannot fall back to another
// site's certificate or content.
const DefaultTLSTemplate = `# Managed by cert-tool. Rejects HTTPS requests for unknown domains.
server {
    listen 443 ssl default_server;
{{if .IPv6}}    listen [::]:443 ssl default_server;
{{end}}    ssl_reject_handshake on;
    server_name _;
}
`

// SSLRejectHandshakeSupported reports whether the installed nginx supports
// ssl_reject_handshake (1.19.4+).
func SSLRejectHandshakeSupported() bool {
	major, minor, patch, err := nginxVersion()
	if err != nil {
		return false
	}
	if major != 1 {
		return major > 1
	}
	return minor > 19 || (minor == 19 && patch >= 4)
}

// SSLListenDirective returns the TLS listen block matching the installed nginx
// version: nginx >= 1.25.1 deprecates "listen ... http2" in favour of "http2 on;".
func SSLListenDirective() string {
	return SSLListenDirectiveFor(false)
}

// SSLListenDirectiveFor is SSLListenDirective with optional IPv6 listeners.
func SSLListenDirectiveFor(ipv6 bool) string {
	newSyntax := false
	if major, minor, patch, err := nginxVersion(); err == nil {
		if major > 1 || (major == 1 && (minor > 25 || (minor == 25 && patch >= 1))) {
			newSyntax = true
		}
	}
	if newSyntax {
		lines := "listen 443 ssl;"
		if ipv6 {
			lines += "\n    listen [::]:443 ssl;"
		}
		return lines + "\n    http2 on;"
	}
	lines := "listen 443 ssl http2;"
	if ipv6 {
		lines += "\n    listen [::]:443 ssl http2;"
	}
	return lines
}

// IPv6Available reports whether the host kernel has IPv6 enabled. Generated
// configs only add [::] listeners when IPv6 can actually bind.
func IPv6Available() bool {
	if data, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		return strings.TrimSpace(string(data)) == "0"
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() == nil {
			return true
		}
	}
	return false
}

// nginxVersion parses the installed nginx version (nginx prints it to stderr).
func nginxVersion() (major, minor, patch int, err error) {
	nginxBin, ferr := sysutil.FindNginx()
	if ferr != nil {
		return 0, 0, 0, ferr
	}
	out, _ := exec.Command(nginxBin, "-v").CombinedOutput()
	re := regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`)
	m := re.FindStringSubmatch(string(out))
	if len(m) < 4 {
		return 0, 0, 0, fmt.Errorf("unable to parse nginx version from %q", strings.TrimSpace(string(out)))
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	patch, _ = strconv.Atoi(m[3])
	return major, minor, patch, nil
}

// ==========================================
// Domain / upstream parsing & validation
// ==========================================

var (
	// Labels of letters, digits and hyphens, separated by dots. A single label
	// ("api") is allowed as input and gets expanded against the base domain.
	domainPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	upstreamPattern = regexp.MustCompile(`^(https?://[a-z0-9.\-:\[\]_/]+|unix:/[a-zA-Z0-9._/\-]+)$`)
	emailPattern    = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
)

// ValidDomainLike reports whether s is a safe, syntactically valid (sub)domain.
func ValidDomainLike(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || len(s) > 253 {
		return false
	}
	return domainPattern.MatchString(s)
}

// ValidDomainSpec validates a site domain, allowing a leading "*." wildcard
// (which requires DNS-01 and is enforced elsewhere).
func ValidDomainSpec(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.HasPrefix(s, "*.") {
		s = strings.TrimPrefix(s, "*.")
	}
	return ValidDomainLike(s)
}

// ValidUpstream reports whether the upstream URL is safe to embed in the
// generated nginx config (no whitespace, quotes, semicolons or braces).
func ValidUpstream(s string) bool {
	return upstreamPattern.MatchString(s)
}

// ValidEmail reports whether s looks like a usable e-mail address.
func ValidEmail(s string) bool {
	return emailPattern.MatchString(s)
}

// ParseDomain expands a short subdomain against the configured base domain and
// returns both the subdomain label and the fully qualified domain name.
func ParseDomain(inputDomain, baseDomain string) (subdomain string, fullDomain string) {
	inputDomain = strings.ToLower(strings.TrimSpace(inputDomain))
	baseDomain = strings.ToLower(strings.TrimSpace(baseDomain))
	if strings.Contains(inputDomain, ".") {
		fullDomain = inputDomain
		if baseDomain != "" && strings.HasSuffix(inputDomain, "."+baseDomain) {
			subdomain = strings.TrimSuffix(inputDomain, "."+baseDomain)
		} else {
			parts := strings.Split(inputDomain, ".")
			subdomain = parts[0]
		}
	} else {
		subdomain = inputDomain
		if baseDomain != "" {
			fullDomain = inputDomain + "." + baseDomain
		} else {
			fullDomain = inputDomain
		}
	}
	return subdomain, fullDomain
}

// ResolveUpstream builds the upstream proxy target from the given options.
// Supported forms: "host[:port]", "http(s)://host[:port][/path]" and "unix:/path/to.sock".
func ResolveUpstream(port int, customUpstream string, defaultPort int) string {
	if customUpstream != "" {
		if strings.HasPrefix(customUpstream, "unix:") || strings.HasPrefix(customUpstream, "http://") || strings.HasPrefix(customUpstream, "https://") {
			return customUpstream
		}
		return "http://" + customUpstream
	}
	if port > 0 {
		return fmt.Sprintf("http://127.0.0.1:%d", port)
	}
	return fmt.Sprintf("http://127.0.0.1:%d", defaultPort)
}

// ==========================================
// Existing nginx setup inspection (coexistence)
// ==========================================
//
// The tool is designed to coexist with a pre-existing nginx installation:
// it never rewrites foreign server blocks. These helpers parse an
// `nginx -T` dump (the fully expanded configuration) to detect the three
// situations where naive automation would break an existing setup.

// nginxConfigSections splits an `nginx -T` dump into file path → content.
// nginx -T prints a "# configuration file <path>:" header before each file.
func nginxConfigSections(dump string) map[string]string {
	sections := map[string]string{}
	current := ""
	for _, line := range strings.Split(dump, "\n") {
		if strings.HasPrefix(line, "# configuration file ") {
			current = strings.TrimSpace(strings.TrimPrefix(line, "# configuration file "))
			current = strings.TrimSuffix(current, ":")
			continue
		}
		if current != "" {
			sections[current] += line + "\n"
		}
	}
	return sections
}

// listenIsPort80 reports whether a listen directive binds port 80.
func listenIsPort80(arg string) bool {
	return listenIsPort(arg, "80")
}

// listenIsPort reports whether a listen directive binds the given port. A
// listen directive without an explicit port defaults to port 80.
func listenIsPort(arg, port string) bool {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "unix:") {
		return false
	}
	if strings.HasPrefix(arg, "[::]") {
		rest := strings.TrimPrefix(arg, "[::]")
		if rest == "" {
			return port == "80" // listen [::];
		}
		return strings.HasPrefix(rest, ":"+port)
	}
	if idx := strings.LastIndex(arg, ":"); idx >= 0 {
		return arg[idx+1:] == port
	}
	if _, err := strconv.Atoi(arg); err == nil {
		return arg == port // bare port number: listen 443;
	}
	return port == "80" // bare address: listen 0.0.0.0;  → default port 80
}

// HasDefaultServerOnPort80 reports whether any config file other than
// ignoreFile already claims the port 80 default_server. Claiming it twice
// makes nginx refuse to start, so our challenge endpoint must back off.
func HasDefaultServerOnPort80(dump, ignoreFile string) bool {
	return HasDefaultServerOnPort(dump, "80", ignoreFile)
}

// HasDefaultServerOnPort reports whether any config file other than ignoreFile
// already claims the given port's default_server.
func HasDefaultServerOnPort(dump, port, ignoreFile string) bool {
	listenRe := regexp.MustCompile(`(?m)^\s*listen\s+([^;]+);`)
	for path, content := range nginxConfigSections(dump) {
		if path == ignoreFile {
			continue
		}
		for _, match := range listenRe.FindAllStringSubmatch(content, -1) {
			fields := strings.Fields(match[1])
			if len(fields) == 0 {
				continue
			}
			if !listenIsPort(fields[0], port) {
				continue
			}
			for _, opt := range fields[1:] {
				if opt == "default_server" {
					return true
				}
			}
		}
	}
	return false
}

// FindServerNameConflict returns the config file that already serves the given
// domain (exact or wildcard match), ignoring tool-managed files. HTTP-01
// challenges for such domains would hit that server block and fail.
func FindServerNameConflict(dump, domain, ignoreFile string) string {
	nameRe := regexp.MustCompile(`(?m)^\s*server_name\s+([^;]+);`)
	for path, content := range nginxConfigSections(dump) {
		if path == ignoreFile {
			continue
		}
		if strings.Contains(content, ManagedMarker) {
			continue // our own site configs
		}
		for _, match := range nameRe.FindAllStringSubmatch(content, -1) {
			for _, name := range strings.Fields(match[1]) {
				name = strings.ToLower(name)
				if name == "_" || name == "" {
					continue
				}
				if name == strings.ToLower(domain) {
					return path
				}
				if strings.HasPrefix(name, "*.") && strings.HasSuffix(strings.ToLower(domain), strings.TrimPrefix(name, "*")) {
					return path
				}
			}
		}
	}
	return ""
}

// ConfDirIsIncluded reports whether the tool's config directory is actually
// loaded by the running nginx configuration.
func ConfDirIsIncluded(dump, probePath string) bool {
	return strings.Contains(dump, probePath)
}
