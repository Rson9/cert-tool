package nginx

import (
	"strings"
	"testing"
	"text/template"
)

func TestParseDomain(t *testing.T) {
	cases := []struct {
		input, base   string
		wantSub, want string
	}{
		{"api", "example.com", "api", "api.example.com"},
		{"api.example.com", "example.com", "api", "api.example.com"},
		{"foo.bar.com", "example.com", "foo", "foo.bar.com"},
		{"*.example.com", "example.com", "*", "*.example.com"},
		{"API.Example.COM", "example.com", "api", "api.example.com"},
		{"api", "", "api", "api"},
		{" dev ", "example.com", "dev", "dev.example.com"},
	}
	for _, c := range cases {
		sub, full := ParseDomain(c.input, c.base)
		if sub != c.wantSub || full != c.want {
			t.Errorf("ParseDomain(%q, %q) = (%q, %q), want (%q, %q)", c.input, c.base, sub, full, c.wantSub, c.want)
		}
	}
}

func TestValidDomainSpec(t *testing.T) {
	valid := []string{"api", "api.example.com", "*.example.com", "a-b.example.co.uk", "x.io"}
	invalid := []string{"", "*", "*.", "bad;rm -rf /", "a b.com", "exa mple.com", "-bad.example.com", "bad-.example.com", "a..b", "example.com/../../etc"}

	for _, d := range valid {
		if !ValidDomainSpec(d) {
			t.Errorf("ValidDomainSpec(%q) = false, want true", d)
		}
	}
	for _, d := range invalid {
		if ValidDomainSpec(d) {
			t.Errorf("ValidDomainSpec(%q) = true, want false", d)
		}
	}
}

func TestValidUpstream(t *testing.T) {
	valid := []string{
		"http://127.0.0.1:8080",
		"https://10.0.0.2:5000/api",
		"http://localhost:3000",
		"unix:/run/app.sock",
	}
	invalid := []string{
		"http://x; include /etc/passwd",
		"http://x}",
		"ftp://x",
		"http://a b",
		"http://x\"; server_name evil",
	}

	for _, u := range valid {
		if !ValidUpstream(u) {
			t.Errorf("ValidUpstream(%q) = false, want true", u)
		}
	}
	for _, u := range invalid {
		if ValidUpstream(u) {
			t.Errorf("ValidUpstream(%q) = true, want false", u)
		}
	}
}

func TestValidEmail(t *testing.T) {
	valid := []string{"admin@example.com", "a.b+c@sub.example.co.uk"}
	invalid := []string{"", "admin", "admin@localhost", "a b@example.com", "admin@example.com; rm -rf /"}

	for _, e := range valid {
		if !ValidEmail(e) {
			t.Errorf("ValidEmail(%q) = false, want true", e)
		}
	}
	for _, e := range invalid {
		if ValidEmail(e) {
			t.Errorf("ValidEmail(%q) = true, want false", e)
		}
	}
}

func TestCertBaseName(t *testing.T) {
	cases := map[string]string{
		"api.example.com": "api.example.com",
		"*.example.com":   "_wildcard.example.com",
		"plain":           "plain",
	}
	for input, want := range cases {
		if got := CertBaseName(input); got != want {
			t.Errorf("CertBaseName(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestSiteTemplateServerNamesAndIPv6(t *testing.T) {
	tmpl := template.Must(template.New("site").Parse(NginxTemplate))
	render := func(data NginxConfig) string {
		var buf strings.Builder
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	out := render(NginxConfig{
		FullDomain:  "api.example.com",
		ServerNames: "api.example.com www.example.com",
		CertPath:    "/etc/nginx/ssl/api.example.com.pem",
		KeyPath:     "/etc/nginx/ssl/api.example.com.key",
		UpstreamURL: "http://127.0.0.1:8080",
		WebrootDir:  "/var/www/cert-challenge",
		ListenSSL:   "listen 443 ssl;",
		IPv6:        true,
	})
	if !strings.Contains(out, "server_name api.example.com www.example.com;") {
		t.Errorf("SANs missing from server_name:\n%s", out)
	}
	if !strings.Contains(out, "listen [::]:80;") {
		t.Errorf("IPv6 HTTP listener missing:\n%s", out)
	}

	out = render(NginxConfig{
		FullDomain:  "api.example.com",
		ServerNames: "api.example.com",
		ListenSSL:   SSLListenDirectiveFor(false),
		IPv6:        false,
	})
	if strings.Contains(out, "[::]") {
		t.Errorf("IPv6 listeners must be omitted when IPv6 is disabled:\n%s", out)
	}
}

func TestSSLListenDirectiveFor(t *testing.T) {
	if got := SSLListenDirectiveFor(false); strings.Contains(got, "[::]") {
		t.Errorf("ipv4-only directive contains IPv6 listener: %q", got)
	}
	if got := SSLListenDirectiveFor(true); !strings.Contains(got, "listen [::]:443") {
		t.Errorf("IPv6 directive missing [::]:443 listener: %q", got)
	}
}

func TestSiteTemplateUpstreamTLS(t *testing.T) {
	tmpl := template.Must(template.New("site").Parse(NginxTemplate))
	render := func(data NginxConfig) string {
		var buf strings.Builder
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	base := NginxConfig{
		FullDomain:  "api.example.com",
		ServerNames: "api.example.com",
		UpstreamURL: "https://backend.internal:8443",
		ListenSSL:   "listen 443 ssl;",
	}
	base.UpstreamTLS = true
	out := render(base)
	if !strings.Contains(out, "proxy_ssl_server_name on;") {
		t.Errorf("HTTPS upstream must enable SNI:\n%s", out)
	}
	base.UpstreamTLS = false
	base.UpstreamURL = "http://127.0.0.1:8080"
	out = render(base)
	if strings.Contains(out, "proxy_ssl_server_name") {
		t.Errorf("plain HTTP upstream must not enable proxy_ssl_server_name:\n%s", out)
	}
}

func TestDefaultTLSTemplate(t *testing.T) {
	tmpl := template.Must(template.New("default-tls").Parse(DefaultTLSTemplate))
	render := func(data DefaultTLSConfig) string {
		var buf strings.Builder
		if err := tmpl.Execute(&buf, data); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	out := render(DefaultTLSConfig{IPv6: true})
	for _, want := range []string{
		"listen 443 ssl default_server;",
		"listen [::]:443 ssl default_server;",
		"ssl_reject_handshake on;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("IPv6 default TLS config missing %q:\n%s", want, out)
		}
	}

	out = render(DefaultTLSConfig{IPv6: false})
	if strings.Contains(out, "[::]") {
		t.Errorf("IPv4-only default TLS config must not include IPv6:\n%s", out)
	}
	if !strings.Contains(out, "listen 443 ssl default_server;") {
		t.Errorf("default TLS config missing default_server listener:\n%s", out)
	}
}
