package nginx

import "testing"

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
