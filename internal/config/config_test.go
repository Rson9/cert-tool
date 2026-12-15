package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnvFileRoundtrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERT_CONFIG", filepath.Join(dir, "config.json"))

	if err := SaveEnvValues(map[string]string{
		"CLOUDFLARE_DNS_API_TOKEN": "abc'def",
		"ALICLOUD_SECRET_KEY":      "secret",
	}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(EnvFilePath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("env file mode = %o, want 600", info.Mode().Perm())
	}

	// Existing variables take precedence over the file.
	t.Setenv("ALICLOUD_SECRET_KEY", "from-env")
	if err := os.Unsetenv("CLOUDFLARE_DNS_API_TOKEN"); err != nil {
		t.Fatal(err)
	}
	defer os.Unsetenv("CLOUDFLARE_DNS_API_TOKEN")

	LoadEnvFile()
	if got := os.Getenv("CLOUDFLARE_DNS_API_TOKEN"); got != "abc'def" {
		t.Errorf("loaded token = %q, want abc'def", got)
	}
	if got := os.Getenv("ALICLOUD_SECRET_KEY"); got != "from-env" {
		t.Errorf("existing env var was overwritten: %q", got)
	}
}
