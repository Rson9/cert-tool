package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Rson9/cert-tool/internal/sysutil"
	"github.com/Rson9/cert-tool/internal/ui"
)

// ==========================================
// Global configuration constants & model
// ==========================================

const (
	defaultCertDir      = "/etc/nginx/ssl"
	defaultNginxConfDir = "/etc/nginx/conf.d"
	defaultWebrootDir   = "/var/www/cert-challenge"
	defaultPort         = 8080

	GlobalConfigPath   = "/etc/cert-tool/config.json"
	ChallengeConfName  = "00-acme-challenge.conf"
	MapConfName        = "00-cert-tool-map.conf"
	DefaultTLSConfName = "00-cert-tool-default.conf"
)

// Config holds the tool-wide settings shared by all commands.
type Config struct {
	BaseDomain   string `json:"base_domain"`    // default base domain, e.g. example.com
	CertDir      string `json:"cert_dir"`       // where issued certificates are installed
	NginxConfDir string `json:"nginx_conf_dir"` // nginx conf.d directory
	WebrootDir   string `json:"webroot_dir"`    // ACME HTTP-01 challenge webroot
	Email        string `json:"email"`          // ACME account e-mail
	DefaultPort  int    `json:"default_port"`   // default local upstream port
}

// GetConfigFile returns the config file that is (or will be) in use.
func GetConfigFile() string {
	if env := os.Getenv("CERT_CONFIG"); env != "" {
		return env
	}
	if _, err := os.Stat(GlobalConfigPath); err == nil {
		return GlobalConfigPath
	}
	home, _ := os.UserHomeDir()
	userConfig := filepath.Join(home, ".config/cert-tool/config.json")
	if _, err := os.Stat(userConfig); err == nil {
		return userConfig
	}
	if sysutil.IsRoot() {
		return GlobalConfigPath
	}
	return userConfig
}

// LoadConfig reads the configuration, falling back to sensible defaults.
func LoadConfig() (*Config, string) {
	cfg := &Config{
		CertDir:      defaultCertDir,
		NginxConfDir: defaultNginxConfDir,
		WebrootDir:   defaultWebrootDir,
		DefaultPort:  defaultPort,
	}

	confPath := GetConfigFile()
	data, err := os.ReadFile(confPath)
	if err == nil {
		if jerr := json.Unmarshal(data, cfg); jerr != nil {
			fmt.Fprintf(os.Stderr, "%s ignoring invalid config file %s: %v\n", ui.Yellow("Warning:"), confPath, jerr)
		}
	}

	// Fill in defaults for empty fields.
	if cfg.CertDir == "" {
		cfg.CertDir = defaultCertDir
	}
	if cfg.NginxConfDir == "" {
		cfg.NginxConfDir = defaultNginxConfDir
	}
	if cfg.WebrootDir == "" {
		cfg.WebrootDir = defaultWebrootDir
	}
	if cfg.DefaultPort == 0 {
		cfg.DefaultPort = defaultPort
	}
	cfg.BaseDomain = strings.ToLower(strings.TrimSpace(cfg.BaseDomain))
	if cfg.Email == "" && cfg.BaseDomain != "" {
		cfg.Email = "admin@" + cfg.BaseDomain
	}

	return cfg, confPath
}

// LockFilePath returns the cross-process lock file next to the active config.
func LockFilePath() string {
	return filepath.Join(filepath.Dir(GetConfigFile()), "cert-tool.lock")
}

// EnvFilePath returns the file storing DNS provider credentials for
// unattended renewal (next to the active config file).
func EnvFilePath() string {
	return filepath.Join(filepath.Dir(GetConfigFile()), "env")
}

// LoadEnvFile loads KEY=value pairs from the credentials file into the
// process environment. Existing environment variables take precedence.
func LoadEnvFile() {
	data, err := os.ReadFile(EnvFilePath())
	if err != nil {
		return
	}
	for key, value := range parseEnvFile(string(data)) {
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, value)
		}
	}
}

// SaveEnvValues merges non-empty KEY=value pairs into the credentials file
// with mode 0600.
func SaveEnvValues(values map[string]string) error {
	path := EnvFilePath()
	merged := map[string]string{}
	if data, err := os.ReadFile(path); err == nil {
		merged = parseEnvFile(string(data))
	} else if !os.IsNotExist(err) {
		return err
	}
	for key, value := range values {
		if value != "" {
			merged[key] = value
		}
	}
	if len(merged) == 0 {
		return nil
	}

	keys := make([]string, 0, len(merged))
	for key := range merged {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Managed by cert-tool. DNS provider credentials for unattended renewal.\n")
	for _, key := range keys {
		b.WriteString(key)
		b.WriteString("=")
		b.WriteString(quoteEnvValue(merged[key]))
		b.WriteString("\n")
	}
	return sysutil.WritePrivilegedFile(path, []byte(b.String()), 0600)
}

func parseEnvFile(content string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		values[key] = unquoteEnvValue(strings.TrimSpace(value))
	}
	return values
}

func unquoteEnvValue(value string) string {
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return strings.ReplaceAll(value[1:len(value)-1], `'\''`, `'`)
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return value[1 : len(value)-1]
	}
	return value
}

func quoteEnvValue(value string) string {
	return "'" + strings.ReplaceAll(value, `'`, `'\''`) + "'"
}

// SaveConfig persists the configuration with safe permissions.
func SaveConfig(cfg *Config, targetPath string) error {
	dir := filepath.Dir(targetPath)
	if err := sysutil.RunPrivileged("mkdir", "-p", dir); err != nil {
		return err
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp("", "cert-config-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile.Name())
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		return err
	}
	tmpFile.Close()

	if err := sysutil.RunPrivileged("cp", tmpFile.Name(), targetPath); err != nil {
		return err
	}
	_ = sysutil.RunPrivileged("chmod", "644", targetPath)
	return nil
}
