package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

	GlobalConfigPath  = "/etc/cert-tool/config.json"
	ChallengeConfName = "00-acme-challenge.conf"
	MapConfName       = "00-cert-tool-map.conf"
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
