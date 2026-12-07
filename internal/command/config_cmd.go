package command

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/nginx"
	"github.com/Rson9/cert-tool/internal/ui"
)

// ==========================================
// Command: cert config
// ==========================================

func HandleConfig(args []string, cfg *config.Config) {
	_, confPath := config.LoadConfig()

	if len(args) == 0 || args[0] == "show" {
		fmt.Println(ui.Yellow("Current configuration (file: " + confPath + ")"))
		data, _ := json.MarshalIndent(cfg, "", "  ")
		fmt.Println(string(data))
		return
	}

	if args[0] == "path" {
		fmt.Println(confPath)
		return
	}

	if args[0] == "set" {
		if len(args) < 3 {
			fmt.Println(ui.Red("Error: usage: cert config set <key> <value>"))
			fmt.Println("Supported keys: domain, port, email, webroot, cert_dir, nginx_conf_dir")
			return
		}
		key := strings.ToLower(args[1])
		val := args[2]

		switch key {
		case "domain", "base_domain":
			val = strings.ToLower(val)
			if !nginx.ValidDomainLike(val) {
				fmt.Println(ui.Red("Error: invalid domain: " + val))
				return
			}
			cfg.BaseDomain = val
		case "port", "default_port":
			p, err := strconv.Atoi(val)
			if err != nil || p <= 0 || p > 65535 {
				fmt.Println(ui.Red("Error: port must be between 1 and 65535"))
				return
			}
			cfg.DefaultPort = p
		case "email":
			if !nginx.ValidEmail(val) {
				fmt.Println(ui.Red("Error: invalid e-mail address: " + val))
				return
			}
			cfg.Email = val
		case "webroot", "webroot_dir":
			cfg.WebrootDir = val
		case "cert_dir":
			cfg.CertDir = val
		case "nginx_conf_dir":
			cfg.NginxConfDir = val
		default:
			fmt.Println(ui.Red("Error: unknown config key: " + key))
			return
		}

		if err := config.SaveConfig(cfg, confPath); err != nil {
			fmt.Printf("%s failed to save configuration: %v\n", ui.Red("Error:"), err)
			return
		}
		fmt.Println(ui.Green("✅ Configuration saved to " + confPath))
		return
	}

	fmt.Println(ui.Red("Unknown subcommand. Usage: cert config [show|path|set <key> <value>]"))
}
