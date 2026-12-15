// Command cert is a small HTTPS certificate & nginx reverse-proxy manager.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/Rson9/cert-tool/internal/acme"
	"github.com/Rson9/cert-tool/internal/buildinfo"
	"github.com/Rson9/cert-tool/internal/command"
	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/lock"
	"github.com/Rson9/cert-tool/internal/sysutil"
	"github.com/Rson9/cert-tool/internal/ui"
)

// privilegedCommands manage system state and re-execute themselves through sudo
// so the whole pipeline runs with a single privilege prompt.
var privilegedCommands = map[string]bool{
	"init":      true,
	"add":       true,
	"remove":    true,
	"apply":     true,
	"renew":     true,
	"install":   true,
	"uninstall": true,
	"update":    true,
}

// lockedCommands mutate certificates or nginx configuration and must be
// serialized across processes (cron renewal vs. manual commands).
var lockedCommands = map[string]bool{
	"init":      true,
	"add":       true,
	"remove":    true,
	"apply":     true,
	"renew":     true,
	"uninstall": true,
}

func main() {
	if len(os.Args) < 2 {
		showHelp()
		os.Exit(1)
	}

	commandName := os.Args[1]
	if privilegedCommands[commandName] && !isReadOnlyInvocation(commandName) && needsElevation(commandName) {
		elevateIfNeeded()
	}

	cfg, _ := config.LoadConfig()
	// Pick up DNS provider credentials saved for unattended renewal.
	config.LoadEnvFile()

	if lockedCommands[commandName] && !isReadOnlyInvocation(commandName) {
		fileLock, err := lock.Acquire(config.LockFilePath(), true)
		if err != nil {
			fmt.Printf("%s cannot acquire lock %s: %v\n", ui.Red("Error:"), config.LockFilePath(), err)
			os.Exit(1)
		}
		defer func() {
			if commandName == "uninstall" {
				// Successful uninstall ends here; drop the lock file too so
				// nothing is left behind. (On failure os.Exit skips this.)
				_ = os.Remove(config.LockFilePath())
			}
			fileLock.Release()
		}()
	}

	switch commandName {
	case "add":
		command.HandleAdd(os.Args[2:], cfg)
	case "remove":
		command.HandleRemove(os.Args[2:], cfg)
	case "apply":
		command.HandleApply(os.Args[2:], cfg)
	case "renew":
		command.HandleRenew(os.Args[2:], cfg)
	case "list":
		command.HandleList(cfg)
	case "test":
		command.HandleTest(os.Args[2:], cfg)
	case "check":
		command.HandleCheck(cfg)
	case "dns":
		command.HandleDNS(os.Args[2:])
	case "init":
		command.HandleInit(os.Args[2:], cfg)
	case "config":
		command.HandleConfig(os.Args[2:], cfg)
	case "install":
		command.HandleInstall()
	case "uninstall":
		command.HandleUninstall(os.Args[2:], cfg)
	case "update":
		command.HandleUpdate(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("cert %s\n", buildinfo.Version)
	case "help", "--help", "-h":
		showHelp()
	default:
		fmt.Printf("%s unknown command: %s\n\n", ui.Red("Error:"), commandName)
		showHelp()
		os.Exit(1)
	}
}

// isReadOnlyInvocation reports whether a privileged command was invoked in a
// mode that only reads (e.g. "cert apply --dry-run") and therefore does not
// need root privileges.
func isReadOnlyInvocation(commandName string) bool {
	if commandName != "apply" && commandName != "uninstall" && commandName != "update" {
		return false
	}
	for _, arg := range os.Args[2:] {
		if arg == "--dry-run" || arg == "-n" || arg == "--check" {
			return true
		}
	}
	return false
}

// needsElevation reports whether the command has to run as root. Binary
// management commands only need privileges when the install location is not
// writable by the current user.
func needsElevation(commandName string) bool {
	switch commandName {
	case "update":
		return !sysutil.DirWritable(filepath.Dir(sysutil.BinaryPath()))
	case "install":
		return !sysutil.DirWritable("/usr/local/bin")
	default:
		return true
	}
}

// elevateIfNeeded re-executes the current command with root privileges via
// sudo (one prompt for the whole run instead of many).
func elevateIfNeeded() {
	if sysutil.IsRoot() {
		return
	}
	sudoPath, err := exec.LookPath("sudo")
	if err != nil {
		fmt.Printf("%s this command needs root privileges (install sudo or re-run as root)\n", ui.Red("Error:"))
		os.Exit(1)
	}

	self := sysutil.BinaryPath()

	args := []string{"env"}
	if cfgPath := os.Getenv("CERT_CONFIG"); cfgPath != "" {
		args = append(args, "CERT_CONFIG="+cfgPath)
	}
	// sudo resets the environment; explicitly forward DNS provider
	// credentials so DNS-01 issuance keeps working after re-exec.
	for _, key := range acme.CredentialEnvKeys() {
		if value, ok := os.LookupEnv(key); ok && value != "" {
			args = append(args, key+"="+value)
		}
	}
	args = append(args, self)
	args = append(args, os.Args[1:]...)

	cmd := exec.Command(sudoPath, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if exitErr, ok := err.(*exec.ExitError); ok {
		os.Exit(exitErr.ExitCode())
	}
	if err != nil {
		fmt.Printf("%s failed to gain root privileges: %v\n", ui.Red("Error:"), err)
		os.Exit(1)
	}
	os.Exit(0)
}

func showHelp() {
	fmt.Println(ui.Yellow(ui.Bold("cert - HTTPS certificate & Nginx reverse proxy manager")))
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  cert init [flags]                 Initialize this server (nginx, shared ACME endpoint, renewal cron)")
	fmt.Println("  cert add <domain|subdomain>       Issue a certificate and generate the nginx reverse proxy")
	fmt.Println("  cert apply [flags]                Apply a declarative manifest (cert-tool.yml) with concurrent provisioning")
	fmt.Println("  cert renew [flags]                Renew certificates that are close to expiry (runs daily via cron)")
	fmt.Println("  cert remove <domain|subdomain>    Remove the config, certificate and metadata")
	fmt.Println("  cert list                         List configured sites with certificate expiry")
	fmt.Println("  cert test <domain|subdomain>      Diagnose nginx, HTTPS and the backend service")
	fmt.Println("  cert check                        Check dependencies and current configuration")
	fmt.Println("  cert dns                          List supported DNS-01 providers (for wildcard certificates)")
	fmt.Println("  cert config [show|path|set]       Show or edit the global configuration")
	fmt.Println("  cert install                      Install the cert binary to /usr/local/bin/cert")
	fmt.Println("  cert update [--check]             Update cert to the latest release")
	fmt.Println("  cert uninstall [flags]            Remove everything and restore the pre-installation state")
	fmt.Println("  cert version                      Print the version")
	fmt.Println("  cert help                         Show this help")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  cert init                          # initialize this server (all flags optional)")
	fmt.Println("  cert add api -p 8080               # api.<base domain> -> http://127.0.0.1:8080")
	fmt.Println("  cert add foo.bar.com -p 5000       # any full domain   -> http://127.0.0.1:5000")
	fmt.Println("  cert add '*.example.com' --dns cloudflare   # wildcard certificate (DNS-01)")
	fmt.Println("  cert remove api                    # remove a site")
	fmt.Println("  cert uninstall --dry-run           # see what uninstall would do")
	fmt.Println()
	fmt.Println("See the README for wildcard/DNS-01 details and the declarative manifest (cert-tool.yml).")
}
