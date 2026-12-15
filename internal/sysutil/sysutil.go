package sysutil

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ==========================================
// Privilege & process helpers
// ==========================================

func IsRoot() bool {
	return os.Geteuid() == 0
}

// BinaryPath resolves the running binary (used for self re-exec and cron).
func BinaryPath() string {
	if execPath, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(execPath); err == nil {
			return resolved
		}
		return execPath
	}
	return "/usr/local/bin/cert"
}

func RunPrivileged(name string, args ...string) error {
	var cmd *exec.Cmd
	if IsRoot() {
		cmd = exec.Command(name, args...)
	} else {
		cmd = exec.Command("sudo", append([]string{name}, args...)...)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func RunPrivilegedOutput(name string, args ...string) (string, error) {
	var cmd *exec.Cmd
	if IsRoot() {
		cmd = exec.Command(name, args...)
	} else {
		cmd = exec.Command("sudo", append([]string{name}, args...)...)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ReloadNginx reloads nginx using whatever service manager is available.
func ReloadNginx() error {
	if _, err := exec.LookPath("systemctl"); err == nil {
		if err := RunPrivileged("systemctl", "reload", "nginx"); err == nil {
			return nil
		}
		if err := RunPrivileged("systemctl", "restart", "nginx"); err == nil {
			return nil
		}
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		if err := RunPrivileged("rc-service", "nginx", "reload"); err == nil {
			return nil
		}
	}
	nginxBin, err := FindNginx()
	if err == nil {
		return RunPrivileged(nginxBin, "-s", "reload")
	}
	return fmt.Errorf("no available method to reload nginx")
}

// FindNginx locates the nginx binary.
func FindNginx() (string, error) {
	if path, err := exec.LookPath("nginx"); err == nil {
		return path, nil
	}
	candidates := []string{
		"/usr/sbin/nginx",
		"/usr/bin/nginx",
		"/usr/local/nginx/sbin/nginx",
		"/usr/local/bin/nginx",
	}
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("nginx binary not found in PATH or common locations")
}

// ==========================================
// Privileged file helpers
// ==========================================
//
// The tool manages root-owned files (nginx config, private keys). These
// helpers work both as root and through sudo, so every code path is safe in
// either mode.

func EnsureDir(dir string, mode os.FileMode) error {
	if err := os.MkdirAll(dir, mode); err == nil {
		_ = os.Chmod(dir, mode)
		return nil
	}
	return RunPrivileged("mkdir", "-p", dir)
}

func WritePrivilegedFile(path string, data []byte, mode os.FileMode) error {
	// Prefer an atomic write in the target directory so readers (and nginx)
	// never observe a half-written file. Fall back to sudo for root-owned
	// locations.
	if err := atomicWriteFile(path, data, mode); err == nil {
		return nil
	}

	tmp, err := os.CreateTemp("", "cert-tool-write-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()

	remoteTmp := fmt.Sprintf("%s.cert-tool-%d.tmp", path, os.Getpid())
	if err := RunPrivileged("cp", tmp.Name(), remoteTmp); err != nil {
		return err
	}
	if err := RunPrivileged("chmod", fmt.Sprintf("%o", mode), remoteTmp); err != nil {
		_ = RunPrivileged("rm", "-f", remoteTmp)
		return err
	}
	if err := RunPrivileged("mv", "-f", remoteTmp, path); err != nil {
		_ = RunPrivileged("rm", "-f", remoteTmp)
		return err
	}
	return nil
}

// atomicWriteFile writes data to a temp file next to path and renames it into
// place, preserving the requested permissions.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".cert-tool-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func ReadFilePrivileged(path string) ([]byte, error) {
	if data, err := os.ReadFile(path); err == nil {
		return data, nil
	}
	out, err := RunPrivilegedOutput("cat", path)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

func RemovePrivilegedFile(path string) error {
	if err := os.Remove(path); err == nil || os.IsNotExist(err) {
		return nil
	}
	return RunPrivileged("rm", "-f", path)
}

// DirWritable reports whether the current user can create files in dir.
func DirWritable(dir string) bool {
	probe, err := os.CreateTemp(dir, ".cert-writability-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	probe.Close()
	_ = os.Remove(name)
	return true
}

// ==========================================
// Service state (used by the install snapshot & uninstall)
// ==========================================

// ServiceIsEnabled reports whether the service starts at boot.
func ServiceIsEnabled(name string) bool {
	if _, err := exec.LookPath("systemctl"); err == nil {
		out, err := exec.Command("systemctl", "is-enabled", name).CombinedOutput()
		if err != nil {
			return false
		}
		s := strings.TrimSpace(string(out))
		return s == "enabled" || s == "static" || s == "indirect"
	}
	if _, err := exec.LookPath("rc-update"); err == nil {
		out, _ := exec.Command("rc-update", "show").CombinedOutput()
		return strings.Contains(string(out), name)
	}
	return true // unknown service manager — assume pre-existing, never "restore"
}

// ServiceIsActive reports whether the service is currently running.
func ServiceIsActive(name string) bool {
	if _, err := exec.LookPath("systemctl"); err == nil {
		return exec.Command("systemctl", "is-active", name).Run() == nil
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		return exec.Command("rc-service", name, "status").Run() == nil
	}
	return true
}

func StopService(name string) {
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = RunPrivileged("systemctl", "stop", name)
		return
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		_ = RunPrivileged("rc-service", name, "stop")
	}
}

func DisableService(name string) {
	if _, err := exec.LookPath("systemctl"); err == nil {
		_ = RunPrivileged("systemctl", "disable", name)
		return
	}
	if _, err := exec.LookPath("rc-update"); err == nil {
		_ = RunPrivileged("rc-update", "del", name)
	}
}

// ==========================================
// Distro detection (package managers)
// ==========================================

type PkgManager struct {
	Name       string
	UpdateCmd  []string
	InstallCmd []string
	RemoveCmd  []string
	QueryCmd   []string // succeeds if the package is already installed
	Packages   []string
	ServiceCmd string
}

// IsPackageInstalled reports whether the package is already present, so that
// the install snapshot can tell "ours" from "pre-existing".
func IsPackageInstalled(pm *PkgManager, pkg string) bool {
	if pm == nil || len(pm.QueryCmd) == 0 {
		return true // unknown — treat as pre-existing and never remove it
	}
	cmd := exec.Command(pm.QueryCmd[0], append(append([]string{}, pm.QueryCmd[1:]...), pkg)...)
	return cmd.Run() == nil
}

func DetectPackageManager() *PkgManager {
	if _, err := exec.LookPath("apt-get"); err == nil {
		return &PkgManager{
			Name:       "apt",
			UpdateCmd:  []string{"apt-get", "update"},
			InstallCmd: []string{"apt-get", "install", "-y"},
			RemoveCmd:  []string{"apt-get", "purge", "-y"},
			QueryCmd:   []string{"dpkg", "-s"},
			Packages:   []string{"nginx", "openssl", "curl", "cron"},
			ServiceCmd: "systemctl",
		}
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		return &PkgManager{
			Name:       "dnf",
			UpdateCmd:  nil,
			InstallCmd: []string{"dnf", "install", "-y"},
			RemoveCmd:  []string{"dnf", "remove", "-y"},
			QueryCmd:   []string{"rpm", "-q"},
			Packages:   []string{"nginx", "openssl", "curl", "cronie"},
			ServiceCmd: "systemctl",
		}
	}
	if _, err := exec.LookPath("yum"); err == nil {
		return &PkgManager{
			Name:       "yum",
			UpdateCmd:  nil,
			InstallCmd: []string{"yum", "install", "-y"},
			RemoveCmd:  []string{"yum", "remove", "-y"},
			QueryCmd:   []string{"rpm", "-q"},
			Packages:   []string{"nginx", "openssl", "curl", "cronie"},
			ServiceCmd: "systemctl",
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		return &PkgManager{
			Name:       "apk",
			UpdateCmd:  []string{"apk", "update"},
			InstallCmd: []string{"apk", "add"},
			RemoveCmd:  []string{"apk", "del"},
			QueryCmd:   []string{"apk", "info", "-e"},
			Packages:   []string{"nginx", "openssl", "curl", "cronie"},
			ServiceCmd: "rc-service",
		}
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		return &PkgManager{
			Name:       "pacman",
			UpdateCmd:  []string{"pacman", "-Sy"},
			InstallCmd: []string{"pacman", "-S", "--noconfirm"},
			RemoveCmd:  []string{"pacman", "-R", "--noconfirm"},
			QueryCmd:   []string{"pacman", "-Q"},
			Packages:   []string{"nginx", "openssl", "curl", "cronie"},
			ServiceCmd: "systemctl",
		}
	}
	return nil
}
