package command

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/state"
)

// writeFileT writes a file, creating parent directories as needed.
func writeFileT(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func assertNotExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("%s still exists (it stays inside the nginx include path)", path)
	}
}

func assertExists(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		t.Errorf("%s is missing: %v", path, err)
	}
}

// assertDirEmpty asserts that an nginx include directory has no files left
// that a `include <dir>/*;` glob would load.
func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 0 {
		t.Errorf("%s is still loaded by nginx's include glob: %v", dir, names)
	}
}

func assertRecordedMove(t *testing.T, state *state.InstallState, from, to string) {
	t.Helper()
	for _, m := range state.MovedPaths {
		if m.From == from {
			if m.To != to {
				t.Errorf("recorded move %s -> %s, want -> %s", from, m.To, to)
			}
			return
		}
	}
	t.Errorf("no recorded move for %s (state: %+v)", from, state.MovedPaths)
}

// Default sites are renamed in place by older versions, which keeps them
// loaded by `include sites-enabled/*;`. They must be moved outside the include
// path instead (issue #2).
func TestDisableConflictingDefaultSitesMovesOutsideIncludePath(t *testing.T) {
	base := t.TempDir()
	t.Setenv("CERT_CONFIG", filepath.Join(base, "etc/cert-tool/config.json"))

	sitesEnabled := filepath.Join(base, "etc/nginx/sites-enabled")
	confDir := filepath.Join(base, "etc/nginx/conf.d")
	disabledDir := filepath.Join(base, "etc/cert-tool/disabled-sites")

	defaultSite := filepath.Join(sitesEnabled, "default")
	defaultConf := filepath.Join(confDir, "default.conf")
	writeFileT(t, defaultSite, "server { listen 80 default_server; }\n")
	writeFileT(t, defaultConf, "server { listen 80; }\n")

	cfg := &config.Config{NginxConfDir: confDir}
	if err := disableConflictingDefaultSites(cfg, sitesEnabled, disabledDir); err != nil {
		t.Fatalf("disableConflictingDefaultSites: %v", err)
	}

	// Nothing may remain where an nginx glob would load it.
	assertNotExists(t, defaultSite)
	assertNotExists(t, defaultConf)
	assertDirEmpty(t, sitesEnabled)
	assertDirEmpty(t, confDir)

	// The files are preserved outside the include path.
	backupSite := filepath.Join(disabledDir, "default")
	backupConf := filepath.Join(disabledDir, "default.conf")
	assertExists(t, backupSite)
	assertExists(t, backupConf)

	// Uninstall must be able to restore both originals.
	snapshot := state.LoadState()
	assertRecordedMove(t, snapshot, defaultSite, backupSite)
	assertRecordedMove(t, snapshot, defaultConf, backupConf)
}

// Users who ran an older release have default.disabled-by-cert-tool inside
// sites-enabled/ and a state entry pointing there. The next init/add/apply
// must migrate that file out of the include path and update the snapshot.
func TestDisableConflictingDefaultSitesMigratesLegacyFiles(t *testing.T) {
	base := t.TempDir()
	t.Setenv("CERT_CONFIG", filepath.Join(base, "etc/cert-tool/config.json"))

	sitesEnabled := filepath.Join(base, "etc/nginx/sites-enabled")
	confDir := filepath.Join(base, "etc/nginx/conf.d")
	disabledDir := filepath.Join(base, "etc/cert-tool/disabled-sites")

	legacySite := filepath.Join(sitesEnabled, "default.disabled-by-cert-tool")
	legacyConf := filepath.Join(confDir, "default.conf.bak")
	writeFileT(t, legacySite, "server { listen 80 default_server; }\n")
	writeFileT(t, legacyConf, "server { listen 80; }\n")

	// Snapshot as written by the old version.
	if err := os.MkdirAll(filepath.Dir(filepath.Join(base, "etc/cert-tool/config.json")), 0700); err != nil {
		t.Fatal(err)
	}
	snapshot := state.LoadState()
	snapshot.RecordMoved(filepath.Join(sitesEnabled, "default"), legacySite)
	snapshot.RecordMoved(filepath.Join(confDir, "default.conf"), legacyConf)
	if err := snapshot.Save(); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{NginxConfDir: confDir}
	if err := disableConflictingDefaultSites(cfg, sitesEnabled, disabledDir); err != nil {
		t.Fatalf("disableConflictingDefaultSites: %v", err)
	}

	assertNotExists(t, legacySite)
	assertNotExists(t, legacyConf)
	assertDirEmpty(t, sitesEnabled)
	assertDirEmpty(t, confDir)

	backupSite := filepath.Join(disabledDir, "default")
	backupConf := filepath.Join(disabledDir, "default.conf")
	assertExists(t, backupSite)
	assertExists(t, backupConf)

	// The recorded destinations follow the migration, so uninstall restores
	// the files to their original paths.
	migrated := state.LoadState()
	assertRecordedMove(t, migrated, filepath.Join(sitesEnabled, "default"), backupSite)
	assertRecordedMove(t, migrated, filepath.Join(confDir, "default.conf"), backupConf)
}

func TestDisableConflictingDefaultSitesNoopWhenNoDefaults(t *testing.T) {
	base := t.TempDir()
	t.Setenv("CERT_CONFIG", filepath.Join(base, "etc/cert-tool/config.json"))

	sitesEnabled := filepath.Join(base, "etc/nginx/sites-enabled")
	confDir := filepath.Join(base, "etc/nginx/conf.d")
	disabledDir := filepath.Join(base, "etc/cert-tool/disabled-sites")
	if err := os.MkdirAll(sitesEnabled, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(confDir, 0755); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{NginxConfDir: confDir}
	if err := disableConflictingDefaultSites(cfg, sitesEnabled, disabledDir); err != nil {
		t.Fatalf("disableConflictingDefaultSites: %v", err)
	}

	// There was nothing to disable, so the backup directory stays absent.
	assertNotExists(t, disabledDir)
	if len(state.LoadState().MovedPaths) != 0 {
		t.Errorf("MovedPaths = %+v, want none", state.LoadState().MovedPaths)
	}
}

// Uninstall removes directories it created, but must never delete disabled
// site backups that could not be restored.
func TestCreatedDirUnremovableReasonKeepsBackups(t *testing.T) {
	base := t.TempDir()
	disabledDir := filepath.Join(base, "disabled-sites")
	otherDir := filepath.Join(base, "other")
	if err := os.MkdirAll(disabledDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0755); err != nil {
		t.Fatal(err)
	}

	if reason := createdDirUnremovableReason(disabledDir, disabledDir); reason != "" {
		t.Errorf("empty backup dir should be removable, got %q", reason)
	}
	if reason := createdDirUnremovableReason(otherDir, disabledDir); reason != "" {
		t.Errorf("unrelated dir should be removable, got %q", reason)
	}

	writeFileT(t, filepath.Join(disabledDir, "default"), "server {}\n")
	if reason := createdDirUnremovableReason(disabledDir, disabledDir); reason == "" {
		t.Error("non-empty backup dir must be kept to avoid data loss")
	}
}
