package state

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/Rson9/cert-tool/internal/config"
	"github.com/Rson9/cert-tool/internal/sysutil"
)

// ==========================================
// Installation snapshot
// ==========================================
//
// "cert uninstall" promises to restore the server to its pre-installation
// state. To keep that promise, every side effect on pre-existing state is
// recorded here while it happens:
//
//   - packages that did NOT exist before "cert init" installed them
//   - services that "cert init" enabled/started
//   - default site files that were moved aside
//   - directories that were created from scratch
//
// Files owned by the tool itself (site configs, certificates, cron job, …)
// need no snapshot: they carry the "Managed by cert-tool" marker or live
// under tool-owned paths.

// MovedPath records a file that existed before installation and was moved.
type MovedPath struct {
	From string `json:"from"` // original path
	To   string `json:"to"`   // where it was moved to
}

// InstallState is the snapshot of what installation changed.
type InstallState struct {
	InstalledAt       time.Time   `json:"installed_at"`
	PackagesInstalled []string    `json:"packages_installed,omitempty"` // absent before, installed by us
	NginxEnabledByUs  bool        `json:"nginx_enabled_by_us,omitempty"`
	NginxStartedByUs  bool        `json:"nginx_started_by_us,omitempty"`
	MovedPaths        []MovedPath `json:"moved_paths,omitempty"`
	DirsCreated       []string    `json:"dirs_created,omitempty"` // did not exist before, created by us
}

const stateFileName = "state.json"

// statePath returns the snapshot location (next to the config file).
func statePath() string {
	return filepath.Join(filepath.Dir(config.GetConfigFile()), stateFileName)
}

func LoadState() *InstallState {
	state := &InstallState{}
	data, err := os.ReadFile(statePath())
	if err != nil {
		return state
	}
	_ = json.Unmarshal(data, state)
	return state
}

func (s *InstallState) Save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return sysutil.WritePrivilegedFile(statePath(), data, 0644)
}

// recordDirCreated notes a directory that did not exist before we created it.
// Uninstall removes such directories wholesale; pre-existing ones only get
// tool-owned files removed from them. Callers must check existence BEFORE
// creating the directory (see EnsureTrackedDir).
func (s *InstallState) RecordDirCreated(dir string) {
	for _, d := range s.DirsCreated {
		if d == dir {
			return
		}
	}
	s.DirsCreated = append(s.DirsCreated, dir)
}

// recordMoved notes a pre-existing file we moved aside. Uninstall moves it
// back, so the server is left exactly as it was found. If the same original
// path was already recorded, the destination is updated (e.g. when a legacy
// in-place disabled file is migrated to the disabled-sites directory).
func (s *InstallState) RecordMoved(from, to string) {
	for i, m := range s.MovedPaths {
		if m.From == from {
			s.MovedPaths[i].To = to
			return
		}
	}
	s.MovedPaths = append(s.MovedPaths, MovedPath{From: from, To: to})
}

// EnsureTrackedDir creates a directory and records it in the install snapshot
// if it did not exist before.
func EnsureTrackedDir(dir string, mode os.FileMode) error {
	_, statErr := os.Stat(dir)
	if err := sysutil.EnsureDir(dir, mode); err != nil {
		return err
	}
	if statErr != nil {
		state := LoadState()
		state.RecordDirCreated(dir)
		_ = state.Save()
	}
	return nil
}

// RecordMove notes that a pre-existing file was moved aside, so uninstall can
// restore it later.
func RecordMove(from, to string) {
	state := LoadState()
	state.RecordMoved(from, to)
	_ = state.Save()
}
