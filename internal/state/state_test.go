package state

import (
	"path/filepath"
	"testing"
)

func TestStateRoundtrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CERT_CONFIG", filepath.Join(dir, "config.json"))

	state := LoadState()
	state.RecordDirCreated("/tmp/does-not-exist-yet")
	state.RecordMoved("/etc/nginx/conf.d/default.conf", "/etc/nginx/conf.d/default.conf.bak")
	state.RecordMoved("/etc/nginx/conf.d/default.conf", "/etc/nginx/conf.d/default.conf.bak") // idempotent
	if err := state.Save(); err != nil {
		t.Fatal(err)
	}

	reloaded := LoadState()
	if len(reloaded.DirsCreated) != 1 {
		t.Errorf("DirsCreated = %v, want 1 entry", reloaded.DirsCreated)
	}
	if len(reloaded.MovedPaths) != 1 {
		t.Errorf("MovedPaths = %v, want exactly 1 entry (duplicate must be ignored)", reloaded.MovedPaths)
	}
	if reloaded.MovedPaths[0].From != "/etc/nginx/conf.d/default.conf" {
		t.Errorf("MovedPaths[0] = %+v", reloaded.MovedPaths[0])
	}
}
