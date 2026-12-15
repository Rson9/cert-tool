package lock

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestAcquireExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "cert-tool.lock")

	first, err := Acquire(path, false)
	if err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if _, err := Acquire(path, false); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Acquire = %v, want ErrBusy", err)
	}
	first.Release()

	second, err := Acquire(path, false)
	if err != nil {
		t.Fatalf("Acquire after release: %v", err)
	}
	second.Release()
}
