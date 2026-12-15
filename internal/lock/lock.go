// Package lock provides a cross-process file lock so mutating cert-tool
// commands (cron renewal, manual add/apply/remove) do not race on shared
// certificate and nginx configuration files.
package lock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrBusy is returned by Acquire when wait is false and another process holds
// the lock.
var ErrBusy = errors.New("another cert-tool command is already running")

// Lock is a held exclusive flock.
type Lock struct {
	file *os.File
}

// Acquire takes an exclusive lock on path. If wait is true it blocks until the
// lock is free, otherwise it returns ErrBusy immediately.
func Acquire(path string, wait bool) (*Lock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return nil, err
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			f.Close()
			return nil, err
		}
		if !wait {
			f.Close()
			return nil, ErrBusy
		}
		fmt.Fprintln(os.Stderr, "Another cert-tool command is running; waiting for it to finish...")
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			f.Close()
			return nil, err
		}
	}

	// Best-effort: record the holder pid for diagnostics.
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
	return &Lock{file: f}, nil
}

// Release unlocks and closes the lock file.
func (l *Lock) Release() {
	if l == nil || l.file == nil {
		return
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
	l.file = nil
}
