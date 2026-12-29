//go:build windows

package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

// FileLock represents an acquired exclusive Win32 file lock.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
}

// AcquireLock opens or creates lockPath and acquires an exclusive LockFileEx lock.
func AcquireLock(lockPath string) (*FileLock, error) {
	if lockPath == "" {
		return nil, errors.New("lock path cannot be empty")
	}
	if err := EnsureStateDir(filepath.Dir(lockPath)); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
	}

	var ol windows.Overlapped
	if err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK,
		0,
		1,
		0,
		&ol,
	); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("LockFileEx %q: %w", lockPath, err)
	}

	return &FileLock{file: f}, nil
}

// Unlock releases the exclusive file lock and closes the underlying file handle.
func (l *FileLock) Unlock() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil

	var ol windows.Overlapped
	unlockErr := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
