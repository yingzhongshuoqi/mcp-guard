//go:build linux || darwin

package ipc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// FileLock represents an acquired exclusive advisory file lock.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
}

// AcquireLock opens or creates lockPath and acquires an exclusive flock(LOCK_EX).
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

	for {
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if err == nil {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		_ = f.Close()
		return nil, fmt.Errorf("flock %q: %w", lockPath, err)
	}

	return &FileLock{file: f}, nil
}

// Unlock releases the exclusive file lock and closes the underlying descriptor.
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

	unlockErr := unix.Flock(int(f.Fd()), unix.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
