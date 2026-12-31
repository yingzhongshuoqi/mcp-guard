//go:build !windows

package testutil

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

var unixTrashSeq atomic.Uint64

// ConfigureNoWindowCmd is a no-op on non-Windows platforms.
func ConfigureNoWindowCmd(cmd *exec.Cmd) {}

func reserveVirtualMemory(size uint64) (uintptr, func(), error) {
	if size == 0 {
		return 0, func() {}, nil
	}
	if size > uint64(math.MaxInt) {
		return 0, nil, fmt.Errorf("reserve size %d exceeds platform int limit", size)
	}
	mem, err := unix.Mmap(-1, 0, int(size), unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return 0, nil, fmt.Errorf("unix.Mmap(%d, PROT_NONE): %w", size, err)
	}
	cleanup := func() {
		_ = unix.Munmap(mem)
	}
	return uintptr(len(mem)), cleanup, nil
}

func createSymlinkOrJunction(linkPath, targetPath string, _ bool) error {
	return os.Symlink(targetPath, linkPath)
}

func removeLinkOrDir(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	// Atomically move the contended directory aside before removing its contents so
	// concurrent file-creation workers cannot starve os.RemoveAll with ENOTEMPTY.
	trash := filepath.Join(filepath.Dir(path), fmt.Sprintf(".race_trash_%d_%d", os.Getpid(), unixTrashSeq.Add(1)))
	if err := os.Rename(path, trash); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return os.RemoveAll(path)
	}
	for attempt := 0; attempt < 5; attempt++ {
		if err := os.RemoveAll(trash); err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return nil
}
