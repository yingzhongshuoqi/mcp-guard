//go:build !windows

package testutil

import (
	"fmt"
	"math"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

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
		return os.Remove(path)
	}
	return os.RemoveAll(path)
}
