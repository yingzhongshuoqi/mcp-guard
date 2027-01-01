//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
	"golang.org/x/sys/unix"
)

// ConfigureNoWindowCmd is a no-op on Linux.
func ConfigureNoWindowCmd(_ *exec.Cmd) {}

func isSymlinkOrEscapeErrno(err error) bool {
	return errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV)
}

func openRootDirFD(matchedRoot string) (int, error) {
	evalRoot, err := filepath.EvalSymlinks(matchedRoot)
	if err != nil {
		return -1, err
	}
	fd, err := unix.Open(evalRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	return fd, nil
}

func preForwardCheckOS(allowedRoots []string, rawPath string) (string, error) {
	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, rawPath)
	if err != nil {
		return "", err
	}

	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return "", pathErr("path escapes allowed workspace root")
	}

	rootFD, err := openRootDirFD(matchedRoot)
	if err != nil {
		return "", fmt.Errorf("open workspace root %q: %w", matchedRoot, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	segments := splitRelSegments(rel)
	if len(segments) == 0 {
		return cleanPath, nil
	}

	// Fast path via openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) when target exists.
	// Note: on Linux, O_PATH|O_NOFOLLOW opens a trailing symlink itself with err == nil
	// rather than returning ELOOP, so we MUST fstat the returned fd and reject S_IFLNK.
	relSlash := filepath.ToSlash(rel)
	fd2, err2 := unix.Openat2(rootFD, relSlash, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err2 == nil {
		var st unix.Stat_t
		ferr := unix.Fstat(fd2, &st)
		_ = unix.Close(fd2)
		if ferr != nil {
			return "", ferr
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
			return "", pathErr("symlink detected at target path")
		}
		return cleanPath, nil
	}
	if isSymlinkOrEscapeErrno(err2) {
		return "", pathErr("symlink or path escape detected")
	}

	// Fallback / missing-tail check: walk existing ancestors segment-by-segment with O_NOFOLLOW.
	curFD := rootFD
	ownsCur := false
	defer func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i, seg := range segments {
		isLast := i == len(segments)-1
		if isLast {
			var st unix.Stat_t
			ferr := unix.Fstatat(curFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW)
			if ferr == nil {
				if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
					return "", pathErr("symlink detected at target path")
				}
				return cleanPath, nil
			}
			if errors.Is(ferr, unix.ENOENT) {
				return cleanPath, nil
			}
			if isSymlinkOrEscapeErrno(ferr) {
				return "", pathErr("symlink or path escape detected")
			}
			return "", ferr
		}

		nextFD, oerr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			if errors.Is(oerr, unix.ENOENT) {
				// Ensure the missing segment isn't a dangling symlink or non-directory.
				var st unix.Stat_t
				if serr := unix.Fstatat(curFD, seg, &st, unix.AT_SYMLINK_NOFOLLOW); serr == nil && (st.Mode&unix.S_IFMT) == unix.S_IFLNK {
					return "", pathErr("symlink detected in parent directory")
				}
				return cleanPath, nil
			}
			if isSymlinkOrEscapeErrno(oerr) || errors.Is(oerr, unix.ENOTDIR) {
				return "", pathErr("symlink or non-directory escape detected in parent path")
			}
			return "", oerr
		}
		if ownsCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		ownsCur = true
	}

	return cleanPath, nil
}

func resolveEvalAllowedRoots(allowedRoots []string) []string {
	out := make([]string, 0, len(allowedRoots))
	for _, r := range allowedRoots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		if evalR, err := filepath.EvalSymlinks(r); err == nil {
			out = append(out, evalR)
		}
	}
	return out
}

func isInsideEvalRoots(resolved string, evalRoots []string) bool {
	for _, root := range evalRoots {
		if err := CheckSegmentBoundary(root, resolved); err == nil {
			return true
		}
	}
	return false
}

func preForwardCheckWithOptionsOS(allowedRoots []string, rawPath string, opts PathCheckOptions) (string, error) {
	allowHardlinks := opts.AllowIntraWorkspaceHardlinks && !opts.BlockSensitiveWrites

	if !opts.AllowIntraWorkspaceSymlinks {
		cleanPath, err := preForwardCheckOS(allowedRoots, rawPath)
		if err != nil {
			return "", err
		}
		var st unix.Stat_t
		if lerr := unix.Lstat(cleanPath, &st); lerr == nil && (st.Mode&unix.S_IFMT) == unix.S_IFREG && st.Nlink > 1 {
			if !allowHardlinks {
				return "", pathErr("hardlink rejected (nlink > 1)")
			}
			evalRoots := resolveEvalAllowedRoots(allowedRoots)
			if len(evalRoots) == 0 {
				return "", pathErr("no physical allowed workspace roots could be resolved")
			}
			physPath, perr := filepath.EvalSymlinks(cleanPath)
			if perr != nil || !isInsideEvalRoots(physPath, evalRoots) {
				return "", pathErr("hardlink target escapes allowed workspace roots")
			}
			if serr := CheckSensitiveHostPath(physPath); serr != nil {
				return "", serr
			}
		}
		return cleanPath, nil
	}

	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, rawPath)
	if err != nil {
		return "", err
	}
	evalRoots := resolveEvalAllowedRoots(allowedRoots)
	if len(evalRoots) == 0 {
		return "", pathErr("no physical allowed workspace roots could be resolved")
	}

	evalMatchedRoot, err := filepath.EvalSymlinks(matchedRoot)
	if err != nil {
		return "", fmt.Errorf("open workspace root %q: %w", matchedRoot, err)
	}
	if !isInsideEvalRoots(evalMatchedRoot, evalRoots) {
		return "", pathErr("workspace root escapes allowed physical roots")
	}

	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return "", pathErr("path escapes allowed workspace root")
	}
	segments := splitRelSegments(rel)
	if len(segments) == 0 {
		return evalMatchedRoot, nil
	}

	curPath := matchedRoot
	for i, seg := range segments {
		curPath = filepath.Join(curPath, seg)
		lfi, lerr := os.Lstat(curPath)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				parentResolved, perr := filepath.EvalSymlinks(filepath.Dir(curPath))
				if perr != nil || !isInsideEvalRoots(parentResolved, evalRoots) {
					return "", pathErr("parent directory escapes allowed workspace roots")
				}
				tailParts := make([]string, 0, 1+len(segments)-i)
				tailParts = append(tailParts, parentResolved)
				tailParts = append(tailParts, segments[i:]...)
				return cleanPlatformPath(filepath.Join(tailParts...)), nil
			}
			return "", pathErr(fmt.Sprintf("lstat %q: %v", curPath, lerr))
		}

		if lfi.Mode()&os.ModeSymlink != 0 {
			resolved, rerr := filepath.EvalSymlinks(curPath)
			if rerr != nil {
				return "", pathErr("dangling or invalid symlink detected")
			}
			if !isInsideEvalRoots(resolved, evalRoots) {
				return "", pathErr("symlink target escapes allowed workspace roots")
			}
			if i < len(segments)-1 {
				fi, serr := os.Stat(resolved)
				if serr != nil || !fi.IsDir() {
					return "", pathErr("intermediate symlink target is not a directory")
				}
			}
		} else if i < len(segments)-1 && !lfi.IsDir() {
			return "", pathErr("intermediate path component is not a directory")
		}
	}

	resolvedTarget, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return "", pathErr("dangling or invalid symlink at target path")
	}
	if !isInsideEvalRoots(resolvedTarget, evalRoots) {
		return "", pathErr("symlink target escapes allowed workspace roots")
	}
	var st unix.Stat_t
	if lerr := unix.Lstat(resolvedTarget, &st); lerr == nil && (st.Mode&unix.S_IFMT) == unix.S_IFREG && st.Nlink > 1 {
		if !allowHardlinks {
			return "", pathErr("hardlink rejected (nlink > 1)")
		}
		var cleanSt unix.Stat_t
		if clerr := unix.Lstat(cleanPath, &cleanSt); clerr != nil || (cleanSt.Mode&unix.S_IFMT) != unix.S_IFREG {
			return "", pathErr("hardlink target must be a regular non-symlink file")
		}
		if serr := CheckSensitiveHostPath(resolvedTarget); serr != nil {
			return "", serr
		}
	}
	return resolvedTarget, nil
}

func openFileReadFallbackLinux(rootFD int, segments []string) (int, error) {
	curFD := rootFD
	ownsCur := false
	defer func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i := 0; i < len(segments)-1; i++ {
		nextFD, err := unix.Openat(curFD, segments[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if isSymlinkOrEscapeErrno(err) || errors.Is(err, unix.ENOTDIR) {
				return -1, pathErr("symlink or path escape detected in parent directory")
			}
			return -1, err
		}
		if ownsCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		ownsCur = true
	}

	leaf := segments[len(segments)-1]
	leafFD, err := unix.Openat(curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if isSymlinkOrEscapeErrno(err) {
			return -1, pathErr("symlink or path escape detected at target")
		}
		return -1, err
	}
	return leafFD, nil
}

func managedReadFileOS(allowedRoots []string, rawPath string, maxBytes int) ([]byte, error) {
	return managedReadFileWithOptionsOS(allowedRoots, rawPath, maxBytes, PathCheckOptions{})
}

func managedReadFileWithOptionsOS(allowedRoots []string, rawPath string, maxBytes int, opts PathCheckOptions) ([]byte, error) {
	targetPath := rawPath
	if opts.AllowIntraWorkspaceSymlinks {
		resolved, perr := preForwardCheckWithOptionsOS(allowedRoots, rawPath, opts)
		if perr != nil {
			return nil, perr
		}
		targetPath = resolved
	}

	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, targetPath)
	if err != nil {
		return nil, err
	}

	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return nil, pathErr("path escapes allowed workspace root")
	}
	segments := splitRelSegments(rel)
	if len(segments) == 0 {
		return nil, pathErr("cannot read workspace root directory as a file")
	}

	rootFD, err := openRootDirFD(matchedRoot)
	if err != nil {
		return nil, fmt.Errorf("open workspace root %q: %w", matchedRoot, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	relSlash := filepath.ToSlash(rel)
	fd, err := unix.Openat2(rootFD, relSlash, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			fd, err = openFileReadFallbackLinux(rootFD, segments)
		} else if isSymlinkOrEscapeErrno(err) || errors.Is(err, unix.ENOTDIR) {
			return nil, pathErr("symlink or path escape detected")
		}
	}
	if err != nil {
		var pe *protocol.ProtocolError
		if errors.As(err, &pe) {
			return nil, err
		}
		return nil, err
	}

	f := os.NewFile(uintptr(fd), cleanPath)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, pathErr("target is not a regular file")
	}

	allowHardlinks := opts.AllowIntraWorkspaceHardlinks && !opts.BlockSensitiveWrites
	if st.Nlink > 1 {
		if !allowHardlinks {
			return nil, pathErr("hardlink rejected (nlink > 1)")
		}
		evalRoots := resolveEvalAllowedRoots(allowedRoots)
		evalMatchedRoot, rerr := filepath.EvalSymlinks(matchedRoot)
		if rerr != nil || len(evalRoots) == 0 {
			return nil, pathErr("no physical allowed workspace roots could be resolved")
		}
		physPath := cleanPlatformPath(filepath.Join(evalMatchedRoot, rel))
		if !isInsideEvalRoots(physPath, evalRoots) {
			return nil, pathErr("hardlink target escapes allowed workspace roots")
		}
		if serr := CheckSensitiveHostPath(physPath); serr != nil {
			return nil, serr
		}
	}

	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxBytes {
			return nil, fmt.Errorf("file size exceeds maxBytes (%d)", maxBytes)
		}
		return data, nil
	}
	return io.ReadAll(f)
}

func managedWriteFileOS(allowedRoots []string, rawPath string, data []byte, perm os.FileMode) error {
	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, rawPath)
	if err != nil {
		return err
	}

	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return pathErr("path escapes allowed workspace root")
	}
	segments := splitRelSegments(rel)
	if len(segments) == 0 {
		return pathErr("cannot write workspace root directory as a file")
	}

	rootFD, err := openRootDirFD(matchedRoot)
	if err != nil {
		return fmt.Errorf("open workspace root %q: %w", matchedRoot, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	curFD := rootFD
	ownsCur := false
	defer func() {
		if ownsCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i := 0; i < len(segments)-1; i++ {
		seg := segments[i]
		nextFD, oerr := unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(oerr, unix.ENOENT) {
			if merr := unix.Mkdirat(curFD, seg, 0o750); merr != nil && !errors.Is(merr, unix.EEXIST) {
				if isSymlinkOrEscapeErrno(merr) {
					return pathErr("symlink or path escape detected during directory creation")
				}
				return merr
			}
			nextFD, oerr = unix.Openat(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if oerr != nil {
			if isSymlinkOrEscapeErrno(oerr) || errors.Is(oerr, unix.ENOTDIR) {
				return pathErr("symlink or path escape detected in parent directory")
			}
			return oerr
		}
		if ownsCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		ownsCur = true
	}

	leaf := segments[len(segments)-1]
	leafFD, err := unix.Openat(curFD, leaf, unix.O_CREAT|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		if isSymlinkOrEscapeErrno(err) || errors.Is(err, unix.EISDIR) {
			return pathErr("symlink or directory target rejected on write")
		}
		return err
	}

	f := os.NewFile(uintptr(leafFD), cleanPath)
	var st unix.Stat_t
	if serr := unix.Fstat(leafFD, &st); serr != nil {
		_ = f.Close()
		return serr
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		_ = f.Close()
		return pathErr("target is not a regular file")
	}
	if st.Nlink > 1 {
		_ = f.Close()
		return pathErr("hardlink rejected (nlink > 1)")
	}
	if terr := unix.Ftruncate(leafFD, 0); terr != nil {
		_ = f.Close()
		return terr
	}

	for len(data) > 0 {
		n, werr := f.Write(data)
		if werr != nil {
			_ = f.Close()
			return werr
		}
		data = data[n:]
	}
	return f.Close()
}
