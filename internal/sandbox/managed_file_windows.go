//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const volumeNameDOS = 0x0

type fileAttributeTagInfo struct {
	FileAttributes uint32
	ReparseTag     uint32
}

var (
	kernel32DLL            = windows.NewLazySystemDLL("kernel32.dll")
	procSetFilePointerEx   = kernel32DLL.NewProc("SetFilePointerEx")
	procFindFirstFileNameW = kernel32DLL.NewProc("FindFirstFileNameW")
	procFindNextFileNameW  = kernel32DLL.NewProc("FindNextFileNameW")
	procGetVolumePathNameW = kernel32DLL.NewProc("GetVolumePathNameW")
)

func setFilePointerBeginning(h windows.Handle) error {
	if unsafe.Sizeof(uintptr(0)) == 4 {
		r1, _, err := procSetFilePointerEx.Call(uintptr(h), 0, 0, 0, uintptr(windows.FILE_BEGIN))
		if r1 == 0 {
			return err
		}
		return nil
	}
	r1, _, err := procSetFilePointerEx.Call(uintptr(h), 0, 0, uintptr(windows.FILE_BEGIN))
	if r1 == 0 {
		return err
	}
	return nil
}

func isWindowsNotFound(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func getAttrTagInfo(h windows.Handle) (fileAttributeTagInfo, error) {
	var info fileAttributeTagInfo
	err := windows.GetFileInformationByHandleEx(
		h,
		windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	return info, err
}

func getFinalDOSPath(h windows.Handle) (string, error) {
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", pathErr("GetFinalPathNameByHandle returned empty path")
		}
		if int(n) < len(buf) {
			raw := windows.UTF16ToString(buf[:n])
			// Reject network/UNC final targets (\\?\UNC\...).
			if strings.HasPrefix(strings.ToUpper(raw), `\\?\UNC\`) {
				return "", pathErr("UNC final path target is forbidden")
			}
			raw = strings.TrimPrefix(raw, `\\?\`)
			return cleanPlatformPath(raw), nil
		}
		buf = make([]uint16, n+1)
	}
}

func resolvePhysicalRootWindows(root string) (string, error) {
	p16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", err
	}
	// Resolve physical canonical root (e.g. expanding 8.3 short names) WITHOUT FILE_FLAG_OPEN_REPARSE_POINT.
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return getFinalDOSPath(h)
}

func resolvePhysicalAllowedRoots(allowedRoots []string) []string {
	out := make([]string, 0, len(allowedRoots))
	for _, r := range allowedRoots {
		if strings.TrimSpace(r) == "" {
			continue
		}
		if phys, err := resolvePhysicalRootWindows(cleanPlatformPath(r)); err == nil {
			out = append(out, phys)
		}
	}
	return out
}

// checkComponentNoReparsePhase1 opens a single existing path component using
// FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS (NEVER calling GetFinalPathNameByHandle
// on this handle) and rejects if FILE_ATTRIBUTE_REPARSE_POINT is set.
func checkComponentNoReparsePhase1(path string) (exists bool, isDir bool, err error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, false, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if isWindowsNotFound(err) {
			return false, false, nil
		}
		return false, false, pathErr(fmt.Sprintf("open path component %q: %v", path, err))
	}
	info, ierr := getAttrTagInfo(h)
	_ = windows.CloseHandle(h)
	if ierr != nil {
		return true, false, pathErr(fmt.Sprintf("GetFileInformationByHandleEx(%q): %v", path, ierr))
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return true, (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0, pathErr("reparse point / symlink / junction detected")
	}
	return true, (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0, nil
}

func getVolumeRootWindows(finalPath string) (string, error) {
	p16, err := windows.UTF16PtrFromString(finalPath)
	if err != nil {
		return "", err
	}
	bufLen := len(finalPath) + 16
	if bufLen < 512 {
		bufLen = 512
	}
	volBuf := make([]uint16, bufLen)
	r1, _, _ := procGetVolumePathNameW.Call(
		uintptr(unsafe.Pointer(p16)),
		uintptr(unsafe.Pointer(&volBuf[0])),
		uintptr(len(volBuf)),
	)
	runtime.KeepAlive(p16)
	if r1 != 0 {
		vol := windows.UTF16ToString(volBuf)
		if strings.TrimSpace(vol) != "" {
			return vol, nil
		}
	}
	if hasDrivePrefix(finalPath) {
		return strings.ToUpper(finalPath[:2]) + `\`, nil
	}
	return "", pathErr("unable to determine volume root for hardlink verification")
}

func enumerateHardlinksWindows(finalPath string) ([]string, error) {
	volRoot, err := getVolumeRootWindows(finalPath)
	if err != nil {
		return nil, err
	}
	p16, err := windows.UTF16PtrFromString(finalPath)
	if err != nil {
		return nil, err
	}

	const maxLinkBuf = 32768
	buf := make([]uint16, 512)
	var findH windows.Handle
	for {
		strLen := uint32(len(buf))
		r1, _, callErr := procFindFirstFileNameW.Call(
			uintptr(unsafe.Pointer(p16)),
			0,
			uintptr(unsafe.Pointer(&strLen)),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		h := windows.Handle(r1)
		if h != windows.InvalidHandle {
			findH = h
			break
		}
		if errors.Is(callErr, windows.ERROR_MORE_DATA) && strLen > uint32(len(buf)) && strLen <= maxLinkBuf {
			buf = make([]uint16, strLen+16)
			continue
		}
		return nil, pathErr(fmt.Sprintf("FindFirstFileNameW(%q): %v", finalPath, callErr))
	}
	runtime.KeepAlive(p16)
	defer func() { _ = windows.FindClose(findH) }()

	joinVolumeLink := func(rel string) string {
		trimmedVol := strings.TrimRight(volRoot, `\/`)
		trimmedRel := strings.TrimLeft(rel, `\/`)
		return cleanPlatformPath(trimmedVol + `\` + trimmedRel)
	}

	links := []string{joinVolumeLink(windows.UTF16ToString(buf))}
	for {
		strLen := uint32(len(buf))
		r1, _, callErr := procFindNextFileNameW.Call(
			uintptr(findH),
			uintptr(unsafe.Pointer(&strLen)),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		if r1 == 0 {
			if errors.Is(callErr, windows.ERROR_MORE_DATA) && strLen > uint32(len(buf)) && strLen <= maxLinkBuf {
				buf = make([]uint16, strLen+16)
				continue
			}
			if errors.Is(callErr, windows.ERROR_HANDLE_EOF) {
				break
			}
			return nil, pathErr(fmt.Sprintf("FindNextFileNameW(%q): %v", finalPath, callErr))
		}
		links = append(links, joinVolumeLink(windows.UTF16ToString(buf)))
	}
	if len(links) == 0 {
		return nil, pathErr("FindFirstFileNameW returned no hardlink entries")
	}
	return links, nil
}

func verifyAllHardlinksInsideRootsWindows(h windows.Handle, finalPath string, physRoots []string) error {
	links, err := enumerateHardlinksWindows(finalPath)
	if err != nil {
		return err
	}
	var bhAfter windows.ByHandleFileInformation
	if berr := windows.GetFileInformationByHandle(h, &bhAfter); berr != nil {
		return pathErr(fmt.Sprintf("GetFileInformationByHandle after hardlink scan failed: %v", berr))
	}
	if bhAfter.NumberOfLinks > uint32(len(links)) {
		return pathErr("hardlink set changed during verification")
	}
	for _, linkPath := range links {
		if serr := CheckSensitiveHostPath(linkPath); serr != nil {
			return serr
		}
		if !isInsidePhysicalRootsWin(linkPath, physRoots) {
			return pathErr("hardlink target escapes allowed workspace roots")
		}
	}
	return nil
}

func verifyHandleInsidePhysicalRootsPhase2(h windows.Handle, physRoots []string, requireFile bool) error {
	return verifyHandleInsidePhysicalRootsPhase2WithOptions(h, physRoots, requireFile, requireFile, false)
}

func verifyHandleInsidePhysicalRootsPhase2WithOptions(h windows.Handle, physRoots []string, requireFile, checkFileHardlinks, allowIntraHardlinks bool) error {
	info, err := getAttrTagInfo(h)
	if err != nil {
		return pathErr(fmt.Sprintf("Phase 2 FileAttributeTagInfo failed: %v", err))
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return pathErr("Phase 2 reparse point detected")
	}
	isDir := (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) != 0
	if requireFile && isDir {
		return pathErr("target is a directory, not a regular file")
	}

	finalPath, err := getFinalDOSPath(h)
	if err != nil {
		return pathErr(fmt.Sprintf("Phase 2 GetFinalPathNameByHandle failed: %v", err))
	}
	if !isInsidePhysicalRootsWin(finalPath, physRoots) {
		return pathErr("Phase 2 final physical path escapes allowed workspace roots")
	}
	if serr := CheckSensitiveHostPath(finalPath); serr != nil {
		return serr
	}

	if checkFileHardlinks && !isDir {
		var bhInfo windows.ByHandleFileInformation
		if berr := windows.GetFileInformationByHandle(h, &bhInfo); berr != nil {
			return pathErr(fmt.Sprintf("Phase 2 GetFileInformationByHandle failed: %v", berr))
		}
		if bhInfo.NumberOfLinks > 1 {
			if !allowIntraHardlinks {
				return pathErr("hardlink rejected (nlink > 1)")
			}
			if herr := verifyAllHardlinksInsideRootsWindows(h, finalPath, physRoots); herr != nil {
				return herr
			}
		}
	}

	return nil
}

func preForwardCheckOS(allowedRoots []string, rawPath string) (string, error) {
	return preForwardCheckOSWithHardlinks(allowedRoots, rawPath, false, false)
}

func preForwardCheckOSWithHardlinks(allowedRoots []string, rawPath string, checkFileHardlinks, allowIntraHardlinks bool) (string, error) {
	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, rawPath)
	if err != nil {
		return "", err
	}

	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return "", pathErr("path escapes allowed workspace root")
	}

	// Phase 1: check matchedRoot and every existing component from matchedRoot to cleanPath
	// with FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS.
	rootExists, rootIsDir, err := checkComponentNoReparsePhase1(matchedRoot)
	if err != nil {
		return "", err
	}
	if !rootExists {
		return "", fmt.Errorf("workspace root %q does not exist", matchedRoot)
	}
	if !rootIsDir {
		return "", pathErr("workspace root is not a directory")
	}

	physRoots := resolvePhysicalAllowedRoots(allowedRoots)
	if len(physRoots) == 0 {
		return "", pathErr("no physical allowed workspace roots could be resolved")
	}

	segments := splitRelSegments(rel)
	curPath := matchedRoot
	targetExists := true
	for i, seg := range segments {
		curPath = filepath.Join(curPath, seg)
		exists, isDir, cerr := checkComponentNoReparsePhase1(curPath)
		if cerr != nil {
			return "", cerr
		}
		if !exists {
			targetExists = false
			break
		}
		if i < len(segments)-1 && !isDir {
			return "", pathErr("intermediate path component is not a directory")
		}
	}

	// Phase 2: if target exists, open WITHOUT FILE_FLAG_OPEN_REPARSE_POINT and verify final physical path.
	if targetExists {
		p16, err := windows.UTF16PtrFromString(cleanPath)
		if err != nil {
			return "", err
		}
		h, err := windows.CreateFile(
			p16,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if err != nil {
			if isWindowsNotFound(err) {
				return cleanPath, nil
			}
			return "", pathErr(fmt.Sprintf("Phase 2 open failed: %v", err))
		}
		verr := verifyHandleInsidePhysicalRootsPhase2WithOptions(h, physRoots, false, checkFileHardlinks, allowIntraHardlinks)
		_ = windows.CloseHandle(h)
		if verr != nil {
			return "", verr
		}
	}

	return cleanPath, nil
}

func checkComponentExistsWin(path string) (exists bool, isReparse bool, err error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, false, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if isWindowsNotFound(err) {
			return false, false, nil
		}
		return false, false, pathErr(fmt.Sprintf("open path component %q: %v", path, err))
	}
	info, ierr := getAttrTagInfo(h)
	_ = windows.CloseHandle(h)
	if ierr != nil {
		return true, false, pathErr(fmt.Sprintf("GetFileInformationByHandleEx(%q): %v", path, ierr))
	}
	return true, (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0, nil
}

func isInsidePhysicalRootsWin(finalPath string, physRoots []string) bool {
	for _, root := range physRoots {
		if err := CheckSegmentBoundary(root, finalPath); err == nil {
			return true
		}
	}
	return false
}

func preForwardCheckWithOptionsOS(allowedRoots []string, rawPath string, opts PathCheckOptions) (string, error) {
	allowHardlinks := opts.AllowIntraWorkspaceHardlinks && !opts.BlockSensitiveWrites

	if !opts.AllowIntraWorkspaceSymlinks {
		return preForwardCheckOSWithHardlinks(allowedRoots, rawPath, true, allowHardlinks)
	}

	cleanPath, matchedRoot, err := ValidateLocalPath(allowedRoots, rawPath)
	if err != nil {
		return "", err
	}
	physRoots := resolvePhysicalAllowedRoots(allowedRoots)
	if len(physRoots) == 0 {
		return "", pathErr("no physical allowed workspace roots could be resolved")
	}

	// Verify matchedRoot itself resolves inside physRoots.
	physRoot, rerr := resolvePhysicalRootWindows(matchedRoot)
	if rerr != nil {
		return "", fmt.Errorf("workspace root %q cannot be resolved: %w", matchedRoot, rerr)
	}
	if !isInsidePhysicalRootsWin(physRoot, physRoots) {
		return "", pathErr("workspace root escapes allowed physical workspace roots")
	}

	// Try resolving the target directly (following intra-workspace symlinks/junctions).
	p16, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(
		p16,
		windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err == nil {
		info, ierr := getAttrTagInfo(h)
		finalPath, ferr := getFinalDOSPath(h)
		if ierr != nil || ferr != nil {
			_ = windows.CloseHandle(h)
			return "", pathErr(fmt.Sprintf("resolve final path for %q: %v", cleanPath, ferr))
		}
		if !isInsidePhysicalRootsWin(finalPath, physRoots) {
			_ = windows.CloseHandle(h)
			return "", pathErr("reparse point target escapes allowed workspace roots")
		}
		if serr := CheckSensitiveHostPath(finalPath); serr != nil {
			_ = windows.CloseHandle(h)
			return "", serr
		}
		if (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
			var bhInfo windows.ByHandleFileInformation
			if berr := windows.GetFileInformationByHandle(h, &bhInfo); berr != nil {
				_ = windows.CloseHandle(h)
				return "", pathErr(fmt.Sprintf("GetFileInformationByHandle(%q): %v", cleanPath, berr))
			}
			if bhInfo.NumberOfLinks > 1 {
				if !allowHardlinks {
					_ = windows.CloseHandle(h)
					return "", pathErr("hardlink rejected (nlink > 1)")
				}
				if herr := verifyAllHardlinksInsideRootsWindows(h, finalPath, physRoots); herr != nil {
					_ = windows.CloseHandle(h)
					return "", herr
				}
			}
		}
		_ = windows.CloseHandle(h)
		return finalPath, nil
	}
	if !isWindowsNotFound(err) {
		return "", pathErr(fmt.Sprintf("open path %q failed: %v", cleanPath, err))
	}

	// Target not opened directly: check if cleanPath itself is a dangling reparse point.
	if exists, isReparse, cerr := checkComponentExistsWin(cleanPath); cerr != nil {
		return "", cerr
	} else if exists && isReparse {
		return "", pathErr("dangling reparse point / symlink detected")
	}

	// Walk segments from matchedRoot down to verify existing ancestors are inside physRoots
	// and not dangling reparse points.
	rel, err := filepath.Rel(matchedRoot, cleanPath)
	if err != nil {
		return "", pathErr("path escapes allowed workspace root")
	}
	segments := splitRelSegments(rel)
	curPath := matchedRoot
	lastResolvedDir := physRoot
	for i, seg := range segments {
		curPath = filepath.Join(curPath, seg)
		seg16, perr := windows.UTF16PtrFromString(curPath)
		if perr != nil {
			return "", perr
		}
		sh, serr := windows.CreateFile(
			seg16,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if serr != nil {
			if isWindowsNotFound(serr) {
				exists, isReparse, cerr := checkComponentExistsWin(curPath)
				if cerr != nil {
					return "", cerr
				}
				if exists && isReparse {
					return "", pathErr("dangling reparse point in parent path")
				}
				tailParts := make([]string, 0, 1+len(segments)-i)
				tailParts = append(tailParts, lastResolvedDir)
				tailParts = append(tailParts, segments[i:]...)
				return cleanPlatformPath(filepath.Join(tailParts...)), nil
			}
			return "", pathErr(fmt.Sprintf("open ancestor %q failed: %v", curPath, serr))
		}
		info, ierr := getAttrTagInfo(sh)
		finalSegPath, ferr := getFinalDOSPath(sh)
		_ = windows.CloseHandle(sh)
		if ierr != nil || ferr != nil {
			return "", pathErr("failed to resolve ancestor physical path")
		}
		if !isInsidePhysicalRootsWin(finalSegPath, physRoots) {
			return "", pathErr("ancestor reparse point escapes allowed workspace roots")
		}
		if i < len(segments)-1 && (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
			return "", pathErr("intermediate path component is not a directory")
		}
		lastResolvedDir = finalSegPath
	}

	return lastResolvedDir, nil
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

	// Phase 1: check matchedRoot + every component up to target using FILE_FLAG_OPEN_REPARSE_POINT.
	rootExists, rootIsDir, err := checkComponentNoReparsePhase1(matchedRoot)
	if err != nil {
		return nil, err
	}
	if !rootExists || !rootIsDir {
		return nil, pathErr("workspace root invalid or missing")
	}

	curPath := matchedRoot
	for i, seg := range segments {
		curPath = filepath.Join(curPath, seg)
		exists, isDir, cerr := checkComponentNoReparsePhase1(curPath)
		if cerr != nil {
			return nil, cerr
		}
		if !exists {
			return nil, os.ErrNotExist
		}
		if i < len(segments)-1 && !isDir {
			return nil, pathErr("intermediate path component is not a directory")
		}
	}

	physRoots := resolvePhysicalAllowedRoots(allowedRoots)
	if len(physRoots) == 0 {
		return nil, pathErr("no physical allowed workspace roots could be resolved")
	}

	// Phase 2: open I/O handle WITHOUT FILE_FLAG_OPEN_REPARSE_POINT using OPEN_EXISTING.
	p16, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if isWindowsNotFound(err) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}

	allowHardlinks := opts.AllowIntraWorkspaceHardlinks && !opts.BlockSensitiveWrites
	if verr := verifyHandleInsidePhysicalRootsPhase2WithOptions(h, physRoots, true, true, allowHardlinks); verr != nil {
		_ = windows.CloseHandle(h)
		return nil, verr
	}

	f := os.NewFile(uintptr(h), cleanPath)
	defer func() { _ = f.Close() }()

	if maxBytes > 0 {
		data, rerr := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
		if rerr != nil {
			return nil, rerr
		}
		if len(data) > maxBytes {
			return nil, fmt.Errorf("file size exceeds maxBytes (%d)", maxBytes)
		}
		return data, nil
	}
	return io.ReadAll(f)
}

func openAndLockDirWindows(dirPath string, physRoots []string) (windows.Handle, error) {
	exists, isDir, err := checkComponentNoReparsePhase1(dirPath)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, os.ErrNotExist
	}
	if !isDir {
		return 0, pathErr("intermediate path component is not a directory")
	}

	p16, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		return 0, err
	}
	// Hold directory handle open with FILE_LIST_DIRECTORY (activates NT IoCheckShareAccess)
	// and WITHOUT FILE_SHARE_DELETE or FILE_FLAG_OPEN_REPARSE_POINT so the directory
	// cannot be deleted, renamed, or swapped while traversal/creation proceeds.
	h, err := windows.CreateFile(
		p16,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		if isWindowsNotFound(err) {
			return 0, os.ErrNotExist
		}
		return 0, pathErr(fmt.Sprintf("open locked directory %q: %v", dirPath, err))
	}

	info, ierr := getAttrTagInfo(h)
	if ierr != nil {
		_ = windows.CloseHandle(h)
		return 0, pathErr(fmt.Sprintf("FileAttributeTagInfo(%q): %v", dirPath, ierr))
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		_ = windows.CloseHandle(h)
		return 0, pathErr("reparse point / symlink / junction detected in parent directory")
	}
	if (info.FileAttributes & windows.FILE_ATTRIBUTE_DIRECTORY) == 0 {
		_ = windows.CloseHandle(h)
		return 0, pathErr("intermediate path component is not a directory")
	}

	if verr := verifyHandleInsidePhysicalRootsPhase2(h, physRoots, false); verr != nil {
		_ = windows.CloseHandle(h)
		return 0, verr
	}

	// Re-verify Phase 1 while dirH is locked without FILE_SHARE_DELETE to catch any
	// intra-root junction swap between the initial Phase 1 check and CreateFile.
	if _, _, cerr := checkComponentNoReparsePhase1(dirPath); cerr != nil {
		_ = windows.CloseHandle(h)
		return 0, cerr
	}

	return h, nil
}

func managedWriteFileOS(allowedRoots []string, rawPath string, data []byte, _ os.FileMode) error {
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

	physRoots := resolvePhysicalAllowedRoots(allowedRoots)
	if len(physRoots) == 0 {
		return pathErr("no physical allowed workspace roots could be resolved")
	}

	// Lock matchedRoot without FILE_SHARE_DELETE and advance down the directory chain,
	// holding the active parent handle open across each child CreateDirectory / CreateFileW(OPEN_ALWAYS)
	// and closing the previous parent only after the child handle is opened and verified.
	parentH, err := openAndLockDirWindows(matchedRoot, physRoots)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pathErr("workspace root invalid or missing")
		}
		return err
	}
	defer func() {
		if parentH != 0 {
			_ = windows.CloseHandle(parentH)
		}
	}()

	curPath := matchedRoot
	for i := 0; i < len(segments)-1; i++ {
		curPath = filepath.Join(curPath, segments[i])
		childH, oerr := openAndLockDirWindows(curPath, physRoots)
		if errors.Is(oerr, os.ErrNotExist) {
			pDir16, perr := windows.UTF16PtrFromString(curPath)
			if perr != nil {
				return perr
			}
			if derr := windows.CreateDirectory(pDir16, nil); derr != nil && !errors.Is(derr, windows.ERROR_ALREADY_EXISTS) {
				return derr
			}
			childH, oerr = openAndLockDirWindows(curPath, physRoots)
		}
		if oerr != nil {
			return oerr
		}
		_ = windows.CloseHandle(parentH)
		parentH = childH
	}

	// Phase 1 check on leaf if it already exists (while parentH remains locked without FILE_SHARE_DELETE).
	exists, isDir, cerr := checkComponentNoReparsePhase1(cleanPath)
	if cerr != nil {
		return cerr
	}
	if exists && isDir {
		return pathErr("target is a directory, not a regular file")
	}

	// Phase 2: open I/O handle WITHOUT FILE_FLAG_OPEN_REPARSE_POINT and WITHOUT CREATE_ALWAYS/TRUNCATE_EXISTING.
	// When !exists, attempt CREATE_NEW first; on ERROR_FILE_EXISTS, re-check Phase 1 and open OPEN_EXISTING.
	p16, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return err
	}
	var h windows.Handle
	if !exists {
		h, err = windows.CreateFile(
			p16,
			windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ,
			nil,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			exists, isDir, cerr = checkComponentNoReparsePhase1(cleanPath)
			if cerr != nil {
				return cerr
			}
			if exists && isDir {
				return pathErr("target is a directory, not a regular file")
			}
			h, err = windows.CreateFile(
				p16,
				windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES,
				windows.FILE_SHARE_READ,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_ATTRIBUTE_NORMAL,
				0,
			)
		}
	} else {
		h, err = windows.CreateFile(
			p16,
			windows.GENERIC_WRITE|windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
	}
	if err != nil {
		return err
	}

	if verr := verifyHandleInsidePhysicalRootsPhase2(h, physRoots, true); verr != nil {
		_ = windows.CloseHandle(h)
		return verr
	}
	// Re-check Phase 1 on cleanPath while h is open without FILE_SHARE_DELETE to reject
	// any intra-root file symlink swap before parentH is released or h is truncated.
	if _, _, lerr := checkComponentNoReparsePhase1(cleanPath); lerr != nil {
		_ = windows.CloseHandle(h)
		return lerr
	}

	// Release parent directory lock only after the target file handle is verified.
	_ = windows.CloseHandle(parentH)
	parentH = 0

	// ONLY after Phase 2 verification succeeds: truncate via SetFilePointerEx + SetEndOfFile, then write.
	if err := setFilePointerBeginning(h); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	if err := windows.SetEndOfFile(h); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}

	for len(data) > 0 {
		var written uint32
		if err := windows.WriteFile(h, data, &written, nil); err != nil {
			_ = windows.CloseHandle(h)
			return err
		}
		data = data[written:]
	}
	if err := windows.FlushFileBuffers(h); err != nil {
		_ = windows.CloseHandle(h)
		return err
	}
	return windows.CloseHandle(h)
}
