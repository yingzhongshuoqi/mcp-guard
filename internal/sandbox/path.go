package sandbox

import (
	"flag"
	"fmt"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/yingzhongshuoqi/mcp-guard/internal/protocol"
)

// IsTestBinary reports whether the current process is a Go test binary.
// Production self-reexec shims MUST gate on !IsTestBinary() so go test binaries
// never recursively invoke themselves as sandbox shims.
func IsTestBinary() bool {
	return flag.Lookup("test.v") != nil
}

func pathErr(msg string) error {
	return &protocol.ProtocolError{
		Code:    protocol.ErrPathTraversalOrSymlink,
		Message: msg,
	}
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasControlOrInvalidUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

func hasDrivePrefix(p string) bool {
	return len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':'
}

func normalizeDriveLetter(p string) string {
	if hasDrivePrefix(p) {
		return strings.ToUpper(p[:1]) + p[1:]
	}
	return p
}

func cleanPlatformPath(p string) string {
	p = normalizeDriveLetter(p)
	cleaned := filepath.Clean(p)
	return normalizeDriveLetter(cleaned)
}

func checkRawPathSyntax(rawPath string) error {
	if strings.TrimSpace(rawPath) == "" {
		return pathErr("path cannot be empty")
	}
	if hasControlOrInvalidUTF8(rawPath) {
		return pathErr("path contains NUL, control characters, or invalid UTF-8")
	}
	// Reject UNC paths (\\server\share, //server/share), Win32 device namespace (\\.\, //./),
	// and NT object namespace prefixes (\\?\, //?/, \??\).
	if strings.HasPrefix(rawPath, `\\`) || strings.HasPrefix(rawPath, "//") || strings.HasPrefix(rawPath, `\??\`) {
		return pathErr("UNC, device, and NT namespace paths are forbidden")
	}
	// Reject drive-relative paths like "C:foo" or "C:..\bar" across all platforms.
	if hasDrivePrefix(rawPath) {
		if len(rawPath) == 2 || (rawPath[2] != '/' && rawPath[2] != '\\') {
			return pathErr("drive-relative paths are forbidden")
		}
		// Reject Windows Alternate Data Streams (e.g. C:\dir\file.txt:stream).
		if strings.Contains(rawPath[2:], ":") {
			return pathErr("alternate data stream syntax is forbidden")
		}
	} else if runtime.GOOS == "windows" && strings.Contains(rawPath, ":") {
		return pathErr("unexpected colon in Windows path")
	}

	// Reject any ".." segment across both '/' and '\' separators (blocks mixed-slash tricks like "..\/..\/").
	segments := strings.FieldsFunc(rawPath, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	for _, seg := range segments {
		if seg == ".." {
			return pathErr("path traversal segment '..' is forbidden")
		}
		if runtime.GOOS == "windows" && seg != "." && (strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ")) {
			return pathErr("trailing dot or space in Windows path segment is forbidden")
		}
	}
	return nil
}

// CheckSegmentBoundary verifies that target lies within root at a directory segment boundary,
// blocking prefix collisions such as root="/workspace/app" vs target="/workspace/app_secrets/.env".
func CheckSegmentBoundary(root, target string) error {
	cleanRoot := cleanPlatformPath(root)
	cleanTarget := cleanPlatformPath(target)

	if runtime.GOOS == "windows" {
		rootVol := filepath.VolumeName(cleanRoot)
		targetVol := filepath.VolumeName(cleanTarget)
		if !strings.EqualFold(rootVol, targetVol) {
			return pathErr("path escapes allowed workspace root volume")
		}
		// Case-insensitive comparison on Windows NTFS/FAT paths while preserving cleanTarget casing.
		rel, err := filepath.Rel(strings.ToLower(cleanRoot), strings.ToLower(cleanTarget))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return pathErr("path escapes allowed workspace root")
		}
		return nil
	}

	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return pathErr("path escapes allowed workspace root")
	}
	return nil
}

// ValidateLocalPath validates a local filesystem path against allowedRoots.
// It NEVER percent-decodes rawPath so legitimate filenames such as "100%20_report.txt"
// and "tax_15%.csv" are preserved literally.
func ValidateLocalPath(allowedRoots []string, rawPath string) (cleanPath string, matchedRoot string, err error) {
	if len(allowedRoots) == 0 {
		return "", "", pathErr("no allowed workspace roots configured")
	}
	if err := checkRawPathSyntax(rawPath); err != nil {
		return "", "", err
	}

	// On non-Windows hosts, convert Windows-style slashes only if it has no backslash?
	// No: reject paths containing '\' if they attempt traversal (handled above);
	// on Windows filepath.Clean converts '/' to '\'.
	cleanTarget := cleanPlatformPath(rawPath)
	if !filepath.IsAbs(cleanTarget) {
		return "", "", pathErr("local path must be absolute within an allowed workspace root")
	}

	for _, root := range allowedRoots {
		if strings.TrimSpace(root) == "" || hasControlOrInvalidUTF8(root) {
			continue
		}
		cleanRoot := cleanPlatformPath(root)
		if !filepath.IsAbs(cleanRoot) {
			continue
		}
		if err := CheckSegmentBoundary(cleanRoot, cleanTarget); err == nil {
			return cleanTarget, cleanRoot, nil
		}
	}

	return "", "", pathErr(fmt.Sprintf("path %q is outside allowed workspace roots", rawPath))
}

// ValidateFileURI validates and decodes a file:// URI and feeds the resulting local path
// to ValidateLocalPath. Non-localhost hosts, %00/control characters, and double-encoded
// traversal sequences (%252e, %252f, %255c, %2500) are rejected with -32015.
func ValidateFileURI(allowedRoots []string, rawURI string) (cleanPath string, matchedRoot string, err error) {
	if len(allowedRoots) == 0 {
		return "", "", pathErr("no allowed workspace roots configured")
	}
	if strings.TrimSpace(rawURI) == "" {
		return "", "", pathErr("URI cannot be empty")
	}
	if hasControlOrInvalidUTF8(rawURI) {
		return "", "", pathErr("URI contains NUL, control characters, or invalid UTF-8")
	}

	lowerRaw := strings.ToLower(rawURI)
	if !strings.HasPrefix(lowerRaw, "file://") {
		return "", "", pathErr("URI must use file:// scheme")
	}
	// Reject raw backslashes inside file:// URI authority/path and double-encoded traversal/NUL markers.
	if strings.Contains(rawURI, `\`) {
		return "", "", pathErr("backslash in file:// URI is forbidden")
	}
	for _, bad := range []string{"%00", "%252e", "%252f", "%255c", "%2500"} {
		if strings.Contains(lowerRaw, bad) {
			return "", "", pathErr("forbidden encoded sequence in file:// URI")
		}
	}

	u, err := url.Parse(rawURI)
	if err != nil {
		return "", "", pathErr("invalid file:// URI")
	}
	if !strings.EqualFold(u.Scheme, "file") {
		return "", "", pathErr("URI must use file:// scheme")
	}
	if u.User != nil {
		return "", "", pathErr("userinfo in file:// URI is forbidden")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", "", pathErr("query or fragment in file:// URI is forbidden")
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", "", pathErr("non-localhost host in file:// URI is forbidden")
	}

	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = u.Path
	}
	decodedPath, err := url.PathUnescape(escapedPath)
	if err != nil {
		return "", "", pathErr("invalid percent encoding in file:// URI")
	}

	// Normalize Windows drive-letter URI paths: "/C:/..." -> "C:/..."
	if runtime.GOOS == "windows" && len(decodedPath) >= 3 && decodedPath[0] == '/' && hasDrivePrefix(decodedPath[1:]) {
		decodedPath = decodedPath[1:]
	}

	return ValidateLocalPath(allowedRoots, decodedPath)
}
