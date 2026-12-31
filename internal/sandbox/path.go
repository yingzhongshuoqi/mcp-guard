package sandbox

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/yingzhongshuoqi/wardcage/internal/protocol"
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

func checkPathSyntaxView(view string) error {
	if hasControlOrInvalidUTF8(view) {
		return pathErr("path contains NUL, control characters, or invalid UTF-8")
	}
	// Reject UNC paths (\\server\share, //server/share), Win32 device namespace (\\.\, //./),
	// and NT object namespace prefixes (\\?\, //?/, \??\).
	if strings.HasPrefix(view, `\\`) || strings.HasPrefix(view, "//") || strings.HasPrefix(view, `\??\`) {
		return pathErr("UNC, device, and NT namespace paths are forbidden")
	}
	// Reject drive-relative paths like "C:foo" or "C:..\bar" across all platforms.
	if hasDrivePrefix(view) {
		if len(view) == 2 || (view[2] != '/' && view[2] != '\\') {
			return pathErr("drive-relative paths are forbidden")
		}
		// Reject Windows Alternate Data Streams (e.g. C:\dir\file.txt:stream).
		if strings.Contains(view[2:], ":") {
			return pathErr("alternate data stream syntax is forbidden")
		}
	} else if runtime.GOOS == "windows" && strings.Contains(view, ":") {
		return pathErr("unexpected colon in Windows path")
	}

	// Reject any ".." segment across both '/' and '\' separators (blocks mixed-slash tricks like "..\/..\/").
	segments := strings.FieldsFunc(view, func(r rune) bool {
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

func checkRawPathSyntax(rawPath string) error {
	if strings.TrimSpace(rawPath) == "" {
		return pathErr("path cannot be empty")
	}
	if hasControlOrInvalidUTF8(rawPath) {
		return pathErr("path contains NUL, control characters, or invalid UTF-8")
	}
	if protocol.StripInvisibleCf(rawPath) != rawPath {
		return pathErr("invisible Unicode format, tag, or variation selector characters are forbidden in path")
	}
	if err := checkPathSyntaxView(rawPath); err != nil {
		return err
	}

	nfkcView := protocol.NormalizeNFKCStripCf(rawPath)
	if nfkcView != rawPath {
		if err := checkPathSyntaxView(nfkcView); err != nil {
			return err
		}
	}

	// Bounded iterative URL-decoding (up to 3 layers): reject NUL/control bytes,
	// UNC/device prefixes, or segment-boundary ".." traversal while preserving literal
	// filenames such as "100%20_report.txt" and "sub/q1_%2e%2e_summary.md".
	cur := nfkcView
	for depth := 0; depth < 3; depth++ {
		next := protocol.SafeURLDecode(cur, 1)
		if next == cur {
			break
		}
		cur = next
		for _, candidate := range []string{cur, protocol.NormalizeNFKCStripCf(cur)} {
			if hasControlOrInvalidUTF8(candidate) {
				return pathErr("encoded path contains NUL, control characters, or invalid UTF-8")
			}
			if strings.HasPrefix(candidate, `\\`) || strings.HasPrefix(candidate, "//") || strings.HasPrefix(candidate, `\??\`) {
				return pathErr("encoded UNC, device, or NT namespace path is forbidden")
			}
			segments := strings.FieldsFunc(candidate, func(r rune) bool {
				return r == '/' || r == '\\'
			})
			for _, seg := range segments {
				if seg == ".." {
					return pathErr("encoded path traversal segment '..' is forbidden")
				}
			}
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

// NormalizeWorkspaceRelativePath normalizes "~", ".", "./...", and relative paths
// against workspaceRoot (or the single unambiguous allowedRoot) and validates the
// resulting path with ValidateLocalPath. Traversal (".."), UNC, device paths, ADS,
// and "~" targets outside allowedRoots remain rejected with -32015.
func NormalizeWorkspaceRelativePath(allowedRoots []string, workspaceRoot, rawPath string) (string, error) {
	if len(allowedRoots) == 0 {
		return "", pathErr("no allowed workspace roots configured")
	}
	if err := checkRawPathSyntax(rawPath); err != nil {
		return "", err
	}

	candidate := rawPath
	if candidate == "~" || strings.HasPrefix(candidate, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(candidate, `~\`)) {
		home, herr := os.UserHomeDir()
		if herr != nil || strings.TrimSpace(home) == "" {
			return "", pathErr("cannot resolve user home directory for '~' path")
		}
		rest := ""
		if len(candidate) > 2 {
			rest = candidate[2:]
		}
		if rest == "" {
			candidate = home
		} else {
			candidate = filepath.Join(home, rest)
		}
	} else if !filepath.IsAbs(candidate) && !hasDrivePrefix(candidate) {
		base := strings.TrimSpace(workspaceRoot)
		if base == "" {
			var validRoots []string
			for _, r := range allowedRoots {
				if strings.TrimSpace(r) != "" && !hasControlOrInvalidUTF8(r) {
					validRoots = append(validRoots, r)
				}
			}
			if len(validRoots) == 1 {
				base = validRoots[0]
			} else if len(validRoots) > 1 {
				return "", pathErr("relative path requires workspace_root when multiple allowed workspace roots are configured")
			} else {
				return "", pathErr("no allowed workspace roots configured")
			}
		}
		candidate = filepath.Join(base, candidate)
	}

	cleanPath, _, err := ValidateLocalPath(allowedRoots, candidate)
	if err != nil {
		return "", err
	}
	return cleanPath, nil
}

func checkSensitiveHostPathSingle(rawPath, candidate string) error {
	if strings.TrimSpace(candidate) == "" {
		return nil
	}
	slash := strings.ToLower(filepath.ToSlash(cleanPlatformPath(candidate)))
	if hasPathSegments(slash, ".ssh") ||
		hasPathSegments(slash, ".aws") ||
		hasPathSegments(slash, ".gnupg") {
		return pathErr(fmt.Sprintf("access to sensitive credential directory in %q is forbidden", rawPath))
	}

	switch slash {
	case "/etc/shadow", "/etc/passwd", "/etc/sudoers", "/etc/master.passwd":
		return pathErr(fmt.Sprintf("access to sensitive host file %q is forbidden", rawPath))
	}

	// Windows SAM / SYSTEM / SECURITY hives and Credential Manager stores.
	noDrive := slash
	if len(noDrive) >= 2 && noDrive[1] == ':' {
		noDrive = noDrive[2:]
	}
	if noDrive == "/windows/system32/config/sam" ||
		noDrive == "/windows/system32/config/system" ||
		noDrive == "/windows/system32/config/security" ||
		strings.Contains(noDrive, "/appdata/local/microsoft/credentials") ||
		strings.Contains(noDrive, "/appdata/roaming/microsoft/credentials") {
		return pathErr(fmt.Sprintf("access to sensitive Windows credential store %q is forbidden", rawPath))
	}
	return nil
}

// CheckSensitiveHostPath rejects host credential directories and OS auth files
// (~/.ssh, ~/.aws, ~/.gnupg, /etc/shadow, /etc/passwd, Windows SAM/Credentials)
// regardless of configured workspace roots.
func CheckSensitiveHostPath(rawPath string) error {
	if strings.TrimSpace(rawPath) == "" {
		return nil
	}
	if err := checkSensitiveHostPathSingle(rawPath, rawPath); err != nil {
		return err
	}
	det := protocol.NormalizeDetectionView(rawPath)
	if det != rawPath {
		if err := checkSensitiveHostPathSingle(rawPath, det); err != nil {
			return err
		}
	}
	return nil
}

func checkSensitiveWriteTargetSingle(rawPath, candidate string) error {
	if strings.TrimSpace(candidate) == "" {
		return nil
	}
	slash := strings.ToLower(filepath.ToSlash(cleanPlatformPath(candidate)))
	if hasPathSegments(slash, ".git", "hooks") ||
		hasPathSuffixSegments(slash, ".git", "config") ||
		hasPathSuffixSegments(slash, ".mcp.json") ||
		hasPathSuffixSegments(slash, ".cursor", "mcp.json") ||
		hasPathSuffixSegments(slash, ".claude", "settings.json") {
		return pathErr(fmt.Sprintf("write to protected configuration/hook path %q is blocked", rawPath))
	}
	return nil
}

// CheckSensitiveWriteTarget rejects writes/edits/moves to sensitive host paths
// and protected repository/agent configuration files (.git/hooks/*, .git/config,
// .mcp.json, .cursor/mcp.json, .claude/settings.json).
func CheckSensitiveWriteTarget(rawPath string) error {
	if err := CheckSensitiveHostPath(rawPath); err != nil {
		return err
	}
	if strings.TrimSpace(rawPath) == "" {
		return nil
	}
	if err := checkSensitiveWriteTargetSingle(rawPath, rawPath); err != nil {
		return err
	}
	det := protocol.NormalizeDetectionView(rawPath)
	if det != rawPath {
		if err := checkSensitiveWriteTargetSingle(rawPath, det); err != nil {
			return err
		}
	}
	return nil
}

func splitLowerSlashSegments(slashPath string) []string {
	parts := strings.Split(slashPath, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func hasPathSegments(slashPath string, seq ...string) bool {
	if len(seq) == 0 {
		return false
	}
	segs := splitLowerSlashSegments(slashPath)
	if len(segs) < len(seq) {
		return false
	}
	for i := 0; i <= len(segs)-len(seq); i++ {
		matched := true
		for j := range seq {
			if segs[i+j] != seq[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func hasPathSuffixSegments(slashPath string, seq ...string) bool {
	if len(seq) == 0 {
		return false
	}
	segs := splitLowerSlashSegments(slashPath)
	if len(segs) < len(seq) {
		return false
	}
	off := len(segs) - len(seq)
	for j := range seq {
		if segs[off+j] != seq[j] {
			return false
		}
	}
	return true
}
