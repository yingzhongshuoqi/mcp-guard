package sandbox

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// PathCheckOptions configures PreForwardCheckWithOptions and ManagedReadFileWithOptions behavior.
type PathCheckOptions struct {
	AllowIntraWorkspaceSymlinks  bool
	AllowIntraWorkspaceHardlinks bool
	BlockSensitiveWrites         bool
}

// PreForwardCheck validates rawPath against allowedRoots and verifies on disk
// that no existing path component from the matched root down to the target
// is a symlink, Windows reparse point, or escapes the physical workspace boundary.
// Missing tail components (e.g. a not-yet-created file for write_file) are allowed
// provided all existing ancestors are clean.
func PreForwardCheck(allowedRoots []string, rawPath string) (string, error) {
	return preForwardCheckOS(allowedRoots, rawPath)
}

// PreForwardCheckWithOptions validates rawPath against allowedRoots with configurable
// intra-workspace symlink resolution and sensitive write-target blocking.
func PreForwardCheckWithOptions(allowedRoots []string, rawPath string, opts PathCheckOptions) (string, error) {
	if err := CheckSensitiveHostPath(rawPath); err != nil {
		return "", err
	}
	if opts.BlockSensitiveWrites {
		if err := CheckSensitiveWriteTarget(rawPath); err != nil {
			return "", err
		}
	}
	resolved, err := preForwardCheckWithOptionsOS(allowedRoots, rawPath, opts)
	if err != nil {
		return "", err
	}
	if err := CheckSensitiveHostPath(resolved); err != nil {
		return "", err
	}
	if opts.BlockSensitiveWrites {
		if err := CheckSensitiveWriteTarget(resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

// ManagedReadFile atomically opens and reads rawPath within allowedRoots,
// immune to TOCTOU symlink/junction races. maxBytes <= 0 reads without a size cap.
func ManagedReadFile(allowedRoots []string, rawPath string, maxBytes int) ([]byte, error) {
	return managedReadFileOS(allowedRoots, rawPath, maxBytes)
}

// ManagedReadFileWithOptions atomically opens and reads rawPath within allowedRoots,
// applying opts (such as intra-workspace hardlink/symlink allowance on read paths).
func ManagedReadFileWithOptions(allowedRoots []string, rawPath string, maxBytes int, opts PathCheckOptions) ([]byte, error) {
	if err := CheckSensitiveHostPath(rawPath); err != nil {
		return nil, err
	}
	return managedReadFileWithOptionsOS(allowedRoots, rawPath, maxBytes, opts)
}

// ManagedWriteFile atomically creates or overwrites rawPath within allowedRoots
// without following symlinks or Windows reparse points, and without pre-check truncation.
func ManagedWriteFile(allowedRoots []string, rawPath string, data []byte, perm os.FileMode) error {
	if perm == 0 {
		perm = 0o640
	}
	return managedWriteFileOS(allowedRoots, rawPath, data, perm)
}

// IsWindowsBatchFile reports whether cmdPath has a .cmd or .bat extension (case-insensitive).
func IsWindowsBatchFile(cmdPath string) bool {
	lower := strings.ToLower(strings.TrimSpace(cmdPath))
	return strings.HasSuffix(lower, ".cmd") || strings.HasSuffix(lower, ".bat")
}

// TryResolveWindowsNodeEntry probes whether resolvedCmd is npx.cmd / npm.cmd / pnpm.cmd
// with a sibling node.exe and JS CLI entry point, enabling direct node.exe execution
// without cmd.exe batch metacharacter restrictions (% / " / !).
func TryResolveWindowsNodeEntry(resolvedCmd string, args []string) (exePath string, newArgs []string, ok bool) {
	trimmed := strings.TrimSpace(resolvedCmd)
	if trimmed == "" {
		return "", nil, false
	}
	base := strings.ToLower(filepath.Base(trimmed))
	dir := filepath.Dir(trimmed)

	var candidates []string
	switch base {
	case "npx.cmd":
		candidates = []string{
			filepath.Join(dir, "node_modules", "npm", "bin", "npx-cli.js"),
		}
	case "npm.cmd":
		candidates = []string{
			filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js"),
		}
	case "pnpm.cmd":
		candidates = []string{
			filepath.Join(dir, "node_modules", "pnpm", "bin", "pnpm.cjs"),
			filepath.Join(dir, "node_modules", "pnpm", "bin", "pnpm.js"),
			filepath.Join(dir, "node_modules", "@pnpm", "exe", "pnpm.cjs"),
		}
	default:
		return "", nil, false
	}

	nodeExe := filepath.Join(dir, "node.exe")
	fiNode, err := os.Stat(nodeExe)
	if err != nil || fiNode.IsDir() {
		return "", nil, false
	}

	for _, entryJS := range candidates {
		fiJS, jerr := os.Stat(entryJS)
		if jerr == nil && !fiJS.IsDir() {
			outArgs := make([]string, 0, 1+len(args))
			outArgs = append(outArgs, entryJS)
			outArgs = append(outArgs, args...)
			return nodeExe, outArgs, true
		}
	}
	return "", nil, false
}

// ResolveWindowsCmdWrapper wraps .cmd / .bat targets into %COMSPEC% /d /s /v:off /c "<quoted>"
// after rejecting CR, LF, NUL, double-quote, %, and ! in resolvedCmd and args. Non-batch
// executables are returned unchanged with isBatch=false.
func ResolveWindowsCmdWrapper(resolvedCmd string, args []string) (exe string, cmdLineArgs []string, isBatch bool, err error) {
	if !IsWindowsBatchFile(resolvedCmd) {
		return resolvedCmd, append([]string(nil), args...), false, nil
	}
	if err := validateBatchInputs(resolvedCmd, args); err != nil {
		return "", nil, true, err
	}
	comspec := resolveComspecPath()
	if hasBatchUnsafeChars(comspec) {
		return "", nil, true, errors.New("sandbox: COMSPEC contains forbidden character (CR, LF, NUL, \", %, or !)")
	}
	inner := composeBatchInnerCommand(resolvedCmd, args)
	return comspec, []string{"/d", "/s", "/v:off", "/c", inner}, true, nil
}

// ComposeWindowsBatchCommandLine builds the exact Windows lpCommandLine string for
// invoking a .cmd / .bat target via comspec /d /s /v:off /c "<quoted_cmd_and_args>".
func ComposeWindowsBatchCommandLine(comspec, resolvedCmd string, args []string) (string, error) {
	if strings.TrimSpace(comspec) == "" {
		comspec = resolveComspecPath()
	}
	if hasBatchUnsafeChars(comspec) {
		return "", errors.New("sandbox: COMSPEC contains forbidden character (CR, LF, NUL, \", %, or !)")
	}
	if err := validateBatchInputs(resolvedCmd, args); err != nil {
		return "", err
	}
	inner := composeBatchInnerCommand(resolvedCmd, args)
	return quoteBatchArg(comspec) + ` /d /s /v:off /c "` + inner + `"`, nil
}

func resolveComspecPath() string {
	if comspec := strings.TrimSpace(os.Getenv("COMSPEC")); comspec != "" {
		return comspec
	}
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "cmd.exe")
}

func hasBatchUnsafeChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00\"%!")
}

func validateBatchInputs(resolvedCmd string, args []string) error {
	if strings.TrimSpace(resolvedCmd) == "" {
		return errors.New("sandbox: batch command cannot be empty")
	}
	if hasBatchUnsafeChars(resolvedCmd) {
		return errors.New("sandbox: batch command contains forbidden character (CR, LF, NUL, \", %, or !)")
	}
	for _, a := range args {
		if hasBatchUnsafeChars(a) {
			return errors.New("sandbox: batch argument contains forbidden character (CR, LF, NUL, \", %, or !)")
		}
	}
	return nil
}

func composeBatchInnerCommand(resolvedCmd string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, `"`+resolvedCmd+`"`)
	for _, a := range args {
		parts = append(parts, quoteBatchArg(a))
	}
	return strings.Join(parts, " ")
}

func quoteBatchArg(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\v', '\f', '"', '&', '|', '<', '>', '(', ')', '^', '%', '!', ';', ',', '=':
			needsQuote = true
		}
		if needsQuote {
			break
		}
	}
	if !needsQuote {
		return s
	}
	// Double-quotes, %, !, CR, LF, and NUL are rejected prior to quoting because
	// cmd.exe does not treat \" as an escaped quote.
	return `"` + s + `"`
}

func splitRelSegments(rel string) []string {
	if rel == "" || rel == "." {
		return nil
	}
	parts := strings.FieldsFunc(rel, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}
