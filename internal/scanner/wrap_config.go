package scanner

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// WrapConfigOptions configures reversible wrapping of local MCP client configurations.
type WrapConfigOptions struct {
	Path         string
	Client       string // claude|cursor|vscode|windsurf|codex|opencode|all
	HomeDir      string
	LocalAppData string
	WorkspaceDir string
	ConfigPath   string // Path to wardcage.yaml (resolved to abs if non-empty)
	BinaryPath   string // Override binary path (resolved via os.Executable if !isTestBinary(); defaults to "wardcage" when test binary)
	DryRun       bool
	BackupDir    string
}

// UnwrapConfigOptions configures deterministic unwrapping or backup restoration of MCP client configs.
type UnwrapConfigOptions struct {
	Path         string
	Client       string // claude|cursor|vscode|windsurf|codex|opencode|all
	HomeDir      string
	LocalAppData string
	WorkspaceDir string
	FromBackup   bool
	BackupDir    string
	DryRun       bool
}

// ConfigTransformFileResult summarizes wrap-config or unwrap changes for a single config file.
type ConfigTransformFileResult struct {
	FilePath         string   `json:"file_path"`
	Format           string   `json:"format"`
	BackupPath       string   `json:"backup_path,omitempty"`
	WrappedServers   []string `json:"wrapped_servers,omitempty"`
	UnwrappedServers []string `json:"unwrapped_servers,omitempty"`
	SkippedServers   []string `json:"skipped_servers,omitempty"`
	SecretWarnings   []string `json:"secret_warnings,omitempty"`
	PreviewDiff      string   `json:"preview_diff,omitempty"`
	Changed          bool     `json:"changed"`
}

// ConfigTransformReport is the aggregate result returned by WrapConfig and UnwrapConfig.
type ConfigTransformReport struct {
	DryRun bool                        `json:"dry_run"`
	Files  []ConfigTransformFileResult `json:"files"`
}

// NormalizeConfigClient validates and normalizes a client filter flag across all 9 supported clients.
func NormalizeConfigClient(raw string) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "", "all":
		return "all", nil
	case "claude", "cursor", "vscode", "windsurf", "codex", "opencode", "antigravity", "hermes":
		return norm, nil
	default:
		return "", fmt.Errorf("unsupported client %q (expected claude, cursor, vscode, windsurf, codex, opencode, antigravity, hermes, or all)", raw)
	}
}

func isTestBinary() bool {
	if flag.Lookup("test.v") != nil {
		return true
	}
	if exe, err := os.Executable(); err == nil {
		lower := strings.ToLower(strings.TrimSpace(exe))
		if strings.HasSuffix(lower, ".test") || strings.HasSuffix(lower, ".test.exe") {
			return true
		}
	}
	return false
}

// ResolveWrapBinaryPath resolves the wardcage binary path to embed in wrapped configs.
func ResolveWrapBinaryPath(explicit string) string {
	return resolveWrapBinaryPath(explicit)
}

func resolveWrapBinaryPath(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return filepath.Clean(trimmed)
	}
	if !isTestBinary() {
		if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
			return filepath.Clean(exe)
		}
	}
	return "wardcage"
}

// ResolveWrapConfigPath resolves an explicit config path to a cleaned absolute path.
func ResolveWrapConfigPath(raw string) string {
	return resolveWrapConfigPath(raw)
}

func resolveWrapConfigPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	clean := filepath.Clean(trimmed)
	if abs, err := filepath.Abs(clean); err == nil {
		return filepath.Clean(abs)
	}
	return clean
}

func resolveTransformTargets(pathFlag, clientFlag, homeDir, localAppData, workspaceDir string) ([]string, error) {
	trimmedPath := strings.TrimSpace(pathFlag)
	trimmedClient := strings.TrimSpace(clientFlag)
	if trimmedPath != "" && trimmedClient != "" {
		return nil, errors.New("cannot specify both path and client")
	}

	if trimmedPath != "" {
		clean := filepath.Clean(trimmedPath)
		info, err := os.Stat(clean)
		if err != nil {
			return nil, fmt.Errorf("stat target config %q: %w", clean, err)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("target path %q is a directory", clean)
		}
		return []string{clean}, nil
	}

	normClient, err := NormalizeConfigClient(trimmedClient)
	if err != nil {
		return nil, err
	}

	candidates, _, _, err := discoverConfigTargets(ConfigScanOptions{
		HomeDir:      homeDir,
		LocalAppData: localAppData,
		WorkspaceDir: workspaceDir,
	}, normClient)
	if err != nil {
		return nil, err
	}

	var existing []string
	for _, p := range candidates {
		info, serr := os.Stat(p)
		if serr == nil && !info.IsDir() {
			existing = append(existing, p)
		}
	}
	return existing, nil
}

// WrapConfig atomically wraps bare stdio MCP servers in discovered or targeted client configs
// with `wardcage wrap ... -- <orig_cmd> <orig_args...>`.
func WrapConfig(opts WrapConfigOptions) (*ConfigTransformReport, error) {
	targets, err := resolveTransformTargets(opts.Path, opts.Client, opts.HomeDir, opts.LocalAppData, opts.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("wrap-config: %w", err)
	}

	binaryPath := resolveWrapBinaryPath(opts.BinaryPath)
	absConfigPath := resolveWrapConfigPath(opts.ConfigPath)
	backupDir := strings.TrimSpace(opts.BackupDir)
	if backupDir != "" {
		backupDir = filepath.Clean(backupDir)
	}

	report := &ConfigTransformReport{
		DryRun: opts.DryRun,
		Files:  make([]ConfigTransformFileResult, 0, len(targets)),
	}

	for _, filePath := range targets {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("wrap-config: read %q: %w", filePath, err)
		}
		info, err := os.Stat(filePath)
		if err != nil {
			return nil, fmt.Errorf("wrap-config: stat %q: %w", filePath, err)
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}

		format := detectConfigFormat(filePath)
		var (
			updated []byte
			res     ConfigTransformFileResult
		)
		switch format {
		case "toml":
			updated, res, err = transformTOMLConfig(filePath, format, data, true, binaryPath, absConfigPath)
		default:
			updated, res, err = transformJSONConfig(filePath, format, data, true, binaryPath, absConfigPath)
		}
		if err != nil {
			return nil, fmt.Errorf("wrap-config: %w", err)
		}

		if res.Changed {
			res.PreviewDiff = buildUnifiedPreviewDiff(filePath, string(data), string(updated))
			if !opts.DryRun {
				bakPath, berr := writeConfigBackup(filePath, backupDir, data, perm)
				if berr != nil {
					return nil, fmt.Errorf("wrap-config: backup %q: %w", filePath, berr)
				}
				res.BackupPath = bakPath

				if werr := atomicWriteFile(filePath, updated, perm); werr != nil {
					return nil, fmt.Errorf("wrap-config: write %q: %w", filePath, werr)
				}
			}
		}

		report.Files = append(report.Files, res)
	}

	return report, nil
}

// UnwrapConfig deterministically unwraps wardcage (and legacy mcp-guard) wrapper invocations or restores from backup.
func UnwrapConfig(opts UnwrapConfigOptions) (*ConfigTransformReport, error) {
	targets, err := resolveTransformTargets(opts.Path, opts.Client, opts.HomeDir, opts.LocalAppData, opts.WorkspaceDir)
	if err != nil {
		return nil, fmt.Errorf("unwrap: %w", err)
	}

	backupDir := strings.TrimSpace(opts.BackupDir)
	if backupDir != "" {
		backupDir = filepath.Clean(backupDir)
	}

	report := &ConfigTransformReport{
		DryRun: opts.DryRun,
		Files:  make([]ConfigTransformFileResult, 0, len(targets)),
	}

	for _, filePath := range targets {
		data, err := os.ReadFile(filePath)
		if err != nil {
			return nil, fmt.Errorf("unwrap: read %q: %w", filePath, err)
		}
		info, err := os.Stat(filePath)
		if err != nil {
			return nil, fmt.Errorf("unwrap: stat %q: %w", filePath, err)
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}

		format := detectConfigFormat(filePath)

		if opts.FromBackup {
			bakPath, berr := findLatestBackup(filePath, backupDir)
			if berr != nil {
				return nil, fmt.Errorf("unwrap: %w", berr)
			}
			bakData, rerr := os.ReadFile(bakPath)
			if rerr != nil {
				return nil, fmt.Errorf("unwrap: read backup %q: %w", bakPath, rerr)
			}
			changed := !bytes.Equal(data, bakData)
			res := ConfigTransformFileResult{
				FilePath:   filePath,
				Format:     format,
				BackupPath: bakPath,
				Changed:    changed,
			}
			if changed {
				res.PreviewDiff = buildUnifiedPreviewDiff(filePath, string(data), string(bakData))
				if !opts.DryRun {
					if werr := atomicWriteFile(filePath, bakData, perm); werr != nil {
						return nil, fmt.Errorf("unwrap: restore %q from %q: %w", filePath, bakPath, werr)
					}
				}
			}
			report.Files = append(report.Files, res)
			continue
		}

		var (
			updated []byte
			res     ConfigTransformFileResult
		)
		switch format {
		case "toml":
			updated, res, err = transformTOMLConfig(filePath, format, data, false, "", "")
		default:
			updated, res, err = transformJSONConfig(filePath, format, data, false, "", "")
		}
		if err != nil {
			return nil, fmt.Errorf("unwrap: %w", err)
		}

		if res.Changed {
			res.PreviewDiff = buildUnifiedPreviewDiff(filePath, string(data), string(updated))
			if !opts.DryRun {
				if werr := atomicWriteFile(filePath, updated, perm); werr != nil {
					return nil, fmt.Errorf("unwrap: write %q: %w", filePath, werr)
				}
			}
		}

		report.Files = append(report.Files, res)
	}

	return report, nil
}

func buildWrapperArgs(absConfigPath, serverID, origCmd string, origArgs []string) []string {
	args := []string{"wrap"}
	if absConfigPath != "" {
		args = append(args, "--config", absConfigPath)
	}
	args = append(args, "--server-id", serverID, "--", origCmd)
	args = append(args, origArgs...)
	return args
}

func extractUnwrappedCommand(serverName string, args []string) ([]string, error) {
	wrapIdx := -1
	for i, a := range args {
		if a == "wrap" {
			wrapIdx = i
			break
		}
	}
	if wrapIdx < 0 {
		return nil, fmt.Errorf("server %q: cannot unwrap missing 'wrap' subcommand", serverName)
	}
	dashIdx := -1
	for i := wrapIdx + 1; i < len(args); i++ {
		if args[i] == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 || dashIdx+1 >= len(args) {
		return nil, fmt.Errorf("server %q: cannot unwrap missing command after '--'", serverName)
	}
	orig := make([]string, len(args)-(dashIdx+1))
	copy(orig, args[dashIdx+1:])
	if strings.TrimSpace(orig[0]) == "" {
		return nil, fmt.Errorf("server %q: cannot unwrap empty command after '--'", serverName)
	}
	return orig, nil
}

func collectSecretWarnings(srv parsedMCPServer) []string {
	var warnings []string

	envKeys := make([]string, 0, len(srv.Env))
	for k := range srv.Env {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	for _, k := range envKeys {
		v := srv.Env[k]
		if isPlaintextSecretEntry(k, v) {
			warnings = append(warnings, fmt.Sprintf(
				"server %q contains plaintext secret in env %s=%s; migrate to env:%s in wardcage.yaml injected_secrets",
				srv.Name, k, maskSecret(v), k,
			))
		}
	}

	hdrKeys := make([]string, 0, len(srv.Headers))
	for k := range srv.Headers {
		hdrKeys = append(hdrKeys, k)
	}
	sort.Strings(hdrKeys)
	for _, k := range hdrKeys {
		v := srv.Headers[k]
		if isPlaintextSecretEntry(k, v) {
			warnings = append(warnings, fmt.Sprintf(
				"server %q contains plaintext secret in header %s=%s; migrate to env:%s",
				srv.Name, k, maskSecret(v), strings.ToUpper(strings.ReplaceAll(k, "-", "_")),
			))
		}
	}

	for idx, arg := range srv.Args {
		if match := findSecretInArg(arg); match != "" {
			warnings = append(warnings, fmt.Sprintf(
				"server %q contains plaintext secret in args[%d]=%s; migrate out of CLI args to env:VAR",
				srv.Name, idx, maskSecret(match),
			))
		}
	}

	return warnings
}

// TransformConfigBytes losslessly wraps or unwraps MCP servers in raw config bytes
// for JSON, JSONC, or TOML formats without mutating unrelated comments or formatting.
func TransformConfigBytes(filePath, format string, data []byte, wrap bool, binaryPath, absConfigPath string) ([]byte, ConfigTransformFileResult, error) {
	if strings.TrimSpace(format) == "" {
		format = detectConfigFormat(filePath)
	}
	switch format {
	case "toml":
		return transformTOMLConfig(filePath, format, data, wrap, binaryPath, absConfigPath)
	default:
		return transformJSONConfig(filePath, format, data, wrap, binaryPath, absConfigPath)
	}
}

// --- JSON / JSONC transformation ---

func transformJSONConfig(filePath, format string, data []byte, wrap bool, binaryPath, absConfigPath string) ([]byte, ConfigTransformFileResult, error) {
	return transformJSONCLossless(filePath, format, data, wrap, binaryPath, absConfigPath)
}

func extractAnyStrings(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		if s, ok := elem.(string); ok {
			out = append(out, s)
		} else if elem != nil {
			out = append(out, fmt.Sprint(elem))
		}
	}
	return out
}

// --- TOML in-place transformation ---

type tomlFieldSpan struct {
	valStart          int
	valEnd            int
	lineStart         int
	stmtBeforeEOL     int
	lineEndWithNL     int
	indent            string
	keyPrefix         string
	inInlineTable     bool
	inlineEntryStart  int
	inlineEntryEnd    int
	inlineCommaBefore int
	inlineCommaAfter  int
}

type tomlServerSpans struct {
	name     string
	cmdSpan  *tomlFieldSpan
	argsSpan *tomlFieldSpan
}

type tomlTextEdit struct {
	start       int
	end         int
	replacement string
}

func transformTOMLConfig(filePath, format string, data []byte, wrap bool, binaryPath, absConfigPath string) ([]byte, ConfigTransformFileResult, error) {
	res := ConfigTransformFileResult{
		FilePath: filePath,
		Format:   format,
	}

	servers, err := parseTOMLMCPServers(data)
	if err != nil {
		return nil, res, fmt.Errorf("parse %q: %w", filePath, err)
	}
	srvByName := make(map[string]parsedMCPServer, len(servers))
	for _, s := range servers {
		srvByName[s.Name] = s
	}

	hasBOM := bytes.HasPrefix(data, []byte("\xEF\xBB\xBF"))
	text := string(bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF")))

	spansMap, order, err := scanTOMLServerSpans(text)
	if err != nil {
		return nil, res, fmt.Errorf("scan toml %q: %w", filePath, err)
	}

	eol := "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}

	var edits []tomlTextEdit
	for _, name := range order {
		srv := srvByName[name]
		sp := spansMap[name]
		res.SecretWarnings = append(res.SecretWarnings, collectSecretWarnings(srv)...)

		if sp.cmdSpan == nil || strings.TrimSpace(srv.Command) == "" {
			if srv.URL != "" {
				res.SkippedServers = append(res.SkippedServers, name)
			}
			continue
		}

		alreadyWrapped := isWrappedWithWardCage(srv.Command, srv.Args)
		if wrap {
			if alreadyWrapped {
				res.SkippedServers = append(res.SkippedServers, name)
				continue
			}
			wrapperArgs := buildWrapperArgs(absConfigPath, name, srv.Command, srv.Args)
			edits = append(edits, tomlTextEdit{
				start:       sp.cmdSpan.valStart,
				end:         sp.cmdSpan.valEnd,
				replacement: strconv.Quote(binaryPath),
			})
			formattedArgs := formatTOMLStringArray(wrapperArgs)
			if sp.argsSpan != nil {
				edits = append(edits, tomlTextEdit{
					start:       sp.argsSpan.valStart,
					end:         sp.argsSpan.valEnd,
					replacement: formattedArgs,
				})
			} else if sp.cmdSpan.inInlineTable {
				edits = append(edits, tomlTextEdit{
					start:       sp.cmdSpan.valEnd,
					end:         sp.cmdSpan.valEnd,
					replacement: ", args = " + formattedArgs,
				})
			} else {
				edits = append(edits, tomlTextEdit{
					start:       sp.cmdSpan.stmtBeforeEOL,
					end:         sp.cmdSpan.stmtBeforeEOL,
					replacement: eol + sp.cmdSpan.indent + sp.cmdSpan.keyPrefix + "args = " + formattedArgs,
				})
			}
			res.WrappedServers = append(res.WrappedServers, name)
			res.Changed = true
		} else {
			if !alreadyWrapped {
				res.SkippedServers = append(res.SkippedServers, name)
				continue
			}
			origSlice, uerr := extractUnwrappedCommand(name, srv.Args)
			if uerr != nil {
				return nil, res, fmt.Errorf("%s: %w", filePath, uerr)
			}
			edits = append(edits, tomlTextEdit{
				start:       sp.cmdSpan.valStart,
				end:         sp.cmdSpan.valEnd,
				replacement: strconv.Quote(origSlice[0]),
			})
			if len(origSlice) > 1 {
				formattedArgs := formatTOMLStringArray(origSlice[1:])
				if sp.argsSpan != nil {
					edits = append(edits, tomlTextEdit{
						start:       sp.argsSpan.valStart,
						end:         sp.argsSpan.valEnd,
						replacement: formattedArgs,
					})
				} else if sp.cmdSpan.inInlineTable {
					edits = append(edits, tomlTextEdit{
						start:       sp.cmdSpan.valEnd,
						end:         sp.cmdSpan.valEnd,
						replacement: ", args = " + formattedArgs,
					})
				} else {
					edits = append(edits, tomlTextEdit{
						start:       sp.cmdSpan.stmtBeforeEOL,
						end:         sp.cmdSpan.stmtBeforeEOL,
						replacement: eol + sp.cmdSpan.indent + sp.cmdSpan.keyPrefix + "args = " + formattedArgs,
					})
				}
			} else if sp.argsSpan != nil {
				if sp.argsSpan.inInlineTable {
					if sp.argsSpan.inlineCommaBefore >= 0 {
						edits = append(edits, tomlTextEdit{
							start:       sp.argsSpan.inlineCommaBefore,
							end:         sp.argsSpan.inlineEntryEnd,
							replacement: "",
						})
					} else if sp.argsSpan.inlineCommaAfter >= 0 {
						delEnd := sp.argsSpan.inlineCommaAfter + 1
						for delEnd < len(text) && (text[delEnd] == ' ' || text[delEnd] == '\t') {
							delEnd++
						}
						edits = append(edits, tomlTextEdit{
							start:       sp.argsSpan.inlineEntryStart,
							end:         delEnd,
							replacement: "",
						})
					} else {
						edits = append(edits, tomlTextEdit{
							start:       sp.argsSpan.inlineEntryStart,
							end:         sp.argsSpan.inlineEntryEnd,
							replacement: "",
						})
					}
				} else {
					edits = append(edits, tomlTextEdit{
						start:       sp.argsSpan.lineStart,
						end:         sp.argsSpan.lineEndWithNL,
						replacement: "",
					})
				}
			}
			res.UnwrappedServers = append(res.UnwrappedServers, name)
			res.Changed = true
		}
	}

	if !res.Changed {
		return data, res, nil
	}

	sort.Slice(edits, func(i, j int) bool {
		if edits[i].start != edits[j].start {
			return edits[i].start > edits[j].start
		}
		return edits[i].end > edits[j].end
	})

	updatedText := text
	for _, ed := range edits {
		updatedText = updatedText[:ed.start] + ed.replacement + updatedText[ed.end:]
	}

	var outBytes []byte
	if hasBOM {
		outBytes = append([]byte("\xEF\xBB\xBF"), []byte(updatedText)...)
	} else {
		outBytes = []byte(updatedText)
	}

	if _, err := parseTOMLMCPServers(outBytes); err != nil {
		return nil, res, fmt.Errorf("post-transform toml validation failed for %q: %w", filePath, err)
	}

	return outBytes, res, nil
}

func scanTOMLServerSpans(text string) (map[string]*tomlServerSpans, []string, error) {
	p := &tomlParser{src: text}
	spansMap := make(map[string]*tomlServerSpans)
	var order []string
	ensure := func(name string) *tomlServerSpans {
		if sp, ok := spansMap[name]; ok {
			return sp
		}
		sp := &tomlServerSpans{name: name}
		spansMap[name] = sp
		order = append(order, name)
		return sp
	}

	var currentSection []string
	for {
		p.skipWhitespaceAndComments()
		if p.eof() {
			break
		}

		if p.peek() == '[' {
			isArrayTable := false
			p.pos++
			if !p.eof() && p.peek() == '[' {
				isArrayTable = true
				p.pos++
			}
			path, err := p.parseKeyPath(']')
			if err != nil {
				return nil, nil, err
			}
			if p.eof() || p.peek() != ']' {
				return nil, nil, errors.New("expected closing ']'")
			}
			p.pos++
			if isArrayTable {
				if p.eof() || p.peek() != ']' {
					return nil, nil, errors.New("expected closing ']]'")
				}
				p.pos++
			}
			p.skipInlineSpaces()
			if !p.eof() && p.peek() == '#' {
				p.skipLineComment()
			}
			currentSection = path
			if srvName, subSection, ok := matchTOMLMCPTable(currentSection); ok && len(subSection) == 0 {
				ensure(srvName)
			}
			continue
		}

		kvPos := p.pos
		lineStart := kvPos
		for lineStart > 0 && text[lineStart-1] != '\n' {
			lineStart--
		}
		indent := text[lineStart:kvPos]

		keyPath, err := p.parseKeyPath('=')
		if err != nil {
			return nil, nil, err
		}
		p.skipInlineSpaces()
		if p.eof() || p.peek() != '=' {
			return nil, nil, errors.New("expected '='")
		}
		p.pos++
		p.skipInlineSpaces()

		fullPath := make([]string, 0, len(currentSection)+len(keyPath))
		fullPath = append(fullPath, currentSection...)
		fullPath = append(fullPath, keyPath...)

		if srvName, subPath, ok := matchTOMLMCPTable(fullPath); ok && len(subPath) == 0 && !p.eof() && p.peek() == '{' {
			sp := ensure(srvName)
			if err := scanTOMLInlineServerSpans(p, sp); err != nil {
				return nil, nil, err
			}
			p.skipInlineSpaces()
			if !p.eof() && p.peek() == '#' {
				p.skipLineComment()
			}
			continue
		}

		valStart := p.pos
		if _, err := p.parseValue(); err != nil {
			return nil, nil, err
		}
		valEnd := p.pos

		p.skipInlineSpaces()
		if !p.eof() && p.peek() == '#' {
			p.skipLineComment()
		}
		stmtBeforeEOL := p.pos
		lineEndWithNL := stmtBeforeEOL
		if strings.HasPrefix(text[lineEndWithNL:], "\r\n") {
			lineEndWithNL += 2
		} else if lineEndWithNL < len(text) && text[lineEndWithNL] == '\n' {
			lineEndWithNL++
		}

		if srvName, subPath, ok := matchTOMLMCPTable(fullPath); ok && len(subPath) == 1 {
			sp := ensure(srvName)
			keyPrefix := ""
			if len(keyPath) > 1 {
				var prefixParts []string
				for _, seg := range keyPath[:len(keyPath)-1] {
					prefixParts = append(prefixParts, formatTOMLKeySegment(seg))
				}
				keyPrefix = strings.Join(prefixParts, ".") + "."
			}
			fspan := &tomlFieldSpan{
				valStart:          valStart,
				valEnd:            valEnd,
				lineStart:         lineStart,
				stmtBeforeEOL:     stmtBeforeEOL,
				lineEndWithNL:     lineEndWithNL,
				indent:            indent,
				keyPrefix:         keyPrefix,
				inlineCommaBefore: -1,
				inlineCommaAfter:  -1,
			}
			switch subPath[0] {
			case "command":
				sp.cmdSpan = fspan
			case "args":
				sp.argsSpan = fspan
			}
		}
	}

	return spansMap, order, nil
}

func scanTOMLInlineServerSpans(p *tomlParser, sp *tomlServerSpans) error {
	if p.eof() || p.src[p.pos] != '{' {
		return errors.New("expected '{'")
	}
	p.pos++

	prevCommaPos := -1
	for {
		p.skipWhitespaceAndComments()
		if p.eof() {
			return errors.New("unterminated inline table")
		}
		if p.peek() == '}' {
			p.pos++
			return nil
		}

		entryStart := p.pos
		subKey, err := p.parseKeyPath('=')
		if err != nil {
			return err
		}
		p.skipInlineSpaces()
		if p.eof() || p.peek() != '=' {
			return errors.New("expected '=' in inline table")
		}
		p.pos++
		p.skipInlineSpaces()

		valStart := p.pos
		if _, err := p.parseValue(); err != nil {
			return err
		}
		valEnd := p.pos

		p.skipWhitespaceAndComments()
		if p.eof() {
			return errors.New("unterminated inline table")
		}

		commaAfter := -1
		if p.peek() == ',' {
			commaAfter = p.pos
			p.pos++
		}

		if len(subKey) == 1 {
			fspan := &tomlFieldSpan{
				valStart:          valStart,
				valEnd:            valEnd,
				inInlineTable:     true,
				inlineEntryStart:  entryStart,
				inlineEntryEnd:    valEnd,
				inlineCommaBefore: prevCommaPos,
				inlineCommaAfter:  commaAfter,
			}
			switch subKey[0] {
			case "command":
				sp.cmdSpan = fspan
			case "args":
				sp.argsSpan = fspan
			}
		}

		if commaAfter >= 0 {
			prevCommaPos = commaAfter
			continue
		}
		if p.peek() == '}' {
			p.pos++
			return nil
		}
		return fmt.Errorf("expected ',' or '}' in inline table at offset %d", p.pos)
	}
}

func formatTOMLKeySegment(seg string) string {
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return strconv.Quote(seg)
		}
	}
	if seg == "" {
		return `""`
	}
	return seg
}

func formatTOMLStringArray(elems []string) string {
	quoted := make([]string, len(elems))
	for i, e := range elems {
		quoted[i] = strconv.Quote(e)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

// --- Backup & Atomic File Operations ---

func canonicalBackupPathHash(filePath string) string {
	clean := filepath.Clean(filePath)
	if abs, err := filepath.Abs(clean); err == nil {
		clean = filepath.Clean(abs)
	}
	sum := sha256.Sum256([]byte(clean))
	return hex.EncodeToString(sum[:])[:8]
}

func writeConfigBackup(filePath, backupDir string, data []byte, perm os.FileMode) (string, error) {
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	var bakPath string
	if backupDir == "" {
		bakPath = fmt.Sprintf("%s.%s.wardcage.bak", filePath, ts)
	} else {
		pathHash := canonicalBackupPathHash(filePath)
		bakPath = filepath.Join(backupDir, fmt.Sprintf("%s.%s.%s.wardcage.bak", filepath.Base(filePath), pathHash, ts))
	}

	bakPerm := perm & 0o600
	if bakPerm == 0 {
		bakPerm = 0o600
	}
	if err := atomicWriteFile(bakPath, data, bakPerm); err != nil {
		return "", err
	}
	return bakPath, nil
}

func findLatestBackup(filePath, backupDir string) (string, error) {
	type candidate struct {
		path    string
		ts      string
		modTime int64
	}

	suffixes := []string{".wardcage.bak", ".mcp-guard.bak"}
	var candidates []candidate
	if backupDir == "" {
		prefix := filePath + "."
		for _, suffix := range suffixes {
			matches, err := filepath.Glob(filePath + ".*" + suffix)
			if err != nil {
				return "", fmt.Errorf("glob backup for %q: %w", filePath, err)
			}
			for _, m := range matches {
				info, serr := os.Stat(m)
				if serr != nil || info.IsDir() {
					continue
				}
				ts := strings.TrimSuffix(strings.TrimPrefix(m, prefix), suffix)
				candidates = append(candidates, candidate{
					path:    m,
					ts:      ts,
					modTime: info.ModTime().UnixNano(),
				})
			}
			legacyPath := filePath + suffix
			if info, serr := os.Stat(legacyPath); serr == nil && !info.IsDir() {
				candidates = append(candidates, candidate{
					path:    legacyPath,
					ts:      "",
					modTime: info.ModTime().UnixNano(),
				})
			}
		}
	} else {
		pathHash := canonicalBackupPathHash(filePath)
		base := filepath.Base(filePath)
		prefix := filepath.Join(backupDir, base+"."+pathHash+".")
		for _, suffix := range suffixes {
			pattern := filepath.Join(backupDir, fmt.Sprintf("%s.%s.*%s", base, pathHash, suffix))
			matches, err := filepath.Glob(pattern)
			if err != nil {
				return "", fmt.Errorf("glob backup for %q in %q: %w", filePath, backupDir, err)
			}
			for _, m := range matches {
				info, serr := os.Stat(m)
				if serr != nil || info.IsDir() {
					continue
				}
				ts := strings.TrimSuffix(strings.TrimPrefix(m, prefix), suffix)
				candidates = append(candidates, candidate{
					path:    m,
					ts:      ts,
					modTime: info.ModTime().UnixNano(),
				})
			}
		}
	}

	if len(candidates) == 0 {
		return "", fmt.Errorf("no backup found for %q", filePath)
	}

	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].ts != candidates[j].ts {
			return candidates[i].ts < candidates[j].ts
		}
		if candidates[i].modTime != candidates[j].modTime {
			return candidates[i].modTime < candidates[j].modTime
		}
		return candidates[i].path < candidates[j].path
	})

	return candidates[len(candidates)-1].path, nil
}

// AtomicWriteFile writes data to targetPath atomically with Windows MSIX sharing-violation retry.
func AtomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	return atomicWriteFile(targetPath, data, perm)
}

func isTransientWindowsWriteErr(err error) bool {
	if runtime.GOOS != "windows" || err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		// ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
		return errno == 5 || errno == 32 || errno == 33
	}
	return errors.Is(err, os.ErrPermission)
}

func atomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	parentDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return fmt.Errorf("create dir %q: %w", parentDir, err)
	}

	tmpFile, err := os.CreateTemp(parentDir, ".wardcage-cfg-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}

	backoffs := []time.Duration{20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}
	var renameErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		renameErr = os.Rename(tmpPath, targetPath)
		if renameErr == nil {
			committed = true
			return nil
		}
		if !isTransientWindowsWriteErr(renameErr) || attempt == len(backoffs) {
			break
		}
		time.Sleep(backoffs[attempt])
	}
	return fmt.Errorf("rename temp file to %q: %w", targetPath, renameErr)
}

// BuildUnifiedPreviewDiff renders a line-level unified preview diff between oldText and newText.
func BuildUnifiedPreviewDiff(filePath, oldText, newText string) string {
	return buildUnifiedPreviewDiff(filePath, oldText, newText)
}

// --- Unified-style preview diff ---

func buildUnifiedPreviewDiff(filePath, oldText, newText string) string {
	if oldText == newText {
		return ""
	}
	slashPath := filepath.ToSlash(filePath)
	oldLines := splitLinesKeepClean(oldText)
	newLines := splitLinesKeepClean(newText)

	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", slashPath, slashPath)

	// Guard against quadratic DP on unusually large files.
	if len(oldLines)*len(newLines) > 250000 {
		fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", len(oldLines), len(newLines))
		for _, l := range oldLines {
			fmt.Fprintf(&b, "-%s\n", l)
		}
		for _, l := range newLines {
			fmt.Fprintf(&b, "+%s\n", l)
		}
		return b.String()
	}

	m, n := len(oldLines), len(newLines)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	type diffOp struct {
		op   byte // ' ', '-', '+'
		line string
	}
	var ops []diffOp
	i, j := 0, 0
	for i < m && j < n {
		if oldLines[i] == newLines[j] {
			ops = append(ops, diffOp{' ', oldLines[i]})
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{'-', oldLines[i]})
			i++
		} else {
			ops = append(ops, diffOp{'+', newLines[j]})
			j++
		}
	}
	for i < m {
		ops = append(ops, diffOp{'-', oldLines[i]})
		i++
	}
	for j < n {
		ops = append(ops, diffOp{'+', newLines[j]})
		j++
	}

	fmt.Fprintf(&b, "@@ -1,%d +1,%d @@\n", m, n)
	for _, op := range ops {
		fmt.Fprintf(&b, "%c%s\n", op.op, op.line)
	}
	return b.String()
}

func splitLinesKeepClean(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}
