package oobe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

var (
	// ClaudeSettingsRelPath is the relative path under $HOME for Claude Code settings.
	ClaudeSettingsRelPath = filepath.Join(".claude", "settings.json")
	// CursorHooksRelPath is the relative path under $HOME for Cursor hooks.
	CursorHooksRelPath = filepath.Join(".cursor", "hooks.json")
)

const (
	claudeMCPMatcher = "mcp__.*"
)

// HookMergeOptions configures WardCage native hook generation for Claude Code and Cursor.
type HookMergeOptions struct {
	BinaryPath string
	ConfigPath string
	Profile    string
}

// HookPlanResult describes the planned lossless merge or removal for a single hook config file.
type HookPlanResult struct {
	Client           string `json:"client"`
	FilePath         string `json:"file_path"`
	Changed          bool   `json:"changed"`
	AlreadyProtected bool   `json:"already_protected"`
	Created          bool   `json:"created"`
	UpdatedBytes     []byte `json:"-"`
	UnifiedDiff      string `json:"unified_diff,omitempty"`
}

// HookStatus reports whether WardCage hooks are currently installed in Claude/Cursor configs.
type HookStatus struct {
	ClaudeHooked       bool   `json:"claude_hooked"`
	ClaudeSettingsPath string `json:"claude_settings_path,omitempty"`
	CursorHooked       bool   `json:"cursor_hooked"`
	CursorHooksPath    string `json:"cursor_hooks_path,omitempty"`
}

// InspectHookStatus checks ~/.claude/settings.json and ~/.cursor/hooks.json for active WardCage hooks.
func InspectHookStatus(homeDir string) HookStatus {
	var status HookStatus
	if strings.TrimSpace(homeDir) == "" {
		return status
	}
	cleanHome := filepath.Clean(homeDir)

	claudePath := filepath.Join(cleanHome, ClaudeSettingsRelPath)
	if data, err := os.ReadFile(claudePath); err == nil {
		status.ClaudeSettingsPath = claudePath
		status.ClaudeHooked = hasClaudeWardCageHooks(data)
	}

	cursorPath := filepath.Join(cleanHome, CursorHooksRelPath)
	if data, err := os.ReadFile(cursorPath); err == nil {
		status.CursorHooksPath = cursorPath
		status.CursorHooked = hasCursorWardCageHooks(data)
	}
	return status
}

func hasClaudeWardCageHooks(data []byte) bool {
	root, err := decodeJSONCObject(data)
	if err != nil || root == nil {
		return false
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return false
	}
	hasPre := claudeEventHasWardCage(hooksMap["PreToolUse"], "PreToolUse")
	hasPost := claudeEventHasWardCage(hooksMap["PostToolUse"], "PostToolUse")
	return hasPre && hasPost
}

func claudeEventHasWardCage(raw any, eventName string) bool {
	groups, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, g := range groups {
		gMap, ok := g.(map[string]any)
		if !ok {
			continue
		}
		innerHooks, ok := gMap["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range innerHooks {
			hMap, ok := h.(map[string]any)
			if !ok {
				continue
			}
			cmd, _ := hMap["command"].(string)
			if IsWardCageHookCommand(cmd, "claude-code", eventName) {
				return true
			}
		}
	}
	return false
}

func hasCursorWardCageHooks(data []byte) bool {
	root, err := decodeJSONCObject(data)
	if err != nil || root == nil {
		return false
	}
	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return false
	}
	hasBefore := cursorEventHasWardCage(hooksMap["beforeMCPExecution"], "beforeMCPExecution")
	hasAfter := cursorEventHasWardCage(hooksMap["afterMCPExecution"], "afterMCPExecution")
	return hasBefore && hasAfter
}

func cursorEventHasWardCage(raw any, eventName string) bool {
	entries, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, e := range entries {
		eMap, ok := e.(map[string]any)
		if !ok {
			continue
		}
		cmd, _ := eMap["command"].(string)
		if IsWardCageHookCommand(cmd, "cursor", eventName) {
			return true
		}
	}
	return false
}

// PlanClaudeHookMerge losslessly merges WardCage PreToolUse and PostToolUse hooks into
// Claude Code settings.json while preserving all existing user settings and hooks.
func PlanClaudeHookMerge(filePath string, origBytes []byte, fileExists bool, opts HookMergeOptions) (HookPlanResult, error) {
	res := HookPlanResult{
		Client:   "claude",
		FilePath: filePath,
		Created:  !fileExists,
	}

	root, err := parseOrInitHookObject(origBytes, fileExists)
	if err != nil {
		return res, fmt.Errorf("parse claude settings %q: %w", filePath, err)
	}

	hooksMap, err := ensureObjectChild(root, "hooks")
	if err != nil {
		return res, fmt.Errorf("claude settings %q hooks: %w", filePath, err)
	}

	binPath := ResolveHookBinaryPath(opts.BinaryPath)
	profile := normalizeHookProfile(opts.Profile)
	absCfg := resolveOptionalAbsConfig(opts.ConfigPath)

	preCmd := BuildHookCommand(binPath, "claude-code", "PreToolUse", profile, absCfg)
	postCmd := BuildHookCommand(binPath, "claude-code", "PostToolUse", profile, absCfg)

	preChanged, err := mergeClaudeEventHooks(hooksMap, "PreToolUse", preCmd)
	if err != nil {
		return res, fmt.Errorf("claude settings %q PreToolUse: %w", filePath, err)
	}
	postChanged, err := mergeClaudeEventHooks(hooksMap, "PostToolUse", postCmd)
	if err != nil {
		return res, fmt.Errorf("claude settings %q PostToolUse: %w", filePath, err)
	}

	if !fileExists || preChanged || postChanged {
		encoded, err := encodeHookJSON(root, origBytes)
		if err != nil {
			return res, fmt.Errorf("encode claude settings %q: %w", filePath, err)
		}
		if fileExists && bytes.Equal(origBytes, encoded) {
			res.AlreadyProtected = true
			res.UpdatedBytes = origBytes
			return res, nil
		}
		res.Changed = true
		res.UpdatedBytes = encoded
		if fileExists {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(encoded))
		} else {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, "", string(encoded))
		}
		return res, nil
	}

	res.AlreadyProtected = true
	res.UpdatedBytes = origBytes
	return res, nil
}

// PlanClaudeHookRemove losslessly removes only WardCage-managed hook entries from
// Claude Code settings.json while leaving all user hooks and unrelated keys untouched.
func PlanClaudeHookRemove(filePath string, origBytes []byte, fileExists bool) (HookPlanResult, error) {
	res := HookPlanResult{
		Client:   "claude",
		FilePath: filePath,
	}
	if !fileExists || len(bytes.TrimSpace(origBytes)) == 0 {
		return res, nil
	}

	root, err := decodeJSONCObject(origBytes)
	if err != nil {
		return res, fmt.Errorf("parse claude settings %q: %w", filePath, err)
	}
	if root == nil {
		return res, nil
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return res, nil
	}

	preChanged := removeClaudeEventHooks(hooksMap, "PreToolUse")
	postChanged := removeClaudeEventHooks(hooksMap, "PostToolUse")
	if !preChanged && !postChanged {
		return res, nil
	}

	if len(hooksMap) == 0 {
		delete(root, "hooks")
	}

	encoded, err := encodeHookJSON(root, origBytes)
	if err != nil {
		return res, fmt.Errorf("encode claude settings %q: %w", filePath, err)
	}
	res.Changed = !bytes.Equal(origBytes, encoded)
	res.UpdatedBytes = encoded
	if res.Changed {
		res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(encoded))
	}
	return res, nil
}

func mergeClaudeEventHooks(hooksMap map[string]any, eventName, desiredCmd string) (bool, error) {
	var groups []any
	if raw, exists := hooksMap[eventName]; exists && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return false, fmt.Errorf("expected array for hooks.%s", eventName)
		}
		groups = arr
	}

	changed := false
	foundPrimary := false
	outGroups := make([]any, 0, len(groups)+1)

	for _, rawGroup := range groups {
		groupMap, ok := rawGroup.(map[string]any)
		if !ok || groupMap == nil {
			outGroups = append(outGroups, rawGroup)
			continue
		}
		rawHooks, hasHooks := groupMap["hooks"]
		if !hasHooks {
			outGroups = append(outGroups, groupMap)
			continue
		}
		innerHooks, ok := rawHooks.([]any)
		if !ok {
			outGroups = append(outGroups, groupMap)
			continue
		}

		newInner := make([]any, 0, len(innerHooks))
		for _, rawHook := range innerHooks {
			hookMap, ok := rawHook.(map[string]any)
			if !ok || hookMap == nil {
				newInner = append(newInner, rawHook)
				continue
			}
			cmd, _ := hookMap["command"].(string)
			if IsWardCageHookCommand(cmd, "claude-code", eventName) {
				if !foundPrimary {
					foundPrimary = true
					if cmd != desiredCmd {
						hookMap["type"] = "command"
						hookMap["command"] = desiredCmd
						changed = true
					}
					if matcher, _ := groupMap["matcher"].(string); strings.TrimSpace(matcher) == "" {
						groupMap["matcher"] = claudeMCPMatcher
						changed = true
					}
					newInner = append(newInner, hookMap)
				} else {
					// Deduplicate duplicate WardCage hook entries.
					changed = true
				}
				continue
			}
			newInner = append(newInner, rawHook)
		}

		if len(newInner) == 0 && len(innerHooks) > 0 && onlyHasKeys(groupMap, "matcher", "hooks") {
			changed = true
			continue
		}
		groupMap["hooks"] = newInner
		outGroups = append(outGroups, groupMap)
	}

	if !foundPrimary {
		outGroups = append(outGroups, map[string]any{
			"matcher": claudeMCPMatcher,
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": desiredCmd,
				},
			},
		})
		changed = true
	}

	hooksMap[eventName] = outGroups
	return changed, nil
}

func removeClaudeEventHooks(hooksMap map[string]any, eventName string) bool {
	raw, exists := hooksMap[eventName]
	if !exists || raw == nil {
		return false
	}
	groups, ok := raw.([]any)
	if !ok {
		return false
	}

	changed := false
	outGroups := make([]any, 0, len(groups))
	for _, rawGroup := range groups {
		groupMap, ok := rawGroup.(map[string]any)
		if !ok || groupMap == nil {
			outGroups = append(outGroups, rawGroup)
			continue
		}
		innerHooks, ok := groupMap["hooks"].([]any)
		if !ok {
			outGroups = append(outGroups, rawGroup)
			continue
		}

		newInner := make([]any, 0, len(innerHooks))
		removedAny := false
		for _, rawHook := range innerHooks {
			hookMap, ok := rawHook.(map[string]any)
			if ok && hookMap != nil {
				if cmd, _ := hookMap["command"].(string); IsWardCageHookCommand(cmd, "claude-code", eventName) {
					removedAny = true
					changed = true
					continue
				}
			}
			newInner = append(newInner, rawHook)
		}

		if removedAny && len(newInner) == 0 && onlyHasKeys(groupMap, "matcher", "hooks") {
			continue
		}
		if removedAny {
			groupMap["hooks"] = newInner
		}
		outGroups = append(outGroups, groupMap)
	}

	if !changed {
		return false
	}
	if len(outGroups) == 0 {
		delete(hooksMap, eventName)
	} else {
		hooksMap[eventName] = outGroups
	}
	return true
}

// PlanCursorHookMerge losslessly merges WardCage beforeMCPExecution and afterMCPExecution
// hooks into Cursor ~/.cursor/hooks.json while preserving all existing user hooks and keys.
func PlanCursorHookMerge(filePath string, origBytes []byte, fileExists bool, opts HookMergeOptions) (HookPlanResult, error) {
	res := HookPlanResult{
		Client:   "cursor",
		FilePath: filePath,
		Created:  !fileExists,
	}

	root, err := parseOrInitHookObject(origBytes, fileExists)
	if err != nil {
		return res, fmt.Errorf("parse cursor hooks %q: %w", filePath, err)
	}

	versionChanged := false
	if _, hasVer := root["version"]; !hasVer {
		root["version"] = 1
		versionChanged = true
	}

	hooksMap, err := ensureObjectChild(root, "hooks")
	if err != nil {
		return res, fmt.Errorf("cursor hooks %q hooks: %w", filePath, err)
	}

	binPath := ResolveHookBinaryPath(opts.BinaryPath)
	profile := normalizeHookProfile(opts.Profile)
	absCfg := resolveOptionalAbsConfig(opts.ConfigPath)

	beforeCmd := BuildHookCommand(binPath, "cursor", "beforeMCPExecution", profile, absCfg)
	afterCmd := BuildHookCommand(binPath, "cursor", "afterMCPExecution", profile, absCfg)

	beforeChanged, err := mergeCursorEventHooks(hooksMap, "beforeMCPExecution", beforeCmd)
	if err != nil {
		return res, fmt.Errorf("cursor hooks %q beforeMCPExecution: %w", filePath, err)
	}
	afterChanged, err := mergeCursorEventHooks(hooksMap, "afterMCPExecution", afterCmd)
	if err != nil {
		return res, fmt.Errorf("cursor hooks %q afterMCPExecution: %w", filePath, err)
	}

	if !fileExists || versionChanged || beforeChanged || afterChanged {
		encoded, err := encodeHookJSON(root, origBytes)
		if err != nil {
			return res, fmt.Errorf("encode cursor hooks %q: %w", filePath, err)
		}
		if fileExists && bytes.Equal(origBytes, encoded) {
			res.AlreadyProtected = true
			res.UpdatedBytes = origBytes
			return res, nil
		}
		res.Changed = true
		res.UpdatedBytes = encoded
		if fileExists {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(encoded))
		} else {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, "", string(encoded))
		}
		return res, nil
	}

	res.AlreadyProtected = true
	res.UpdatedBytes = origBytes
	return res, nil
}

// PlanCursorHookRemove losslessly removes only WardCage-managed hook entries from
// Cursor hooks.json while preserving all user hooks and unrelated keys.
func PlanCursorHookRemove(filePath string, origBytes []byte, fileExists bool) (HookPlanResult, error) {
	res := HookPlanResult{
		Client:   "cursor",
		FilePath: filePath,
	}
	if !fileExists || len(bytes.TrimSpace(origBytes)) == 0 {
		return res, nil
	}

	root, err := decodeJSONCObject(origBytes)
	if err != nil {
		return res, fmt.Errorf("parse cursor hooks %q: %w", filePath, err)
	}
	if root == nil {
		return res, nil
	}

	hooksMap, ok := root["hooks"].(map[string]any)
	if !ok || hooksMap == nil {
		return res, nil
	}

	beforeChanged := removeCursorEventHooks(hooksMap, "beforeMCPExecution")
	afterChanged := removeCursorEventHooks(hooksMap, "afterMCPExecution")
	if !beforeChanged && !afterChanged {
		return res, nil
	}

	if len(hooksMap) == 0 {
		delete(root, "hooks")
	}

	encoded, err := encodeHookJSON(root, origBytes)
	if err != nil {
		return res, fmt.Errorf("encode cursor hooks %q: %w", filePath, err)
	}
	res.Changed = !bytes.Equal(origBytes, encoded)
	res.UpdatedBytes = encoded
	if res.Changed {
		res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(encoded))
	}
	return res, nil
}

func mergeCursorEventHooks(hooksMap map[string]any, eventName, desiredCmd string) (bool, error) {
	var entries []any
	if raw, exists := hooksMap[eventName]; exists && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			return false, fmt.Errorf("expected array for hooks.%s", eventName)
		}
		entries = arr
	}

	changed := false
	foundPrimary := false
	outEntries := make([]any, 0, len(entries)+1)

	for _, rawEntry := range entries {
		entryMap, ok := rawEntry.(map[string]any)
		if !ok || entryMap == nil {
			outEntries = append(outEntries, rawEntry)
			continue
		}
		cmd, _ := entryMap["command"].(string)
		if IsWardCageHookCommand(cmd, "cursor", eventName) {
			if !foundPrimary {
				foundPrimary = true
				if cmd != desiredCmd {
					entryMap["command"] = desiredCmd
					changed = true
				}
				outEntries = append(outEntries, entryMap)
			} else {
				changed = true
			}
			continue
		}
		outEntries = append(outEntries, rawEntry)
	}

	if !foundPrimary {
		outEntries = append(outEntries, map[string]any{
			"command": desiredCmd,
		})
		changed = true
	}

	hooksMap[eventName] = outEntries
	return changed, nil
}

func removeCursorEventHooks(hooksMap map[string]any, eventName string) bool {
	raw, exists := hooksMap[eventName]
	if !exists || raw == nil {
		return false
	}
	entries, ok := raw.([]any)
	if !ok {
		return false
	}

	changed := false
	outEntries := make([]any, 0, len(entries))
	for _, rawEntry := range entries {
		entryMap, ok := rawEntry.(map[string]any)
		if ok && entryMap != nil {
			if cmd, _ := entryMap["command"].(string); IsWardCageHookCommand(cmd, "cursor", eventName) {
				changed = true
				continue
			}
		}
		outEntries = append(outEntries, rawEntry)
	}

	if !changed {
		return false
	}
	if len(outEntries) == 0 {
		delete(hooksMap, eventName)
	} else {
		hooksMap[eventName] = outEntries
	}
	return true
}

// ResolveHookBinaryPath resolves an absolute wardcage executable path for native hook commands.
func ResolveHookBinaryPath(explicit string) string {
	trimmed := strings.TrimSpace(explicit)
	if trimmed != "" {
		if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
			return path.Clean(trimmed)
		}
		if filepath.IsAbs(trimmed) {
			return filepath.Clean(trimmed)
		}
		if abs, err := filepath.Abs(trimmed); err == nil {
			return filepath.Clean(abs)
		}
		return filepath.Clean(trimmed)
	}
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		lower := strings.ToLower(exe)
		if !strings.HasSuffix(lower, ".test") && !strings.HasSuffix(lower, ".test.exe") {
			if abs, aerr := filepath.Abs(exe); aerr == nil {
				return filepath.Clean(abs)
			}
			return filepath.Clean(exe)
		}
	}
	if runtime.GOOS == "windows" {
		if abs, err := filepath.Abs("wardcage.exe"); err == nil {
			return filepath.Clean(abs)
		}
	}
	return scanner.ResolveWrapBinaryPath("")
}

func resolveOptionalAbsConfig(cfgPath string) string {
	trimmed := strings.TrimSpace(cfgPath)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return path.Clean(trimmed)
	}
	return scanner.ResolveWrapConfigPath(trimmed)
}

func normalizeHookProfile(profile string) string {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "observe":
		return "observe"
	case "strict":
		return "strict"
	default:
		return "guarded"
	}
}

// BuildHookCommand constructs the deterministic hook CLI command line for Claude Code or Cursor.
func BuildHookCommand(binaryPath, targetClient, eventName, profile, absConfigPath string) string {
	parts := []string{
		quoteHookShellArg(binaryPath),
		"hook",
		targetClient,
		"--event",
		eventName,
		"--default-profile",
		normalizeHookProfile(profile),
	}
	if strings.TrimSpace(absConfigPath) != "" {
		parts = append(parts, "--config", quoteHookShellArg(absConfigPath))
	}
	return strings.Join(parts, " ")
}

func quoteHookShellArg(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t\n\r\"'&|<>()^%;$") {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

// IsWardCageHookCommand reports whether command invokes `wardcage hook <targetClient>`
// (or legacy `mcp-guard hook <targetClient>`), optionally matching eventName.
func IsWardCageHookCommand(command, targetClient, eventName string) bool {
	tokens := splitHookCommandTokens(command)
	if len(tokens) < 3 {
		return false
	}
	normalizedExe := strings.ReplaceAll(strings.TrimSpace(tokens[0]), `\`, "/")
	base := strings.ToLower(path.Base(normalizedExe))
	if base != "wardcage" && base != "wardcage.exe" && base != "mcp-guard" && base != "mcp-guard.exe" {
		return false
	}
	if tokens[1] != "hook" {
		return false
	}
	if targetClient != "" && !strings.EqualFold(tokens[2], targetClient) {
		return false
	}
	if eventName == "" {
		return true
	}
	for i := 3; i < len(tokens); i++ {
		if tokens[i] == "--event" && i+1 < len(tokens) {
			return tokens[i+1] == eventName
		}
		if strings.HasPrefix(tokens[i], "--event=") {
			return strings.TrimPrefix(tokens[i], "--event=") == eventName
		}
	}
	// If no --event flag was present, still match as a WardCage hook for targetClient.
	return true
}

func splitHookCommandTokens(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	inDouble := false
	inSingle := false
	hasToken := false

	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if inDouble {
			if c == '\\' && i+1 < len(cmd) && cmd[i+1] == '"' {
				cur.WriteByte('"')
				i++
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"':
			inDouble = true
			hasToken = true
		case '\'':
			inSingle = true
			hasToken = true
		case ' ', '\t', '\r', '\n':
			if hasToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				hasToken = false
			}
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	if hasToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func parseOrInitHookObject(origBytes []byte, fileExists bool) (map[string]any, error) {
	if !fileExists || len(bytes.TrimSpace(origBytes)) == 0 {
		return make(map[string]any), nil
	}
	root, err := decodeJSONCObject(origBytes)
	if err != nil {
		return nil, err
	}
	if root == nil {
		return make(map[string]any), nil
	}
	return root, nil
}

func ensureObjectChild(parent map[string]any, key string) (map[string]any, error) {
	raw, exists := parent[key]
	if !exists || raw == nil {
		child := make(map[string]any)
		parent[key] = child
		return child, nil
	}
	child, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object for %q", key)
	}
	return child, nil
}

func onlyHasKeys(m map[string]any, allowed ...string) bool {
	allowedSet := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		allowedSet[k] = true
	}
	for k := range m {
		if !allowedSet[k] {
			return false
		}
	}
	return true
}

func decodeJSONCObject(data []byte) (map[string]any, error) {
	cleaned := bytes.TrimSpace(stripJSONCCommentsAndCommas(data))
	if len(cleaned) == 0 {
		return nil, nil
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(cleaned))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if root == nil {
		return nil, errors.New("expected JSON object")
	}
	return root, nil
}

func encodeHookJSON(root map[string]any, origBytes []byte) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if bytes.Contains(origBytes, []byte("\r\n")) {
		out = bytes.ReplaceAll(out, []byte("\n"), []byte("\r\n"))
	}
	if bytes.HasPrefix(origBytes, []byte("\xEF\xBB\xBF")) {
		out = append([]byte("\xEF\xBB\xBF"), out...)
	}
	return out, nil
}

func stripJSONCCommentsAndCommas(data []byte) []byte {
	src := bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))

	var noComments bytes.Buffer
	noComments.Grow(len(src))
	inString := false
	escaped := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inString {
			noComments.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			noComments.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' {
					i++
				}
				if i < len(src) && src[i] == '\n' {
					noComments.WriteByte('\n')
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					if src[i] == '\n' {
						noComments.WriteByte('\n')
					}
					i++
				}
				i++
				continue
			}
		}
		noComments.WriteByte(c)
	}

	cleaned := noComments.Bytes()
	var out bytes.Buffer
	out.Grow(len(cleaned))
	inString = false
	escaped = false
	for i := 0; i < len(cleaned); i++ {
		c := cleaned[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(cleaned) && (cleaned[j] == ' ' || cleaned[j] == '\t' || cleaned[j] == '\r' || cleaned[j] == '\n') {
				j++
			}
			if j < len(cleaned) && (cleaned[j] == '}' || cleaned[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}
