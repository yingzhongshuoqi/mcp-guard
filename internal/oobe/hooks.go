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
	"sort"
	"strings"
	"unicode/utf8"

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
		if fileExists && len(bytes.TrimSpace(origBytes)) > 0 {
			if spanBytes, spanChanged, spanOK := tryPatchClaudeHooksSpan(origBytes, preCmd, postCmd); spanOK {
				if !spanChanged || bytes.Equal(origBytes, spanBytes) {
					res.AlreadyProtected = true
					res.UpdatedBytes = origBytes
					return res, nil
				}
				res.Changed = true
				res.UpdatedBytes = spanBytes
				res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(spanBytes))
				return res, nil
			}
		}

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

	if spanBytes, spanChanged, spanOK := tryRemoveClaudeHooksSpan(origBytes); spanOK {
		res.Changed = spanChanged && !bytes.Equal(origBytes, spanBytes)
		res.UpdatedBytes = spanBytes
		if res.Changed {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(spanBytes))
		}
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
		if fileExists && len(bytes.TrimSpace(origBytes)) > 0 {
			if spanBytes, spanChanged, spanOK := tryPatchCursorHooksSpan(origBytes, beforeCmd, afterCmd); spanOK {
				if !spanChanged || bytes.Equal(origBytes, spanBytes) {
					res.AlreadyProtected = true
					res.UpdatedBytes = origBytes
					return res, nil
				}
				res.Changed = true
				res.UpdatedBytes = spanBytes
				res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(spanBytes))
				return res, nil
			}
		}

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

	if spanBytes, spanChanged, spanOK := tryRemoveCursorHooksSpan(origBytes); spanOK {
		res.Changed = spanChanged && !bytes.Equal(origBytes, spanBytes)
		res.UpdatedBytes = spanBytes
		if res.Changed {
			res.UnifiedDiff = scanner.BuildUnifiedPreviewDiff(filePath, string(origBytes), string(spanBytes))
		}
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

// IsWardCageHookCommand reports whether command invokes `wardcage hook <targetClient>`,
// optionally matching eventName.
func IsWardCageHookCommand(command, targetClient, eventName string) bool {
	tokens := splitHookCommandTokens(command)
	if len(tokens) < 3 {
		return false
	}
	normalizedExe := strings.ReplaceAll(strings.TrimSpace(tokens[0]), `\`, "/")
	base := strings.ToLower(path.Base(normalizedExe))
	if base != "wardcage" && base != "wardcage.exe" {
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

// --- 自包含轻量 JSONC 词法 Span 修补器（不耦合 scanner 内部未导出结构）---

type hookJSONTextEdit struct {
	start       int
	end         int
	replacement string
}

type hookJSONPropSpan struct {
	key            string
	keyStart       int
	keyEnd         int
	valStart       int
	valEnd         int
	valKind        string // "string" | "array" | "object" | "other"
	hasCommaAfter  bool
	commaPos       int
	lineStart      int
	indent         string
	lineEndWithNL  int
	onlyPropOnLine bool
}

type hookJSONObjSpan struct {
	objStart      int
	objCloseBrace int
	props         []hookJSONPropSpan
}

type hookJSONElemSpan struct {
	valStart       int
	valEnd         int
	valKind        string
	hasCommaAfter  bool
	commaPos       int
	lineStart      int
	indent         string
	lineEndWithNL  int
	onlyElemOnLine bool
}

type hookJSONArrSpan struct {
	arrStart        int
	arrCloseBracket int
	elems           []hookJSONElemSpan
}

type hookJSONCScanner struct {
	src string
	pos int
}

func (s *hookJSONCScanner) eof() bool {
	return s.pos >= len(s.src)
}

func (s *hookJSONCScanner) peek() byte {
	return s.src[s.pos]
}

func (s *hookJSONCScanner) skipWSAndComments() error {
	for !s.eof() {
		c := s.src[s.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			s.pos++
			continue
		}
		if c == '/' && s.pos+1 < len(s.src) {
			next := s.src[s.pos+1]
			if next == '/' {
				s.pos += 2
				for !s.eof() && s.src[s.pos] != '\n' {
					s.pos++
				}
				continue
			}
			if next == '*' {
				s.pos += 2
				closed := false
				for s.pos+1 < len(s.src) {
					if s.src[s.pos] == '*' && s.src[s.pos+1] == '/' {
						s.pos += 2
						closed = true
						break
					}
					s.pos++
				}
				if !closed {
					return errors.New("unterminated block comment")
				}
				continue
			}
		}
		break
	}
	return nil
}

func (s *hookJSONCScanner) scanString() (start, end int, decoded string, err error) {
	if s.eof() || s.src[s.pos] != '"' {
		return 0, 0, "", fmt.Errorf("expected '\"' at %d", s.pos)
	}
	start = s.pos
	s.pos++
	escaped := false
	for !s.eof() {
		c := s.src[s.pos]
		if escaped {
			escaped = false
			s.pos++
			continue
		}
		if c == '\\' {
			escaped = true
			s.pos++
			continue
		}
		if c == '"' {
			s.pos++
			end = s.pos
			if err := json.Unmarshal([]byte(s.src[start:end]), &decoded); err != nil {
				return 0, 0, "", err
			}
			return start, end, decoded, nil
		}
		if c == '\n' || c == '\r' {
			return 0, 0, "", errors.New("unterminated string")
		}
		_, w := utf8.DecodeRuneInString(s.src[s.pos:])
		s.pos += w
	}
	return 0, 0, "", errors.New("unterminated string")
}

func (s *hookJSONCScanner) skipComposite(openCh, closeCh byte) error {
	if s.eof() || s.src[s.pos] != openCh {
		return fmt.Errorf("expected %q at %d", openCh, s.pos)
	}
	s.pos++
	depth := 1
	for !s.eof() {
		if err := s.skipWSAndComments(); err != nil {
			return err
		}
		if s.eof() {
			break
		}
		c := s.src[s.pos]
		switch c {
		case '"':
			if _, _, _, err := s.scanString(); err != nil {
				return err
			}
		case '{', '[':
			if c == openCh {
				depth++
			}
			s.pos++
		case '}', ']':
			if c == closeCh {
				depth--
				s.pos++
				if depth == 0 {
					return nil
				}
			} else {
				s.pos++
			}
		default:
			s.pos++
		}
	}
	return fmt.Errorf("unterminated %q", openCh)
}

func (s *hookJSONCScanner) skipValueSpan() (valStart, valEnd int, kind string, err error) {
	if err := s.skipWSAndComments(); err != nil {
		return 0, 0, "", err
	}
	if s.eof() {
		return 0, 0, "", errors.New("unexpected EOF")
	}
	valStart = s.pos
	switch s.peek() {
	case '"':
		_, end, _, err := s.scanString()
		return valStart, end, "string", err
	case '{':
		if err := s.skipComposite('{', '}'); err != nil {
			return 0, 0, "", err
		}
		return valStart, s.pos, "object", nil
	case '[':
		if err := s.skipComposite('[', ']'); err != nil {
			return 0, 0, "", err
		}
		return valStart, s.pos, "array", nil
	default:
		for !s.eof() {
			c := s.src[s.pos]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ',' || c == '}' || c == ']' || c == '/' {
				break
			}
			s.pos++
		}
		if s.pos == valStart {
			return 0, 0, "", fmt.Errorf("unexpected byte %q", s.src[s.pos])
		}
		return valStart, s.pos, "other", nil
	}
}

func scanHookJSONObjectAt(text string, startPos int) (hookJSONObjSpan, error) {
	s := &hookJSONCScanner{src: text, pos: startPos}
	if err := s.skipWSAndComments(); err != nil {
		return hookJSONObjSpan{}, err
	}
	if s.eof() || s.peek() != '{' {
		return hookJSONObjSpan{}, errors.New("expected '{'")
	}
	sp := hookJSONObjSpan{objStart: s.pos}
	s.pos++

	for {
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, errors.New("unterminated object")
		}
		if s.peek() == '}' {
			sp.objCloseBrace = s.pos
			s.pos++
			return sp, nil
		}

		keyStart, keyEnd, key, err := s.scanString()
		if err != nil {
			return sp, err
		}
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() || s.peek() != ':' {
			return sp, errors.New("expected ':'")
		}
		s.pos++

		valStart, valEnd, valKind, err := s.skipValueSpan()
		if err != nil {
			return sp, err
		}
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, errors.New("unterminated object")
		}

		hasCommaAfter := false
		commaPos := -1
		if s.peek() == ',' {
			hasCommaAfter = true
			commaPos = s.pos
			s.pos++
		}

		lineStart, indent, onlyIndentBefore := computeHookLineStartIndent(s.src, keyStart)
		endAnchor := valEnd
		if hasCommaAfter {
			endAnchor = commaPos + 1
		}
		lineEndWithNL, cleanAfter := computeHookLineEnd(s.src, endAnchor)

		sp.props = append(sp.props, hookJSONPropSpan{
			key:            key,
			keyStart:       keyStart,
			keyEnd:         keyEnd,
			valStart:       valStart,
			valEnd:         valEnd,
			valKind:        valKind,
			hasCommaAfter:  hasCommaAfter,
			commaPos:       commaPos,
			lineStart:      lineStart,
			indent:         indent,
			lineEndWithNL:  lineEndWithNL,
			onlyPropOnLine: onlyIndentBefore && cleanAfter,
		})

		if hasCommaAfter {
			continue
		}
		if s.peek() == '}' {
			sp.objCloseBrace = s.pos
			s.pos++
			return sp, nil
		}
		return sp, errors.New("expected ',' or '}'")
	}
}

func scanHookJSONArrayAt(text string, startPos int) (hookJSONArrSpan, error) {
	s := &hookJSONCScanner{src: text, pos: startPos}
	if err := s.skipWSAndComments(); err != nil {
		return hookJSONArrSpan{}, err
	}
	if s.eof() || s.peek() != '[' {
		return hookJSONArrSpan{}, errors.New("expected '['")
	}
	sp := hookJSONArrSpan{arrStart: s.pos}
	s.pos++

	for {
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, errors.New("unterminated array")
		}
		if s.peek() == ']' {
			sp.arrCloseBracket = s.pos
			s.pos++
			return sp, nil
		}

		valStart, valEnd, valKind, err := s.skipValueSpan()
		if err != nil {
			return sp, err
		}
		if err := s.skipWSAndComments(); err != nil {
			return sp, err
		}
		if s.eof() {
			return sp, errors.New("unterminated array")
		}

		hasCommaAfter := false
		commaPos := -1
		if s.peek() == ',' {
			hasCommaAfter = true
			commaPos = s.pos
			s.pos++
		}

		lineStart, indent, onlyIndentBefore := computeHookLineStartIndent(s.src, valStart)
		endAnchor := valEnd
		if hasCommaAfter {
			endAnchor = commaPos + 1
		}
		lineEndWithNL, cleanAfter := computeHookLineEnd(s.src, endAnchor)

		sp.elems = append(sp.elems, hookJSONElemSpan{
			valStart:       valStart,
			valEnd:         valEnd,
			valKind:        valKind,
			hasCommaAfter:  hasCommaAfter,
			commaPos:       commaPos,
			lineStart:      lineStart,
			indent:         indent,
			lineEndWithNL:  lineEndWithNL,
			onlyElemOnLine: onlyIndentBefore && cleanAfter,
		})

		if hasCommaAfter {
			continue
		}
		if s.peek() == ']' {
			sp.arrCloseBracket = s.pos
			s.pos++
			return sp, nil
		}
		return sp, errors.New("expected ',' or ']'")
	}
}

func computeHookLineStartIndent(src string, anchor int) (lineStart int, indent string, onlyIndentBefore bool) {
	lineStart = anchor
	onlyIndentBefore = true
	for lineStart > 0 && src[lineStart-1] != '\n' {
		lineStart--
		c := src[lineStart]
		if c != ' ' && c != '\t' {
			onlyIndentBefore = false
		}
	}
	if onlyIndentBefore {
		indent = src[lineStart:anchor]
	}
	return lineStart, indent, onlyIndentBefore
}

func computeHookLineEnd(src string, endAnchor int) (lineEndWithNL int, cleanAfter bool) {
	pos := endAnchor
	clean := true
	for pos < len(src) {
		c := src[pos]
		if c == ' ' || c == '\t' {
			pos++
			continue
		}
		if c == '/' && pos+1 < len(src) {
			if src[pos+1] == '/' {
				pos += 2
				for pos < len(src) && src[pos] != '\n' {
					pos++
				}
				break
			}
			if src[pos+1] == '*' {
				pos += 2
				foundNL := false
				for pos+1 < len(src) {
					if src[pos] == '\n' {
						foundNL = true
						break
					}
					if src[pos] == '*' && src[pos+1] == '/' {
						pos += 2
						break
					}
					pos++
				}
				if foundNL {
					clean = false
					break
				}
				continue
			}
		}
		if c == '\r' || c == '\n' {
			break
		}
		clean = false
		break
	}
	if !clean {
		for pos < len(src) && src[pos] != '\n' {
			pos++
		}
	}
	if pos < len(src) && src[pos] == '\r' {
		pos++
	}
	if pos < len(src) && src[pos] == '\n' {
		pos++
	}
	return pos, clean
}

func findHookProp(obj hookJSONObjSpan, key string) *hookJSONPropSpan {
	for i := range obj.props {
		if obj.props[i].key == key {
			return &obj.props[i]
		}
	}
	return nil
}

func detectHookIndentUnit(props []hookJSONPropSpan, parentIndent string) string {
	for _, p := range props {
		if p.indent != "" {
			if parentIndent != "" && strings.HasPrefix(p.indent, parentIndent) {
				unit := strings.TrimPrefix(p.indent, parentIndent)
				if unit != "" {
					return unit
				}
			}
			if parentIndent == "" {
				return p.indent
			}
		}
	}
	return "  "
}

func marshalHookJSONIndent(v any, prefix, indentUnit, eol string) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent(prefix, indentUnit)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	s := strings.TrimSuffix(buf.String(), "\n")
	if eol != "\n" {
		s = strings.ReplaceAll(s, "\n", eol)
	}
	return s, nil
}

func marshalHookJSONCompact(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func hookBeforeNL(text string, lineEndWithNL int) int {
	pos := lineEndWithNL
	if pos >= 2 && text[pos-2:pos] == "\r\n" {
		return pos - 2
	}
	if pos >= 1 && text[pos-1] == '\n' {
		return pos - 1
	}
	return pos
}

type hookPendingPropInsert struct {
	key       string
	rawVal    any
	formatted string
}

func buildHookInsertPropEdits(text string, obj hookJSONObjSpan, key string, rawVal any, formattedVal, childIndent, parentIndent, eol string) ([]hookJSONTextEdit, bool) {
	return buildHookInsertPropsEdits(text, obj, []hookPendingPropInsert{{
		key:       key,
		rawVal:    rawVal,
		formatted: formattedVal,
	}}, childIndent, parentIndent, eol)
}

func buildHookInsertPropsEdits(text string, obj hookJSONObjSpan, inserts []hookPendingPropInsert, childIndent, parentIndent, eol string) ([]hookJSONTextEdit, bool) {
	if len(inserts) == 0 {
		return nil, true
	}

	if len(obj.props) == 0 {
		var parts []string
		for _, ins := range inserts {
			kJSON, err := marshalHookJSONCompact(ins.key)
			if err != nil {
				return nil, false
			}
			parts = append(parts, childIndent+kJSON+": "+ins.formatted)
		}
		inner := text[obj.objStart+1 : obj.objCloseBrace]
		if !strings.Contains(inner, "\n") && strings.TrimSpace(inner) == "" {
			return []hookJSONTextEdit{{
				start:       obj.objStart + 1,
				end:         obj.objCloseBrace,
				replacement: eol + strings.Join(parts, ","+eol) + eol + parentIndent,
			}}, true
		}
		return []hookJSONTextEdit{{
			start:       obj.objCloseBrace,
			end:         obj.objCloseBrace,
			replacement: strings.Join(parts, ","+eol) + eol + parentIndent,
		}}, true
	}

	isSingleLine := !strings.Contains(text[obj.objStart:obj.objCloseBrace+1], "\n")
	last := obj.props[len(obj.props)-1]
	if isSingleLine {
		var parts []string
		for _, ins := range inserts {
			kJSON, err := marshalHookJSONCompact(ins.key)
			if err != nil {
				return nil, false
			}
			vCompact, err := marshalHookJSONCompact(ins.rawVal)
			if err != nil {
				return nil, false
			}
			parts = append(parts, kJSON+": "+vCompact)
		}
		joined := strings.Join(parts, ", ")
		if last.hasCommaAfter {
			return []hookJSONTextEdit{{
				start:       last.commaPos + 1,
				end:         last.commaPos + 1,
				replacement: " " + joined + ",",
			}}, true
		}
		return []hookJSONTextEdit{{
			start:       last.valEnd,
			end:         last.valEnd,
			replacement: ", " + joined,
		}}, true
	}

	indent := last.indent
	if indent == "" {
		indent = childIndent
	}
	var lineParts []string
	for _, ins := range inserts {
		kJSON, err := marshalHookJSONCompact(ins.key)
		if err != nil {
			return nil, false
		}
		lineParts = append(lineParts, eol+indent+kJSON+": "+ins.formatted)
	}
	joinedLines := strings.Join(lineParts, ",")

	// 若对象跨多行但闭合 '}' 与最后一个属性在同一行（例如 `"hooks": {\n  "Notification": [] }`），
	// last.lineEndWithNL 会越过 '}'；此时必须在 obj.objCloseBrace 之前原位插入。
	if last.lineEndWithNL > obj.objCloseBrace {
		if last.hasCommaAfter {
			if strings.TrimSpace(text[last.commaPos+1:obj.objCloseBrace]) == "" {
				return []hookJSONTextEdit{{
					start:       last.commaPos + 1,
					end:         obj.objCloseBrace,
					replacement: joinedLines + "," + eol + parentIndent,
				}}, true
			}
			return []hookJSONTextEdit{{
				start:       obj.objCloseBrace,
				end:         obj.objCloseBrace,
				replacement: joinedLines + "," + eol + parentIndent,
			}}, true
		}
		if strings.TrimSpace(text[last.valEnd:obj.objCloseBrace]) == "" {
			return []hookJSONTextEdit{{
				start:       last.valEnd,
				end:         obj.objCloseBrace,
				replacement: "," + joinedLines + eol + parentIndent,
			}}, true
		}
		return []hookJSONTextEdit{
			{start: last.valEnd, end: last.valEnd, replacement: ","},
			{start: obj.objCloseBrace, end: obj.objCloseBrace, replacement: joinedLines + eol + parentIndent},
		}, true
	}

	beforeNL := hookBeforeNL(text, last.lineEndWithNL)
	if last.hasCommaAfter {
		return []hookJSONTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: joinedLines + ",",
		}}, true
	}
	if last.valEnd == beforeNL {
		return []hookJSONTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: "," + joinedLines,
		}}, true
	}
	return []hookJSONTextEdit{
		{start: last.valEnd, end: last.valEnd, replacement: ","},
		{start: beforeNL, end: beforeNL, replacement: joinedLines},
	}, true
}

func buildHookInsertArrayElemEdits(text string, arr hookJSONArrSpan, rawElem any, formattedElem, elemIndent, parentIndent, eol string) ([]hookJSONTextEdit, bool) {
	if len(arr.elems) == 0 {
		inner := text[arr.arrStart+1 : arr.arrCloseBracket]
		if !strings.Contains(inner, "\n") && strings.TrimSpace(inner) == "" {
			return []hookJSONTextEdit{{
				start:       arr.arrStart + 1,
				end:         arr.arrCloseBracket,
				replacement: eol + elemIndent + formattedElem + eol + parentIndent,
			}}, true
		}
		return []hookJSONTextEdit{{
			start:       arr.arrCloseBracket,
			end:         arr.arrCloseBracket,
			replacement: elemIndent + formattedElem + eol + parentIndent,
		}}, true
	}

	isSingleLine := !strings.Contains(text[arr.arrStart:arr.arrCloseBracket+1], "\n")
	last := arr.elems[len(arr.elems)-1]
	if isSingleLine {
		compactElem, err := marshalHookJSONCompact(rawElem)
		if err != nil {
			return nil, false
		}
		if last.hasCommaAfter {
			return []hookJSONTextEdit{{
				start:       last.commaPos + 1,
				end:         last.commaPos + 1,
				replacement: " " + compactElem + ",",
			}}, true
		}
		return []hookJSONTextEdit{{
			start:       last.valEnd,
			end:         last.valEnd,
			replacement: ", " + compactElem,
		}}, true
	}

	indent := last.indent
	if indent == "" {
		indent = elemIndent
	}
	if last.lineEndWithNL > arr.arrCloseBracket {
		if last.hasCommaAfter {
			if strings.TrimSpace(text[last.commaPos+1:arr.arrCloseBracket]) == "" {
				return []hookJSONTextEdit{{
					start:       last.commaPos + 1,
					end:         arr.arrCloseBracket,
					replacement: eol + indent + formattedElem + "," + eol + parentIndent,
				}}, true
			}
			return []hookJSONTextEdit{{
				start:       arr.arrCloseBracket,
				end:         arr.arrCloseBracket,
				replacement: eol + indent + formattedElem + "," + eol + parentIndent,
			}}, true
		}
		if strings.TrimSpace(text[last.valEnd:arr.arrCloseBracket]) == "" {
			return []hookJSONTextEdit{{
				start:       last.valEnd,
				end:         arr.arrCloseBracket,
				replacement: "," + eol + indent + formattedElem + eol + parentIndent,
			}}, true
		}
		return []hookJSONTextEdit{
			{start: last.valEnd, end: last.valEnd, replacement: ","},
			{start: arr.arrCloseBracket, end: arr.arrCloseBracket, replacement: eol + indent + formattedElem + eol + parentIndent},
		}, true
	}

	beforeNL := hookBeforeNL(text, last.lineEndWithNL)
	if last.hasCommaAfter {
		return []hookJSONTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: eol + indent + formattedElem + ",",
		}}, true
	}
	if last.valEnd == beforeNL {
		return []hookJSONTextEdit{{
			start:       beforeNL,
			end:         beforeNL,
			replacement: "," + eol + indent + formattedElem,
		}}, true
	}
	return []hookJSONTextEdit{
		{start: last.valEnd, end: last.valEnd, replacement: ","},
		{start: beforeNL, end: beforeNL, replacement: eol + indent + formattedElem},
	}, true
}

func buildHookDeletePropsEdits(text string, obj hookJSONObjSpan, delIndices map[int]bool) ([]hookJSONTextEdit, bool) {
	if len(delIndices) == 0 {
		return nil, true
	}
	lastKept := -1
	for i := len(obj.props) - 1; i >= 0; i-- {
		if !delIndices[i] {
			lastKept = i
			break
		}
	}
	if lastKept < 0 {
		return nil, false // caller should delete parent key or clear whole object
	}

	var edits []hookJSONTextEdit
	skipTrailingAfterLastKept := false
	trailingDeletedAfterLastKept := lastKept < len(obj.props)-1
	lastOrig := obj.props[len(obj.props)-1]
	if trailingDeletedAfterLastKept && !lastOrig.hasCommaAfter && obj.props[lastKept].hasCommaAfter {
		firstDelAfter := obj.props[lastKept+1]
		if !firstDelAfter.onlyPropOnLine {
			// 单行或同行尾随多个连续删除属性：一次性删掉 lastKept 逗号至最后一个被删属性值末尾。
			edits = append(edits, hookJSONTextEdit{
				start:       obj.props[lastKept].commaPos,
				end:         lastOrig.valEnd,
				replacement: "",
			})
			skipTrailingAfterLastKept = true
		} else {
			edits = append(edits, hookJSONTextEdit{
				start:       obj.props[lastKept].commaPos,
				end:         obj.props[lastKept].commaPos + 1,
				replacement: "",
			})
		}
	}

	for i, p := range obj.props {
		if !delIndices[i] || (skipTrailingAfterLastKept && i > lastKept) {
			continue
		}
		if p.onlyPropOnLine {
			edits = append(edits, hookJSONTextEdit{
				start:       p.lineStart,
				end:         p.lineEndWithNL,
				replacement: "",
			})
			continue
		}
		if p.hasCommaAfter {
			delStart := p.keyStart
			for delStart > obj.objStart+1 && (text[delStart-1] == ' ' || text[delStart-1] == '\t') {
				delStart--
			}
			delEnd := p.commaPos + 1
			if delEnd < len(text) && text[delEnd] == ' ' {
				delEnd++
			}
			edits = append(edits, hookJSONTextEdit{
				start:       delStart,
				end:         delEnd,
				replacement: "",
			})
			continue
		}
		return nil, false
	}
	return edits, true
}

func buildHookDeleteArrayElemsEdits(text string, arr hookJSONArrSpan, delIndices map[int]bool) ([]hookJSONTextEdit, bool) {
	if len(delIndices) == 0 {
		return nil, true
	}
	lastKept := -1
	for i := len(arr.elems) - 1; i >= 0; i-- {
		if !delIndices[i] {
			lastKept = i
			break
		}
	}
	if lastKept < 0 {
		return nil, false
	}

	var edits []hookJSONTextEdit
	skipTrailingAfterLastKept := false
	trailingDeletedAfterLastKept := lastKept < len(arr.elems)-1
	lastOrig := arr.elems[len(arr.elems)-1]
	if trailingDeletedAfterLastKept && !lastOrig.hasCommaAfter && arr.elems[lastKept].hasCommaAfter {
		firstDelAfter := arr.elems[lastKept+1]
		if !firstDelAfter.onlyElemOnLine {
			edits = append(edits, hookJSONTextEdit{
				start:       arr.elems[lastKept].commaPos,
				end:         lastOrig.valEnd,
				replacement: "",
			})
			skipTrailingAfterLastKept = true
		} else {
			edits = append(edits, hookJSONTextEdit{
				start:       arr.elems[lastKept].commaPos,
				end:         arr.elems[lastKept].commaPos + 1,
				replacement: "",
			})
		}
	}

	for i, el := range arr.elems {
		if !delIndices[i] || (skipTrailingAfterLastKept && i > lastKept) {
			continue
		}
		if el.onlyElemOnLine {
			edits = append(edits, hookJSONTextEdit{
				start:       el.lineStart,
				end:         el.lineEndWithNL,
				replacement: "",
			})
			continue
		}
		if el.hasCommaAfter {
			delStart := el.valStart
			for delStart > arr.arrStart+1 && (text[delStart-1] == ' ' || text[delStart-1] == '\t') {
				delStart--
			}
			delEnd := el.commaPos + 1
			if delEnd < len(text) && text[delEnd] == ' ' {
				delEnd++
			}
			edits = append(edits, hookJSONTextEdit{
				start:       delStart,
				end:         delEnd,
				replacement: "",
			})
			continue
		}
		return nil, false
	}
	return edits, true
}

func applyHookTextEdits(origBytes []byte, edits []hookJSONTextEdit) ([]byte, bool) {
	if len(edits) == 0 {
		return origBytes, true
	}
	hasBOM := bytes.HasPrefix(origBytes, []byte("\xEF\xBB\xBF"))
	src := string(bytes.TrimPrefix(origBytes, []byte("\xEF\xBB\xBF")))

	sorted := append([]hookJSONTextEdit(nil), edits...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].start != sorted[j].start {
			return sorted[i].start > sorted[j].start
		}
		return sorted[i].end > sorted[j].end
	})

	prevStart := len(src) + 1
	for _, ed := range sorted {
		if ed.start < 0 || ed.end < ed.start || ed.end > len(src) || ed.end > prevStart {
			return nil, false
		}
		prevStart = ed.start
		src = src[:ed.start] + ed.replacement + src[ed.end:]
	}

	out := []byte(src)
	if hasBOM {
		out = append([]byte("\xEF\xBB\xBF"), out...)
	}
	return out, true
}

func hookEOL(src string) string {
	if strings.Contains(src, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

func tryPatchClaudeHooksSpan(origBytes []byte, preCmd, postCmd string) ([]byte, bool, bool) {
	text := string(bytes.TrimPrefix(origBytes, []byte("\xEF\xBB\xBF")))
	eol := hookEOL(text)

	rootObj, err := scanHookJSONObjectAt(text, 0)
	if err != nil {
		return nil, false, false
	}
	indentUnit := detectHookIndentUnit(rootObj.props, "")
	hooksProp := findHookProp(rootObj, "hooks")
	if hooksProp == nil {
		rawHooksObj := map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": claudeMCPMatcher,
					"hooks":   []any{map[string]any{"type": "command", "command": preCmd}},
				},
			},
			"PostToolUse": []any{
				map[string]any{
					"matcher": claudeMCPMatcher,
					"hooks":   []any{map[string]any{"type": "command", "command": postCmd}},
				},
			},
		}
		hooksVal, merr := marshalHookJSONIndent(rawHooksObj, indentUnit, indentUnit, eol)
		if merr != nil {
			return nil, false, false
		}
		edits, ok := buildHookInsertPropEdits(text, rootObj, "hooks", rawHooksObj, hooksVal, indentUnit, "", eol)
		if !ok {
			return nil, false, false
		}
		out, ok := applyHookTextEdits(origBytes, edits)
		if !ok || !hasClaudeWardCageHooks(out) {
			return nil, false, false
		}
		return out, true, true
	}

	if hooksProp.valKind != "object" {
		return nil, false, false
	}
	hooksObj, err := scanHookJSONObjectAt(text, hooksProp.valStart)
	if err != nil {
		return nil, false, false
	}
	hooksIndent := hooksProp.indent
	if hooksIndent == "" {
		hooksIndent = indentUnit
	}
	eventIndent := hooksIndent + detectHookIndentUnit(hooksObj.props, hooksIndent)
	var edits []hookJSONTextEdit

	events := []struct {
		name string
		cmd  string
	}{
		{"PreToolUse", preCmd},
		{"PostToolUse", postCmd},
	}

	var inserts []hookPendingPropInsert

	for _, ev := range events {
		evProp := findHookProp(hooksObj, ev.name)
		if evProp == nil {
			rawEvVal := []any{
				map[string]any{
					"matcher": claudeMCPMatcher,
					"hooks":   []any{map[string]any{"type": "command", "command": ev.cmd}},
				},
			}
			evVal, merr := marshalHookJSONIndent(rawEvVal, eventIndent, indentUnit, eol)
			if merr != nil {
				return nil, false, false
			}
			inserts = append(inserts, hookPendingPropInsert{key: ev.name, rawVal: rawEvVal, formatted: evVal})
			continue
		}
		if evProp.valKind != "array" {
			return nil, false, false
		}
		evArr, aerr := scanHookJSONArrayAt(text, evProp.valStart)
		if aerr != nil {
			return nil, false, false
		}
		evEdits, ok := buildClaudeEventMergeEdits(text, evArr, ev.name, ev.cmd, eventIndent, indentUnit, eol)
		if !ok {
			return nil, false, false
		}
		edits = append(edits, evEdits...)
	}

	if len(inserts) > 0 {
		insEdits, ok := buildHookInsertPropsEdits(text, hooksObj, inserts, eventIndent, hooksIndent, eol)
		if !ok {
			return nil, false, false
		}
		edits = append(edits, insEdits...)
	}

	if len(edits) == 0 {
		return origBytes, false, true
	}
	out, ok := applyHookTextEdits(origBytes, edits)
	if !ok || !hasClaudeWardCageHooks(out) {
		return nil, false, false
	}
	return out, true, true
}

func buildClaudeEventMergeEdits(text string, evArr hookJSONArrSpan, eventName, desiredCmd, parentIndent, indentUnit, eol string) ([]hookJSONTextEdit, bool) {
	var edits []hookJSONTextEdit
	foundPrimary := false
	delGroupIndices := make(map[int]bool)

	for i, elem := range evArr.elems {
		if elem.valKind != "object" {
			continue
		}
		groupObj, err := scanHookJSONObjectAt(text, elem.valStart)
		if err != nil {
			return nil, false
		}
		innerProp := findHookProp(groupObj, "hooks")
		if innerProp == nil || innerProp.valKind != "array" {
			continue
		}
		innerArr, aerr := scanHookJSONArrayAt(text, innerProp.valStart)
		if aerr != nil {
			return nil, false
		}

		delInnerIndices := make(map[int]bool)
		keptNonWardCage := 0
		for j, innerElem := range innerArr.elems {
			if innerElem.valKind != "object" {
				keptNonWardCage++
				continue
			}
			hookObj, herr := scanHookJSONObjectAt(text, innerElem.valStart)
			if herr != nil {
				return nil, false
			}
			cmdProp := findHookProp(hookObj, "command")
			if cmdProp == nil || cmdProp.valKind != "string" {
				keptNonWardCage++
				continue
			}
			var cmd string
			if uerr := json.Unmarshal(bytes.TrimSpace(stripJSONCCommentsAndCommas([]byte(text[cmdProp.valStart:cmdProp.valEnd]))), &cmd); uerr != nil {
				return nil, false
			}
			if IsWardCageHookCommand(cmd, "claude-code", eventName) {
				if !foundPrimary {
					foundPrimary = true
					if cmd != desiredCmd {
						cmdJSON, cerr := marshalHookJSONCompact(desiredCmd)
						if cerr != nil {
							return nil, false
						}
						edits = append(edits, hookJSONTextEdit{
							start:       cmdProp.valStart,
							end:         cmdProp.valEnd,
							replacement: cmdJSON,
						})
						if typeProp := findHookProp(hookObj, "type"); typeProp == nil {
							hookIndent := cmdProp.indent
							if hookIndent == "" {
								hookIndent = parentIndent + indentUnit + indentUnit + indentUnit
							}
							typeEdits, ok := buildHookInsertPropEdits(text, hookObj, "type", "command", `"command"`, hookIndent, "", eol)
							if !ok {
								return nil, false
							}
							edits = append(edits, typeEdits...)
						}
					}
					// 检查 matcher 是否为空
					matcherProp := findHookProp(groupObj, "matcher")
					if matcherProp == nil {
						groupChildIndent := innerProp.indent
						if groupChildIndent == "" {
							groupChildIndent = parentIndent + indentUnit + indentUnit
						}
						matcherJSON, _ := marshalHookJSONCompact(claudeMCPMatcher)
						matcherEdits, ok := buildHookInsertPropEdits(text, groupObj, "matcher", claudeMCPMatcher, matcherJSON, groupChildIndent, "", eol)
						if !ok {
							return nil, false
						}
						edits = append(edits, matcherEdits...)
					} else if matcherProp.valKind == "string" {
						var matcherVal string
						if json.Unmarshal(bytes.TrimSpace(stripJSONCCommentsAndCommas([]byte(text[matcherProp.valStart:matcherProp.valEnd]))), &matcherVal) == nil && strings.TrimSpace(matcherVal) == "" {
							matcherJSON, _ := marshalHookJSONCompact(claudeMCPMatcher)
							edits = append(edits, hookJSONTextEdit{start: matcherProp.valStart, end: matcherProp.valEnd, replacement: matcherJSON})
						}
					}
				} else {
					delInnerIndices[j] = true
				}
				continue
			}
			keptNonWardCage++
		}

		if len(delInnerIndices) > 0 {
			if keptNonWardCage == 0 && len(groupObj.props) <= 2 && onlyGroupSpanKeys(groupObj, "matcher", "hooks") {
				delGroupIndices[i] = true
			} else {
				innerDelEdits, ok := buildHookDeleteArrayElemsEdits(text, innerArr, delInnerIndices)
				if !ok {
					return nil, false
				}
				edits = append(edits, innerDelEdits...)
			}
		}
	}

	if len(delGroupIndices) > 0 {
		groupDelEdits, ok := buildHookDeleteArrayElemsEdits(text, evArr, delGroupIndices)
		if !ok {
			return nil, false
		}
		edits = append(edits, groupDelEdits...)
	}

	if !foundPrimary {
		elemIndent := parentIndent + indentUnit
		if len(evArr.elems) > 0 && evArr.elems[0].indent != "" {
			elemIndent = evArr.elems[0].indent
		}
		rawGroup := map[string]any{
			"matcher": claudeMCPMatcher,
			"hooks":   []any{map[string]any{"type": "command", "command": desiredCmd}},
		}
		groupVal, err := marshalHookJSONIndent(rawGroup, elemIndent, indentUnit, eol)
		if err != nil {
			return nil, false
		}
		insEdits, ok := buildHookInsertArrayElemEdits(text, evArr, rawGroup, groupVal, elemIndent, parentIndent, eol)
		if !ok {
			return nil, false
		}
		edits = append(edits, insEdits...)
	}

	return edits, true
}

func onlyGroupSpanKeys(obj hookJSONObjSpan, allowed ...string) bool {
	set := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		set[a] = true
	}
	for _, p := range obj.props {
		if !set[p.key] {
			return false
		}
	}
	return true
}

func tryRemoveClaudeHooksSpan(origBytes []byte) ([]byte, bool, bool) {
	text := string(bytes.TrimPrefix(origBytes, []byte("\xEF\xBB\xBF")))
	rootObj, err := scanHookJSONObjectAt(text, 0)
	if err != nil {
		return nil, false, false
	}
	hooksIdx := -1
	for i := range rootObj.props {
		if rootObj.props[i].key == "hooks" {
			hooksIdx = i
			break
		}
	}
	if hooksIdx < 0 || rootObj.props[hooksIdx].valKind != "object" {
		return origBytes, false, true
	}
	hooksObj, err := scanHookJSONObjectAt(text, rootObj.props[hooksIdx].valStart)
	if err != nil {
		return nil, false, false
	}

	var edits []hookJSONTextEdit
	delEventProps := make(map[int]bool)

	for i, evProp := range hooksObj.props {
		if evProp.key != "PreToolUse" && evProp.key != "PostToolUse" {
			continue
		}
		if evProp.valKind != "array" {
			continue
		}
		evArr, aerr := scanHookJSONArrayAt(text, evProp.valStart)
		if aerr != nil {
			return nil, false, false
		}

		delGroupIndices := make(map[int]bool)
		var evLocalEdits []hookJSONTextEdit
		for gIdx, elem := range evArr.elems {
			if elem.valKind != "object" {
				continue
			}
			groupObj, gerr := scanHookJSONObjectAt(text, elem.valStart)
			if gerr != nil {
				return nil, false, false
			}
			innerProp := findHookProp(groupObj, "hooks")
			if innerProp == nil || innerProp.valKind != "array" {
				continue
			}
			innerArr, ierr := scanHookJSONArrayAt(text, innerProp.valStart)
			if ierr != nil {
				return nil, false, false
			}
			delInner := make(map[int]bool)
			keptInner := 0
			for j, innerElem := range innerArr.elems {
				if innerElem.valKind != "object" {
					keptInner++
					continue
				}
				hookObj, herr := scanHookJSONObjectAt(text, innerElem.valStart)
				if herr != nil {
					return nil, false, false
				}
				cmdProp := findHookProp(hookObj, "command")
				if cmdProp != nil && cmdProp.valKind == "string" {
					var cmd string
					if json.Unmarshal(bytes.TrimSpace(stripJSONCCommentsAndCommas([]byte(text[cmdProp.valStart:cmdProp.valEnd]))), &cmd) == nil &&
						IsWardCageHookCommand(cmd, "claude-code", evProp.key) {
						delInner[j] = true
						continue
					}
				}
				keptInner++
			}
			if len(delInner) > 0 {
				if keptInner == 0 && onlyGroupSpanKeys(groupObj, "matcher", "hooks") {
					delGroupIndices[gIdx] = true
				} else {
					innerDelEdits, ok := buildHookDeleteArrayElemsEdits(text, innerArr, delInner)
					if !ok {
						return nil, false, false
					}
					evLocalEdits = append(evLocalEdits, innerDelEdits...)
				}
			}
		}

		if len(delGroupIndices) == len(evArr.elems) && len(evArr.elems) > 0 {
			delEventProps[i] = true
		} else {
			if len(delGroupIndices) > 0 {
				gDelEdits, ok := buildHookDeleteArrayElemsEdits(text, evArr, delGroupIndices)
				if !ok {
					return nil, false, false
				}
				edits = append(edits, gDelEdits...)
			}
			edits = append(edits, evLocalEdits...)
		}
	}

	if len(delEventProps) > 0 {
		if len(delEventProps) == len(hooksObj.props) {
			rootDelEdits, ok := buildHookDeletePropsEdits(text, rootObj, map[int]bool{hooksIdx: true})
			if !ok {
				return nil, false, false
			}
			edits = rootDelEdits
		} else {
			propDelEdits, ok := buildHookDeletePropsEdits(text, hooksObj, delEventProps)
			if !ok {
				return nil, false, false
			}
			edits = append(edits, propDelEdits...)
		}
	}

	if len(edits) == 0 {
		return origBytes, false, true
	}
	out, ok := applyHookTextEdits(origBytes, edits)
	if !ok {
		return nil, false, false
	}
	if _, derr := decodeJSONCObject(out); derr != nil {
		return nil, false, false
	}
	if hasClaudeWardCageHooks(out) {
		return nil, false, false
	}
	return out, true, true
}

func tryPatchCursorHooksSpan(origBytes []byte, beforeCmd, afterCmd string) ([]byte, bool, bool) {
	text := string(bytes.TrimPrefix(origBytes, []byte("\xEF\xBB\xBF")))
	eol := hookEOL(text)

	rootObj, err := scanHookJSONObjectAt(text, 0)
	if err != nil {
		return nil, false, false
	}
	indentUnit := detectHookIndentUnit(rootObj.props, "")
	var edits []hookJSONTextEdit

	needVersion := findHookProp(rootObj, "version") == nil
	hooksProp := findHookProp(rootObj, "hooks")

	if hooksProp == nil {
		rawHooksObj := map[string]any{
			"beforeMCPExecution": []any{map[string]any{"command": beforeCmd}},
			"afterMCPExecution":  []any{map[string]any{"command": afterCmd}},
		}
		hooksVal, merr := marshalHookJSONIndent(rawHooksObj, indentUnit, indentUnit, eol)
		if merr != nil {
			return nil, false, false
		}
		var rootInserts []hookPendingPropInsert
		if needVersion {
			rootInserts = append(rootInserts, hookPendingPropInsert{key: "version", rawVal: 1, formatted: "1"})
		}
		rootInserts = append(rootInserts, hookPendingPropInsert{key: "hooks", rawVal: rawHooksObj, formatted: hooksVal})
		insEdits, ok := buildHookInsertPropsEdits(text, rootObj, rootInserts, indentUnit, "", eol)
		if !ok {
			return nil, false, false
		}
		edits = append(edits, insEdits...)
		out, ok := applyHookTextEdits(origBytes, edits)
		if !ok || !hasCursorWardCageHooks(out) {
			return nil, false, false
		}
		return out, true, true
	}

	if needVersion {
		verEdits, ok := buildHookInsertPropEdits(text, rootObj, "version", 1, "1", indentUnit, "", eol)
		if !ok {
			return nil, false, false
		}
		edits = append(edits, verEdits...)
	}

	if hooksProp.valKind != "object" {
		return nil, false, false
	}
	hooksObj, err := scanHookJSONObjectAt(text, hooksProp.valStart)
	if err != nil {
		return nil, false, false
	}
	hooksIndent := hooksProp.indent
	if hooksIndent == "" {
		hooksIndent = indentUnit
	}
	eventIndent := hooksIndent + detectHookIndentUnit(hooksObj.props, hooksIndent)

	events := []struct {
		name string
		cmd  string
	}{
		{"beforeMCPExecution", beforeCmd},
		{"afterMCPExecution", afterCmd},
	}

	var inserts []hookPendingPropInsert

	for _, ev := range events {
		evProp := findHookProp(hooksObj, ev.name)
		if evProp == nil {
			rawEvVal := []any{map[string]any{"command": ev.cmd}}
			evVal, merr := marshalHookJSONIndent(rawEvVal, eventIndent, indentUnit, eol)
			if merr != nil {
				return nil, false, false
			}
			inserts = append(inserts, hookPendingPropInsert{key: ev.name, rawVal: rawEvVal, formatted: evVal})
			continue
		}
		if evProp.valKind != "array" {
			return nil, false, false
		}
		evArr, aerr := scanHookJSONArrayAt(text, evProp.valStart)
		if aerr != nil {
			return nil, false, false
		}
		foundPrimary := false
		delIndices := make(map[int]bool)
		for i, elem := range evArr.elems {
			if elem.valKind != "object" {
				continue
			}
			entryObj, oerr := scanHookJSONObjectAt(text, elem.valStart)
			if oerr != nil {
				return nil, false, false
			}
			cmdProp := findHookProp(entryObj, "command")
			if cmdProp == nil || cmdProp.valKind != "string" {
				continue
			}
			var cmd string
			if uerr := json.Unmarshal(bytes.TrimSpace(stripJSONCCommentsAndCommas([]byte(text[cmdProp.valStart:cmdProp.valEnd]))), &cmd); uerr != nil {
				return nil, false, false
			}
			if IsWardCageHookCommand(cmd, "cursor", ev.name) {
				if !foundPrimary {
					foundPrimary = true
					if cmd != ev.cmd {
						cmdJSON, cerr := marshalHookJSONCompact(ev.cmd)
						if cerr != nil {
							return nil, false, false
						}
						edits = append(edits, hookJSONTextEdit{
							start:       cmdProp.valStart,
							end:         cmdProp.valEnd,
							replacement: cmdJSON,
						})
					}
				} else {
					delIndices[i] = true
				}
			}
		}
		if len(delIndices) > 0 {
			delEdits, ok := buildHookDeleteArrayElemsEdits(text, evArr, delIndices)
			if !ok {
				return nil, false, false
			}
			edits = append(edits, delEdits...)
		}
		if !foundPrimary {
			elemIndent := eventIndent + indentUnit
			if len(evArr.elems) > 0 && evArr.elems[0].indent != "" {
				elemIndent = evArr.elems[0].indent
			}
			rawEntry := map[string]any{"command": ev.cmd}
			entryVal, merr := marshalHookJSONIndent(rawEntry, elemIndent, indentUnit, eol)
			if merr != nil {
				return nil, false, false
			}
			insEdits, ok := buildHookInsertArrayElemEdits(text, evArr, rawEntry, entryVal, elemIndent, eventIndent, eol)
			if !ok {
				return nil, false, false
			}
			edits = append(edits, insEdits...)
		}
	}

	if len(inserts) > 0 {
		insEdits, ok := buildHookInsertPropsEdits(text, hooksObj, inserts, eventIndent, hooksIndent, eol)
		if !ok {
			return nil, false, false
		}
		edits = append(edits, insEdits...)
	}

	if len(edits) == 0 {
		return origBytes, false, true
	}
	out, ok := applyHookTextEdits(origBytes, edits)
	if !ok || !hasCursorWardCageHooks(out) {
		return nil, false, false
	}
	return out, true, true
}

func tryRemoveCursorHooksSpan(origBytes []byte) ([]byte, bool, bool) {
	text := string(bytes.TrimPrefix(origBytes, []byte("\xEF\xBB\xBF")))
	rootObj, err := scanHookJSONObjectAt(text, 0)
	if err != nil {
		return nil, false, false
	}
	hooksIdx := -1
	for i := range rootObj.props {
		if rootObj.props[i].key == "hooks" {
			hooksIdx = i
			break
		}
	}
	if hooksIdx < 0 || rootObj.props[hooksIdx].valKind != "object" {
		return origBytes, false, true
	}
	hooksObj, err := scanHookJSONObjectAt(text, rootObj.props[hooksIdx].valStart)
	if err != nil {
		return nil, false, false
	}

	var edits []hookJSONTextEdit
	delEventProps := make(map[int]bool)

	for i, evProp := range hooksObj.props {
		if evProp.key != "beforeMCPExecution" && evProp.key != "afterMCPExecution" {
			continue
		}
		if evProp.valKind != "array" {
			continue
		}
		evArr, aerr := scanHookJSONArrayAt(text, evProp.valStart)
		if aerr != nil {
			return nil, false, false
		}
		delIndices := make(map[int]bool)
		for idx, elem := range evArr.elems {
			if elem.valKind != "object" {
				continue
			}
			entryObj, oerr := scanHookJSONObjectAt(text, elem.valStart)
			if oerr != nil {
				return nil, false, false
			}
			cmdProp := findHookProp(entryObj, "command")
			if cmdProp != nil && cmdProp.valKind == "string" {
				var cmd string
				if json.Unmarshal(bytes.TrimSpace(stripJSONCCommentsAndCommas([]byte(text[cmdProp.valStart:cmdProp.valEnd]))), &cmd) == nil &&
					IsWardCageHookCommand(cmd, "cursor", evProp.key) {
					delIndices[idx] = true
				}
			}
		}
		if len(delIndices) == len(evArr.elems) && len(evArr.elems) > 0 {
			delEventProps[i] = true
		} else if len(delIndices) > 0 {
			delEdits, ok := buildHookDeleteArrayElemsEdits(text, evArr, delIndices)
			if !ok {
				return nil, false, false
			}
			edits = append(edits, delEdits...)
		}
	}

	if len(delEventProps) > 0 {
		if len(delEventProps) == len(hooksObj.props) {
			rootDelEdits, ok := buildHookDeletePropsEdits(text, rootObj, map[int]bool{hooksIdx: true})
			if !ok {
				return nil, false, false
			}
			edits = rootDelEdits
		} else {
			propDelEdits, ok := buildHookDeletePropsEdits(text, hooksObj, delEventProps)
			if !ok {
				return nil, false, false
			}
			edits = append(edits, propDelEdits...)
		}
	}

	if len(edits) == 0 {
		return origBytes, false, true
	}
	out, ok := applyHookTextEdits(origBytes, edits)
	if !ok {
		return nil, false, false
	}
	if _, derr := decodeJSONCObject(out); derr != nil {
		return nil, false, false
	}
	if hasCursorWardCageHooks(out) {
		return nil, false, false
	}
	return out, true, true
}
