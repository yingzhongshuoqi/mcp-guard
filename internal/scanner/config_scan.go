package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ConfigScanOptions configures read-only scanning of local MCP client configurations.
type ConfigScanOptions struct {
	HomeDir string
	Paths   []string
}

// ConfigFinding describes a single security issue discovered in a client config file.
type ConfigFinding struct {
	FilePath    string `json:"file_path"`
	Format      string `json:"format"`
	ServerName  string `json:"server_name"`
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Excerpt     string `json:"excerpt,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// ConfigScanSummary aggregates scanned file and finding counts.
type ConfigScanSummary struct {
	FilesScanned  int `json:"files_scanned"`
	TotalFindings int `json:"total_findings"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
}

// ConfigScanReport is the full read-only audit result returned by ScanConfig.
type ConfigScanReport struct {
	ScannedFiles []string          `json:"scanned_files"`
	Findings     []ConfigFinding   `json:"findings"`
	RiskScore    int               `json:"risk_score"`
	RiskLevel    string            `json:"risk_level"`
	Summary      ConfigScanSummary `json:"summary"`
}

const (
	ConfigRulePlaintextSecret = "PLAINTEXT_SECRET"
	ConfigRuleBroadRootMount  = "BROAD_ROOT_MOUNT"
	ConfigRuleUnwrappedServer = "UNWRAPPED_SERVER"
)

var candidateConfigRelPaths = []string{
	filepath.Join(".config", "Claude", "claude_desktop_config.json"),
	filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json"),
	filepath.Join("AppData", "Roaming", "Claude", "claude_desktop_config.json"),
	filepath.Join(".claude", "claude_desktop_config.json"),
	".claude.json",
	filepath.Join(".claude", "settings.json"),
	".mcp.json",
	filepath.Join(".cursor", "mcp.json"),
	filepath.Join(".codex", "config.toml"),
	filepath.Join(".hermes", "config.toml"),
	filepath.Join(".hermes", "mcp.json"),
}

type parsedMCPServer struct {
	Name    string
	Command string
	Args    []string
	Env     map[string]string
	URL     string
	Headers map[string]string
}

var (
	reKnownSecretValue = regexp.MustCompile(
		`^(?:sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|ops_[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,})$`,
	)
	reEmbeddedSecretValue = regexp.MustCompile(
		`(?:sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|ops_[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,})`,
	)
	sensitiveKeyFragments = []string{
		"TOKEN",
		"SECRET",
		"PASSWORD",
		"PASSWD",
		"API_KEY",
		"APIKEY",
		"PRIVATE_KEY",
		"CREDENTIAL",
		"AUTH",
	}
)

// ScanConfig performs a strictly read-only security audit over local MCP client configurations.
// When opts.Paths is non-empty and opts.HomeDir is empty, it scans ONLY opts.Paths and never
// falls back to os.UserHomeDir().
func ScanConfig(opts ConfigScanOptions) (*ConfigScanReport, error) {
	report := &ConfigScanReport{
		ScannedFiles: make([]string, 0),
		Findings:     make([]ConfigFinding, 0),
		RiskScore:    0,
		RiskLevel:    "LOW",
	}

	var targets []string
	explicitSet := make(map[string]bool)
	seenTargets := make(map[string]bool)

	addTarget := func(p string, explicit bool) {
		clean := filepath.Clean(strings.TrimSpace(p))
		if clean == "" || clean == "." {
			return
		}
		if !seenTargets[clean] {
			seenTargets[clean] = true
			targets = append(targets, clean)
		}
		if explicit {
			explicitSet[clean] = true
		}
	}

	effectiveHome := strings.TrimSpace(opts.HomeDir)
	if len(opts.Paths) > 0 && effectiveHome == "" {
		// --paths isolation: scan ONLY opts.Paths without touching os.UserHomeDir().
		for _, p := range opts.Paths {
			addTarget(p, true)
		}
	} else {
		if effectiveHome == "" {
			h, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("config scan: resolve user home dir: %w", err)
			}
			effectiveHome = h
		}
		effectiveHome = filepath.Clean(effectiveHome)

		for _, p := range opts.Paths {
			addTarget(p, true)
		}
		for _, rel := range candidateConfigRelPaths {
			addTarget(filepath.Join(effectiveHome, rel), false)
		}
	}

	for _, path := range targets {
		data, err := os.ReadFile(path)
		if err != nil {
			if !explicitSet[path] && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("config scan: read %q: %w", path, err)
		}

		format := detectConfigFormat(path)
		var servers []parsedMCPServer
		switch format {
		case "toml":
			servers, err = parseTOMLMCPServers(data)
		default:
			format = "json"
			servers, err = parseJSONMCPServers(data)
		}
		if err != nil {
			return nil, fmt.Errorf("config scan: parse %q: %w", path, err)
		}

		report.ScannedFiles = append(report.ScannedFiles, path)
		findings := evaluateParsedServers(path, format, effectiveHome, servers)
		report.Findings = append(report.Findings, findings...)
	}

	report.Summary.FilesScanned = len(report.ScannedFiles)
	report.Summary.TotalFindings = len(report.Findings)

	score := 0
	for _, f := range report.Findings {
		switch f.Severity {
		case SeverityCritical:
			report.Summary.Critical++
			score += 50
		case SeverityHigh:
			report.Summary.High++
			score += 30
		case SeverityMedium:
			report.Summary.Medium++
			score += 20
		default:
			report.Summary.Low++
			score += 5
		}
	}
	if score > 100 {
		score = 100
	}
	report.RiskScore = score
	report.RiskLevel = computeRiskLevel(score, report.Summary)

	return report, nil
}

func computeRiskLevel(score int, sum ConfigScanSummary) string {
	switch {
	case score >= 75 || (sum.Critical > 0 && score >= 70):
		return "CRITICAL"
	case score >= 45 || sum.Critical > 0:
		return "HIGH"
	case score >= 20:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func detectConfigFormat(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".toml" {
		return "toml"
	}
	return "json"
}

// FormatReportTerminal renders a human-readable terminal report (never revealing full secrets).
func FormatReportTerminal(r *ConfigScanReport) string {
	if r == nil {
		return "MCP-Guard Config Scan: no report\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "MCP-Guard Read-Only Config Scan\n")
	fmt.Fprintf(&b, "Files scanned: %d | Findings: %d (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d)\n",
		r.Summary.FilesScanned, r.Summary.TotalFindings,
		r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low)
	fmt.Fprintf(&b, "Risk Score: %d/100 (%s)\n", r.RiskScore, r.RiskLevel)

	if len(r.ScannedFiles) > 0 {
		b.WriteString("\nScanned files:\n")
		for _, f := range r.ScannedFiles {
			fmt.Fprintf(&b, "  - %s\n", f)
		}
	}

	if len(r.Findings) == 0 {
		b.WriteString("\nNo security issues detected.\n")
		return b.String()
	}

	b.WriteString("\nFindings:\n")
	for i, f := range r.Findings {
		fmt.Fprintf(&b, "  [%d] [%s] %s (%s / server=%q)\n", i+1, f.Severity, f.RuleID, f.FilePath, f.ServerName)
		fmt.Fprintf(&b, "      Detail: %s\n", f.Description)
		if f.Excerpt != "" {
			fmt.Fprintf(&b, "      Excerpt: %s\n", f.Excerpt)
		}
		if f.Remediation != "" {
			fmt.Fprintf(&b, "      Remediation: %s\n", f.Remediation)
		}
	}
	return b.String()
}

// FormatReportJSON serializes the ConfigScanReport as formatted JSON without HTML escaping.
func FormatReportJSON(r *ConfigScanReport) ([]byte, error) {
	if r == nil {
		return nil, errors.New("config scan: nil report")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func evaluateParsedServers(filePath, format, homeDir string, servers []parsedMCPServer) []ConfigFinding {
	var findings []ConfigFinding

	for _, srv := range servers {
		// 1. Plaintext secrets in env, headers, and args.
		envKeys := make([]string, 0, len(srv.Env))
		for k := range srv.Env {
			envKeys = append(envKeys, k)
		}
		sort.Strings(envKeys)
		for _, k := range envKeys {
			v := srv.Env[k]
			if isPlaintextSecretEntry(k, v) {
				masked := maskSecret(v)
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext secret detected in env %q (masked: %s)", k, masked),
					Excerpt:     fmt.Sprintf("%s=%s", k, masked),
					Remediation: fmt.Sprintf("Remove plaintext %s from %s and inject via mcp-guard server injected_secrets: {\"%s\": \"env:%s\"}", k, filePath, k, k),
				})
			}
		}

		headerKeys := make([]string, 0, len(srv.Headers))
		for k := range srv.Headers {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		for _, k := range headerKeys {
			v := srv.Headers[k]
			if isPlaintextSecretEntry(k, v) {
				masked := maskSecret(v)
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext secret detected in header %q (masked: %s)", k, masked),
					Excerpt:     fmt.Sprintf("%s: %s", k, masked),
					Remediation: fmt.Sprintf("Remove plaintext credential in header %q and proxy through mcp-guard", k),
				})
			}
		}

		for idx, arg := range srv.Args {
			if match := findSecretInArg(arg); match != "" {
				masked := maskSecret(match)
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext secret detected in args[%d] (masked: %s)", idx, masked),
					Excerpt:     fmt.Sprintf("args[%d]=%s", idx, masked),
					Remediation: "Move secret out of CLI args into mcp-guard injected_secrets",
				})
			}

			// 2. Broad root mounts in args.
			if isBroadRootMount(arg, homeDir) {
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRuleBroadRootMount,
					Severity:    SeverityHigh,
					Description: fmt.Sprintf("Broad filesystem root/home mount %q exposed in args[%d]", arg, idx),
					Excerpt:     arg,
					Remediation: "Restrict directory argument to a specific project workspace directory and enforce allowed_workspace_roots in mcp-guard",
				})
			}
		}

		// 3. Unwrapped bare MCP server.
		if srv.Command != "" && !isWrappedWithMCPGuard(srv.Command, srv.Args) {
			cmdLine := formatWrapCommand(srv.Name, srv.Command, srv.Args)
			findings = append(findings, ConfigFinding{
				FilePath:    filePath,
				Format:      format,
				ServerName:  srv.Name,
				RuleID:      ConfigRuleUnwrappedServer,
				Severity:    SeverityMedium,
				Description: fmt.Sprintf("Server %q launches %q directly without mcp-guard zero-trust wrapper", srv.Name, srv.Command),
				Excerpt:     formatRawCommandExcerpt(srv.Command, srv.Args),
				Remediation: cmdLine,
			})
		} else if srv.Command == "" && srv.URL != "" && !isWrappedHTTPURL(srv.URL) {
			findings = append(findings, ConfigFinding{
				FilePath:    filePath,
				Format:      format,
				ServerName:  srv.Name,
				RuleID:      ConfigRuleUnwrappedServer,
				Severity:    SeverityMedium,
				Description: fmt.Sprintf("Remote MCP server %q connects directly to %q without mcp-guard proxy", srv.Name, srv.URL),
				Excerpt:     srv.URL,
				Remediation: fmt.Sprintf("Route via mcp-guard proxy: http://127.0.0.1:8787/mcp/%s", srv.Name),
			})
		}
	}

	return findings
}

func isWrappedWithMCPGuard(command string, args []string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	if base != "mcp-guard" && base != "mcp-guard.exe" {
		return false
	}
	for _, a := range args {
		if a == "wrap" {
			return true
		}
	}
	return false
}

func isWrappedHTTPURL(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	return (strings.HasPrefix(lower, "http://127.0.0.1:") || strings.HasPrefix(lower, "http://localhost:")) &&
		strings.Contains(lower, "/mcp/")
}

func formatWrapCommand(serverName, command string, args []string) string {
	parts := []string{"mcp-guard", "wrap", "--server-id", serverName, "--", quoteArgIfNeeded(maskArgIfSecret(command))}
	for _, a := range args {
		parts = append(parts, quoteArgIfNeeded(maskArgIfSecret(a)))
	}
	return strings.Join(parts, " ")
}

func formatRawCommandExcerpt(command string, args []string) string {
	parts := []string{quoteArgIfNeeded(maskArgIfSecret(command))}
	for _, a := range args {
		parts = append(parts, quoteArgIfNeeded(maskArgIfSecret(a)))
	}
	return strings.Join(parts, " ")
}

func maskArgIfSecret(a string) string {
	if match := findSecretInArg(a); match != "" {
		return strings.ReplaceAll(a, match, maskSecret(match))
	}
	return a
}

func quoteArgIfNeeded(s string) string {
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, " \t\n\r\"") {
		return strconv.Quote(s)
	}
	return s
}

func isPlaintextSecretEntry(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isSecretPlaceholder(trimmed) {
		return false
	}
	if reKnownSecretValue.MatchString(trimmed) || reEmbeddedSecretValue.MatchString(trimmed) {
		return true
	}
	upperKey := strings.ToUpper(strings.TrimSpace(key))
	for _, frag := range sensitiveKeyFragments {
		if strings.Contains(upperKey, frag) {
			return true
		}
	}
	return false
}

func findSecretInArg(arg string) string {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" || isSecretPlaceholder(trimmed) {
		return ""
	}
	if m := reEmbeddedSecretValue.FindString(trimmed); m != "" {
		return m
	}
	// Check --token=..., --api-key=...
	if eqIdx := strings.IndexByte(trimmed, '='); eqIdx > 0 {
		k := strings.ToUpper(trimmed[:eqIdx])
		v := strings.TrimSpace(trimmed[eqIdx+1:])
		if v != "" && !isSecretPlaceholder(v) {
			for _, frag := range sensitiveKeyFragments {
				if strings.Contains(k, frag) {
					return v
				}
			}
		}
	}
	return ""
}

func isSecretPlaceholder(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "" {
		return true
	}
	if strings.HasPrefix(lower, "env:") ||
		strings.HasPrefix(lower, "op://") ||
		strings.HasPrefix(lower, "${") ||
		(strings.HasPrefix(lower, "$") && !strings.ContainsAny(lower, " \t")) ||
		(strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">")) ||
		strings.Contains(lower, "redacted") ||
		strings.Contains(lower, "your_") ||
		strings.Contains(lower, "placeholder") {
		return true
	}
	return false
}

func maskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	n := len(s)
	switch {
	case n == 0:
		return "****"
	case n <= 3:
		return "****"
	case n <= 6:
		return s[:1] + "****"
	case n <= 10:
		return s[:2] + "****"
	default:
		return s[:4] + "****"
	}
}

func isBroadRootMount(arg, homeDir string) bool {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return false
	}
	switch trimmed {
	case "/", "/*", `\`, `\\`, "~", "~/", `~\`, "~/*", "$HOME", "${HOME}", "$HOME/", "${HOME}/", "%USERPROFILE%", "%HOME%":
		return true
	}
	// Windows drive root: C:\, C:/, C:
	if len(trimmed) >= 2 && len(trimmed) <= 3 &&
		((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) &&
		trimmed[1] == ':' {
		if len(trimmed) == 2 || trimmed[2] == '\\' || trimmed[2] == '/' {
			return true
		}
	}
	if homeDir != "" {
		cleanArg := strings.TrimRight(filepath.Clean(trimmed), `/\`)
		cleanHome := strings.TrimRight(filepath.Clean(homeDir), `/\`)
		if cleanHome != "" && strings.EqualFold(cleanArg, cleanHome) {
			return true
		}
	}
	return false
}

// --- JSON config parser ---

func parseJSONMCPServers(data []byte) ([]parsedMCPServer, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF")))
	if len(trimmed) == 0 {
		return nil, nil
	}

	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, err
	}
	if root == nil {
		return nil, nil
	}

	var servers []parsedMCPServer
	collectFromMap := func(m map[string]any, prefix string) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			obj, ok := m[name].(map[string]any)
			if !ok || obj == nil {
				continue
			}
			fullName := name
			if prefix != "" {
				fullName = prefix + ":" + name
			}
			srv := parsedMCPServer{
				Name:    fullName,
				Env:     make(map[string]string),
				Headers: make(map[string]string),
			}
			if cmd, ok := obj["command"].(string); ok {
				srv.Command = cmd
			}
			if u, ok := obj["url"].(string); ok {
				srv.URL = u
			}
			if rawArgs, ok := obj["args"].([]any); ok {
				for _, a := range rawArgs {
					if s, ok := a.(string); ok {
						srv.Args = append(srv.Args, s)
					} else if a != nil {
						srv.Args = append(srv.Args, fmt.Sprint(a))
					}
				}
			}
			if rawEnv, ok := obj["env"].(map[string]any); ok {
				for ek, ev := range rawEnv {
					if ev != nil {
						srv.Env[ek] = fmt.Sprint(ev)
					}
				}
			}
			if rawHdrs, ok := obj["headers"].(map[string]any); ok {
				for hk, hv := range rawHdrs {
					if hv != nil {
						srv.Headers[hk] = fmt.Sprint(hv)
					}
				}
			}
			servers = append(servers, srv)
		}
	}

	for _, key := range []string{"mcpServers", "mcp_servers", "mcp"} {
		if m, ok := root[key].(map[string]any); ok {
			collectFromMap(m, "")
		}
	}

	// Claude Code ~/.claude.json per-project mcpServers support.
	if projects, ok := root["projects"].(map[string]any); ok {
		projNames := make([]string, 0, len(projects))
		for k := range projects {
			projNames = append(projNames, k)
		}
		sort.Strings(projNames)
		for _, proj := range projNames {
			projObj, ok := projects[proj].(map[string]any)
			if !ok {
				continue
			}
			if m, ok := projObj["mcpServers"].(map[string]any); ok {
				collectFromMap(m, "")
			}
		}
	}

	return servers, nil
}

// --- Pure-Go stdlib-only TOML subset parser for Codex/Hermes configs ---

type tomlParser struct {
	src string
	pos int
}

func parseTOMLMCPServers(data []byte) ([]parsedMCPServer, error) {
	text := string(bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF")))
	p := &tomlParser{src: text}

	serversMap := make(map[string]*parsedMCPServer)
	var serverOrder []string
	ensureServer := func(name string) *parsedMCPServer {
		if s, ok := serversMap[name]; ok {
			return s
		}
		s := &parsedMCPServer{
			Name:    name,
			Env:     make(map[string]string),
			Headers: make(map[string]string),
		}
		serversMap[name] = s
		serverOrder = append(serverOrder, name)
		return s
	}

	var currentSection []string

	for {
		p.skipWhitespaceAndComments()
		if p.eof() {
			break
		}

		ch := p.peek()
		if ch == '[' {
			isArrayTable := false
			p.pos++
			if !p.eof() && p.peek() == '[' {
				isArrayTable = true
				p.pos++
			}
			path, err := p.parseKeyPath(']')
			if err != nil {
				return nil, fmt.Errorf("toml table header: %w", err)
			}
			if p.eof() || p.peek() != ']' {
				return nil, errors.New("toml: expected closing ']'")
			}
			p.pos++
			if isArrayTable {
				if p.eof() || p.peek() != ']' {
					return nil, errors.New("toml: expected closing ']]'")
				}
				p.pos++
			}
			p.skipInlineSpaces()
			if !p.eof() && p.peek() == '#' {
				p.skipLineComment()
			}
			if !p.eof() && p.peek() != '\n' && p.peek() != '\r' {
				return nil, fmt.Errorf("toml: unexpected trailing tokens after table header %v", path)
			}
			currentSection = path
			if srvName, subSection, ok := matchTOMLMCPTable(currentSection); ok && len(subSection) == 0 {
				ensureServer(srvName)
			}
			continue
		}

		// Key-value pair inside current section.
		keyPath, err := p.parseKeyPath('=')
		if err != nil {
			return nil, fmt.Errorf("toml key: %w", err)
		}
		p.skipInlineSpaces()
		if p.eof() || p.peek() != '=' {
			return nil, errors.New("toml: expected '=' after key")
		}
		p.pos++
		p.skipInlineSpaces()

		val, err := p.parseValue()
		if err != nil {
			return nil, fmt.Errorf("toml value for %v: %w", keyPath, err)
		}
		p.skipInlineSpaces()
		if !p.eof() && p.peek() == '#' {
			p.skipLineComment()
		}
		if !p.eof() && p.peek() != '\n' && p.peek() != '\r' {
			return nil, fmt.Errorf("toml: unexpected trailing token after value for %v", keyPath)
		}

		// Route key-value into mcp_servers / mcp server structs if applicable.
		fullPath := make([]string, 0, len(currentSection)+len(keyPath))
		fullPath = append(fullPath, currentSection...)
		fullPath = append(fullPath, keyPath...)

		if srvName, subPath, ok := matchTOMLMCPTable(fullPath); ok && len(subPath) > 0 {
			srv := ensureServer(srvName)
			applyTOMLServerField(srv, subPath, val)
		}
	}

	out := make([]parsedMCPServer, 0, len(serverOrder))
	for _, name := range serverOrder {
		out = append(out, *serversMap[name])
	}
	return out, nil
}

func matchTOMLMCPTable(path []string) (serverName string, rest []string, ok bool) {
	if len(path) < 2 {
		return "", nil, false
	}
	if path[0] != "mcp_servers" && path[0] != "mcp" {
		return "", nil, false
	}
	if len(path) == 2 {
		return path[1], nil, true
	}
	return path[1], path[2:], true
}

func applyTOMLServerField(srv *parsedMCPServer, subPath []string, val any) {
	if len(subPath) == 0 {
		return
	}
	switch subPath[0] {
	case "command":
		if len(subPath) == 1 {
			if s, ok := val.(string); ok {
				srv.Command = s
			}
		}
	case "url":
		if len(subPath) == 1 {
			if s, ok := val.(string); ok {
				srv.URL = s
			}
		}
	case "args":
		if len(subPath) == 1 {
			if arr, ok := val.([]any); ok {
				for _, elem := range arr {
					if elem != nil {
						srv.Args = append(srv.Args, fmt.Sprint(elem))
					}
				}
			}
		}
	case "env":
		if len(subPath) == 1 {
			if tbl, ok := val.(map[string]any); ok {
				for k, v := range tbl {
					if v != nil {
						srv.Env[k] = fmt.Sprint(v)
					}
				}
			}
		} else if len(subPath) >= 2 {
			k := strings.Join(subPath[1:], ".")
			if val != nil {
				srv.Env[k] = fmt.Sprint(val)
			}
		}
	case "headers":
		if len(subPath) == 1 {
			if tbl, ok := val.(map[string]any); ok {
				for k, v := range tbl {
					if v != nil {
						srv.Headers[k] = fmt.Sprint(v)
					}
				}
			}
		} else if len(subPath) >= 2 {
			k := strings.Join(subPath[1:], ".")
			if val != nil {
				srv.Headers[k] = fmt.Sprint(val)
			}
		}
	}
}

func (p *tomlParser) eof() bool {
	return p.pos >= len(p.src)
}

func (p *tomlParser) peek() byte {
	return p.src[p.pos]
}

func (p *tomlParser) skipInlineSpaces() {
	for !p.eof() {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' {
			p.pos++
			continue
		}
		break
	}
}

func (p *tomlParser) skipLineComment() {
	for !p.eof() && p.src[p.pos] != '\n' {
		p.pos++
	}
}

func (p *tomlParser) skipWhitespaceAndComments() {
	for !p.eof() {
		c := p.src[p.pos]
		switch c {
		case ' ', '\t', '\r', '\n':
			p.pos++
		case '#':
			p.skipLineComment()
		default:
			return
		}
	}
}

func (p *tomlParser) parseKeyPath(stopChar byte) ([]string, error) {
	var parts []string
	for {
		p.skipInlineSpaces()
		if p.eof() {
			return nil, errors.New("unexpected EOF in key")
		}
		var seg string
		var err error
		switch p.peek() {
		case '"':
			seg, err = p.parseBasicString()
		case '\'':
			seg, err = p.parseLiteralString()
		default:
			seg, err = p.parseBareKey()
		}
		if err != nil {
			return nil, err
		}
		parts = append(parts, seg)
		p.skipInlineSpaces()
		if !p.eof() && p.peek() == '.' {
			p.pos++
			continue
		}
		if !p.eof() && p.peek() == stopChar {
			break
		}
		return parts, nil
	}
	return parts, nil
}

func (p *tomlParser) parseBareKey() (string, error) {
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			p.pos++
			continue
		}
		break
	}
	if p.pos == start {
		return "", fmt.Errorf("expected bare key at offset %d", p.pos)
	}
	return p.src[start:p.pos], nil
}

func (p *tomlParser) parseValue() (any, error) {
	if p.eof() {
		return nil, errors.New("unexpected EOF waiting for value")
	}
	switch p.peek() {
	case '"':
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			return p.parseMultilineBasicString()
		}
		return p.parseBasicString()
	case '\'':
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			return p.parseMultilineLiteralString()
		}
		return p.parseLiteralString()
	case '[':
		return p.parseArray()
	case '{':
		return p.parseInlineTable()
	default:
		return p.parseBareValue()
	}
}

func (p *tomlParser) parseBasicString() (string, error) {
	if p.eof() || p.src[p.pos] != '"' {
		return "", errors.New("expected '\"'")
	}
	p.pos++
	var b strings.Builder
	for !p.eof() {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c == '\n' || c == '\r' {
			return "", errors.New("unterminated basic string")
		}
		if c == '\\' {
			p.pos++
			r, err := p.parseBasicEscape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			continue
		}
		r, w := utf8.DecodeRuneInString(p.src[p.pos:])
		b.WriteRune(r)
		p.pos += w
	}
	return "", errors.New("unterminated basic string")
}

func (p *tomlParser) parseMultilineBasicString() (string, error) {
	p.pos += 3
	// Trim immediate newline after opening """ per TOML spec.
	if strings.HasPrefix(p.src[p.pos:], "\r\n") {
		p.pos += 2
	} else if !p.eof() && p.src[p.pos] == '\n' {
		p.pos++
	}
	var b strings.Builder
	for !p.eof() {
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			p.pos += 3
			return b.String(), nil
		}
		if p.src[p.pos] == '\\' {
			p.pos++
			// Line-ending backslash trims whitespace.
			if !p.eof() && (p.src[p.pos] == '\n' || p.src[p.pos] == '\r' || p.src[p.pos] == ' ' || p.src[p.pos] == '\t') {
				for !p.eof() && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
					p.pos++
				}
				continue
			}
			r, err := p.parseBasicEscape()
			if err != nil {
				return "", err
			}
			b.WriteRune(r)
			continue
		}
		r, w := utf8.DecodeRuneInString(p.src[p.pos:])
		b.WriteRune(r)
		p.pos += w
	}
	return "", errors.New("unterminated multiline basic string")
}

func (p *tomlParser) parseBasicEscape() (rune, error) {
	if p.eof() {
		return 0, errors.New("unexpected EOF in escape sequence")
	}
	esc := p.src[p.pos]
	p.pos++
	switch esc {
	case 'b':
		return '\b', nil
	case 't':
		return '\t', nil
	case 'n':
		return '\n', nil
	case 'f':
		return '\f', nil
	case 'r':
		return '\r', nil
	case '"':
		return '"', nil
	case '\\':
		return '\\', nil
	case 'u':
		return p.parseHexEscape(4)
	case 'U':
		return p.parseHexEscape(8)
	default:
		return 0, fmt.Errorf("unknown escape \\%c", esc)
	}
}

func (p *tomlParser) parseHexEscape(n int) (rune, error) {
	if p.pos+n > len(p.src) {
		return 0, errors.New("truncated unicode escape")
	}
	hexStr := p.src[p.pos : p.pos+n]
	p.pos += n
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid unicode escape %q: %w", hexStr, err)
	}
	return rune(v), nil
}

func (p *tomlParser) parseLiteralString() (string, error) {
	if p.eof() || p.src[p.pos] != '\'' {
		return "", errors.New("expected '\\''")
	}
	p.pos++
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if c == '\'' {
			val := p.src[start:p.pos]
			p.pos++
			return val, nil
		}
		if c == '\n' || c == '\r' {
			return "", errors.New("unterminated literal string")
		}
		p.pos++
	}
	return "", errors.New("unterminated literal string")
}

func (p *tomlParser) parseMultilineLiteralString() (string, error) {
	p.pos += 3
	if strings.HasPrefix(p.src[p.pos:], "\r\n") {
		p.pos += 2
	} else if !p.eof() && p.src[p.pos] == '\n' {
		p.pos++
	}
	start := p.pos
	for !p.eof() {
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			val := p.src[start:p.pos]
			p.pos += 3
			return val, nil
		}
		p.pos++
	}
	return "", errors.New("unterminated multiline literal string")
}

func (p *tomlParser) parseArray() ([]any, error) {
	if p.eof() || p.src[p.pos] != '[' {
		return nil, errors.New("expected '['")
	}
	p.pos++
	var arr []any
	for {
		p.skipWhitespaceAndComments()
		if p.eof() {
			return nil, errors.New("unterminated array")
		}
		if p.peek() == ']' {
			p.pos++
			return arr, nil
		}
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
		p.skipWhitespaceAndComments()
		if p.eof() {
			return nil, errors.New("unterminated array")
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == ']' {
			p.pos++
			return arr, nil
		}
		return nil, fmt.Errorf("expected ',' or ']' in array at offset %d", p.pos)
	}
}

func (p *tomlParser) parseInlineTable() (map[string]any, error) {
	if p.eof() || p.src[p.pos] != '{' {
		return nil, errors.New("expected '{'")
	}
	p.pos++
	tbl := make(map[string]any)
	for {
		p.skipWhitespaceAndComments()
		if p.eof() {
			return nil, errors.New("unterminated inline table")
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		keyPath, err := p.parseKeyPath('=')
		if err != nil {
			return nil, err
		}
		p.skipInlineSpaces()
		if p.eof() || p.peek() != '=' {
			return nil, errors.New("expected '=' in inline table")
		}
		p.pos++
		p.skipInlineSpaces()
		val, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		setNestedMapValue(tbl, keyPath, val)
		p.skipWhitespaceAndComments()
		if p.eof() {
			return nil, errors.New("unterminated inline table")
		}
		if p.peek() == ',' {
			p.pos++
			continue
		}
		if p.peek() == '}' {
			p.pos++
			return tbl, nil
		}
		return nil, fmt.Errorf("expected ',' or '}' in inline table at offset %d", p.pos)
	}
}

func setNestedMapValue(m map[string]any, path []string, val any) {
	if len(path) == 0 {
		return
	}
	cur := m
	for i := 0; i < len(path)-1; i++ {
		next, ok := cur[path[i]].(map[string]any)
		if !ok {
			next = make(map[string]any)
			cur[path[i]] = next
		}
		cur = next
	}
	cur[path[len(path)-1]] = val
}

func (p *tomlParser) parseBareValue() (any, error) {
	start := p.pos
	for !p.eof() {
		r, w := utf8.DecodeRuneInString(p.src[p.pos:])
		if r == ',' || r == ']' || r == '}' || r == '#' || r == '\n' || r == '\r' || unicode.IsSpace(r) {
			break
		}
		p.pos += w
	}
	if p.pos == start {
		return nil, fmt.Errorf("empty bare value at offset %d", p.pos)
	}
	tok := p.src[start:p.pos]
	switch tok {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if i, err := strconv.ParseInt(strings.ReplaceAll(tok, "_", ""), 10, 64); err == nil {
		return i, nil
	}
	if f, err := strconv.ParseFloat(strings.ReplaceAll(tok, "_", ""), 64); err == nil {
		return f, nil
	}
	return tok, nil
}
