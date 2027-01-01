package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// ConfigScanOptions configures read-only scanning of local MCP client configurations.
type ConfigScanOptions struct {
	HomeDir      string
	LocalAppData string   // Optional override for Windows %LOCALAPPDATA%
	WorkspaceDir string   // Optional project workspace root (for project-local configs)
	Paths        []string // Explicit config files
}

// LethalTrifectaSummary describes cross-server composition risk across unwrapped servers.
type LethalTrifectaSummary struct {
	Detected                bool     `json:"detected"`
	PrivateDataServers      []string `json:"private_data_servers"`
	UntrustedContentServers []string `json:"untrusted_content_servers"`
	ExfilSinkServers        []string `json:"exfil_sink_servers"`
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
	ScannedFiles   []string               `json:"scanned_files"`
	Findings       []ConfigFinding        `json:"findings"`
	RiskScore      int                    `json:"risk_score"`
	RiskLevel      string                 `json:"risk_level"`
	Summary        ConfigScanSummary      `json:"summary"`
	LethalTrifecta *LethalTrifectaSummary `json:"lethal_trifecta,omitempty"`
}

const (
	ConfigRulePlaintextSecret = "PLAINTEXT_SECRET"
	ConfigRuleBroadRootMount  = "BROAD_ROOT_MOUNT"
	ConfigRuleUnwrappedServer = "UNWRAPPED_SERVER"
	ConfigRuleLethalTrifecta  = "LETHAL_TRIFECTA_RISK"
)

type clientConfigSpec struct {
	Client    string
	RelPath   string
	Workspace bool
}

var clientConfigSpecs = []clientConfigSpec{
	// Claude Desktop
	{Client: "claude", RelPath: filepath.Join(".config", "Claude", "claude_desktop_config.json")},
	{Client: "claude", RelPath: filepath.Join("Library", "Application Support", "Claude", "claude_desktop_config.json")},
	{Client: "claude", RelPath: filepath.Join("AppData", "Roaming", "Claude", "claude_desktop_config.json")},
	{Client: "claude", RelPath: filepath.Join(".claude", "claude_desktop_config.json")},
	// Claude Code
	{Client: "claude", RelPath: ".claude.json"},
	{Client: "claude", RelPath: filepath.Join(".claude", "settings.json")},
	{Client: "claude", RelPath: ".mcp.json", Workspace: true},
	// Cursor
	{Client: "cursor", RelPath: filepath.Join(".cursor", "mcp.json"), Workspace: true},
	// VS Code / GitHub Copilot
	{Client: "vscode", RelPath: filepath.Join(".copilot", "mcp-config.json")},
	{Client: "vscode", RelPath: filepath.Join(".vscode", "mcp.json"), Workspace: true},
	// Windsurf / Devin
	{Client: "windsurf", RelPath: filepath.Join(".config", "devin", "mcp_config.json")},
	{Client: "windsurf", RelPath: filepath.Join(".codeium", "windsurf", "mcp_config.json")},
	// OpenAI Codex CLI
	{Client: "codex", RelPath: filepath.Join(".codex", "config.toml"), Workspace: true},
	// OpenCode
	{Client: "opencode", RelPath: filepath.Join(".config", "opencode", "opencode.json")},
	{Client: "opencode", RelPath: filepath.Join(".config", "opencode", "opencode.jsonc")},
	{Client: "opencode", RelPath: "opencode.json", Workspace: true},
	{Client: "opencode", RelPath: "opencode.jsonc", Workspace: true},
	// Antigravity
	{Client: "antigravity", RelPath: filepath.Join(".gemini", "antigravity", "mcp_config.json")},
	// Hermes
	{Client: "hermes", RelPath: filepath.Join(".hermes", "config.toml")},
	{Client: "hermes", RelPath: filepath.Join(".hermes", "mcp.json")},
}

// DiscoveredConfigTarget describes a local MCP client config file path discovered for a client.
type DiscoveredConfigTarget struct {
	Client   string `json:"client"`
	FilePath string `json:"file_path"`
	Format   string `json:"format"`
	Exists   bool   `json:"exists"`
	IsMSIX   bool   `json:"is_msix,omitempty"`
}

// ParsedServerInfo describes an MCP server entry parsed from a local client config file.
type ParsedServerInfo struct {
	FilePath       string            `json:"file_path"`
	Format         string            `json:"format"`
	Client         string            `json:"client,omitempty"`
	Name           string            `json:"name"`
	Command        string            `json:"command,omitempty"`
	Args           []string          `json:"args,omitempty"`
	IsCommandArray bool              `json:"is_command_array,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	URL            string            `json:"url,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Wrapped        bool              `json:"wrapped"`
}

type parsedMCPServer struct {
	Name           string
	Command        string
	Args           []string
	IsCommandArray bool
	Env            map[string]string
	URL            string
	Headers        map[string]string
}

type scannedServerRecord struct {
	FilePath string
	Format   string
	Server   parsedMCPServer
}

var (
	knownSecretValueOnce sync.Once
	knownSecretValueVal  *regexp.Regexp

	embeddedSecretValueOnce sync.Once
	embeddedSecretValueVal  *regexp.Regexp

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

func getKnownSecretValueRe() *regexp.Regexp {
	knownSecretValueOnce.Do(func() {
		knownSecretValueVal = regexp.MustCompile(
			`^(?:sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|ops_[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,})$`,
		)
	})
	return knownSecretValueVal
}

func getEmbeddedSecretValueRe() *regexp.Regexp {
	embeddedSecretValueOnce.Do(func() {
		embeddedSecretValueVal = regexp.MustCompile(
			`(?:sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{12,}|AKIA[0-9A-Z]{16}|ops_[A-Za-z0-9_-]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{16,})`,
		)
	})
	return embeddedSecretValueVal
}

func hasConfigSecretCue(s string) bool {
	return strings.Contains(s, "sk-") ||
		(strings.Contains(s, "gh") && strings.ContainsRune(s, '_')) ||
		strings.Contains(s, "github_pat_") ||
		strings.Contains(s, "AKIA") ||
		strings.Contains(s, "ops_") ||
		strings.Contains(s, "xox") ||
		strings.Contains(s, "AIza")
}

// ScanConfig performs a strictly read-only security audit over local MCP client configurations.
// When opts.Paths is non-empty and opts.HomeDir/opts.WorkspaceDir are empty, it scans ONLY opts.Paths
// and never falls back to os.UserHomeDir() or host %APPDATA%/%LOCALAPPDATA%.
// When opts.WorkspaceDir is non-empty and opts.HomeDir is empty, it scans ONLY opts.Paths and
// project-local configs under opts.WorkspaceDir.
func ScanConfig(opts ConfigScanOptions) (*ConfigScanReport, error) {
	report := &ConfigScanReport{
		ScannedFiles: make([]string, 0),
		Findings:     make([]ConfigFinding, 0),
		RiskScore:    0,
		RiskLevel:    "LOW",
	}

	targets, explicitSet, effectiveHome, err := discoverConfigTargets(opts, "all")
	if err != nil {
		return nil, err
	}

	var allServers []scannedServerRecord
	for _, path := range targets {
		data, err := os.ReadFile(path)
		if err != nil {
			if !explicitSet[path] && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("config scan: read %q: %w", path, err)
		}

		format := detectConfigFormat(path)
		var (
			servers       []parsedMCPServer
			extraFindings []ConfigFinding
		)
		switch format {
		case "toml":
			servers, err = parseTOMLMCPServers(data)
		default:
			servers, extraFindings, err = parseJSONMCPServersWithFindings(path, format, data)
		}
		if err != nil {
			return nil, fmt.Errorf("config scan: parse %q: %w", path, err)
		}

		report.ScannedFiles = append(report.ScannedFiles, path)
		findings := evaluateParsedServers(path, format, effectiveHome, servers)
		report.Findings = append(report.Findings, findings...)
		report.Findings = append(report.Findings, extraFindings...)
		for _, srv := range servers {
			allServers = append(allServers, scannedServerRecord{
				FilePath: path,
				Format:   format,
				Server:   srv,
			})
		}
	}

	if trifecta, tfFinding := evaluateLethalTrifecta(allServers, effectiveHome); trifecta != nil {
		report.LethalTrifecta = trifecta
		if tfFinding != nil {
			report.Findings = append(report.Findings, *tfFinding)
		}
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

func discoverConfigTargets(opts ConfigScanOptions, clientFilter string) (targets []string, explicitSet map[string]bool, effectiveHome string, err error) {
	explicitSet = make(map[string]bool)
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

	normClient := strings.ToLower(strings.TrimSpace(clientFilter))
	if normClient == "" {
		normClient = "all"
	}
	matchesClient := func(c string) bool {
		return normClient == "all" || normClient == c
	}

	trimmedHome := strings.TrimSpace(opts.HomeDir)
	trimmedWorkspace := strings.TrimSpace(opts.WorkspaceDir)
	trimmedLocalAppData := strings.TrimSpace(opts.LocalAppData)

	if len(opts.Paths) > 0 && trimmedHome == "" && trimmedWorkspace == "" {
		for _, p := range opts.Paths {
			addTarget(p, true)
		}
		return targets, explicitSet, "", nil
	}

	if trimmedWorkspace != "" && trimmedHome == "" {
		for _, p := range opts.Paths {
			addTarget(p, true)
		}
		cleanWS := filepath.Clean(trimmedWorkspace)
		for _, spec := range clientConfigSpecs {
			if spec.Workspace && matchesClient(spec.Client) {
				addTarget(filepath.Join(cleanWS, spec.RelPath), false)
			}
		}
		return targets, explicitSet, "", nil
	}

	// Home mode (trimmedHome != "" OR both WorkspaceDir == "" and len(Paths) == 0).
	effectiveHome = trimmedHome
	if effectiveHome == "" {
		h, herr := os.UserHomeDir()
		if herr != nil {
			return nil, nil, "", fmt.Errorf("config scan: resolve user home dir: %w", herr)
		}
		effectiveHome = h
	}
	effectiveHome = filepath.Clean(effectiveHome)

	var localAppData string
	switch {
	case trimmedLocalAppData != "":
		localAppData = filepath.Clean(trimmedLocalAppData)
	case trimmedHome != "":
		localAppData = filepath.Join(effectiveHome, "AppData", "Local")
	default:
		if envLAD := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); envLAD != "" {
			localAppData = filepath.Clean(envLAD)
		} else {
			localAppData = filepath.Join(effectiveHome, "AppData", "Local")
		}
	}

	for _, p := range opts.Paths {
		addTarget(p, true)
	}
	for _, spec := range clientConfigSpecs {
		if matchesClient(spec.Client) {
			addTarget(filepath.Join(effectiveHome, spec.RelPath), false)
		}
	}
	if trimmedHome == "" && matchesClient("claude") {
		if envAppData := strings.TrimSpace(os.Getenv("APPDATA")); envAppData != "" {
			addTarget(filepath.Join(filepath.Clean(envAppData), "Claude", "claude_desktop_config.json"), false)
		}
	}
	if matchesClient("claude") && localAppData != "" {
		for _, m := range WindowsMSIXClaudeConfigPaths(localAppData) {
			addTarget(m, false)
		}
	}
	if trimmedWorkspace != "" {
		cleanWS := filepath.Clean(trimmedWorkspace)
		for _, spec := range clientConfigSpecs {
			if spec.Workspace && matchesClient(spec.Client) {
				addTarget(filepath.Join(cleanWS, spec.RelPath), false)
			}
		}
	}

	return targets, explicitSet, effectiveHome, nil
}

// WindowsMSIXClaudeConfigPaths discovers Windows MSIX-packaged Claude Desktop config paths
// under localAppData (e.g. Packages\Claude_*\LocalCache\Roaming\Claude\claude_desktop_config.json).
func WindowsMSIXClaudeConfigPaths(localAppData string) []string {
	trimmed := strings.TrimSpace(localAppData)
	if trimmed == "" {
		return nil
	}
	msixPattern := filepath.Join(filepath.Clean(trimmed), "Packages", "Claude_*", "LocalCache", "Roaming", "Claude", "claude_desktop_config.json")
	matches, err := filepath.Glob(msixPattern)
	if err != nil || len(matches) == 0 {
		return nil
	}
	sort.Strings(matches)
	return matches
}

// DiscoverClientConfigs returns existing local MCP client config files matching opts and clientFilter.
func DiscoverClientConfigs(opts ConfigScanOptions, clientFilter string) ([]DiscoveredConfigTarget, error) {
	targets, _, _, err := discoverConfigTargets(opts, clientFilter)
	if err != nil {
		return nil, err
	}
	out := make([]DiscoveredConfigTarget, 0, len(targets))
	for _, p := range targets {
		info, serr := os.Stat(p)
		if serr != nil || info.IsDir() {
			continue
		}
		out = append(out, DiscoveredConfigTarget{
			Client:   inferClientFromPath(p),
			FilePath: p,
			Format:   detectConfigFormat(p),
			Exists:   true,
			IsMSIX:   strings.Contains(filepath.ToSlash(p), "/Packages/Claude_") && strings.Contains(filepath.ToSlash(p), "/LocalCache/Roaming/Claude/"),
		})
	}
	return out, nil
}

func inferClientFromPath(filePath string) string {
	slashed := strings.ToLower(filepath.ToSlash(filepath.Clean(filePath)))
	switch {
	case strings.Contains(slashed, "/.gemini/antigravity/"):
		return "antigravity"
	case strings.Contains(slashed, "/.cursor/"):
		return "cursor"
	case strings.Contains(slashed, "/.vscode/"), strings.Contains(slashed, "/.copilot/"):
		return "vscode"
	case strings.Contains(slashed, "/.codeium/windsurf/"), strings.Contains(slashed, "/.config/devin/"):
		return "windsurf"
	case strings.Contains(slashed, "/.codex/"):
		return "codex"
	case strings.Contains(slashed, "/.config/opencode/"), strings.HasSuffix(slashed, "/opencode.json"), strings.HasSuffix(slashed, "/opencode.jsonc"):
		return "opencode"
	case strings.Contains(slashed, "/.hermes/"):
		return "hermes"
	case strings.Contains(slashed, "claude"), strings.HasSuffix(slashed, "/.mcp.json"):
		return "claude"
	default:
		return "unknown"
	}
}

// ParseClientConfigFile parses a single JSON, JSONC, or TOML MCP client config file into ParsedServerInfo entries.
func ParseClientConfigFile(filePath string) ([]ParsedServerInfo, []ConfigFinding, error) {
	clean := filepath.Clean(strings.TrimSpace(filePath))
	if clean == "" || clean == "." {
		return nil, nil, errors.New("config path cannot be empty")
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return nil, nil, err
	}
	format := detectConfigFormat(clean)
	var (
		servers       []parsedMCPServer
		extraFindings []ConfigFinding
	)
	switch format {
	case "toml":
		servers, err = parseTOMLMCPServers(data)
	default:
		servers, extraFindings, err = parseJSONMCPServersWithFindings(clean, format, data)
	}
	if err != nil {
		return nil, nil, err
	}
	client := inferClientFromPath(clean)
	out := make([]ParsedServerInfo, 0, len(servers))
	for _, s := range servers {
		wrapped := false
		if s.Command != "" {
			wrapped = isWrappedWithWardCage(s.Command, s.Args)
		} else if s.URL != "" {
			wrapped = isWrappedHTTPURL(s.URL)
		}
		out = append(out, ParsedServerInfo{
			FilePath:       clean,
			Format:         format,
			Client:         client,
			Name:           s.Name,
			Command:        s.Command,
			Args:           append([]string(nil), s.Args...),
			IsCommandArray: s.IsCommandArray,
			Env:            cloneStringMap(s.Env),
			URL:            s.URL,
			Headers:        cloneStringMap(s.Headers),
			Wrapped:        wrapped,
		})
	}
	return out, extraFindings, nil
}

// ScanClientServers discovers and parses all MCP server entries across local client configs.
func ScanClientServers(opts ConfigScanOptions, clientFilter string) ([]ParsedServerInfo, error) {
	targets, err := DiscoverClientConfigs(opts, clientFilter)
	if err != nil {
		return nil, err
	}
	var all []ParsedServerInfo
	for _, t := range targets {
		srvs, _, perr := ParseClientConfigFile(t.FilePath)
		if perr != nil {
			return nil, fmt.Errorf("parse %q: %w", t.FilePath, perr)
		}
		for i := range srvs {
			if srvs[i].Client == "" || srvs[i].Client == "unknown" {
				srvs[i].Client = t.Client
			}
		}
		all = append(all, srvs...)
	}
	return all, nil
}

func cloneStringMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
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

// DetectConfigFormat returns "toml", "jsonc", or "json" based on file extension.
func DetectConfigFormat(path string) string {
	return detectConfigFormat(path)
}

func detectConfigFormat(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".toml":
		return "toml"
	case ".jsonc":
		return "jsonc"
	default:
		return "json"
	}
}

// FormatSummary renders a concise <=5-line summary suitable for installers and `wardcage scan --summary`.
func (r *ConfigScanReport) FormatSummary() string {
	return FormatReportSummary(r)
}

// FormatReportSummary renders a concise <=5-line terminal summary of a ConfigScanReport.
func FormatReportSummary(r *ConfigScanReport) string {
	if r == nil {
		return "WardCage Config Scan: no report\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "WardCage Config Scan: %d files scanned | Risk: %d/100 (%s)\n",
		r.Summary.FilesScanned, r.RiskScore, r.RiskLevel)
	fmt.Fprintf(&b, "Findings: %d (CRITICAL=%d, HIGH=%d, MEDIUM=%d, LOW=%d)\n",
		r.Summary.TotalFindings, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low)
	if r.LethalTrifecta != nil && r.LethalTrifecta.Detected {
		fmt.Fprintf(&b, "Lethal Trifecta: DETECTED (private=[%s], untrusted=[%s], exfil=[%s])\n",
			strings.Join(r.LethalTrifecta.PrivateDataServers, ","),
			strings.Join(r.LethalTrifecta.UntrustedContentServers, ","),
			strings.Join(r.LethalTrifecta.ExfilSinkServers, ","))
	}
	if r.Summary.TotalFindings > 0 {
		b.WriteString("Next: run `wardcage setup` to protect detected MCP servers safely.\n")
	} else {
		b.WriteString("Status: no issues detected across scanned MCP client configurations.\n")
	}
	return b.String()
}

// FormatReportTerminal renders a human-readable terminal report (never revealing full secrets).
func FormatReportTerminal(r *ConfigScanReport) string {
	if r == nil {
		return "WardCage Config Scan: no report\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "WardCage Read-Only Config Scan\n")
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
					Remediation: fmt.Sprintf("Remove plaintext %s from %s and inject via wardcage server injected_secrets: {\"%s\": \"env:%s\"}", k, filePath, k, k),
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
					Remediation: fmt.Sprintf("Remove plaintext credential in header %q and proxy through wardcage", k),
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
					Remediation: "Move secret out of CLI args into wardcage injected_secrets",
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
					Remediation: "Restrict directory argument to a specific project workspace directory and enforce allowed_workspace_roots in wardcage",
				})
			}
		}

		if srv.URL != "" {
			findings = append(findings, collectURLSecretFindings(filePath, format, srv)...)
		}

		// 3. Unwrapped bare MCP server.
		if srv.Command != "" && !isWrappedWithWardCage(srv.Command, srv.Args) {
			cmdLine := formatWrapCommand(srv.Name, srv.Command, srv.Args)
			findings = append(findings, ConfigFinding{
				FilePath:    filePath,
				Format:      format,
				ServerName:  srv.Name,
				RuleID:      ConfigRuleUnwrappedServer,
				Severity:    SeverityMedium,
				Description: fmt.Sprintf("Server %q launches %q directly without wardcage zero-trust wrapper", srv.Name, srv.Command),
				Excerpt:     formatRawCommandExcerpt(srv.Command, srv.Args),
				Remediation: cmdLine,
			})
		} else if srv.Command == "" && srv.URL != "" && !isWrappedHTTPURL(srv.URL) {
			safeURL := redactURLSecrets(srv.URL)
			findings = append(findings, ConfigFinding{
				FilePath:    filePath,
				Format:      format,
				ServerName:  srv.Name,
				RuleID:      ConfigRuleUnwrappedServer,
				Severity:    SeverityMedium,
				Description: fmt.Sprintf("Remote MCP server %q connects directly to %q without wardcage proxy", srv.Name, safeURL),
				Excerpt:     safeURL,
				Remediation: fmt.Sprintf("Route via wardcage proxy: http://127.0.0.1:8787/mcp/%s", srv.Name),
			})
		}
	}

	return findings
}

func isSensitiveURLQueryParam(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	switch lower {
	case "token", "access_token", "auth_token", "api_key", "apikey", "api-key",
		"secret", "secret_key", "client_secret", "password", "passwd", "pass",
		"key", "auth", "credential", "credentials", "bearer", "jwt", "pat", "sig":
		return true
	}
	for _, sfx := range []string{"_token", "-token", "_key", "-key", "_secret", "-secret", "_password", "-password", "_auth", "-auth"} {
		if strings.HasSuffix(lower, sfx) {
			return true
		}
	}
	return false
}

func isStaticVersionOrFlagValue(lower string) bool {
	if lower == "0" || lower == "1" {
		return true
	}
	if strings.HasPrefix(lower, "v") && len(lower) >= 2 && lower[1] >= '0' && lower[1] <= '9' {
		for i := 2; i < len(lower); i++ {
			c := lower[i]
			if !((c >= '0' && c <= '9') || c == '.') {
				return false
			}
		}
		return true
	}
	return false
}

func isBenignURLQuerySecretValue(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "" || isSecretPlaceholder(lower) || benignConfigValues[lower] {
		return true
	}
	return isStaticVersionOrFlagValue(lower)
}

func collectURLSecretFindings(filePath, format string, srv parsedMCPServer) []ConfigFinding {
	trimmed := strings.TrimSpace(srv.URL)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return nil
	}

	var findings []ConfigFinding
	if u.User != nil {
		user := u.User.Username()
		if pass, hasPass := u.User.Password(); hasPass {
			if strings.TrimSpace(pass) != "" && !isSecretPlaceholder(pass) {
				masked := maskSecret(pass)
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext credential detected in server %q URL userinfo (masked: %s)", srv.Name, masked),
					Excerpt:     fmt.Sprintf("url_userinfo=%s:%s@%s", user, masked, u.Host),
					Remediation: fmt.Sprintf("Remove embedded password from server %q URL and inject via wardcage headers/env", srv.Name),
				})
			}
		} else if strings.TrimSpace(user) != "" && !isSecretPlaceholder(user) {
			if hasConfigSecretCue(user) && (getKnownSecretValueRe().MatchString(user) || getEmbeddedSecretValueRe().MatchString(user)) {
				masked := maskSecret(user)
				findings = append(findings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  srv.Name,
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext credential detected in server %q URL userinfo (masked: %s)", srv.Name, masked),
					Excerpt:     fmt.Sprintf("url_userinfo=%s@%s", masked, u.Host),
					Remediation: fmt.Sprintf("Remove embedded credential from server %q URL and inject via wardcage headers/env", srv.Name),
				})
			}
		}
	}

	q := u.Query()
	if len(q) > 0 {
		qKeys := make([]string, 0, len(q))
		for k := range q {
			qKeys = append(qKeys, k)
		}
		sort.Strings(qKeys)
		for _, qk := range qKeys {
			sensitiveKey := isSensitiveURLQueryParam(qk)
			for _, qv := range q[qk] {
				tv := strings.TrimSpace(qv)
				if tv == "" || isSecretPlaceholder(tv) {
					continue
				}
				matched := false
				if sensitiveKey {
					matched = !isBenignURLQuerySecretValue(tv)
				} else if hasConfigSecretCue(tv) && (getKnownSecretValueRe().MatchString(tv) || getEmbeddedSecretValueRe().MatchString(tv)) {
					matched = true
				}
				if matched {
					masked := maskSecret(tv)
					findings = append(findings, ConfigFinding{
						FilePath:    filePath,
						Format:      format,
						ServerName:  srv.Name,
						RuleID:      ConfigRulePlaintextSecret,
						Severity:    SeverityCritical,
						Description: fmt.Sprintf("Plaintext secret detected in server %q URL query parameter %q (masked: %s)", srv.Name, qk, masked),
						Excerpt:     fmt.Sprintf("%s=%s", qk, masked),
						Remediation: fmt.Sprintf("Remove plaintext %s from server %q URL query and inject via wardcage headers/env", qk, srv.Name),
					})
				}
			}
		}
	}

	return findings
}

func redactURLSecrets(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || u == nil {
		return trimmed
	}
	changed := false
	if u.User != nil {
		user := u.User.Username()
		if pass, hasPass := u.User.Password(); hasPass && strings.TrimSpace(pass) != "" && !isSecretPlaceholder(pass) {
			u.User = url.UserPassword(user, maskSecret(pass))
			changed = true
		} else if !hasPass && strings.TrimSpace(user) != "" && !isSecretPlaceholder(user) &&
			hasConfigSecretCue(user) && (getKnownSecretValueRe().MatchString(user) || getEmbeddedSecretValueRe().MatchString(user)) {
			u.User = url.User(maskSecret(user))
			changed = true
		}
	}
	if u.RawQuery != "" {
		q := u.Query()
		qChanged := false
		for k, vals := range q {
			sensitiveKey := isSensitiveURLQueryParam(k)
			for i, v := range vals {
				tv := strings.TrimSpace(v)
				if tv == "" || isSecretPlaceholder(tv) {
					continue
				}
				if (sensitiveKey && !isBenignURLQuerySecretValue(tv)) ||
					(hasConfigSecretCue(tv) && (getKnownSecretValueRe().MatchString(tv) || getEmbeddedSecretValueRe().MatchString(tv))) {
					vals[i] = maskSecret(tv)
					qChanged = true
				}
			}
			if qChanged {
				q[k] = vals
			}
		}
		if qChanged {
			u.RawQuery = q.Encode()
			changed = true
		}
	}
	if !changed {
		return trimmed
	}
	return u.String()
}

// IsWrappedWithWardCage reports whether command/args invoke wardcage wrap.
func IsWrappedWithWardCage(command string, args []string) bool {
	return isWrappedWithWardCage(command, args)
}

func isWrappedWithWardCage(command string, args []string) bool {
	normalized := strings.ReplaceAll(strings.TrimSpace(command), `\`, "/")
	base := strings.ToLower(path.Base(normalized))
	if base != "wardcage" && base != "wardcage.exe" {
		return false
	}
	for _, a := range args {
		if a == "wrap" {
			return true
		}
	}
	return false
}

// IsWrappedHTTPURL reports whether rawURL routes through the local wardcage HTTP proxy.
func IsWrappedHTTPURL(rawURL string) bool {
	return isWrappedHTTPURL(rawURL)
}

func isWrappedHTTPURL(rawURL string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawURL))
	return (strings.HasPrefix(lower, "http://127.0.0.1:") || strings.HasPrefix(lower, "http://localhost:")) &&
		strings.Contains(lower, "/mcp/")
}

func formatWrapCommand(serverName, command string, args []string) string {
	parts := []string{"wardcage", "wrap", "--server-id", serverName, "--", quoteArgIfNeeded(maskArgIfSecret(command))}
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

var (
	nonSecretKeySuffixes = []string{
		"_MODE", "_TYPE", "_PROVIDER", "_ENDPOINT", "_URL", "_URI",
		"_HOST", "_DOMAIN", "_REALM", "_ISSUER", "_POLICY", "_ALGO",
		"_ALGORITHM", "_METHOD", "_FORMAT", "_SCHEME", "_FLOW",
		"_ENABLED", "_REQUIRED", "_TIMEOUT", "_TTL", "_HEADER",
		"_NAME", "_PATH", "_FILE", "_DIR", "_SCOPE", "_SCOPES",
		"_AUDIENCE", "_CLIENT_ID",
	}
	benignConfigValues = map[string]bool{
		"true": true, "false": true, "yes": true, "no": true, "on": true, "off": true,
		"none": true, "null": true, "auto": true, "default": true,
		"oauth": true, "oauth2": true, "oidc": true, "pkce": true,
		"bearer": true, "basic": true, "digest": true, "saml": true, "jwt": true,
		"apikey": true, "api_key": true, "hmac": true, "rs256": true, "hs256": true, "es256": true,
		"mtls": true, "tls": true, "ssl": true, "strict": true, "relaxed": true,
		"optional": true, "required": true, "interactive": true, "headless": true,
		"local": true, "remote": true, "system": true, "environment": true, "env": true,
		"token": true, "code": true, "client_credentials": true,
		"authorization_code": true, "refresh_token": true,
	}
)

// IsPlaintextSecretEntry reports whether key/val represents a hardcoded plaintext credential.
func IsPlaintextSecretEntry(key, val string) bool {
	return isPlaintextSecretEntry(key, val)
}

// IsSecretPlaceholder reports whether val is a safe env/secret reference placeholder.
func IsSecretPlaceholder(val string) bool {
	return isSecretPlaceholder(val)
}

func isPlaintextSecretEntry(key, val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isSecretPlaceholder(trimmed) {
		return false
	}
	if hasConfigSecretCue(trimmed) && (getKnownSecretValueRe().MatchString(trimmed) || getEmbeddedSecretValueRe().MatchString(trimmed)) {
		return true
	}

	// Non-credential HTTP/HTTPS URLs (e.g. TOKEN_ENDPOINT = "https://oauth.example.com/token")
	// without embedded userinfo must not trigger PLAINTEXT_SECRET.
	if u, err := url.Parse(trimmed); err == nil && (strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) && u.Host != "" {
		return u.User != nil
	}

	lowerVal := strings.ToLower(trimmed)
	if benignConfigValues[lowerVal] {
		return false
	}

	upperKey := strings.ToUpper(strings.TrimSpace(key))
	for _, sfx := range nonSecretKeySuffixes {
		if strings.HasSuffix(upperKey, sfx) {
			return false
		}
	}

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
	if hasConfigSecretCue(trimmed) {
		if m := getEmbeddedSecretValueRe().FindString(trimmed); m != "" {
			return m
		}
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

// --- Lethal Trifecta Cross-Server Composition Risk Scoring ---

var (
	trifectaPrivateTokens = map[string]bool{
		"filesystem": true, "fs": true, "sqlite": true, "postgres": true, "postgresql": true,
		"mysql": true, "mariadb": true, "mongodb": true, "redis": true, "database": true,
		"db": true, "memory": true, "obsidian": true, "notes": true, "gdrive": true, "notion": true,
	}
	trifectaUntrustedTokens = map[string]bool{
		"github": true, "gitlab": true, "fetch": true, "puppeteer": true, "playwright": true,
		"browser": true, "search": true, "brave": true, "tavily": true, "firecrawl": true,
		"gmail": true, "email": true, "imap": true, "slack": true, "discord": true,
		"linear": true, "jira": true, "confluence": true, "web": true,
	}
	trifectaExfilTokens = map[string]bool{
		"shell": true, "bash": true, "terminal": true, "exec": true, "powershell": true,
		"github": true, "gitlab": true, "slack": true, "discord": true, "gmail": true,
		"email": true, "smtp": true, "http": true, "fetch": true, "curl": true,
		"webhook": true, "puppeteer": true, "playwright": true, "cmd": true,
	}
	scriptExtensions = map[string]bool{
		".js": true, ".ts": true, ".mjs": true, ".cjs": true,
		".py": true, ".exe": true, ".sh": true, ".cmd": true, ".bat": true,
	}
)

func splitAlnumTokens(s string) map[string]bool {
	toks := make(map[string]bool)
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, f := range fields {
		if f != "" {
			toks[f] = true
		}
	}
	return toks
}

func containsAnyToken(tokens map[string]bool, dict map[string]bool) bool {
	for tok := range tokens {
		if dict[tok] {
			return true
		}
	}
	return false
}

func isLikelyFilesystemPathArg(arg string) bool {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" || strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, "@") {
		return false
	}
	if strings.Contains(trimmed, "://") {
		return false
	}
	if trimmed == "." || trimmed == ".." || trimmed == "~" {
		return true
	}
	if strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, "./") ||
		strings.HasPrefix(trimmed, "../") ||
		strings.HasPrefix(trimmed, "~/") ||
		strings.HasPrefix(trimmed, `~\`) ||
		strings.HasPrefix(trimmed, `\`) {
		return true
	}
	if len(trimmed) >= 2 && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) && trimmed[1] == ':' {
		return true
	}
	return strings.ContainsAny(trimmed, `/\`)
}

func extractServerIdentityParts(srv parsedMCPServer) []string {
	parts := make([]string, 0, 3+len(srv.Args))
	parts = append(parts, srv.Name)
	if cmd := strings.TrimSpace(srv.Command); cmd != "" {
		if isLikelyFilesystemPathArg(cmd) {
			parts = append(parts, filepath.Base(cmd))
		} else {
			parts = append(parts, cmd)
		}
	}
	if srv.URL != "" {
		parts = append(parts, srv.URL)
	}
	for _, arg := range srv.Args {
		if isLikelyFilesystemPathArg(arg) {
			// Ignore directory workspace paths (e.g. /workspace/github/my-memory-app) to avoid
			// false positives; only inspect executable script basenames if present.
			ext := strings.ToLower(filepath.Ext(strings.TrimSpace(arg)))
			if scriptExtensions[ext] {
				parts = append(parts, filepath.Base(arg))
			}
			continue
		}
		parts = append(parts, arg)
	}
	return parts
}

func hasSensitiveEnvOrSecret(srv parsedMCPServer) bool {
	for k, v := range srv.Env {
		if isPlaintextSecretEntry(k, v) {
			return true
		}
	}
	for k, v := range srv.Headers {
		if isPlaintextSecretEntry(k, v) {
			return true
		}
	}
	for _, arg := range srv.Args {
		if findSecretInArg(arg) != "" {
			return true
		}
	}
	return false
}

func evaluateLethalTrifecta(records []scannedServerRecord, homeDir string) (*LethalTrifectaSummary, *ConfigFinding) {
	privateSet := make(map[string]bool)
	untrustedSet := make(map[string]bool)
	exfilSet := make(map[string]bool)
	var firstFile, firstFormat string

	for _, rec := range records {
		srv := rec.Server
		isUnwrapped := false
		if srv.Command != "" {
			isUnwrapped = !isWrappedWithWardCage(srv.Command, srv.Args)
		} else if srv.URL != "" {
			isUnwrapped = !isWrappedHTTPURL(srv.URL)
		}
		if !isUnwrapped {
			continue
		}

		identity := strings.ToLower(strings.Join(extractServerIdentityParts(srv), " "))
		tokens := splitAlnumTokens(identity)

		isPrivate := containsAnyToken(tokens, trifectaPrivateTokens) ||
			strings.Contains(identity, "local-files") ||
			hasSensitiveEnvOrSecret(srv)
		if !isPrivate {
			for _, arg := range srv.Args {
				if isBroadRootMount(arg, homeDir) {
					isPrivate = true
					break
				}
			}
		}

		isUntrusted := srv.URL != "" || containsAnyToken(tokens, trifectaUntrustedTokens)
		isExfil := srv.URL != "" || containsAnyToken(tokens, trifectaExfilTokens)

		if isPrivate || isUntrusted || isExfil {
			if firstFile == "" {
				firstFile = rec.FilePath
				firstFormat = rec.Format
			}
		}
		if isPrivate {
			privateSet[srv.Name] = true
		}
		if isUntrusted {
			untrustedSet[srv.Name] = true
		}
		if isExfil {
			exfilSet[srv.Name] = true
		}
	}

	if len(privateSet) == 0 || len(untrustedSet) == 0 || len(exfilSet) == 0 {
		return nil, nil
	}

	sortedKeys := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}

	privList := sortedKeys(privateSet)
	untrustList := sortedKeys(untrustedSet)
	exfilList := sortedKeys(exfilSet)

	allParticipating := make(map[string]bool)
	for _, s := range privList {
		allParticipating[s] = true
	}
	for _, s := range untrustList {
		allParticipating[s] = true
	}
	for _, s := range exfilList {
		allParticipating[s] = true
	}
	participatingList := sortedKeys(allParticipating)

	summary := &LethalTrifectaSummary{
		Detected:                true,
		PrivateDataServers:      privList,
		UntrustedContentServers: untrustList,
		ExfilSinkServers:        exfilList,
	}

	finding := &ConfigFinding{
		FilePath:    firstFile,
		Format:      firstFormat,
		ServerName:  strings.Join(participatingList, ", "),
		RuleID:      ConfigRuleLethalTrifecta,
		Severity:    SeverityCritical,
		Description: fmt.Sprintf("Lethal Trifecta composition risk across unwrapped servers: PrivateData=[%s], UntrustedContent=[%s], ExfilSink=[%s]", strings.Join(privList, ", "), strings.Join(untrustList, ", "), strings.Join(exfilList, ", ")),
		Excerpt:     fmt.Sprintf("private=[%s] untrusted=[%s] exfil=[%s]", strings.Join(privList, ","), strings.Join(untrustList, ","), strings.Join(exfilList, ",")),
		Remediation: "Wrap participating servers with `wardcage wrap-config` and enable `untrusted_source: true` + `security.taint_policy` isolation in wardcage.yaml",
	}

	return summary, finding
}

// --- JSON / JSONC config parser ---

// stripJSONC strips UTF-8 BOM, // line comments, /* */ block comments, and trailing commas
// before '}' or ']' while preserving string literals verbatim.
func stripJSONC(data []byte) []byte {
	src := bytes.TrimPrefix(data, []byte("\xEF\xBB\xBF"))

	// Pass 1: strip // and /* */ comments outside string literals.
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
				i++ // skip closing '/'
				continue
			}
		}
		noComments.WriteByte(c)
	}

	// Pass 2: strip trailing commas before '}' or ']' outside string literals.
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

func parseJSONMCPServers(data []byte) ([]parsedMCPServer, error) {
	servers, _, err := parseJSONMCPServersWithFindings("", "json", data)
	return servers, err
}

func parseJSONMCPServersWithFindings(filePath, format string, data []byte) ([]parsedMCPServer, []ConfigFinding, error) {
	trimmed := bytes.TrimSpace(stripJSONC(data))
	if len(trimmed) == 0 {
		return nil, nil, nil
	}

	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, nil, err
	}
	if root == nil {
		return nil, nil, nil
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
			switch cmdVal := obj["command"].(type) {
			case string:
				srv.Command = cmdVal
			case []any:
				srv.IsCommandArray = true
				var parts []string
				for _, elem := range cmdVal {
					if s, ok := elem.(string); ok {
						parts = append(parts, s)
					} else if elem != nil {
						parts = append(parts, fmt.Sprint(elem))
					}
				}
				if len(parts) > 0 {
					srv.Command = parts[0]
					srv.Args = append(srv.Args, parts[1:]...)
				}
			}
			if u, ok := obj["url"].(string); ok && strings.TrimSpace(u) != "" {
				srv.URL = u
			} else if su, ok := obj["serverUrl"].(string); ok && strings.TrimSpace(su) != "" {
				srv.URL = su
			}
			if !srv.IsCommandArray {
				if rawArgs, ok := obj["args"].([]any); ok {
					for _, a := range rawArgs {
						if s, ok := a.(string); ok {
							srv.Args = append(srv.Args, s)
						} else if a != nil {
							srv.Args = append(srv.Args, fmt.Sprint(a))
						}
					}
				}
			}
			for _, envKey := range []string{"env", "environment"} {
				if rawEnv, ok := obj[envKey].(map[string]any); ok {
					for ek, ev := range rawEnv {
						if ev != nil {
							srv.Env[ek] = fmt.Sprint(ev)
						}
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

	for _, key := range []string{"mcpServers", "servers", "mcp_servers", "mcp"} {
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

	var extraFindings []ConfigFinding
	if rawInputs, ok := root["inputs"].([]any); ok {
		for idx, rawIn := range rawInputs {
			inObj, ok := rawIn.(map[string]any)
			if !ok || inObj == nil {
				continue
			}
			id := fmt.Sprintf("#%d", idx)
			if rawID, ok := inObj["id"].(string); ok && strings.TrimSpace(rawID) != "" {
				id = strings.TrimSpace(rawID)
			}
			defVal, hasDef := inObj["default"].(string)
			if !hasDef || strings.TrimSpace(defVal) == "" || isSecretPlaceholder(defVal) {
				continue
			}
			isPassword, _ := inObj["password"].(bool)
			if isPlaintextSecretEntry("default", defVal) || isPassword {
				masked := maskSecret(defVal)
				extraFindings = append(extraFindings, ConfigFinding{
					FilePath:    filePath,
					Format:      format,
					ServerName:  fmt.Sprintf("inputs[%s]", id),
					RuleID:      ConfigRulePlaintextSecret,
					Severity:    SeverityCritical,
					Description: fmt.Sprintf("Plaintext secret default detected in input %q (masked: %s)", id, masked),
					Excerpt:     fmt.Sprintf("inputs[%s].default=%s", id, masked),
					Remediation: fmt.Sprintf("Remove plaintext default from inputs[%s] in %s and prompt interactively or inject via wardcage", id, filePath),
				})
			}
		}
	}

	return servers, extraFindings, nil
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

		if srvName, subPath, ok := matchTOMLMCPTable(fullPath); ok {
			if len(subPath) > 0 {
				srv := ensureServer(srvName)
				applyTOMLServerField(srv, subPath, val)
			} else if tbl, isTbl := val.(map[string]any); isTbl {
				srv := ensureServer(srvName)
				for fk, fv := range tbl {
					applyTOMLServerField(srv, []string{fk}, fv)
				}
			}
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
	case "serverUrl":
		if len(subPath) == 1 && srv.URL == "" {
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
