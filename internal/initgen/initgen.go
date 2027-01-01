package initgen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/yingzhongshuoqi/wardcage/internal/config"
	"github.com/yingzhongshuoqi/wardcage/internal/scanner"
)

const (
	PresetFilesystem = "filesystem"
	PresetGit        = "git"
	PresetGitHub     = "github"
	PresetAll        = "all"

	ModeStrict  = "strict"
	ModeObserve = "observe"

	ProfileGuarded = "guarded"
	ProfileObserve = "observe"
	ProfileStrict  = "strict"

	ClientClaude = "claude"
	ClientCursor = "cursor"
	ClientCodex  = "codex"
	ClientAll    = "all"
	ClientNone   = "none"

	DefaultPreset = PresetFilesystem
	DefaultMode   = ModeStrict
	DefaultOutput = "./wardcage.yaml"
	DefaultClient = ClientAll
)

var canonicalPresetOrder = []string{
	PresetFilesystem,
	PresetGit,
	PresetGitHub,
}

// Options configures starter wardcage.yaml and client snippet generation.
type Options struct {
	Presets    []string
	Mode       string
	Profile    string // "" | "guarded" | "observe" | "strict"
	Workspace  string
	ConfigPath string
	BinaryPath string
	Client     string
	Lang       string // "zh" or "en" (defaults to "en")
}

// Result holds the rendered starter configuration, client snippets, and next-step guidance.
type Result struct {
	YAML           string
	Presets        []string
	Mode           string
	Profile        string
	Workspace      string
	ConfigPath     string
	Client         string
	ClientSnippets string
	NextSteps      string
}

// ParsePresets parses a comma-separated preset list (filesystem, git, github, or all)
// and returns a deduplicated slice in canonical deterministic order.
func ParsePresets(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("preset cannot be empty (supported: filesystem, git, github, all)")
	}

	selected := make(map[string]bool, len(canonicalPresetOrder))
	parts := strings.Split(trimmed, ",")
	for _, part := range parts {
		token := strings.ToLower(strings.TrimSpace(part))
		switch token {
		case "":
			return nil, fmt.Errorf("invalid empty preset entry in %q (supported: filesystem, git, github, all)", raw)
		case PresetAll:
			for _, p := range canonicalPresetOrder {
				selected[p] = true
			}
		case PresetFilesystem, PresetGit, PresetGitHub:
			selected[token] = true
		default:
			return nil, fmt.Errorf("unknown preset %q (supported: filesystem, git, github, all)", strings.TrimSpace(part))
		}
	}

	out := make([]string, 0, len(selected))
	for _, p := range canonicalPresetOrder {
		if selected[p] {
			out = append(out, p)
		}
	}
	return out, nil
}

// NormalizeMode validates and normalizes --mode (strict | observe).
func NormalizeMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case ModeStrict, ModeObserve:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid mode %q (supported: strict, observe)", raw)
	}
}

// NormalizeProfile validates and normalizes --profile (guarded | observe | strict).
func NormalizeProfile(raw string) (string, error) {
	profile := strings.ToLower(strings.TrimSpace(raw))
	switch profile {
	case ProfileGuarded, ProfileObserve, ProfileStrict:
		return profile, nil
	default:
		return "", fmt.Errorf("invalid profile %q (supported: guarded, observe, strict)", raw)
	}
}

// NormalizeClient validates and normalizes --client (claude | cursor | codex | all | none).
func NormalizeClient(raw string) (string, error) {
	client := strings.ToLower(strings.TrimSpace(raw))
	switch client {
	case ClientClaude, ClientCursor, ClientCodex, ClientAll, ClientNone:
		return client, nil
	default:
		return "", fmt.Errorf("invalid client %q (supported: claude, cursor, codex, all, none)", raw)
	}
}

// NormalizeWorkspace resolves and normalizes a workspace root path cleanly across
// Windows and Unix hosts, always using forward slashes for YAML/JSON/TOML portability.
func NormalizeWorkspace(raw string) (string, error) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		wd, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("resolve current working directory: %w", err)
		}
		candidate = wd
	}
	return normalizeAbsolutePath(candidate, "workspace")
}

// NormalizeDisplayPath normalizes a config path for display in copy-pasteable client snippets.
func NormalizeDisplayPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultOutput
	}
	if hasControlOrInvalidUTF8(trimmed) {
		return trimmed
	}
	if hasDrivePrefix(trimmed) {
		if norm, err := normalizeDrivePath(trimmed); err == nil {
			return norm
		}
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return path.Clean(trimmed)
	}
	return filepath.ToSlash(filepath.Clean(trimmed))
}

func normalizeAbsolutePath(raw, label string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("%s path cannot be empty", label)
	}
	if hasControlOrInvalidUTF8(raw) {
		return "", fmt.Errorf("%s path contains NUL, control characters, or invalid UTF-8", label)
	}
	if strings.HasPrefix(raw, `\\`) || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `\??\`) {
		return "", fmt.Errorf("%s path %q cannot use UNC, device, or NT namespace prefixes", label, raw)
	}

	if hasDrivePrefix(raw) {
		return normalizeDrivePath(raw)
	}

	// Preserve explicit Unix-style absolute paths (e.g. --workspace /workspace/app)
	// even when running on Windows hosts.
	if strings.HasPrefix(raw, "/") {
		if strings.ContainsRune(raw, '\\') {
			return "", fmt.Errorf("%s path %q mixes Unix root with backslashes", label, raw)
		}
		return path.Clean(raw), nil
	}

	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("resolve %s path %q: %w", label, raw, err)
	}
	if strings.HasPrefix(abs, `\\`) || strings.HasPrefix(abs, "//") || strings.HasPrefix(abs, `\??\`) {
		return "", fmt.Errorf("%s path %q resolves to forbidden UNC or device path", label, raw)
	}
	if hasDrivePrefix(abs) {
		return normalizeDrivePath(abs)
	}
	return path.Clean(filepath.ToSlash(abs)), nil
}

func normalizeDrivePath(raw string) (string, error) {
	if len(raw) == 2 || (raw[2] != '/' && raw[2] != '\\') {
		return "", fmt.Errorf("drive-relative path %q is not supported; use an absolute path such as %s:/...", raw, strings.ToUpper(raw[:1]))
	}
	if strings.Contains(raw[2:], ":") {
		return "", fmt.Errorf("path %q contains unexpected ':' after drive prefix", raw)
	}
	drive := strings.ToUpper(raw[:1])
	rest := strings.ReplaceAll(raw[2:], `\`, "/")
	cleaned := path.Clean(rest)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return drive + ":" + cleaned, nil
}

// WorkspaceFileURI converts a normalized workspace path into a valid file:// URI prefix.
func WorkspaceFileURI(workspace string) string {
	uriPath := workspace
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := &url.URL{Path: uriPath}
	return "file://" + u.EscapedPath()
}

// Generate validates options and produces a ready-to-run starter wardcage.yaml,
// copy-pasteable client integration snippets, and concise next steps.
func Generate(opts Options) (*Result, error) {
	presets := opts.Presets
	if len(presets) == 0 {
		presets = []string{DefaultPreset}
	} else {
		var err error
		presets, err = ParsePresets(strings.Join(presets, ","))
		if err != nil {
			return nil, err
		}
	}

	var profile string
	if strings.TrimSpace(opts.Profile) != "" {
		var perr error
		profile, perr = NormalizeProfile(opts.Profile)
		if perr != nil {
			return nil, perr
		}
	}

	modeRaw := opts.Mode
	if strings.TrimSpace(modeRaw) == "" {
		if profile == ProfileGuarded || profile == ProfileObserve {
			modeRaw = ModeObserve
		} else {
			modeRaw = DefaultMode
		}
	}
	mode, err := NormalizeMode(modeRaw)
	if err != nil {
		return nil, err
	}

	clientRaw := opts.Client
	if strings.TrimSpace(clientRaw) == "" {
		clientRaw = DefaultClient
	}
	client, err := NormalizeClient(clientRaw)
	if err != nil {
		return nil, err
	}

	workspace, err := NormalizeWorkspace(opts.Workspace)
	if err != nil {
		return nil, err
	}

	configPath := NormalizeDisplayPath(opts.ConfigPath)
	binaryPath := strings.TrimSpace(opts.BinaryPath)
	isZH := strings.EqualFold(strings.TrimSpace(opts.Lang), "zh")

	yamlContent := renderYAML(presets, mode, profile, workspace, isZH)
	snippets, err := renderClientSnippets(presets, client, binaryPath, configPath, workspace, isZH)
	if err != nil {
		return nil, err
	}
	nextSteps := renderNextSteps(presets, mode, configPath, isZH)

	return &Result{
		YAML:           yamlContent,
		Presets:        presets,
		Mode:           mode,
		Profile:        profile,
		Workspace:      workspace,
		ConfigPath:     configPath,
		Client:         client,
		ClientSnippets: snippets,
		NextSteps:      nextSteps,
	}, nil
}

func renderYAML(presets []string, mode, profile, workspace string, isZH bool) string {
	var b strings.Builder

	tofu := mode == ModeObserve
	if profile != "" {
		tofu = profile == ProfileGuarded || profile == ProfileObserve
	}
	fileURI := WorkspaceFileURI(workspace)

	if isZH {
		b.WriteString("# WardCage 零信任入门配置（由 `wardcage init` 生成）\n")
		if profile != "" {
			fmt.Fprintf(&b, "# 姿态 (Profile):   %s\n", profile)
		} else {
			fmt.Fprintf(&b, "# 模式 (Mode):      %s\n", mode)
		}
		fmt.Fprintf(&b, "# 预设 (Presets):   %s\n", strings.Join(presets, ", "))
		fmt.Fprintf(&b, "# 工作区 (Workspace): %s\n", workspace)
		b.WriteString("# 说明：`wardcage init` 绝不会修改您的 Claude / Cursor / Codex 本地配置文件。\n")
		if profile == ProfileGuarded {
			b.WriteString("#\n")
			b.WriteString("# [Balanced Guarded 默认守护模式]\n")
			b.WriteString("# 自动放行低/中风险只读工具并记录观测，高危/破坏性写入触发 HITL 审批；\n")
			b.WriteString("# 8 条底线（防投毒、JCS 漂移、路径边界、密钥脱敏、SSRF、反向请求拒绝、外部污点隔离、审计账本）始终强制生效。\n")
		} else if mode == ModeObserve {
			b.WriteString("#\n")
			b.WriteString("# [先观察再收敛 / Observe-then-Converge]\n")
			b.WriteString("# 当前已开启 trust_on_first_use: true 便于首日快速上手，同时仍强制保留：\n")
			b.WriteString("#   Layer 1 路径边界守门、子进程环境变量剥离、出站密钥脱敏、动态污点隔离与高危写入 HITL 审批。\n")
			b.WriteString("# 验证工具行为符合预期后，请按以下步骤收敛至严格零信任：\n")
			b.WriteString("#   1. 验真防篡改审计链：wardcage audit verify\n")
			b.WriteString("#   2. 在 `wardcage ui` 复核工具指纹并执行：wardcage trust <server_id>\n")
			b.WriteString("#   3. 将下方各 server 收紧为 `trust_on_first_use: false`。\n")
		} else {
			b.WriteString("#\n")
			b.WriteString("# [严格零信任模式 / Strict Zero-Trust]\n")
			b.WriteString("# 默认拒绝未授权工具（default_action: deny）且 trust_on_first_use: false。\n")
			b.WriteString("# 首次发现的新工具处于 PENDING_TRUST，需人工执行 `wardcage trust <server_id>` 放行。\n")
		}
	} else {
		b.WriteString("# WardCage starter configuration generated by `wardcage init`\n")
		if profile != "" {
			fmt.Fprintf(&b, "# Profile:   %s\n", profile)
		} else {
			fmt.Fprintf(&b, "# Mode:      %s\n", mode)
		}
		fmt.Fprintf(&b, "# Presets:   %s\n", strings.Join(presets, ", "))
		fmt.Fprintf(&b, "# Workspace: %s\n", workspace)
		b.WriteString("# Note:      `wardcage init` never mutates your Claude / Cursor / Codex config files.\n")
		if profile == ProfileGuarded {
			b.WriteString("#\n")
			b.WriteString("# [Balanced Guarded Mode]\n")
			b.WriteString("# Allows undeclared low/medium read tools with auto-TOFU + observation capture,\n")
			b.WriteString("# requires HITL on high/destructive writes, and enforces all 8 Hard Floor invariants.\n")
		} else if mode == ModeObserve {
			b.WriteString("#\n")
			b.WriteString("# [Observe-then-Converge]\n")
			b.WriteString("# trust_on_first_use is enabled below so first-day onboarding works smoothly,\n")
			b.WriteString("# while Layer 1 path bounds, env stripping, secret redaction, taint isolation,\n")
			b.WriteString("# and HITL approval on destructive writes remain strictly enforced.\n")
			b.WriteString("# Once you verify your tool behavior:\n")
			b.WriteString("#   1. Verify the tamper-evident ledger: wardcage audit verify\n")
			b.WriteString("#   2. Review pinned tools in `wardcage ui` and run: wardcage trust <server_id>\n")
			b.WriteString("#   3. Tighten each server below to `trust_on_first_use: false`.\n")
		} else {
			b.WriteString("#\n")
			b.WriteString("# [Strict Zero-Trust Mode]\n")
			b.WriteString("# default_action is deny and trust_on_first_use is false.\n")
			b.WriteString("# Newly discovered tools start in PENDING_TRUST until you run `wardcage trust <server_id>`.\n")
		}
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "version: %d\n\n", config.DefaultVersion)

	b.WriteString("daemon:\n")
	fmt.Fprintf(&b, "  listen: %s\n", strconv.Quote(config.DefaultListen))
	b.WriteString("  strict_daemon: true\n")
	b.WriteString("  write_token_file: false\n")
	fmt.Fprintf(&b, "  hitl_timeout_sec: %d\n\n", config.DefaultHitlTimeoutSec)

	b.WriteString("security:\n")
	if profile != "" {
		fmt.Fprintf(&b, "  profile: %s\n", strconv.Quote(profile))
		if profile == ProfileGuarded || profile == ProfileObserve {
			fmt.Fprintf(&b, "  default_action: %s\n", strconv.Quote(config.DefaultActionAllow))
		} else {
			fmt.Fprintf(&b, "  default_action: %s\n", strconv.Quote(config.DefaultActionDeny))
		}
	} else {
		fmt.Fprintf(&b, "  default_action: %s\n", strconv.Quote(config.DefaultActionDeny))
	}
	fmt.Fprintf(&b, "  max_frame_bytes: %d\n", config.DefaultMaxFrameBytes)
	fmt.Fprintf(&b, "  max_response_bytes: %d\n", config.DefaultMaxResponseBytes)
	fmt.Fprintf(&b, "  max_json_depth: %d\n", config.DefaultMaxJSONDepth)
	if profile != "" {
		b.WriteString("  namespace_prefix: \"auto\"\n")
		if profile == ProfileGuarded || profile == ProfileObserve {
			b.WriteString("  trust_on_first_use: true\n")
			b.WriteString("  auto_workspace_from_args: true\n")
			if profile == ProfileGuarded {
				b.WriteString("  allow_intra_workspace_symlinks: true\n")
			}
		} else {
			b.WriteString("  trust_on_first_use: false\n")
		}
	} else {
		b.WriteString("  namespace_prefix: true\n")
	}
	b.WriteString("  allowed_workspace_roots:\n")
	fmt.Fprintf(&b, "    - %s\n", strconv.Quote(workspace))
	b.WriteString("  classifier_hook:\n")
	classifierTimeoutMs := config.DefaultClassifierTimeoutMs
	if profile == ProfileGuarded || profile == ProfileObserve {
		b.WriteString("    enabled: true\n")
		b.WriteString("    mode: \"contextual\"\n")
		classifierTimeoutMs = config.DefaultGuardedClassifierTimeoutMs
	} else {
		b.WriteString("    enabled: false\n")
	}
	fmt.Fprintf(&b, "    timeout_ms: %d\n", classifierTimeoutMs)
	b.WriteString("  taint_policy:\n")
	b.WriteString("    block_tags_when_tainted:\n")
	b.WriteString("      - \"shell_exec\"\n")
	b.WriteString("    require_hitl_tags_when_tainted:\n")
	b.WriteString("      - \"write_fs\"\n")
	b.WriteString("      - \"git_write\"\n")
	b.WriteString("      - \"network_egress\"\n")
	b.WriteString("      - \"external_write\"\n\n")

	b.WriteString("observability:\n")
	fmt.Fprintf(&b, "  sqlite_path: %s\n", strconv.Quote(config.DefaultSQLitePath))
	fmt.Fprintf(&b, "  sqlite_synchronous: %s\n", strconv.Quote(config.DefaultSQLiteSynchronous))
	fmt.Fprintf(&b, "  audit_low_risk_flush_ms: %d\n", config.DefaultAuditLowRiskFlushMs)
	fmt.Fprintf(&b, "  otel_ring_buffer_bytes: %d\n\n", config.DefaultOtelRingBufferBytes)

	b.WriteString("servers:\n")
	for i, preset := range presets {
		if i > 0 {
			b.WriteString("\n")
		}
		switch preset {
		case PresetFilesystem:
			renderFilesystemServer(&b, tofu, workspace, fileURI)
		case PresetGit:
			renderGitServer(&b, tofu, workspace)
		case PresetGitHub:
			renderGitHubServer(&b, tofu)
		}
	}

	return b.String()
}

func renderFilesystemServer(b *strings.Builder, tofu bool, workspace, fileURI string) {
	wsQuoted := strconv.Quote(workspace)
	b.WriteString("  filesystem:\n")
	b.WriteString("    transport: \"stdio\"\n")
	if tofu {
		b.WriteString("    # Observe-then-Converge: review `wardcage audit verify` & `wardcage trust filesystem`, then set to false\n")
		b.WriteString("    trust_on_first_use: true\n")
	} else {
		b.WriteString("    trust_on_first_use: false\n")
	}
	fmt.Fprintf(b, "    timeout_ms: %d\n", config.DefaultServerTimeoutMs)
	b.WriteString("    reverse_requests:\n")
	b.WriteString("      sampling: \"deny\"\n")
	b.WriteString("      elicitation: \"deny\"\n")
	b.WriteString("    sandbox:\n")
	b.WriteString("      mode: \"os\"\n")
	b.WriteString("    allow_tools:\n")

	writeReadTool := func(name string) {
		fmt.Fprintf(b, "      - name: %s\n", strconv.Quote(name))
		b.WriteString("        risk_level: \"low\"\n")
		b.WriteString("        tags: [\"filesystem_read\"]\n")
		b.WriteString("        path_arg_fields: [\"path\"]\n")
		fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)
	}

	writeReadTool("read_file")
	writeReadTool("list_directory")
	writeReadTool("search_files")
	writeReadTool("read_text_file")
	writeReadTool("directory_tree")
	writeReadTool("get_file_info")

	b.WriteString("      - name: \"write_file\"\n")
	b.WriteString("        risk_level: \"high\"\n")
	b.WriteString("        tags: [\"write_fs\"]\n")
	b.WriteString("        require_hitl: true\n")
	b.WriteString("        path_arg_fields: [\"path\"]\n")
	fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)
	b.WriteString("        cel_condition: \"!args.path.contains('..')\"\n")

	b.WriteString("      - name: \"edit_file\"\n")
	b.WriteString("        risk_level: \"high\"\n")
	b.WriteString("        tags: [\"write_fs\"]\n")
	b.WriteString("        require_hitl: true\n")
	b.WriteString("        path_arg_fields: [\"path\"]\n")
	fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)
	b.WriteString("        cel_condition: \"!args.path.contains('..')\"\n")

	b.WriteString("    allow_resources:\n")
	fmt.Fprintf(b, "      - uri_prefix: %s\n", strconv.Quote(fileURI))
}

func renderGitServer(b *strings.Builder, tofu bool, workspace string) {
	wsQuoted := strconv.Quote(workspace)
	b.WriteString("  git:\n")
	b.WriteString("    transport: \"stdio\"\n")
	if tofu {
		b.WriteString("    # Observe-then-Converge: review `wardcage audit verify` & `wardcage trust git`, then set to false\n")
		b.WriteString("    trust_on_first_use: true\n")
	} else {
		b.WriteString("    trust_on_first_use: false\n")
	}
	b.WriteString("    timeout_ms: 10000\n")
	b.WriteString("    reverse_requests:\n")
	b.WriteString("      sampling: \"deny\"\n")
	b.WriteString("      elicitation: \"deny\"\n")
	b.WriteString("    sandbox:\n")
	b.WriteString("      mode: \"os\"\n")
	b.WriteString("    allow_tools:\n")

	writeGitReadTool := func(name string) {
		fmt.Fprintf(b, "      - name: %s\n", strconv.Quote(name))
		b.WriteString("        risk_level: \"low\"\n")
		b.WriteString("        tags: [\"git_read\"]\n")
		b.WriteString("        path_arg_fields: [\"repo_path\"]\n")
		fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)
	}

	writeGitReadTool("git_status")
	writeGitReadTool("git_diff")
	writeGitReadTool("git_log")
	if tofu {
		writeGitReadTool("git_diff_unstaged")
		writeGitReadTool("git_diff_staged")
		writeGitReadTool("git_show")
		writeGitReadTool("git_branch")
	}

	b.WriteString("      - name: \"git_commit\"\n")
	b.WriteString("        risk_level: \"medium\"\n")
	b.WriteString("        tags: [\"git_write\"]\n")
	b.WriteString("        require_hitl: true\n")
	b.WriteString("        path_arg_fields: [\"repo_path\"]\n")
	fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)

	b.WriteString("      - name: \"git_push\"\n")
	b.WriteString("        risk_level: \"critical\"\n")
	b.WriteString("        tags: [\"git_write\", \"network_egress\"]\n")
	b.WriteString("        require_hitl: true\n")
	b.WriteString("        path_arg_fields: [\"repo_path\"]\n")
	fmt.Fprintf(b, "        path_prefixes: [%s]\n", wsQuoted)
}

func renderGitHubServer(b *strings.Builder, tofu bool) {
	b.WriteString("  github:\n")
	b.WriteString("    transport: \"streamable-http\"\n")
	b.WriteString("    upstream_url: \"https://api.githubcopilot.com/mcp/\"\n")
	b.WriteString("    allow_private_upstream: false\n")
	if tofu {
		b.WriteString("    # Observe-then-Converge: review `wardcage audit verify` & `wardcage trust github`, then set to false\n")
		b.WriteString("    trust_on_first_use: true\n")
	} else {
		b.WriteString("    trust_on_first_use: false\n")
	}
	b.WriteString("    timeout_ms: 10000\n")
	b.WriteString("    # Marks external GitHub content as untrusted to enforce taint isolation & response fencing\n")
	b.WriteString("    untrusted_source: true\n")
	b.WriteString("    reverse_requests:\n")
	b.WriteString("      sampling: \"deny\"\n")
	b.WriteString("      elicitation: \"deny\"\n")
	b.WriteString("    # Enables OAuth 2.1 401 discovery by forwarding client Authorization headers\n")
	b.WriteString("    forward_client_auth: true\n")
	b.WriteString("    # Optional PAT mode (uncomment to inject a host PAT instead of OAuth 401 discovery):\n")
	b.WriteString("    # injected_secrets:\n")
	b.WriteString("    #   GITHUB_TOKEN: \"env:GITHUB_TOKEN\"\n")
	b.WriteString("    # auth_bearer_secret: \"GITHUB_TOKEN\"\n")
	b.WriteString("    allow_tools:\n")

	writeReadTool := func(name string) {
		fmt.Fprintf(b, "      - name: %s\n", strconv.Quote(name))
		b.WriteString("        risk_level: \"low\"\n")
		b.WriteString("        tags: [\"github_read\"]\n")
	}

	writeReadTool("get_issue")
	writeReadTool("list_issues")
	writeReadTool("get_pull_request")
	if tofu {
		writeReadTool("search_issues")
		writeReadTool("list_pull_requests")
		writeReadTool("get_file_contents")
	}

	b.WriteString("      - name: \"create_issue_comment\"\n")
	b.WriteString("        risk_level: \"high\"\n")
	b.WriteString("        tags: [\"external_write\", \"network_egress\"]\n")
	b.WriteString("        require_hitl: true\n")
}

type snippetServer struct {
	ID      string
	Command string
	Args    []string
	URL     string
}

func buildSnippetServers(presets []string, binaryPath, configPath, workspace string) []snippetServer {
	command := strings.TrimSpace(binaryPath)
	if command == "" {
		command = "wardcage"
	}
	servers := make([]snippetServer, 0, len(presets))
	for _, p := range presets {
		switch p {
		case PresetFilesystem:
			servers = append(servers, snippetServer{
				ID:      PresetFilesystem,
				Command: command,
				Args: []string{
					"wrap",
					"--config", configPath,
					"--server-id", PresetFilesystem,
					"--workspace-root", workspace,
					"--",
					"npx", "-y", "@modelcontextprotocol/server-filesystem", workspace,
				},
			})
		case PresetGit:
			servers = append(servers, snippetServer{
				ID:      PresetGit,
				Command: command,
				Args: []string{
					"wrap",
					"--config", configPath,
					"--server-id", PresetGit,
					"--workspace-root", workspace,
					"--",
					"uvx", "mcp-server-git", "--repository", workspace,
				},
			})
		case PresetGitHub:
			servers = append(servers, snippetServer{
				ID:  PresetGitHub,
				URL: fmt.Sprintf("http://%s/mcp/%s", config.DefaultListen, PresetGitHub),
			})
		}
	}
	return servers
}

func renderClientSnippets(presets []string, client, binaryPath, configPath, workspace string, isZH bool) (string, error) {
	if client == ClientNone {
		return "", nil
	}

	servers := buildSnippetServers(presets, binaryPath, configPath, workspace)
	jsonSnippet, err := renderJSONMCPServers(servers)
	if err != nil {
		return "", err
	}
	tomlSnippet := renderTOMLMCPServers(servers)

	var b strings.Builder
	switch client {
	case ClientClaude:
		if isZH {
			b.WriteString("--- Claude Code（复制到项目 .mcp.json 或 ~/.claude.json）---\n")
		} else {
			b.WriteString("--- Claude Code (.mcp.json or ~/.claude.json) ---\n")
		}
		b.WriteString(jsonSnippet)
		b.WriteString("\n")
	case ClientCursor:
		if isZH {
			b.WriteString("--- Cursor（复制到 ~/.cursor/mcp.json 或 .cursor/mcp.json）---\n")
		} else {
			b.WriteString("--- Cursor (~/.cursor/mcp.json or .cursor/mcp.json) ---\n")
		}
		b.WriteString(jsonSnippet)
		b.WriteString("\n")
	case ClientCodex:
		if isZH {
			b.WriteString("--- Codex CLI（复制到 ~/.codex/config.toml）---\n")
		} else {
			b.WriteString("--- Codex CLI (~/.codex/config.toml) ---\n")
		}
		b.WriteString(tomlSnippet)
	case ClientAll:
		if isZH {
			b.WriteString("--- Claude Code（.mcp.json / ~/.claude.json）或 Cursor（~/.cursor/mcp.json）---\n")
		} else {
			b.WriteString("--- Claude Code (.mcp.json or ~/.claude.json) / Cursor (~/.cursor/mcp.json) ---\n")
		}
		b.WriteString(jsonSnippet)
		b.WriteString("\n\n")
		if isZH {
			b.WriteString("--- Codex CLI（~/.codex/config.toml）---\n")
		} else {
			b.WriteString("--- Codex CLI (~/.codex/config.toml) ---\n")
		}
		b.WriteString(tomlSnippet)
	}
	return b.String(), nil
}

func renderJSONMCPServers(servers []snippetServer) (string, error) {
	// Render deterministically in canonical preset order without escaping HTML characters.
	var buf bytes.Buffer
	buf.WriteString("{\n  \"mcpServers\": {\n")
	for i, srv := range servers {
		fmt.Fprintf(&buf, "    %s: {\n", strconv.Quote(srv.ID))
		if srv.URL != "" {
			fmt.Fprintf(&buf, "      \"url\": %s\n", strconv.Quote(srv.URL))
		} else {
			fmt.Fprintf(&buf, "      \"command\": %s,\n", strconv.Quote(srv.Command))
			buf.WriteString("      \"args\": ")
			argsJSON, err := marshalCompactJSON(srv.Args)
			if err != nil {
				return "", err
			}
			buf.WriteString(argsJSON)
			buf.WriteString("\n")
		}
		buf.WriteString("    }")
		if i+1 < len(servers) {
			buf.WriteString(",")
		}
		buf.WriteString("\n")
	}
	buf.WriteString("  }\n}")

	// Verify emitted snippet is strictly valid JSON.
	if !json.Valid(buf.Bytes()) {
		return "", errors.New("internal error: generated invalid JSON client snippet")
	}
	return buf.String(), nil
}

func marshalCompactJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSuffix(buf.String(), "\n"), nil
}

func renderTOMLMCPServers(servers []snippetServer) string {
	var b strings.Builder
	for i, srv := range servers {
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "[mcp_servers.%s]\n", srv.ID)
		if srv.URL != "" {
			fmt.Fprintf(&b, "url = %s\n", strconv.Quote(srv.URL))
			continue
		}
		fmt.Fprintf(&b, "command = %s\n", strconv.Quote(srv.Command))
		b.WriteString("args = [\n")
		for _, a := range srv.Args {
			fmt.Fprintf(&b, "  %s,\n", strconv.Quote(a))
		}
		b.WriteString("]\n")
	}
	return b.String()
}

func renderNextSteps(presets []string, mode, configPath string, isZH bool) string {
	hasGitHub := false
	for _, p := range presets {
		if p == PresetGitHub {
			hasGitHub = true
			break
		}
	}

	var b strings.Builder
	if isZH {
		b.WriteString("后续 30 秒上手步骤 (Next 30s steps):\n")
	} else {
		b.WriteString("Next 30s steps:\n")
	}
	step := 1

	if hasGitHub {
		if isZH {
			fmt.Fprintf(&b, "  %d. 启动控制面守护进程（GitHub 默认支持 OAuth 401 自动发现；若使用 PAT 模式请先导出 GITHUB_TOKEN）：\n", step)
			fmt.Fprintf(&b, "     wardcage daemon --config %s\n", quoteShellArg(configPath))
			fmt.Fprintf(&b, "     （或单独启动 Streamable HTTP 代理：wardcage proxy --config %s）\n", quoteShellArg(configPath))
		} else {
			fmt.Fprintf(&b, "  %d. Start the daemon (GitHub supports OAuth 401 discovery by default; export GITHUB_TOKEN only for PAT mode):\n", step)
			fmt.Fprintf(&b, "     wardcage daemon --config %s\n", quoteShellArg(configPath))
			fmt.Fprintf(&b, "     (Or run standalone HTTP proxy: wardcage proxy --config %s)\n", quoteShellArg(configPath))
		}
	} else {
		if isZH {
			fmt.Fprintf(&b, "  %d. 启动控制面守护进程：\n", step)
			fmt.Fprintf(&b, "     wardcage daemon --config %s\n", quoteShellArg(configPath))
		} else {
			fmt.Fprintf(&b, "  %d. Start the control-plane daemon:\n", step)
			fmt.Fprintf(&b, "     wardcage daemon --config %s\n", quoteShellArg(configPath))
		}
	}
	step++

	if isZH {
		fmt.Fprintf(&b, "  %d. 将上方片段粘贴至你的 AI 客户端配置（本工具不会自动改动现有配置），然后打开 HITL 控制台：\n", step)
	} else {
		fmt.Fprintf(&b, "  %d. Paste the snippet above into your AI client config (never mutated automatically), then open the HITL UI:\n", step)
	}
	b.WriteString("     wardcage ui --open\n")
	step++

	if mode == ModeStrict {
		if isZH {
			fmt.Fprintf(&b, "  %d. 首次发现工具将进入 PENDING_TRUST，确认无误后显式信任工具指纹：\n", step)
		} else {
			fmt.Fprintf(&b, "  %d. After first tool discovery (PENDING_TRUST), explicitly approve trusted tool pins:\n", step)
		}
		for _, p := range presets {
			fmt.Fprintf(&b, "     wardcage trust %s\n", p)
		}
	} else {
		if isZH {
			fmt.Fprintf(&b, "  %d. 观察首日运行并验真审计账本，随后将 trust_on_first_use 收敛为 false：\n", step)
		} else {
			fmt.Fprintf(&b, "  %d. Observe your first runs, verify the audit ledger, then tighten trust_on_first_use -> false:\n", step)
		}
		b.WriteString("     wardcage audit verify\n")
		for _, p := range presets {
			fmt.Fprintf(&b, "     wardcage trust %s\n", p)
		}
	}
	step++

	if isZH {
		fmt.Fprintf(&b, "  %d. 对本机已有客户端配置执行只读安全体检：\n", step)
	} else {
		fmt.Fprintf(&b, "  %d. Run a read-only security audit on existing local client configs:\n", step)
	}
	b.WriteString("     wardcage scan --format terminal\n")

	return b.String()
}

func quoteShellArg(s string) string {
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, " \t\n\r\"'") {
		return strconv.Quote(s)
	}
	return s
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasDrivePrefix(p string) bool {
	return len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':'
}

func hasControlOrInvalidUTF8(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// GenerateManagedPolicy generates a complete managed.yaml policy from a ConfigScanReport,
// target security profile ("guarded" | "observe" | "strict"), and workspace root.
func GenerateManagedPolicy(report *scanner.ConfigScanReport, profile string, workspaceRoot string) (string, error) {
	var servers []scanner.ParsedServerInfo
	if report != nil {
		for _, f := range report.ScannedFiles {
			srvs, _, err := scanner.ParseClientConfigFile(f)
			if err != nil {
				return "", fmt.Errorf("parse scanned config %q: %w", f, err)
			}
			servers = append(servers, srvs...)
		}
	}
	return GenerateManagedPolicyFromServers(servers, profile, workspaceRoot)
}

// GenerateManagedPolicyFromServers generates a complete managed.yaml policy from discovered
// client MCP server entries, security profile ("guarded" | "observe" | "strict"), and workspace root.
func GenerateManagedPolicyFromServers(servers []scanner.ParsedServerInfo, profile string, workspaceRoot string) (string, error) {
	cfg, normProfile, normWS, err := buildManagedPolicyConfig(servers, profile, workspaceRoot)
	if err != nil {
		return "", err
	}

	var yamlBuf bytes.Buffer
	enc := yaml.NewEncoder(&yamlBuf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return "", fmt.Errorf("encode managed policy: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("close yaml encoder: %w", err)
	}

	var out strings.Builder
	out.WriteString("# WardCage managed policy (generated by `wardcage setup`)\n")
	fmt.Fprintf(&out, "# Profile: %s | Workspace: %s\n\n", normProfile, normWS)
	out.Write(yamlBuf.Bytes())
	return out.String(), nil
}

// MergeManagedPolicyFromServers 基于 yaml.Node 将新发现的 servers、allowed_workspace_roots 与
// 环境变量白名单增量合并进已存在的 managed.yaml，完整保留原文件注释及已有 server 的手写定制
// （allow_tools、cel_condition、injected_secrets、sandbox、upstream_url 等）。
// 当 updateProfile 为 true 时按 strict/deny 不降级原则更新 security.profile。
func MergeManagedPolicyFromServers(existingYAML []byte, servers []scanner.ParsedServerInfo, profile string, workspaceRoot string, updateProfile bool) (string, bool, error) {
	if len(bytes.TrimSpace(existingYAML)) == 0 {
		fresh, err := GenerateManagedPolicyFromServers(servers, profile, workspaceRoot)
		if err != nil {
			return "", false, err
		}
		return fresh, true, nil
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(existingYAML, &doc); err != nil {
		return "", false, fmt.Errorf("parse existing managed policy: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		fresh, err := GenerateManagedPolicyFromServers(servers, profile, workspaceRoot)
		if err != nil {
			return "", false, err
		}
		return fresh, true, nil
	}
	if doc.Kind != yaml.DocumentNode || doc.Content[0].Kind != yaml.MappingNode {
		return "", false, errors.New("existing managed policy must be a YAML mapping")
	}

	// 解析既有配置显式声明（不用 DefaultConfig 预填充，以准确识别是否显式处于 strict/deny）。
	var explicitCfg config.Config
	if err := yaml.Unmarshal(existingYAML, &explicitCfg); err != nil {
		return "", false, fmt.Errorf("unmarshal existing managed policy: %w", err)
	}

	discCfg, normProfile, _, err := buildManagedPolicyConfig(servers, profile, workspaceRoot)
	if err != nil {
		return "", false, err
	}

	rootMap := doc.Content[0]
	mutated := false

	existingProfile := strings.ToLower(strings.TrimSpace(explicitCfg.Security.Profile))
	existingAction := strings.ToLower(strings.TrimSpace(explicitCfg.Security.DefaultAction))
	isStrictOrDeny := existingProfile == ProfileStrict || existingAction == config.DefaultActionDeny

	secNode := ensureYAMLMapChild(rootMap, "security")
	if updateProfile {
		if normProfile == ProfileStrict {
			if setYAMLScalarProp(secNode, "profile", ProfileStrict, yaml.DoubleQuotedStyle) {
				mutated = true
			}
			if setYAMLScalarProp(secNode, "default_action", config.DefaultActionDeny, yaml.DoubleQuotedStyle) {
				mutated = true
			}
			if setYAMLBoolProp(secNode, "trust_on_first_use", false) {
				mutated = true
			}
		} else if !isStrictOrDeny {
			// 非 strict/deny 场景才允许更新为 guarded 或 observe，绝不从 strict/deny 降级。
			if existingProfile != normProfile {
				if setYAMLScalarProp(secNode, "profile", normProfile, yaml.DoubleQuotedStyle) {
					mutated = true
				}
			}
		}
	}

	// 增量追加新发现的 allowed_workspace_roots，保留既有目录项及其注释/顺序。
	if len(discCfg.Security.AllowedWorkspaceRoots) > 0 {
		rootsSeq := ensureYAMLSeqChild(secNode, "allowed_workspace_roots")
		existingRoots := make(map[string]bool, len(rootsSeq.Content))
		for _, item := range rootsSeq.Content {
			if item.Kind == yaml.ScalarNode {
				val := strings.TrimSpace(item.Value)
				if val != "" {
					existingRoots[val] = true
					if norm, nerr := normalizeAbsolutePath(val, "workspace"); nerr == nil {
						existingRoots[norm] = true
					}
				}
			}
		}
		for _, r := range discCfg.Security.AllowedWorkspaceRoots {
			if r == "" || existingRoots[r] {
				continue
			}
			existingRoots[r] = true
			rootsSeq.Style = 0
			rootsSeq.Content = append(rootsSeq.Content, &yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: r,
				Style: yaml.DoubleQuotedStyle,
			})
			mutated = true
		}
	}

	// 增量合并 servers：仅追加新 server 或对既有 server 补充新的环境变量白名单，保留所有手写定制。
	if len(discCfg.Servers) > 0 {
		serversMap := ensureYAMLMapChild(rootMap, "servers")
		existingServerNodes := make(map[string]*yaml.Node)
		for i := 0; i+1 < len(serversMap.Content); i += 2 {
			kNode := serversMap.Content[i]
			vNode := serversMap.Content[i+1]
			if kNode.Kind == yaml.ScalarNode {
				existingServerNodes[strings.TrimSpace(kNode.Value)] = vNode
			}
		}

		srvIDs := make([]string, 0, len(discCfg.Servers))
		for id := range discCfg.Servers {
			srvIDs = append(srvIDs, id)
		}
		slicesSort(srvIDs)

		for _, srvID := range srvIDs {
			discSrv := discCfg.Servers[srvID]
			if existingNode, ok := existingServerNodes[srvID]; ok {
				if existingNode.Kind != yaml.MappingNode {
					continue
				}
				if len(discSrv.ClientEnvAllowlist) > 0 {
					if mergeYAMLStringSeqProp(existingNode, "client_env_allowlist", discSrv.ClientEnvAllowlist) {
						mutated = true
					}
				}
				if len(discSrv.PassthroughEnv) > 0 {
					if mergeYAMLStringSeqProp(existingNode, "passthrough_env", discSrv.PassthroughEnv) {
						mutated = true
					}
				}
				if discSrv.UpstreamURL != "" && findYAMLMapValue(existingNode, "upstream_url") == nil {
					if setYAMLScalarProp(existingNode, "upstream_url", discSrv.UpstreamURL, yaml.DoubleQuotedStyle) {
						mutated = true
					}
				}
				continue
			}

			var valNode yaml.Node
			if err := valNode.Encode(discSrv); err != nil {
				return "", false, fmt.Errorf("encode server %q node: %w", srvID, err)
			}
			serversMap.Style = 0
			serversMap.Content = append(serversMap.Content,
				&yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: srvID,
				},
				&valNode,
			)
			mutated = true
		}
	}

	if !mutated {
		return string(existingYAML), false, nil
	}

	var yamlBuf bytes.Buffer
	enc := yaml.NewEncoder(&yamlBuf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return "", false, fmt.Errorf("encode merged managed policy: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", false, fmt.Errorf("close merged yaml encoder: %w", err)
	}

	checkCfg := config.DefaultConfig()
	if err := yaml.Unmarshal(yamlBuf.Bytes(), checkCfg); err != nil {
		return "", false, fmt.Errorf("validate merged managed policy parse: %w", err)
	}
	if err := checkCfg.Validate(); err != nil {
		return "", false, fmt.Errorf("validate merged managed policy: %w", err)
	}

	return yamlBuf.String(), true, nil
}

func buildManagedPolicyConfig(servers []scanner.ParsedServerInfo, profile string, workspaceRoot string) (*config.Config, string, string, error) {
	normProfile := strings.ToLower(strings.TrimSpace(profile))
	if normProfile == "" {
		normProfile = ProfileGuarded
	}
	var err error
	normProfile, err = NormalizeProfile(normProfile)
	if err != nil {
		return nil, "", "", err
	}

	normWS, err := NormalizeWorkspace(workspaceRoot)
	if err != nil {
		return nil, "", "", err
	}

	var cfg *config.Config
	switch normProfile {
	case ProfileGuarded:
		cfg = config.NewGuardedDefaultConfig()
	case ProfileObserve:
		cfg = config.NewGuardedDefaultConfig()
		cfg.Security.Profile = ProfileObserve
		cfg.Security.AllowIntraWorkspaceSymlinks = nil
	case ProfileStrict:
		cfg = config.DefaultConfig()
		tofu := false
		cfg.Security.Profile = ProfileStrict
		cfg.Security.DefaultAction = config.DefaultActionDeny
		cfg.Security.NamespacePrefix = false
		cfg.Security.NamespacePrefixMode = "auto"
		cfg.Security.TrustOnFirstUse = &tofu
	}

	rootSet := map[string]bool{normWS: true}
	roots := []string{normWS}
	addRoot := func(r string) {
		if r == "" || rootSet[r] {
			return
		}
		rootSet[r] = true
		roots = append(roots, r)
	}

	cfg.Security.TaintPolicy = config.TaintPolicyConfig{
		BlockTagsWhenTainted:       []string{"shell_exec"},
		RequireHitlTagsWhenTainted: []string{"write_fs", "git_write", "network_egress", "external_write"},
	}

	tofuPerServer := normProfile == ProfileGuarded || normProfile == ProfileObserve

	for _, srv := range servers {
		srvID := strings.TrimSpace(srv.Name)
		if srvID == "" {
			continue
		}

		origCmd, origArgs := unwrapCommandArgsForPolicy(srv.Command, srv.Args)
		var allowlistKeys, passthroughKeys []string
		for k, v := range srv.Env {
			if strings.TrimSpace(k) == "" {
				continue
			}
			if scanner.IsSecretPlaceholder(v) || scanner.IsPlaintextSecretEntry(k, v) {
				allowlistKeys = append(allowlistKeys, k)
			} else {
				passthroughKeys = append(passthroughKeys, k)
			}
		}

		existing, hasExisting := cfg.Servers[srvID]

		if origCmd == "" && srv.URL != "" {
			if scanner.IsWrappedHTTPURL(srv.URL) {
				if !hasExisting {
					continue
				}
				existing.ClientEnvAllowlist = mergeSortedUnique(existing.ClientEnvAllowlist, allowlistKeys)
				existing.PassthroughEnv = mergeSortedUnique(existing.PassthroughEnv, passthroughKeys)
				cfg.Servers[srvID] = existing
				continue
			}
			if hasExisting {
				existing.ClientEnvAllowlist = mergeSortedUnique(existing.ClientEnvAllowlist, allowlistKeys)
				existing.PassthroughEnv = mergeSortedUnique(existing.PassthroughEnv, passthroughKeys)
				if strings.TrimSpace(existing.UpstreamURL) == "" {
					existing.Transport = "streamable-http"
					existing.UpstreamURL = srv.URL
				}
				cfg.Servers[srvID] = existing
				continue
			}
			sc := config.ServerConfig{
				Transport:            "streamable-http",
				UpstreamURL:          srv.URL,
				AllowPrivateUpstream: false,
				TrustOnFirstUse:      tofuPerServer,
				TimeoutMs:            10000,
				UntrustedSource:      true,
				ForwardClientAuth:    true,
				ReverseRequests: config.ReverseRequestsConfig{
					Sampling:    "deny",
					Elicitation: "deny",
				},
				ClientEnvAllowlist: mergeSortedUnique(nil, allowlistKeys),
				PassthroughEnv:     mergeSortedUnique(nil, passthroughKeys),
			}
			cfg.Servers[srvID] = sc
			continue
		}

		if hasExisting {
			existing.ClientEnvAllowlist = mergeSortedUnique(existing.ClientEnvAllowlist, allowlistKeys)
			existing.PassthroughEnv = mergeSortedUnique(existing.PassthroughEnv, passthroughKeys)
			// 同名 server 在多项目配置中出现时，仍需继续推断并聚合各项目的本地工作区根目录。
			if config.IsLocalResourceServer(srvID, existing) || looksLikeLocalMCPPackage(origCmd, origArgs) {
				inferredRoots := inferServerWorkspaceRoots(origArgs, normWS)
				for _, r := range inferredRoots {
					addRoot(r)
				}
				if strings.TrimSpace(existing.WorkspaceRoot) == "" && len(inferredRoots) > 0 {
					existing.WorkspaceRoot = inferredRoots[0]
				}
			}
			cfg.Servers[srvID] = existing
			continue
		}

		sc := config.ServerConfig{
			Transport:       "stdio",
			TrustOnFirstUse: tofuPerServer,
			TimeoutMs:       config.DefaultServerTimeoutMs,
			UntrustedSource: isUntrustedServerEntry(srvID, origCmd, origArgs),
			Sandbox: config.SandboxConfig{
				Mode: "os",
			},
			ReverseRequests: config.ReverseRequestsConfig{
				Sampling:    "deny",
				Elicitation: "deny",
			},
			ClientEnvAllowlist: mergeSortedUnique(nil, allowlistKeys),
			PassthroughEnv:     mergeSortedUnique(nil, passthroughKeys),
		}

		if config.IsLocalResourceServer(srvID, sc) || looksLikeLocalMCPPackage(origCmd, origArgs) {
			inferredRoots := inferServerWorkspaceRoots(origArgs, normWS)
			sc.WorkspaceRoot = inferredRoots[0]
			for _, r := range inferredRoots {
				addRoot(r)
			}
		}

		cfg.Servers[srvID] = sc
	}

	cfg.Security.AllowedWorkspaceRoots = roots
	if err := cfg.Validate(); err != nil {
		return nil, "", "", fmt.Errorf("validate managed policy: %w", err)
	}
	return cfg, normProfile, normWS, nil
}

func findYAMLMapValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Kind == yaml.ScalarNode && m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func ensureYAMLMapChild(parent *yaml.Node, key string) *yaml.Node {
	if existing := findYAMLMapValue(parent, key); existing != nil && existing.Kind == yaml.MappingNode {
		existing.Style = 0
		return existing
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Kind == yaml.ScalarNode && parent.Content[i].Value == key {
			parent.Content[i+1] = child
			return child
		}
	}
	parent.Style = 0
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		child,
	)
	return child
}

func ensureYAMLSeqChild(parent *yaml.Node, key string) *yaml.Node {
	if existing := findYAMLMapValue(parent, key); existing != nil && existing.Kind == yaml.SequenceNode {
		existing.Style = 0
		return existing
	}
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for i := 0; i+1 < len(parent.Content); i += 2 {
		if parent.Content[i].Kind == yaml.ScalarNode && parent.Content[i].Value == key {
			parent.Content[i+1] = seq
			return seq
		}
	}
	parent.Style = 0
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		seq,
	)
	return seq
}

func setYAMLScalarProp(parent *yaml.Node, key, value string, style yaml.Style) bool {
	if existing := findYAMLMapValue(parent, key); existing != nil {
		if existing.Kind == yaml.ScalarNode && existing.Value == value {
			return false
		}
		existing.Kind = yaml.ScalarNode
		existing.Tag = "!!str"
		existing.Value = value
		existing.Style = style
		return true
	}
	parent.Style = 0
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value, Style: style},
	)
	return true
}

func setYAMLBoolProp(parent *yaml.Node, key string, value bool) bool {
	strVal := "false"
	if value {
		strVal = "true"
	}
	if existing := findYAMLMapValue(parent, key); existing != nil {
		if existing.Kind == yaml.ScalarNode && strings.EqualFold(existing.Value, strVal) {
			return false
		}
		existing.Kind = yaml.ScalarNode
		existing.Tag = "!!bool"
		existing.Value = strVal
		existing.Style = 0
		return true
	}
	parent.Style = 0
	parent.Content = append(parent.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strVal},
	)
	return true
}

func mergeYAMLStringSeqProp(parent *yaml.Node, key string, additions []string) bool {
	if len(additions) == 0 {
		return false
	}
	seq := ensureYAMLSeqChild(parent, key)
	seen := make(map[string]bool, len(seq.Content))
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && item.Value != "" {
			seen[item.Value] = true
		}
	}
	changed := false
	for _, add := range additions {
		if add == "" || seen[add] {
			continue
		}
		seen[add] = true
		seq.Style = 0
		seq.Content = append(seq.Content, &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: add,
			Style: yaml.DoubleQuotedStyle,
		})
		changed = true
	}
	return changed
}

func unwrapCommandArgsForPolicy(command string, args []string) (string, []string) {
	if !scanner.IsWrappedWithWardCage(command, args) {
		return command, args
	}
	for i := 0; i < len(args); i++ {
		if args[i] == "--" && i+1 < len(args) {
			return args[i+1], args[i+2:]
		}
	}
	return command, args
}

func isUntrustedServerEntry(serverID, command string, args []string) bool {
	if config.IsKnownUntrustedExternalServer(serverID) {
		return true
	}
	if config.IsKnownUntrustedExternalServer(command) {
		return true
	}
	for _, a := range args {
		if strings.HasPrefix(a, "@") || strings.Contains(strings.ToLower(a), "mcp-server-") || strings.Contains(strings.ToLower(a), "server-") {
			if config.IsKnownUntrustedExternalServer(a) {
				return true
			}
		}
	}
	return false
}

func looksLikeLocalMCPPackage(command string, args []string) bool {
	parts := append([]string{command}, args...)
	for _, p := range parts {
		lower := strings.ToLower(strings.TrimSpace(p))
		if strings.Contains(lower, "server-filesystem") ||
			strings.Contains(lower, "mcp-server-git") ||
			strings.Contains(lower, "mcp-server-sqlite") {
			return true
		}
	}
	return false
}

func inferServerWorkspaceRoot(args []string, fallbackWS string) string {
	roots := inferServerWorkspaceRoots(args, fallbackWS)
	return roots[0]
}

func inferServerWorkspaceRoots(args []string, fallbackWS string) []string {
	var roots []string
	seen := make(map[string]bool)
	addCandidate := func(raw string) {
		a := strings.TrimSpace(raw)
		if a == "" || strings.HasPrefix(a, "@") || isBroadRootToken(a) {
			return
		}
		if strings.HasPrefix(a, "/") || hasDrivePrefix(a) {
			// Skip common package entry scripts; only keep directory-like paths.
			ext := strings.ToLower(filepath.Ext(a))
			if ext == ".js" || ext == ".ts" || ext == ".mjs" || ext == ".cjs" || ext == ".py" || ext == ".exe" || ext == ".db" || ext == ".sqlite" {
				return
			}
			if norm, err := normalizeAbsolutePath(a, "server workspace"); err == nil {
				if !seen[norm] {
					seen[norm] = true
					roots = append(roots, norm)
				}
			}
		}
	}

	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			if _, val, ok := strings.Cut(a, "="); ok {
				addCandidate(val)
			}
			continue
		}
		addCandidate(a)
	}
	if len(roots) == 0 {
		return []string{fallbackWS}
	}
	return roots
}

func isBroadRootToken(a string) bool {
	switch a {
	case "/", "/*", `\`, `\\`, "~", "~/", `~\`, "~/*", "$HOME", "${HOME}", "$HOME/", "${HOME}/", "%USERPROFILE%", "%HOME%":
		return true
	}
	if len(a) >= 2 && len(a) <= 3 && isASCIIAlpha(a[0]) && a[1] == ':' {
		if len(a) == 2 || a[2] == '\\' || a[2] == '/' {
			return true
		}
	}
	return false
}

func mergeSortedUnique(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, s := range a {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range b {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slicesSort(out)
	return out
}

func slicesSort(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}
