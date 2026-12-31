# Native IDE Hooks & CI/SARIF Integration Guide

> **Brand Transition Note**: **WardCage** was formerly known as **MCP-Guard** (`v0.2.x`). Starting in `v0.3.0`, the CLI, configuration, and action defaults use `wardcage` (`wardcage.yaml`, `WARDCAGE_*`, `wardcage.sarif`), while seamlessly preserving 2-minor-version compatibility for `mcp-guard.yaml`, `~/.mcp-guard`, `MCP_GUARD_*`, and the `mcp-guard` alias. See [`SECURITY.md`](../SECURITY.md) for disclosure SLAs and our Privacy & Zero-Telemetry Pledge.

WardCage can protect AI Coding Agents both **at the transport layer** (`wardcage wrap` / `wardcage proxy`) and **natively inside IDE lifecycle hooks** (`wardcage hook`), as well as **in CI/CD pipelines** (`wardcage scan --format sarif` + GitHub Action).

---

## 1. How Native Hook Mode Works

`wardcage hook <claude-code|cursor>` is a lightweight, zero-Daemon, sub-10ms policy and redaction evaluator that reads a single JSON hook payload from `stdin` (bounded to 4 MiB) and writes a single-line JSON verdict to `stdout`.

### Security Checks Performed

1. **Pre-execution (`PreToolUse` / `beforeMCPExecution`)**:
   - **Tool & Server Resolution**: Maps `mcp__<server>__<tool>`, `<server>__<tool>`, explicit `server_name`, or unique `allow_tools` matches to the configured server policy.
   - **Deterministic Policy Engine**: Enforces `security.default_action` (default `"deny"`), JSON Schema validation, `cel_condition`, `DestructiveHint` elevation, and undeclared risk-floor inference.
   - **Secondary Classifier (`classifier_hook`)**: Runs the configured `HeuristicClassifier` or SSRF-hardened `WebhookClassifier` when enabled.
   - **Layer 1 Path Traversal Gate**: Validates declared `path_arg_fields` (and common path keys like `path`, `file_path`, `dir`, `uri`, `repo_path` when `allowed_workspace_roots` or `path_prefixes` are configured) via `ValidateLocalPath`, `ValidateFileURI`, and `PreForwardCheck` — rejecting `..`, UNC paths, Windows ADS, double-encoded `file://` traversal, and symlinks with `"deny"`.
   - **Inbound Secret Leak Check**: Scans `tool_input` using per-entry resolved `injected_secrets` (unset `env:VAR` entries are skipped cleanly without dropping literal secrets or other present `env:VAR` entries) plus standard token patterns (`AKIA...`, `ghp_...`, `github_pat_...`, `sk-...`, `ops_...`).
   - **HITL Escalation (`ask`)**: Escalates to `"ask"` whenever `require_hitl: true` or `risk_level` is `"high"` or `"critical"` (regardless of `default_action`), after path and secret checks pass.
2. **Post-execution (`PostToolUse` / `afterMCPExecution`)**:
   - **Secret Redaction**: Replaces matched managed secrets and standard token patterns in `tool_response` / `result_json` with `[REDACTED_BY_WARDCAGE]`.
   - **Invisible / Bidi Unicode Stripping**: Strips zero-width characters, Bidi overrides (`U+202E`), Unicode Tag blocks (`U+E0001..U+E007F`), and variation selectors.
   - **Poisoning & Prompt-Injection Check**: Detects sensitive-path + hidden-instruction cues, cross-server shadowing cues, split-field poisoning, and closing-fence escape attempts (`[/MCP_UNTRUSTED_DATA]`).
   - **Untrusted Data Fencing**: Wraps responses from `untrusted_source: true` servers, `untrusted_read` tools, or flagged alerts inside `[MCP_UNTRUSTED_DATA server="..." tool="..."]...[/MCP_UNTRUSTED_DATA]`.

### Config Discovery & Exit Codes

- Configuration is loaded in standard order: `--config <path>` → `WARDCAGE_CONFIG` (fallback `MCP_GUARD_CONFIG`) → `./wardcage.yaml` → `./.wardcage.yaml` → `./mcp-guard.yaml` → `./.mcp-guard.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/mcp-guard.yaml` → `~/.mcp-guard/mcp-guard.yaml` → built-in secure defaults (`default_action: deny`).
- **Exit `0`**: Valid evaluation; `stdout` contains pure single-line JSON (zero stdout pollution; any legacy deprecation notices are emitted strictly to `stderr`).
- **Exit `2`**: Invalid CLI arguments, unsupported `--event`, missing `tool_name`, or malformed/oversized `stdin` JSON (error written to `stderr`).
- **Exit `1`**: Invalid `--config` file or policy compilation failure (error written to `stderr`).

---

## 2. Claude Code Plugin & Hooks

### Option A: Repository Plugin Manifest (`.claude-plugin/plugin.json`)

This repository ships [`.claude-plugin/plugin.json`](../.claude-plugin/plugin.json), which wires `PreToolUse` and `PostToolUse` for all MCP tools (`matcher: "mcp__.*"`) directly to `wardcage`:

```json
{
  "name": "wardcage",
  "version": "0.4.0",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "wardcage hook claude-code --event PreToolUse --default-profile guarded"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "wardcage hook claude-code --event PostToolUse --default-profile guarded"
          }
        ]
      }
    ]
  }
}
```

Ensure `wardcage` is installed on your `PATH` (or replace `"wardcage"` with its absolute binary path), and place `wardcage.yaml` in your project root or `~/.wardcage/wardcage.yaml`.

### Option B: Manual `~/.claude/settings.json` (or `.claude/settings.json`)

You can also register the hooks directly in Claude Code settings (with an explicit `--config` path if desired):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "wardcage hook claude-code --event PreToolUse --config /path/to/wardcage.yaml"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "wardcage hook claude-code --event PostToolUse --config /path/to/wardcage.yaml"
          }
        ]
      }
    ]
  }
}
```

> **Tip**: To also guard Claude Code's built-in tools or custom tool names without the `mcp__` prefix, change `"matcher"` from `"mcp__.*"` to `".*"` and add matching `allow_tools` entries in `wardcage.yaml`.

### Example Claude Code Hook Output

`PreToolUse` (`allow` / `deny` / `ask`):

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"WardCage requires human confirmation for tool \"write_file\" (server=\"filesystem\", risk_level=high) [require_hitl=true]"}}
```

`PostToolUse` (when secret leak, invisible Unicode, poisoning, or `untrusted_source` triggers):

```json
{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"WardCage redacted secret leak (SECRET_PATTERN_GITHUB_TOKEN)\n[MCP_UNTRUSTED_DATA server=\"github\" tool=\"get_issue\"]\nIssue body: [REDACTED_BY_WARDCAGE]\n[/MCP_UNTRUSTED_DATA]"},"wardcage":{"redacted":true,"secret_leaks":[{"server_id":"github","session_id":"s1","method":"hook/PostToolUse","rule_id":"SECRET_PATTERN_GITHUB_TOKEN","json_path":"$.body"}],"invisible_chars_stripped":false,"poisoning_detected":false,"sanitized_response":{"body":"Issue body: [REDACTED_BY_WARDCAGE]"}}}
```

---

## 3. Cursor Hooks (`hooks.json`) & Setup

Cursor invokes `beforeMCPExecution` before executing an MCP tool and `afterMCPExecution` after receiving the tool result.

### Global (`~/.cursor/hooks.json`) or Project (`.cursor/hooks.json`)

```json
{
  "version": 1,
  "hooks": {
    "beforeMCPExecution": [
      {
        "command": "wardcage hook cursor --event beforeMCPExecution"
      }
    ],
    "afterMCPExecution": [
      {
        "command": "wardcage hook cursor --event afterMCPExecution"
      }
    ]
  }
}
```

If your `wardcage.yaml` is not in the workspace root or `~/.wardcage/wardcage.yaml`, pass `--config /abs/path/to/wardcage.yaml` (or set `WARDCAGE_CONFIG`).

### Example Cursor Hook Output

`beforeMCPExecution` (`allow` / `deny` / `ask`):

```json
{"permission":"deny","user_message":"protocol error -32015: path \"../etc/passwd\" is outside allowed workspace roots","agent_message":"protocol error -32015: path \"../etc/passwd\" is outside allowed workspace roots"}
```

`afterMCPExecution` (handles both JSON-string and object `result_json`):

```json
{"continue":true,"user_message":"WardCage redacted secret leak (MANAGED_SECRET)","agent_message":"WardCage redacted secret leak (MANAGED_SECRET)\n[MCP_UNTRUSTED_DATA server=\"fs\" tool=\"read_file\"]\n{\"token\":\"[REDACTED_BY_WARDCAGE]\"}\n[/MCP_UNTRUSTED_DATA]","wardcage":{"redacted":true,"secret_leaks":[{"server_id":"fs","session_id":"conv-1","method":"hook/afterMCPExecution","rule_id":"MANAGED_SECRET","json_path":"$.token"}],"invisible_chars_stripped":false,"poisoning_detected":false,"sanitized_result_json":"{\"token\":\"[REDACTED_BY_WARDCAGE]\"}"}}
```

### Combining Hooks with Transport Wrapping (`wrap-config`)

IDE hooks provide lightweight pre/post checks inside the host editor, while `wardcage wrap-config` wraps the underlying MCP server process with full stateful session taint tracking, RFC 8785 JCS rug-pull pinning, OS/Docker sandboxing, and tamper-evident SQLite WAL audit logs:

```bash
# Preview wrapping all detected AI coding clients (Claude, Cursor, VS Code, Windsurf, Codex, OpenCode)
wardcage wrap-config --client cursor --dry-run

# Apply atomically with timestamped backup (.wardcage.bak)
wardcage wrap-config --client cursor --config ./wardcage.yaml

# Revert losslessly anytime (also recognizes legacy mcp-guard wrap & .mcp-guard.bak)
wardcage unwrap --client cursor
```

---

## 4. GitHub Actions & OASIS SARIF 2.1.0 CI Integration

Use the official composite GitHub Action (`action.yml`) together with `github/codeql-action/upload-sarif@v4` to audit repository MCP configurations (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `opencode.json`/`opencode.jsonc`) on every push and pull request.

### Workflow Example (`.github/workflows/mcp-security.yml`)

```yaml
name: MCP Security Scan

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  wardcage-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Scan MCP configs with WardCage
        id: mcp-scan
        uses: yingzhongshuoqi/wardcage@v0.4.0
        with:
          sarif-file: wardcage.sarif
          fail-on: high
          workspace: .

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.mcp-scan.outputs.sarif-file }}
```

### Action Inputs & Outputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `version` | `latest` | Release tag (`v0.4.0`), `latest`, or `source` (builds from the action repository). |
| `sarif-file` | `wardcage.sarif` | Output path for the OASIS SARIF 2.1.0 report. |
| `fail-on` | `high` | Fail threshold: `none`, `low`, `medium`, `high`, or `critical`. |
| `workspace` | `.` | Workspace root scanned for project-local MCP configs (isolated from host home). |
| `paths` | `""` | Optional comma-separated explicit config file paths to scan. |

| Output | Description |
| :--- | :--- |
| `sarif-file` | Path to the generated SARIF 2.1.0 file. |
| `findings-count` | Total number of findings detected across scanned configs. |

### Local CLI Equivalent

```bash
# Scan only the current workspace and emit OASIS SARIF 2.1.0, failing on HIGH or CRITICAL findings
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif
```

Findings covered include `PLAINTEXT_SECRET`, `BROAD_ROOT_MOUNT`, `UNWRAPPED_SERVER`, and cross-server `LETHAL_TRIFECTA_RISK` (when unwrapped servers simultaneously expose private data, untrusted external content, and exfiltration/execution sinks).
