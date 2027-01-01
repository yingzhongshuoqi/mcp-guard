---
name: wardcage-setup
description: Safely onboard, audit, verify, and troubleshoot MCP client configurations with WardCage using non-interactive CLI workflows.
---

# WardCage Automated Setup & Diagnostics Skill

Use this skill when protecting local AI coding agent MCP servers across the 8 supported client families (`claude` [Claude Desktop & Claude Code], `cursor`, `vscode`, `windsurf`, `codex`, `opencode`, `antigravity`, `hermes`) or diagnosing WardCage gateway issues.

## Core Workflow

1. **Discover & Audit (Read-Only)**:
   ```bash
   wardcage scan --non-interactive --json
   wardcage status --non-interactive --json
   ```
   Inspect `scan_summary`, `total_findings`, `lethal_trifecta`, `plaintext_secret_warnings`, and per-client protection state without touching disk.

2. **One-Command Automated Protection**:
   ```bash
   wardcage setup --non-interactive --profile guarded --json
   ```
   - On first run, generates `~/.wardcage/managed.yaml`; on reruns, performs **incremental merge** preserving manual `allow_tools` / `cel_condition` / `sandbox` customizations and YAML comments (use `--force-reset` only if explicitly requested by the user to overwrite from scratch). Never overwrites hand-written `wardcage.yaml`.
   - Atomically wraps local STDIO MCP servers and merges native hooks with SHA-256 rollback snapshots.
   - Remote `streamable-http` server URLs are **left untouched by default** (only hinted); pass `--wrap-remote` only when the user wants remote HTTP traffic routed via `http://127.0.0.1:<port>/mcp/<server_id>` (recorded as `upstream_url` for deterministic `unwrap` / `disable` restoration).
   - Use `--client <name>` to scope to one client, `--dry-run --include-diff` to preview diffs, or `--probe-timeout <duration>` to adjust handshake probing (`npx`/`uvx`/`bunx`/`pnpx` default to `15s`, others `5s`).

3. **Verify Health, Policy & Audit Logs**:
   ```bash
   wardcage doctor --json
   wardcage policy validate --json
   wardcage config show --effective --json
   ```
   - `doctor` runs 8 health checks (`binary_path`, `daemon_health`, `policy_config`, `client_configs`, `windows_compat`, `live_probe`, `audit_ledger`, `env_reachability`). Exit codes: `0` = healthy, `1` = runtime/ledger error, `2` = bad flags, `3` = warning/probe issue, `4` = manual action required.
   - Run `wardcage doctor --fix --json` to repair stale wrapped binary paths.
   - Run `wardcage doctor --probe --json` for bounded live MCP `initialize` + `tools/list` checks.
   - Simulate tool evaluation without execution: `wardcage policy explain --server <id> --tool <name> --args '{}' --json`.
   - Query recent denials or audit events: `wardcage logs --limit 20 --json` (or `wardcage audit query --json`).
   - Inspect pending approvals or active taints (read-only): `wardcage hitl list --json` and `wardcage taint list --json`.

4. **Rollback, Hot Reload or Converge Least-Privilege Policy**:
   - Undo a transaction atomically: `wardcage rollback --tx <tx_id> --non-interactive --json`
   - Temporarily unwrap without losing `managed.yaml` or `ledger.db`: `wardcage disable --non-interactive --json` (pass `--wrap-remote` on `unwrap` if remote HTTP URLs were wrapped standalone)
   - Hot-reload daemon & subscribed wrappers after policy edits: `wardcage daemon reload --json`
   - Preview or apply a single tool allowlist addition safely: `wardcage policy allow --server <id> --tool <name> --json` (add `--apply` only after user confirmation)
   - Harden observed tool calls to `strict` allowlist:
     `wardcage policy suggest --non-interactive --json`
     `wardcage policy converge --apply --non-interactive --json`

## Hard Safety Rules

- **NEVER manually edit** client `.json`, `.jsonc`, or `.toml` MCP configs (`claude_desktop_config.json`, `mcp_config.json`, `config.toml`, `opencode.jsonc`, `settings.json`, `hooks.json`). Always let `wardcage setup`, `wardcage wrap-config`, `wardcage disable`, `wardcage unwrap`, or `wardcage rollback` mutate them transactionally.
- **NEVER run `wardcage trust --force`**, **`wardcage taint clear --confirm`**, or **`wardcage hitl approve`** automatically without explicit user inspection and approval (inspect schema diff via `wardcage trust --diff <server_id>` first; `taint clear` requires explicit human audit `--reason` and `--confirm`).
- **NEVER extract or print `#token=` control-plane URLs** into agent logs or JSON outputs; instruct the user to run `wardcage ui --open` or `wardcage hitl watch` when HITL approval is required.
- If `wardcage` reports `KILLED` state, stop and instruct the user to review the incident before running `wardcage daemon resume`.
