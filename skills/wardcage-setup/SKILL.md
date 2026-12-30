---
name: wardcage-setup
description: Safely onboard, audit, verify, and troubleshoot MCP client configurations with WardCage using non-interactive CLI workflows.
---

# WardCage Automated Setup & Diagnostics Skill

Use this skill when protecting local AI coding agent MCP servers (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Codex, OpenCode, Antigravity, Hermes) or diagnosing WardCage gateway issues.

## Core Workflow

1. **Discover & Audit (Read-Only)**:
   ```bash
   wardcage scan --non-interactive --json
   ```
   Inspect `scan_summary`, `total_findings`, `lethal_trifecta`, and `plaintext_secret_warnings` without touching disk.

2. **One-Command Automated Protection**:
   ```bash
   wardcage setup --non-interactive --profile guarded --json
   ```
   - Generates `~/.wardcage/managed.yaml` (preserving any existing hand-written `wardcage.yaml`).
   - Atomically wraps local STDIO MCP servers and merges native hooks with SHA-256 rollback snapshots.
   - Use `--client <name>` to scope to one client, or `--dry-run --include-diff` to preview diffs first.

3. **Verify Health & Live Probes**:
   ```bash
   wardcage doctor --json
   ```
   - Exit codes: `0` = healthy, `1` = runtime/ledger error, `2` = bad flags, `3` = warning/probe issue, `4` = manual action required.
   - Run `wardcage doctor --fix --json` to repair stale wrapped binary paths.
   - Run `wardcage doctor --probe --json` for bounded 5s MCP `initialize` + `tools/list` checks.

4. **Rollback or Converge Least-Privilege Policy**:
   - Undo a transaction atomically: `wardcage rollback --tx <tx_id> --non-interactive --json`
   - Temporarily unwrap without losing `managed.yaml` or `ledger.db`: `wardcage disable --non-interactive --json`
   - Harden observed tool calls to `strict` allowlist:
     `wardcage policy suggest --non-interactive --json`
     `wardcage policy converge --apply --non-interactive --json`

## Hard Safety Rules

- **NEVER manually edit** client `.json`, `.jsonc`, or `.toml` MCP configs (`claude_desktop_config.json`, `mcp_config.json`, `config.toml`, `opencode.jsonc`, `settings.json`, `hooks.json`). Always let `wardcage setup`, `wardcage wrap-config`, `wardcage disable`, or `wardcage rollback` mutate them transactionally.
- **NEVER run `wardcage trust --force`** or clear session taint automatically without explicit user inspection and approval of the schema diff (`wardcage trust --diff <server_id>`).
- **NEVER extract or print `#token=` control-plane URLs** into agent logs or JSON outputs; instruct the user to run `wardcage ui --open` when HITL approval is required.
- If `wardcage` reports `KILLED` state, stop and instruct the user to review the incident before running `wardcage daemon resume`.
