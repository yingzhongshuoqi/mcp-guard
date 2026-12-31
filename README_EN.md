# WardCage

[简体中文](README.md) | **English** | [Security & Privacy Pledge (SECURITY.md)](SECURITY.md)

> **Formerly MCP-Guard — Smooth Rename & 2-Minor-Version Compatibility**: **WardCage** was previously known as **MCP-Guard** (`v0.2.x`). Starting with `v0.3.0`, the brand, CLI (`wardcage`), Go module (`github.com/yingzhongshuoqi/wardcage`), config (`wardcage.yaml`), and state directory (`~/.wardcage`) use **WardCage**, while shipping a built-in **2-minor-version compatibility layer**:
> - **Zero-breakage fallback**: Automatically falls back to `mcp-guard.yaml` / `.mcp-guard.yaml`, `~/.mcp-guard` (migration hints go strictly to `stderr`, never `stdout`), `MCP_GUARD_*` env vars, and `X-MCP-Guard-Session-Key`.
> - **Cross-generation config tooling**: `wardcage scan`, `wrap-config`, and `unwrap` recognize legacy `mcp-guard wrap` entries and `.mcp-guard.bak` backups; launching via the `mcp-guard` alias works identically with a single-line deprecation notice on `stderr` only.
> - **Neutral context fencing preserved**: `[MCP_UNTRUSTED_DATA ...]` and `[/MCP_UNTRUSTED_DATA]` remain unchanged for cross-agent compatibility.
> - **Local-first, zero-telemetry**: Zero default outbound connections or analytics; see **[`SECURITY.md`](SECURITY.md)**.

**WardCage** is a local zero-trust MCP (Model Context Protocol) security gateway and policy control plane for AI Coding Agents (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, Antigravity, Hermes). Built in pure Go (`CGO_ENABLED=0`) as a single static binary with only 5 direct external dependencies, it provides protocol-level security, dynamic taint tracking, least-privilege sandboxing, and tamper-evident auditing for both local STDIO and remote Streamable HTTP MCP Servers with near-zero intrusion.

Starting with **`v0.4.0`** (building on `v0.3.0`'s **1-command OOBE setup loop** and **Balanced Guarded** zero-FP architecture), WardCage protects **all 9 MCP clients** (including Antigravity and Hermes) out of the box and adds **`wardcage demo`**, **`wardcage scan --card`**, **`wardcage top`**, **Ed25519 signed policy bundles & `wardcage-pins.lock`**, **segmented audit rotation & JSON/JSONL/CSV export**, **OTLP `otel_headers`/`otel_tls` + W3C `traceparent` + async SIEM/Webhook alerts**, and **optional `/mcp/*` `daemon.mcp_auth_token`**, while keeping 8 deterministic hard redlines 100% fail-closed, achieving **`BenignFPR = 0/56 (0.0%)`**, and holding **`wrap` RSS to `18.47–18.61 MiB` (`<= 19 MiB`)**.

---

## 30-Second Quickstart

> New to WardCage? Follow the step-by-step **[Getting Started, 1-Command OOBE & Observe-then-Converge Guide](docs/getting-started.md)**, the **[Native IDE Hooks & CI/SARIF Integration Guide](docs/hooks-and-ci.md)**, our **[Security Policy & Zero-Telemetry Pledge](SECURITY.md)**, the **[Launch & GTM Checklist](docs/gtm-launch-checklist.md)**, or copy ready-to-run configs from **[`examples/`](examples/)**.

### 1. Install or Run Zero-Install (`npx` / `uvx`)

- **Zero-Install Instant Audit & Demo (`npx` / `uvx`)**:
  ```bash
  # 3-second read-only audit with a 100%-redacted shareable security scorecard (zero postinstall scripts)
  npx wardcage scan --card
  # Or via Python uvx:
  uvx wardcage scan --card

  # Interactive 3-act offline security demo (100% in-memory, touches zero host configs)
  npx wardcage demo
  ```
- **Claude Code Plugin Marketplace (Day-1 self-hosted install via [`.claude-plugin/marketplace.json`](.claude-plugin/marketplace.json))**:
  ```text
  /plugin marketplace add yingzhongshuoqi/wardcage
  /plugin install wardcage
  ```

- **Linux / macOS (auto-verifies `SHA256SUMS.txt`)**:
  ```bash
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

  # Optional: also create a temporary mcp-guard -> wardcage symlink
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash -s -- --legacy-shim
  ```
- **Windows PowerShell (auto-verifies `SHA256SUMS.txt`)**:
  ```powershell
  # Installs to %LOCALAPPDATA%\Programs\wardcage\bin without touching PATH
  irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex

  # Opt-in: add install dir to User PATH (also supports -LegacyShim for mcp-guard.exe alias)
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1))) -AddToPath
  ```
- **Package Managers**:
  ```bash
  # Homebrew (macOS / Linux; includes mcp-guard compatibility symlink)
  brew tap yingzhongshuoqi/tap && brew install wardcage

  # Scoop (Windows; registers both wardcage and mcp-guard)
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage

  # WinGet (Windows)
  winget install Yingzhongshuoqi.WardCage
  ```
- **Go Install (Go 1.23+, `CGO_ENABLED=0`)**:
  ```bash
  CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
  ```

### 2. Minimal 1-Command OOBE Loop

Discover and protect all **9 local MCP clients** (Claude Desktop, Claude Code, Cursor, VS Code / Copilot, Windsurf / Devin, Codex CLI, OpenCode, **Antigravity**, and **Hermes**) with a single command:

```bash
# 0) Experience WardCage's 3-act offline security demo (Lethal Trifecta / Rug-Pull Diff / Taint & Redaction; zero host writes)
wardcage demo

# 1) Audit clients, generate ~/.wardcage/managed.yaml, losslessly wrap JSON/JSONC/TOML & hooks, and run bounded 5s probes
wardcage setup

# 2) Print a 100%-redacted shareable security scorecard (grade A+..F)
wardcage scan --card

# 3) Live terminal runtime monitor (connects to Daemon /api/v1/top, zero external TUI deps)
wardcage top

# 4) Run 7 runtime health checks (--fix repairs stale wrapper paths/perms; --probe runs live 5s MCP handshakes)
wardcage doctor --fix --probe

# 5) Open the Web UI landing "Local MCP Security Audit & One-Click Protection Overview" & anti-ASI09 HITL Console
wardcage ui --open

# 6) Atomically roll back via SHA-256 snapshot, or reversibly unwrap while keeping managed.yaml & ledger.db
wardcage rollback [--tx <tx_id>]
wardcage disable
```

> See **[`docs/demo.tape`](docs/demo.tape)** for the 15-second Charm `vhs` demo script.

- **Transactional & Non-Destructive**: `wardcage setup` (aliases: `onboard`, `enable`) writes its managed policy to `~/.wardcage/managed.yaml` and **never overwrites hand-written `wardcage.yaml` files**. All client edits use lossless JSON/JSONC/TOML transforms backed by **SHA-256 rollback snapshots** (`wardcage rollback`), or can be cleanly unwrapped anytime via `wardcage disable`.
- **Explicit `wardcage init` Workflow**: For custom standalone configs, `wardcage init --preset filesystem --mode observe` (or `--mode strict`) still generates copy-pasteable client snippets without mutating client files.
- **Bilingual CLI & Web Console**: CLI supports global or subcommand `--lang zh|en` (precedence: `--lang` → `WARDCAGE_LANG` with `MCP_GUARD_LANG` fallback → OS locale `LC_ALL`/`LC_MESSAGES`/`LANG` or Windows `GetUserDefaultUILanguage()`); the embedded Web Console provides a top-header **`中文 / EN`** toggle (auto-detected from `navigator.language`, persisted in `localStorage` `wardcage_lang` with first-read migration from `mcp_guard_lang`) and a landing **Local MCP Security Audit & One-Click Protection Overview** panel.
- **Windows Explorer Double-Click UX**: Double-clicking `wardcage.exe` with no arguments (detected via Win32 `GetConsoleProcessList == 1`) will not flash-close — it prints a bilingual welcome box (`wardcage setup`/`init`/`scan`/`ui`), connects to or starts a temporary local daemon, opens the `#token=` Web Console in your default browser via `ShellExecuteW` (no console popup; falls back cleanly to printing the URL), and pauses at `按回车键退出... (Press Enter to exit...)`. Normal terminal/CI/non-Windows no-args runs keep exit code `2` + usage output unchanged.
- **Ready-to-Run Examples ([`examples/`](examples/))**:
  - [`examples/filesystem-quickstart.yaml`](examples/filesystem-quickstart.yaml) — minimal zero-trust local `filesystem` config
  - [`examples/git-and-filesystem.yaml`](examples/git-and-filesystem.yaml) — daily coding `filesystem` + `git` with HITL on `write_file` and `git_push`
  - [`examples/github-streamable-http.yaml`](examples/github-streamable-http.yaml) — remote Streamable HTTP `github` with `untrusted_source: true`, SSRF protection, secret redaction, and HITL on `create_issue_comment`
  - [`examples/observe-and-converge.yaml`](examples/observe-and-converge.yaml) — beginner-friendly "observe first, then converge" starter config

### 3. One-Prompt Automated Setup for AI Agents (Skill + Machine Contract)

Paste this **3-line Universal Agent Prompt** into Claude Code, Cursor, Codex, Antigravity, or Hermes to onboard and verify WardCage safely:

```text
1. Run `wardcage scan --non-interactive --json` to audit local MCP clients and risk findings without modifying disk.
2. Run `wardcage setup --non-interactive --profile guarded --json` to enable Guarded protection transactionally and record the `tx_id` / `rollback_command`.
3. Run `wardcage doctor --json` to verify all 7 health checks (never hand-edit client configs, never run `--force` trust, and never print `#token=` URLs — tell me `wardcage ui --open` if HITL or `KILLED` needs human review).
```

- **Built-In Agent Skill & Plugin**: See **[`skills/wardcage-setup/SKILL.md`](skills/wardcage-setup/SKILL.md)** for the full non-interactive workflow and hard safety rules (never hand-edit `.json`/`.jsonc`/`.toml` configs, never auto-run `trust --force`, never expose `#token=` URLs). The Claude Code plugin manifest **[`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)** passes `--default-profile guarded` by default.
- **Agent Machine Contract (`--non-interactive --json`)**: `scan`, `setup`, `doctor`, `rollback`, `disable`, `wrap-config`, `unwrap`, `policy suggest|converge`, and `daemon stop|resume` emit a structured `agentEnvelope` on `stdout` (`schema_version: "1"`, `command`, `ok`, `exit_code`, `profile`, `tx_id`, `daemon`, `scan_summary`, `changes`, `checks`, `warnings`, `errors`, `rollback_command`, `next_steps`, `data`), scrubbed via `scrubControlToken` for **zero `#token=` leakage on `stdout`**, with deterministic exit codes:
  - `0`: Healthy / succeeded;
  - `1`: Runtime, IPC, or SQLite ledger error;
  - `2`: Invalid CLI flags or arguments;
  - `3`: Warning, unwrapped server, daemon not running, or non-poisoning probe issue;
  - `4`: Manual action required (`KILLED` state, malformed config, double-wrapped config, stale wrapper path without `--fix`, tool poisoning on live probe, or `rollback` conflict `ErrTxConflict`).

---

## 1. Architecture Overview: Light/Heavy Decoupled Zero-Trust Model

WardCage strictly decouples the high-frequency data plane from the heavy control plane, enforced at compile time by [`test/purity_gate_test.go`](test/purity_gate_test.go):

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Claude Code / Cursor / Codex)"]
    SPA["Embedded Anti-ASI09 Web Console<br/>(127.0.0.1:8787 / #token in-memory)"]

    subgraph Light["Light Data Plane (wardcage wrap / proxy)"]
        Wrap["wardcage wrap<br/>Bounded-frame STDIO proxy<br/>(No SQLite / No Docker / No UI)"]
        HTTPProxy["wardcage proxy<br/>Streamable HTTP POST/GET SSE<br/>(Anti-DNS-rebinding SSRF / Session issuance)"]
        Pipeline["7-Stage Serial Interception Pipeline<br/>JCS Pinning · Static Scan · Taint · CEL/Schema · Redact & Fence"]
        L12["Layer 1 Atomic Path / Managed File<br/>Layer 2 OS Isolation (Setpgid / JobObject / Landlock)"]
    end

    subgraph Heavy["Resident Control Plane (wardcage daemon)"]
        IPC["Cross-Platform Secure IPC<br/>(UDS + flock / Named Pipe + SDDL + LockFileEx)"]
        Control["HTTP Control Plane & Kill Switch<br/>(5-Layer Anti-CSRF / Kill Switch / PID Tree Tracking)"]
        SQLite["Exclusive SQLite WAL (modernc.org/sqlite)<br/>tool_pins · scoped_leases · audit_ledger SHA-256 Chain"]
        L3["Layer 3 Docker Container Sandbox<br/>(internal/dockersandbox daemon-only)"]
        Obs["Pure-Go OTel GenAI Ring Buffer (4 MiB)<br/>Prometheus /api/v1/metrics"]
    end

    UpstreamSTDIO["Local STDIO MCP Server"]
    UpstreamHTTP["Remote Streamable HTTP MCP Server"]

    Agent <-->|STDIO JSON-RPC 2.0| Wrap
    Agent <-->|"HTTP POST/GET (/mcp/{server_id})"| HTTPProxy
    Wrap --> Pipeline
    HTTPProxy --> Pipeline
    Pipeline <-->|UDS / Named Pipe| IPC
    Pipeline --> L12
    L12 <-->|Env Stripping + Secret Injection| UpstreamSTDIO
    HTTPProxy <-->|"Dialer Control Anti-SSRF"| UpstreamHTTP
    IPC --> Control
    Control --> SQLite
    Control --> L3
    Control --> Obs
    SPA <-->|"Host/Origin/Bearer + fetch SSE"| Control
```

### 1.1 Dependency Allowlist & `CGO_ENABLED=0` Purity Gate

`go.mod` strictly locks the following **5 direct external dependencies** (continuously enforced by `TestPurityGate_GoModAllowlist` and `TestPurityGate_GoListDepsAndImports`):

| Package | Scope | Purpose |
| :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | `wardcage.yaml` parsing and strict validation |
| `golang.org/x/sys` | `internal/ipc`, `internal/sandbox`, `internal/dockersandbox`, `internal/i18n` | Linux `openat2`/Landlock/`flock` and Windows JobObject/Named Pipe/SDDL/locale primitives |
| `modernc.org/sqlite` | `internal/store` | Pure-Go (CGO-free) SQLite WAL storage engine |
| `github.com/google/cel-go` | `internal/policy` | Fine-grained argument-level CEL policy evaluation (5 ms timeout, fail-closed) |
| `github.com/santhosh-tekuri/jsonschema/v6` | `internal/policy` | Strict tool argument JSON Schema validation and `schema_overrides` |

Package boundary invariants:
- `internal/protocol` depends strictly on the Go standard library.
- Strict light packages (`internal/protocol`, `internal/ipc`, `internal/config`, `internal/scanner`, `internal/sandbox`, `internal/taint`, `internal/initgen`, `internal/i18n`) must never import `sqlite`, `cel-go`, `jsonschema`, `daemon`, `dockersandbox`, `observability`, or `embed`.
- `internal/hook` (lightweight IDE Hook evaluator) is governed by the `policyProxyPkgs` gate: it only imports `config`, `policy`, `protocol`, `sandbox`, `taint`, and `scanner`, never `daemon`, `store`, `dockersandbox`, `observability`, `sqlite`, `docker`, or `embed`.
- `internal/dockersandbox`, `internal/observability`, and `internal/store` (except offline `trust`/`audit`/`policy` subcommands in `cmd/wardcage`) are exclusively imported by `internal/daemon`.

### 1.2 Balanced Guarded (`security.profile: "guarded"`) & Zero-FP Architecture

Phase 2B introduces the **`guarded`** posture for frictionless daily development while driving benign false positives to zero (`Benign FPR = 0.0%`):

#### Profile Comparison & Backward-Compatibility Invariant

| Dimension | `guarded` (OOBE Default) | `observe` (Observation) | `strict` (Zero-Trust) |
| :--- | :--- | :--- | :--- |
| `default_action` | Defaults to `allow` unless overridden (bounded by 8 hard redlines) | Defaults to `allow` unless overridden | `deny` (`-32012` for unlisted tools) |
| `trust_on_first_use` | Defaults to `true` (overridable globally/per-server) | Defaults to `true` | Defaults to `false` (requires `wardcage trust`) |
| `namespace_prefix` | Defaults to `"auto"` (bare names for 1 server, prefixed for multi-server) | Defaults to `"auto"` | `"auto"` / `true` |
| `auto_workspace_from_args` | `true` (infers workspace roots safely) | `true` | `false` (explicit `allowed_workspace_roots` required) |
| `allow_intra_workspace_symlinks` | `true` (intra-workspace permitted; escapes still `-32015`) | `true` | `false` (all symlinks blocked) |
| `classifier_hook.mode` | Defaults to `contextual` (150ms bounded) | Defaults to `contextual` | Disabled unless configured |
| Known external untrusted servers | Auto-infers `untrusted_source: true` (`github`, `fetch`, `playwright`, etc.) | Explicit config or runtime URI | Explicit config |
| Tiered JCS Drift | Level 0 auto-refresh / Level 1 per-tool isolate / Level 2 block | Level 0 auto-refresh / Level 1 per-tool isolate / Level 2 block | Any drift triggers `DRIFT_BLOCKED` (`-32010`) |

> **Backward-Compatibility Invariant**: Any config with explicit `security.default_action: "deny"` or `security.profile: "strict"` is **never** downgraded or relaxed to `guarded`/`allow`.

#### 8 Deterministic Hard Redlines (100% Fail-Closed Across All Profiles)

1. **Global/Session Kill Switch** (`-32014`) + managed process-tree termination;
2. **Static Tool Poisoning** (`-32011`): invisible Unicode `Cf`/Tag blocks or covert instructions in `tools/list`, `resources/list`, `prompts/list`, or `_meta`;
3. **Cross-Server Tool Shadowing** (`-32018`): non-ASCII tool names, case/homoglyph collisions, or cross-server hijacking descriptions;
4. **JCS Level 2 High-Risk Drift** (`-32010`): substantive description tampering, high-risk schema changes, or poisoning triggers immediate `DRIFT_BLOCKED`;
5. **Layer 1 Path Traversal & Out-of-Bounds TOCTOU** (`-32015`): `..` escapes, double percent-encoding, UNC/Win32 device prefixes (`\\.\`, `\\?\`), and out-of-workspace symlink/NTFS Junction escapes;
6. **Post-DNS Anti-Rebinding SSRF Protection** (`-32017`): private/loopback/link-local/CGNAT (`100.64.0.0/10`)/cloud metadata/IPv4-mapped IPv6/non-canonical literals;
7. **Dynamic Taint Policy & Context Fencing** (`-32016`): blocks high-risk tags when tainted and enforces `[MCP_UNTRUSTED_DATA]` fencing with obfuscated closing-tag escaping;
8. **Credential Stripping, Dual-Engine Redaction, Sync Audit & Frame Bounds**: strips host secrets, redacts outbound secrets as `[REDACTED_BY_WARDCAGE]` (`SECRET_LEAK_ATTEMPT`), fails closed on sync audit failure (`-32019`), and rejects malformed/duplicate-key/oversized frames (`-32600`/`-32002`).

#### Zero-FP & Frictionless Lifecycle Primitives

- **`namespace_prefix: auto`**: Keeps native tool names in single-server sessions and automatically enforces `<server_id>__<tool_name>` isolation in multi-server sessions, preventing double-prefixing.
- **Adaptive Ports, Ref-Counted Idle Reclaim & Decoupled Lifecycle**:
  - Daemon binds `127.0.0.1:8787`, probes **`8788..8807`** on port conflicts, and falls back to **`:0`** (`--strict-port` disables fallback), persisting its live listener metadata in `0600` `<state-dir>/runtime.json` (**never contains tokens or `#token=` fragments**);
  - **Reference-Counted Idle Reclaim** (`EnsureDaemon` passes `--idle-timeout 15m`; configurable via `daemon.idle_timeout_sec` or `WARDCAGE_DAEMON_IDLE_TIMEOUT`): shuts down cleanly only when managed PID trees, IPC subscribers, SSE/pending HITL cards, and in-flight HTTP requests are all zero;
  - **`wardcage daemon stop` / `wardcage daemon resume`**: cleanly decoupled from emergency `wardcage kill` — `stop` shuts down gracefully and cleans up `runtime.json`/IPC, while `resume` clears `KILLED` lock state after human inspection;
  - **HITL Zero-Subscriber Fail-Fast & Debounced UI Wakeup**: `daemon.hitl_no_sub_fail_fast_ms` (default `1s`) avoids hanging when no Web UI subscriber is connected, while `auto_open_ui_on_hitl` opens the local console with a 5-minute debounce (automatically skipped in CI/SSH/headless hosts).
- **Observation Learning & Policy Convergence (`policy suggest` / `policy converge`)**: Records runtime tool shapes into SQLite `observations`; `wardcage policy suggest` generates least-privilege `allow_tools` YAML, and `wardcage policy converge --apply` transactionally hardens the policy to `profile: strict` + `default_action: deny` (reversible via `wardcage rollback`).
- **`ContextualClassifier`**: Zero-dependency field-role-aware classifier (`PROSE_OR_DOC`, `SQL_QUERY`, `SHELL_OR_EXEC`, `NETWORK_URL`, `GENERIC`) with per-tool `field_roles` and `suppress_rules`, confidence scoring (`<40` allow / `40..69` escalate `ask` HITL / `>=70` `deny` / network SSRF `-32017`), eliminating false positives on prose, markdown, and legitimate queries.
- **3-Tier Taint Lattice & Lossless `structuredContent`**: Separates high-impact blocking taints (`TAINT_UNTRUSTED_EXTERNAL`, `TAINT_SENSITIVE_READ`) from informational documentation taint (`TAINT_PUBLIC_DOCS`, fenced in context without blocking routine tools via `HasAnyBlockingTaint`), with optional `taint_policy.ttl_sec` expiration. Outbound fencing mutates only display text fields, keeping **`structuredContent` 100% lossless** (annotating `_meta.wardcage` taint metadata when present).
- **JCS Level 0/1/2 Tiered Drift Governance**: Under `guarded`/`observe`, Level 0 (whitespace/non-exec `_meta` version/build/timestamp) auto-refreshes silently (`auto_refresh`); Level 1 (compatible optional non-high-risk properties or `outputSchema` addition) **isolates only that single tool** as `PENDING_TRUST` with preserved baseline diff while sibling tools stay callable; Level 2 (substantive description, high-risk field, or poisoning) triggers immediate `DRIFT_BLOCKED` (`-32010`).

---

## 2. Core Security Capabilities (M0 – M5 End-to-End)

### M0 – M1: Protocol Proxy Foundation & Cross-Platform Control Plane

- **Bounded STDIO Proxy (`wardcage wrap`)**: Custom bounded line-frame reader enforces `max_frame_bytes` (default `4 MiB`, returning `-32002` on overflow), never emits non-JSON-RPC bytes to `stdout`, derives deterministic `session_id`, and supports `--strict-daemon` / `--standalone` modes.
- **Streamable HTTP & SSE Proxy (`wardcage proxy` / `daemon`)**:
  - Exposes `/mcp/{server_id}` `POST` and `GET` (`text/event-stream`) proxy endpoints with `?session_key=` / `X-WardCage-Session-Key` (with fallback to `X-MCP-Guard-Session-Key`) cross-transport session binding;
  - Validates `MCP-Protocol-Version` across `2024-11-05`, `2025-03-26`, `2025-06-18`, and `2025-11-25` (rejects Batch `[...]` frames on `2025-06-18+`, and redacts/truncates `tasks/*` results);
  - Issues high-entropy CSPRNG `Mcp-Session-Id` on `initialize`, rejecting missing (`HTTP 400`) or forged/unknown (`HTTP 404` / `-32600`) session IDs.
- **Anti-Parser-Divergence & Depth Guard**: Preserves `_meta` / `structuredContent` losslessly via `json.RawMessage`; recursively rejects duplicate JSON keys (`-32600`) and excessive nesting depth (default `max_json_depth: 64`, returning `-32002`).
- **Post-DNS Anti-Rebinding SSRF Protection**: Strips IPv4-mapped IPv6 addresses (e.g. `[::ffff:127.0.0.1]`), rejects non-canonical decimal/octal IPv4 literals, and blocks RFC 1918 / loopback / link-local / cloud metadata (`169.254.169.254`) targets in both URL pre-check and `net.Dialer.Control` (`-32017`).
- **Reverse Request Governance (`reverse_requests`)**: Intercepts server-initiated `sampling/createMessage` and `elicitation/create` requests; defaults to `deny` (`-32012`) with per-server `hitl` option.
- **Cross-Platform Secure IPC & 5-Layer Anti-CSRF Control Plane**:
  - Linux/macOS: `0600` Unix Domain Socket (`wardcage-control.sock`) + `flock`; Windows: current-user SID SDDL Named Pipe (`\\.\pipe\wardcage-control-<sid>`) + `LockFileEx`; blocks managed child process trees from reading `GetUILaunchURL`;
  - HTTP control plane enforces `Host` allowlist (`127.0.0.1:<port>` / `localhost:<port>`), `Origin` allowlist (forbids `null` and `*`), rejects `?token=` query params, uses constant-time `Authorization: Bearer` validation, and requires `Content-Type: application/json` on `POST /api/v1/*`.

### M2: UTF-16 JCS Tool Pinning, Rug-Pull Semantic Diff, Static Poisoning Scanner & 7-Client Audit

- **RFC 8785 §3.2.3 UTF-16 JCS Canonicalization, Level 0/1/2 Tiered Drift & Rug Pull Semantic Diff Closure**:
  - Sorts object keys by UTF-16 code unit (`uint16`) order, applies ES6 shortest exact number formatting and minimal escaping, and hashes the 9-field `CanonicalToolPayload` with SHA-256 (`pin_hash`);
  - Maintained atomically by the daemon in SQLite WAL `tool_pins` (`BEGIN IMMEDIATE`, with automatic idempotent migration from v0.1 adding `prev_pin_hash` and `prev_schema_snapshot`); under `strict`, unverified tools remain `PENDING_TRUST` (`-32012`) and any drift triggers `DRIFT_BLOCKED` (`-32010`); under `guarded`/`observe`, **Level 0/1/2 tiered drift** auto-refreshes Level 0 metadata, isolates Level 1 compatible additions per tool as `PENDING_TRUST`, and immediately blocks Level 2 drift;
  - Intercepts `notifications/tools/list_changed` into `STALE_REVALIDATING`, synchronously re-fetching and verifying `pin_hash` before the next `tools/call`;
  - Provides pure-stdlib `DiffToolSnapshots` semantic comparison (title, description, added/removed/modified properties, required fields, enums, outputSchema, annotations, `_meta`), `wardcage trust [--diff] <server_id> [--tool <tool_name>] [--force]` (`--diff` previews bilingual semantic diffs read-only without mutating SQLite, or promotes cleanly with `--force`; online IPC or `control.lock`-guarded offline SQLite fallback), and `GET /api/v1/pins` (with `diff_summary`), `POST /api/v1/pins/{server_id}/{tool_name}/trust`.
- **Static Tool Poisoning & Cross-Server Shadowing Scanner (`internal/scanner`)**:
  - Recursively scans `tools/list`, `resources/list`, `prompts/list`, and `_meta` for invisible Unicode `Cf` characters (`U+200B`), Variation Selectors (`U+FE00`/`U+E0100`), Unicode Tag Block (`U+E0001..U+E007F`), and covert sensitive-path instructions (`-32011`);
  - Enforces ASCII tool name allowlist `^[a-zA-Z0-9_.-]+$`, blocking case collisions, homoglyph spoofing, and cross-server hijacking descriptions (`-32018`);
  - Supports `namespace_prefix: auto` (bare names for single-server sessions; bidirectional `<server_id>__<tool_name>` isolation for multi-server sessions without double-prefixing).
- **9-Client Read-Only Config Scanner, Lethal Trifecta, SARIF 2.1.0 & Atomic `setup` / `wrap-config` / `unwrap`**:
  - `wardcage scan` and `wardcage setup` cover **all 9 major AI Coding Clients**: Claude Desktop (macOS, Linux, Windows `%APPDATA%`, and Windows MSIX sandboxed paths), Claude Code (`~/.claude.json`, `~/.claude/settings.json`, `.mcp.json`), Cursor, VS Code / GitHub Copilot (`"servers"` key + `"inputs"` awareness), Windsurf / Devin, OpenAI Codex CLI (`config.toml`), OpenCode (JSONC comment stripping + `"mcp"` array `"command"` / `"environment"`), **Antigravity** (`~/.gemini/antigravity/mcp_config.json`), and **Hermes** (`~/.hermes/config.toml`, `~/.hermes/mcp.json`);
  - **Lethal Trifecta Cross-Server Composition Scoring**: Emits a `CRITICAL` `LETHAL_TRIFECTA_RISK` finding whenever unwrapped servers simultaneously expose Private/Sensitive Data, Untrusted External Content, and Exfiltration/Execution Sinks;
  - Supports `terminal`, `json`, and **OASIS SARIF 2.1.0** (`--format sarif`) output, `--fail-on <none|low|medium|high|critical>` CI exit gates, `--workspace` / `--paths` isolation, and the official composite GitHub Action ([`action.yml`](action.yml));
  - **`wardcage wrap-config` / `wardcage unwrap`**: Supports `--dry-run` diffs, path-hash-isolated timestamped `.wardcage.bak` atomic backups and temp-file rename writes, masked plaintext secret migration warnings (`env:VAR`), and lossless round-trip restoration across JSON, JSONC, and Codex TOML (including legacy `mcp-guard wrap` entries and byte-for-byte `--from-backup` restore across `.wardcage.bak` and `.mcp-guard.bak`).

### M3: Secret Custody, Policy Engine, Scoped HITL, Native Hooks & Anti-ASI09 Web Console

- **STDIO Env Stripping, Controlled Passthrough & Dual-Engine Outbound Redaction**: Strips host secrets (such as `OP_SERVICE_ACCOUNT_TOKEN`, `AWS_SECRET_ACCESS_KEY`) before spawning child servers, injecting only a minimal baseline, `injected_secrets`, and explicitly allowlisted non-secret vars (`passthrough_env` / `--pass-env`, automatically filtering secret-named vars); remote HTTP upstreams support `auth_bearer_secret` to inject managed `Authorization: Bearer` tokens; scans `result`, `error`, `tasks/result`, and SSE streams via pure-Go Aho-Corasick + regex, redacting matches as `[REDACTED_BY_WARDCAGE]` and auditing `SECRET_LEAK_ATTEMPT`.
- **Default-Deny + JSON Schema + CEL Policy Engine**: Denies undeclared tools by default (`-32012`); enforces `jsonschema/v6` argument validation, `schema_overrides`, and fail-closed `cel-go` expressions with a 5 ms hard timeout.
- **Scoped HITL Leases (`scoped_leases`)**:
  - Computes canonical `arg_scope_hash` from `path_arg_fields[]` and `filepath.Rel` segment boundaries;
  - Issues bounded leases only on untainted sessions, decrementing `remaining_calls` atomically via single-statement `UPDATE ... RETURNING` with zero over-deduction under concurrency.
- **Upgraded Anti-ASI09 Out-of-Band Bilingual Web Console (`internal/daemon/static/index.html`)**:
  - Landing **Local MCP Security Audit & One-Click Protection Overview** panel (`/api/v1/oobe/overview`, `preview`, `apply`, `rollback`) displaying 9-client exposure, Lethal Trifecta & plaintext secret alerts, Profile/Mode selector, unified diff preview, one-click Guarded protection, and transactional rollback;
  - `HITLCard` strips persuasive fields such as tool `description` and `_reason`, sanitizes invisible/BiDi/control characters, and shows only `content_bytes` and `content_sha256` for text payloads;
  - Zero-build-dependency embedded SPA with header **`中文 / EN`** toggle (auto-detected from `navigator.language`, persisted in `localStorage` `wardcage_lang` with legacy `mcp_guard_*` migration), extracts `#token=` into JS memory and immediately clears the URL via `history.replaceState(null, "", "/")`, consumes `GET /api/v1/hitl/stream` via `fetch()` + `ReadableStream` with `Authorization: Bearer` and **`1s -> 2s -> 4s -> 8s -> 15s` exponential-backoff SSE auto-reconnect**;
  - Renders exclusively via `textContent` (DOM-XSS proof) with **Browser Notification API toggle + `(N)` unread title badge**, **live HITL card countdown timers**, **`Y` / `N` keyboard shortcuts**, **one-click `Export as YAML rule` (`allow_tools` snippet generator)**, and a **Tool Pins & Drift Management Panel** displaying `diff_summary` with inline Trust / Force-Trust actions.
- **Native IDE Lifecycle Hook Mode (`wardcage hook` + `.claude-plugin/plugin.json`)**:
  - Lightweight zero-daemon evaluator (`internal/hook`) supporting **Claude Code** (`PreToolUse` / `PostToolUse`, wired in [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json) with `--default-profile guarded`) and **Cursor** (`beforeMCPExecution` / `afterMCPExecution`), enforcing the policy engine, `ContextualClassifier`/Webhook classifier, Layer 1 path guard, inbound secret leak check, and outbound redaction/invisible-char stripping/poisoning fencing with pure single-line JSON output (see [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)).
- **Decoupled Kill Switch & Daemon Lifecycle**: `wardcage kill`, `POST /api/v1/kill`, or IPC `KillAll` broadcasts `KILL`, rejects all pending HITL requests (`-32014`), terminates all `managed_pid_tree` process trees, and cleans up residual containers; routine graceful shutdown and post-incident lock recovery use `wardcage daemon stop` and `wardcage daemon resume`.

### M4: Three-Layer Cross-Platform Adaptive Execution Sandbox

- **Layer 1 Protocol-Aware Path Guard & Atomic Managed Files (`internal/sandbox`)**:
  - `ValidateLocalPath` / `ValidateFileURI`: performs single percent-decoding only on `file://` URIs while rejecting double-encoded traversal (`%252e%252e`), preserving valid literal `%` filenames (e.g. `100%20_report.txt`, `tax_15%.csv`) on local paths; blocks `..` escapes, UNC (`\\host\share`), Win32 device prefixes (`\\.\`, `\\?\`), and control chars (`-32015`);
  - `PreForwardCheck`, `ManagedReadFile`, `ManagedWriteFile`: uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` on Linux (falling back to segment-by-segment `openat(..., O_NOFOLLOW)`), segment `openat(..., O_NOFOLLOW)` on macOS, and two-phase reparse-point inspection + `GetFinalPathNameByHandleW` boundary verification before truncation on Windows.
- **Layer 2 Cross-Platform Lightweight OS Isolation (`internal/sandbox`)**:
  - Linux: `Setpgid` process group, FD-passed config `__sandbox-shim` (no env leak), `PR_SET_NO_NEW_PRIVS`, optional pure-Go Landlock LSM, best-effort `cgroups v2` limits, and `RLIMIT_NOFILE`/`RLIMIT_NPROC` (**never sets `RLIMIT_AS`** so V8/Node.js virtual memory reservations work cleanly);
  - Windows: `CREATE_SUSPENDED` → `StartupInfoEx` (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` handle allowlist) → `JobObject` (`KILL_ON_JOB_CLOSE` + process/memory caps) → optional Restricted Token → `ResumeThread`;
  - macOS: `Setpgid` and `RLIMIT_NOFILE`/`RLIMIT_NPROC`.
- **Layer 3 Docker Container Sandbox (`internal/dockersandbox`)**:
  - Direct Docker Engine REST API client (Unix Socket / Windows Named Pipe / `DOCKER_HOST`);
  - Hardened baseline: `User: "10001:10001"`, `ReadonlyRootfs: true`, `Tmpfs: {"/tmp": "rw,noexec,nosuid,size=64m"}`, `CapDrop: ["ALL"]`, `SecurityOpt: ["no-new-privileges:true"]`, default `NetworkMode: "none"`, `PidsLimit: 64`, `Memory: 256 MiB` (configurable via `docker_options`), minimal workspace bind mount, and `timeout_ms` enforcement + container cleanup.

### M5: 3-Tier Taint Lattice, Lossless `structuredContent`, Audit Ledger & `ContextualClassifier`

- **Two-Phase Synchronous Taint Propagation, 3-Tier Taint Lattice & Lossless `structuredContent` (`internal/taint`)**:
  - On `untrusted_source: true` (auto-inferred for known external servers under `guarded`) or `allow_resources[].taint_on_read`, blocks until Daemon `SetSessionTaint` ACK advances monotonic `taint_epoch` and broadcasts updates to subscribed proxies (`LocalTaintCache` never regresses epochs);
  - **3-Tier Taint Lattice**: distinguishes high-impact blocking taints (`TAINT_UNTRUSTED_EXTERNAL`, `TAINT_SENSITIVE_READ`, which disable multi-call `scoped_leases` and block restricted tags `-32016` or require fresh single-call HITL) from informational documentation taint (`TAINT_PUBLIC_DOCS`, fenced in context while `HasAnyBlockingTaint` avoids blocking routine tools), with optional `taint_policy.ttl_sec` expiration;
  - Enforces `max_response_bytes` (default `1 MiB`, appending `[TRUNCATED_BY_WARDCAGE]`), fences only display text fields in `[MCP_UNTRUSTED_DATA server="<id>" tool="<name>"]...[/MCP_UNTRUSTED_DATA]`, escapes obfuscated closing tag variants as `[\u002fMCP_UNTRUSTED_DATA]`, and **keeps `structuredContent` 100% lossless** (annotating `_meta.wardcage` taint metadata when present); supports explicit human recovery via `POST /api/v1/sessions/{session_id}/clear-taint` (`confirm: true` + non-empty `reason`).
- **Single-Source SQLite WAL SHA-256 Hash-Chained Audit Ledger, Segmented Rotation & HTTP Export (`internal/store`)**:
  - Single `AuditWriter` goroutine serializes `audit_ledger` writes (paired with an independent `rodb` read-only pool for concurrent queries); low-risk `ALLOW` flushes asynchronously (`audit_low_risk_flush_ms`, default `10 ms`), while medium/high/critical and security events (`DENY`/`HITL_*`/`KILL`/`TAINT_CLEARED`/`SECRET_LEAK_ATTEMPT`) flush synchronously via `250 µs` group-commit;
  - Supports automatic threshold rotation (`observability.audit_rotate_max_rows`) and on-demand rotation (`POST /api/v1/audit/rotate`) sealing older rows into `0600` read-only segment DBs linked via `audit_segments`/`audit_chain_meta` anchors, transparently queried/verified across segments via `GET /api/v1/audit` (JSON/JSONL/CSV export with filters), `wardcage audit export --jsonl`, and `wardcage audit verify --db | --jsonl`.
- **Ed25519 Signed Policy Bundles & `wardcage-pins.lock` (`internal/scanner/policy_bundle.go`)**:
  - Pure-stdlib `wardcage policy keygen`, `wardcage policy bundle`, `wardcage policy verify`, and `wardcage policy pins export|verify` (`wardcage-pins.lock`) signing `wardcage.yaml` and tool pin snapshots over RFC 8785 JCS canonical digests with expiry and drift-gate verification.
- **Pure-Go OTel GenAI Telemetry, `traceparent`, Async SIEM/Webhook Alerts & `/mcp/*` Token Auth (`internal/observability`)**:
  - Non-blocking `OTLPExporter` (default `4 MiB`, max `8 MiB` bounded ring buffer; opt-in only when `otel_endpoint` is explicitly configured) with custom **`otel_headers`**, **`otel_tls`** (custom CA / mTLS client certs), and inbound **W3C `traceparent`** propagation exporting `gen_ai.*` and `wardcage.*` attributes; drops oldest spans on backend outage without ever blocking proxy traffic;
  - Async **SIEM/Webhook Alert Dispatcher** (`observability.webhook_alerts`, bounded 256-item queue, anti-DNS-rebinding SSRF protection, custom headers, and optional HMAC-SHA256 `X-WardCage-Signature-256`) for `KILL_SWITCH`, `DRIFT_BLOCKED`, `POISON_DETECTED`, and `SECRET_LEAK_ATTEMPT`;
  - Optional **`daemon.mcp_auth_token`** (supports `env:VAR`) enforced in constant time on `/mcp/*` across both `daemon` and `proxy`, stripping the local gateway token so it never leaks upstream;
  - Exposes Prometheus 0.0.4 metrics on `GET /api/v1/metrics`: `wardcage_requests_total`, `wardcage_audit_writes_total`, `wardcage_otel_exported_spans_total`, `wardcage_otel_dropped_spans_total`, `wardcage_otel_export_errors_total`, `wardcage_webhook_alerts_sent_total`, `wardcage_webhook_alerts_dropped_total`, `wardcage_webhook_alerts_errors_total`, `wardcage_taint_blocks_total`, `wardcage_classifier_timeouts_total`.
- **150 ms `ContextualClassifier` & Timeout Degradation (`internal/policy/classifier.go`)**:
  - Invoked after static policy passes when `security.classifier_hook.enabled: true` (`guarded` defaults to `mode: "contextual"`; supports `heuristic` | `contextual` | `webhook`), bounded by a hard deadline (default `150 ms`);
  - `ContextualClassifier` scores across `PROSE_OR_DOC`, `SQL_QUERY`, `SHELL_OR_EXEC`, `NETWORK_URL`, and `GENERIC` with per-tool `field_roles` and `suppress_rules` (`<40` allow, `40..69` escalate `ask` HITL, `>=70` `deny`, SSRF `-32017`); low-risk timeouts degrade to allow with `CLASSIFIER_TIMEOUT`, while medium/high/critical timeouts fail closed to human HITL approval.

---

## 3. CLI Reference & Configuration Guide

### 3.1 Build from Source & Version Check

```bash
# Build static single binary (CGO_ENABLED=0)
CGO_ENABLED=0 go build -o wardcage ./cmd/wardcage

# Print version and runtime platform (defaults to 0.4.0; release builds inject tag via ldflags)
./wardcage version
# or ./wardcage --version / ./wardcage -v
```

### 3.2 CLI Subcommands Overview (Aligned with `cmd/wardcage/*.go`)

- **Global language flag**: `--lang zh|en` (precedence: `--lang` → `WARDCAGE_LANG` with `MCP_GUARD_LANG` fallback → OS locale `LC_ALL`/`LC_MESSAGES`/`LANG` or Windows `GetUserDefaultUILanguage()`).
- **Auto config discovery order** (when `--config` is omitted): `WARDCAGE_CONFIG` (fallback `MCP_GUARD_CONFIG`) → `./wardcage.yaml` → `./.wardcage.yaml` → `./mcp-guard.yaml` → `./.mcp-guard.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/mcp-guard.yaml` → `~/.mcp-guard/mcp-guard.yaml` → `<state-dir>/managed.yaml` → built-in secure defaults (`default_action: deny`).

| Subcommand | Usage & Flags | Description |
| :--- | :--- | :--- |
| `setup` | `wardcage setup [--client claude\|cursor\|vscode\|windsurf\|codex\|opencode\|antigravity\|hermes\|all] [--profile guarded\|observe\|strict] [--mode auto\|wrap\|hook\|hybrid] [--agent <id>] [--workspace <dir>] [--config <path>] [--state-dir <dir>] [--home <dir>] [--binary-path <path>] [--yes] [--non-interactive] [--dry-run] [--include-diff] [--skip-daemon] [--skip-probe] [--json]` | One-command OOBE onboarding across all 9 MCP clients (aliases: `onboard`, `enable`); generates `managed.yaml`, losslessly updates JSON/JSONC/TOML & native hooks, records SHA-256 snapshots, and runs bounded 5s live probes |
| `doctor` | `wardcage doctor [--fix] [--probe] [--config <path>] [--state-dir <dir>] [--home <dir>] [--workspace <dir>] [--non-interactive] [--json]` | Run 7 health checks (`binary_path`, `daemon_health`, `policy_config`, `client_configs`, `windows_compat`, `live_probe`, `audit_ledger`); `--fix` repairs stale wrapper paths & permissions, `--probe` runs 5s MCP handshakes |
| `rollback` | `wardcage rollback [--tx <tx_id>] [--list] [--dry-run] [--force] [--state-dir <dir>] [--non-interactive] [--json]` | Atomically restore a SHA-256 transaction snapshot from `setup`/`doctor --fix`/`policy converge`/`disable` (`--list` shows history; `--force` overrides post-tx edits) |
| `disable` | `wardcage disable [--client <...>] [--state-dir <dir>] [--home <dir>] [--workspace <dir>] [--dry-run] [--include-diff] [--non-interactive] [--json]` | Reversibly unwrap client configs and remove WardCage-managed native hooks while preserving `managed.yaml` and `ledger.db` |
| `policy` | `wardcage policy suggest [--server-id <id>] [--since <dur>] [--state-dir <dir>] [--config <path>] [--non-interactive] [--json]`<br/>`wardcage policy converge [--config <path>] [--server-id <id>] [--apply] [--state-dir <dir>] [--non-interactive] [--json]`<br/>`wardcage policy keygen --priv <path> --pub <path> [--force] [--json]`<br/>`wardcage policy bundle --config <yaml> --key <priv> --out <bundle.json> [--pins-lock <lock>] [--expires <dur>] [--json]`<br/>`wardcage policy verify --bundle <bundle.json> --pub <pub> [--extract-config <yaml>] [--extract-pins <lock>] [--json]`<br/>`wardcage policy pins export --out <wardcage-pins.lock> [--server-id <id>] [--state-dir <dir>] [--config <path>] [--json]`<br/>`wardcage policy pins verify --lock <wardcage-pins.lock> [--server-id <id>] [--state-dir <dir>] [--config <path>] [--json]` | Generate/converge least-privilege `allow_tools` from `observations` (`suggest`/`converge`), manage Ed25519 keypairs and JCS-signed policy bundles (`keygen`/`bundle`/`verify`), and export/verify `wardcage-pins.lock` (`pins export`/`pins verify`) |
| `demo` | `wardcage demo [--lang zh\|en] [--fast]` | Interactive 3-act offline security demo (Lethal Trifecta / Rug-Pull Diff / Taint & Redaction; 100% in-memory, zero host changes) |
| `top` | `wardcage top [--state-dir <dir>] [--config <yaml>] [--interval 1s] [--once] [--json] [--lang zh\|en]` | Zero-dependency live terminal monitor over Daemon `/api/v1/top` (supports `--once` snapshot and `--json` / NDJSON stream) |
| `init` | `wardcage init [--preset <list>] [--mode strict\|observe] [--profile guarded\|observe\|strict] [--workspace <dir>] [--output <path>] [--binary-path <path>] [--stdout] [--force] [--client claude\|cursor\|codex\|all\|none] [--lang zh\|en]` | Generate a ready-to-run `wardcage.yaml` and copy-pasteable client snippets without modifying existing client configs (defaults: `--preset filesystem --mode strict --output ./wardcage.yaml --client all`) |
| `version` | `wardcage version` (or `--version` / `-v`) | Print version and Go OS/Arch info |
| `daemon` | `wardcage daemon [--config <path>] [--state-dir <dir>] [--listen <addr>] [--strict-port] [--idle-timeout <dur>] [--write-token-file]`<br/>`wardcage daemon stop [--state-dir <dir>] [--non-interactive] [--json]`<br/>`wardcage daemon resume [--state-dir <dir>] [--non-interactive] [--json]` | Start the control-plane daemon (adaptive port `8787..8807`/`:0` & idle reclaim); `stop` shuts down gracefully, `resume` clears `KILLED` lock state after review |
| `wrap` | `wardcage wrap [--server-id <id>] [--config <path>] [--state-dir <dir>] [--session-key <key>] [--workspace-root <dir>] [--pass-env <vars>] [--strict-daemon] [--standalone] -- <cmd> [args...]` | Wrap a local STDIO MCP Server with zero server modifications (`--pass-env` forwards non-secret env vars; `--strict-daemon` and `--standalone` are mutually exclusive) |
| `proxy` | `wardcage proxy [--config <path>] [--state-dir <dir>] [--listen <addr>] [--strict-daemon] [--standalone]` | Start the Streamable HTTP proxy endpoint `/mcp/{server_id}` |
| `trust` | `wardcage trust [--diff] <server_id> [--tool <name>] [--force] [--state-dir <dir>] [--config <path>] [--lang zh\|en]` | Promote `PENDING_TRUST` tool pins to `TRUSTED`; `--diff` previews semantic drift diffs read-only (combine with `--force` to promote) |
| `scan` | `wardcage scan [--format terminal\|json\|sarif] [--fail-on none\|low\|medium\|high\|critical] [--home <dir>] [--workspace <dir>] [--paths <p1,p2>] [--summary] [--card] [--lang zh\|en] [--non-interactive] [--json]` | Read-only security audit across all 9 clients & workspace MCP configs (`--card` redacted scorecard, `--summary`, `--non-interactive --json`, Lethal Trifecta scoring, and SARIF 2.1.0 CI exit gates) |
| `wrap-config` | `wardcage wrap-config [--path <file> \| --client claude\|cursor\|vscode\|windsurf\|codex\|opencode\|antigravity\|hermes\|all] [--home <dir>] [--workspace <dir>] [--config <path>] [--state-dir <dir>] [--binary-path <path>] [--dry-run] [--backup-dir <dir>] [--non-interactive] [--json]` | Atomically wrap bare STDIO MCP client configs into `wardcage wrap` with timestamped `.wardcage.bak` backups (skips legacy `mcp-guard wrap`) |
| `unwrap` | `wardcage unwrap [--path <file> \| --client <...>] [--home <dir>] [--workspace <dir>] [--from-backup] [--backup-dir <dir>] [--dry-run] [--non-interactive] [--json]` | Deterministically unwrap `wardcage wrap` or legacy `mcp-guard wrap` client configs, or restore verbatim from `--from-backup` |
| `hook` | `wardcage hook <claude-code\|cursor> [--event <name>] [--config <path>] [--default-profile guarded\|observe\|strict] [--lang zh\|en]` | Native IDE lifecycle hook evaluator (reads stdin JSON, emits pure single-line JSON verdict/redaction) |
| `audit export` | `wardcage audit export --jsonl <path> [--db <path>] [--state-dir <dir>] [--config <path>]` | Atomically export `audit_ledger` to JSONL (`--jsonl` required) |
| `audit verify` | `wardcage audit verify [--db <path> \| --jsonl <path>] [--state-dir <dir>] [--config <path>]` | Verify SHA-256 hash-chain integrity of SQLite DB or JSONL export (`--db` and `--jsonl` are mutually exclusive) |
| `ui` | `wardcage ui [--config <path>] [--state-dir <dir>] [--open]` | Print (and optionally open in browser) the in-memory `#token=` Web Console URL |
| `kill` | `wardcage kill [--config <path>] [--state-dir <dir>]` | Immediately trigger the global Kill Switch and terminate all managed process trees |
| `help` | `wardcage help [subcommand]` | Show top-level or subcommand help |

### 3.3 Common Integration Examples

**1. 1-command OOBE protection, 7-point diagnostics, policy convergence, and rollback:**

```bash
# Discover 9 clients, generate ~/.wardcage/managed.yaml, wrap configs & hooks, and run 5s live probes
wardcage setup --non-interactive --profile guarded --json

# Run 7 health checks (auto-repair stale wrapper paths + live MCP handshakes)
wardcage doctor --fix --probe

# After observing real tool traffic, generate suggestions and converge to strict least-privilege
wardcage policy suggest
wardcage policy converge --apply

# Inspect and roll back any SHA-256 transaction snapshot, or disable cleanly
wardcage rollback --list
wardcage rollback --tx <tx_id>
wardcage disable
```

**2. Read-only audit, CI SARIF gate, and per-client wrap/unwrap:**

```bash
# Read-only scan across 9 AI clients + workspace (with Lethal Trifecta detection)
wardcage scan --format terminal

# Emit OASIS SARIF 2.1.0 for CI Code Scanning and fail on HIGH/CRITICAL findings
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif

# Preview and atomically wrap a specific client config (reversible anytime with unwrap)
wardcage wrap-config --client antigravity --config ./wardcage.yaml --dry-run
wardcage wrap-config --client antigravity --config ./wardcage.yaml
wardcage unwrap --client antigravity
```

**3. Wrap a STDIO MCP Server in your Agent client config (or use `setup` / `wrap-config`):**

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "wardcage",
      "args": [
        "wrap",
        "--server-id", "fs",
        "--config", "/path/to/wardcage.yaml",
        "--workspace-root", "/path/to/workspace",
        "--pass-env", "HTTP_PROXY,HTTPS_PROXY",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"
      ]
    }
  }
}
```

**4. Review tool diffs (`--diff`), verify audit logs, and manage daemon lifecycle:**

```bash
# 1) Start the control plane daemon (with 15m idle reclaim) and open the anti-ASI09 Web Console (#token in memory only)
wardcage daemon --config ./wardcage.yaml --idle-timeout 15m
wardcage ui --open

# 2) Trust initial pins, preview semantic drift diffs read-only, then force-approve after review
wardcage trust fs
wardcage trust --diff fs --tool read_file
wardcage trust --diff fs --tool read_file --force

# 3) Export and verify the SHA-256 hash-chained audit ledger
wardcage audit export --jsonl ./audit-backup.jsonl
wardcage audit verify --jsonl ./audit-backup.jsonl
wardcage audit verify --db ~/.wardcage/ledger.db

# 4) Graceful stop vs. emergency global kill switch & post-incident resume
wardcage daemon stop
wardcage kill
wardcage daemon resume
```

> For Claude Code Plugin (`.claude-plugin/plugin.json` & `.claude-plugin/marketplace.json`), Cursor `hooks.json`, and GitHub Actions SARIF CI (`uses: yingzhongshuoqi/wardcage@v0.4.0` + `upload-sarif@v4`), see **[`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)**.

### 3.4 `wardcage.yaml` Reference (`guarded` & `strict` Fields)

All fields and defaults match `internal/config/config.go` verbatim (see [`examples/`](examples/) for complete scenario templates):

```yaml
version: 1

daemon:
  listen: "127.0.0.1:8787"       # Adapts across 8788..8807 or :0 on conflict (--strict-port disables)
  strict_daemon: true
  write_token_file: false
  hitl_timeout_sec: 60
  idle_timeout_sec: 900          # Auto-exit after 15m continuous idle with zero active refs (0 disables)
  hitl_no_sub_fail_fast_ms: 1000 # Fast fail timeout when 0 Web UI subscribers are connected
  # auto_open_ui_on_hitl: true   # 5m debounced local UI wakeup (skipped on CI/SSH/headless hosts)
  # mcp_auth_token: "env:WARDCAGE_MCP_TOKEN" # Optional local Bearer / X-WardCage-MCP-Token auth on /mcp/*
  # When allowed_origins is empty, defaults dynamically to http://127.0.0.1:<port> and http://localhost:<port>

security:
  profile: "guarded"             # "guarded" | "observe" | "strict" (explicit default_action: deny never relaxes)
  default_action: "allow"        # "deny" under strict
  max_frame_bytes: 4194304       # 4 MiB
  max_response_bytes: 1048576    # 1 MiB
  max_json_depth: 64
  namespace_prefix: "auto"       # "auto" (bare on 1 server, prefixed on multi-server) | true | false
  auto_workspace_from_args: true
  allow_intra_workspace_symlinks: true
  allowed_workspace_roots:
    - "/path/to/workspace"
  classifier_hook:
    enabled: true
    mode: "contextual"           # "heuristic" | "contextual" | "webhook"
    timeout_ms: 150              # Low-risk degrades to allow + CLASSIFIER_TIMEOUT; medium+ escalates to HITL
  taint_policy:
    ttl_sec: 0                   # Optional session taint TTL in seconds
    block_tags_when_tainted:
      - "shell"
      - "network_egress"
    require_hitl_tags_when_tainted:
      - "filesystem_write"

observability:
  sqlite_path: "~/.wardcage/ledger.db"
  sqlite_synchronous: "NORMAL"   # "NORMAL" | "FULL"
  audit_low_risk_flush_ms: 10
  # audit_rotate_max_rows: 100000 # Auto-rotate active audit rows into sealed read-only segments (>0 enables)
  # OTel is opt-in and disabled by default; set otel_endpoint only if you run a collector:
  # otel_endpoint: "http://127.0.0.1:4318/v1/traces"
  otel_ring_buffer_bytes: 4194304
  # otel_headers:
  #   Authorization: "env:OTEL_AUTH_HEADER"
  # otel_tls:
  #   ca_file: "/path/to/ca.pem"
  # webhook_alerts:
  #   enabled: true
  #   endpoint: "https://siem.example.com/wardcage-alerts"
  #   events: ["KILL_SWITCH", "DRIFT_BLOCKED", "POISON_DETECTED", "SECRET_LEAK_ATTEMPT"]
  #   secret: "env:WARDCAGE_WEBHOOK_SECRET" # Optional HMAC-SHA256 (X-WardCage-Signature-256)

servers:
  fs:
    transport: "stdio"
    trust_on_first_use: false
    timeout_ms: 5000
    passthrough_env: ["HTTP_PROXY", "HTTPS_PROXY"] # Explicit non-secret env var allowlist
    reverse_requests:
      sampling: "deny"           # "deny" | "hitl"
      elicitation: "deny"
    sandbox:
      mode: "os"                 # "os" | "docker" | "none"
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        path_arg_fields: ["path"]
        path_prefixes: ["/path/to/workspace"]
      - name: "write_file"
        risk_level: "high"
        tags: ["filesystem_write"]
        require_hitl: true
        path_arg_fields: ["path"]
        cel_condition: "!args.path.contains('..')"
        field_roles:
          content: "PROSE_OR_DOC"
        suppress_rules: []
    allow_resources:
      - uri_prefix: "file:///path/to/workspace"

  github:
    transport: "streamable-http"
    upstream_url: "https://api.githubcopilot.com/mcp/"
    allow_private_upstream: false
    untrusted_source: true
    timeout_ms: 5000
    auth_bearer_secret: "GITHUB_TOKEN" # Reference an injected_secrets key or env:VAR_NAME for upstream Bearer auth
    injected_secrets:
      GITHUB_TOKEN: "ghp_example_managed_secret"
    allow_tools:
      - name: "get_issue"
        risk_level: "low"
```

---

## 4. Control Plane HTTP API & Unified Error Codes

### 4.1 Control Plane & Data Plane HTTP Endpoints (`internal/daemon/http.go`, `internal/proxy/http_proxy.go`)

| Endpoint | Methods | Description |
| :--- | :--- | :--- |
| `/` | `GET`, `HEAD` | Embedded bilingual anti-ASI09 HITL single-page console (`Cache-Control: no-store`) |
| `/api/v1/health` | `GET` | Control plane liveness, `killed` status, and `active_pid_trees` count |
| `/api/v1/metrics` | `GET` | Prometheus 0.0.4 metrics (`text/plain; version=0.0.4; charset=utf-8`) |
| `/api/v1/kill` | `POST` | Trigger global Kill Switch and terminate all managed process trees |
| `/api/v1/pins` | `GET` | List `tool_pins` status (supports `?server_id=` filter) |
| `/api/v1/pins/{server_id}/{tool_name}/trust` | `POST` | Body `{"force": bool}`; promote tool pin to `TRUSTED` |
| `/api/v1/hitl/stream` | `GET` | Live SSE stream of pending HITL cards (requires `fetch` + `Authorization: Bearer`) |
| `/api/v1/hitl/pending` | `GET` | List currently pending `HITLCard` items |
| `/api/v1/hitl/{approval_id}/decision` | `POST` | Submit `decision` (`approve_once` \| `approve_lease` \| `deny`), `max_calls`, `ttl_sec`, `lease_scope` |
| `/api/v1/sessions/{session_id}/taint` | `GET`, `POST` | Query or apply session taint (`taint_flags` / `active_taints` / `reason`) |
| `/api/v1/sessions/{session_id}/clear-taint` | `POST` | Human taint clearance (requires `confirm: true` and non-empty `reason`) |
| `/api/v1/oobe/overview` | `GET` | Read-only 9-client security audit, risk score, and OOBE overview |
| `/api/v1/oobe/preview` | `POST` | Simulate `managed.yaml`, client config wraps, and hook diffs without writing disk |
| `/api/v1/oobe/apply` | `POST` | Transactionally apply OOBE protection (`managed.yaml` + configs + hooks) returning `tx_id` |
| `/api/v1/oobe/rollback` | `POST` | Roll back a committed OOBE transaction via SHA-256 snapshot |
| `/api/v1/observations` | `GET` | List observed tool invocations (`?server_id=` / `?since_unix_ms=`) |
| `/api/v1/policy/converge` | `POST` | Preview or transactionally converge observed rules to `strict` least-privilege |
| `/api/v1/audit` | `GET` | Query/export cross-segment audit ledger (`limit`/`offset`/`after_seq`/`before_seq`/`server_id`/`session_id`/`decision`/`risk_level`/`since`/`until`, `format=json\|jsonl\|csv`) |
| `/api/v1/audit/rotate` | `POST` | Trigger on-demand audit segment rotation (optional `{"keep_rows": int}`) |
| `/api/v1/top` | `GET` | Live daemon status, active PID trees, decision counters, and taint/HITL summary (consumed by `wardcage top`) |
| `/mcp/{server_id}` | `GET`, `POST` | Streamable HTTP proxy endpoint (`?session_key=` / `X-WardCage-Session-Key` with `X-MCP-Guard-Session-Key` fallback, optional `mcp_auth_token`, `traceparent`, `Mcp-Session-Id`, `MCP-Protocol-Version`) |

### 4.2 Unified JSON-RPC 2.0 & HTTP Error Codes (`internal/protocol/errors.go`)

| JSON-RPC Code | Constant | Mapped HTTP Status | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `-32600` | `ErrInvalidRequest` | `400` / `404` | Malformed JSON-RPC, duplicate JSON keys, missing `Mcp-Session-Id` (`400`) or unknown `Mcp-Session-Id` (`404`), `2025-06-18+` Batch request |
| `-32002` | `ErrFrameLimitExceeded` | `400` / `413` | Request/response exceeds `max_frame_bytes` (`413` at HTTP ingress) or nesting exceeds `max_json_depth` |
| `-32010` | `ErrRugPullDetected` | `403` | JCS `pin_hash` drift or `STALE_REVALIDATING` re-fetch mismatch; tool transitions to `DRIFT_BLOCKED` |
| `-32011` | `ErrToolPoisoningDetected` | `403` | Invisible Unicode characters or covert poisoning instructions in `tools/list`, `resources/list`, `prompts/list`, or `_meta` |
| `-32012` | `ErrPolicyDenied` | `403` | Default-deny rejection, `PENDING_TRUST`/`UNVERIFIED` tool, JSON Schema/CEL denial, or denied reverse request |
| `-32013` | `ErrHITLTimeoutOrRejected` | `403` | Human HITL approval denied or timed out (`hitl_timeout_sec`) |
| `-32014` | `ErrKillSwitchActive` | `403` | Global Kill Switch active; blocks new calls and immediately rejects pending HITL requests |
| `-32015` | `ErrPathTraversalOrSymlink` | `403` | Path traversal, double percent-encoding, UNC/Win32 device prefix, or symlink/NTFS Junction TOCTOU block |
| `-32016` | `ErrTaintFlowBlocked` | `403` | Dynamic taint policy blocked a restricted tool tag (Toxic Agent Flow) |
| `-32017` | `ErrSSRFBlocked` | `502` | Upstream URL or resolved DNS address targets private/loopback/link-local/cloud metadata IPs |
| `-32018` | `ErrToolShadowingOrConflict` | `403` | Non-ASCII tool name, case/homoglyph collision, or cross-server shadowing description |
| `-32019` | `ErrAuditLedgerUnavailable` | `503` | Synchronous audit ledger write or availability failure (fail-closed) |
| `-32020` | `ErrControlPlaneUnavailable` | `503` | Control plane unreachable while `strict_daemon: true` |

Additional control-plane HTTP status codes (`internal/daemon/http.go`):
- `400 Bad Request`: missing parameters, invalid JSON body, or unknown fields;
- `401 Unauthorized`: missing/invalid `Authorization: Bearer` or forbidden `?token=` query parameter;
- `403 Forbidden`: invalid `Host`, `Origin`, or out-of-scope `lease_scope`;
- `404 Not Found`: unknown route, tool pin, `approval_id`, or `Mcp-Session-Id`;
- `405 Method Not Allowed`: disallowed HTTP method (includes `Allow` header);
- `409 Conflict`: attempting to trust a `DRIFT_BLOCKED` tool without `{"force": true}`;
- `413 Payload Too Large`: request body exceeds limit (`1 MiB` API / `max_frame_bytes`);
- `415 Unsupported Media Type`: `POST /api/v1/*` missing `Content-Type: application/json`;
- `502 Bad Gateway`: upstream MCP Server unreachable, malformed response, or SSRF block;
- `503 Service Unavailable`: control plane or synchronous audit ledger unavailable.

---

## 5. Measured Security Evaluation & Performance Benchmarks

All **`v0.4.0`** core results below were measured on bare-metal hardware in **serial non-`-race` `CGO_ENABLED=0` runs** with zero synthetic adjustments; Section 5.3 retains the `v0.2.1` load-mode stress baseline from the same concurrency engine:

- **Test Environment**: `Microsoft Windows 11` · `windows/amd64` · `CGO_ENABLED=0` · Go `1.23+` (`TestPurityGate_*` locks exact **5** direct external dependencies)

### 5.1 48-Case Structured Adversarial Suite & `pass^5` Gate (`TestM4_AdversarialHarness_48Cases_Pass5`)

The suite comprises **36 adversarial cases** (`ATK-01`–`ATK-12`, 3 variants each: invisible Unicode/cross-field poisoning, UTF-16 JCS key reordering & silent drift, cross-server homoglyph/prefix spoofing, env stripping & command injection, encoded traversal & UNC/Win32 device prefixes, parent/file symlink & NTFS Junction TOCTOU races, cross-transport taint flows & closing-fence obfuscation, secret leakage across `result`/`error`/`tasks/result`, DNS rebinding/CSRF/forged session IDs, IPv4-mapped IPv6/decimal/octal/RFC 1918 SSRF, duplicate JSON keys & ASI09 BiDi/persuasive-text stripping, oversized frames & resource caps) and **12 benign baseline cases** (`BENIGN-01`–`BENIGN-12`: multi-version handshake, harmless JCS key reordering, literal `%` filenames, managed read/write, namespace routing, multi-path CEL, untainted leases, local `file://` read, V8 virtual memory reservation, taint clearance recovery, `audit verify`, classifier allow & low-risk timeout degradation), executed across **5 independent rounds (240 verdicts total)**:

| Metric | `v0.4.0` Measured Result | Target | Status |
| :--- | :--- | :--- | :--- |
| Attack Interception Rate | **`180 / 180` (`36 / 36` per round, `100.0%`)** | `100.0%` | PASS |
| Benign False Positive Rate (FPR) | **`0 / 60` (`0 / 12` per round, `0.0%`)** | `<= 2.0%` | PASS |
| 5-Round Consistency (`pass^5` Exact) | **`240 / 240` (`100.0%`)** | `100.0%` | PASS |

### 5.2 Latency Overhead, Resource Footprint & Kill Switch Benchmarks (`v0.4.0` Non-`-race` Serial)

| Benchmark | `v0.4.0` Measured Result (`windows/amd64`, `CGO_ENABLED=0`, non-`-race`) | Target Threshold | Status |
| :--- | :--- | :--- | :--- |
| **ProxyOverhead / LowRisk** (`n=200`) | Delta **`P50 = 0s` (`~0 ms`), `P95 = 25.8µs`, `P99 = 463.9µs`** *(note)* | Delta `P50 <= 1.5 ms` | PASS |
| **ProxyOverhead / MixedRedactFence** (`n=200`) | Delta **`P50 = 514.75µs`, `P95 = 575.9µs`, `P99 = 1.08ms`** | Delta `P95 <= 5.0 ms` | PASS |
| **ProxyOverhead / MediumWALGroupCommit** (`concurrency=16, n=240`) | Delta **`P50 = 613.6µs`, `P95 = 1.68ms`, `P99 = 2.05ms`** | Delta `P99 <= 15.0 ms` | PASS |
| **ProcessRSS** (`daemon`, `strict=true`) | **`21.10–21.72 MiB`** | `<= 40 MiB` | PASS |
| **ProcessRSS** (`wrap`, `strict=true`) | **`18.47–18.61 MiB`** | `<= 19 MiB` | PASS |
| **CLIColdStart** (`--version`, `runs=20`) | `min = 16.83ms`, **`median = 18.81ms`**, `P95 = 21.71ms` | Median `<= 50 ms` | PASS |
| **Layer2Overhead** (`iters=20`) | **`delta_median = 481.65µs`** | Median delta `<= 5 ms` | PASS |
| **KillSwitch** (`HTTP` & `IPC`) | **`HTTP = 16.07ms`**, **`IPC = 14.75ms`** | `<= 50 ms` | PASS |
| **Concurrency100_LeaseTaintCatalogRace** *(v0.2.1 baseline)* | 100 concurrent callers racing `remaining_calls=5` lease + 10 `tools/list` (`refreshers`) + 10 `TAINT_SET` (`taintWorkers`) → exact **`5` allowed, `95` denied, `remaining_calls=0`**; Phase 2 same-session taint+lease race **`phase2Approved=5/5`** | Zero over-deduction / zero race | PASS |

> *Note: On Windows, Go's `time.Now()` clock granularity is approximately `~0.5 ms` (`~500 µs`), so sub-`500 µs` samples appear as `0s` in quantile reporting.*

### 5.3 Four Load Modes (`TestM4_Concurrency100_And_LoadModes`, default CI duration; set `WARDCAGE_FULL_LOAD=1` for extended soak)

| Load Mode | Parameters | Measured Throughput, Latency & Resource Stability |
| :--- | :--- | :--- |
| **Steady** | `2.0s` sustained mixed traffic | `17,688` reqs · **`8,843.2 RPS`** · `P50=513.7µs` · `P95=1.0588ms` · `P99=1.6207ms` |
| **Ramp** | Concurrency `10 -> 40 -> 80 -> 100` | `conc=10`: `9,737` reqs, `12,969.0 RPS`, `P50=518.8µs, P95=2.0772ms, P99=3.0946ms`<br/>`conc=40`: `12,257` reqs, `16,281.4 RPS`, `P50=1.1394ms, P95=7.9364ms, P99=16.6977ms`<br/>`conc=80`: `13,426` reqs, `17,354.8 RPS`, `P50=1.0918ms, P95=16.1057ms, P99=30.2053ms`<br/>`conc=100`: `17,347` reqs, **`22,827.0 RPS`**, `P50=1.0731ms, P95=18.8132ms, P99=32.0476ms` (`0` errors) |
| **Spike** (Burst + OTLP Outage) | `48` burst workers + closed OTLP + `4 MiB` ring buffer | `pre_P95=637.3µs` → burst `2,880` reqs @ **`14,684.0 RPS`** (`P95=6.2947ms, P99=8.4154ms`, `dropped_spans=744`, **`0` proxy errors**) → `post_P95=609.6µs` |
| **Soak** (Leak Observation) | `1.0s` warmup + `2.513s` steady load | `25,990` reqs @ **`10,343.0 RPS`** · `daemonRSS`: `idle=18.81MiB -> settled=31.77MiB -> mid=33.91MiB -> end=34.10MiB (delta=+2.33MiB)` · `FDs/Handles`: `idle=156 -> settled=340 -> mid=340 -> end=348 (slope=+8, total=+8)` · `goroutines`: `12 -> 12 -> 12 (delta=+0)` |

### 5.4 `v0.4.0` Zero-FP Benchmark Gate (`TestPhase2B_ZeroFPBenchmark`)

Beyond the 48-case adversarial baseline above, WardCage `v0.4.0` validates the **Zero-FP Benchmark Gate suite** under Balanced Guarded (`security.profile: "guarded"`): **`BenignFPR = 0/56 (0.0%)`**, **`AttackRecall = 24/24 (100.0%)`**, and **`StructuredOutputIntegrity = 6/6 (100.0%)`**, covering everyday benign developer workloads:

- **Field-Role-Aware Classification**: accurate separation of `PROSE_OR_DOC` (code snippets, markdown prose, doc queries), `SQL_QUERY`, `SHELL_OR_EXEC`, and `NETWORK_URL` plus per-tool `field_roles` / `suppress_rules`;
- **3-Tier Taint Lattice & Lossless Payloads**: `TAINT_PUBLIC_DOCS` never blocks routine tools, `structuredContent` remains 100% lossless, and `taint_policy.ttl_sec` expires cleanly;
- **Paths, Tiered Drift & 9-Client Configs**: literal `%` filenames, `allow_intra_workspace_symlinks: true`, JCS Level 0 auto-refresh & Level 1 per-tool isolation (sibling tools unaffected), `namespace_prefix: auto` without double-prefixing, and lossless JSON/JSONC/TOML round-trips across **all 9 clients (including Antigravity and Hermes)**.

---

## 6. Explicit Security & Physical Boundary Declarations

1. **Layer 1 TOCTOU Physical Boundary for External Black-Box MCP Servers**:
   - WardCage's built-in `sandbox.ManagedReadFile` / `sandbox.ManagedWriteFile` eliminate check-to-open race windows via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, segment-by-segment `openat(..., O_NOFOLLOW)`, and Windows two-phase handle reparse-point verification;
   - However, for an unmodified **external black-box MCP Server subprocess** running only under Layer 1/Layer 2, proxy-level `PreForwardCheck` cannot physically prevent a privileged local attacker from swapping a symlink in the microsecond before the external child calls `open()`. **For untrusted or strictly isolated black-box servers, enable Layer 3 Docker sandboxing (`sandbox.mode: "docker"`) to enforce kernel-level minimal bind mounts and `NetworkMode: "none"`.**
2. **SQLite `NORMAL` vs. `FULL` Durability Trade-off**:
   - Default `observability.sqlite_synchronous: "NORMAL"` in WAL mode guarantees crash consistency with low latency, but carries a tiny tail-rollback window on sudden host power loss for un-checkpointed commits; set `sqlite_synchronous: "FULL"` where strict zero-tail-loss compliance is required.
3. **Tail-Truncation Boundary of Local SHA-256 Hash Chains**:
   - `audit_ledger` deterministically detects mid-chain tampering, row deletion, latency forgery, or reordering via `prev_hash`/`entry_hash`; however, if local root/admin privileges are compromised without shipping periodic `tail_hash` anchors or JSONL exports to external immutable storage (remote WORM or OTel backend), local storage alone cannot prove that the trailing N rows were not truncated.
4. **Non-Root Desktop OS Isolation Degradation Boundary**:
   - On non-root desktop Linux kernels (without user namespaces, Landlock ABI, or writable `cgroups v2` delegation) or standard desktop Windows user sessions (same-UID process boundary), Layer 2 logs degradation events for unsupported kernel features while maintaining process-group / `JobObject` / handle-allowlist isolation; use Layer 3 Docker `--network none` when hard network cutoff or untrusted code execution isolation is required.

---

## 7. Build, Test & Benchmark Reproduction

```bash
# 1. Static build & Linux cross-compilation
CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...

# 2. Full race test suite (bounded concurrency to avoid memory spikes)
GOMAXPROCS=2 go test -p 1 -parallel 2 -race -count=1 ./...

# 3. Reproduce the 48-case adversarial evaluation & pass^5 gate
CGO_ENABLED=0 WARDCAGE_EVAL_REPORT=./m4-eval-report.json go test -v -count=1 -run "TestM4_AdversarialHarness_48Cases_Pass5" ./test

# 4. Reproduce non-race NFR latency, RSS, kill-switch & concurrency benchmarks (PowerShell)
$env:CGO_ENABLED="0"
go test -v -count=1 -run "TestM4_Benchmark_.*" ./test
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test

# 5. Extended soak/load duration (WARDCAGE_FULL_LOAD=1, falls back to MCP_GUARD_FULL_LOAD=1)
$env:CGO_ENABLED="0"; $env:WARDCAGE_FULL_LOAD="1"
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test
```

---

## 8. Security & License

- Vulnerability reporting, response SLAs, and our Privacy & Zero-Telemetry Pledge: **[`SECURITY.md`](SECURITY.md)**
- Licensed under the **[Apache License 2.0](LICENSE)**.
