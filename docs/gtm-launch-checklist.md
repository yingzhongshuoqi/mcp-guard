# WardCage v0.4.0 GTM Launch Checklist & Copy-Ready Assets

> **Repository-Local Assets Only**: This document contains pre-flight checklists and copy-ready launch drafts for `WardCage` (`wardcage` / `yingzhongshuoqi/wardcage`, `v0.4.0`, `Apache-2.0`). No external submissions or posts are executed automatically.

---

## 0. Pre-Publish Verification Gate

Before tagging `v0.4.0` or submitting to any external registry:

- [ ] **Version & License Consistency**: Verify `v0.4.0` and `Apache-2.0` across `cmd/wardcage/main.go`, `internal/daemon/daemon.go`, `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `packaging/npm/wardcage/package.json` (`node packaging/npm/sync-version.mjs --check`), `packaging/pypi/pyproject.toml`, `packaging/homebrew/wardcage.rb`, `packaging/scoop/wardcage.json`, and `packaging/winget/*.yaml`.
- [ ] **Tag Release & Provenance**:
  ```bash
  git tag -a v0.4.0 -m "release: v0.4.0"
  git push origin v0.4.0
  # Verify SLSA provenance after GitHub Actions finishes:
  gh attestation verify --owner yingzhongshuoqi dist/SHA256SUMS.txt
  ```
- [ ] **Validate Claude Code Plugin**:
  ```bash
  claude plugin validate ./
  ```
- [ ] **Build & Smoke-Test npm / PyPI Packages**:
  ```bash
  node packaging/npm/sync-version.mjs --version 0.4.0 --check
  python3 packaging/pypi/build_wheels.py --version 0.4.0 --dist-dir dist --out-dir dist/wheels
  ```
- [ ] **Record Demo GIF (optional refresh)**:
  ```bash
  vhs docs/demo.tape
  ```

---

## 1. Package Managers (Homebrew Tap, Scoop Bucket, WinGet)

### 1.1 Homebrew Tap (`yingzhongshuoqi/homebrew-tap`)
- [ ] Confirm `HOMEBREW_TAP_TOKEN` secret is configured in repo Actions (or copy rendered `Formula/wardcage.rb` manually after release).
- [ ] Verify SHA-256 hashes match `SHA256SUMS.txt` from `v0.4.0` release.
- [ ] Run local audit & install test:
  ```bash
  brew tap yingzhongshuoqi/tap
  brew install wardcage
  brew audit --strict yingzhongshuoqi/tap/wardcage
  brew test yingzhongshuoqi/tap/wardcage
  ```
- **Future `homebrew-core` threshold**: Track `>= 75` Stars (third-party PR) or `>= 225` Stars (maintainer PR).

### 1.2 Scoop Bucket (`yingzhongshuoqi/scoop-bucket`)
- [ ] Confirm `SCOOP_BUCKET_TOKEN` secret is configured (or update `bucket/wardcage.json` from `packaging/scoop/wardcage.json` with `SHA256SUMS.txt`).
- [ ] Smoke-test on Windows:
  ```powershell
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket
  scoop install yingzhongshuoqi/wardcage
  wardcage --version
  ```
- **Future `ScoopInstaller/Main` threshold**: Track `>= 500` Stars and `>= 150` Forks.

### 1.3 WinGet (`microsoft/winget-pkgs`)
- [ ] Update `packaging/winget/Yingzhongshuoqi.WardCage*.yaml` with `0.4.0`, `ReleaseDate`, and uppercase SHA-256 checksums for both `x64` and `arm64`.
- [ ] Validate locally on Windows:
  ```powershell
  winget validate --manifest packaging\winget
  ```
- [ ] Fork `microsoft/winget-pkgs` and copy manifests to `manifests/y/Yingzhongshuoqi/WardCage/0.4.0/`, or run:
  ```powershell
  wingetcreate update Yingzhongshuoqi.WardCage --version 0.4.0 --urls `
    https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.4.0/wardcage_v0.4.0_windows_amd64.exe `
    https://github.com/yingzhongshuoqi/wardcage/releases/download/v0.4.0/wardcage_v0.4.0_windows_arm64.exe
  ```

---

## 2. Developer Registries & Marketplaces

### 2.1 npm (`wardcage` + `@wardcage/cli-*`)
- [ ] Run `node packaging/npm/sync-version.mjs --version 0.4.0`.
- [ ] Populate `bin/wardcage(.exe)` inside the 6 generated `@wardcage/cli-<os>-<arch>` directories from `packaging/npm/platform-template/package.json`.
- [ ] Publish the 6 `@wardcage/cli-*` packages first, then publish `packaging/npm/wardcage` (`--provenance`).
- [ ] Smoke-test: `npx wardcage@0.4.0 scan --card`

### 2.2 PyPI (`wardcage` for `uvx wardcage scan`)
- [ ] Build all 6 platform wheels via `python3 packaging/pypi/build_wheels.py --version 0.4.0 --dist-dir dist`.
- [ ] Publish `.whl` files via PyPI Trusted Publishing (OIDC) or `twine upload dist/wheels/*.whl`.
- [ ] Smoke-test: `uvx wardcage scan --card`

### 2.3 GitHub Marketplace (`action.yml`)
- [ ] Open the `v0.4.0` GitHub Release edit page -> check **"Publish this Action to the GitHub Marketplace"**.
- [ ] Primary Category: **Security** | Secondary Category: **Code quality**.
- [ ] Verify icon (`shield`) and color (`blue`) render cleanly.

### 2.4 Claude Code Plugin Marketplace
- [ ] Self-hosted Day-1 install works immediately via `.claude-plugin/marketplace.json`:
  ```text
  /plugin marketplace add yingzhongshuoqi/wardcage
  /plugin install wardcage
  ```
- [ ] Submit `https://github.com/yingzhongshuoqi/wardcage` to `https://claude.ai/directory/manage` for official directory review.

### 2.5 Glama (`glama.ai`) & Awesome Lists
- [ ] Sign in to `glama.ai/mcp/servers` via GitHub OAuth and submit `yingzhongshuoqi/wardcage`.
- **Copy-Ready Description**:
  > WardCage is a pure-Go (`CGO_ENABLED=0`), `<1ms` local zero-trust MCP security gateway, scanner, and sandbox for AI coding agents (Claude Code, Cursor, Codex CLI, VS Code, Windsurf, OpenCode, Antigravity, Hermes). It audits local configs for plaintext secrets, broad root mounts, and Lethal Trifecta combinations (`scan --card`), pins tool definitions using RFC 8785 UTF-16 JCS (`trust --diff`), blocks prompt-injection and dynamic taint exfiltration, and provides an anti-ASI09 local approval console with a hash-chained SQLite audit ledger.
- **Key Features (3-8 bullets)**:
  - Read-only audit across 9 AI coding clients with Lethal Trifecta detection and SARIF 2.1.0 output
  - RFC 8785 UTF-16 JCS tool pinning and semantic rug-pull diffing
  - Dynamic taint tracking & neutral context fencing (`[MCP_UNTRUSTED_DATA ...]`)
  - OS-native 3-layer sandboxing (Landlock / JobObject / optional Docker) with zero Docker requirement
  - Reversible transactional client wrapping (`setup` / `rollback`) and native IDE hooks
- [ ] Once Glama badge URL is live, open a clean alphabetical PR to `punkpeye/awesome-mcp-servers` under **Security** / **Proxies & Gateways**.

### 2.6 PulseMCP (`pulsemcp.com`)
- [ ] Submit via `pulsemcp.com` directory / newsletter submission form.
- **Copy-Ready Pitch**:
  > **WardCage (`v0.4.0`) — Pure-Go Local Zero-Trust Firewall & Scanner for MCP (Apache-2.0)**
  > With `trailofbits/mcp-context-protector` archived, WardCage provides an actively maintained, single-binary (`CGO_ENABLED=0`, 5 direct deps, ~18.5 MiB RSS) local MCP gateway and 9-client config scanner. Run `npx wardcage scan --card` or `uvx wardcage scan --card` in 3 seconds without Docker, try `wardcage demo` offline without touching real configs, and protect STDIO + Streamable HTTP servers with RFC 8785 JCS pinning, taint tracking, and hash-chained SQLite auditing.

---

## 3. Community Launch Drafts (Copy-Ready)

### 3.1 Hacker News (`Show HN`)
- **Title**:
  > `Show HN: WardCage – A <1ms zero-trust local firewall & sandbox for MCP (single Go binary, no Docker)`
- **Author Comment**:
  ```text
  Hi HN, I built WardCage (https://github.com/yingzhongshuoqi/wardcage, Apache-2.0) to put a deterministic local zero-trust boundary in front of MCP servers used by Claude Code, Cursor, Codex, VS Code, Windsurf, OpenCode, Antigravity, and Hermes.

  Why build this without requiring Docker:
  Most developers run local `npx`/`uvx` STDIO MCP servers directly from IDE JSON/TOML files and don't want Docker Desktop idling on a laptop just to guard filesystem or git tools. WardCage compiles to a static CGO_ENABLED=0 Go binary with 5 direct external dependencies (enforced by a compile-time purity test) and runs in ~18.5 MiB RSS.

  What it does:
  1. Read-only config audit (`wardcage scan --card` / `--format sarif`): detects plaintext secrets, broad root/home mounts, unwrapped servers, and "Lethal Trifecta" combinations (private data + untrusted ingestion + exfil sink).
  2. Reversible transactional wrapping (`wardcage setup` / `rollback`): losslessly wraps JSON/JSONC/TOML client configs with SHA-256 snapshots and injects Claude Code / Cursor hooks.
  3. Interception pipeline (`wardcage wrap` / `proxy`): pins tool definitions with RFC 8785 UTF-16 JCS to block silent rug-pulls (`-32010 DRIFT_BLOCKED`), scans for hidden Unicode/Cf poisoning, tracks dynamic session taint, redacts outbound secrets, and routes risky calls to a localhost anti-ASI09 approval console.

  Try it offline without modifying any real config: `wardcage demo` (or `npx wardcage scan --card`).

  Honest boundaries: OS-level isolation uses Landlock + openat2 on Linux and JobObjects + path canonicalization on Windows (optional Layer 3 Docker is available for untrusted black-box servers). Happy to answer questions on the JCS pinning, Windows symlink/junction defenses, or benchmark harness.
  ```

### 3.2 Reddit (`r/ClaudeAI`, `r/cursor`)
- **Title**:
  > `I built a single-binary <1ms Go firewall & read-only config scanner for Claude Code / Cursor MCP servers (reversible setup + offline demo)`
- **Body**:
  ```text
  If you have multiple MCP servers wired into `.claude.json` or `.cursor/mcp.json`, it's surprisingly easy to accidentally expose plaintext tokens, mount `~` or `/`, or combine private data + untrusted web/GitHub input + an execution/exfil sink (the "Lethal Trifecta").

  I built **WardCage** (Apache-2.0, pure Go, no Docker required) so you can audit and lock down local MCP configs safely:

  - **3-second read-only audit (touches nothing on disk):**
    `npx wardcage scan --card` (or `uvx wardcage scan --card` / `brew tap yingzhongshuoqi/tap && brew install wardcage`)
  - **Offline sandbox demo (zero changes to your real configs):**
    `wardcage demo` — simulates a plaintext secret leak, a tool rug-pull diff (`trust --diff`), and a tainted exfil block.
  - **One-command reversible protection:**
    `wardcage setup` wraps your configs with SHA-256 rollback snapshots (`wardcage rollback` restores byte-for-byte anytime).

  Repo: https://github.com/yingzhongshuoqi/wardcage
  Zero telemetry, 100% local. Feedback welcome!
  ```

### 3.3 Reddit (`r/netsec`)
- **Title**:
  > `WardCage (Apache-2.0): Defending MCP against RFC 8785 JCS rug-pulls, Unicode tag poisoning, symlink TOCTOU, and DNS rebinding in pure Go`
- **Body**:
  ```text
  Sharing WardCage (https://github.com/yingzhongshuoqi/wardcage), an open-source local zero-trust MCP gateway and scanner built with CGO_ENABLED=0 and 5 direct dependencies.

  Technical details of interest for security review:
  - **Tool Pinning & Rug-Pull Detection**: Canonicalizes tool schemas/descriptions using RFC 8785 UTF-16 JCS (`internal/scanner/jcs.go`) and supports signed policy bundles (`wardcage policy bundle/verify`, Ed25519) + `wardcage-pins.lock`.
  - **Unicode & Output Fencing**: Strips/flags Unicode Cf/variation-selector smuggling and wraps untrusted outputs in `[MCP_UNTRUSTED_DATA ...]` while enforcing cross-tool dynamic taint (`ERR_TAINT_FLOW_BLOCKED`).
  - **Path & SSRF Hardening**: Linux `openat2` (`RESOLVE_NO_SYMLINKS`) / Windows two-stage NTFS junction verification, plus `net.Dialer.Control` SSRF IP pinning against DNS rebinding on Streamable HTTP upstreams and webhooks.
  - **Tamper-Evident Audit**: Hash-chained SQLite WAL ledger (`wardcage audit verify`) with segmented rotation (`audit_segments`).

  You can run the read-only scanner (`wardcage scan --card`), offline attack simulation (`wardcage demo`), or run the adversarial test suite directly from source. Feedback on threat model gaps or bypasses is very welcome.
  ```

### 3.4 V2EX (`/go/share`, `/go/programmer`)
- **Title**:
  > `[开源] WardCage v0.4.0：面向 Claude Code / Cursor / Codex 的纯 Go 本地零信任 MCP 安全防火墙与 3 秒体检工具`
- **Body**:
  ```text
  给日常重度使用 Claude Code、Cursor、Codex、Antigravity 等 AI Coding 工具的同学分享一个开源项目：**WardCage**（Apache-2.0，纯 Go `CGO_ENABLED=0` 静态单二进制，仅 5 个直接外部依赖，无需 Docker，内存约 18.5 MiB）。

  解决的痛点很直接：本地接了一堆 `npx`/`uvx` MCP Server 后，很容易出现配置明文 Key、根目录挂载过宽、上游工具描述静默篡改（Rug Pull）或跨 Server 提示词注入外泄（Lethal Trifecta）。

  主要能力：
  1. **3 秒只读体检（不改任何本地文件）**：`npx wardcage scan --card`（或 `uvx wardcage scan --card`），自动扫描本机 9 大客户端配置，输出脱敏安全评级卡片（无路径/无用户名/无密钥原文，可直接截图）。
  2. **零风险离线试玩**：`wardcage demo --lang zh`，纯内存模拟明文泄露、Rug Pull Diff 和污点阻断，不碰 `~/.wardcage` 和任何真实配置。
  3. **可逆一键防护**：`wardcage setup` 生成独立托管策略并记录 SHA-256 回滚快照，随时 `wardcage rollback` 还原；Windows 下双击友好，支持中/英双语 CLI 与本地防 ASI09 审批台。
  4. **v0.4.0 新增能力**：Ed25519 签名策略包与 `wardcage-pins.lock`、纯 stdlib `wardcage top` 实时终端监控、分段审计日志轮转及 `/api/v1/audit` 导出。

  GitHub：https://github.com/yingzhongshuoqi/wardcage
  完全本地运行、零遥测上报，欢迎 Go 和 AI 编程领域的同学提 Issue / PR 拍砖。
  ```
