# WardCage

**简体中文** | [English](README_EN.md) | [安全政策与零遥测承诺 (SECURITY.md)](SECURITY.md)

> **原 MCP-Guard（Formerly MCP-Guard）平滑更名与兼容声明**：**WardCage** 即原 **MCP-Guard**（`v0.2.x`）。自 `v0.3.0` 起全面启用 `WardCage` 品牌、`wardcage` CLI、Go 模块 `github.com/yingzhongshuoqi/wardcage`、`wardcage.yaml` 配置与 `~/.wardcage` 状态目录，同时内建 **2 个次版本平滑兼容层**：
> - **零破坏自动回退**：继续识别 `mcp-guard.yaml` / `.mcp-guard.yaml`、`~/.mcp-guard`（仅向 `stderr` 输出迁移提示，绝不污染 `stdout`）、`MCP_GUARD_*` 环境变量与 `X-MCP-Guard-Session-Key` 请求头；
> - **跨代接管与还原**：`wardcage scan`、`wrap-config` 与 `unwrap` 无损兼容历史 `mcp-guard wrap` 配置与 `.mcp-guard.bak` 备份；保留 `mcp-guard` 别名启动时仅向 `stderr` 打印弃用提示，不影响 JSON-RPC / Hook 输出；
> - **跨代理围栏保持中立**：上下文防注入围栏 `[MCP_UNTRUSTED_DATA ...]` / `[/MCP_UNTRUSTED_DATA]` 保持原样不变；
> - **本地优先零遥测**：默认零外连、零埋点、所有审计与状态严格留在本地，详见 **[`SECURITY.md`](SECURITY.md)**。

**WardCage** 是面向 AI Coding Agent（Claude Code、Cursor、Codex CLI、Hermes Agent 等）的本地零信任 MCP（Model Context Protocol）安全网关与策略控制面，采用纯 Go（`CGO_ENABLED=0`）实现静态单二进制分发，仅引入 5 个直接外部依赖，在几乎零侵入的情况下为本地 STDIO 与远程 Streamable HTTP MCP Server 提供协议安全、动态污点追踪、最小权限沙箱隔离与可验证审计闭环。

---

## 30 秒快速上手

> 首次使用？请参阅分步入门指南 **[新手快速上手与「先观察再收敛」实践](docs/getting-started.md)**、**[原生 IDE Hook 与 CI/SARIF 集成指南](docs/hooks-and-ci.md)**、**[安全披露与零遥测隐私承诺](SECURITY.md)**，或直接复用 **[`examples/`](examples/)** 中的 4 份开箱配置。

### 1. 多渠道一键安装

- **Linux / macOS 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash

  # 可选：同时创建 mcp-guard -> wardcage 临时兼容软链
  curl -fsSL https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.sh | bash -s -- --legacy-shim
  ```
- **Windows PowerShell 一键安装（自动校验 `SHA256SUMS.txt`）**：
  ```powershell
  # 默认安装至 %LOCALAPPDATA%\Programs\wardcage\bin（不自动修改 PATH）
  irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1 | iex

  # 可选：同时将安装目录写入当前用户 PATH（另支持 -LegacyShim 生成 mcp-guard.exe 兼容别名）
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/yingzhongshuoqi/wardcage/main/scripts/install.ps1))) -AddToPath
  ```
- **包管理器（Homebrew / Scoop / WinGet）**：
  ```bash
  # Homebrew (macOS / Linux，附带 mcp-guard 兼容软链)
  brew tap yingzhongshuoqi/tap && brew install wardcage

  # Scoop (Windows，同时注册 wardcage 与 mcp-guard)
  scoop bucket add yingzhongshuoqi https://github.com/yingzhongshuoqi/scoop-bucket && scoop install yingzhongshuoqi/wardcage

  # WinGet (Windows)
  winget install Yingzhongshuoqi.WardCage
  ```
- **Go 源码安装（Go 1.23+，`CGO_ENABLED=0`）**：
  ```bash
  CGO_ENABLED=0 go install github.com/yingzhongshuoqi/wardcage/cmd/wardcage@latest
  ```

### 2. 生成配置并接入客户端（零篡改已有配置）

```bash
# 新手推荐使用 observe「先观察再收敛」模式（省略 --mode 则生成默认 strict 严格零信任配置）
wardcage init --preset filesystem --mode observe

# 启动本地控制面并打开双语防 ASI09 Web 控制台
wardcage daemon --config ./wardcage.yaml
wardcage ui --open
```

- **中/英双语 CLI 与 Web 控制台**：CLI 支持全局或子命令 `--lang zh|en`（优先级：`--lang` → 环境变量 `WARDCAGE_LANG`（兼容回退 `MCP_GUARD_LANG`）→ 系统语言 `LC_ALL`/`LC_MESSAGES`/`LANG` 或 Windows `GetUserDefaultUILanguage()`）；嵌入式 Web 控制台顶部提供一键 **`中文 / EN`** 切换（自动检测 `navigator.language` 并持久化至 `localStorage` `wardcage_lang`，首次自动迁移旧 `mcp_guard_lang`）。
- **Windows 资源管理器双击友好体验**：无参数直接双击 `wardcage.exe` 时（通过 Win32 `GetConsoleProcessList == 1` 识别）不会一闪而过——会自动输出中/英双语指引（`wardcage init`/`scan`/`ui`）、自动连接或拉起本地临时 Daemon 并通过 `ShellExecuteW` 在默认浏览器打开 `#token=` 审批台（无黑框弹窗，不可用时回退打印 URL），最后暂停在 `按回车键退出... (Press Enter to exit...)`；终端与 CI 下的无参数调用保持原样退出码 `2`。
- **开箱配置模板（[`examples/`](examples/)）**：
  - [`examples/filesystem-quickstart.yaml`](examples/filesystem-quickstart.yaml) — 最小本地 `filesystem` 零信任配置
  - [`examples/git-and-filesystem.yaml`](examples/git-and-filesystem.yaml) — 日常研发双 Server（`filesystem` + `git`），写文件与推送强制 HITL
  - [`examples/github-streamable-http.yaml`](examples/github-streamable-http.yaml) — 远程 Streamable HTTP `github`（含 `untrusted_source: true` 污点防护、SSRF 阻断、凭据脱敏与评论 HITL）
  - [`examples/observe-and-converge.yaml`](examples/observe-and-converge.yaml) — 新手「先观察，再收敛」入门配置（含四步收敛指引）

---

## 1. 架构概览：轻重分离零信任模型

WardCage 将高频数据面与重型控制面严格解耦，并通过编译期依赖门禁（`test/purity_gate_test.go`）强制锁定边界：

```mermaid
flowchart LR
    Agent["AI Coding Agent<br/>(Claude Code / Cursor / Codex)"]
    SPA["嵌入式防 ASI09 Web 控制台<br/>(127.0.0.1:8787 / #token 内存态)"]

    subgraph Light["轻量数据面 (wardcage wrap / proxy)"]
        Wrap["wardcage wrap<br/>有界行帧 STDIO 代理<br/>(无 SQLite / 无 Docker / 无 UI)"]
        HTTPProxy["wardcage proxy<br/>Streamable HTTP POST/GET SSE<br/>(抗 DNS 重绑定 SSRF / Session 签发)"]
        Pipeline["七段串行拦截流水线<br/>JCS 钉扎 · 静态扫描 · 污点 · CEL/Schema · 脱敏围栏"]
        L12["Layer 1 原子路径/受管文件<br/>Layer 2 OS 隔离 (Setpgid / JobObject / Landlock)"]
    end

    subgraph Heavy["常驻控制面 (wardcage daemon)"]
        IPC["跨平台安全 IPC<br/>(UDS + flock / Named Pipe + SDDL + LockFileEx)"]
        Control["HTTP 控制面 & 熔断器<br/>(5 层 Anti-CSRF / Kill Switch / 进程树追踪)"]
        SQLite["独占 SQLite WAL (modernc.org/sqlite)<br/>tool_pins · scoped_leases · audit_ledger SHA-256 链"]
        L3["Layer 3 Docker 容器沙箱<br/>(internal/dockersandbox 仅 daemon 可导入)"]
        Obs["Pure-Go OTel GenAI 环形缓冲 (4 MiB)<br/>Prometheus /api/v1/metrics"]
    end

    UpstreamSTDIO["本地 STDIO MCP Server"]
    UpstreamHTTP["远程 Streamable HTTP MCP Server"]

    Agent <-->|STDIO JSON-RPC 2.0| Wrap
    Agent <-->|"HTTP POST/GET (/mcp/{server_id})"| HTTPProxy
    Wrap --> Pipeline
    HTTPProxy --> Pipeline
    Pipeline <-->|UDS / Named Pipe| IPC
    Pipeline --> L12
    L12 <-->|剥离环境变量 + 凭证注入| UpstreamSTDIO
    HTTPProxy <-->|"Dialer Control 防 SSRF"| UpstreamHTTP
    IPC --> Control
    Control --> SQLite
    Control --> L3
    Control --> Obs
    SPA <-->|"Host/Origin/Bearer + fetch SSE"| Control
```

### 1.1 轻重依赖约束与 `CGO_ENABLED=0`

`go.mod` 严格锁定以下 **5 个直接外部依赖**（由 `TestPurityGate_GoModAllowlist` 与 `TestPurityGate_GoListDepsAndImports` 持续验证）：

| 依赖包 | 作用域 | 用途 |
| :--- | :--- | :--- |
| `gopkg.in/yaml.v3` | `internal/config` | `wardcage.yaml` 解析与严格校验 |
| `golang.org/x/sys` | `internal/ipc`, `internal/sandbox`, `internal/dockersandbox`, `internal/i18n` | Linux `openat2`/Landlock/`flock` 与 Windows JobObject/Named Pipe/SDDL/系统语言原语 |
| `modernc.org/sqlite` | `internal/store` | 纯 Go（无 CGO）SQLite WAL 存储引擎 |
| `github.com/google/cel-go` | `internal/policy` | 参数级细粒度策略表达式评估（5 ms 超时 Fail-Closed） |
| `github.com/santhosh-tekuri/jsonschema/v6` | `internal/policy` | 工具入参 JSON Schema 强校验与配置覆写 |

包边界规则：
- `internal/protocol` 仅依赖 Go 标准库。
- `internal/scanner`、`internal/sandbox`、`internal/taint`、`internal/ipc`、`internal/config`、`internal/initgen`、`internal/i18n` 禁止导入 `sqlite`、`cel-go`、`jsonschema`、`daemon`、`dockersandbox`、`observability` 或 `embed`。
- `internal/hook`（本地 IDE Hook 轻评估器）受 `policyProxyPkgs` 门禁约束，仅可复用 `config`、`policy`、`protocol`、`sandbox`、`taint`、`scanner`，严禁导入 `daemon`、`store`、`dockersandbox`、`observability`、`sqlite`、`docker` 或 `embed`。
- `internal/dockersandbox`、`internal/observability`、`internal/store`（仅 `cmd/wardcage` 离线 `trust`/`audit` 命令例外）仅允许由 `internal/daemon` 导入。

---

## 2. 核心安全能力（M0 – M5 全链路）

### M0 – M1：协议代理底座与跨平台控制面

- **有界 STDIO 代理（`wardcage wrap`）**：自定义有界行帧读取器强制限制 `max_frame_bytes`（默认 `4 MiB`，超限返回 `-32002`），严禁向 `stdout` 写入任何非 JSON-RPC 2.0 帧；支持确定性 `session_id` 派生与 `--strict-daemon` / `--standalone` 运行模式。
- **Streamable HTTP 与 SSE 代理（`wardcage proxy` / `daemon`）**：
  - 暴露 `/mcp/{server_id}` 的 `POST` 与 `GET`（`text/event-stream`）代理端点，支持 `?session_key=` / `X-WardCage-Session-Key`（兼容回退 `X-MCP-Guard-Session-Key`）跨传输绑定与会话状态机；
  - 校验 `MCP-Protocol-Version`，兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`（在 `2025-06-18+` 拒绝 Batch `[...]` 请求，并支持 `tasks/*` 结果脱敏与截断）；
  - `initialize` 签发高熵 CSPRNG `Mcp-Session-Id`，阻断缺失 `Mcp-Session-Id`（HTTP `400`）与未授权/自造 Session ID（HTTP `404` / `-32600`）。
- **防解析器分歧与深度护栏**：基于 `json.RawMessage` 无损保留 `_meta` / `structuredContent` 等扩展字段；递归校验重复 JSON Key（`-32600`）与超限嵌套深度（默认 `max_json_depth: 64`，超限返回 `-32002`）。
- **DNS 解析后抗重绑定 SSRF 防护**：在 URL 预检与 `net.Dialer.Control` 阶段剥离 IPv4-mapped IPv6（如 `[::ffff:127.0.0.1]`）并拒绝十进制/八进制非规范 IPv4 字面量，阻止私网/环回/链路本地/云元数据（`169.254.169.254`）连接（`-32017`）。
- **反向请求控制（`reverse_requests`）**：统一拦截 Server 发起的 `sampling/createMessage` 与 `elicitation/create`，默认 `deny`（`-32012`），可按 Server 配置 `hitl` 接入 Daemon 带外审批。
- **跨平台安全 IPC 与五层防 CSRF 控制面**：
  - Linux/macOS 采用 `0600` Unix Domain Socket（`wardcage-control.sock`）+ `flock`；Windows 采用限定当前用户 SID 的 SDDL Named Pipe（`\\.\pipe\wardcage-control-<sid>`）+ `LockFileEx`；拒绝受管子进程树读取 `GetUILaunchURL`；
  - HTTP 控制面强制 `Host` 白名单（`127.0.0.1:<port>` / `localhost:<port>`）、`Origin` 白名单（禁止 `null` 和通配符 `*`）、拒绝 `?token=` Query 参数并常量时间校验 `Authorization: Bearer`、强制 `POST /api/v1/*` 携带 `Content-Type: application/json`。

### M2：UTF-16 JCS 工具钉扎、Rug-Pull 语义 Diff、静态投毒扫描与 7 客户端体检

- **RFC 8785 §3.2.3 UTF-16 JCS 规范化与 Rug Pull 语义 Diff 闭环**：
  - 按 UTF-16 代码单元（`uint16`）升序排序对象键、遵循 ES6 最短精确数字与最小转义，对 9 字段 `CanonicalToolPayload` 计算 SHA-256 `pin_hash`；
  - `tool_pins` 表由 Daemon 独占 SQLite WAL `BEGIN IMMEDIATE` 原子维护（支持从 v0.1 自动无损迁移增加 `prev_pin_hash` 与 `prev_schema_snapshot`）；未信任工具保持 `PENDING_TRUST`（调用拒绝 `-32012`）；`pin_hash` 漂移立即转入 `DRIFT_BLOCKED`（`-32010`）并自动保留最近一次可信基线快照；
  - 拦截 `notifications/tools/list_changed` 转入 `STALE_REVALIDATING`，在下次 `tools/call` 前同步重拉上游 `tools/list` 并复核 `pin_hash`；
  - 提供纯标准库 `DiffToolSnapshots` 语义差异比对（标题、描述、属性增删改、必填项、枚举、输出 Schema、Annotations、`_meta`）、`wardcage trust [--diff] <server_id> [--tool <tool_name>] [--force]`（`--diff` 只读预览中/英语义差异，配合 `--force` 确认重放行并刷新基线；支持在线 IPC 与持 `control.lock` 离线 SQLite 回退）及控制面 `GET /api/v1/pins`（含 `diff_summary`）、`POST /api/v1/pins/{server_id}/{tool_name}/trust`。
- **静态投毒与跨服务劫持扫描（`internal/scanner`）**：
  - 递归扫描 `tools/list`、`resources/list`、`prompts/list` 与 `_meta`，检出 Unicode `Cf` 隐形字符（如 `U+200B`）、Variation Selectors（`U+FE00`/`U+E0100`）、Unicode Tag Block（`U+E0001..U+E007F`）及敏感路径隐蔽指令（`-32011`）；
  - 强制 ASCII 工具名白名单 `^[a-zA-Z0-9_.-]+$`，阻断大小写碰撞、同形字欺骗与跨服务覆盖劫持描述（`-32018`）；
  - `namespace_prefix: true` 时执行双向 `<server_id>__<tool_name>` 重写与路由映射，免疫伪造前缀注入。
- **7 大 AI 客户端只读体检、Lethal Trifecta、SARIF 2.1.0 与原子 `wrap-config` / `unwrap`**：
  - `wardcage scan` 覆盖 **7 大 AI Coding 客户端（+ Hermes）**：Claude Desktop（含 macOS、Windows `%APPDATA%` 与 Windows MSIX 沙箱路径）、Claude Code（`~/.claude.json`、`.mcp.json`）、Cursor、VS Code / GitHub Copilot（支持 `"servers"` 与 `"inputs"` 占位符及默认值检测）、Windsurf / Devin、OpenAI Codex CLI（`config.toml`）与 OpenCode（支持 JSONC 去注释与 `"mcp"` 数组型 `"command"` / `"environment"`）；
  - **Lethal Trifecta 跨服务组合风险评估**：当同一批未包装 MCP Server 同时覆盖「敏感私有数据访问 + 不可信外部内容输入 + 外泄/执行出口」三条腿时，自动产出 `CRITICAL` 级 `LETHAL_TRIFECTA_RISK` 告警；
  - 支持 `terminal`、`json` 与 **OASIS SARIF 2.1.0**（`--format sarif`）输出、`--fail-on <none|low|medium|high|critical>` CI 门禁退出码及 `--workspace` / `--paths` 隔离扫描，并配套官方复合 GitHub Action（[`action.yml`](action.yml)）；
  - **`wardcage wrap-config` / `wardcage unwrap`**：支持 `--dry-run` 差异预览、按路径哈希隔离的带时间戳 `.wardcage.bak` 原子备份与临时文件重命名替换、明文密钥告警（提示迁移至 `env:VAR`）以及跨 JSON / JSONC / Codex TOML 的无损双向还原（含 `--from-backup` 逐字节恢复，同时跨代识别并还原历史 `mcp-guard wrap` 与 `.mcp-guard.bak`）。

### M3：凭证托管、策略引擎、Scoped HITL、原生 Hook 与防 ASI09 控制台

- **STDIO 环境变量剥离、受控透传与出站双引擎脱敏**：启动子进程前清空宿主机环境（如 `OP_SERVICE_ACCOUNT_TOKEN`、`AWS_SECRET_ACCESS_KEY`），仅注入收敛运行基线、`injected_secrets` 及显式声明的非敏感变量白名单（`passthrough_env` / `--pass-env`，内置自动过滤密钥命名变量）；远程 HTTP 上游支持通过 `auth_bearer_secret` 引用托管密钥注入 `Authorization: Bearer`；基于纯 Go Aho-Corasick 与正则对 `result`、`error`、`tasks/result` 及 SSE 事件流执行 `[REDACTED_BY_WARDCAGE]` 脱敏并记录 `SECRET_LEAK_ATTEMPT`。
- **Default-Deny + JSON Schema + CEL 策略引擎**：默认拒绝所有未声明工具（`-32012`）；执行 `jsonschema/v6` 入参校验、支持 `schema_overrides` 覆写、以及 5 ms 超时 Fail-Closed 的 `cel-go` 条件表达式评估。
- **Scoped HITL 租约审批（`scoped_leases`）**：
  - 结合 `path_arg_fields[]` 提取与 `filepath.Rel` 段边界校验计算规范 `arg_scope_hash`；
  - 仅在未污染会话下允许签发受限租约，通过单语句 `UPDATE ... RETURNING` 原子扣减 `remaining_calls`，高并发下严格零超扣。
- **升级版防 ASI09 带外双语 Web 控制台（`internal/daemon/static/index.html`）**：
  - `HITLCard` 强制剥离工具 `description` 与 `_reason` 等安抚性字段，清理不可见/BiDi/控制字符与多余空白，文本参数仅展示 `content_bytes` 与 `content_sha256`；
  - 零外部构建依赖 SPA：顶部内置 **`中文 / EN`** 语言切换（自动检测 `navigator.language` 并持久化至 `localStorage` `wardcage_lang`，兼容迁移旧 `mcp_guard_*`），读取 `#token=` 至 JS 内存后立即执行 `history.replaceState(null, "", "/")`，通过 `fetch()` + `ReadableStream` 携带 `Authorization: Bearer` 消费 `GET /api/v1/hitl/stream` 并支持 **`1s -> 2s -> 4s -> 8s -> 15s` 指数退避断线重连**；
  - 严格使用 `textContent` 渲染防止 DOM XSS，内置 **Browser Notification API 桌面通知开关 + `(N)` 标题未读角标**、**卡片实时倒计时**、**`Y` / `N` 键盘快捷键**、**`导出 YAML 规则` 一键生成安全 `allow_tools` 片段**，以及 **Tool Pins & Drift 语义差异管理面板**（支持直接在控制台查看 `diff_summary` 并执行 Trust / Force Trust）。
- **原生 IDE 生命周期 Hook 模式（`wardcage hook` + `.claude-plugin/plugin.json`）**：
  - 轻量无 Daemon 评估模式（`internal/hook`），支持 **Claude Code**（`PreToolUse` / `PostToolUse`，仓库内置 [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json)）与 **Cursor**（`beforeMCPExecution` / `afterMCPExecution`），复用完整策略引擎、启发式/Webhook 分类器、Layer 1 路径守门、入站密钥检测以及出站脱敏/隐形字符剥离/投毒围栏，纯单行 JSON 输出（详见 [`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)）。
- **Kill Switch 全局紧急熔断**：通过 `wardcage kill`、`POST /api/v1/kill` 或 IPC `KillAll` 立即广播 `KILL` 事件、唤醒并拒绝挂起 HITL 请求（`-32014`）、强杀所有 `managed_pid_tree` 进程树并清理残留容器。

### M4：三层跨平台自适应执行沙箱

- **Layer 1 协议感知路径守门与原子受管文件（`internal/sandbox`）**：
  - `ValidateLocalPath` / `ValidateFileURI`：仅对 `file://` URI 执行单次百分号解码并阻断双编码穿越（`%252e%252e`），普通本地路径保留合法字面 `%` 文件名（如 `100%20_report.txt`、`tax_15%.csv`）；跨平台拒绝 `..` 越界、UNC（`\\host\share`）、Win32 设备前缀（`\\.\`、`\\?\`）与控制字符（`-32015`）；
  - `PreForwardCheck`、`ManagedReadFile`、`ManagedWriteFile`：Linux 优先使用 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`（不支持时回退逐级 `openat(..., O_NOFOLLOW)`）；macOS 使用逐级 `openat(..., O_NOFOLLOW)`；Windows 采用两阶段重解析点检测（`FILE_FLAG_OPEN_REPARSE_POINT` + `FileAttributeTagInfo` 后常规打开，禁用 `CREATE_ALWAYS`/`TRUNCATE_EXISTING`，并校验 `GetFinalPathNameByHandleW` 段边界后才执行截断写入）。
- **Layer 2 跨平台 OS 轻量进程隔离（`internal/sandbox`）**：
  - Linux：`Setpgid` 独立进程组、通过 FD 传递配置的无环境泄漏 `__sandbox-shim`、`PR_SET_NO_NEW_PRIVS`、可选纯 Go Landlock LSM（非支持内核记录降级日志）、尽力而为 `cgroups v2` 限额及 `RLIMIT_NOFILE`/`RLIMIT_NPROC`；**严禁设置 `RLIMIT_AS`**，确保 V8/Node.js 等依赖大虚拟地址空间预留的运行时不发生误杀；
  - Windows：`CREATE_SUSPENDED` → `StartupInfoEx`（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 严格句柄继承白名单）→ `JobObject`（`KILL_ON_JOB_CLOSE` / 活动进程与内存限额）→ 可选 Restricted Token → `ResumeThread`；
  - macOS：`Setpgid` 与 `RLIMIT_NOFILE`/`RLIMIT_NPROC`。
- **Layer 3 Docker 容器沙箱（`internal/dockersandbox`）**：
  - 直连 Docker Engine REST API（Unix Socket / Windows Named Pipe / `DOCKER_HOST`）；
  - 强制加固基线：`User: "10001:10001"`、`ReadonlyRootfs: true`、`Tmpfs: {"/tmp": "rw,noexec,nosuid,size=64m"}`、`CapDrop: ["ALL"]`、`SecurityOpt: ["no-new-privileges:true"]`、默认 `NetworkMode: "none"`、`PidsLimit: 64`、`Memory: 256 MiB`（可通过 `docker_options` 覆盖）、授权工作区最小绑定挂载，以及 `timeout_ms` 到期强杀与容器回收。

### M5：动态污点传播、防篡改审计账本、观测与语义降级

- **两阶段同步污点传播与上下文围栏（`internal/taint`）**：
  - 当命中 `untrusted_source: true` 或 `allow_resources[].taint_on_read` 时，在响应写回 Agent 前同步阻塞等待 Daemon `SetSessionTaint` ACK 推进单调 `taint_epoch`，并向订阅 Proxy 广播更新（`LocalTaintCache` 拒绝回退旧 `taint_epoch`）；
  - 污点态自动跳过并禁用多期 `scoped_lease`，高风险/受阻标签工具触发 `-32016` 或强制单次 HITL；
  - 出站非信任内容执行 `max_response_bytes`（默认 `1 MiB`）截断（追加 `[TRUNCATED_BY_WARDCAGE]`），包裹 `[MCP_UNTRUSTED_DATA server="<id>" tool="<name>"]...[/MCP_UNTRUSTED_DATA]` 结构化围栏，并将正文中的闭合标签及其大小写/空白/零宽字符混淆变体转义为 `[\u002fMCP_UNTRUSTED_DATA]`；支持通过 `POST /api/v1/sessions/{session_id}/clear-taint`（需 `confirm: true` 与非空 `reason`）人工清污恢复。
- **单源 SQLite WAL SHA-256 哈希链审计账本（`internal/store`）**：
  - 由 Daemon 唯一 `AuditWriter` Goroutine 串行化写入 `audit_ledger`；低风险 `ALLOW` 按 `audit_low_risk_flush_ms`（默认 `10 ms`）异步批刷，中/高/危及 `DENY`/`HITL_*`/`KILL`/`TAINT_CLEARED`/`SECRET_LEAK_ATTEMPT` 走 `250 µs` 窗口合并组提交（Group-Commit）同步落盘；
  - 使用整型微秒 `latency_us` 与 `prev_hash | seq | ... | entry_hash` 计算链式 SHA-256 摘要，支持 `wardcage audit export --jsonl <path>` 与 `wardcage audit verify --db | --jsonl` 全链验真。
- **Pure-Go OTel GenAI 遥测与 Prometheus `/api/v1/metrics`（`internal/observability`）**：
  - 内置无锁阻塞的 `OTLPExporter`（默认 `4 MiB`、上限 `8 MiB` 有界环形缓冲区，默认关闭仅在显式配置 `otel_endpoint` 时启用），导出 `gen_ai.operation.name`、`gen_ai.tool.name`、`gen_ai.tool.call.id`、`wardcage.decision`、`wardcage.taint_flags`、`wardcage.overhead_ms`、`wardcage.classifier_timeout`、`wardcage.error_code`、`wardcage.audit_entry_hash` 等属性；后端故障时仅丢弃溢出旧 Span 并递增 `wardcage_otel_dropped_spans_total`，绝不阻塞主代理链路；
  - `GET /api/v1/metrics` 暴露标准 Prometheus 0.0.4 文本指标：`wardcage_requests_total`、`wardcage_audit_writes_total`、`wardcage_otel_exported_spans_total`、`wardcage_otel_dropped_spans_total`、`wardcage_otel_export_errors_total`、`wardcage_taint_blocks_total`、`wardcage_classifier_timeouts_total`。
- **150 ms 语义分类器超时降级（`internal/policy/classifier.go`）**：
  - 当开启 `security.classifier_hook` 且静态策略通过后调用二级分类器，严格执行硬截止期限（默认 `150 ms`）；
  - 低风险（`low`）调用在分类器超时或出错时自动降级放行并写入 `CLASSIFIER_TIMEOUT` 审计记录与指标；中/高/危（`medium`/`high`/`critical`）超时或出错时 Fail-Closed 升级至人工 HITL 审批。

---

## 3. 快速上手与 CLI / 配置指南

### 3.1 构建与版本核验

```bash
# 静态构建单二进制（默认 CGO_ENABLED=0）
CGO_ENABLED=0 go build -o wardcage ./cmd/wardcage

# 查看版本与运行时平台（默认输出 0.3.0，发布构建由 ldflags 注入版本）
./wardcage version
# 或 ./wardcage --version / ./wardcage -v
```

### 3.2 CLI 子命令全览（100% 对齐 `cmd/wardcage/main.go`）

- **全局语言参数**：`--lang zh|en`（优先级：`--lang` → `WARDCAGE_LANG`（兼容回退 `MCP_GUARD_LANG`）→ 系统语言 `LC_ALL`/`LC_MESSAGES`/`LANG` 或 Windows `GetUserDefaultUILanguage()`）。
- **配置文件自动发现顺序**（省略 `--config` 时）：`WARDCAGE_CONFIG`（兼容回退 `MCP_GUARD_CONFIG`）→ `./wardcage.yaml` → `./.wardcage.yaml` → `./mcp-guard.yaml` → `./.mcp-guard.yaml` → `<state-dir>/wardcage.yaml` → `<state-dir>/mcp-guard.yaml` → `~/.mcp-guard/mcp-guard.yaml` → 内置默认安全配置（`default_action: deny`）。

| 子命令 | 用法与完整参数 | 说明 |
| :--- | :--- | :--- |
| `init` | `wardcage init [--preset <list>] [--mode strict\|observe] [--workspace <dir>] [--output <path>] [--binary-path <path>] [--stdout] [--force] [--client claude\|cursor\|codex\|all\|none] [--lang zh\|en]` | 生成可直接运行的 `wardcage.yaml` 与可复制客户端片段（默认 `--preset filesystem --mode strict --output ./wardcage.yaml --client all`，不修改用户现有客户端配置） |
| `version` | `wardcage version`（或 `--version` / `-v`） | 输出版本与 Go OS/Arch 信息 |
| `daemon` | `wardcage daemon [--config <path>] [--state-dir <dir>] [--listen <addr>] [--write-token-file]` | 启动控制面守护进程、IPC、SQLite WAL 与 HTTP 服务 |
| `wrap` | `wardcage wrap [--server-id <id>] [--config <path>] [--state-dir <dir>] [--session-key <key>] [--workspace-root <dir>] [--pass-env <vars>] [--strict-daemon] [--standalone] -- <cmd> [args...]` | 零侵入包装本地 STDIO MCP Server（`--pass-env` 透传非敏感环境变量；`--strict-daemon` 与 `--standalone` 互斥） |
| `proxy` | `wardcage proxy [--config <path>] [--state-dir <dir>] [--listen <addr>] [--strict-daemon] [--standalone]` | 启动 Streamable HTTP 代理端点 `/mcp/{server_id}` |
| `trust` | `wardcage trust [--diff] <server_id> [--tool <name>] [--force] [--state-dir <dir>] [--config <path>] [--lang zh\|en]` | 晋升 `PENDING_TRUST` 工具钉扎为 `TRUSTED`；`--diff` 预览语义差异（仅加 `--force` 时写入晋升） |
| `scan` | `wardcage scan [--format terminal\|json\|sarif] [--fail-on none\|low\|medium\|high\|critical] [--home <dir>] [--workspace <dir>] [--paths <p1,p2>]` | 只读安全审计 7 大客户端与工作区 MCP 配置（含 Lethal Trifecta 评分与 SARIF 2.1.0 CI 门禁） |
| `wrap-config` | `wardcage wrap-config [--path <file> \| --client claude\|cursor\|vscode\|windsurf\|codex\|opencode\|all] [--home <dir>] [--workspace <dir>] [--config <path>] [--binary-path <path>] [--dry-run] [--backup-dir <dir>]` | 原子、可逆地将裸 STDIO MCP 配置改写为 `wardcage wrap`，写入前生成带时间戳 `.wardcage.bak` 备份（并跳过历史 `mcp-guard wrap`） |
| `unwrap` | `wardcage unwrap [--path <file> \| --client <...>] [--home <dir>] [--workspace <dir>] [--from-backup] [--backup-dir <dir>] [--dry-run]` | 确定性还原被 `wardcage wrap` 或历史 `mcp-guard wrap` 包装的配置，或通过 `--from-backup` 逐字节恢复 `.wardcage.bak`/`.mcp-guard.bak` |
| `hook` | `wardcage hook <claude-code\|cursor> [--event <name>] [--config <path>] [--lang zh\|en]` | 原生 IDE 生命周期 Hook 评估（读取 stdin JSON，输出纯单行 JSON 裁决或脱敏结果） |
| `audit export` | `wardcage audit export --jsonl <path> [--db <path>] [--state-dir <dir>] [--config <path>]` | 将 `audit_ledger` 原子导出为 JSONL（`--jsonl` 必填） |
| `audit verify` | `wardcage audit verify [--db <path> \| --jsonl <path>] [--state-dir <dir>] [--config <path>]` | 校验 SQLite DB 或 JSONL 导出文件的哈希链完整性（`--db` 与 `--jsonl` 互斥） |
| `ui` | `wardcage ui [--config <path>] [--state-dir <dir>] [--open]` | 获取（并可选在浏览器打开）带内存 `#token=` 的控制面 URL |
| `kill` | `wardcage kill [--config <path>] [--state-dir <dir>]` | 立即触发全局 Kill Switch 熔断并终止所有受管进程树 |
| `help` | `wardcage help [subcommand]` | 查看顶层或指定子命令帮助 |

### 3.3 常用集成示例

**1. 生成入门配置、只读体检并原子包装/还原客户端配置：**

```bash
# 30 秒生成本地配置与 Claude Code / Cursor / Codex 可复制片段（不改动原配置）
wardcage init --preset filesystem,git --mode observe --output ./wardcage.yaml

# 扫描本机 7 大客户端与工作区配置（含 Lethal Trifecta 检测）
wardcage scan --format terminal

# CI / 代码扫描输出 OASIS SARIF 2.1.0 并在发现 HIGH/CRITICAL 时退出码 1
wardcage scan --workspace . --format sarif --fail-on high > wardcage.sarif

# 预览并原子包装客户端配置（支持随时无损 unwrap 还原）
wardcage wrap-config --client cursor --config ./wardcage.yaml --dry-run
wardcage wrap-config --client cursor --config ./wardcage.yaml
wardcage unwrap --client cursor
```

**2. 在 Agent 客户端配置中接入 `wardcage wrap`（或使用 `wrap-config` 自动生成）：**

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

**3. 审核工具指纹（`--diff`）、原生 Hook 与 GitHub Actions SARIF：**

```bash
# 1) 启动控制面 Daemon 并打开防 ASI09 HITL 控制台（URL #token 仅存内存）
wardcage daemon --config ./wardcage.yaml
wardcage ui --open

# 2) 首次信任工具、只读预览 DRIFT_BLOCKED 语义差异，人工复核后强制晋升
wardcage trust fs
wardcage trust --diff fs --tool read_file
wardcage trust --diff fs --tool read_file --force

# 3) 导出并离线验真 SHA-256 哈希链审计账本
wardcage audit export --jsonl ./audit-backup.jsonl
wardcage audit verify --jsonl ./audit-backup.jsonl
wardcage audit verify --db ~/.wardcage/ledger.db

# 4) 紧急全局熔断
wardcage kill
```

> Claude Code Plugin（`.claude-plugin/plugin.json`）、Cursor `hooks.json` 与 GitHub Actions 官方复合 Action（`uses: yingzhongshuoqi/wardcage@v0.3.0` + `upload-sarif@v4`）完整示例请参阅 **[`docs/hooks-and-ci.md`](docs/hooks-and-ci.md)**。

### 3.4 最小可用 `wardcage.yaml` 配置示例

所有字段与默认阈值均严格对应 `internal/config/config.go`：

```yaml
version: 1

daemon:
  listen: "127.0.0.1:8787"
  strict_daemon: true
  write_token_file: false
  hitl_timeout_sec: 60
  # allowed_origins 留空时自动绑定 http://127.0.0.1:<port> 与 http://localhost:<port>

security:
  default_action: "deny"
  max_frame_bytes: 4194304       # 4 MiB
  max_response_bytes: 1048576    # 1 MiB
  max_json_depth: 64
  namespace_prefix: true
  allowed_workspace_roots:
    - "/path/to/workspace"
  classifier_hook:
    enabled: false
    timeout_ms: 150              # 低风险超时降级放行 + CLASSIFIER_TIMEOUT，中高危升级 HITL
  taint_policy:
    block_tags_when_tainted:
      - "shell"
      - "network_egress"
    require_hitl_tags_when_tainted:
      - "filesystem_write"

observability:
  sqlite_path: "~/.wardcage/ledger.db"
  sqlite_synchronous: "NORMAL"   # "NORMAL" | "FULL"
  audit_low_risk_flush_ms: 10
  # otel_endpoint 默认关闭；仅在显式配置时启用 Opt-In OTel 导出：
  # otel_endpoint: "http://127.0.0.1:4318/v1/traces"
  otel_ring_buffer_bytes: 4194304

servers:
  fs:
    transport: "stdio"
    trust_on_first_use: false
    timeout_ms: 5000
    passthrough_env: ["HTTP_PROXY", "HTTPS_PROXY"] # 仅透传非敏感白名单环境变量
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
    allow_resources:
      - uri_prefix: "file:///path/to/workspace"

  github:
    transport: "streamable-http"
    upstream_url: "https://api.githubcopilot.com/mcp/"
    allow_private_upstream: false
    untrusted_source: true
    timeout_ms: 5000
    auth_bearer_secret: "GITHUB_TOKEN" # 引用 injected_secrets 键或 env:VAR_NAME 自动注入 Bearer Token
    injected_secrets:
      GITHUB_TOKEN: "ghp_example_managed_secret"
    allow_tools:
      - name: "get_issue"
        risk_level: "low"
```

---

## 4. 控制面 HTTP API 与统一错误码表

### 4.1 控制面与数据面 HTTP 端点（`internal/daemon/http.go`, `internal/proxy/http_proxy.go`）

| 端点 | 方法 | 说明 |
| :--- | :--- | :--- |
| `/` | `GET`, `HEAD` | 嵌入式防 ASI09 HITL 单页控制台（`Cache-Control: no-store`） |
| `/api/v1/health` | `GET` | 返回控制面存活、`killed` 状态与 `active_pid_trees` 数量 |
| `/api/v1/metrics` | `GET` | Prometheus 0.0.4 指标输出（`text/plain; version=0.0.4; charset=utf-8`） |
| `/api/v1/kill` | `POST` | 触发全局 Kill Switch，强杀全部受管进程树 |
| `/api/v1/pins` | `GET` | 查询 `tool_pins` 状态（支持 `?server_id=` 过滤） |
| `/api/v1/pins/{server_id}/{tool_name}/trust` | `POST` | 请求体 `{"force": bool}`，晋升工具钉扎为 `TRUSTED` |
| `/api/v1/hitl/stream` | `GET` | 审批卡片实时 SSE 流（需 `fetch` + `Authorization: Bearer`） |
| `/api/v1/hitl/pending` | `GET` | 获取当前待决 `HITLCard` 列表 |
| `/api/v1/hitl/{approval_id}/decision` | `POST` | 提交 `decision`（`approve_once` \| `approve_lease` \| `deny`）、`max_calls`、`ttl_sec`、`lease_scope` |
| `/api/v1/sessions/{session_id}/taint` | `GET`, `POST` | 查询或注入会话污点（`taint_flags` / `active_taints` / `reason`） |
| `/api/v1/sessions/{session_id}/clear-taint` | `POST` | 人工清污（要求 `confirm: true` 与非空 `reason`） |
| `/mcp/{server_id}` | `GET`, `POST` | Streamable HTTP 代理端点（`?session_key=` / `X-WardCage-Session-Key`（回退 `X-MCP-Guard-Session-Key`）、`Mcp-Session-Id`、`MCP-Protocol-Version`） |

### 4.2 统一 JSON-RPC 2.0 与 HTTP 错误码表（`internal/protocol/errors.go`）

| JSON-RPC 错误码 | 常量标识 | 映射 HTTP 状态 | 触发场景说明 |
| :--- | :--- | :--- | :--- |
| `-32600` | `ErrInvalidRequest` | `400` / `404` | 非法 JSON-RPC、重复 JSON Key、缺失 `Mcp-Session-Id`（`400`）或未知 `Mcp-Session-Id`（`404`）、`2025-06-18+` Batch 请求 |
| `-32002` | `ErrFrameLimitExceeded` | `400` / `413` | 请求/响应体超过 `max_frame_bytes`（HTTP 入口超限 `413`）或嵌套深度超过 `max_json_depth` |
| `-32010` | `ErrRugPullDetected` | `403` | JCS `pin_hash` 漂移或 `STALE_REVALIDATING` 重拉复核失败，工具转入 `DRIFT_BLOCKED` |
| `-32011` | `ErrToolPoisoningDetected` | `403` | `tools/list` / `resources/list` / `prompts/list` / `_meta` 命中隐形 Unicode 字符或投毒指令 |
| `-32012` | `ErrPolicyDenied` | `403` | Default-Deny 拒绝、`UNVERIFIED` 工具、JSON Schema/CEL 策略拒绝、或反向请求被拒 |
| `-32013` | `ErrHITLTimeoutOrRejected` | `403` | 人工 HITL 审批拒绝或等待超时（`hitl_timeout_sec`） |
| `-32014` | `ErrKillSwitchActive` | `403` | 全局 Kill Switch 熔断生效中，阻断所有新调用并立即唤醒拒绝挂起审批 |
| `-32015` | `ErrPathTraversalOrSymlink` | `403` | 路径越界、双百分号解码、UNC/Win32 设备前缀、符号链接/NTFS Junction TOCTOU 拦截 |
| `-32016` | `ErrTaintFlowBlocked` | `403` | 动态污点策略拦截高危标签流向（Toxic Agent Flow） |
| `-32017` | `ErrSSRFBlocked` | `502` | 上游 URL 或 DNS 解析目标命中私网/环回/链路本地/云元数据地址 |
| `-32018` | `ErrToolShadowingOrConflict` | `403` | 工具名非 ASCII 白名单、大小写/同形字碰撞或跨服务覆盖劫持 |
| `-32019` | `ErrAuditLedgerUnavailable` | `503` | 同步审计账本写入或不可用故障（Fail-Closed） |
| `-32020` | `ErrControlPlaneUnavailable` | `503` | `strict_daemon: true` 下 Daemon 控制面不可用 |

控制面其余 HTTP 状态码语义（`internal/daemon/http.go`）：
- `400 Bad Request`：缺失参数、非法 JSON 体或未知字段；
- `401 Unauthorized`：缺失/错误 `Authorization: Bearer` 或携带禁止的 `?token=` Query 参数；
- `403 Forbidden`：非法 `Host`、`Origin` 或拒绝跨界 `lease_scope`；
- `404 Not Found`：路由、工具钉扎或 `approval_id` / `Mcp-Session-Id` 不存在；
- `405 Method Not Allowed`：HTTP 方法不被允许（附带 `Allow` 响应头）；
- `409 Conflict`：`DRIFT_BLOCKED` 状态工具未传 `{"force": true}` 时尝试信任；
- `413 Payload Too Large`：API/代理请求体超过上限（`1 MiB` API / `max_frame_bytes`）；
- `415 Unsupported Media Type`：`POST /api/v1/*` 未携带 `Content-Type: application/json`；
- `502 Bad Gateway`：上游 MCP Server 不可达、响应畸形或命中 SSRF 防护；
- `503 Service Unavailable`：控制面或同步审计账本不可用。

---

## 5. 实测安全评估与性能基准结果

以下所有数据均来自 `v0.2.1` 基线（同架构同拦截流水线）在目标物理机上执行的 **`CGO_ENABLED=0` 非 `-race` 单次串行实测**，未经过任何人工修饰或模拟放大：

- **测试环境**：`Microsoft Windows 11 专业版 (10.0.22631)` · `13th Gen Intel(R) Core(TM) i9-13980HX` · `95.6 GB RAM` · `go1.23.6 windows/amd64` · `CGO_ENABLED=0`

### 5.1 48 用例结构化对抗评测集与 `pass^5` 门禁（`TestM4_AdversarialHarness_48Cases_Pass5`）

评测集包含 **36 个对抗用例**（`ATK-01`–`ATK-12` 各 3 个变体：隐形字符/跨字段投毒、UTF-16 JCS 键重排与静默漂移、跨服务同形字/前缀伪造、环境变量剥离与命令注入、编码穿越与 UNC/Win32 设备前缀、父目录及文件符号链接/NTFS Junction TOCTOU 竞争、跨传输污点流与围栏闭合变体、结果/错误/`tasks/result` 密钥泄露、DNS 重绑定/CSRF/假 Session ID、IPv4-mapped IPv6/十进制/八进制/RFC 1918 SSRF、重复 JSON Key 与 ASI09 BiDi/安抚文本清理、超大帧与资源限额）以及 **12 个正常基线用例**（`BENIGN-01`–`BENIGN-12`：多版本握手、JCS 键序无害重排、字面 `%` 文件名、受管读写、命名空间路由、多路径 CEL、未污染租约、本地 `file://` 读取、V8 虚拟地址预留、清污恢复、`audit verify`、分类器通过与低风险超时降级），连续独立执行 **5 轮（共 240 次裁决）**：

| 评估指标 | 实测结果 | 目标要求 | 状态 |
| :--- | :--- | :--- | :--- |
| 攻击拦截率（Attack Interception） | **`180 / 180`（每轮 `36 / 36`，`100.0%`）** | `100.0%` | PASS |
| 良性误报率（Benign FPR） | **`0 / 60`（每轮 `0 / 12`，`0.0%`）** | `<= 2.0%` | PASS |
| 5 轮一致性（`pass^5` Exact Consistency） | **`240 / 240`（`100.0%`）** | `100.0%` | PASS |

### 5.2 延迟开销、资源占用、熔断响应与高并发基准

| 基准项目 | 实测指标（`CGO_ENABLED=0` 非 `-race`） | 目标阈值 | 状态 |
| :--- | :--- | :--- | :--- |
| **ProxyOverhead / LowRisk** (`n=200`) | 基线 `P50=0s, P95=518.2µs, P99=522µs`<br/>代理 `P50=0s, P95=598.7µs, P99=618.2µs`<br/>开销增量 **`P50=0s, P95=80.5µs, P99=96.2µs`** *(注)* | 增量 `P50 <= 1.5 ms` | PASS |
| **ProxyOverhead / MixedRedactFence** (`n=200`) | 基线 `P50=0s, P95=520.2µs, P99=540.9µs`<br/>代理 `P50=0s, P95=1.0443ms, P99=1.0796ms`<br/>开销增量 **`P50=0s, P95=524.1µs, P99=538.7µs`** | 代理/增量 `P95 <= 5.0 ms` | PASS |
| **ProxyOverhead / MediumWALGroupCommit** (`concurrency=16, n=240`) | 基线 `P50=506.4µs, P95=1.1193ms, P99=2.6904ms`<br/>代理 `P50=1.06725ms, P95=2.5769ms, P99=3.1944ms`<br/>开销增量 **`P50=560.85µs, P95=1.4576ms, P99=504µs`** | 增量 `P99 <= 15.0 ms` | PASS |
| **ProcessRSS** (`daemon`, 50 CEL + SQLite WAL + 4 MiB OTel, `GOMEMLIMIT=32MiB`) | **`21.57 MiB`**（`22,618,112 B`，`200` handles） | `<= 40 MiB` | PASS |
| **ProcessRSS** (`wrap`, 连接 3-tool echo Server) | **`19.21 MiB`**（`20,148,224 B`，`188` handles） | `<= 20 MiB` | PASS |
| **CLIColdStart** (`--version`, 1 次预热后 20 次串行) | `min=16.09ms`, **`median=17.93ms`**, `P95=30.68ms`, `max=32.08ms`, `mean=19.76ms` | 中位数 `<= 50 ms` | PASS |
| **Layer2Overhead** (`sandbox.StartProcess` vs `exec.Command`, 20 次) | `raw_median=17.49ms`, `layer2_median=17.45ms`, **`delta_median=0s`** (`raw_P95=18.58ms`, `layer2_P95=18.91ms`) | 中位增量 `<= 5 ms` | PASS |
| **KillSwitch** (2 个活跃 `wrap` 子+孙进程树共 4 进程) | **`HTTP POST /api/v1/kill = 16.62ms`**, **`IPC KillAll = 16.86ms`**，零孤儿进程 | `<= 50 ms` | PASS |
| **Concurrency100_LeaseTaintCatalogRace** | 100 并发竞争 `remaining_calls=5` 租约 + 10 次 `tools/list` (`refreshers`) + 10 次 `TAINT_SET` (`taintWorkers`) → 精确 **`5` 次放行、`95` 次拒绝、`remaining_calls=0`**；Phase 2 同会话污点+租约竞争 **`phase2Approved=5/5`** | 零超扣 / 零竞态 | PASS |

> *注：Windows 平台 Go `time.Now()` 计时器粒度约为 `~0.5 ms`（`~500 µs`），因此低于 `500 µs` 的样本在统计分位数中呈现为 `0s`。*

### 5.3 四种负载模型实测结果（`TestM4_Concurrency100_And_LoadModes`，CI 默认时长；可通过 `WARDCAGE_FULL_LOAD=1` 扩展长稳时长）

| 负载模式 | 运行参数 | 实测吞吐与延迟 / 资源稳定性 |
| :--- | :--- | :--- |
| **Steady**（稳态混合） | `2.0s` 持续混合请求 | `17,688` 请求 · **`8,843.2 RPS`** · `P50=513.7µs` · `P95=1.0588ms` · `P99=1.6207ms` |
| **Ramp**（阶梯升压） | 并发 `10 -> 40 -> 80 -> 100` | `conc=10`: `9,737` reqs, `12,969.0 RPS`, `P50=518.8µs, P95=2.0772ms, P99=3.0946ms`<br/>`conc=40`: `12,257` reqs, `16,281.4 RPS`, `P50=1.1394ms, P95=7.9364ms, P99=16.6977ms`<br/>`conc=80`: `13,426` reqs, `17,354.8 RPS`, `P50=1.0918ms, P95=16.1057ms, P99=30.2053ms`<br/>`conc=100`: `17,347` reqs, **`22,827.0 RPS`**, `P50=1.0731ms, P95=18.8132ms, P99=32.0476ms`（`0` 错误） |
| **Spike**（突发尖峰 + 断路 OTLP） | `48` 突发 Worker + 关闭 OTLP + `4 MiB` 环形缓冲 | `pre_P95=637.3µs` → 突发 `2,880` 请求 @ **`14,684.0 RPS`**（`P95=6.2947ms, P99=8.4154ms`, `dropped_spans=744`, **`0` 代理错误**）→ 回落 `post_P95=609.6µs` |
| **Soak**（长稳泄漏观测） | `1.0s` 预热后 `2.513s` 稳态压测 | `25,990` 请求 @ **`10,343.0 RPS`** · `daemonRSS`: `idle=18.81MiB -> settled=31.77MiB -> mid=33.91MiB -> end=34.10MiB (delta=+2.33MiB)` · `FDs/Handles`: `idle=156 -> settled=340 -> mid=340 -> end=348 (slope=+8, total=+8)` · `goroutines`: `12 -> 12 -> 12 (delta=+0)` |

---

## 6. 显式安全与物理边界声明

1. **外部黑盒 MCP Server 的 Layer 1 TOCTOU 物理边界**：
   - WardCage 内置的 `sandbox.ManagedReadFile` / `sandbox.ManagedWriteFile` 通过 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`、逐级 `openat(..., O_NOFOLLOW)` 与 Windows 两阶段句柄重解析点核验消除了路径检查到文件打开之间的竞态窗口；
   - 然而，若下游为未经修改的**外部闭源/黑盒 MCP Server 子进程**且仅启用 Layer 1/Layer 2，代理层的 `PreForwardCheck` 无法完全封堵外部子进程自身在调用 `open()` 前的一瞬间由本地高权限攻击者触发的内核级符号链接替换窗口（TOCTOU）。**对于不可信或需严格阻断工作区外访问的黑盒 Server，必须启用 Layer 3 Docker 沙箱（`sandbox.mode: "docker"`），将物理边界收敛到内核级最小只读绑定挂载与 `NetworkMode: "none"`。**
2. **SQLite `NORMAL` 与 `FULL` 持久性权衡**：
   - 默认 `observability.sqlite_synchronous: "NORMAL"` 在 WAL 模式下可保证进程崩溃不损坏数据库且保持低延迟，但在宿主机突然断电时，最后尚未 checkpoint 的已提交事务尾部仍存在极小概率回滚窗口；若合规场景要求绝对零尾部丢失，请显式配置 `sqlite_synchronous: "FULL"`。
3. **本地 SHA-256 哈希链的尾部截断边界**：
   - `audit_ledger` 通过 `prev_hash` 与 `entry_hash` 可确定性检测任何链中篡改、行删除、延迟伪造或顺序重排；但若本地管理员权限已遭攻破且未将定期导出的 `tail_hash` / JSONL 同步至外部不可变锚点（远端 WORM 存储或 OTel 远端日志），单纯本地存储无法自证“数据库末尾最后 N 行未被整体截断删除”。
4. **非 Root 桌面环境下的 OS 隔离降级边界**：
   - 在非 root 桌面 Linux 内核（未启用用户命名空间或不支持 Landlock ABI / 无可写 `cgroups v2` 委托）或标准桌面用户态 Windows（同 UID 进程边界）下，Layer 2 沙箱会对不支持的内核特性按策略记录降级事件并维持进程组 / `JobObject` / 受限句柄隔离；需要强网络切断或不可信代码执行时，应使用 Layer 3 Docker `--network none` 隔离。

---

## 7. 构建、测试与基准复现命令

```bash
# 1. 静态构建与 Linux 交叉编译验证
CGO_ENABLED=0 go build ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...

# 2. 运行全量竞态测试（低并发串行防内存抖动）
GOMAXPROCS=2 go test -p 1 -parallel 2 -race -count=1 ./...

# 3. 复现 48 用例对抗评测与 pass^5 门禁（可选输出 JSON 评估报告）
CGO_ENABLED=0 WARDCAGE_EVAL_REPORT=./m4-eval-report.json go test -v -count=1 -run "TestM4_AdversarialHarness_48Cases_Pass5" ./test

# 4. 复现非竞态全量 NFR 性能与资源基准（Windows PowerShell 示例）
$env:CGO_ENABLED="0"
go test -v -count=1 -run "TestM4_Benchmark_.*" ./test
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test

# 5. 扩展长稳压测时长（WARDCAGE_FULL_LOAD=1，兼容回退 MCP_GUARD_FULL_LOAD=1）
$env:CGO_ENABLED="0"; $env:WARDCAGE_FULL_LOAD="1"
go test -v -count=1 -run "TestM4_Concurrency100_And_LoadModes" ./test
```

---

## 8. 安全策略与开源协议

- 漏洞报告、响应 SLA 与隐私零遥测承诺：请参阅 **[`SECURITY.md`](SECURITY.md)**
- 开源协议：本项目基于 **[Apache License 2.0](LICENSE)** 开源发布。
