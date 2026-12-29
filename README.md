# MCP-Guard

**MCP-Guard** 是面向 AI Coding Agent（Claude Code、Cursor、Codex CLI、Hermes Agent 等）的本地零信任 MCP（Model Context Protocol）安全网关与策略控制面，采用 Go 实现静态单二进制分发（`CGO_ENABLED=0`）。

## 架构概览：轻重分离零信任模型

MCP-Guard 将数据面拦截与重型控制面解耦为两个协同角色，并通过依赖门禁（`test/purity_gate_test.go`）保证轻重边界：

- **轻量数据面（`mcp-guard wrap` / `mcp-guard proxy`）**：
  - `wrap`：零侵入包装本地 STDIO MCP Server，不依赖 SQLite、Docker 客户端或嵌入式 Web UI 资源（通过 IPC 与 Daemon 交互，`--standalone` 模式使用内存存储与进程内污点跟踪），绝不向 `stdout` 写入非 JSON-RPC 2.0 帧。
  - `proxy`：提供本地 Streamable HTTP `POST`/`GET` SSE 代理端点（`/mcp/{server_id}`），支持跨传输 `?session_key=` / `X-MCP-Guard-Session-Key` 绑定与去重保护。
  - `internal/sandbox`：仅依赖 Go 标准库、`golang.org/x/sys` 与 `internal/protocol`，实现 Layer 1 跨平台原子路径/受管文件防 TOCTOU 与 Layer 2 OS 轻量隔离。
- **常驻控制面（`mcp-guard daemon`）**：
  - 通过跨平台 IPC（Linux/macOS Unix Domain Socket + `flock`，Windows Named Pipe + SDDL ACL + `LockFileEx`）与 `control.lock` 并发选主机制，保证多 `wrap` 实例按需拉起唯一 Daemon。
  - 独占本地 SQLite WAL（纯 Go `modernc.org/sqlite`，`CGO_ENABLED=0`）`tool_pins` 与 `scoped_leases` 持久化单写者存储、`embed.FS` 嵌入式防 ASI09 HITL 控制台、本地 HTTP 控制面（默认 `127.0.0.1:8787`）、内存态 256-bit Local Control Token、Layer 3 Docker 沙箱执行器（`internal/dockersandbox`，仅由 `internal/daemon` 导入）、受管进程树注册（`managed_pid_tree`）及全局紧急熔断（`KILL` 广播）。

## 已实现能力（M0 + M1 + M2）

### 核心代理与协议安全底座（M0）

- **STDIO 有界行帧代理（`wrap`）**：自定义有界行帧读取器强制限制 `max_frame_bytes`（超限返回 `-32002`），支持确定性 `session_id` 派生与 Layer 2 进程组 / Windows JobObject 隔离。
- **Streamable HTTP 与 SSE 代理（`proxy`）**：校验 `Origin` 与 `MCP-Protocol-Version`；`initialize` 签发高熵 CSPRNG `Mcp-Session-Id` 并阻断未授权/自造 Session ID；支持 `GET /mcp/{server_id}` 与 `text/event-stream` 响应流拦截。
- **协议帧防解析器分歧与深度护栏**：使用 `json.RawMessage` 无损信封保留扩展字段；递归检测重复 JSON Key（`-32600`）与超限嵌套深度（`-32002`）；兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`（在 `2025-06-18+` 拒绝 Batch `[...]` 请求）。
- **跨平台安全 IPC 与五重防 CSRF HTTP 控制面**：对端进程凭据校验、拒绝受管子进程树读取 Token、`Host`/`Origin`/`Authorization: Bearer`/`Content-Type` 校验与 `mcp-guard kill` 全局熔断。
- **DNS 解析后抗重绑定 SSRF 防护**：在 `net.Dialer.Control` 阶段剥离 IPv4-mapped IPv6 并预检非规范 IPv4 字面量，阻断私网/环回/链路本地目标（`-32017`）。

### 工具钉扎、静态投毒扫描与配置体检（`internal/store`, `internal/scanner`）

- **Daemon 独占 SQLite WAL 存储（`internal/store`）**：使用纯 Go `modernc.org/sqlite` 开启 `WAL`、`synchronous=NORMAL|FULL` 与 `busy_timeout=5000`，以 `BEGIN IMMEDIATE` 单写者事务原子维护 `tool_pins` 状态跃迁（`PENDING_TRUST`、`TRUSTED`、`DRIFT_BLOCKED`）。
- **RFC 8785 §3.2.3 UTF-16 JCS 规范化与 Rug Pull 闭环**：
  - 按 UTF-16 代码单元（`uint16`）升序排序对象键并遵循 ES6 最短精确数字与最小字符串转义，对 9 字段 `CanonicalToolPayload` 计算 SHA-256 `pin_hash`；
  - `tools/list` 发现未信任工具保持 `UNVERIFIED`（`tools/call` 返回 `-32012`）直到显式信任；发现 `pin_hash` 漂移立即转入 `DRIFT_BLOCKED`（`-32010`）；
  - 拦截 `notifications/tools/list_changed` 转入 `STALE_REVALIDATING`，在下次 `tools/call` 执行前同步重拉上游 `tools/list` 并复核 `pin_hash`；
  - 提供 `mcp-guard trust <server_id> [--tool <tool_name>] [--force] [--state-dir <dir>]`（支持 Daemon 在线 IPC 与断线持 `control.lock` 离线 SQLite 回退）及控制面 HTTP API `GET /api/v1/pins`、`POST /api/v1/pins/{server_id}/{tool_name}/trust`。
- **静态投毒与跨服务劫持扫描**：递归扫描 `tools/list`、`resources/list` 与 `prompts/list`，检测 Unicode `Cf` 隐形字符/Tag 块/Variation Selectors/不可见填充符及敏感路径隐蔽诱导指令（`-32011`），以及跨服务覆盖劫持（`-32018`）。
- **ASCII 工具名白名单与双向命名空间隔离**：强制工具名匹配 `^[a-zA-Z0-9_.-]+$`（阻断同形字与大小写碰撞，`-32018`），在 `namespace_prefix: true` 时将 `tools/list` 重写为 `<server_id>__<tool_name>` 并维护双向映射以免疫伪造前缀。
- **只读本地配置体检（`mcp-guard scan`）**：支持 `mcp-guard scan [--format terminal|json] [--home <dir>] [--paths <p1,p2>]`，只读扫描 Claude Desktop/Code、Cursor、Codex/Hermes 等 JSON/TOML 配置，检出明文密钥（脱敏前缀显示）、宽泛根挂载及未纳管裸 Server 并给出 `mcp-guard wrap` 加固建议。

### 凭证托管、策略引擎与 Scoped HITL 审批流水线（`internal/policy`, `internal/proxy`, `internal/daemon`）

- **七段串行拦截流水线**：`wrap` 与 `proxy` 对 `tools/call` / `resources/read` 统一执行串行检查：
  1. Kill Switch 熔断检查（`-32014`）；
  2. Tool Pin / 静态投毒 / 跨服务劫持核验（`-32010` / `-32011` / `-32018`）；
  3. 会话污点检查（`TaintState`，命中阻断标签返回 `-32016`，高危或要求刷新时禁止复用历史租约并禁止签发多期租约；`untrusted_source` 与 `taint_on_read` 响应写回前同步等待 `SetSessionTaint` ACK 推进 `taint_epoch`）；
  4. Default-Deny + JSON Schema (`jsonschema/v6`) + 5 ms 超时 Fail-Closed CEL (`cel-go`) 策略评估（`-32012`）及 Layer 1 路径预检（`-32015`）；
  5. `scoped_leases` 原子核销（基于 `path_arg_fields[]` 提取与 `filepath.Rel` 段边界校验、规范多路径描述哈希 `arg_scope_hash` 与单语句 SQL `UPDATE ... RETURNING` 扣减 `remaining_calls`）；
  6. 带外 HITL 审批（`ACTIVE <-> SUSPENDED_HITL` 引用计数跃迁，超时/拒绝返回 `-32013`，Kill Switch 触发立即唤醒并返回 `-32014`）；
  7. M4 沙箱执行（OS Layer 2 或 Docker Layer 3）。
- **STDIO 环境变量剥离与出站脱敏**：启动子进程前清空宿主机环境变量，仅注入收敛运行基线与策略 `servers.<id>.injected_secrets`；基于纯 Go Aho-Corasick 与正则模式对出站 `result`、`error`、`tasks/*` 及 SSE 帧执行 `[REDACTED_BY_MCP_GUARD]` 脱敏。
- **反向请求控制与带外接管**：拦截 `sampling/createMessage` 与 `elicitation/create`，默认 `deny`（`-32012`），配置 `hitl` 时接入 Daemon 带外 HITL 审批流。
- **防 ASI09 带外 HITL Web 控制台（`internal/daemon/static/index.html`）**：
  - 审批卡片（`HITLCard`）强制剥离工具 `description` 及 `_reason`/`reason` 等安抚性文本，清理控制字符与连续空格，文本参数仅展示 `content_bytes` 与 `content_sha256`；
  - 嵌入式零外部构建依赖 SPA：提取 `#token=` 至 JS 内存后立即执行 `history.replaceState(null, "", "/")`，通过 `fetch()` + `ReadableStream` 携带 `Authorization: Bearer` 消费 `GET /api/v1/hitl/stream`（禁止 URL Query 传参），严格使用 `textContent` 渲染，支持 `Approve Once`、`Approve Lease`（污点态禁用）、`Deny`、`POST /api/v1/hitl/{id}/decision` 与一键触发 Kill Switch（`POST /api/v1/kill`）。

### M4 三层跨平台执行沙箱（`internal/sandbox`, `internal/dockersandbox`）

- **Layer 1 协议感知路径守门与受管原子文件处理器（`internal/sandbox`）**：
  - `ValidateLocalPath` / `ValidateFileURI`：仅对 `file://` URI 执行单次百分号解码并阻断双编码穿越，普通本地路径保留字面百分号文件名（如 `100%20_report.txt`、`tax_15%.csv`）；拒绝 `..` 越界、UNC 路径、Win32 设备/长路径前缀（`\\.\`、`\\?\`）、驱动器相对路径及控制字符，统一返回 `-32015`；
  - `PreForwardCheck`、`ManagedReadFile`、`ManagedWriteFile`：Linux 优先使用 `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`（不支持时回退逐级 `openat(..., O_NOFOLLOW)`）；macOS 使用逐级 `openat(..., O_NOFOLLOW)`；Windows 采用两阶段重解析点检测（Phase 1 `FILE_FLAG_OPEN_REPARSE_POINT` + `FileAttributeTagInfo`，Phase 2 常规打开禁用 `CREATE_ALWAYS`/`TRUNCATE_EXISTING` 并在 `GetFinalPathNameByHandleW` 校验物理段边界后才执行截断/写入）。
- **Layer 2 跨平台 OS 轻量进程隔离（`internal/sandbox`）**：
  - Linux：`Setpgid` 独立进程组、FD 传递配置的无环境变量泄漏 `__sandbox-shim`、`PR_SET_NO_NEW_PRIVS`、可选纯 Go Landlock LSM（内核不支持时记录降级日志）、`cgroups v2` 尽力而为限额及 `RLIMIT_NOFILE`/`RLIMIT_NPROC`（严禁设置 `RLIMIT_AS`，保障 V8/Node.js 虚拟地址空间预留正常运行）；
  - Windows：零竞态 `CREATE_SUSPENDED` → `StartupInfoEx` (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) → `JobObject`（`KILL_ON_JOB_CLOSE` / `ACTIVE_PROCESS` / `PROCESS_MEMORY`）→ 可选 Restricted Token → `ResumeThread`；
  - macOS：`Setpgid` 与 `RLIMIT_NOFILE`/`RLIMIT_NPROC`。
- **Layer 3 Docker 容器沙箱基础模式（`internal/dockersandbox`, `internal/daemon`）**：
  - 基于 Go 标准库 + `golang.org/x/sys` 直连 Docker Engine REST API（Unix Socket / Windows Named Pipe / TCP `DOCKER_HOST`）；
  - 强制注入加固基线：`User: "10001:10001"`、`ReadonlyRootfs: true`、`Tmpfs: {"/tmp": "rw,noexec,nosuid,size=64m"}`、`CapDrop: ["ALL"]`、`SecurityOpt: ["no-new-privileges:true"]`、默认 `NetworkMode: "none"`、`PidsLimit: 64`、`Memory: 256 MiB`（支持 `docker_options` 配置覆盖）、授权工作区最小绑定挂载，以及 `timeout_ms` 到期强杀与容器清理。

## 演进路线图（后续阶段）

- **审计账本与观测闭环**：SQLite WAL SHA-256 哈希链审计账本（`audit_ledger`）持久化与 `mcp-guard audit verify` 验真、OpenTelemetry GenAI 非阻塞观测缓冲。
- **上下文防火墙扩展（M5）**：响应体截断与非信任内容结构化围栏转义、动态污点传播策略完善与可选本地分类器钩子。

## 构建与验证

```bash
# 静态编译（默认 CGO_ENABLED=0）
CGO_ENABLED=0 go build ./...

# 跨平台交叉编译检查
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build ./...

# 静态检查与竞态测试
go vet ./...
go test -race -count=1 ./...
```
