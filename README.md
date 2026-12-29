# MCP-Guard

**MCP-Guard** 是面向 AI Coding Agent（Claude Code、Cursor、Codex CLI、Hermes Agent 等）的本地零信任 MCP（Model Context Protocol）安全网关与策略控制面，采用 Go 实现静态单二进制分发（`CGO_ENABLED=0`）。

## 架构概览：轻重分离零信任模型

MCP-Guard 将数据面拦截与重型控制面解耦为两个协同角色：

- **轻量数据面（`mcp-guard wrap` / `mcp-guard proxy`）**：
  - `wrap`：零侵入包装本地 STDIO MCP Server，不依赖 SQLite（通过 IPC `verify_tool_pin` / `trust_tool_pin` / `list_tool_pins` 与 Daemon 交互，`--standalone` 模式使用内存 `MemoryPinStore`），绝不向 `stdout` 写入非 JSON-RPC 2.0 帧。
  - `proxy`：提供本地 Streamable HTTP `POST`/`GET` SSE 代理端点（`/mcp/{server_id}`），支持跨传输 `?session_key=` / `X-MCP-Guard-Session-Key` 绑定与去重保护。
- **常驻控制面（`mcp-guard daemon`）**：
  - 通过跨平台 IPC（Linux/macOS Unix Domain Socket + `flock`，Windows Named Pipe + SDDL ACL + `LockFileEx`）与 `control.lock` 并发选主机制，保证多 `wrap` 实例按需拉起唯一 Daemon。
  - 独占本地 SQLite WAL（纯 Go `modernc.org/sqlite`，`CGO_ENABLED=0`）`tool_pins` 持久化单写者存储、本地 HTTP 控制面（默认 `127.0.0.1:8787`）、内存态 256-bit Local Control Token、受管进程树注册（`managed_pid_tree`）及全局紧急熔断（`KILL` 广播）。

## 已实现能力（M0 + M1）

### 核心代理与协议安全底座（M0）

- **STDIO 有界行帧代理（`wrap`）**：自定义有界行帧读取器强制限制 `max_frame_bytes`（超限返回 `-32002`），支持确定性 `session_id` 派生与独立进程组 / Windows JobObject 隔离。
- **Streamable HTTP 与 SSE 代理（`proxy`）**：校验 `Origin` 与 `MCP-Protocol-Version`；`initialize` 签发高熵 CSPRNG `Mcp-Session-Id` 并阻断未授权/自造 Session ID；支持 `GET /mcp/{server_id}` 与 `text/event-stream` 响应流拦截。
- **协议帧防解析器分歧与深度护栏**：使用 `json.RawMessage` 无损信封保留扩展字段；递归检测重复 JSON Key（`-32600`）与超限嵌套深度（`-32002`）；兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`（在 `2025-06-18+` 拒绝 Batch `[...]` 请求）。
- **跨平台安全 IPC 与五重防 CSRF HTTP 控制面**：对端进程凭据校验、拒绝受管子进程树读取 Token、`Host`/`Origin`/`Authorization: Bearer`/`Content-Type` 校验与 `mcp-guard kill` 全局熔断。
- **DNS 解析后抗重绑定 SSRF 防护**：在 `net.Dialer.Control` 阶段剥离 IPv4-mapped IPv6 并预检非规范 IPv4 字面量，阻断私网/环回/链路本地目标（`-32017`）。

### M2 工具钉扎、静态投毒扫描与配置体检（`internal/store`, `internal/scanner`）

- **Daemon 独占 SQLite WAL `tool_pins` 存储（`internal/store`）**：使用纯 Go `modernc.org/sqlite` 开启 `WAL`、`synchronous=NORMAL|FULL` 与 `busy_timeout=5000`，以 `BEGIN IMMEDIATE` 单写者事务原子维护 `PENDING_TRUST`、`TRUSTED`、`DRIFT_BLOCKED` 状态跃迁。
- **RFC 8785 §3.2.3 UTF-16 JCS 规范化与 Rug Pull 闭环**：
  - 按 UTF-16 代码单元（`uint16`）升序排序对象键并遵循 ES6 最短精确数字与最小字符串转义，对 9 字段 `CanonicalToolPayload`（含 `title`、`outputSchema`、`execution`、`annotations`、`_meta` 等）计算 SHA-256 `pin_hash`；
  - `tools/list` 发现未信任工具保持 `UNVERIFIED`（`tools/call` 返回 `-32012`）直到显式信任；发现 `pin_hash` 漂移立即转入 `DRIFT_BLOCKED`（`-32010`）；
  - 拦截 `notifications/tools/list_changed` 转入 `STALE_REVALIDATING`，在下次 `tools/call` 执行前同步重拉上游 `tools/list` 并复核 `pin_hash`；
  - 提供 `mcp-guard trust <server_id> [--tool <tool_name>] [--force] [--state-dir <dir>]`（支持 Daemon 在线 IPC 与断线持 `control.lock` 离线 SQLite 回退）及控制面 HTTP API `GET /api/v1/pins`、`POST /api/v1/pins/{server_id}/{tool_name}/trust`。
- **静态投毒与跨服务劫持扫描**：递归扫描 `tools/list`、`resources/list` 与 `prompts/list`，检测 Unicode `Cf` 隐形字符/Tag 块/Variation Selectors/不可见填充符及敏感路径隐蔽诱导指令（`-32011`），以及跨服务覆盖劫持（`-32018`）。
- **ASCII 工具名白名单与双向命名空间隔离**：强制工具名匹配 `^[a-zA-Z0-9_.-]+$`（阻断同形字与大小写碰撞，`-32018`），在 `namespace_prefix: true` 时将 `tools/list` 重写为 `<server_id>__<tool_name>` 并维护双向映射以免疫伪造前缀。
- **只读本地配置体检（`mcp-guard scan`）**：支持 `mcp-guard scan [--format terminal|json] [--home <dir>] [--paths <p1,p2>]`，只读扫描 Claude Desktop/Code、Cursor、Codex/Hermes 等 JSON/TOML 配置，检出明文密钥（脱敏前缀显示）、宽泛根挂载及未纳管裸 Server 并给出 `mcp-guard wrap` 加固建议。

### M3 凭证托管、策略引擎与反向请求控制（`internal/policy`）

- **STDIO 环境变量剥离与最小注入**：启动子进程前清空宿主机环境变量，仅注入收敛运行基线与策略 `servers.<id>.injected_secrets`（支持 `env:<VAR>`）。
- **Aho-Corasick + 正则出站脱敏**：基于纯 Go Aho-Corasick 多模式自动机与标准密钥前缀模式扫描所有出站 `result`、`error`、`tasks/*` 及 SSE 帧文本，命中即替换为 `[REDACTED_BY_MCP_GUARD]` 并触发 `SECRET_LEAK_ATTEMPT` 告警回调。
- **默认拒绝 + JSON Schema (`jsonschema/v6`) + CEL (`cel-go`) 策略引擎**：默认拒绝未命中 `allow_tools[]` 的工具调用（`-32012`），支持工具 `inputSchema` 与 `schema_overrides` 深度合并校验，以及 5 ms `ContextEval` 超时 Fail-Closed 的 `cel_condition` 表达式求值。
- **Server → Client 反向请求管控**：拦截 `sampling/createMessage` 与 `elicitation/create`，默认 `deny`（向服务端回发 `-32012`，不透传给宿主 Agent），配置 `hitl` 时通过可插拔 `HITLApprover` 审批（拒绝或超时返回 `-32013`）。

## 演进路线图（后续阶段）

- **后续审计与带外 HITL 控制台扩展**：SQLite WAL SHA-256 哈希链审计账本持久化、跨进程污点隔离（`-32016`）及嵌入式 Web HITL 审批控制台。
- **三层执行沙箱与观测闭环**：Layer 1 原子句柄防 TOCTOU（`-32015`）、Layer 2 OS 原生隔离（`cgroups v2`/Landlock 与 Windows `JobObject`/Restricted Token）、Layer 3 可选容器隔离与 OpenTelemetry GenAI 观测。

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
