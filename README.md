# MCP-Guard

**MCP-Guard** 是面向 AI Coding Agent（Claude Code、Cursor、Codex CLI、Hermes Agent 等）的本地零信任 MCP（Model Context Protocol）安全网关与策略控制面，采用 Go 实现静态单二进制分发（`CGO_ENABLED=0`）。

## 架构概览：轻重分离零信任模型

MCP-Guard 将数据面拦截与重型控制面解耦为两个协同角色：

- **轻量数据面（`mcp-guard wrap` / `mcp-guard proxy`）**：
  - `wrap`：零侵入包装本地 STDIO MCP Server，保持极简依赖（仅标准库、`gopkg.in/yaml.v3` 与 `golang.org/x/sys`），绝不向 `stdout` 写入非 JSON-RPC 2.0 帧。
  - `proxy`：提供本地 Streamable HTTP 代理端点（`/mcp/{server_id}`），支持跨传输 `?session_key=` / `X-MCP-Guard-Session-Key` 绑定与去重保护。
- **常驻控制面（`mcp-guard daemon`）**：
  - 通过跨平台 IPC（Linux/macOS Unix Domain Socket + `flock`，Windows Named Pipe + SDDL ACL + `LockFileEx`）与 `control.lock` 并发选主机制，保证多 `wrap` 实例按需拉起唯一 Daemon。
  - 独占本地 HTTP 控制面（默认 `127.0.0.1:8787`）、内存态 256-bit Local Control Token、受管进程树注册（`managed_pid_tree`）及全局紧急熔断（`KILL` 广播）。

## M0 已实现能力

- **STDIO 有界行帧代理（`wrap`）**：自定义有界行帧读取器强制限制 `max_frame_bytes`（超限返回 `-32002`），支持确定性 `session_id` 派生（`--session-key` / `MCP_GUARD_SESSION_KEY` 优先，回退至 `workspace_root + ppid + ppid_start_time`）与独立进程组 / Windows JobObject 隔离。
- **Streamable HTTP POST 代理（`proxy`）**：校验 `Origin` 与 `MCP-Protocol-Version`；`initialize` 签发高熵 CSPRNG `Mcp-Session-Id` 并阻断未授权/自造 Session ID（防 Session Fixation）。
- **协议帧防解析器分歧与深度护栏**：
  - 使用 `json.RawMessage` 无损信封保留 `_meta`、`structuredContent`、`outputSchema`、`execution`、`tasks` 等扩展字段；
  - `json.NewDecoder.Token()` 递归检测重复 JSON Key（`-32600`）与超限嵌套深度（`-32002`），支持规范重序列化；
  - 兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`，并在 `2025-06-18+` 拒绝 Batch `[...]` 请求（`-32600`）。
- **双正交状态机**：并发安全维护 `SessionState`（`INIT -> INITIALIZING -> ACTIVE <-> SUSPENDED_HITL -> KILLED -> CLOSED`）与 `ToolCatalogState`（`UNVERIFIED -> PIN_VERIFIED <-> STALE_REVALIDATING -> DRIFT_BLOCKED`），并预留 `ToolCatalogValidator` 扩展接口。
- **跨平台安全 IPC 与五重防 CSRF HTTP 控制面**：
  - 校验对端进程凭据（Linux `SO_PEERCRED`、macOS `LOCAL_PEERPID`、Windows `GetNamedPipeClientProcessId`），拒绝受管 MCP 子进程树获取控制台 Token；
  - HTTP 控制面强制执行 `Host` 白名单、`Origin` 精确白名单（支持 `chrome-extension://`）、`Authorization: Bearer` 常量时间比对（拒绝 `?token=` 查询参数）、`Content-Type: application/json` 校验及嵌入式 SPA Fragment 抹除；
  - 支持 `--strict-daemon`（控制面失联 Fail-Closed `-32020`）与 `--standalone` 显式单进程模式，以及 `mcp-guard kill` / `POST /api/v1/kill` 全局熔断。
- **DNS 解析后抗重绑定 SSRF 防护**：在 `net.Dialer.Control` 阶段调用 `netip.Addr.Unmap()` 剥离 IPv4-mapped IPv6，并预检非规范 IPv4 字面量（十进制/八进制/十六进制/简写），阻断私网、环回、链路本地及非法重定向目标（`-32017`），支持按 Server 显式配置 `allow_private_upstream: true`。

## 演进路线图（M1–M4）

- **M1（已完成核心底座）**：STDIO / Streamable HTTP 无损代理、双正交状态机、重复 Key/深度/Batch 护栏与抗重绑定 SSRF 防护。
- **M2（工具钉扎与静态扫描）**：RFC 8785 (JCS UTF-16) `pin_hash` 工具定义钉扎与 Rug Pull 阻断（`-32010`）、Unicode 隐形字符/描述投毒扫描（`-32011`）、`<server_id>__<tool_name>` 双向命名空间重写与同形字冲突拦截（`-32018`）。
- **M3（策略引擎、凭据托管与带外 HITL）**：`default_action: deny` 与 CEL/Schema 校验（`-32012`）、子进程环境变量剥离与 Aho-Corasick 出站密钥脱敏、Scoped Lease 原子核销与带外 Web HITL 审批控制台（`-32013`）。
- **M4（三层执行沙箱与审计闭环）**：Layer 1 原子句柄防 TOCTOU（Linux `openat2`/`O_NOFOLLOW`，Win32 `FileAttributeTagInfo`/`GetFinalPathNameByHandleW`，`-32015`）、Layer 2 OS 原生隔离（`cgroups v2`/Landlock 与 Windows `JobObject`/Restricted Token）、Layer 3 可选 Docker 隔离，以及 Daemon 独占 SQLite WAL SHA-256 哈希链审计账本与跨进程污点隔离（`-32016`）、OpenTelemetry GenAI 观测闭环。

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
