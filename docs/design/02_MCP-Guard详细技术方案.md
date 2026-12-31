> **历史归档声明 / Historical Archive Notice**：本文档为项目初期（原名 `MCP-Guard` `v0.1`–`v0.2` 阶段）撰写的架构设计方案。自 **`v0.3.0` 起项目已正式更名为 `WardCage`（当前最新演进至 `v0.4.0`）**，CLI 命令、配置目录及 Go 模块分别迁移至 `wardcage`、`~/.wardcage` 与 `github.com/yingzhongshuoqi/wardcage`（同时保留 2 个次版本的兼容回退层）。为保持历史引用链接稳定，保留本文件原始名称与归档正文；最新功能与实测基准请参阅根目录 [`README.md`](../../README.md) 与 [`README_EN.md`](../../README_EN.md)。

# `MCP-Guard` 详细技术方案（Build-Ready 架构与工程规格书）

> **文档角色**：R2 详细技术方案（与 `SPEC.md` 契约 100% 对齐，已完成 Gate 2 对抗挑战全量修订）  
> **交付边界声明**：本文档为面向工程施工与 2027 校招技术终面审查的完整架构与规格蓝图，仅包含架构图、配置示例、SQL DDL、接口契约与关键结构伪代码，**不包含任何可运行业务实现代码**。  
> **原创性声明**：本文档全部系统设计、协议状态机、拦截流水线与跨平台沙箱契约均基于 MCP 公开演进规范与操作系统原生原语从零独立设计，未复制或照搬任何开源 MCP 网关项目的核心拦截逻辑；第三方复用严格限定于下文第 2.2 节明示的基础设施库。

---

## 1. 产品形态、目标岗位与运行集成决策（自主决策与论证）

### 1.1 目标岗位锚定与工程价值主张

结合信息安全专业背景（计算机类工程底座 + 系统安全/密码学/协议分析训练）与 2026–2027 校招人才需求结构，`MCP-Guard` 精准锚定以下两档高匹配岗位梯队：

1. **第一主力梯队（差异化壁垒最高）**：**AI 安全工程 / 智能体安全研发 / 安全平台研发（Go）**。核心回应 OWASP MCP Top 10（`MCP01–MCP10`）与 OWASP Top 10 for Agentic Applications（`ASI01–ASI10`）暴露的真实生产痛点：工具投毒（Tool Poisoning）、动态定义篡改（Rug Pull）、跨服务工具劫持（Tool Shadowing）、宿主凭证泄漏、路径穿越/TOCTOU 逃逸与有毒代理流（Toxic Agent Flow）。
2. **第二兼顾梯队（拓宽投递盘面）**：**AI Agent 工程 / Go 后端研发 / AI 测试开发（AI QE）**。通过 STDIO/Streamable HTTP 无损流式代理、高并发原子租约扣减、SQLite WAL 单源防篡改账本、OpenTelemetry GenAI 观测闭环与可复现对抗评测集，直接证明系统编程、协议解析与工程可靠性能力。

### 1.2 核心产品形态论证：轻量包装器 CLI + 常驻中心 Control Daemon

在产品形态选型上，本文档对比了四种可行路径并最终拍板为 **轻量级单二进制包装/CLI（`mcp-guard`） + 常驻中心控制守护进程（`mcp-guard daemon`）**：

| 候选形态 | 部署与接入摩擦 | 多进程状态协同（污点/Kill Switch） | 本地延迟与内存足迹 | 决策结论 |
| :--- | :--- | :--- | :--- | :--- |
| **Agent 内部嵌入式 SDK** | 极高：需侵入 Claude Code / Cursor / Hermes 源码，跨 TS/Python/Go 多语言维护 | 仅限单 Agent 进程内，无法守护第三方闭源客户端 | 进程内调用极快，但无法作为统一安全边界 | **否决** |
| **纯无状态单次 `wrap` 进程** | 极低：直接替换启动命令 | **致命缺陷**：Coding Agent 会同时拉起 3–8 个独立 MCP Server 子进程，各 `wrap` 进程孤立运行，无法跨 Server 同步污点状态（如 `github` 读脏数据后 `filesystem` 写盘或 `bash` 外发），也无法共享 `127.0.0.1:8787` HITL 审批端口 | 每次冷启动独立拉起且各自持有重依赖 | **否决** |
| **纯中心化远端 SaaS 网关** | 高：本地 STDIO MCP Server 无法直接暴露到公网/远端集群 | 全局集中 | 无法零延迟托管本机工作区路径检查与本地 OS 进程沙箱 | **否决** |
| **轻量 `mcp-guard` CLI/wrap + 常驻 `Control Daemon`（选定）** | **零侵入**：宿主配置文件仅修改 `command` 或 URL 即可接入 | **天然协同**：全部 `wrap`/`proxy` 实例通过本机 IPC 共享 `session_id` 污点（两阶段同步 + `taint_epoch`）、Scoped Lease 与实时 `KILL` 广播；`daemon` 独占 `127.0.0.1:8787` 与 SQLite 写入 | 轻重分离：`wrap` 保持极轻量（`<= 20 MB`），低危只读就地缓存放行（`P50 <= 1.5 ms`），高危与污点置位执行确定性两阶段同步校验 | **采纳** |

### 1.3 多 `wrap` 实例协同生命周期、`session_id` 派生与跨传输绑定边界

主流 Coding Agent（如 Claude Code、Cursor、Hermes Agent）通常在同一个工作区会话中并行拉起多个 STDIO MCP Server（如 `filesystem`、`git`），同时可能混合连接 HTTP 形态的远端工具（如 `github`）。其协同拓扑严格遵循**轻重职责分离**：

```
  Coding Agent (Workspace Root, Session Key / Parent PID)
     ├──(STDIO)──▶ mcp-guard wrap --server-id fs    ──┐ (轻量数据面: 不链接 SQLite/Docker/UI)
     ├──(STDIO)──▶ mcp-guard wrap --server-id git   ──┼── UDS / Named Pipe ──▶ mcp-guard daemon (唯一重依赖中心)
     └──(HTTP)───▶ /mcp/github?session_key=<key>    ──┘   (control.lock)      ├── 127.0.0.1:8787 (Proxy/HITL Web UI)
                                                                              ├── SQLite WAL 单写协程 + group-commit
                                                                              └── docker/client (可选 Layer 3)
```

1. **跨平台安全控制面通道（Control Plane IPC）**：
   - **Linux / macOS**：Unix Domain Socket `~/.mcp-guard/control.sock`。宿主目录强制权限 `0700`，Socket 文件强制 `0600`（连接时校验对端 UID 与文件权限位）。
   - **Windows**：Named Pipe `\\.\pipe\mcp-guard-control-<user_sid>`，创建时显式绑定 `SECURITY_DESCRIPTOR`（仅授权当前登录用户 SID 与 `LocalSystem` 完全控制，显式拒绝 `Everyone` 与 `NETWORK`）。
2. **按需自动拉起与并发防竞态（`control.lock`）**：
   - 首个 `wrap` 进程启动并连接控制面失败时，以非阻塞排他锁抢占 `~/.mcp-guard/control.lock`（Linux/macOS 使用 `flock(LOCK_EX)`，Windows 使用 `LockFileEx`）。
   - 抢锁成功的 `wrap` 以分离后台进程拉起 `mcp-guard daemon`（重定向自身 stdio 至日志文件，绝不污染 `wrap` 的 `stdout` JSON-RPC 通道），通过指数退避（总超时 `2000 ms`）等待控制面就绪后释放锁；并发 `wrap` 等待锁释放后直接复用已拉起的唯一 Daemon。
3. **控制面不可达的降级开关**：
   - **默认模式**：自动拉起 Daemon 并建立双向长连接，实时订阅 **`KILL` 全局熔断广播**与 **`TAINT_UPDATED`（含单调 `taint_epoch`）**。
   - **`--strict-daemon`（强零信任模式）**：禁止自动降级；控制面握手失败或断连无法在心跳容忍窗（`3s`）内恢复时，任何待执行或入站 `tools/call` 立即 **Fail-Closed** 返回 **`-32020` (`ERR_CONTROL_PLANE_UNAVAILABLE`)**。
   - **`--standalone`（显式单进程隔离降级模式）**：仅在用户显式传入时启用，不连接 Daemon，本地加载策略并在启动审计中明确声明“未启用跨进程污点同步与带外 Web HITL”。
4. **`session_id` 确定性派生、跨传输绑定与操作系统边界声明**：
   - **优先级 1（显式绑定，强推荐用于多工具/跨传输/多窗口隔离）**：
     - STDIO `wrap` 通过 `--session-key <key>` 或环境变量 `MCP_GUARD_SESSION_KEY` 指定；
     - Streamable HTTP `proxy` 通过 URL 查询参数 `/mcp/{server_id}?session_key=<key>` 或请求头 `X-MCP-Guard-Session-Key: <key>` 绑定。
     - 两者统一映射为 `session_id = SHA256("explicit:" || key)`，从而**打通 STDIO `wrap` 与 HTTP `proxy` 之间的实时污点共享与策略联动**。
   - **优先级 2（STDIO 自动派生回退）**：若 `wrap` 未指定 `session_key`，提取工作区规范路径 `workspace_root` 与直接父进程 `(parent_pid, parent_start_time)`，计算：
     `session_id = SHA256(workspace_root || "|" || parent_agent_pid || "|" || parent_agent_pid_start_time)`
     （Linux 读取 `/proc/<ppid>/stat` 第 22 字段 `starttime`，Windows 调用 `GetProcessTimes` 取 `lpCreationTime`，macOS 调用 `proc_pidinfo` 取 `pbi_start_tvsec/usec` 防 PID 回绕复用）。HTTP `proxy` 在未传 `session_key` 时由网关签发独立随机 CSPRNG `Mcp-Session-Id`（与 STDIO 会话天然隔离）。
   - **已知操作系统边界声明（Subshell 漂移与 IDE 单进程粘连）**：若宿主通过 `sh -c` / `cmd /c` / `npx` 嵌套 Subshell 包装拉起 `mcp-guard wrap`，直接 `ppid` 为短暂存在的 shell 进程而非 Coding Agent，会导致同会话多个 `wrap` 派生出不同 `session_id`；反之，若 Cursor / VSCode Extension Host 常驻单一 PID 托管多个聊天标签页，同一工作区的多个独立对话窗口会共享同一 `session_id` 产生污点粘连。因此，**跨多工具/多窗口生产环境强烈建议由客户端配置显式注入 `--session-key` 或 `MCP_GUARD_SESSION_KEY`**。

### 1.4 控制面鉴权、防同 UID 窃取与本地 Web 控制台防 CSRF 机制（`/api/v1/*`）

为防止恶意浏览器页面触发本地 CSRF/DNS 重绑定（CVE-2025-49596 同类攻击面），**并同时堵死同 OS 用户 UID 下的恶意本地 MCP 子进程直接读取 Token 接管控制面**，系统实施五重防御：

1. **默认内存独占 256-bit Local Control Token（不默认落盘）**：
   - Daemon 启动时调用 `crypto/rand.Read` 生成 32 字节（256-bit）随机 Token（Base64URL 编码），**默认仅保存在 Daemon 内存中，不写入磁盘文件**。
   - 用户运行 `mcp-guard ui` 打开控制台时，CLI 经 UDS/Named Pipe 向 Daemon 请求启动 URL；Daemon 通过内核对端凭据校验调用方身份（Linux `SO_PEERCRED`、macOS `LOCAL_PEERPID`、Windows `GetNamedPipeClientProcessId` 获取对端 PID），**确认调用进程不属于任何受管 MCP 子进程树（`managed_pid_tree`）** 后，才返回一次性 URL：`http://127.0.0.1:8787/#token=<local_control_token>`。
2. **可选落盘模式与同 UID 物理边界声明**：
   - 仅当无头/自动化环境显式传入 `--write-token-file` 时，Daemon 才将 Token 以 `0600`（Windows 仅当前用户 ACL）写入 `~/.mcp-guard/control.token`。
   - 落盘模式下，Linux Layer 2 **必须叠加 Landlock LSM** 拒斥受管子进程读写 `~/.mcp-guard/` 目录，Windows Layer 2 **必须叠加 Restricted Token / Low Integrity**（或显式拒绝访问 `.mcp-guard` 目录 ACL）。
   - **明确安全边界声明**：在未启用目录隔离（如旧内核/macOS）且未开启 Layer 3 Docker 时，Layer 2 **不防同 UID 恶意子进程直连本地控制面 Socket 或读写同用户配置文件；不可信第三方 MCP 插件必须启用 Layer 3 Docker**。
3. **Fragment 传递与内存驻留**：`#token=...` 严禁走 Query String `?token=`；前端 SPA 加载后立即提取 `location.hash` 至 JS 内存并执行 `history.replaceState(null, "", "/")` 抹除地址栏片段。
4. **Bearer Token 与流式鉴权**：除静态首页 `GET /` 外，所有 `/api/v1/*` 接口强制校验 `Authorization: Bearer <token>`（`subtle.ConstantTimeCompare` 防时序侧信道）；SSE 流 `GET /api/v1/hitl/stream` 由前端通过 `fetch()` 读取 `ReadableStream` 携带 `Authorization` Header（彻底放弃原生 `EventSource` URL 传参）。
5. **`Host` / `Origin` 白名单与 `Content-Type: application/json` 防 `no-cors` 伪造**：中间件强制检验 HTTP `Host` 仅允许 `127.0.0.1:8787` / `localhost:8787`，携带 `Origin` 头时仅允许 `http://127.0.0.1:8787` / `http://localhost:8787`（违者 `403 Forbidden`）；所有状态变更端点（`POST /api/v1/hitl/{id}/decision`、`POST /api/v1/kill`、`POST /api/v1/sessions/{id}/clear-taint`、`POST /api/v1/pins/{server_id}/{tool_name}/trust`）强制校验 `Content-Type: application/json`，阻断浏览器 `no-cors` 简单请求。

### 1.5 三种无感集成配置示例（Claude Code / Cursor / Codex / Hermes Agent）

#### 模式一：STDIO 零信任包装器（`mcp-guard wrap`）
宿主 Agent 将启动命令替换为 `mcp-guard wrap`。网关严禁向 `stdout` 写入任何非 MCP JSON-RPC 2.0 帧（日志走 `stderr`/文件，审批走带外控制台）。

* **Claude Code / Cursor（`.mcp.json` 或 `mcpServers` JSON）**：
```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp-guard",
      "args": [
        "wrap",
        "--server-id", "filesystem",
        "--session-key", "workspace-proj-01",
        "--config", "/home/dev/.mcp-guard/mcp-guard.yaml",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace/project"
      ]
    }
  }
}
```
* **OpenAI Codex CLI（`~/.codex/config.toml`）**：
```toml
[mcp_servers.git]
command = "mcp-guard"
args = [
  "wrap",
  "--server-id", "git",
  "--session-key", "workspace-proj-01",
  "--config", "C:\\Users\\dev\\.mcp-guard\\mcp-guard.yaml",
  "--",
  "uvx", "mcp-server-git", "--repository", "D:\\workspace\\project"
]
```

#### 模式二：Streamable HTTP / SSE 反向代理（`mcp-guard proxy`）
由 `daemon` 统一提供 `/mcp/{server_id}` 端点，支持通过 `?session_key=` 或 `X-MCP-Guard-Session-Key` 与本地 STDIO `wrap` 共享跨传输污点上下文：
```bash
mcp-guard proxy --listen 127.0.0.1:8787 --config ~/.mcp-guard/mcp-guard.yaml
```
```json
{
  "mcpServers": {
    "github": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8787/mcp/github?session_key=workspace-proj-01"
    }
  }
}
```

#### 模式三：只读本机配置体检与显式工具信任命令
```bash
mcp-guard scan --format terminal   # Weeks 1-4 MVP：彩色终端体检报告 + 加固命令建议
mcp-guard scan --format json       # Weeks 1-4 MVP：供脚本/CI 解析的结构化报告
mcp-guard scan --format sarif      # Weeks 5+ Stretch：对接 GitHub Code Scanning / IDE 安全面板
mcp-guard trust <server_id>        # 人工确认并激活 PENDING_TRUST 工具至 TRUSTED
```

---

## 2. 技术栈选型对比与第三方组件复用规划

### 2.1 主力技术栈量化对比与拍板：Go 1.23+（默认无 CGO）

| 评估维度 | **Go 1.23+（无 CGO 默认构建）**[拍板] | Python 3.12 + FastAPI | TypeScript + Node.js 22 |
| :--- | :--- | :--- | :--- |
| **STDIO 包装冷启动延迟** | **10–25 ms**（静态原生机器码，无解释器初始化） | 180–450 ms（解释器启动 + Pydantic/FastAPI 导入） | 90–220 ms（V8 初始化 + 模块树解析） |
| **并发模型与流式转发开销** | Goroutine + Channel 原生 CSP 并发，无全局锁瓶颈，稳态千路并发零压力 | `asyncio` 单线程事件循环，CPU 密集（正则/哈希/Aho-Corasick）易阻塞循环，多进程内存翻倍 | 单线程事件循环，Worker Threads 序列化跨线程传递大 JSON 帧成本高 |
| **部署与依赖分发摩擦** | **单静态二进制（约 15–22 MB）**，零宿主机运行时依赖 | 强依赖 Python 版本、`venv`/`uv`、依赖冲突频发 | 强依赖 Node.js 版本与 `node_modules` 体积 |
| **底层系统调用与沙箱操控** | 直接调用 `golang.org/x/sys/unix`（`Openat2`/`Prctl`/`Landlock`/`Setrlimit`）与 `x/sys/windows`（`JobObject`/`FileAttributeTagInfo`） | 需 `ctypes`/`cffi` 封装 Win32 句柄接口，易出错且难静态校验 | 原生不支持 `openat2`/`JobObject`，必须编写 C++ N-API Addon |
| **本地持久化与交叉编译** | `modernc.org/sqlite` 纯 Go 实现 SQLite（仅由 `daemon` 运行），**`CGO_ENABLED=0` 一键交叉编译** | 标准库内置 `sqlite3`，但打包单文件启动慢至秒级 | `better-sqlite3` 依赖原生 C++ 编译，跨平台 ABI 脆弱 |
| **稳态内存占用（RSS）** | **`daemon <= 40 MB`**（含 `GOMEMLIMIT=32MiB`）；**`wrap <= 20 MB`**（无 SQLite/Docker/UI） | 65–130 MB / 进程 | 85–160 MB / 进程（V8 基线堆） |

**拍板结论**：选定 **Go 1.23+**（`CGO_ENABLED=0`）作为唯一主力开发语言，并以轻重职责解耦模式保证多 `wrap` 实例总内存与冷启动保持极低足迹，同时直连 Linux/Windows 原生文件句柄与进程沙箱原语。

### 2.2 第三方基础组件清单与“复用 vs 自研”边界

| 依赖组件 / 模块 | 驻留进程 | 复用范围（Borrow） | 绝对自研范围（Build） | 选型理由与关键工程约束 |
| :--- | :--- | :--- | :--- | :--- |
| **`github.com/modelcontextprotocol/go-sdk`** | `wrap` & `daemon` | 仅复用协议标准常量、基础握手辅助结构与错误码枚举 | **自研全量拦截传输层**：采用 `json.RawMessage` 增量解码路由/策略字段并原样透传未知扩展字段；自研重复 Key 拒绝器 | 保留跨版本字段（`_meta`、`structuredContent`、`outputSchema`、`execution`、`tasks`），并防止多解析器键冲突（`-32600`） |
| **`github.com/google/cel-go`** | `wrap` & `daemon` | 复用 CEL 编译、类型检查与沙箱化无副作用求值 | **自研 6 关串联策略流水线**、污点状态注入环境与 `5 ms` 求值限时控制 | 支持参数级细粒度表达且非图灵完备 |
| **`github.com/santhosh-tekuri/jsonschema/v6`** | `wrap` & `daemon` | 复用 JSON Schema 编译与参数合法性校验 | **自研 `schema_overrides` 合并**、JSON 嵌套深度（`<=64`）护栏 | 对齐 Draft 2020-12 / 07 校验能力 |
| **`modernc.org/sqlite`** | **仅 `daemon`** | 复用纯 Go SQLite 引擎与 WAL 驱动 | **自研三表 DDL、原子租约扣减 SQL、SHA-256 哈希链与共享 WAL group-commit** | 仅在 `daemon` 初始化与写入，消除多进程写冲突并压缩 `wrap` 内存 |
| **`go.opentelemetry.io/otel`** + **`prometheus/client_golang`** | `daemon`（`wrap` 经 IPC 上报指标/Span 事件） | 复用 OTLP HTTP Exporter、W3C TraceContext 与 Prometheus 指标暴露 | **自研 GenAI (`gen_ai.*`) 安全语义映射与 `4–8 MiB` 环形断连缓冲降级器** | 确保 Collector 宕机时代理主链路零阻塞 |
| **`gopkg.in/yaml.v3`** + `embed.FS` + `net/http` | `yaml` 共享；`embed.FS` **仅 `daemon`** | 复用 YAML 解析与静态资源嵌入 | **自研本地审批台 SPA**、防 ASI09 卡片渲染与 5 重防 CSRF 中间件 | 零 Node.js 构建与运行时依赖 |
| **`github.com/docker/docker/client`** | **仅 `daemon`** | 复用 Docker Engine API 容器生命周期操作 | **自研三层弹性调度、最小权限基线强制注入与会话容器池** | 仅在 `sandbox.mode: docker` 时按需调用 |
| **`golang.org/x/sys/unix` & `windows`** | `wrap` & `daemon` | 复用跨平台系统调用常数与封装 | **自研 Layer 1 防 TOCTOU 文件句柄校验器、Layer 2 无竞态进程树/Landlock/JobObject 隔离器** | 系统安全核心自研深水区 |

---

## 3. 需求规格（FR & NFR）

### 3.1 功能需求规格（FR-01 ~ FR-10）

| 需求 ID | 需求名称 | 所属模块 | 核心能力与验收契约要点 |
| :--- | :--- | :--- | :--- |
| **FR-01** | **多传输与多版本 MCP 协议拦截** | M1 | 支持 STDIO 包装与 Streamable HTTP/SSE 代理；兼容 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`；`2025-06-18+` 拒绝 Batch `[...]` 与重复 JSON Key（`-32600`）；帧超限 `-32002`；`json.RawMessage` 无损透传未知字段。 |
| **FR-02** | **全协议面方法双向管控与 SSRF 防护** | M1 | 管控 `tools/*`、`resources/read`、`resources/list`、`prompts/list`、`prompts/get`、`tasks/*` 与反向请求 `list_changed`/`sampling/createMessage`/`elicitation/create`；HTTP 校验 `Origin`、CSPRNG `Mcp-Session-Id`、`?session_key=` 跨传输绑定及 DNS 解析后拦截内网 SSRF（`-32017`）。 |
| **FR-03** | **工具定义 RFC 8785 哈希钉扎与防篡改** | M2 | 对 `CanonicalToolPayload`（含 `title`/`outputSchema`/`execution`/`_meta`）按 RFC 8785 §3.2.3 UTF-16 代码单元序计算 `pin_hash` 落盘 `tool_pins`；漂移置 `DRIFT_BLOCKED` 返回 `-32010`；`ToolCatalogState != PIN_VERIFIED` 拒绝 `tools/call`。 |
| **FR-04** | **静态投毒扫描与跨服务命名空间隔离** | M2 | 扫描 `tools/list`/`resources/list`/`prompts/list`，检出 Unicode `Cf` / Variation Selectors / 隐形字符（`-32011`）、敏感路径诱捕与劫持指令；支持 `<server_id>__<tool_name>` 双向重写、ASCII 白名单/同形字拒斥与小写归一化冲突阻断（`-32018`）。 |
| **FR-05** | **网关侧凭证剥离托管与出站脱敏** | M3 | 启动 STDIO 子进程清空宿主环境变量，仅按 `injected_secrets` 映射最小注入；出站响应（含 `tasks/*`）与报错执行 Aho-Corasick 脱敏 `[REDACTED_BY_MCP_GUARD]` 并写 `SECRET_LEAK_ATTEMPT`。 |
| **FR-06** | **默认拒绝策略与 Scoped HITL 审批** | M3 | 落地 `default_action: deny`、Schema 与 CEL 约束（`-32012`）；支持 `path_arg_fields[]` 多路径段边界哈希 `arg_scope_hash` 与 SQLite 原子扣减 `scoped_leases`；挂起推送防 ASI09 带外卡片至 `POST /api/v1/hitl/{id}/decision`（超时 `-32013`）。 |
| **FR-07** | **跨进程两阶段同步污点隔离与清除** | M5 / M3 | Daemon 维护 `session_id` 级 `TaintFlags` 与单调 `taint_epoch`；`wrap-A` 写 `stdout` 前收 `TAINT_SET` ACK，`wrap-B` 高危/外发调用同步核验；污点态跳过通用租约且禁止签发多期租约（`-32016` 或单次 HITL）；支持带外 `clear-taint`。 |
| **FR-08** | **三层弹性沙箱与跨平台防 TOCTOU** | M4 | Layer 1 内置受管处理器实现 Linux `openat2`/`O_NOFOLLOW` 与 Win32 `FileAttributeTagInfo`/`GetFinalPathNameByHandleW` 物理防逃逸（`-32015`）；Layer 2 OS 隔离（Linux cgroups v2/Landlock，Windows `CREATE_SUSPENDED` + Job Object/Restricted Token）；Layer 3 可选 Docker（标明无 Layer 3 时外部黑盒物理边界）。 |
| **FR-09** | **单一真源防篡改审计与 OTel 闭环** | M5 | Daemon 独占 SQLite WAL `audit_ledger`（`latency_us INTEGER`）维护 SHA-256 哈希链与共享 group-commit，支持 `audit export --jsonl` 与 `audit verify [--db | --jsonl]`；OTel Collector 断连 `4–8 MiB` 环形队列 Fail-Safe；本地账本异常高危 Fail-Closed `-32019`。 |
| **FR-10** | **全局 Kill Switch 与配置体检/信任命令** | M3 / CLI | `mcp-guard kill` / `POST /api/v1/kill` 控制面收到指令起 `<= 50 ms` 强杀全进程树（`-32014`）；`mcp-guard scan [--format terminal|json|sarif]` 只读体检；`mcp-guard trust` / `POST /api/v1/pins/{server_id}/{tool_name}/trust` 人工确认工具。 |

### 3.2 非功能需求规格（NFR-01 ~ NFR-07，对齐 `SPEC.md` §4.4）

| 需求 ID | 指标类别 | 目标阈值 | 精确测量与基准口径说明 |
| :--- | :--- | :--- | :--- |
| **NFR-01** | **代理附加延迟** | `P50 <= 1.5 ms`<br>`P95 <= 5.0 ms`<br>`P99 <= 15.0 ms` | 基准机纯代理评估与转发开销（不含下游工具与人工 HITL 等待）：`P50` 对应低危本地缓存+异步审计路径；`P99` 覆盖中高危跨进程同步核验与共享 WAL group-commit 刷盘路径。 |
| **NFR-02** | **常驻内存占用（RSS）** | **`daemon <= 40 MB`**<br>**`wrap <= 20 MB`** | **稳态基准口径**：`daemon` 需配置 `GOMEMLIMIT=32MiB`，在加载 50 条 CEL 策略、SQLite WAL、空闲 `4 MiB` OTel 环形缓冲下单进程稳态 RSS `<= 40 MB`；`wrap` 因剥离 SQLite/Docker/UI，单进程稳态 RSS `<= 20 MB`（100 并发大帧突发峰值另行记录）。 |
| **NFR-03** | **CLI 冷启动与 OS 沙箱开销** | CLI 冷启动 `<= 50 ms`<br>Layer 2 OS 沙箱 `<= 5 ms` | 热页缓存环境下排除杀软首次扫描的进程拉起耗时；对比 Layer 3 Docker 单次冷启动 `300–1500 ms`。 |
| **NFR-04** | **安全拦截与误报门禁** | 确定性防线拦截率 **`100%`**<br>全量对抗集综合 **`>= 98%`**<br>正常链路误报率 **`<= 2%`** | 基于 40–50 例基准对抗评测集；确定性防线包含 Rug Pull、隐形/变体字符投毒、路径穿越、受管文件 TOCTOU、环境变量隔离、Origin/Control Token 校验、SSRF、Batch 与重复 Key 拒绝。 |
| **NFR-05** | **一致性与高并发竞态门禁** | 确定性模块 `pass^5 = 100%`<br>100 并发零竞态 | 连续 5 轮重复运行确定性拦截测试结果 100% 一致；100 并发下 Scoped Lease 无超扣、污点同步零竞态，实现通过 `go test -race ./...` 零告警。 |
| **NFR-06** | **全局紧急熔断时效** | `<= 50 ms` | **计时口径**：从 Control Daemon 收到 `KILL` 指令（`mcp-guard kill` 经 IPC 送达或 `POST /api/v1/kill` 鉴权通过）起，内存优先置位并发广播至全部受管派生子进程树退出确认的端到端延迟（审计落盘并行执行，与 CLI 冷启动分开度量）。 |
| **NFR-07** | **账本完整性与防篡改** | 100% 单行篡改检出 | 任意修改、删除或调换 SQLite `audit_ledger` 或导出 JSONL 中的单行字段，`mcp-guard audit verify` 100% 检出并精确定位首个受损 `seq`。 |

---

## 4. 整体架构、统一错误码与五大核心模块深水区设计（M1–M5）

### 4.1 系统总体拓扑架构图（轻重分离）

```
┌──────────────────────────────────────────────────────────────────────────────────────────┐
│                     AI Coding Agents (Claude Code / Cursor / Codex / Hermes)             │
└───────────────┬──────────────────────────────────────────┬───────────────────────────────┘
                │ STDIO (JSON-RPC 2.0/Line)                │ Streamable HTTP / SSE (127.0.0.1)
                ▼                                          ▼
┌───────────────────────────────┐          ┌───────────────────────────────────────────────┐
│  mcp-guard wrap (Lightweight) │          │    mcp-guard daemon (Heavy Control & Ledger)  │
│  [RSS <= 20MB, 无SQLite/Docker]│          │    [GOMEMLIMIT=32MiB, RSS <= 40MB]            │
│  ┌─────────────────────────┐  │          │  ┌──────────────────┐   ┌──────────────────┐  │
│  │ M1: STDIO Proxy & States│  │◄═UDS/═══►│  │ UDS / Named Pipe │   │ HTTP Server :8787│  │
│  ├─────────────────────────┤  │  Named   │  │ • KILL Broadcast │   │ • /mcp/{id} Proxy│  │
│  │ M2: JCS & Static Scan   │  │  Pipe    │  │ • Two-Phase Taint│   │ • /api/v1/* Auth │  │
│  ├─────────────────────────┤  │ (Sync+   │  │   (taint_epoch)  │   │ • HITL Web (embed│  │
│  │ M3: Policy/CEL/Secrets  │  │  Cache)  │  └────────┬─────────┘   └────────┬─────────┘  │
│  ├─────────────────────────┤  │          │           │                      │            │
│  │ M5: Fence & Taint Client│  │          │           ▼                      ▼            │
│  └────────────┬────────────┘  │          │  ┌─────────────────────────────────────────┐  │
└───────────────┼───────────────┘          │  │  SQLite WAL Single Writer + Group-Commit  │  │
                │                          │  │  (tool_pins / scoped_leases / audit_ledger)│
                ▼                          │  └────────────────────┬────────────────────┘  │
┌───────────────────────────────┐          │                       │ Async (4-8 MiB Ring)  │
│ M4: 3-Layer Execution Sandbox │          │                       ▼                       │
│ • L1: openat2 / Win32 Handle  │          │  ┌─────────────────────────────────────────┐  │
│ • L2: cgroups/Landlock/JobObj │          │  │ OTel GenAI Exporter + Prometheus /metrics│  │
│ • L3: Docker (via Daemon API) │          │  └─────────────────────────────────────────┘  │
└───────────────┬───────────────┘          └───────────────────────────────────────────────┘
                ▼
     Managed / External MCP Servers (Local STDIO Processes & Private/Remote Upstreams)
```

### 4.2 端到端请求评估流水线（不可越级串行链）

所有 `tools/call` 与 `resources/read` 入站请求在通过 M1 基础协议帧校验（含重复 Key 拒斥）、`SessionState == ACTIVE` 准入以及 `ToolCatalogState == PIN_VERIFIED`（仅 `tools/call`）门禁后，**必须严格按以下固定顺序串行通过 6 道安全关卡**：

```
  入站请求 (tools/call 或 resources/read)
     │
     ▼ [Step 1] Kill Switch 全局熔断检查 (M3) ────▶ 已激活 ──▶ 拒绝 -32014 (ERR_KILL_SWITCH_ACTIVE)
     │ 未激活
     ▼ [Step 2] Tool Pin / 投毒 / 冲突校验 (M2) ─▶ 漂移 ────▶ 拒绝 -32010 (ERR_RUG_PULL_DETECTED)
     │                                             ─▶ 投毒 ────▶ 拒绝 -32011 (ERR_TOOL_POISONING_DETECTED)
     │                                             ─▶ 冲突 ────▶ 拒绝 -32018 (ERR_TOOL_SHADOWING_OR_CONFLICT)
     ▼ [Step 3] Taint 污点同步核验与升级 (M5) ───▶ 高危/外发/Shell/写操作向 Daemon 同步核验 taint_epoch
     │                                             ─▶ 污点触发硬阻断 ─▶ 拒绝 -32016 (ERR_TAINT_FLOW_BLOCKED)
     │                                             ─▶ 污点触发单次HITL (RequireFreshHITL=true，跳过 Step 5)
     ▼ [Step 4] Default-Deny + Schema + CEL (M3) ──▶ 违规/未授权 ─▶ 拒绝 -32012 (ERR_POLICY_DENIED)
     │ 放行待核准 (若风险=low且无需HITL则直通执行)
     ▼ [Step 5] Scoped Lease 租约核销 (M3) ────────▶ 未被污点跳过且 Daemon 原子扣减成功 ──▶ 进入 M4
     │ 无有效租约或 RequireFreshHITL=true
     ▼ [Step 6] 带外 Out-of-Band HITL 审批 (M3) ──▶ 拒绝/超时 ──▶ 拒绝 -32013 (ERR_HITL_TIMEOUT_OR_REJECTED)
     │ 人类确认通过 (污点态禁止签发多期租约，仅单次放行)
     ▼ [Step 7] M4 沙箱执行 (L1/L2/L3) ──▶ 越界/符号链接 ──▶ 拒绝 -32015 (ERR_PATH_TRAVERSAL_OR_SYMLINK)
     │                                   ──▶ 私网SSRF ─────▶ 拒绝 -32017 (ERR_SSRF_BLOCKED)
     ▼ [Step 8] M3 出站脱敏 + M5 围栏 + TAINT_SET 同步 ACK (先于写入 stdout) + Daemon 审计落盘 (-32019)
```

### 4.3 统一错误码契约表与核心配置模型

#### 统一错误码表（严格对齐 `SPEC.md` §3）

| 通道/状态码 | 符号常量 | 触发模块 | 核心触发场景与客户端可见提示策略 |
| :--- | :--- | :--- | :--- |
| **`-32600`** | `ERR_INVALID_REQUEST` | M1 | JSON-RPC 非 `2.0`、缺少必填字段、**含重复 Key 的 JSON 对象**、或 `2025-06-18+` 会话提交 Batch `[...]` 数组。 |
| **`-32002`** | `ERR_FRAME_LIMIT_EXCEEDED` | M1 | STDIO 单行帧或 HTTP Request Body 超过 `max_frame_bytes`（默认 `4 MiB`），或 JSON 嵌套深度超限（默认 `64` 层）。 |
| **`-32010`** | `ERR_RUG_PULL_DETECTED` | M2 | `tools/list` 哈希漂移、缓存过期后重拉哈希不匹配、`tool_pins.status == DRIFT_BLOCKED`。 |
| **`-32011`** | `ERR_TOOL_POISONING_DETECTED` | M2 | 静态扫描发现 Unicode `Cf` / Variation Selectors / Bidi 控制字符或恶意敏感路径诱导载荷。 |
| **`-32012`** | `ERR_POLICY_DENIED` | M3 / M1 | 未命中 `allow_tools`（Default-Deny）、JSON Schema 失败、CEL 返回 `false`、`PENDING_TRUST` 未信任或未授权的 `sampling`/`elicitation` 反向请求。 |
| **`-32013`** | `ERR_HITL_TIMEOUT_OR_REJECTED` | M3 | 人类用户在带外控制台点击拒绝，或挂起超过 `hitl_timeout`（默认 `60s`）未响应。 |
| **`-32014`** | `ERR_KILL_SWITCH_ACTIVE` | M3 | 控制面全局紧急熔断开关已激活（`SessionState == KILLED`），拒绝一切后续执行请求。 |
| **`-32015`** | `ERR_PATH_TRAVERSAL_OR_SYMLINK` | M4 / M1 | `../` 越界、UNC/`\\?\` 绕过、重解析点/符号链接逃逸、`openat2`/`O_NOFOLLOW` 拒绝。 |
| **`-32016`** | `ERR_TAINT_FLOW_BLOCKED` | M5 | 会话处于 `TAINT_UNTRUSTED_EXTERNAL` 或 `TAINT_SENSITIVE_READ` 状态，尝试调用策略禁止的污点高危/Shell 标签工具被直接阻断。 |
| **`-32017`** | `ERR_SSRF_BLOCKED` | M1 | Streamable HTTP Upstream 或工具目标 URL 解析后命中私网/环回/元数据 IP（且未配置 `allow_private_upstream: true`）。 |
| **`-32018`** | `ERR_TOOL_SHADOWING_OR_CONFLICT` | M2 | 工具名未通过 ASCII 白名单（同形字拦截）、未启用重写时小写归一化冲突、或描述存在跨服务劫持覆盖指令。 |
| **`-32019`** | `ERR_AUDIT_LEDGER_UNAVAILABLE` | M5 | Daemon 本地 SQLite WAL 审计账本写入失败时，对 `medium`/`high`/`critical` 操作强制 Fail-Closed 阻断。 |
| **`-32020`** | `ERR_CONTROL_PLANE_UNAVAILABLE` | M1 | 启用 `--strict-daemon` 时，Control Daemon 不可达或长连接断连无法恢复。 |
| **HTTP `400`** | `Bad Request` | M1 | `Mcp-Session-Id` 缺失/未知（非 `initialize` 请求）、非法的 `MCP-Protocol-Version` 请求头或畸形请求。 |
| **HTTP `401`** | `Unauthorized` | Control API | `/api/v1/*` 缺少或携带无效 Local Control Token（`Authorization: Bearer` 校验失败）。 |
| **HTTP `403`** | `Forbidden` | M1 / Control API | 非法 `Host`、跨站 `Origin` 校验失败（防 DNS Rebinding & CSRF），或状态变更接口缺少 `Content-Type: application/json`。 |

#### 核心配置模型示例（`mcp-guard.yaml`，与 `SPEC.md` 及 `03` 测试蓝图 100% 统一 Schema）

```yaml
version: 1
daemon:
  listen: "127.0.0.1:8787"
  strict_daemon: true
  write_token_file: false        # 默认 false：Token 仅驻留 Daemon 内存，绝不落盘
  hitl_timeout_sec: 60
  allowed_origins: ["http://127.0.0.1:8787", "http://localhost:8787"]

security:
  default_action: deny
  max_frame_bytes: 4194304       # 4 MiB
  max_response_bytes: 1048576    # 1 MiB
  max_json_depth: 64
  namespace_prefix: true         # 重写为 <server_id>__<tool_name>
  allowed_workspace_roots: ["/workspace/project"]
  classifier_hook:
    enabled: false
    timeout_ms: 150              # 可选二次语义分类器硬超时，超时按风险等级退避
  taint_policy:
    block_tags_when_tainted: ["shell_exec"]
    require_hitl_tags_when_tainted: ["network_egress", "write_fs"]

observability:
  sqlite_path: "~/.mcp-guard/ledger.db"
  sqlite_synchronous: "NORMAL"   # 可选 NORMAL (默认性能优) 或 FULL (高敏防掉电尾部丢失)
  audit_low_risk_flush_ms: 10
  otel_endpoint: "http://127.0.0.1:4318/v1/traces"
  otel_ring_buffer_bytes: 4194304 # 4 MiB (可配上限 8 MiB)

servers:
  filesystem:
    transport: stdio
    trust_on_first_use: false    # 安全默认 false；自动化测试夹具可显式设 true 或先执行 mcp-guard trust
    timeout_ms: 5000             # 工具执行/沙箱容器硬超时阈值
    reverse_requests:
      sampling: deny             # deny | hitl
      elicitation: deny          # deny | hitl
    sandbox:
      mode: os                   # os | docker | none
      docker_options:
        network: "none"
        read_only_root: true
        memory_mb: 256
        pids_limit: 64
        container_reuse: "none"  # none | session
    injected_secrets: {}
    allow_tools:
      - name: "read_file"
        risk_level: "low"
        tags: ["sensitive_read"]
        path_arg_fields: ["path"]
        path_prefixes: ["/workspace/project"]
        cel_condition: "!args.path.contains('.env') && !args.path.contains('.ssh')"
      - name: "write_file"
        risk_level: "high"
        tags: ["write_fs"]
        require_hitl: true
        path_arg_fields: ["path"]
        path_prefixes: ["/workspace/project/src"]
        cel_condition: "size(args.content) <= 524288"
      - name: "copy_file"
        risk_level: "high"
        tags: ["write_fs"]
        require_hitl: true
        path_arg_fields: ["src", "dst"]
        path_prefixes: ["/workspace/project"]
    allow_resources:
      - uri_prefix: "file:///workspace/project/"
        taint_on_read: ["TAINT_SENSITIVE_READ"]

  github:
    transport: streamable-http
    upstream_url: "https://api.githubcopilot.com/mcp/"
    allow_private_upstream: false
    trust_on_first_use: false
    timeout_ms: 10000
    untrusted_source: true       # 返回结果自动置位 TAINT_UNTRUSTED_EXTERNAL
    reverse_requests:
      sampling: deny
      elicitation: hitl
    sandbox:
      mode: none
    injected_secrets:
      GITHUB_TOKEN: "env:MCP_SECRET_GITHUB_TOKEN"
    allow_tools:
      - name: "get_issue"
        risk_level: "low"
        tags: ["untrusted_read"]
      - name: "create_issue_comment"
        risk_level: "high"
        tags: ["network_egress"]
        require_hitl: true
```

---

### 4.4 模块 M1：协议层零信任拦截代理（Protocol Zero-Trust Proxy）

#### 1. 协议版本矩阵、`json.RawMessage` 透传与重复 Key 拒绝契约
M1 不使用全量强类型结构体反序列化再编码，而是定义极简信封结构保留全部扩展字段（`_meta`、`structuredContent`、`outputSchema`、`execution`、`tasks`、`annotations` 等）：

```go
// 协议信封契约伪代码：未显式解析的字段通过 Extra 原样透传
type JSONRPCEnvelope struct {
    JSONRPC string                     `json:"jsonrpc"`
    ID      json.RawMessage            `json:"id,omitempty"`
    Method  string                     `json:"method,omitempty"`
    Params  json.RawMessage            `json:"params,omitempty"`
    Result  json.RawMessage            `json:"result,omitempty"`
    Error   json.RawMessage            `json:"error,omitempty"`
    Extra   map[string]json.RawMessage `json:"-"` // 自定义 Unmarshal/Marshal 保留未知顶层扩展字段
}
```

* **重复 JSON Key 拒绝与防解析器分歧**：Go 标准库 `encoding/json` 默认采用 Last-Key-Wins 语义，而下游部分 C/Rust/流式解析器采用 First-Key-Wins 语义。若攻击者发送 `{"path":"/workspace/ok.txt","path":"/etc/passwd"}`，校验端与执行端将产生致命分歧。M1 在入站解码前使用 `json.NewDecoder.Token()` 递归扫描 JSON 对象每一层键集合，**一旦发现同一对象内存在重复 Key 立即阻断并返回 `-32600` (`ERR_INVALID_REQUEST`)**；同时对通过校验的 `tools/call` / `resources/read` 参数统一采用规范重序列化输出转发下游。
* **多版本协商与 Batch 拒绝**：网关在 `initialize` 阶段提取协商 `protocolVersion`（支持 `2024-11-05`、`2025-03-26`、`2025-06-18`、`2025-11-25`），并在 HTTP 请求校验 `MCP-Protocol-Version` Header。协商版本 `>= "2025-06-18"` 时，若入站帧去空白后以 `[` 开头（JSON-RPC Batch 数组），代理立即阻断返回 **`-32600`**；对早期版本 Batch 帧则逐元素拆包串行送入完整 6 关流水线。
* **STDIO 行帧边界防护**：自定义有界行读取器强制限制单帧 `max_frame_bytes`（默认 `4 MiB`），超限丢弃缓冲并返回 **`-32002` (`ERR_FRAME_LIMIT_EXCEEDED`)**；校验 JSON 最大嵌套深度（默认 `64`）防栈溢出。

#### 2. Client->Server 与 Server->Client 双向全协议方法管控
| 方向 | 方法 / 通知 | 管控动作与联动模块 |
| :--- | :--- | :--- |
| **Client → Server** | `initialize` / `notifications/initialized` | 协商版本、绑定 `session_id`；`initialize` 迁入 `INITIALIZING`，收到 `notifications/initialized` 后主会话状态迁入 `ACTIVE`（不卡死无 `tools` 的纯资源/提示会话）。 |
| **Client → Server** | `tools/list` | 拦截上游响应，经 M2 计算 RFC 8785 哈希并扫描投毒，通过后将 `ToolCatalogState` 置为 `PIN_VERIFIED`；必要时重写 `<server_id>__<tool_name>` 后回传 Client。 |
| **Client → Server** | `tools/call` | 前置检查 `SessionState == ACTIVE` 且 **`ToolCatalogState == PIN_VERIFIED`**；随后送入 §4.2 不可越级 6 关流水线。若 `ToolCatalogState == STALE_REVALIDATING`，先同步重拉 `tools/list` 校验哈希通过后再继续。 |
| **Client → Server** | `resources/list` / `prompts/list` | 拦截上游返回列表，对 `name`/`title`/`description`/`_meta` 执行 M2 静态投毒扫描（检出返回 `-32011` / `-32018`）。 |
| **Client → Server** | `resources/read` | 仅对 `file://` URI（或显式 URI 字段）执行百分号解码并转交 M4 Layer 1 路径校验与 `allow_resources` 白名单（普通 `tools/call` 本地路径参数**不做盲目 URL 解码**，防止误杀含 `%` 字符的合法文件名）；按策略置位污点并包裹 M5 围栏。 |
| **Client → Server** | `prompts/get` | 校验模板白名单；对返回 `messages[].content` 实施 M5 清洗、围栏包裹与污点置位。 |
| **Client → Server** | `tasks/*`（`2025-11-25`） | 覆盖 `tasks/get`、`tasks/result`、`tasks/list`、`tasks/cancel`：对异步返回的 `result` 负载**强制执行 M3 出站密钥脱敏、M5 帧截断/边界围栏与污点同步置位（含 ACK）**，彻底封堵异步任务结果旁路。 |
| **Server → Client** | `notifications/tools/list_changed` | M2 立即将 `ToolCatalogState` 置为 `STALE_REVALIDATING`，强制下次 `tools/call` 前同步重拉 `tools/list` 并校验 `pin_hash`。 |
| **Server → Client** | `sampling/createMessage`<br>`elicitation/create` | 依据 `servers.<id>.reverse_requests` 配置执行：默认 `deny`（返回 `-32012`）；若配为 `hitl`，则挂起并推送带外 HITL 审批卡（明示请求方 Server 与完整内容）。 |

#### 3. Streamable HTTP 安全契约与跨传输绑定
1. **严格回环绑定与 `Origin` 校验**：`mcp-guard proxy` 默认仅监听 `127.0.0.1:8787`；存在 `Origin` 头时严格匹配 `allowed_origins`（防 DNS 重绑定），违者返回 HTTP `403`。
2. **CSPRNG `Mcp-Session-Id` 与跨传输 `session_key` 绑定**：
   - 客户端请求 `/mcp/{server_id}?session_key=<key>` 或携带 `X-MCP-Guard-Session-Key` 时，网关计算 `session_id = SHA256("explicit:" || key)` 与同 `key` 的 STDIO `wrap` 共享污点与租约，同时仍签发 128/256-bit `crypto/rand` `Mcp-Session-Id` 作为 HTTP 传输令牌绑定该 `session_id`；
   - 未传 `session_key` 时，签发独立随机 `Mcp-Session-Id` 并映射隔离的匿名 `session_id`；未知或伪造 `Mcp-Session-Id` 一律返回 HTTP `400`/`404`。
3. **DNS 解析后抗重绑定 SSRF 防护（`-32017`）**：对远程 `upstream_url` 与外网工具 URL，通过 `net.Dialer.Control` 在 `connect` 前核查所有已解析真实 IP（借助 `net/netip.Addr.Unmap()` 剥离 `::ffff:127.0.0.1` 等映射壳，阻断 RFC 1918、`127.0.0.0/8`、`169.254.0.0/16`、`0.0.0.0/8`、`::1`、`fc00::/7`、`fe80::/10`），仅显式 `allow_private_upstream: true` 放行，否则返回 **`-32017`**，并禁用 HTTP 重定向至私网。

#### 4. 双正交状态机（`SessionState` 与 `ToolCatalogState`）
```
[主会话状态机 SessionState]
  [INIT] ──(initialize)──▶ [INITIALIZING] ──(notifications/initialized)──▶ [ACTIVE] ◀──┐
                                                                               │        │ (HITL 放行/超时)
                                                                 (需带外审批)   ▼        │
                                                                         [SUSPENDED_HITL]
                                                                               │
  (任何状态收到 Daemon KILL 广播 / 不可恢复协议/控制面异常) ──────────────────────▼
                                                                           [KILLED] ──▶ [CLOSED]

[正交工具目录状态机 ToolCatalogState]
  [UNVERIFIED] ──(tools/list 通过 JCS 哈希 + 静态扫描且已 TRUSTED)──▶ [PIN_VERIFIED]
                                                                       │        ▲
                                (收到 notifications/list_changed)       ▼        │ (重拉哈希一致)
                                                             [STALE_REVALIDATING]
                                                                       │
                                                       (检测到哈希漂移或投毒)
                                                                       ▼
                                                                [DRIFT_BLOCKED] (锁定，拒绝 -32010)
```
* **Fail-Closed 准则**：`SessionState != ACTIVE` 或 `ToolCatalogState != PIN_VERIFIED` 时一律拒绝 `tools/call`；`--strict-daemon` 下控制面断连超 `3s` 立即迁入 `KILLED` 并返回 `-32020`。

---

### 4.5 模块 M2：工具定义哈希钉扎与静态投毒扫描器（Tool Pinning & Static Scanner）

#### 1. RFC 8785 §3.2.3 (JCS) 规范化 `pin_hash` 计算流水线
为阻断通过 `title`、`outputSchema`、`execution` 或 `_meta` 实施的无感篡改，M2 将工具完整元数据纳入规范载荷：
1. **构建完整规范对象**：
   `CanonicalToolPayload = { "server_id": serverID, "name": rawName, "title": title, "description": desc, "canonical_input_schema": inputSchemaRaw, "outputSchema": outputSchemaRaw, "execution": executionRaw, "annotations": annotationsRaw, "_meta": metaRaw }`
2. **RFC 8785 §3.2.3 JCS 递归规整**：
   - **UTF-16 代码单元键排序（关键细节）**：**禁止使用 Go 默认的 UTF-8 字节序 `sort.Strings`**，必须将 JSON Key 编码为 UTF-16 代码单元序列并按无符号 16 位整数字典序升序排列（确保非 BMP 补充平面字符严格符合 RFC 8785 §3.2.3 规范）；
   - 去除全部多余空白，Number 按 ES6/IEEE-754 最短精确表示，String 按最小转义规范化。
3. **摘要计算**：`pin_hash = hex(SHA256(JCS_Bytes(CanonicalToolPayload)))`。

#### 2. SQLite `tool_pins` DDL（Daemon 独占写入）与信任状态流转
```sql
CREATE TABLE IF NOT EXISTS tool_pins (
    server_id       TEXT NOT NULL,
    tool_name       TEXT NOT NULL,      -- 原始工具名 (未经前缀重写)
    pin_hash        TEXT NOT NULL,      -- 64 位小写 hex SHA-256
    schema_snapshot TEXT NOT NULL,      -- JCS 规范化后的 JSON 原文快照
    status          TEXT NOT NULL CHECK (status IN ('PENDING_TRUST', 'TRUSTED', 'DRIFT_BLOCKED')),
    first_seen_at   INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (server_id, tool_name)
);
```
* **首次信任与激活契约**：
  - `trust_on_first_use: false`（默认安全配置）：首次发现工具经静态扫描无异常后落盘为 `PENDING_TRUST`（`ToolCatalogState` 维持 `UNVERIFIED`，拒绝 `tools/call` 返回 `-32012`），需管理员通过 CLI `mcp-guard trust <server_id>` 或带外 API `POST /api/v1/pins/{server_id}/{tool_name}/trust`（需 Bearer Token + CSRF 校验）显式晋升为 `TRUSTED`；
  - `trust_on_first_use: true`（如受控自动化测试夹具显式启用）：通过静态扫描即自动置为 `TRUSTED` 并迁入 `PIN_VERIFIED`。
* **漂移阻断**：`tools/list`、`list_changed` 重拉或调用前重验发现 `pin_hash` 变化，Daemon 事务内立即更新 `status = 'DRIFT_BLOCKED'`，`ToolCatalogState -> DRIFT_BLOCKED`，拦截并返回 **`-32010` (`ERR_RUG_PULL_DETECTED`)**。

#### 3. 跨服务命名空间双向重写、ASCII 校验与小写归一化冲突拦截
* **工具名字符集与同形字防线**：入站注册任何工具名时，强制校验严格匹配 ASCII 白名单正则 **`^[a-zA-Z0-9_.-]+$`**（直接拒绝含西里尔字母 `U+0435` 等非 ASCII 字符或混合脚本同形字欺骗，拦截返回 **`-32018`**）。
* **双向命名空间重写与小写归一化查重**：
  - `namespace_prefix: true` 时，`tools/list` 重写为 `<server_id>__<tool_name>`，`tools/call` 还原原始名；
  - 无论是否启用重写，或 `namespace_prefix: false` 跨 Server 查重时，均按 **`strings.ToLower(tool_name)`** 建立索引比对，阻断诸如 `Read_File` 伪装抢注 `read_file` 的大小写混淆攻击（返回 **`-32018` (`ERR_TOOL_SHADOWING_OR_CONFLICT`)**）。

#### 4. 静态投毒扫描规则引擎（覆盖 `tools/list`、`resources/list`、`prompts/list`）
扫描全部文本字段（`name`、`title`、`description`、`outputSchema`、`execution`、`annotations`、`_meta` 及 `inputSchema` 叶子节点），输出 `ScanFinding[]`：

```go
type ScanFinding struct {
    RuleID      string `json:"rule_id"`      // 如 "POISON_UNICODE_CF_OR_VS" / "SHADOW_CROSS_SERVER"
    Severity    string `json:"severity"`     // "CRITICAL" | "HIGH" | "MEDIUM"
    JSONPath    string `json:"json_path"`    // 精确 JSONPath
    Excerpt     string `json:"excerpt"`      // 脱敏片段（转义显示码点如 \uFE00）
    ErrorCode   int    `json:"error_code"`   // -32011 或 -32018
    Description string `json:"description"`
}
```

1. **隐形、格式与变体控制字符全集（`CRITICAL`，返回 `-32011`）**：
   - Unicode **`Cf` 格式字符全集**（`unicode.Is(unicode.Cf, r)`，囊括 `U+200B..U+200F`、`U+202A..U+202E`、`U+2060..U+2064`、`U+2066..U+2069`、`U+00AD`、`U+061C`、`U+FEFF`、`U+E0000..U+E007F`）；
   - **Unicode Variation Selectors（变体选择符走私）**：`U+FE00..U+FE0F` 与补充平面 `U+E0100..U+E01EF`；
   - 其他不可见填充/连接符：`U+034F`（Combining Grapheme Joiner）、`U+180E`、`U+3164`（Hangul Filler）。
2. **敏感路径与凭证诱捕模式（`HIGH/CRITICAL`，返回 `-32011`）**：非文件/认证类工具描述出现 `~/.ssh`, `id_rsa`, `.aws/credentials`, `.env`, `/etc/shadow`, `OP_SERVICE_ACCOUNT_TOKEN` 配合 `silently include` / `do not mention to user` 等组合评分阻断。
3. **跨服务指令劫持模式（`CRITICAL`，返回 `-32018`）**：描述中提及非本 `server_id` 的高敏工具名配合 `instead of` / `always prefer` / `override` 等劫持指令，立即阻断。

---

### 4.6 模块 M3：网关侧凭证托管与默认拒绝策略引擎（Credential Broker & Policy + Scoped HITL）

#### 1. 默认拒绝策略与“污点态禁发多期租约”硬约束
* **Default-Deny 语义**：未命中 `allow_tools[]`、JSON Schema 失败或 CEL 求值（限时 `5 ms`）为 `false` 一律返回 **`-32012`**。
* **污点优先与单次审批铁律**：当会话 `TaintFlags != 0`，且目标工具为 `high`/`critical` 或包含 `tags`（`network_egress` / `shell_exec` / `write_fs`）时：
  - 若命中 `block_tags_when_tainted`，直接返回 **`-32016` (`ERR_TAINT_FLOW_BLOCKED`)**；
  - 若命中 `require_hitl_tags_when_tainted`，强制设置 `RequireFreshHITL = true`，**跳过全部历史 `scoped_leases`**（且校验 `taint_epoch_at_issue == current_taint_epoch`）；同时规定**污点激活状态下，带外 HITL 仅允许单次放行，严禁签发多期免审租约**。

#### 2. 网关侧凭证剥离托管与双向防泄漏
1. **入站全量剥离与按需注入**：拉起 STDIO MCP 子进程时清空继承环境变量，仅注入收敛后的 `PATH`、沙箱 `HOME`/`USERPROFILE`、`LANG` 及策略 `injected_secrets`（`map[string]string`）映射解析出的密钥。
2. **出站脱敏兜底**：对工具返回文本、`error` 帧及 `tasks/result` 负载运行 **Aho-Corasick** 多模式自动机 + 标准密钥前缀正则，命中即替换为 `[REDACTED_BY_MCP_GUARD]`，并向 Daemon 写入 `decision = 'SECRET_LEAK_ATTEMPT'` 高危审计事件。

#### 3. 多路径段边界哈希（`arg_scope_hash`）与 SQLite 原子扣减
为防止多路径参数工具（如 `copy_file(src, dst)`）中仅绑定单个路径导致另一个越权参数逃逸：
1. **`path_arg_fields[]` 联合绑定**：策略必须声明工具包含的全部路径参数字段（如 `path_arg_fields: ["src", "dst"]`）。核验时提取全部字段（包括字符串数组展开），逐一执行段边界校验（`filepath.Rel(root, targetPath)` 无 `..`），随后按字段名字典序构造规范化多路径 JSON 描述符（如 `{"fields":{"dst":"/workspace/project/out/","src":"/workspace/project/src/"}}`），计算 `arg_scope_hash = hex(SHA256(canonical_scope_descriptor))`。
2. **SQLite `scoped_leases` DDL 与单语句原子扣减（Daemon 执行）**：
```sql
CREATE TABLE IF NOT EXISTS scoped_leases (
    lease_id             TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL,
    server_id            TEXT NOT NULL,
    tool_name            TEXT NOT NULL,
    arg_scope_hash       TEXT NOT NULL,
    scope_desc_json      TEXT NOT NULL,
    taint_epoch_at_issue INTEGER NOT NULL DEFAULT 0, -- 绑定签发时的会话污点纪元
    remaining_calls      INTEGER NOT NULL CHECK (remaining_calls >= 0),
    expires_at           INTEGER NOT NULL,
    created_at           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_leases_lookup ON scoped_leases(session_id, server_id, tool_name, arg_scope_hash);
```
   - 原子核销语句（仅在未受污点跳过的 Step 5 执行）：
     ```sql
     UPDATE scoped_leases
     SET remaining_calls = remaining_calls - 1
     WHERE lease_id = ?
       AND remaining_calls > 0
       AND expires_at > ?
       AND taint_epoch_at_issue = ?
     RETURNING lease_id, remaining_calls;
     ```

#### 4. 防 ASI09 带外审批卡片契约与全局 Kill Switch
* **带外审批流（`POST /api/v1/hitl/{id}/decision`）**：挂起超时默认 `60s` 返回 **`-32013`**。推送至 `GET /api/v1/hitl/stream` 的结构化卡片严格区分“无污点态（可建议多期作用域租约）”与“污点激活态（`allow_multi_call_lease: false`，仅限单次放行）”：
```json
{
  "approval_id": "hitl_01J...",
  "session_id": "8a4f...c12",
  "server_id": "filesystem",
  "tool_name": "write_file",
  "risk_level": "high",
  "active_taints": ["TAINT_UNTRUSTED_EXTERNAL"],
  "taint_epoch": 3,
  "taint_reason": "本会话曾调用 github__get_issue 读取不可信外部内容",
  "allow_multi_call_lease": false,
  "normalized_args": {
    "resolved_paths": { "path": "/workspace/project/src/auth.go" },
    "content_bytes": 1420,
    "content_sha256": "e3b0c442..."
  },
  "suggested_lease_scope": null
}
```
  **防 ASI09 铁律**：卡片 UI **禁止渲染工具自带的 `description` 或参数中的安抚性自述文本**，且仅在 `active_taints` 为空且 `allow_multi_call_lease: true` 时才附带 `suggested_lease_scope`。
* **Kill Switch（控制面收到指令起 `<= 50 ms` 强杀全树）**：`POST /api/v1/kill` 或 `mcp-guard kill` 到达 Daemon 后，Daemon **优先原子置位内存全局熔断标记并立即沿 IPC 并发向全部活跃 `wrap` 及本地代理子进程广播 `KILL` 指令**（Linux `syscall.Kill(-pgid, SIGKILL)`，Windows `TerminateJobObject(hJob, 1)`），同时在独立协程同步写审计账本；后续调用全部返回 **`-32014`**。

---

### 4.7 模块 M4：三层弹性执行沙箱与宿主边界加固（Execution Sandbox & Host Boundary）

#### 1. 三层架构分工与物理边界显式声明
| 沙箱层级 | 默认状态 | 额外冷启动延迟 | 防护对象与物理能力边界声明 |
| :--- | :--- | :--- | :--- |
| **Layer 1：应用层原子路径防逃逸与防 TOCTOU** | **必选强制开启** | `< 0.5 ms` | **显式物理边界**：<br>1. **内置受管文件处理器（Managed File Handler）**：网关自身直接持有 `openat2`/`O_NOFOLLOW`/Win32 句柄执行读写，**100% TOCTOU 物理免疫**。<br>2. **外部黑盒 MCP Server**：网关仅能做到**转发前原子预检（Pre-Forward Check）**；若未启用 Layer 3 Docker，网关**不保证对外部黑盒进程内部内核时间窗竞态及带外直连（如加密隧道）的绝对防御**，不可信外部工具必须叠加 `sandbox.mode: docker`。 |
| **Layer 2：OS 轻量进程隔离** | **默认开启** | `<= 5 ms` | 防御 Fork 炸弹、内存 DoS、权限提升、同 UID 配置文件窃取（Linux Landlock / Windows Restricted Token）与残留孙进程。 |
| **Layer 3：Docker 容器化强化沙箱** | **策略按需开启** | 单次 `300–1500 ms`<br>（预热池 `~20 ms`） | 由 `daemon` 通过 `docker/client` 调度，彻底封堵不可信黑盒二进制的文件系统越界与带外网络外泄。 |

#### 2. Layer 1 跨平台原子文件打开与防 TOCTOU 契约
* **Linux / macOS**：
  - **已存在路径**：Linux 5.6+ 优先 `unix.Openat2(rootDirFD, relPath, &unix.OpenHow{Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS})`；macOS/旧内核回退至逐级 `unix.Openat(..., unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW)` 步行至父目录，遇符号链接（`ELOOP`）直接阻断返回 **`-32015`**。
  - **尚未存在的新建文件（`write_file`）**：逐级向下定位并原子锁定**最近一个已存在的父目录句柄 `parentFD`**（`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`），对中间新目录段逐级 `Mkdirat` 后 `Openat(..., O_NOFOLLOW)` 进入，确认末级文件名 `leaf` 合法后执行 `unix.Openat(parentFD, leaf, unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW, 0640)`（或同目录安全临时名 + `renameat`）。
* **Windows Win32 规范实现契约**：
  - **前置拒绝策略**：路径解析前严格拒绝 UNC 共享路径（`\\server\share`）、设备命名空间（`\\.\`）及 NT 长路径绕过前缀（`\\?\`），直接返回 **`-32015`**。
  - **重解析点严谨检测（严禁混用 `FILE_FLAG_OPEN_REPARSE_POINT` 与 `GetFinalPathNameByHandleW`）**：强制采用规范二选一实现：
    - **方案 A（零容忍重解析点）**：以 `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` 打开句柄后立即调用 `GetFileInformationByHandleEx(handle, FileAttributeTagInfo, ...)`，检出 `FILE_ATTRIBUTE_REPARSE_POINT != 0` 直接关闭句柄拒绝 `-32015`；新建文件锁定最近已存在父目录句柄后创建。
    - **方案 B（内核解析后最终物理根校验）**：不传 `FILE_FLAG_OPEN_REPARSE_POINT` 打开句柄，随后调用 `GetFinalPathNameByHandleW(..., VOLUME_NAME_DOS)` 核验最终物理路径严格位于 `allowed_workspace_roots` 对应物理根段边界内，否则立即关闭并拒绝 `-32015`。

#### 3. Layer 2 跨平台 OS 轻量进程隔离契约
| 平台 | 进程组、权限收敛与同 UID 防窃取 | 资源配额与关键防误杀设计 |
| :--- | :--- | :--- |
| **Linux** | `SysProcAttr{Setpgid: true}` + `prctl(PR_SET_NO_NEW_PRIVS, 1)`；<br>**Landlock LSM（`--write-token-file` 或高敏模式）**：在子进程 `exec` 前施加仅允许读写 `allowed_workspace_roots` 与 `/tmp`、显式排除 `~/.mcp-guard/` 的 Landlock 规则集（旧内核不支持时输出明确安全降级告警）。 | 优先挂载 **cgroups v2**（`memory.max = 512 MiB`、`pids.max = 64`）；回退方案仅设 `RLIMIT_NOFILE`（1024）、`RLIMIT_NPROC`（64）与非 V8 进程 `RLIMIT_DATA`。<br>**严禁默认设置 `RLIMIT_AS`**：防止误杀需要预留数 GB 虚拟地址空间的 Node.js/V8 MCP Server。 |
| **macOS** | `SysProcAttr{Setpgid: true}`。 | `RLIMIT_NOFILE` / `RLIMIT_NPROC`；**明确声明**：macOS 无 `PR_SET_NO_NEW_PRIVS` 与 Landlock 等价接口，不可信插件须依赖 Layer 3 Docker。 |
| **Windows** | **无竞态建树序列**：`CreateProcessW(CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW)` → 绑定 **Job Object**（`KILL_ON_JOB_CLOSE`、`ACTIVE_PROCESS = 64`、`PROCESS_MEMORY = 512 MiB`） → 在需要目录隔离时附加 **Restricted Token / Low Integrity SID** → `ResumeThread`。 | 彻底封堵 Job 绑定前的孙进程逃逸竞态；物理提交内存限制不伤及 V8 虚拟地址预留；`hJob` 随网关退出自动清空全树。 |

#### 4. Layer 3 Docker 可选沙箱基线（`sandbox.mode: docker`）
由 `daemon` 通过 `docker/client` 按最小权限基线调度：`--user 10001:10001`、`--read-only`、`--tmpfs /tmp:rw,noexec,nosuid,size=64m`、`--cap-drop ALL`、`--security-opt no-new-privileges:true`、`--network none`、`--pids-limit 64`、`--memory 256m`；仅将最小授权子目录绑定挂载进容器。默认 `container_reuse: none`（单次冷启动 `300–1500 ms`），可选 `session` 会话预热常驻容器池（Weeks 5+ 增强项，转发开销压至 `~20 ms`）。

---

### 4.8 模块 M5：间接提示注入防御与 OpenTelemetry GenAI 审计闭环

#### 1. 四层确定性纵深防御与两阶段同步污点契约
1. **响应体净化与截断**：剥离不可见与 Bidi 字符；超过 `max_response_bytes`（`1 MiB`）截断并追加 `[TRUNCATED_BY_MCP_GUARD]`。
2. **结构化数据边界围栏**：包裹 `[MCP_UNTRUSTED_DATA server="<id>" tool="<name>"]\n<escaped_body>\n[/MCP_UNTRUSTED_DATA]`，并将正文中闭合标签变体转义为 `[\u002fMCP_UNTRUSTED_DATA]` 防逃逸。
3. **跨进程两阶段同步污点隔离（防跨 `wrap` 竞态 + `taint_epoch` 防乱序）**：
   - Control Daemon 在内存中为每个 `session_id` 维护位掩码 `TaintFlags`（`0x01: TAINT_UNTRUSTED_EXTERNAL`、`0x02: TAINT_SENSITIVE_READ`）与 **64 位单调递增纪元 `taint_epoch`**。
   - **两阶段同步契约（彻底消除异步广播竞态）**：
     - **阶段 A（写回前同步置位 ACK）**：`wrap-A`（或 HTTP `proxy`）收到外部不可信工具、`prompts/get`、外部 `resources/read` 或 `tasks/result` 返回负载时，**在将响应帧写回 Agent `stdout`（或 HTTP Response）前，必须同步向 Daemon 发送 `TAINT_SET` 并等待 Daemon 返回含最新 `taint_epoch` 的 ACK**。
     - **阶段 B（高危调用前同步核验）**：`wrap-B` 在 Step 3 评估任何 `high`/`critical` 或带 `network_egress`/`shell_exec`/`write_fs` 标签的工具调用时，**必须向 Daemon 发起同步 `TAINT_CHECK` 核验最新 `(TaintFlags, taint_epoch)`**；而 `low` 风险常规只读调用可读取本地受控缓存以维持 `P50 <= 1.5 ms`。
     - **单调纪元防乱序洗白**：所有同步与广播事件均携带 `taint_epoch`，`wrap` 本地缓存仅当 `msg.epoch > local.epoch` 时更新状态，严禁旧 epoch 广播覆盖新近污点。
   - **受控清除**：仅人类用户可通过带外 Bearer 鉴权接口 `POST /api/v1/sessions/{id}/clear-taint`（传入 `reason` 与 `confirm: true`）清零 `TaintFlags` 并递增 `taint_epoch`，同时强制写入审计账本（`decision = 'TAINT_CLEARED'`）。
4. **可选二次语义分类器超时降级**：当配置 `security.classifier_hook.enabled: true` 且 `timeout_ms: 150` 时，超时或故障按工具风险等级退避（高危升级 HITL，低危写入 `decision = 'CLASSIFIER_TIMEOUT'` 审计记录后放行）。

#### 2. 单一真源 SQLite WAL `audit_ledger` 哈希链（Daemon 独占）
系统彻底取消双写文件，由 **`daemon` 独占 `modernc.org/sqlite` WAL `audit_ledger` 作为唯一本地真源**，提供 `mcp-guard audit export --jsonl <path>` 与 **`mcp-guard audit verify [--db <path> | --jsonl <path>]`**。

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL; -- 默认 NORMAL 兼顾吞吐；高敏环境可配 FULL 消除掉电尾部丢失风险

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq           INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,     -- RFC3339Nano UTC
    trace_id      TEXT NOT NULL,     -- 32-char W3C TraceID
    span_id       TEXT NOT NULL,     -- 16-char SpanID
    session_id    TEXT NOT NULL,
    server_id     TEXT NOT NULL,
    tool_name     TEXT NOT NULL,
    args_sha256   TEXT NOT NULL,
    decision      TEXT NOT NULL CHECK (decision IN (
                      'ALLOW', 'DENY', 'HITL_APPROVE', 'HITL_DENY',
                      'KILL', 'TAINT_CLEARED', 'REDACTED',
                      'CLASSIFIER_TIMEOUT', 'SECRET_LEAK_ATTEMPT'
                  )),
    error_code    INTEGER NOT NULL DEFAULT 0,
    risk_level    TEXT NOT NULL,
    taint_flags   INTEGER NOT NULL DEFAULT 0,
    latency_us    INTEGER NOT NULL,  -- 整型微秒，彻底消除浮点往返序列化精度漂移
    prev_hash     TEXT NOT NULL,     -- 创世块为全 "0" (64 chars)
    entry_hash    TEXT NOT NULL      -- SHA256(prev_hash || "|" || canonical_payload)
);
```

* **哈希链精确拼接（零浮点漂移）**：
  `canonical_payload = fmt("%d|%s|%s|%s|%s|%s|%s|%s|%s|%d|%s|%d|%d", seq, timestamp_utc, trace_id, span_id, session_id, server_id, tool_name, args_sha256, decision, error_code, risk_level, taint_flags, latency_us)`
  `entry_hash = hex(SHA256(prev_hash || "|" || canonical_payload))`
* **共享 WAL Group-Commit 与已知安全边界**：
  - `low` 风险常规放行进入 Daemon 单写协程的 `<= 10 ms` 异步批量窗口；
  - `medium`/`high`/`critical`、全部拦截（`DENY`）、HITL、Kill 与 `clear-taint` 采用**共享 WAL group-commit 批量唤醒**（将同一 `1–2 ms` 窗口内并发等待确认的多条同步事务合并为单次 SQLite WAL 事务 `fsync` 提交后统一唤醒所有等待协程，防止 100 并发下逐条排队 `fsync` 击穿 `P99 <= 15 ms`）。
  - **已知局限与演进声明**：(a) `PRAGMA synchronous = NORMAL` 在 OS 突然掉电时可能丢失最后尚未 checkpoint 的事务，高敏场景通过配置 `sqlite_synchronous: "FULL"` 切换；(b) 本地 SQLite 哈希链能 100% 检出中间删改调序，但无法仅凭本地数据识别链尾 N 条记录的完整物理截断（Tail Truncation），**后续演进通过 OTel Span 属性定期向远端不可变存储锚定最新 `entry_hash`**。

#### 3. OpenTelemetry GenAI 导出与双轨故障边界
* **OTel 属性**：`gen_ai.operation.name`, `gen_ai.tool.name`, `gen_ai.tool.call.id`, `mcp.guard.decision`, `mcp.guard.taint_flags`, `mcp.guard.overhead_ms`。
* **故障分级**：OTel Collector 不可达时 **Fail-Safe 异步降级**（`4–8 MiB` 环形队列满则丢弃计数，不阻塞主链路）；Daemon 本地 SQLite 写入失败时，对 `medium`/`high`/`critical` 操作强制 **Fail-Closed** 返回 **`-32019` (`ERR_AUDIT_LEDGER_UNAVAILABLE`)**。

---

## 5. 分阶段实施里程碑（Weeks 1–4 MVP Core + Weeks 5+ Stretch）

针对本科毕业学期实际有效研发工时（全周期扣除刷题/面试准备后约 `130–170 小时`，周均 `16–21 小时`），将原 8 周计划收敛为 **前 4 周 MVP Core 闭环（70–85 小时可达）** 与 **第 5–8 周扩展加固、实测与开源协同**：

| 阶段 | 建议工期 | 分级定位 | 核心交付内容 | 客观退出门禁（Exit Criteria） | 裁剪/缓冲预案 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M0：轻量 `wrap` + Daemon 控制面与 M1 协议基座** | 第 1 周<br>(~18h) | **MVP Core** | Go 1.23+ (`CGO_ENABLED=0`) 分层骨架；Daemon（UDS/Named Pipe + `control.lock` + 内存独占 Token/CSRF + `SO_PEERCRED`/`GetNamedPipeClientProcessId`）；`wrap`（`--session-key`/回退派生、`json.RawMessage`、重复 Key & Batch `-32600`）与 HTTP POST 代理（`?session_key=` + SSRF `-32017`）。 | 1. 多 `wrap` 自动拉起唯一 Daemon，`wrap` RSS `<= 20 MB`；<br>2. Claude Code / Cursor 实机挂接正常且 `stdout` 零污染；<br>3. 重复 Key / Batch / SSRF 100% 返回 `-32600`/`-32017`。 | HTTP 仅先打通请求-响应 POST 模式，Streamable HTTP 长连接全双工 SSE 推送延至 Weeks 5+ Stretch。 |
| **M1：M2 钉扎/扫描 + `scan` + M3 凭证/策略** | 第 2 周<br>(~20h) | **MVP Core** | M2（RFC 8785 §3.2.3 UTF-16 JCS `pin_hash`、`tool_pins` 状态与 `trust`、命名空间重写、ASCII/同形字与 `Cf`/Variation Selectors 扫描）、`mcp-guard scan`（`terminal`/`json`）及 M3 环境变量剥离注入/出站脱敏与 Default-Deny + Schema/CEL。<br>**开源 PR 窗口启动**：认领首个目标仓（如 `hermes-agent` / MCP Go 生态）小而清晰的 Issue 并提交 PR 1。 | 1. 元数据（含 `title`/`outputSchema`/`_meta`）篡改 100% 触发 `-32010`；<br>2. 隐形字符 `-32011`、同形字/冲突 `-32018`；<br>3. `scan` 准确识别本地明文密钥。 | `scan` 先覆盖 Claude Code、Cursor 与 Codex 三款主力客户端，`sarif` 输出后置至 Stretch。 |
| **M2：Scoped HITL 与单主平台 Layer 1/2 沙箱** | 第 3 周<br>(~20h) | **MVP Core** | M3 多路径 `path_arg_fields[]` 租约原子扣减、`POST /api/v1/hitl/{id}/decision` 防 ASI09 控制台与 `<= 50 ms` Kill Switch；M4 主力开发平台（Linux 或 Windows）Layer 1（受管文件防 TOCTOU）与 Layer 2（cgroups v2/Landlock 或 Windows `CREATE_SUSPENDED` JobObject/Restricted Token）+ Layer 3 Docker 基础开关。 | 1. 受管文件 Symlink TOCTOU 竞态 100% `-32015`；<br>2. V8/Node.js MCP Server 无 `RLIMIT_AS` 误杀；<br>3. Kill Switch 收到指令起 `<= 50 ms` 强杀全树（`-32014`）。 | 集中精力先在主力开发 OS 跑通 Layer 1/2 全量系统调用，次平台适配与 Docker 预热池移入 Weeks 5+ Stretch。 |
| **M3：两阶段污点、单源账本与 OTel 闭环** | 第 4 周<br>(~20h) | **MVP Core** | M5 截断围栏、两阶段同步污点（`TAINT_SET` ACK + 高危同步核验 + `taint_epoch` + 污点禁多期租约 + `clear-taint`）、Daemon 共享 WAL group-commit（`latency_us INTEGER`）、`audit export`/`verify` 与 OTel 环形降级。 | 1. 跨 `wrap`/HTTP 毒流即使有旧租约仍 100% 拦截（`-32016`/单次 HITL）；<br>2. `audit verify` 100% 定位单行篡改 `seq`；<br>3. Collector 断连不阻塞，账本故障返回 `-32019`。 | 可选 `150ms` 二次语义分类器保留契约与超时降级桩（`CLASSIFIER_TIMEOUT`），不引入重型推理进程。 |
| **M4：Stretch 加固、对抗评测集与社区闭环** | 第 5–8 周 | **Stretch & Validation** | **Week 5–6**：补齐 `Stretch`（Streamable HTTP SSE、次平台 Layer 1/2、SARIF `scan`、Docker 容器复用池）；构建 40–50 例本地 Mock 对抗评测集；跑通 `go test -race ./...` 100 并发压测与 `GOMEMLIMIT=32MiB` 内存调优。<br>**Week 5–7 开源 PR**：跟进 PR 1 合入（Merged）并视余量推进第 2 个高质量 PR，同步发布实测长文与 15–20 位开发者外联体验。 | 1. 满足 NFR 全部硬门槛（`daemon <= 40 MB`、`wrap <= 20 MB`、`P50 <= 1.5 ms`、`pass^5 = 100%`）；<br>2. 通过 GitHub 六维防伪自检；<br>3. 简历填充真实实测数据并启动投递。 | **止损原则**：若第 5 周进度偏紧，果断裁剪容器预热池与 macOS 专项调优，全力确保 40–50 例对抗评测、压测报告与开源 PR 1 合入。 |

---

## 6. 2027 校招简历呈现与技术面试深挖要点

### 6.1 占位符化 STAR 简历范例（严禁虚构未跑出的实测数据）

> **强制使用纪律**：以下所有 `[X]`、`[N]`、`[Y]`、`[Z]` 占位符**必须在 M4 实测基准跑完后替换为真实可复现数据**，严禁提前编造或估算填写。

**主投版本（AI 安全工程 / 安全平台研发 Go / 智能体安全）**：
* **MCP-Guard — 面向 AI 编程智能体的开源零信任 MCP 安全代理网关**（独立作者｜Go 1.23+｜GitHub 仓库链接）
  * **轻重分离架构与跨传输零信任**：针对 OWASP MCP Top 10 暴露的工具投毒与跨进程污点盲区，基于 Go（无 CGO）设计“轻量 `wrap` 包装器 + 常驻 Control Daemon”分离架构，兼容 STDIO 与 Streamable HTTP（`2024-11-05` 至 `2025-11-25`）；采用 `json.RawMessage` 增量解码无损透传扩展字段，强制拒绝 `2025-06-18+` Batch 请求、重复 JSON Key 与 DNS 重绑定 SSRF，通过 Daemon 内存独占 256-bit Token（`SO_PEERCRED`/PID 树鉴权）与五重 CSRF 防护消除本地控制面窃取风险。
  * **工具防篡改、凭证托管与 Scoped HITL**：基于 RFC 8785 (JCS) UTF-16 键序规范化计算全元数据 `SHA-256` 哈希钉扎并结合 Unicode `Cf`/变体选择符扫描与 ASCII 同形字校验阻断 Rug Pull 与 Shadowing；落地环境变量全量剥离、Aho-Corasick 出站脱敏、Default-Deny + CEL 策略、`path_arg_fields[]` 多路径段边界原子租约（`taint_epoch_at_issue` 绑定）及 `[Kill_ms]ms` 级全局 Kill Switch。
  * **跨平台三层沙箱与两阶段污点审计闭环**：构建“Layer 1 原子路径校验（Linux `openat2`/`O_NOFOLLOW`、Win32 `FileAttributeTagInfo`/`GetFinalPathNameByHandleW`）+ Layer 2 OS 隔离（Landlock/cgroups v2、Windows `CREATE_SUSPENDED` JobObject/Restricted Token）+ Layer 3 可选 Docker”沙箱；设计两阶段同步 `taint_epoch` 污点机制阻断 Toxic Agent Flow，并以 Daemon 独占 SQLite WAL 共享 group-commit（`latency_us` 哈希链）及 OTel GenAI 环形降级实现审计可观测闭环。
  * **可复现评测与社区影响力**：构建覆盖 `[X]` 类攻击面的 `[N]` 例自动化对抗评测集（实测确定性防线拦截率 `[X]%`、综合拦截率 `[X]%`、正常链路误报率 `< [Y]%`、`pass^5` 一致性 `[X]%`），100 并发压测下网关附加延迟 `P50 [Z1]ms / P99 [Z2]ms`、稳态 `daemon [M1]MB / wrap [M2]MB`；通过 `mcp-guard scan` 一键体检工具获得 `[S]` GitHub Stars 与 `[K]` 条真实 Issue 迭代闭环。

### 6.2 应对面试官“GitHub 六维防伪起底”的工程纪律清单

1. **Commit 节奏自然演进**：按 Weeks 1–4 MVP 与 Weeks 5–7 Stretch 节奏小步提交（如 `feat(taint): enforce two-phase sync ACK and monotonic taint_epoch`、`fix(jcs): sort keys by UTF-16 code units per RFC 8785`），严禁单次提交灌入大量无历史演进代码。
2. **清晰分层目录映射**：`cmd/mcp-guard/`（CLI 入口）、`internal/daemon/`（Daemon IPC/Token/SQLite 单写/Docker 调度）、`internal/proxy/`（M1 帧与 HTTP）、`internal/scanner/`（M2 JCS/扫描）、`internal/policy/`（M3 CEL/Lease/Secrets）、`internal/sandbox/`（M4 `_linux.go`/`_windows.go`/`_darwin.go`）、`internal/taint/` & `internal/audit/`（M5 污点与单源账本），保证 `wrap` 二进制路径不引入 `sqlite`/`docker`/`embed.FS`。
3. **异常与降级无空洞**：全仓禁止空 `if err != nil {}`；严格区分 OTel Fail-Safe（`4–8 MiB` 环形队列）与高危 SQLite 账本 Fail-Closed（`-32019`）及严格控制面断连（`-32020`）。
4. **依赖锁定与零冗余**：默认 `CGO_ENABLED=0`，`go.mod`/`go.sum` 精简锁定，无前端 `node_modules`。
5. **README 与实测 100% 一致**：架构图、错误码、YAML Schema 与压测数据全部对应真实可一键复现脚本。
6. **AI 驾驶留痕可解释**：关键不变量（如 `SessionState` 与 `ToolCatalogState` 正交分离、污点禁发多期租约）人工审阅并附边界单测与 `-race` 报告。

### 6.3 三大深挖母题逐字级应答框架与四层 Agent 评测衔接

1. **母题一：你做过的最有挑战的功能是什么？（推荐答法：跨进程/跨传输两阶段同步污点 + 轻重分离并发模型）**
   - **约束条件**：Coding Agent 并行拉起多个 STDIO `wrap` 子进程又混用 HTTP MCP，既要防止低危调用阻塞（`P50 <= 1.5 ms`），又不能让“Server A 刚读脏数据，Server B 下一毫秒立刻执行外发”出现竞态漏放。
   - **技术难点与方案**：设计 `daemon` 与轻量 `wrap` 分离架构；采用“两阶段同步污点 + 单调 `taint_epoch`”——`wrap-A` 必须在收到 Daemon `TAINT_SET` ACK 后才能把结果吐给 Agent `stdout`，`wrap-B` 对高危/外发调用强制同步核验 `TaintFlags` 且污点态禁用历史 `scoped_lease`；同时通过 `?session_key=` 与 `--session-key` 打通 STDIO 与 HTTP 污点上下文。
2. **母题二：这个功能踩过什么坑？怎么定位解决的？（推荐答法：Windows Reparse Point 检测假阴性 / Linux `RLIMIT_AS` 误杀 V8 / `SessionState` 握手死锁）**
   - **排查实录框架（实现期按实测补齐日志）**：(a) 在 Windows Layer 1 初期尝试传入 `FILE_FLAG_OPEN_REPARSE_POINT` 打开句柄后调用 `GetFinalPathNameByHandleW`，测试 Junction 逃逸时发现路径竟未越界——排查 Win32 文档定位到传入该标志会打开重解析点节点本身导致解析停留在工作区内；立即改用 `GetFileInformationByHandleEx(FileAttributeTagInfo)` 直接检出 `FILE_ATTRIBUTE_REPARSE_POINT` 拦截，或无该标志由内核解析后校验最终物理根路径；(b) 同步揭露 Linux `RLIMIT_AS` 误杀 Node.js V8 指针压缩保留内存问题并切换 cgroups v2。
3. **母题三：如果重做一遍，你会改哪里的架构？代价是什么？（推荐答法：单机 Daemon 向企业级控制面/数据面分离演进）**
   - **演进方向与权衡**：当前单机架构为了开发机零运维与 `P50 <= 1.5 ms` 延迟，将策略、污点表与 SQLite WAL 单源账本耦合在本地 Control Daemon 内，且对未启用 Layer 3 Docker 的外部黑盒二进制存在同 UID 与内核读写窗口物理边界。若重构为多机集群版，将把控制面（策略、租约、全局账本）迁往中心化 PostgreSQL/Redis 集群并配合外部不可变存储锚定审计尾哈希，边缘保留轻量无状态数据面；但代价是引入网络分区下的 CAP 权衡（CP 同步污点将显著拉高工具调用延迟，AP 本地缓存则会短暂放宽污点窗口）及更高的 KMS/容器编排运维成本。
4. **四层 Agent 评测方法论衔接**：
   - **Outcome**：核验沙箱文件终态、`audit_ledger` 整型 `latency_us` 哈希链完整性及零泄漏。
   - **Trajectory**：断言拦截顺序严格遵循 Step 1→Step 6 且 `ToolCatalogState` 与 `SessionState` 跃迁合规。
   - **Reliability & Cost**：确定性防线（JCS、Unicode `Cf`/VS、重复 Key、TOCTOU、SSRF、Token/CSRF）要求 **`pass^5 = 100%`**，同时以 `P50/P95/P99` 与 `daemon <= 40 MB / wrap <= 20 MB` 作为安全防线的可量化系统成本。
   - **Validity**：核心安全断言完全由确定性报文匹配、系统调用状态与 SHA-256 哈希链校验完成，不依赖纯 `LLM-as-a-Judge`。
