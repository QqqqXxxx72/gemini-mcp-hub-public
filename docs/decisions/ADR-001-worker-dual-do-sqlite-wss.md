# ADR-001: Cloudflare Worker + 双 Durable Objects (SQLite) + WSS 反向隧道

## Status
Accepted

## Date
2026-12-25

## Context
Gemini 网页版与桌面端要求通过固定公网 HTTPS 地址访问 MCP 端点，同时本地工作站通常位于 NAT/家庭宽带之后、无公网 IP。网关需要承载 OAuth 2.1 + PKCE、设备注册与速率限制、Web 控制台实时审批/DIFF 推送、以及按设备强隔离的状态存储，且尽量控制在 Cloudflare Free 套餐与低运维成本内。

## Decision
采用单 Cloudflare Worker（`worker/index.mjs`）配合两个 SQLite-backed Durable Objects 与反向 WSS 隧道：
- **`RegistryHub`（全局单例 `idFromName("global")`）**：管理 `devices`、PBKDF2 管理员口令、`rate_limits` 及 OAuth 2.1（DCR / PKCE / refresh_token / 2 分钟一次性配对码）状态（`worker/registry-do.mjs`）。
- **`RelayHub`（按设备 `idFromName(deviceId)` 隔离）**：承载策略、工作区、审批队列、命令/DIFF/后台任务审计、加密易失态及 `/ws/client` 与 `/ws/ui` WebSocket（`worker/relay-do.mjs`，核心逻辑按职责拆至 `relay-approvals-exec.mjs`、`relay-external.mjs`、`relay-jobs.mjs`、`relay-ws-protocol.mjs`）。
- **DO WebSocket Hibernation 兼容**：使用 `ctx.setWebSocketAutoResponse("ping", "pong")`、连接附件（`deserializeAttachment`）保存 `connId`/`caps`，所有需跨休眠保留的业务状态写入 SQLite，敏感短期状态经 `SESSION_SECRET` 加密暂存（见 ADR-003、ADR-007）。
- **`wrangler.jsonc` 迁移配置**：使用 `migrations` 的 `new_sqlite_classes: ["RegistryHub", "RelayHub"]` 启用 DO SQLite 存储（`tag: "v1"`）。

## Alternatives Considered

### 自建 VPS / Docker + FRP/Cloudflare Tunnel
- 优点：无 Workers 执行模型、包体积与 Hibernation 约束。
- 缺点：需长期维护服务器、TLS、进程守护、备份与公网暴露面。
- 拒绝理由：与零服务器运维、固定 HTTPS 边缘入口的目标不符。

### Worker + D1 / KV 替代 DO SQLite
- 优点：无单对象内存生命周期概念。
- 缺点：缺乏与长连接 WebSocket 强一致绑定的单设备串行状态机；KV 最终一致性不适合审批消费、停止锁与配对码等原子操作；多设备高频率状态推送难以协同。
- 拒绝理由：审批、任务撤销与 WS 隧道需要单设备强一致协调点。

### 单一全局 Durable Object
- 优点：跨表查询简单。
- 缺点：所有设备的 WS、审批、审计与速率限制耦合在单点，单设备负载或故障会影响全部设备，也不符合按设备清理/销毁语义。
- 拒绝理由：拆分为全局 `RegistryHub` + 按设备 `RelayHub` 更利于故障隔离与删除彻底性。

## Consequences
- **迁移不可逆**：`wrangler.jsonc` 中 `new_sqlite_classes` 一旦部署到生产环境不可回退为旧 KV-backed DO 类，变更类结构须新增迁移标签而非篡改 `v1`。
- **包体积与休眠约束**：必须通过 `scripts/check-worker-bundle.mjs` 严控 Worker 产物体积（当前 `303,108 B ≈ 296.0 KiB`，处于 `warn` 档），且不能假设 DO 内存常驻。
- **跨设备边界清晰**：设备删除仅需清理 `RegistryHub` 记录并在对应 `RelayHub` 调用 `markDeletedAndKick()` / `purgeAll()`。
- **本地开发需同步升级**：Worker 先部署、客户端后重启，新增能力通过 WS `hello` 能力位协商。
