# ADR-007: 显式同任务短期授权与只观测标准会话探测严格分离

## Status
Accepted

## Date
2026-12-25

## Context
在连续执行同一只读外部查询或同范围 `project_test` 复测时，逐次弹窗审批会打断工作流；但常规 MCP 宿主（如 Gemini 网页版）实测不保证按聊天对话创建独占且结束即销毁的传输会话，且不会发送自定义任务头。若盲目依据标准 `Mcp-Session-Id`、模型自报 `reason`/`task_id` 或远端单方面 `readOnlyHint` 自动扩权，会导致跨对话串权与审批绕过。

## Decision
严格分离两个机制（`worker/relay-task-grant.mjs`、`worker/relay-metrics.mjs`、`worker/index.mjs`）：
1. **Opt-in 同任务短期授权（仅限 `X-MCP-Task: new`）**：
   - 宿主必须在已通过设备鉴权的 `initialize` 上显式携带 `X-MCP-Task: new` 才签发可授权的 `Mcp-Session-Id`（`grantEligible: true`）；上限每设备 **64 个**会话、**30 分钟** TTL，支持 `DELETE` 结束。
   - **默认关闭**：外部只读通道仅限本机 `servers.json` 显式列出 `taskGrantTools` 且满足 `external`、`http`/`sse`、`approvalPolicy: "auto"`、非强制审批、非 `noBatch`、非 `redactArgs`、`readOnlyHint === true`（`project_test` 另走独立窄规则）。
   - **1+3 短期配额**：管理员必须勾选复选框并点击独立「批准并临时授权」按钮才建立（每设备最多 **1 个**生效授权，上限 **5 分钟**不续期，最多再免批重复 **3 次**）。外部只读授权校验 `name`/`serverId`/原名/随机 `key`/递增 `seq` 及完整 `JSON.stringify(args)`（含 `reason` 与键顺序）逐字一致。
   - **DO Hibernation 兼容**：仅无秘密的会话哈希、时间戳与观察计数写入 `kv.tg_state_v1`；`liveKeys`、`pending` 与 `active` 仅在 `env.SESSION_SECRET` 存在时经 HKDF-SHA256 + AES-256-GCM（AAD 绑定 `deviceId` 与当前 WS `connId`）加密暂存。无密钥、损坏、轮换、断连/重连（`connId` 变更）、紧急停止或改密立即 fail-closed 清零。到期清理由 `alarm()` 接管。
2. **只观测标准会话探测（`stdSessionProbe`，默认关闭）**：
   - 开启后在未带 `X-MCP-Task: new` 的标准 `initialize` 上签发**只观测**会话（`grantEligible: false`，独立上限 **32 个**，不挤占 `X-MCP-Task: new` 的 64 个配额），仅用于统计 `sessionDiscovery`（`issued` / `header` / `validated` / `firstUse`）。
   - **结构性隔离**：只观测会话禁止创建、保活、展示、水合或复用任何任务授权；关闭探测或触发紧急停止锁即清除，且紧急停止期间禁止开启。

## Alternatives Considered

### 依据模型参数（如 `task_id` / `reason`）或普通共享 `Mcp-Session-Id` 授权
- 优点：无需宿主发送 `X-MCP-Task: new`，对旧客户端零改动。
- 缺点：模型参数不可信，共享连接会把多个无关对话混入同一授权窗口，造成跨对话静默扩权。
- 拒绝理由：与最小权限和零默认扩权原则直接冲突。

### 在 `stdSessionProbe` 与 `X-MCP-Task: new` 间共用同一会话池及 `grantEligible` 默认值
- 优点：代码少几个分支。
- 缺点：探测流量可能挤占显式任务会话配额，且未来改动容易误将只观测会话放行至授权路径。
- 拒绝理由：显式标记 `grantEligible: false` 并隔离配额（32 vs 64），结构上杜绝误扩权。

### 跨 DO 休眠直接丢弃任务授权状态（纯内存）
- 优点：不用处理加密。
- 缺点：5 分钟窗口内若发生 DO 休眠，有效授权会随机消失，导致调试体验不稳定且指标失真。
- 拒绝理由：采用 `SESSION_SECRET` + `connId` AAD 加密暂存，兼顾休眠持久性与重连零复活。

## Consequences
- 在未确认宿主支持独占 `X-MCP-Task: new` 会话前，线上常规 Gemini 客户端继续按单次人工审批执行，无任何隐式扩权。
- 授权撤销无法逆转已发出的外部副作用；只读切换、紧急停止、策略收紧或客户端重启均会立即终止授权并回退原策略。
- 当前仅在本地合成环境验证 `1+3`、撤销、隔离与断线清理；不建议对真实第三方写入或不可信 HTTP 服务开启 `taskGrantTools`。
