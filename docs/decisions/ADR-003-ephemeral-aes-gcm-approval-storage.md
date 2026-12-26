# ADR-003: 审批载荷短期 AES-256-GCM 加密暂存与业务审计分离

## Status
Accepted

## Date
2026-12-25

## Context
审批队列涵盖 5 类操作（`command`、`edit_verify`、`delete_file`、`batch_tools`、`external_tool`），其原始可执行载荷可能包含敏感表单值（如 `ego__fill`）、源码补丁或带参数外部请求，不应长期明文落盘到 SQLite 业务表；同时 Cloudflare Durable Objects 随时可能发生 WebSocket Hibernation，纯内存 `Map` 会在休眠唤醒后丢失待审批载荷，导致用户在控制台看到卡片却因“载荷已失”无法批准。另外，超大工具输出写入 SQLite 前若直接截断，可能漏掉中间错误行或留下可用作缓存跳读的 `read_tag`。

## Decision
1. **双层存储分离**：
   - **业务审计表 `approvals`**（`worker/relay-audit.mjs`）：仅持久化元数据、展示摘要（脱敏截断）、状态、时间戳、不可变绑定摘要及终态 `result_json`。插入新行时裁剪保留最近 **200 条**已终态记录（UI 返回 30 条）；`result_json` 单条上限 **256 KiB**（`262,144` UTF-8 字节）。
   - **短期加密表 `ephemeral_approvals`**（`worker/relay-do.mjs`、`worker/relay-approval.mjs`）：存放全部 5 类审批的原始可执行载荷与私有审阅快照，配额为 **TTL 10 分钟（`APPROVAL_TTL_MS`）**、**最多 32 条**、**总计 ≤ 2 MiB**、**单条 ≤ 512 KiB**（UTF-8 字节）。
2. **HKDF-SHA256 + AES-256-GCM + AAD 绑定**：`worker/crypto.mjs` 的 `sealDoPayload` / `openDoPayload` 从 `env.SESSION_SECRET` 经 HKDF-SHA256（盐 `"gmh-do-ephemeral-v1"`，目的 `"gmh-ephemeral-approval-v1"`）派生密钥（密钥不落盘），每条使用随机 96-bit IV，AAD 绑定 `eph:<deviceId>:<approvalId>:<connId>:<expiresAt>`。缺失或轮换 `SESSION_SECRET` 时 fail-closed 仅留内存或删除密文行。
3. **即时销毁与 `alarm()` 清理**：批准消费、拒绝、过期（内存定时器 + DO `alarm()`）、断连/重连（`connId` 变更）、紧急停止、设备删除或清空时立即删除对应密文行。
4. **有损压缩保留与 `read_tag` 剥离**：`worker/relay-retention.mjs` 在执行 256 KiB（SQLite）或批量文本上限（`batch_tools` / `read_files_batch` `240,000` UTF-16、`search_batch` `180,000` UTF-16）裁剪时，先对完全重复纯文本块无损去重，再执行 `stripReadTagsOnTruncation` 剥离全部 `read_tag` / `read_token`（替换为 `[read_tag omitted]`），然后保留头尾及有界扫描内抽样的中间错误片段与省略字节提示。

## Alternatives Considered

### 将原始载荷明文写入 `approvals.args_json`
- 优点：实现简单，跨休眠天然可用。
- 缺点：敏感参数（表单密码、`target`/`replacement` 源码等）长期滞留在 SQLite 历史行中，且与 `ego` / `project_task` 的隐私边界冲突。
- 拒绝理由：违背最小留存原则。

### 仅使用内存 `EphemeralApprovalStore`（不落加密表）
- 优点：永不写盘。
- 缺点：DO Hibernation 会清空实例内存，10 分钟待审批窗口内几乎必然因唤醒丢载荷而报 `409`。
- 拒绝理由：可用性无法满足真实审批等待场景。

### 在截断结果时保留原 `read_tag`
- 优点：少一次正则替换。
- 缺点：模型可能拿截断残缺正文附带的 `read_tag` 在后续调用触发 `[UNCHANGED]`，误以为已读完整文件。
- 拒绝理由：在 `relay-retention.mjs` 统一剥离可从源头消除该一致性漏洞。

## Consequences
- `SESSION_SECRET` 必须为高熵 ≥ 32 字符随机值；轮换 `SESSION_SECRET` 会令在途未决加密审批失效（安全 fail-closed），需重新发起。
- `approvals.result_json` 仍按最近 200 条保留而非按时间自动删除；高敏结果仍依赖输出脱敏与 `commands` 独立字符上限（`stdout` 16,000 / `stderr` 8,000）。
- 有损压缩不保证保留所有错误行（受扫描窗口与候选数上限限制），但能明确标注省略字节数并防止截断体污染条件读标签。
