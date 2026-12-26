# ADR-004: 5 MiB CAS 快照、事务性文件编辑与统一 `[edit_status]` 契约

## Status
Accepted

## Date
2026-12-25

## Context
多文件编辑（`edit_files_batch`）、带内联 `verify` 命令的编辑以及并发工具调用容易引发三类问题：
1. 跨文件部分写入或进程崩溃导致工作区处于半改态；
2. 重复大文件快照膨胀磁盘或并发写相互覆盖；
3. 模型在收到“验证失败”“回滚失败”或“审批等待/任务后台化”时分不清磁盘现状，容易盲目重复提交同一补丁造成二次损坏。

## Decision
1. **5 MiB CAS 检查点存储**（`client/checkpoints.mjs` + 复用的 `client/diff-util.mjs`）：
   - 按 SHA-256 去重存入 `blobs/<sha256>[.gz]`（≥ 4 KiB 启用 gzip），以追加式 `index.jsonl` + 内存缓存管理（每 100 次追加原子 compact）。
   - 单文件上限 **5 MiB**（`MAX_CHECKPOINT_BYTES`），保留最多 **100 条**快照 / 总 blob **50 MiB**；活跃事务引用的快照受 `pinCheckpoints` 与预留预算保护，避免被并发淘汰。
   - Myers 紧凑 diff 构建抽离至 `client/diff-util.mjs`，供 `checkpoints.mjs` 与 `file-tx.mjs` 共用，避免重复实现。
2. **规范路径锁与提交日志**（`client/path-locks.mjs`、`client/file-tx.mjs`）：
   - `canonicalLockKey` 解析真实规范路径（Windows 剥离 `\\?\` 扩展前缀并转小写）后按字典序加锁，消除死锁与大小写/别名竞态。
   - 写盘采用同目录临时文件 staging + 原子替换，落盘前核验 CAS（`expected_sha256`）与实时目标身份（`verifyLiveTargetMatchesExpected`），写入 `transactions/*.json` 事务日志，启动时通过 `recoverPendingTransactions` 执行崩溃恢复。
3. **S14 统一 `[edit_status]` 与 `awaiting_fetch` 契约**：
   - `client/file-tx.mjs` 对每次编辑明确输出 `[edit_status]` 状态行，绑定确定性 `EDIT_OUTCOME_RETRY_MAP`：仅 `preflight_conflict`、`verify_failed_rolled_back`、`commit_failed_rolled_back` 允许安全重试（`retryAllowed: true`）；`committed`、`committed_verified`、`verify_failed_kept`、`rollback_failed`、`state_unknown` 一律禁止自动重试。
   - 网关层（`worker/relay-approvals-exec.mjs`、`worker/relay-jobs.mjs`）在审批待批/执行中及任务转后台（`JOB_RUNNING`）响应中统一返回 `outcome: "awaiting_fetch"` 与 `do_not_resubmit: true`，明确指示模型拉取原 ID 而非重复提交。

## Alternatives Considered

### 按时间戳保存完整文件副本（无去重）
- 优点：结构最简单。
- 缺点：高频小编辑迅速耗尽磁盘，且难以原子保护进行中事务引用的旧副本。
- 拒绝理由：CAS + pin + JSONL 追加在复杂度可控前提下显著降低 IO 与空间占用。

### 失败时仅返回自由文本错误消息
- 优点：少维护一套字段契约。
- 缺点：模型难以准确区分“未写入”“已回滚”和“磁盘状态未知”，重复调用极易覆盖或破坏文件。
- 拒绝理由：引入结构化 `[edit_status]` 与 `awaiting_fetch` / `do_not_resubmit: true` 把状态语义显式化。

### 跨文件编辑直接逐个覆写（无暂存与日志）
- 优点：代码短。
- 缺点：第 N 个文件冲突或崩溃会留下不可逆的半改状态。
- 拒绝理由：多文件重构必须具备全量预检、pin 保护与崩溃恢复能力。

## Consequences
- 大于 5 MiB 的文件会被拒绝生成快照或覆盖，需由专用脚本处理。
- `checkpoints` 的 `restore` 与 `restore_batch` 共用规范锁与恢复校验；`ReadOnly` 模式同样阻断恢复写入。
- 事务日志为文件级最佳实践，不承诺跨断电文件系统硬件级 ACID 或对第三方并发修改的内核级互斥。
