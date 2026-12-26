# ADR-005: 分层工具清单、作用域条件读取与 RTK 默认输出压缩

## Status
Accepted

## Date
2026-12-25

## Context
MCP 宿主每轮请求都会携带 `tools/list` 清单以及历史工具输出。全量暴露 19 个内置工具及冗长描述会持续消耗模型上下文预算（15,344 B），而重复读取未变更文件与未经压缩的构建/测试输出（含大量 ANSI 转义与重复通过行）会进一步挤占上下文窗口并抬高往返成本。

## Decision
1. **三档分层内置工具清单**（`shared/protocol.mjs`，由 `test/maintenance.test.mjs` 强制门禁）：
   - `default`（默认推荐）：**14 个**工具，合并搜索/列目录为 `search_batch`、编辑统一为 `edit_files_batch`，保留 `git_diff` / `code_outline` / `code_diagnostics`，总序列化体积 **≤ 10 KiB**（当前 `10,069 B`）。
   - `compact`：**12 个**工具（进一步隐藏 `git_diff` / `code_outline` / `code_diagnostics`，保留 `edit_file` 等核心读写），必须比 `compat` 小 **> 30%**（当前 `9,850 B`）。
   - `compat`：**19 个**工具（含全部旧名称 `grep_search`、`find_files`、`project_tree`、`list_dir`、`edit_file`，当前 `15,344 B`）。隐藏的旧名仍可直接调用且权限不变；外部工具另支持 Catalog 模式（`hub_search` / `hub_call`）。
   - 可通过 `POST /api/admin/devices/:id/schema-mode`、请求头 `X-MCP-Schema-Mode` 或 URL 参数 `?schemaMode=` 切换。
2. **S13 作用域条件读取**（`client/tools.mjs`、`worker/relay-retention.mjs`）：
   - `read_file` / `read_files_batch` 在完整未截断读取时签发带作用域 `read_tag`（`full:<16hex>` 或 `L<start>-<end>:<16hex>`）。
   - 后续传入 `if_sha256` 仅当**作用域精确匹配**且文件 SHA-256 前缀一致时返回 `[UNCHANGED] read_tag:... bytes:...`；行切片截断（`200,000` 字符）、字节截断、并发短读或 `read_files_batch` 整体截断（`240,000` 字符）时**绝不签发** `read_tag`（批量截断整批剥离）。
   - Worker 在 `worker/relay-retention.mjs` 做任何有损裁剪前统一调用 `stripReadTagsOnTruncation`。
3. **RTK 风格默认终端压缩**（`client/command-compact.mjs`）：
   - `run_command` 与 `edit verify` 默认 `compact: true`，在零外部二进制前提下剥离 ANSI/OSC 与回车进度帧，按只读命令族分类折叠重复通过输出（短文本跳过），保留末尾提示 `... [compacted; rerun with compact=false for full output]`。需要原始完整输出时显式传 `compact: false`。

## Alternatives Considered

### 默认全量暴露全部 19 个工具
- 优点：无需考虑旧宿主对别名工具的预期。
- 缺点：工具清单固定占用 15+ KiB，引导模型分散调用低效的单文件/单查询旧工具。
- 拒绝理由：默认收口为 14 个，同时保留 `compat` 与隐藏别名向后兼容。

### 仅凭裸文件哈希（无作用域）跳过读取
- 优点：参数更简单。
- 缺点：若模型先前只读过 `L1-40` 或截断内容，复用裸哈希会把随后请求的 `L41-200` 或全文误判为 `[UNCHANGED]`。
- 拒绝理由：必须绑定 `full:` 或 `L<start>-<end>:` 作用域并在任何截断时禁发/剥离。

### 依赖外部 RTK 二进制进行命令输出压缩
- 优点：复用现成工具规则。
- 缺点：增加额外可执行文件分发、安全校验与跨平台安装成本。
- 拒绝理由：用纯 JS 轻量实现（`client/command-compact.mjs`）满足常见测试/构建/Git 输出压缩且零外部依赖。

## Consequences
- `default` 与 `compact` 清单改变时须同步满足 `test/maintenance.test.mjs` 的体积上限、形状一致性（除 `description` 外与 `TOOLS_SCHEMA` 相等）门禁。
- 条件读取只节省未变更复读的返回正文，不缓存跨设备权限状态；文件被其他工具或外部改动后哈希变化自动返回新正文。
- 压缩输出仅作用于文本展示，不影响命令真实退出码；排查精确格式或空格差异时须显式传 `compact: false`。
