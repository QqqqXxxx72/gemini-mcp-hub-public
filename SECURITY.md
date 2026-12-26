# Security Policy

## 权限边界

- **本机范围上限与远端收窄**：本地客户端启动时先 fail-closed（`mode: "readonly"`、`workspaces: []`），直至收到当前连接的有效 `sync_config`（校验 `connId` 与 `workspacesVersion`，丢弃迟到更新）。本机预授权根默认仅 `defaultWorkspace`，也可通过 `config.json` 的 `workspaces` 或 `--workspaces-file <路径>` 显式指定多根（`--workspaces-file` → `--workspace` → `config.json` 的 `workspaces` → `[defaultWorkspace]`）。远端 `sync_config` 只能在上限内**收窄**（空列表 `[]` 保留空权限），拒绝越界、空根、控制字符、ADS、设备前缀、`..`、尾随点空格、别名及符号链接/Junction 越界，不得放宽本机 `readOnly`、`allowedWriteGlobs` 或 `forbiddenPaths`。
- **工作区沙箱与宿主命令区分**：内置文件工具仅允许访问已启用（`enabled: true`）且位于本机上限内的工作区目录，解析真实规范路径（`realpath`）并拦截越界符号链接 / NTFS Junction 与 NTFS 备用数据流（ADS）。**文件围栏不是操作系统级进程隔离**：任何获准执行的 `run_command` / `edit verify` PowerShell 命令仍以本机客户端进程权限运行（`system_info` 返回 `hostShellIsolated: false`）。本机 `disableHostCommands: true`（默认 `false`，远端不可关闭）会阻止 `run_command`、`edit verify`、外部诊断检查器、`git_diff`、原生索引进程与 Windows OCR（并忽略远程 `win_ocr` 请求），**但不禁用本机 `servers.json` 中显式配置并启用的受信外部 MCP 程序**（需停用请在本机设为 `enabled: false` 或传 `--disable-hub`）。
- **受限字面只读命令（固定 Node 内置执行）**：`shared/risk.mjs`、`client/native-read-command.mjs` 与 `client/tools.mjs` 共用同一解析判定。`Auto` 免批与 `ReadOnly` 下允许的 `run_command` 及 `Auto` 下内联 `edit verify`（`ReadOnly` 仍禁止编辑）仅限 `pwd`/`get-location`、`whoami`（仅用户名）、`hostname`、`node -v`/`--version`（客户端自身 Node 版本）、简单字面 `echo`（仅输出字面文本，不执行 shell 表达式或变量展开）及无开关 `ls`/`dir`/`get-childitem`（无参或单个简单相对目录，限当前 `cwd` 与允许根内，过滤隐藏项、敏感路径与越界/敏感符号链接，可能截断）；统一经 Node 内置 API 执行，失败、取消、策略变更或越界直接返回错误且不回退 shell。`git status`/`diff`/`log` 等全部 `git` 子命令及 `npm`/`python` 等版本查询不再免批（`Auto` 下走普通审批、`ReadOnly` 下拒绝）；专用 `git_diff` 工具属独立路径（仍受 `disableHostCommands` 阻止）。审批后与 `bypass` 下的一般命令仍具备宿主权限，`disableHostCommands` 与 `hostShellIsolated: false` 不变。
- **网关模式、写围栏与外部工具 `readOnlyHint`**：
  - 新注册设备默认网关模式为 **`readonly`（fail-closed）**（`shared/operation-policy.mjs` 的 `DEFAULT_GATEWAY_MODE = "readonly"`）；已有设备持久化保存的模式（如 `auto` / `bypass`）升级后保持不变。
  - `readonly` 模式拦截**内置文件工具**的所有写入、删除、检查点恢复（含 `restore_batch`）以及非严格只读命令。
  - **`.git` 写入阻断与 `git_diff` 加固**：`client/sandbox.mjs`（`intent === "write"`）直接拒绝写入、删除或还原任意 `.git` 路径段；`client/tools.mjs` 的 `git_diff` 强制注入 `core.fsmonitor=false`、`core.hooksPath=/dev/null`、`core.sshCommand=false`、`core.askPass=false`、`core.pager=cat`，解析 `.git/config`、`config.worktree` 与 `commondir` 置空全部 `filter.<name>.*`，遇到 `[include]`/`[includeIf]` 或不可解析/不安全的 `filter` 段时 fail-closed 拒绝执行。
  - 工作区 `readOnly: true`、`allowedWriteGlobs`、`forbiddenPaths` 在内置文件工具落盘前强制复核。
  - `code_diagnostics` **默认 `allowProjectDiagnostics: false`**，即使在可写工作区下默认也仅运行受信任静态 JS/ESM 语法检查（`node --check`）；仅在本机显式开启 `allowProjectDiagnostics: true` 或 `--allow-project-diagnostics` 且未启用 `disableHostCommands`、非 `readonly` 时才运行项目自带 `tsc`、`eslint`、`ruff`、插件或配置脚本（无 JS/ESM 文件时明确拒绝）。
  - **可选本机 `windowsSyntaxCheck`（默认关闭、需本机显式构建启用）**：仅限本机 `config.json` 配置 `{ "helperPath": "<GmhSyntaxCheck.exe 绝对路径>", "sha256": "<本地构建核实的 64 位十六进制 SHA256>" }`，不接受远程或 MCP 参数覆盖；未配置时不加载实现模块。
    - **部署前提**：助手二进制与本机 `config.json` 均须放在所有本机 MCP 工作区（含已禁用条目）之外的可信用户目录；重新构建后须重新核对并更新 `sha256`。
    - **启动校验 vs 调用校验**：启动时校验对象格式（含拒绝 `null`、额外键、非本机绝对路径与非 Windows）以及 `config.json` 的文本路径、规范路径和父目录规范路径拼文件名是否位于工作区内（**未声称已拒绝 `config.json` 路径上的全部重解析点**）；每次调用时才校验 `helperPath` 及祖先目录无符号链接/重解析点、常规文件、大小上限与 `sha256` 哈希。
    - **运行边界**：仅适用 Windows 10+ x64，使用零 capability AppContainer、禁 breakaway 的 Job 与 `process.execPath` 固定 stdin 模式（输入 ≤ `256 KiB`，超时 `100`–`30000` ms，语法错仅返回行号；`.js` 须有工作区内明确 `type` 的最近 `package.json`）。超长错误输出无法提取行号会失败。禁用宿主 `node --check`、外部检查器与 shell（覆盖 `allowProjectDiagnostics: true`），`disableHostCommands: true` 下仍允许。`system_info` 仅返回 `windowsSyntaxCheckEnabled` 布尔值，不暴露路径或哈希，`hostShellIsolated: false` 不变。异常、超限、取消或不受支持文件一律失败、阻塞或标记 `partial`，不回退、不误报全绿；删除 `windowsSyntaxCheck` 键并重启停用。**不承诺强隔离、通用沙箱、绝对安全或无竞态**。
  - **可选本机 `preflightEdits` 写入前预检（默认 `"off"`、需本机显式启用）**：仅限本机 `config.json` 设置 `"off"` / `"json"` / `"json-js"`，远程和工具参数不得指定、禁用或修改，`system_info` 仅显示规范字符串。
    - **部署前提**：无论 `"json"` 或 `"json-js"`，启用前均要求本机 `config.json` 位于所有本机 MCP 工作区（含已停用条目）之外；`"json-js"` 另须已配置有效 `windowsSyntaxCheck`（助手也须在工作区外，重编后须更新 `sha256`），helper 路径与哈希在每次 JS 检查时校验。
    - **检查边界**：仅对 `write_file`、`edit_file`、`edit_files_batch` 的最终候选 `Buffer` 在写锁内、检查点与磁盘变更前检查；`.json` 严格 UTF-8 JSON（可剥单 BOM，≤ `2 MiB`），`.js`/`.cjs`/`.mjs` 走 S4 Windows 隔离助手 stdin（≤ `256 KiB`，不执行代码）。扩展名大小写不敏感匹配，拒绝尾点空格与原始/规范路径扩展名不一致的可疑别名；仅 `edit_files_batch` 保证预检失败时整批未写入，`batch_tools` 中独立步骤不构成事务；同批改 `package.json` 与 `.js` 保守拒绝。
    - **失败、隐私与非豁免**：异常、超限、无有效检查器、超时或取消均拒绝写入，不降级、不执行旧 `verify`；错误前缀 `[PREFLIGHT]` 仅含短原因、候选序号及可选 JS 行号，不回显源代码、原始错误、绝对路径、哈希或配置。**静态语法检查不等于 `npm test`、类型检查或构建，也不豁免 `verify` 审批与 `run_command` 权限规则**；原有只读、停止、禁宿主、恢复、回滚与删除规则不变。设为 `"off"` 或删除键并重启停用。
  - **`system_info` 可选 `project_path` 原生只读预检（显式传参启用）**：仅显式传入时检查精确项目根（不上溯），遵循双层工作区边界与敏感路径规则，逐段拒绝符号链接/Junction/硬链接与大文件；在 `Auto`/`ReadOnly`/`disableHostCommands: true` 下可用，无新增审批豁免或 `run_command` 免批规则。仅读取 `.git/HEAD`（及松散引用或 `packed-refs`）与 `package.json` / v2-v3 `package-lock.json` 根声明比对，不跟随 `.git` 文件形式（如 worktree），不回显脚本原文或原始错误，不运行任何脚本、Git 或 npm 命令，不代表完整 Git 状态或构建验证；旧客户端可能忽略该参数，调用方须确认存在 `project` 字段。
  - **外部工具 `readOnlyHint` 声明信任**：Worker 的 `_isReadOnlyTool` 会实际依据外部 MCP 服务声明的 `readOnlyHint` 判断 `readonly` 模式是否放行以及断线后是否允许自动重试；这属于对外部服务自身声明的信任，**不保证对应外部工具没有副作用，也不等同于本机工作区只读边界**。
- **按设备紧急停止锁（区别于 `ReadOnly` 策略）**：
  - 原 `ReadOnly` 策略仅限制内置文件写入/删除/恢复及非严格只读命令，仍允许读取、静态 JS/ESM 检查与外部声明 `readOnlyHint` 的工具，并可随时切回其他模式；**按设备停止锁会拦截全部工具调用（含只读与外部工具）**、上下文指令返回、快照回滚、审批执行、外部 MCP 变更以及向 `auto`/`bypass` 的模式切换。
  - **持久化、重连与待审批**：停止锁先在网关持久化再下发给客户端；触发时立即撤回全部 `pending` 待审批并清空短期内存载荷，已处于 `executing` 的审批和 `running` 后台任务转为 `error`（取消待核实）。断线重连或 DO 重载后停止锁仍持续生效，不会自动解除（客户端启动默认 fail-closed，重连同步时维持锁并回发确认）。
  - **确认、离线与副作用限制**：仅当在线客户端上报 `automation-stop` 能力并回发确认时才标记“本机客户端已确认停止”；若客户端离线或为旧版客户端，网关仍持久阻断新调用并撤回待批，但控制台明确提示未收到本机确认。停止机制仅尽力向已派发操作发送取消信号，**不提供强杀能力，无法强杀用户自行打开的浏览器、终端或其他不受管程序**；外部在途操作仍可能继续完成或产生部分副作用，需人工核查。
  - **显式恢复与范围说明**：解除必须经控制台点击「恢复（进入只读）」并确认，恢复后强制进入 `ReadOnly` 模式，**不会复活已撤回的待批操作或旧任务**；如需放开写入或命令执行需再手动调整模式。当前**不承诺系统级进程隔离或强杀能力已上线**；同任务只读短期授权**默认关闭（需本机显式配置，仅本地合成环境验证）**（见下节）。
- **远程外部 MCP 管理边界**：远程控制台/Admin API 仅支持创建与全面管理 `http` / `sse` 服务；本机 `servers.json` 中的 `stdio`、内置 Playwright 与 `ego` 配置属本机默认受信配置，且禁止远程新增、替换、启用、修改执行/策略字段、删除或改动 `toolPrefix`。具体差异：
  - **`stdio` / 内置 Playwright**：允许远程禁用、调整 `timeoutSec`、上调 `approvalPolicy`（禁止降低）；**启用状态下允许远程单服务重载**，禁用状态下禁止单服务重载。
  - **`ego`（`builtin_ego`）**：额外**禁止远程单服务重载与调整 `approvalPolicy`**，仅允许远程禁用或调整 `timeoutSec`。
  - **全局重载（空 `serverId`）**：单列语义——会重新读取磁盘上的本机 `servers.json` 并按本地文件状态重启服务，不等同于单服务远程修改，也不套用上述单服务远程重载限制。
- **敏感路径与备份保护**：共享敏感路径规则（`shared/sensitive.mjs`）拦截 `.env`、`.env.*`、`.dev.vars`、`.dev.vars.*`、`servers.json` 及其常见备份/临时副本（如 `servers.json.bak`、`servers.json.old`、`servers.json.tmp`、`servers.json~` 等）、`.git/{config,config.worktree,hooks,modules,credentials}`（含 `config.*`/`config~*`）、私钥文件及敏感目录，并统一应用于读取、批量读取、目录列举、项目树、搜索、原生索引和 `git_diff`。仅显式保留 `servers.example.json`、`.dev.vars.example`、`.env.example` 等示例文件。
- **输出脱敏与占位符防回写**：工具输出、诊断信息、审计日志和初始上下文在返回及持久化前会执行规则脱敏；检测到新引入 `[REDACTED]` 占位符时拒绝写回文件。规则脱敏不能保证覆盖所有自定义或未知凭据格式。

## 审批完整性与留存限制

- **强制审批与不可降级**：通过共享模块 `shared/operation-policy.mjs` 的 `requiresMandatoryApproval`，`ego` 与 `project_test` 引擎、`approvalPolicy: "always"`、本机 `approvalTools`（客户端标为 `mandatoryApproval: true`）以及原名 `browser_evaluate` / `browser_run_code_unsafe` 均强制人工审批且 `noBatch: true`（含经 `hub_call` 转入 `batch_tools`）：在控制台禁设 `allow`（返回 `403`，仍可 `disabled`），**`bypass` 模式不能跳过强制审批**（仅跳过非强制的普通 `auto` 审批）。审计日志对强制审批记录 `risk_level: "high"`，对普通可选外部审批记录 `risk_level: "medium"`。其中仅本机显式 `allowTaskGrant: true` 的 `project_test` 在 `Auto` 独占新会话下可走独立窄规则 `1+3`（见下节）；其余强制审批工具一律不支持 task-grant。
- **旧客户端兼容范围与升级顺序**：请先部署新版 Worker，再逐台更新并重启本地客户端。Worker 通过顶层 RPC `approvalContext` 信封传递审批绑定上下文。此前已启用 `requireEgoApprovalProof` 的旧客户端**已核验 `ego` 审批信封**，但未升级的旧客户端仍缺少新增的**非 `ego` 强制审批信封核验**、**按设备停止确认（`automation-stop`）**、本机工作区上限、`disableHostCommands`、默认静态诊断限制、受限字面命令原生执行与 `project-test-v1` 能力；缺任一侧不承诺新边界，请逐台确认 Worker 与本地客户端版本一致。未升级旧端若缺少 `cancel` 能力，在途 RPC 也无法接收取消信号。切勿将现有已部署机器默认视为均已更新。`readonly` 下 `code_diagnostics` 仍要求客户端上报 `diag-static-only` 能力。
- **命令完整性（拒绝截断/脱敏执行）**：审批展示与执行绑定同一份不可变载荷及私有绑定快照，禁止将截断或脱敏预览用于执行。超限或不可安全展示时直接拒绝创建审批：命令/非 `ego` 字符串参数 `> 16,384` 字符、路径参数 `> 2,048` 字符、非 `ego` 外部工具或批量展示总 JSON `> 64 KiB`（UTF-8）、参数嵌套深度 `> 12`、含控制/BiDi 字符，或非 `ego` 命令/参数含明文敏感凭据（未改用安全秘密引用）。
- **短期加密暂存 vs SQLite 业务持久化**：
  - **短期 AES-256-GCM 加密暂存（`EphemeralApprovalStore` + `ephemeral_approvals` 表）**：全部 5 类审批（`command`、`edit_verify`、`delete_file`、`batch_tools`、`external_tool`）的原始可执行载荷与私有绑定快照。限制：**TTL `10 分钟`（`APPROVAL_TTL_MS`）**、**最多 `32` 条**、**总计 `≤ 2 MiB`**、**单条 `≤ 512 KiB`**（按 UTF-8 字节计）。为兼容 Cloudflare DO WebSocket Hibernation，运行时在 `env.SESSION_SECRET` 存在时经 HKDF-SHA256 派生专用 AES-256-GCM 密钥（密钥永不落盘），每条随机 96-bit IV，AAD 绑定 `(deviceId, approvalId, connId, expiresAt)` 后写入 `ephemeral_approvals` 密文表；缺失或轮换 `SESSION_SECRET` 时 fail-closed 仅留内存或直接删除密文行。批准消费、拒绝、过期（内存定时器 + DO `alarm()`）、客户端断连/重连（`connId` 失效）、紧急停止、异常、设备删除或清空时立即删除。不含完整不可变绑定的旧版待批行亦拒绝执行。
  - **实际落盘到 DO SQLite**：`approvals` 表持久化 `id`、`kind`、`command`（命令或展示摘要）、`cwd`、`timeout_sec`、`risk_level`、`reason`（脱敏且截断至 400 字符）、`matched_rules`、`status`、`created_at`、`started_at`、`resolved_at`、`deadline_at`、`rpc_id`、`args_json`（元数据如 `displaySteps`、`editSummary`、脱敏后 `ego` 参数、`expiresAt`、`workspaceSig`、`clientConnId`、`displayComplete`）以及终态 `result_json`。未改写已部署的历史生产行；`formatApprovalForUi` 仅阻止旧行原始 `args_json` 输出到控制台。
  - **历史行范围与清理**：`approvals` 插入新行时仅删除超出最近 **`200` 条**的非 `pending`/`executing` 记录（**不会按时间自动删除已终态 `result_json`**），UI 返回最近 `30` 条；待批超 `deadline_at`（10 分钟；无 `deadline_at` 的旧行兜底 24 小时）置为 `expired`，执行中超时置为 `error`。`jobs` 保留最近 `100` 条非 `running` 记录（UI 返回 `20` 条）；`commands` 每 50 次插入裁剪保留最近 `500` 条（UI `40` 条）；`diffs` 每 50 次插入裁剪保留最近 `200` 条（UI `30` 条）。
- **构建上限、持久化上限、批量单位与长结果保留**：
  - **构建体积上限 ≠ 存储上限**：`scripts/check-worker-bundle.mjs` 递归统计 **minify 后 Worker JS/MJS 构建产物（非 gzip，拒绝符号链接）**，按分级预算判定：`<= 256 KiB`（`262,144` 字节）通过、`> 256 KiB` 且 `< 320 KiB` 告警放行、`>= 320 KiB` 且 `< 384 KiB` 须在构建输出目录外通过 `--review-file` 或 `GEMINI_MCP_BUNDLE_REVIEW_FILE` 提供匹配精确 `bytes` 与 `sha256` 的复核 JSON、`>= 384 KiB`（`393,216` 字节）硬失败（`predeploy:worker` 先同步资产再执行校验），与数据库单条结果上限相互独立。
  - **SQLite `result_json` 上限（UTF-8 字节）**：`approvals.result_json` 与非 `cancelled` 的 `jobs.result_json` 单条上限为 **`256 KiB`（`262,144` 字节，按 UTF-8 字节计）**。
  - **批量工具汇总单位（UTF-16 代码单元）**：`batch_tools`（及 `read_files_batch`）汇总文本限额为 **`240,000` UTF-16 代码单元**（`search_batch` 为 **`180,000` UTF-16 代码单元**），不同于上述 SQLite 的 UTF-8 字节上限；省略量提示及 SQLite 审批/`jobs` 结果上限仍按 **UTF-8 字节**计算（多字节中文或 emoji 在两种单位下换算不同）。
  - **长结果保留、去重与省略提示（含 S13 `read_tag` 剥离）**：超限时（`worker/relay-retention.mjs`）先对完全重复的纯文本块做去重（并消除与保留块重复的冗余顶层文本）；任何有损裁剪前统一调用 `stripReadTagsOnTruncation` 将全部 `read_tag` / `read_token` 替换为 `[read_tag omitted]`（客户端在行切片/字节截断、`read_files_batch` 整体截断时亦禁发或整批剥离 `read_tag`）；仍超限时保留**开头、末尾以及有界扫描内按特征抽样的代表性中间错误片段**（含有限上下文），并附带省略字节量提示（UTF-8 字节）及被省略的非文本内容类型计数（如图片或含额外元数据的文本块）。**不承诺输出完整无损，也不保证必定捕获所有错误**（扫描范围、单行长度和候选数量均有上限，预算极紧时可能继续缩减头尾或减少中间错误片段）。
  - **S14 `[edit_status]` / `awaiting_fetch` 与 RTK 默认压缩**：`client/file-tx.mjs` 在每次编辑返回结构化 `[edit_status]` 状态行（仅 `preflight_conflict`、`verify_failed_rolled_back`、`commit_failed_rolled_back` 为 `retryAllowed: true`，其余如 `committed` / `rollback_failed` / `state_unknown` 一律禁止盲目重试）；网关对审批待批/执行中及后台升级任务（`JOB_RUNNING`）统一返回 `outcome: "awaiting_fetch"` 与 `do_not_resubmit: true`。`run_command` 与 `edit verify` 默认 `compact: true`（`client/command-compact.mjs`，零外部二进制）；排查原始输出须显式传 `compact: false`。
  - **`commands` 审计表**：`command`（`2,000` 字符）、`stdout`（`16,000` 字符）与 `stderr`（`8,000` 字符）采用**各自独立的字符限额**，与审批/`jobs` 的 `256 KiB` UTF-8 字节上限互不混用。上述规则不构成绝对防泄露或完整无损审计承诺。

## 同任务只读短期授权（默认关闭，仅本地合成验证）

> **启用与验证状态**：代码已随当前版本发布，**默认关闭（需本机显式 opt-in）**。本地 Chromium + `wrangler dev` + 本地客户端 + 合成 HTTP MCP 已验证 `1+3`、撤销、策略撤销、隔离、客户端重启、停止及挂起 HTTP 查询撤销后连接关闭且未重试；过期回退已由离线单测验证。在未证实宿主支持独占任务会话前继续按单次人工审批处理。

- **严格任务定义与兼容性**：仅指宿主为单个任务**新建、独占且结束时销毁的一次传输会话**，**不辨认聊天窗口**。不同聊天复用同一连接或共用设备令牌**绝不能当作独立任务**。无真实会话的普通 Gemini 客户端**不承诺支持、绝不自动扩权**；非 opt-in 仍按原策略执行，临时授权无效时不会擅自放宽。
- **本机资格上限与禁区**：此外部只读通道仅限本机 `servers.json` 显式列出 `taskGrantTools` 原名白名单，且工具满足 `external`、`http`/`sse`、`approvalPolicy: "auto"`、非强制审批、非 `noBatch`、非 `redactArgs`、`annotations.readOnlyHint === true`；仅适用直调及解析到同一目标的 `hub_call`（批量、文件、命令、浏览器、`ego` 及其他强制审批均禁止）。内置 `project_test` 另走独立窄规则（见下节），不放宽此通道。拒绝远程改动白名单或替换该服务端点、传输、参数及标头。**不建议对真实第三方服务默认开启**。
- **会话生命周期与配额**：宿主在已通过正常设备鉴权的 `initialize` 上携带 `X-MCP-Task: new` 后由响应头取得随机 `Mcp-Session-Id`（后续仍照常验证设备凭据；严禁信任模型 `reason`、参数、`task_id`、手填会话串或远端单方面 `readOnlyHint`）。任务会话内存上限为每设备 **64 个**、有效期 **30 分钟**（上限），超限淘汰最旧会话并清除其待批与生效授权；支持 `DELETE` 显式结束。每设备最多 **1** 个生效授权；需管理员**勾选复选框并点击独立「批准并临时授权」按钮**建立（普通批准即使已勾选也仅执行一次）。授权 **5 分钟**为上限，从批准开始执行时计（若所在任务会话先到期则提前失效），最多再重复 **3 次**，严格校验 `name`、`serverId`、原名、每次挂载随机生成的 `key`、`seq` 唯一递增及完整 `JSON.stringify(args)`（**含 `reason` 与对象键顺序**）逐字一致，TTL 不延长。
- **休眠、定时清理与成本边界**：为兼容 Cloudflare DO WebSocket Hibernation，仅含会话哈希、时间戳与观察标记的 `sessions` / `grantEpoch` / `sessionEpoch` 持久化于 `kv.tg_state_v1`；同连接 `liveKeys`、待批 `pending` 与活跃 `active` 授权状态仅在 `env.SESSION_SECRET` 存在时经 HKDF-SHA256 + AES-256-GCM（AAD 绑定 `deviceId` 与当前 WS `connId`）加密暂存，无 `SESSION_SECRET`、密文损坏或 `SESSION_SECRET` 轮换时 fail-closed 清空。客户端断连或重连（`connId` 变更）、紧急停止、改密、鉴权轮换或设备删除会同步清零密文字段且绝不复活旧授权。到期清理统一接入 DO `alarm()`（配合活跃窗口内的内存定时器）。不增加常驻本机进程，无空会话保活。
- **信息流与撤销边界**：
  - **短标签**（非秘密摘要）：可出现在 MCP 等待审批结果、管理员界面（待批投影及顶部状态栏）及 `approvals.args_json` 审计元数据中。
  - **敏感会话标识**（`Mcp-Session-Id`）：仅在宿主与网关 HTTP 头及网关内部内存（哈希存储）处理，**不传给本机 RPC、外部服务或模型**。
  - **挂载 `key` 与授权上下文**：经**可信客户端 WS** 传递（信任边界包含 Worker 与本地客户端，不写入持久化策略、UI 或外部服务请求；不作绝对保密承诺）。
  - **撤销与失效**：控制台按公开授权编号精确撤销（复用管理员鉴权与同源校验，失败不得误报），停发并对在途任务发取消/关闭等待，客户端仅中止对应授权；**撤销无法逆转已发出的外部副作用**。只读、停止、禁用、断线、首结果迟到、超时、工具重载、策略收紧、重启或过期均回退原策略且不得复活。

## 本机受限测试引擎 `project_test`（默认关闭，需本机显式构建启用）

- **适用范围与风险定位**：仅适用 **Windows x64 + Node 24.14+**（项目其余功能保持 Node `>= 22.12.0`）。仅运行本机信任且显式登记的固定测试入口与清单内文件，**不能作为运行恶意代码的安全沙箱；测试结果本身不可信，仅供开发者参考，不得作为提权或发布凭据；也不等于 `npm test` 或构建通过。**
- **隔离边界（不夸大）**：通过独立的 `GmhProjectTest.exe`（由 `scripts/build-windows-syntax.ps1 -ProjectTest` 构建，须重新核对 `sha256`）在零 capability AppContainer + `ActiveProcessLimit=1` + `256 MiB` Job 内存上限 + 固定 stdin 虚拟模块内执行；**Node `--permission` 标志仅作纵深防御，不是强隔离**；不承诺绝对安全、防一切逃逸或无竞态。
- **配置与信任前提**：必须显式传 `--servers <路径>`（禁自动发现）；`config.json`、`servers.json` 与 `helperPath` 均须位于所有本机 MCP 工作区（含已停用）之外；`root` 须为允许工作区的严格子目录。只有初始显式配置包含 `builtin_test` 且通过双路径校验才授权加载，后续全局远程重载不可新增或借道挂载。远程控制台/API 对 `builtin_test` 全只读（禁增改删与单服务重载）；绝对根路径、helper 路径、完整固定哈希及源码不随此工具返回，但相对文件名列表（`projectScope`）会传到网关并可能在策略和审批记录中存储、显示，工具名带范围指纹。
- **授权与失败语义**：强制 `approvalPolicy: "always"`、`mandatoryApproval: true`、`noBatch: true`、`readOnlyHint: false`，`inputSchema` 为对象且 `additionalProperties: false`（经 `hub_search` + `hub_call` 调用传 `{}`）。单次与 `bypass` 恒校验 `approvalContext`（含非生产参数下）；仅 `allowTaskGrant: true` 且 `Auto` 独占新会话可授权可撤销 `1+3`（`seq=0` 先验 `approvalContext` 再授权后消费，`seq=1..3` 拒收多余 `approvalContext`）。复测仅允许变更显式列出的 `files[]`（`.mjs`/`.cjs`，最多 `16` 份、单份 ≤ `64 KiB`、总载荷 ≤ `256 KiB`、`100`–`10000` ms）；合法断言失败可保留授权复跑。非空参数、禁用态调用及被拒的远程管理/重载仅直接拒绝，不宣称无条件撤销有效授权；切换 `readonly`/紧急停止、策略变化、`disableHostCommands: true` 及执行过程超时、取消、协议或基础设施错误会使授权失效撤销，无重试、无宿主回退。
- **S11 `allowTaskEdits` / `task_<24hex>` 附加边界（默认关闭、需本机显式启用）**：
  - **与旧 `run_` 区分**：省略或 `allowTaskEdits: false` 时 `run_<24hex>`（空参数 `{}`、只测不改）与 S7 规则完全不变；设为 `true` 且 `files[]` 非空时额外挂载同摘要后缀 `task_<24hex>`（仅 `task_` 允许编辑，`allowTaskGrant` 独立控制复用，`allowTaskEdits` 属受保护本机字段禁远程修改）。
  - **参数与作用域校验**：`shared/project-task.mjs`（`PROJECT_TASK_INPUT_SCHEMA`）对合法 `{ files: [{ path, expected_sha256, target, replacement }] }` 返回新普通对象，非法返回 `null` 不抛异常：1–4 项、精确大小写匹配 `files[]`（禁改 `entry`、禁重复/危险/敏感路径、禁 `.git`/`node_modules`/ADS/尾点空格/保留设备名）、`expected_sha256` 为 16 或 64 位小写 hex（事务内升级为完整 CAS）、非空 `target`、无变化/NUL/孤立代理/凭据/`[REDACTED]` 占位符/多余字段/原型/稀疏数组，紧凑 JSON UTF-8 ≤ `16 KiB`（无 `reason`）。
  - **模式、升级顺序与无会话降级**：仅限 `Auto`（禁 `bypass`/`readonly`/停止/`disableHostCommands`/过期策略）；必须**先部署新版 Worker，再更新并重启客户端**（旧 Worker 拒收未知 `task_` 名，客户端亦拒收缺 `approvalContext.projectTaskConsent === true` 的旧网关载荷）。`X-MCP-Task` 不作身份凭证，不对共享会话声称对话隔离；无独占任务会话时仅允许单次人工审阅批准。
  - **知情同意、留存与授权差异**：单次批准与 `1+3` 授权批准均要求顶层 `projectTaskConsent: true`（非 MCP 参数，老 UI 缺失则拒；拒绝按钮无需勾选）。仅认证管理员 `pending` 卡片携带由 RAM 易失载荷严格校验的 `external_summary.projectTaskPlan`（缺计划禁批），SQLite 行、命令/工具审计及 MCP 待批响应均不存储或回显源码、`target`/`replacement` 或等价原始参数（仅存作用域与安全摘要）。生效的编辑授权保持 `kind: "project_test"` 并附 `projectTaskEdits: true`（与旧只测授权区分）；5 分钟不续期，受会话到期与本机单调时钟双限，单次 RPC 仍限 10 秒并扣减排队耗时。
  - **结果真值、撤销与信任边界**：`passed` 仅在测试通过且事务成功后返回，`failed` 仅代表有效测试失败且未落盘；配置/CAS/基础设施/超时/权限错误返回脱敏错误并立即撤销授权（时序不确定或回滚未确认时标记 `checkCheckpoints` 提示核对检查点，不泄露源码、绝对路径或 helper 信息）。仅复用 AppContainer 受限 JS 路径（不扩展任意命令、不作恶意代码沙箱，工作区与安全策略继续生效，不强制接管普通读写工具）。

## 低风险自动执行指标（S9，DO 持久定长统计）

- `worker/relay-metrics.mjs` 维护定长整数计数（`version: 1`、`windowScope: "do_sqlite_bounded"`、`persisted: true`、无定时器、无用户/会话/任务标识），持久化于 Durable Object SQLite `kv.automation_metrics_v1`（跨休眠、重启与部署保留；仅在清空或删除设备时重置）。
- 低风险成功率分母 `autoLowRisk.denominator` 等于 `Auto` 模式下非批量低风险首次请求的 `succeeded + failed + escalatedReceipt + pending + rejected + error`，显式排除 `polling`、`discovery`、`approval_fetch`、`grant_reuse`、`bypass_mode`、`readonly_mode`、`elevated_or_unknown_risk`、`batch_tools` 及已停止/删除设备；无可靠任务 ID，恒返回 `taskLevelMetrics: { available: false, reason: "no_reliable_task_id" }`。
- 管理端控制台严格校验结构、非负安全整数、求和与客户端重算速率（不渲染载荷内任意文本），并兼容老版本 `do_instance_ram`（`persisted: false`）快照；空样本显示 `—`，老版本/缺失/null 显示「未上报」，切设备、断线与重连等待快照时清空旧值，校验失败直接忽略。
- **标准 MCP 会话探测（`stdSessionProbe`，默认关闭）**：仅用于在标准 MCP `initialize` 上签发**只观测**（`grantEligible: false`）的 `Mcp-Session-Id` 响应头以采集 `sessionDiscovery` 计数；结构上禁止创建、保活、展示、水合或复用任何任务临时授权，也不能挤占 `X-MCP-Task: new` 会话容量（观测上限 32 条）。关闭探测或触发紧急停止锁时会自动清除只观测会话，且紧急停止期间禁止重新开启。

## 凭据管理

- 首次注册用本机交互终端运行 `node client/index.mjs`。兼容参数 `--token` 可能出现在命令历史和进程列表中。不要分享包含真实域名、设备编号、主机名、工作区路径、命令或配对码的截图。
- `ADMIN_PASSWORD` 只在首次初始化时导入。已运行的实例请通过控制台修改管理员密码，单独替换初始 Secret 不会更新已保存的密码哈希。
- 本机注册配置仍含可复用凭据。**`RegistryHub` DO SQLite（schema v4）已对 `devices.gateway_token`、`devices.device_secret`、`oauth_clients.client_secret`、`oauth_codes.code`、`oauth_tokens.token` 与 `oauth_refresh_tokens.refresh_token` 统一单向 `sha256:<base64url>` 哈希落盘（并拒绝 `sha256:` 前缀 pass-the-hash）**：v3 明文实例启动或首次访问时自动幂等迁移为哈希（零停机，旧 `gatewayToken`、`deviceSecret`、`client_secret`、未过期授权码与令牌继续有效）；`gatewayToken`、`deviceSecret`、`client_secret` 与授权码仅在创建或轮换时回显一次，`GET /devices/:id`、`/api/admin/devices/:id`、重连 `verify-client` 与复注册均不再返回明文密钥，控制台仅在轮换后的当前视图内允许临时显示/复制（切设备或刷新即清除）。仍须限制本机配置、数据库、导出和备份的访问权限。客户端还会上报主机名，Worker 诊断记录可能含回调主机名。部署前核对观测日志的访问与保留设置。

- 真实密钥（`ADMIN_PASSWORD`、`CLIENT_TOKEN`、`SESSION_SECRET`）仅通过 `wrangler secret put` 注入生产 Worker，本地测试使用临时生成的 `.dev.vars`（严禁提交到 Git）。
- 外部 MCP 服务的 `env` 与 `headers` 敏感值仅保存在本机 `servers.json`（推荐放置于 `%USERPROFILE%\.gemini-mcp-hub\servers.json`），Web 控制台与摘要仅回显键名。
- 请定期轮换 `gatewayToken`，并在怀疑凭据泄露时立即在控制台撤销/删除对应设备。
- **管理员改密失效语义**：设备收到改密失效通知后，将要求旧控制台连接以 `4003` 关闭，撤回尚未执行的审批，并撤销临时授权及任务会话。网关对各设备为尽力通知（`worker/admin-routes.mjs` 采用 `Promise.allSettled`），不能承诺瞬间全部断开、所有进行中操作回滚或设备 token 自动轮换。
- `.gitignore` 已忽略 `.dev.vars`、`.dev.vars.*`、`servers.json`、`servers.json.*`、`servers.json~`、`.env`、`.env.*` 及 `project/_scratch/`；**但 `.gitignore` 不是运行时访问控制**，运行时隔离始终由共享敏感规则强制执行。
- **日志与 URL 凭据脱敏**：`client/index.mjs` 写入本地日志文件采用 `0o600` 权限并对输出执行 `redactSensitiveText`；`client/stdio-mcp.mjs` 对子进程 stderr 与取消原因同步脱敏；`shared/sensitive.mjs` 脱敏 URL userinfo（保留用户名、`pass` 替换为 `[REDACTED]`）。

## HTTP / OAuth 传输与安全头边界

- **外部 HTTP/SSE MCP 传输（`client/http-mcp.mjs`）**：拒绝非 `http:`/`https:` 协议以及链路本地/元数据/未指定地址（`169.254.0.0/16`、`0.0.0.0/8`、`::`、`fe80::/10` 及 IPv4-mapped IPv6）；所有请求使用 `redirect: "manual"`，仅允许**同源** 3xx 跳转（最多 **3 跳**，POST 遇 303 或 301/302 转为 GET 并剥离请求体头）；Legacy SSE `endpoint` 事件强制校验与初始 URL **同源**。
- **OAuth 2.1 与管理面加固（`worker/registry-do.mjs`、`worker/index.mjs`、`worker/admin-routes.mjs`）**：
  - DCR 客户端上限为 **200 个**；淘汰时跳过仍持有未过期 `oauth_codes` 或 `oauth_refresh_tokens` 的已绑定客户端，若 200 个均仍绑定则返回 **`503`**（`temporarily_unavailable`），防止挤掉已授权客户端。
  - `refresh_token` 执行一次性原子轮换（重放失效）；刷新时若对应非设备 `client_id` 不存在或已被淘汰，fail-closed 返回 **`401`**。
  - `POST /oauth/authorize` 校验同源（`403`）；`/api/admin/change-password` 复用 `auth_fail:${ip}` 限流（15 分钟最多 10 次失败）。
- **响应安全头与缓存控制（`worker/index.mjs`、`worker/http-util.mjs`、`public/_headers`）**：HTTPS 响应附加 `Strict-Transport-Security: max-age=31536000; includeSubDomains`；敏感 JSON、OAuth HTML 及 302 跳转响应统一附带 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`（OAuth 页为 `same-origin` 与严格 `script-src 'none'` CSP）；静态控制台资源经 `public/_headers` 下发 `Cache-Control: no-cache`、`X-Frame-Options: DENY` 与 CSP。

## 浏览器登录态与域名策略

- `browser_run_code_unsafe` 默认关闭。只有进程内 Playwright 服务本机显式配置 `allowUnsafeBrowserCode: true` 且本机未禁用宿主命令时才可挂载。控制台不能设置此开关。网关与本机客户端都要求 Auto 模式，审批仅限单次内联脚本，禁止按文件名加载、批量调用及临时授权复用。切换策略、停止自动化或断开连接后，已经开始执行的任意脚本无法保证立即中断。脚本在客户端 Node.js 进程执行，浏览器域名规则、工作区限制和调用超时均不能提供操作系统级脚本隔离。仅批准你已逐行核对且信任的脚本。
- 示例配置 `servers.example.json` 中 `playwright`、`playwright_cdp` 与 `ego` 默认关闭（`enabled: false`），显式启用 Playwright 后默认使用 `approvalPolicy: "auto"`，并保留 `browser_run_code_unsafe` 与 `browser_evaluate` 的强制人工审批。
- 始终使用独立浏览器 Profile（如 `${STATE_DIR}/pw-profile` 或 `${STATE_DIR}/chrome-debug-profile`），避免将个人日常 Chrome Profile 暴露给自动化工具。
- **`ego-browser` 专项边界**：
  - `ego` 引擎采用固定受信任长驻程序（`client/ego-worker.mjs`），代码与数据严格分离，无 shell 调用；拒绝未声明或无法核验的本机资料授权（`profileMode: "isolated"` 强制校验 `profiles()` 存在且 `isDefault === false`；`personal_authorized` 须本机三重授权且强制 `strictAllowlist: true` 与非空 `allowedDomains`），禁止默默回落默认个人资料。
  - `ego` 域名策略采用**本机许可 ∩ 设备策略**双重交集，且不与 Playwright 名单合并；默认 `strictAllowlist: true`、`allowedDomains: []` 拒绝一切站点。**底层弹窗限制**：由于真实 `ego-browser` CLI 不支持浏览器级 `Fetch.enable`，仅能通过可卸载文档脚本拦截常规 `window.open` / `target="_blank"`；绕过文档脚本的底层原生弹窗无法保证首请求发出前零命中，一旦检测到失控弹窗立即阻断当前任务停止读写。
  - 所有 `ego__*` 工具均强制不可降级真人审批（忽略 `allow` / `bypass`，禁止进入 `batch_tools`，校验目标 `serverId`/`engine`/`taskId`/有效期与时钟无关任务代次 `requestedEpoch`，防止同名同 `serverId` 替换引擎或 `handoff` 前排队旧请求在交还后执行）。
  - **审批与结果隐私范围**：ego 审批原始参数（含 `ego__fill` 表单值、URL 查询参数）不写入 SQLite `approvals.args_json`，统一经上述短期内存存储托管（拒绝/过期/重启/执行时清除或返回 `409`）；客户端任务内存同时追踪已填普通表单值与 URL 查询参数以减少后续 `ego__snapshot` 或错误回显；`approvals.result_json` 受保留 `200` 条与单条 `256 KiB` UTF-8 字节上限约束（不会按时间自动清除），`commands` 审计表独立受保留 `500` 条及 `stdout` `16,000` 字符 / `stderr` `8,000` 字符上限约束（ego 页面正文不写入 `commands.stdout`，仅记长度摘要）。不读取用户自建标签页或 Cookie，但对未知第三方页面内容与脱敏规则不作零泄露的绝对化承诺。
- **Playwright 执行与输出边界（`client/browser-engine.mjs`）**：`browser_evaluate` 仅在**目标浏览器页面上下文**内执行（经 `page.evaluate` / `loc.evaluate`，绝不在宿主 Node.js 进程 `eval`）；`_resolveOutputFile` 严格限定保存至 `outputDir` 内（拒绝 NUL 字节、NTFS ADS、绝对路径、`..`、敏感路径及符号链接/目录目标）；`browser_batch` 按 `BATCH_ALLOWED_FIELDS` 逐动作校验字段白名单，禁止在批量内调用 `evaluate`、`run_code_unsafe` 或嵌套 `batch`。
- **`allowedDomains: []` 不等于“仅允许可信站点”**（对 Playwright 而言）。默认策略（`shared/domain-policy.mjs`）已对未显式放行的私有/链路本地/元数据/CGNAT/未指定 IP（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`、`169.254.0.0/16`、`0.0.0.0/8`、`fc00::/7`、`fe80::/10`、`::` 及 IPv4-mapped IPv6）默认拦截（显式写入 `allowedDomains` 可按主机/端口精确覆盖）；`InProcessBrowserServer` 另带短 TTL DNS 检查（`DNS_CACHE_TTL_MS = 15000`，最多 128 项，`includeLoopback: true`）以缓解 DNS rebinding。如需白名单模式，请同时设置 `allowedDomains` 与 `"strictAllowlist": true`，并保留对 `localhost`、`127.0.0.1`、`::1`、`0.0.0.0` 等本地回环地址的拦截规则。

## 上下文同步

- 默认仅收集已启用工作区内的 `AGENTS.md` / `GUIDE.md` 与 Skills 元数据，不再默认读取用户主目录下的全局 AGENTS/Skills。
- 如需显式开启全局发现，可设置 `GEMINI_MCP_ENABLE_GLOBAL_CONTEXT=1`；设置 `GEMINI_MCP_DISABLE_GLOBAL_CONTEXT=1` 可强制禁用（优先级更高）。
- 同步至 Worker Durable Object 的内容仅限于截断并脱敏后的文本，且受当前活动连接 `connId` 与 `workspacesVersion` 双重归属校验保护。客户端断开、新连接替换、工作区变更、禁用、清空或设备删除时会立即清除持久化旧上下文，避免旧连接缓存经重连或 DO 重载复活。

## 生产部署注意事项

- 请为 `ADMIN_PASSWORD`、`CLIENT_TOKEN`、`SESSION_SECRET` 使用高熵随机值，不要复用示例值或测试值。
- 在公网部署前确认仅开启必需的工作区与外部 MCP 服务，优先使用 `auto` 审批模式及配对码绑定 OAuth 客户端。
- 不要将包含真实配置、备份、日志、浏览器 Profile、测试产物或 `.git` 历史的工作目录直接打包公开。

## 报告安全问题

- 请**不要**在公开 Issue、PR 或讨论中发布密钥、令牌、私人邮箱、内网地址或可复现的漏洞利用详情。
- 请使用 [GitHub 私密漏洞报告](https://github.com/QqqqXxxx72/gemini-mcp-hub-public/security/advisories/new) 提供受影响版本、影响范围和脱敏复现条件。若提交入口暂不可用，请通过公开 Issue 仅请求启用私密渠道，不附漏洞细节。
