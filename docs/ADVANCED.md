# GeminiMcpHub 进阶配置与运维参考

本文档承接 [README.md](../README.md) 中的高阶配置、可选安全增强、浏览器细则、运维迁移与完整测试说明。完整威胁模型与安全边界请参阅 [SECURITY.md](../SECURITY.md)。

## 目录

- [1. 本机权限参数与 `config.json` 示例](#1-本机权限参数与-configjson-示例)
- [2. 升级迁移顺序与按设备紧急停止](#2-升级迁移顺序与按设备紧急停止)
- [3. 浏览器自动化模式详解](#3-浏览器自动化模式详解)
- [4. `servers.json` 字段与外部 MCP 治理](#4-serversjson-字段与外部-mcp-治理)
- [5. 工作区上下文同步（AGENTS / Skills）](#5-工作区上下文同步agents--skills)
- [6. 可选安全与自动化增强（默认关闭）](#6-可选安全与自动化增强默认关闭)
- [7. 低风险自动执行指标与会话探测](#7-低风险自动执行指标与会话探测)
- [8. 架构决策记录（ADR）](#8-架构决策记录adr)
- [9. 完整本地测试命令](#9-完整本地测试命令)

---

## 1. 本机权限参数与 `config.json` 示例

`config.json` 中使用 JSON 布尔值 `true` / `false`，命令行文本接受 `true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off`；非法值或损坏的 `config.json` 会直接报错退出，不会回落默认权限，远端不可覆盖。

| 参数 / 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `--workspaces-file <路径>` | 未设置 | 以 JSON 数组显式指定本机多根工作区上限（优先级：`--workspaces-file` → `--workspace` → `config.json` 的 `workspaces` → `[defaultWorkspace]`） |
| `--disable-host-commands` / `disableHostCommands` | `false` | 阻止 `run_command`、`edit verify`、外部诊断检查器、`git_diff`、原生索引进程与 Windows OCR（含忽略远程 `win_ocr`）；不影响本机 `servers.json` 中显式启用的受信外部 MCP |
| `--allow-project-diagnostics` / `allowProjectDiagnostics` | `false` | 显式允许在可写工作区运行项目自带 `tsc`/`eslint`/`ruff` 检查器（`disableHostCommands: true` 与 `readonly` 始终优先阻止；默认仅运行受信任静态 `node --check`） |

### 多根与本机权限配置示例

> 请将下列字段**合并**到已有 `%USERPROFILE%\.gemini-mcp-hub\config.json` 中，保留原 `serverUrl`、`clientToken`、`deviceId`、`deviceSecret`、`gatewayToken`、`mcpUrl`、`wsUrl`、`name` 等注册信息，**不要整文件覆盖**，不要提交真实凭据。

```json
{
  "defaultWorkspace": "D:\\work\\main-repo",
  "workspaces": [
    { "path": "D:\\work\\main-repo", "enabled": true, "readOnly": false, "allowedWriteGlobs": [], "forbiddenPaths": [] },
    { "path": "D:\\work\\ref-repo", "enabled": true, "readOnly": true, "allowedWriteGlobs": [], "forbiddenPaths": [] }
  ],
  "disableHostCommands": false,
  "allowProjectDiagnostics": false
}
```

### `system_info` 可选 `project_path` 项目预检

- 仅在显式传入 `project_path` 时按精确项目根目录（不上溯父目录）附加 `project: { git, npm }`；不传时输出不变。
- 在 `Auto` / `ReadOnly` / `disableHostCommands: true` 下均可用，**不给 `run_command` 新增任何免批规则**。
- 仅读取有限大小的元数据（`.git/HEAD`、松散分支引用或 `packed-refs`，以及 `package.json` 与 v2/v3 `package-lock.json` 根依赖比对；`scripts` 仅返回布尔值）；**不运行任何脚本、Git 或 npm 命令，不代表完整 Git 状态或构建验证**。
- 不支持 worktree `.git` 文件形式、符号链接或大文件；旧客户端可能忽略该参数，调用方须检查返回中存在 `project` 字段。

---

## 2. 升级迁移顺序与按设备紧急停止

### 升级与迁移顺序

> 安全边界仅在对应 Worker 与本地客户端**均已升级并重启**后生效；请逐台核对设备状态。

1. 备份各机本机 `config.json` 与 `servers.json`（仅存本地安全目录，勿提交 Git）。
2. 若原通过 Web 控制台配置了多根工作区，先在本机 `config.json` 合并补齐 `workspaces` 数组（或准备 `--workspaces-file`）；若曾依赖远程管理 `stdio` 服务，改写进本机 `servers.json`。
3. 核对是否需显式设置 `allowProjectDiagnostics: true` 或 `disableHostCommands: true`。
4. **先部署新版 Worker，再逐台更新并重启本地客户端**。
   - **凭据哈希与 v3→v4 自动迁移**：新版 `RegistryHub` 对 `devices.gateway_token`、`devices.device_secret`、`oauth_clients.client_secret` 与 `oauth_codes.code` 统一单向 `sha256:<base64url>` 落盘，首次访问/启动时自动幂等迁移既有明文行且不中断现有连接；明文仅在创建或轮换时返回一次，Web 控制台仅在轮换后的当前页面内允许临时显示与复制（切设备或刷新即隐藏）。
   - **新设备默认 `ReadOnly`**：新建或未持久化 `mode` 的设备默认进入 `ReadOnly`（fail-closed），需在 Web 控制台手动切至 `Auto` 才启用写入与受控命令；已保存 `mode` 的存量设备不受影响。

### 按设备停止全部自动化与恢复

在 Web 控制台选择目标设备后，顶部控制栏提供**停止全部自动化**（已停止时变为**再次发送停止**）：

- **与 `ReadOnly` 的区别**：`ReadOnly` 仍允许读取、检索、静态 JS/ESM 检查、受限原生只读命令及外部声明 `readOnlyHint` 的工具；**停止锁会拦截全部工具调用（含只读与外部工具）**、快照回滚、审批执行、外部 MCP 变更与上下文指令返回，且解除前禁止切回 `Auto` / `Bypass`。
- **客户端确认与离线限制**：网关先持久化停止锁再通知客户端；若客户端离线或为旧版，控制台会提示未收到本机确认（网关侧仍持续阻止新调用与撤回待批）。
- **在途外部副作用**：停止仅尽力发送取消信号，**无法强杀用户自行打开的浏览器、终端或其他不受管程序**；已派发的在途外部操作仍可能留下部分副作用，请人工核查。
- **显式恢复**：断线重连或服务重载不会自动解除停止锁。必须点击**恢复（进入只读）**并确认；恢复后强制进入 `ReadOnly` 模式，**不会复活已撤回的待批操作或旧任务**。

---

## 3. 浏览器自动化模式详解

本版直接依赖 `playwright-core`（示例使用 `"engine": "inprocess"`，无需安装独立 MCP CLI；旧配置中的 `@playwright/mcp` 参数仍映射到进程内引擎；显式使用 `"engine": "stdio"` 需自行提供可执行程序）。

`servers.example.json` 中 `playwright`、`playwright_cdp` 与 `ego` **默认均关闭（`enabled: false`）**。

> **重要安全提示**：对 Playwright 而言，`allowedDomains: []` **不表示“仅允许可信站点”**。未开启 `strictAllowlist: true` 且未填写 `allowedDomains` 时，除 `blockedDomains` 与本地回环地址（`localhost` / `127.0.0.1` / `::1` / `0.0.0.0`）外，浏览器可访问任意外部站点。务必使用独立浏览器 Profile，不要指向个人日常 Profile。

### 模式 A：Playwright 持久化独立 Chrome

- 在本机 `servers.json` 中将 `"playwright"` 设为 `"enabled": true`。
- Profile 持久化在独立目录 `${STATE_DIR}/pw-profile`（默认 `%USERPROFILE%\.gemini-mcp-hub\pw-profile`），保留站点登录态。
- 默认列出 15 个核心工具（前缀 `pw__`，完整引擎共 17 个，可按需放开 `browser_batch`），启用后默认 `approvalPolicy: "auto"`，保留 `browser_evaluate` 与 `browser_run_code_unsafe` 强制人工审批。

### 模式 B：手动调试 Chrome + Playwright CDP 附着

1. 启动带调试端口的独立 Chrome Profile（`%USERPROFILE%\.gemini-mcp-hub\chrome-debug-profile`）：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts/launch-debug-chrome.ps1
   ```
2. 在打开的 Chrome 中手动登录目标网站。
3. 在本机 `servers.json` 中保持 `"playwright"` 为 `"enabled": false`，将 `"playwright_cdp"` 设为 `"enabled": true`。
4. 执行 `npm run client:restart` 重启客户端。

### 高级脚本 `browser_run_code_unsafe`（默认关闭）

- 仅在本机进程内 Playwright 服务条目设置 `"allowUnsafeBrowserCode": true` 且未禁用宿主命令、允许 `browser_run_code_unsafe` 并重启客户端后才可挂载。
- 仅限网关 `Auto` 模式、每次强制人工审批，仅接受内联 `code` 与审批说明 `reason`（禁 `filename`、禁批量、禁临时授权）。脚本在客户端 Node.js 进程执行，具备进程权限。

### 模式 C：可选 `ego-browser` 引擎（可与 Playwright 并存）

默认安装不依赖 `ego-browser` CLI，`servers.example.json` 中默认关闭（`enabled: false`、`strictAllowlist: true`、`allowedDomains: []`、`profileMode: "isolated"`）。

- **前缀隔离**：Playwright 使用 `pw__`，`ego` 使用 `ego__`，支持并存且**绝不跨引擎回退**。
- **显式本机资料授权（必填，禁止默默使用默认个人资料）**：
  - 独立测试资料（推荐）：设 `"profileMode": "isolated"` 与非默认 `"profileId": "<测试资料ID>"`（运行时调用 `profiles()` 强制校验存在且 `isDefault === false`）。
  - 授权个人资料：须在本机 `servers.json` 同时设置 `"profileMode": "personal_authorized"`、`"allowPersonalProfile": true`、`"personalProfileAck": "I_AUTHORIZE_LOCAL_PERSONAL_PROFILE"`，并配置 **`strictAllowlist: true` 与非空 `allowedDomains`**。Web 控制台对 `ego` 配置只读。
- **受控工具（8 个）**：`ego__task_create`、`ego__navigate`、`ego__snapshot`、`ego__click`、`ego__fill`、`ego__handoff`、`ego__resume`、`ego__task_finish`。全部强制不可降级人工审批，登录/验证码/2FA 必须通过 `ego__handoff` 交由真人操作后审批 `ego__resume`。
- **已知底层弹窗限制**：真实 `ego-browser` CLI 不支持浏览器级 `Fetch.enable`，仅通过可卸载文档脚本拦截常规 `window.open` / `target="_blank"`；绕过脚本的底层原生弹窗无法保证首请求前 100% 拦截，一旦检测到失控弹窗会立即关闭并阻断当前任务。截图、任意 JS/CDP 提取、文件上传/下载与多标签页切换保持关闭。

---

## 4. `servers.json` 字段与外部 MCP 治理

配置加载优先级：`--servers <路径>` → `%USERPROFILE%\.gemini-mcp-hub\servers.json` → `<项目根目录>\servers.json`（`builtin_test` 除外，须显式 `--servers`）。传 `--servers none` 或 `--disable-hub` 可关闭外部 MCP 聚合。

支持模板变量：`${PROJECT_ROOT}`、`${STATE_DIR}`、`${HOME}`。

| 字段 | 说明 |
| --- | --- |
| `enabled` | `true` / `false`，是否启用该子 MCP Server |
| `transport` | `stdio`（默认）、`http`（Streamable HTTP）、`sse`（Legacy SSE）或 `builtin_test`（须显式 `--servers`）。远程控制台/API 仅允许新增和全面管理 `http` / `sse`；本机 `stdio`/内置 Playwright 禁远程增删改策略（启用态允许单服务重载、禁用、调超时或上调 `approvalPolicy`）；`ego` 仅允许远程禁用或调超时；`builtin_test` 远程全只读 |
| `toolPrefix` | 暴露给模型的工具名前缀（如 `pw__`、`context7__`），防重名 |
| `allowTools` / `denyTools` | 工具白名单 / 黑名单（支持原名或带前缀名） |
| `blockedDomains` / `allowedDomains` / `strictAllowlist` | 对含 `url` 参数的工具与浏览器请求生效的域名拦截与放行策略 |
| `approvalPolicy` | 新增服务默认 `"auto"`；显式 `"bypass"` 仅跳过非强制审批；`"always"` 表示该服务全部工具强制人工审批且不可降级 |
| `approvalTools` | 将指定工具在本机标为 `mandatoryApproval: true`（强制人工审批、`noBatch: true`） |
| `timeoutSec` | 单次工具调用超时上限（`10`–`300` 秒，默认 `90` 秒） |

### Context7 接入提示

Web 控制台内置 **`+ 接入 Context7`** 预设（`https://mcp.context7.com/mcp`，默认 `approvalPolicy: "auto"`）。建议在 [context7.com/dashboard](https://context7.com/dashboard) 创建免费 API Key（`ctx7sk-...`），在控制台弹窗「自定义请求头 (headers)」填写 `context7-api-key: ctx7sk-...` 或 `Authorization: Bearer ctx7sk-...`。

### 配置隔离与 trust 边界

- 首次在 Web 控制台修改 `http`/`sse` 服务时，若客户端原读取仓库根目录 `servers.json`，会自动迁移至 `%USERPROFILE%\.gemini-mcp-hub\servers.json` 原子写入；`env` / `headers` 敏感值仅存本地，控制台仅回显键名。
- 全局重载（空 `serverId`）重新读取磁盘本机 `servers.json` 并按本地配置重启。
- Worker 侧 `_isReadOnlyTool` 依据外部工具声明的 `readOnlyHint` 判断 `readonly` 放行与断线重试资格，属对外部服务声明的信任，不保证外部工具实际无副作用。

---

## 5. 工作区上下文同步（AGENTS / Skills）

默认仅收集已启用工作区内的 `AGENTS.md` / `GUIDE.md` 与 Skills 元数据（最多 50 个 Skills，描述单行截断至 100 字符）。长度上限：单个工作区 `AGENTS.md` 默认截断至 **2,800 字符**（可配范围 `256–6,000`），合并总输出默认 **8,000 字符**（客户端 `client/context-discovery.mjs` 硬上限 **12,000 字符**，Worker `worker/relay-ws-protocol.mjs` 二次防御截断 **12,288 字符**），经脱敏后通过 MCP `initialize.instructions` 返回。

| 环境变量 | 效果 |
| --- | --- |
| `GEMINI_MCP_DISABLE_GLOBAL_CONTEXT=1` | **最高优先级**：强制禁用全局 `~/.agents/AGENTS.md` 与全局 Skills 扫描 |
| `GEMINI_MCP_ENABLE_GLOBAL_CONTEXT=1` | 在未设置禁用变量时，显式开启全局发现 |
| 均未设置（默认） | 仅收集已启用工作区内的允许文件 |

上下文与当前活动连接（`connId` + `workspacesVersion`）绑定；断连、新连接替换、工作区变更、禁用、清空或设备删除时会立即清除持久化旧上下文。

---

## 6. 可选安全与自动化增强（默认关闭）

### 6.1 Windows 隔离 JS 静态检查（`windowsSyntaxCheck`）

适用 **Windows 10+ x64**，利用零 capability AppContainer 执行隔离 JS 静态检查（不运行代码）。

1. 构建到工作区外的可信空目录并核对输出 SHA-256：
   ```powershell
   powershell -NoProfile -File scripts/build-windows-syntax.ps1 -OutputDirectory D:\trusted\gmh-syntax
   ```
2. 合并到位于工作区外的本机 `config.json`：
   ```json
   {
     "windowsSyntaxCheck": {
       "helperPath": "D:\\trusted\\gmh-syntax\\GmhSyntaxCheck.exe",
       "sha256": "<64位小写十六进制SHA256>"
     }
   }
   ```
3. 启用后 `code_diagnostics` 仅运行隔离检查（覆盖 `allowProjectDiagnostics: true`，`disableHostCommands: true` 下仍允许）；输入 ≤ `256 KiB`，`.js` 须有工作区内明确 `type` 的最近 `package.json`。删除该键并重启即可停用。不承诺强隔离或无竞态。

### 6.2 写入前自动语法预检（`preflightEdits`）

仅在本机 `config.json` 设置 `"off"`（默认）/ `"json"` / `"json-js"`（要求 `config.json` 位于所有工作区之外；`"json-js"` 另须有效 `windowsSyntaxCheck`）。

- 在 `write_file`、`edit_file`、`edit_files_batch` 写锁内、落盘前校验最终候选 `Buffer`：`.json` 校验严格 UTF-8 JSON（≤ `2 MiB`），`.js`/`.cjs`/`.mjs` 经隔离助手校验（≤ `256 KiB`）。
- `edit_files_batch` 预检失败整批不写；同批修改 `package.json` 与 `.js` 保守拒绝。
- 错误前缀 `[PREFLIGHT]` 不回显源码或绝对路径；**不等于 `npm test` 或构建通过，也不豁免 `verify` 审批**。设为 `"off"` 并重启停用。

### 6.3 同任务只读短期授权（`taskGrantTools`）

> 仅用于**自带独立传输会话（`X-MCP-Task: new`）的宿主**对自有只读外部 HTTP/SSE 工具减少重复审批；线上实测 Gemini 网页版不发送该请求头且跨轮不复用会话，未证实独占会话前按单次人工审批处理。

- 须在本机 `servers.json` 显式配置 `taskGrantTools` 原名白名单，且满足 `http`/`sse`、`approvalPolicy: "auto"`、非强制审批、`annotations.readOnlyHint === true`（不建议对真实第三方服务默认开启）。
- 会话上限 30 分钟 / 每设备 64 个；管理员需勾选并点击独立「批准并临时授权」按钮建立，5 分钟内最多免批重跑 **3 次**，每设备最多 1 个，完整参数（含 `reason` 与键顺序）逐字一致。详情见 [SECURITY.md](../SECURITY.md#同任务只读短期授权默认关闭仅本地合成验证)。

### 6.4 本机受限测试引擎 `project_test` 与受限项目任务 `allowTaskEdits`

仅适用 **Windows x64 + Node 24.14+**（仅用于本机信任代码，**不能作为运行恶意代码的安全沙箱，不等于 `npm test` 通过**）。

1. 构建独立 helper 到工作区外可信空目录并核对 SHA-256：
   ```powershell
   powershell -NoProfile -File scripts/build-windows-syntax.ps1 -ProjectTest -OutputDirectory C:\trusted\gmh-project-test
   ```
2. 必须显式传 `--servers` 启动（禁自动发现，`config.json` / `servers.json` / `helperPath` 均须在所有工作区外）：
   ```json
   {
     "servers": {
       "unit": {
         "enabled": true,
         "transport": "builtin_test",
         "toolPrefix": "verify__",
         "helperPath": "C:\\trusted\\gmh-project-test\\GmhProjectTest.exe",
         "sha256": "<64位十六进制SHA256>",
         "root": "D:\\ws\\repo",
         "entry": "tests/unit.test.mjs",
         "entrySha256": "<固定入口文件64位十六进制SHA256>",
         "files": ["src/math.mjs"],
         "allowTaskGrant": true,
         "allowTaskEdits": false
       }
     }
   }
   ```
3. **仅测模式（`run_<24hex>`）**：先 `hub_search` 发现工具名，再 `hub_call` 传空参数 `{}`；复测期间允许修改清单内 `files[]`（≤ 16 份 `.mjs`/`.cjs`、单份 ≤ 64 KiB、总载荷 ≤ 256 KiB、超时 100–10000 ms）。
4. **受限项目任务（`allowTaskEdits: true`，挂载 `task_<24hex>`）**：仅限 `Auto` 模式，接收 `{ "files": [{ "path", "expected_sha256", "target", "replacement" }] }`（1–4 项、禁改 `entry`、紧凑 JSON ≤ 16 KiB）；审批前须勾选知情同意（`projectTaskConsent: true`），测试通过且事务落盘成功才返回 `passed`。启用前须先部署新版 Worker 再更新客户端。完整边界见 [SECURITY.md](../SECURITY.md#本机受限测试引擎-project_test默认关闭需本机显式构建启用)。

---

## 7. 低风险自动执行指标与会话探测

控制台顶部「低风险自动执行指标」展示持久化于 DO SQLite（`kv.automation_metrics_v1`）的定长计数：`Auto` 低风险成功率、人工批准与决策分项、排除项计数及统计窗口起止（清空或删除设备清零，无用户/会话标识）。

- **检索会话汇总（`sessionDiscovery`）**：统计 `{ issued, header, validated, firstUse }`，仅作观测汇总，不作对话隔离或授权依据。
- **标准会话探测（`stdSessionProbe`，默认关闭）**：用于采样不发送 `X-MCP-Task: new` 的标准 MCP 宿主是否按对话回传 `Mcp-Session-Id`（`grantEligible: false`，不赋予任何临时授权能力，采样完毕应立即关闭）。

### 轻量化契约与清单切换（S13 / S14 / RTK / Schema Mode）

- **S13 作用域条件读取（`if_sha256` / `read_tag`）**：`read_file` 与 `read_files_batch` 在完整未截断读取时返回带作用域 `read_tag`（`full:<16hex>` 或 `L<start>-<end>:<16hex>`）；复读时传入 `if_sha256`，仅在作用域与 SHA-256 前缀均匹配时返回 `[UNCHANGED] read_tag:... bytes:...`。行切片截断（`200,000` 字符）、字节截断、并发短读或批量整体截断（`240,000` 字符）时不签发或整批剥离；Worker 侧 `worker/relay-retention.mjs` 在任何有损裁剪前统一调用 `stripReadTagsOnTruncation`。
- **S14 统一状态契约（`[edit_status]` / `awaiting_fetch`）**：`client/file-tx.mjs` 在编辑结果附带 `[edit_status]` 状态行（仅 `preflight_conflict`、`verify_failed_rolled_back`、`commit_failed_rolled_back` 允许安全重试，其余结果如 `committed` / `rollback_failed` / `state_unknown` 禁止盲目重试）。网关对审批待批/执行中与转后台任务（`JOB_RUNNING`）统一返回 `outcome: "awaiting_fetch"` 与 `do_not_resubmit: true`。
- **RTK 默认输出压缩**：`run_command` 与 `edit verify` 默认 `compact: true`（`client/command-compact.mjs`）；需完整原始终端输出时显式传 `compact: false`。
- **按设备切换清单模式**：除 MCP URL `?schemaMode=` 与请求头 `X-MCP-Schema-Mode` 外，管理员可通过 `POST /api/admin/devices/:id/schema-mode`（请求体 `{ "mode": "default" | "compat" | "compact" }`）持久切换。

---

## 8. 架构决策记录（ADR）

核心架构取舍与不可逆约束记录在 `docs/decisions/`：

| ADR | 主题 |
| --- | --- |
| [ADR-001](decisions/ADR-001-worker-dual-do-sqlite-wss.md) | Cloudflare Worker + 双 DO SQLite（`RegistryHub`/`RelayHub`）+ WSS 反向隧道 |
| [ADR-002](decisions/ADR-002-local-ceiling-fail-closed-sync.md) | 本机权限上限、fail-closed 启动、单调收窄与 `.git` 加固 |
| [ADR-003](decisions/ADR-003-ephemeral-aes-gcm-approval-storage.md) | HKDF-SHA256 + AES-256-GCM 短期审批暂存与 SQLite 业务审计分离 |
| [ADR-004](decisions/ADR-004-file-tx-cas-checkpoints-edit-status.md) | 5 MiB CAS 快照、事务性文件编辑与统一 `[edit_status]` 契约 |
| [ADR-005](decisions/ADR-005-layered-tool-schema-and-conditional-read.md) | 分层工具清单（14 / 12 / 19）、S13 作用域条件读取与 RTK 默认压缩 |
| [ADR-006](decisions/ADR-006-windows-appcontainer-helpers.md) | 工作区外 SHA-256 固定的 Windows 零权限 AppContainer 助手 |
| [ADR-007](decisions/ADR-007-task-grant-vs-std-session-probe.md) | 显式同任务短期授权（`X-MCP-Task: new`）与只观测标准会话探测分离 |

---

## 9. 完整本地测试命令

在独立测试目录用 `node scripts/init-test-vars.mjs` 生成随机的本地测试凭据。检查已有的 `.dev.vars` 只包含测试值，再运行以下命令。

| 命令 | 覆盖范围 |
| --- | --- |
| `npm test` | 资产同步校验 + 全部 42 项回归套件（含权限上限、审批完整性、紧急停止、同任务授权、安全/协议/Hub/E2E、Chromium 控制台、Windows 隔离检查、项目预检、`project_test`/`task_`、Worker 预算、命令压缩、S12–S14 轻量化及 Batch 1/2 安全与性能回归） |
| `npm run check:worker-size` | Wrangler 本地 dry-run 递归校验 minify 后 Worker JS/MJS 体积（`<=256 KiB` 通过、`256–320 KiB` 告警、`320–384 KiB` 需复核文件、`>=384 KiB` 失败） |
| `npm run test:maintenance` | 域名策略同源性、超时预算、Node 版本与 Schema/README 一致性 |
| `npm run test:features` | Everything/Spotlight 检索、`code_diagnostics` 与工作区上下文注入 |
| `npm run test:safety` | 文件事务、路径锁、崩溃恢复、5 MiB 安全快照、H1–H3、删前复核与 CAS 淘汰 |
| `npm run test:protocol` | 回滚真值、批回滚、取消、MCP JSON-RPC、超时升级与 H4/P2 回归 |
| `npm run test:regressions` | H1–H4、P2 与第三轮独立复审专项回归 |
| `npm run test:hub` | Hub 聚合与外部 MCP 传输测试 |
| `npm run test:e2e` | Worker + 本地客户端全链路 E2E 测试 |
| `npm run test:browser` | 真实 Chromium 控制台多设备切换、批量回滚、紧急停止与同任务授权 E2E |
| `npm run sync:assets` | 从 `shared/domain-policy.mjs` 同步 `public/domain-policy.js` |
