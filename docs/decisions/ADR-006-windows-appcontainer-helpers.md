# ADR-006: 工作区外 SHA-256 固定的 Windows 零权限 AppContainer 助手

## Status
Accepted

## Date
2026-12-25

## Context
项目核心运行基线为 Node.js `>= 22.12.0`（跨平台）。但两个可选高敏能力需要比普通宿主 `node --check` / `npm test` 更收敛的执行边界：
1. `windowsSyntaxCheck`（及 `preflightEdits: "json-js"`）：在不执行代码的前提下静态校验 `.js`/`.cjs`/`.mjs` 候选内容；
2. `project_test`（及可选 S11 `allowTaskEdits` / `task_<24hex>`）：对本机显式登记的固定测试入口与实现文件清单执行内存级快速测试。

直接依赖宿主 Node CLI、任意工作区内二进制或 Node `--permission` 单独防线，容易受到工作区文件篡改、配置投毒或子进程派生风险影响。

## Decision
引入两个默认关闭、仅限本机显式构建并由 `sha256` 固定的独立 Windows helper（`scripts/build-windows-syntax.ps1` 构建）：
1. **`GmhSyntaxCheck.exe`（Windows 10+ x64）**：运行零 capability AppContainer + 禁 breakaway 的 Job + `process.execPath` 固定 stdin 模式（输入 ≤ `256 KiB`，超长错误无法提取行号则失败），覆盖 `allowProjectDiagnostics: true` 并在 `disableHostCommands: true` 下仍可用；`system_info` 仅返回 `windowsSyntaxCheckEnabled` 布尔值。
2. **`GmhProjectTest.exe`（独立要求 Windows x64 + Node 24.14+）**：
   - 将嵌入的 `client/windows/project-test-runner.js` 作为资源打包（利用 Node 24.14+ 能力），在零 capability AppContainer + `ActiveProcessLimit=1` + `256 MiB` Job 内存上限 + 固定 stdin 虚拟模块内执行（`<= 16` 份 `.mjs`/`.cjs`、单份 ≤ `64 KiB`、总载荷 ≤ `256 KiB`、`100`–`10000` ms），Node `--permission` 仅作纵深防御。
   - **为何核心仍维持 Node `>= 22.12.0`**：`test/maintenance.test.mjs` 的兼容性门禁禁止在除 `client/windows/project-test-runner.js` 外的任何宿主模块使用 `module.registerHooks`（核心仍用 `module.register()`），确保普通用户无需升级至 Node 24.14+ 即可运行主客户端与全部核心工具。
3. **部署与信任前提**：`config.json`、`servers.json` 与 helper 可执行文件必须均位于所有本机 MCP 工作区（含已禁用条目）之外的可信用户目录；`project_test` 仅接受显式 `--servers <路径>` 启动（禁自动发现），每次调用复核 helper 路径无重解析点与 `sha256` 哈希。
4. **S11 `allowTaskEdits` / `task_<24hex>` 边界**：默认 `false`；显式启用且 `files[]` 非空时额外挂载 `task_<24hex>`（仅 `Auto` 模式，1–4 个清单内文件、禁改 `entry`、紧凑 JSON ≤ `16 KiB`、`expected_sha256` 16 或 64 位小写 hex 升级为完整 CAS、`projectTaskConsent: true` 显式知情同意），测试通过且事务落盘成功才返回 `passed`。

## Alternatives Considered

### 将全仓库基线强升至 Node 24.14+
- 优点：少一条平台版本分支。
- 缺点：破坏既有 Node 22.12+ 部署与 Wrangler 最低版本对齐，为默认关闭的可选测试功能增加全体用户升级负担。
- 拒绝理由：将 Node 24.14+ 限制收敛到 `client/project-test.mjs` 与内嵌资源，核心保持 Node `>= 22.12.0`。

### 允许远程控制台配置 helper 路径或 `allowTaskEdits`
- 优点：免去改本机配置文件。
- 缺点：远程控制面沦陷即可指向工作区内恶意二进制或篡改受信任编辑作用域。
- 拒绝理由：helper 路径、哈希、`builtin_test` 及 `allowTaskEdits` 属本机不可变信任根，远程只读。

### 把 `project_test` 包装成“任意恶意代码安全沙箱”
- 优点：宣传范围更宽。
- 缺点：无法保证零内核逃逸、零竞态或完全替代完整构建验证。
- 拒绝理由：文档与 UI 明确声明仅用于本机信任代码、结果仅供参考、不等于 `npm test` 通过。

## Consequences
- 每次重编 helper 后必须重新核对并更新本机配置中的 `sha256`，否则调用直接 fail-closed 拒绝。
- 启用 `task_<24hex>` 前必须先部署新版 Worker，再更新并重启客户端（旧 Worker 拒收未知 `task_` 名，新客户端拒收缺 `projectTaskConsent === true` 的载荷）。
- 不提供强隔离、绝对安全或无竞态承诺；关闭方式为移除配置项并重启客户端。
