# ADR-002: 本机权限上限、Fail-Closed 启动与 `.git` 加固

## Status
Accepted

## Date
2026-12-25

## Context
远程 Web 控制台允许动态调整工作区启用状态、只读属性与写入规则。若远程网关被攻破或误操作，或客户端重连时收到乱序旧配置，可能导致未授权目录暴露或权限被远端放大。此外，工作区文件沙箱无法阻止被授权的宿主命令逃逸，而允许直接写入 `.git/` 或通过 `git_diff` 触发仓库配置的过滤器/钩子会在只读审查时导致任意代码执行。

## Decision
1. **Fail-Closed 启动**：本地客户端在收到当前连接的有效 `sync_config` 前保持 `mode: "readonly"`、`workspaces: []`（`client/index.mjs`）。
2. **本机权限上限与单调收窄**：`client/local-authority.mjs` 将本机配置（`--workspaces-file` → `--workspace` → `config.json` `workspaces` → `[defaultWorkspace]`）冻结为不可变上限。远端 `sync_config` 仅可在上限内**收窄**（空数组 `[]` 保留空权限），拒绝越界、控制字符、ADS、设备前缀、`..`、尾随点空格、别名及符号链接/Junction 逃逸，且绝不放宽本机 `readOnly`、`allowedWriteGlobs` 或 `forbiddenPaths`。
3. **`connId` + `workspacesVersion` 校验**：网关与客户端同步配置及工作区上下文均绑定活动连接 `connId` 与单调递增 `workspacesVersion`，丢弃迟到旧消息与断连残留上下文。
4. **`.git` 写删保护与 `git_diff` 加固**：
   - `client/sandbox.mjs`（`intent === "write"`）直接拒绝写入、删除或还原任意 `.git` 路径段；`shared/sensitive.mjs` 将 `.git/{config,config.worktree,hooks,modules,credentials}`（含 `config.*`/`config~*`）列为敏感路径。
   - `client/tools.mjs` 的 `git_diff` 注入 `core.fsmonitor=false`、`core.hooksPath=/dev/null`、`core.sshCommand=false`、`core.askPass=false`、`core.pager=cat`，解析 `.git/config`、`config.worktree` 及 `commondir` 置空全部 `filter.<name>.*`，遇到 `[include]`/`[includeIf]` 或不可解析/不安全的 `filter` 段时 fail-closed 拒绝执行。
5. **明确区分工作区围栏与 OS 进程隔离**：内置文件工具受规范路径与写围栏约束，但获准执行的 `run_command` / `edit verify` 仍以本机进程权限运行（`system_info` 返回 `hostShellIsolated: false`）；需完全阻断宿主进程时在本机启用 `disableHostCommands: true`（远端不可覆盖）。

## Alternatives Considered

### 允许远端控制台自由新增工作区与切换宿主开关
- 优点：配置便捷。
- 缺点：一旦网关或管理员会话沦陷，攻击者可直接挂载用户主目录或打开宿主命令执行。
- 拒绝理由：违反本机主权原则，客户端须拥有不可被远端突破的本地上限。

### 将 `.git` 整体视为敏感目录或完全禁用 `git_diff`
- 优点：规则更简单。
- 缺点：会阻断只读项目预检（读取 `.git/HEAD` 与引用）以及正常的差异审查工作流。
- 拒绝理由：改为阻断 `.git` 写删 + 保护内部敏感配置 + `git_diff` 显式禁用钩子/过滤器与 `include` fail-closed，兼顾安全与可用性。

### 声称文件沙箱等价于 OS 沙箱
- 优点：宣传更省事。
- 缺点：与实际威胁模型不符，误导管理员放开 `run_command`。
- 拒绝理由：明确暴露 `hostShellIsolated: false`，仅对隔离 JS 检查与 `project_test` 引入单独 AppContainer helper（见 ADR-006）。

## Consequences
- 过去仅在 Web 控制台新增的多根工作区，升级后须在本机 `config.json` 补齐 `workspaces` 或改用 `--workspaces-file`。
- 使用 `[include]`/`[includeIf]` 的仓库无法运行 `git_diff`（需在安全前提下移除或手动审查），换取无隐式外部过滤脚本执行。
- 远端被入侵时仍无法突破本机工作区上限或关闭 `disableHostCommands`，但若设备本身允许 `Auto`/`Bypass` 执行普通命令，仍应按宿主进程权限评估风险。
