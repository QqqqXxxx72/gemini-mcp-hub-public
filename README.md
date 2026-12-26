# GeminiMcpHub

基于 **Cloudflare Workers + Durable Objects** 与本地 **Node.js (≥ 22.12.0)** 客户端的自托管远程 MCP Hub 网关。让 **Gemini 网页版与桌面端** 通过固定公网 HTTPS 地址，安全访问本机工作区文件、终端命令、浏览器自动化及外部 MCP 服务。

```mermaid
flowchart LR
  G["Gemini 网页版 / 桌面端"] -->|HTTPS + OAuth 2.1| W["Cloudflare Worker + Durable Objects (审批队列 / 控制台 / 策略)"]
  W <-->|WSS 长连接| C["本地 Node.js 客户端"]
  C --> FS["内置工具 (工作区 / Git / 诊断 / 命令)"]
  C --> BR["浏览器引擎 (Playwright / 可选 ego)"]
  C --> MCP["外部 MCP 聚合 (STDIO / HTTP / SSE)"]
```

---

## 核心特性

- **精简高效的内置工具集**：19 个内置能力默认收口为 **14 个**工具清单（`< 10 KiB`），支持 `search_batch` 统一检索/列目录、`read_file` / `read_files_batch` 带作用域条件读取（`if_sha256`）、`edit_files_batch` 跨文件事务编辑与 5 MiB 自动安全快照（支持 `checkpoints` 的 `restore_batch` 整批恢复），以及约 38 秒慢调用自动转后台（`JOB_RUNNING` + `job_status`）。
- **多层权限与紧急制动**：OAuth 2.1 + 2 分钟一次性配对码绑定；支持 `ReadOnly` / `Auto` / `Bypass` 策略热切与**按设备一键紧急停止锁**；本机配置定义工作区范围上限（远端控制台只能收窄），内置敏感路径屏蔽与凭据规则脱敏。
- **按需浏览器自动化（默认关闭）**：内置进程内 `playwright-core`（支持持久化独立 Chrome 或手动 CDP 附着），并可选并存接入受控 `ego-browser`，强制域名拦截与高危操作人工审批。
- **外部 MCP 聚合与按需目录**：支持在 Web 控制台热管理 STDIO / Streamable HTTP / Legacy SSE 服务，内置 **Context7** 预设，提供 **Catalog 模式**（`hub_search` / `hub_call`）减少模型上下文占用。
- **工作区上下文注入**：默认仅读取已启用工作区内的 `AGENTS.md` / `GUIDE.md` 与 Skills 元数据（不扫描用户主目录全局文件），经脱敏截断后注入会话指令。

---

## 快速开始

### 环境要求

- **Node.js** `>= 22.12.0`
- **Cloudflare 账号**（Free 套餐即可运行 Workers 与 Durable Objects）
- **Google Chrome**（仅启用 Playwright 浏览器自动化时需要）

### 1. 克隆并安装依赖

```powershell
git clone https://github.com/QqqqXxxx72/gemini-mcp-hub-public.git
cd gemini-mcp-hub-public
npm ci --ignore-scripts
```

只使用内置工具时无需创建 `servers.json`。需要浏览器或外部服务时，在所有授权工作区之外保存配置，保留已经存在的配置。

```powershell
$state = Join-Path $HOME '.gemini-mcp-hub'
New-Item -ItemType Directory -Force -Path $state | Out-Null
$servers = Join-Path $state 'servers.json'
if (-not (Test-Path -LiteralPath $servers)) {
    Copy-Item -LiteralPath servers.example.json -Destination $servers
}
```

### 2. 部署 Cloudflare Worker

先确认目标 Cloudflare 账号和 `wrangler.jsonc` 中的 Worker 名称，避免覆盖已有服务。为下面三项分别生成不同的高熵随机值，`SESSION_SECRET` 至少 32 个字符。生产环境禁用示例值和测试值。

```powershell
npx wrangler login
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put CLIENT_TOKEN
npx wrangler secret put SESSION_SECRET
npm run deploy:worker
```

部署完成后会得到固定公网地址，例如 `https://gemini-mcp-hub.<你的子域>.workers.dev`。

### 3. 启动本地客户端

首次注册时，在本机交互终端运行以下命令。按提示输入自己的 HTTPS Worker 地址、`CLIENT_TOKEN`、设备别名和一个低敏工作目录。不要在命令行参数、截图或支持工单中放入令牌。

```powershell
node client/index.mjs
```

注册凭据保存在 `%USERPROFILE%\.gemini-mcp-hub\config.json`。**新注册设备默认网关模式为 `ReadOnly`（fail-closed）**，仅允许只读检查；核对工作区后再在 Web 控制台切换至 `Auto` 以启用写入与受控命令（已有实例保留已保存模式不变）。`gatewayToken`、`deviceSecret`、`oauth_clients.client_secret` 与 `oauth_codes.code` 在网关 SQLite 中均以单向 SHA-256 哈希落盘，仅在创建或轮换时显示一次；启动后使用终端中的 **MCP URL** 与控制台生成的 **2 分钟一次性配对码**接入宿主。

日常启动会复用已保存的配置。若要改用 Windows 后台守护方式，先停止前台客户端，再使用以下命令。

| 命令 | 说明 |
| --- | --- |
| `npm run client:start` | 后台静默启动（自动检测并启用 `--use-system-ca`） |
| `npm run client:status` | 查看运行状态、在线情况与工具数 |
| `npm run client:restart` | 重启后台客户端 |
| `npm run client:stop` | 停止后台客户端并清理子 MCP 进程树 |
| `npm run autostart:install` | 注册 Windows 开机自启任务 `GeminiMcpHubClient` |

### 4. 接入 Gemini 网页版与桌面端

1. 打开 [gemini.google.com](https://gemini.google.com)，进入 **关联应用 → + 自定义**（`Customize → Connectors → + Custom`）。
2. 填入本地客户端输出的 **`MCP URL`**：`https://gemini-mcp-hub.<你的子域>.workers.dev/mcp/<deviceId>`。
3. 确认授权页属于自己的 Worker，核对客户端和回调域名，输入控制台生成的 **2 分钟一次性配对码**，点击 **授权连接**。
4. 完成后回到 **Gemini 桌面端** 刷新即可同步使用。

---

## 内置工具与清单模式

### 工具清单模式

| 模式 | 内置工具数 | 适用场景 |
| --- | ---: | --- |
| `default` | **14** | 默认推荐：合并搜索/列目录与编辑入口，保留 Git 差异、代码大纲与诊断 |
| `compat` | 19 | 兼容旧宿主，列出全部旧名称（`grep_search`、`find_files`、`project_tree`、`list_dir`、`edit_file`） |
| `compact` | 12 | 极简模式：进一步隐藏 Git 差异、代码大纲与诊断 |

可通过 MCP URL 参数 `?schemaMode=compat` 或请求头 `X-MCP-Schema-Mode` 切换；隐藏的旧工具名仍可直接调用，权限校验不变。

### 核心工具分类（`default`）

| 分类 | 工具 | 核心能力 |
| --- | --- | --- |
| 读取 | `read_file`、`read_files_batch` | 单文件或并发 1–10 文件读取；支持传入带作用域 `read_tag` 的 `if_sha256` 条件读取（未变更返回 `[UNCHANGED]`） |
| 检索 | `search_batch` | 单次并发最多 8 组查询，统一覆盖 `grep`（分组紧凑输出）、`find`（支持 Everything / Spotlight 加速）、`tree` 与 `list` |
| 写入与事务 | `write_file`、`edit_files_batch`、`delete_file`、`checkpoints` | 1–10 文件全量预检、CAS 指纹防覆盖、内联 `verify` 与 `rollback_on_fail`、≤ 5 MiB 自动安全快照及 `restore` / `restore_batch` |
| 诊断与信息 | `git_diff`、`code_outline`、`code_diagnostics`、`system_info` | 静态语法/项目诊断（默认仅静态 `node --check`）、代码大纲、Git 差异与宿主/项目只读元数据 |
| 命令与编排 | `run_command`、`batch_tools`、`job_status` | 受控命令执行、最多 12 步复合编排；超过约 38 秒自动升格为 `JOB_RUNNING` 后台任务并由 `job_status` 查询/取消 |

---

## 浏览器自动化与外部 MCP

所有浏览器与外部示例服务在 [servers.example.json](servers.example.json) 中**默认关闭（`enabled: false`）**，按需在本机 `servers.json` 或 Web 控制台启用。

| 能力 | 默认状态 | 适用方式 |
| --- | --- | --- |
| **Playwright 独立 Chrome**（`pw__`） | 关闭 | 进程内 `playwright-core`，独立持久化 Profile（`${STATE_DIR}/pw-profile`），启用后默认 `approvalPolicy: "auto"` |
| **Playwright CDP 附着**（`pw__`） | 关闭 | 运行 `scripts/launch-debug-chrome.ps1` 手动登录后启用 `playwright_cdp` 接管 |
| **可选 `ego-browser`**（`ego__`） | 关闭 | 8 个受控工具，全部强制人工审批；须显式本机资料授权，支持与 Playwright 并存 |
| **Context7 / 自定义外部 MCP** | 关闭 | Web 控制台一键 `+ 接入 Context7`，或配置 STDIO / HTTP / SSE 与 Catalog 目录模式 |

> 详细配置字段、域名白名单、`ego-browser` 资料授权及高级脚本开关请参阅 [docs/ADVANCED.md](docs/ADVANCED.md#3-浏览器自动化模式详解)。

---

## 安全与权限边界（速览）

- **工作区围栏 ≠ 系统沙箱**：内置文件工具受规范路径与工作区只读/写围栏保护；但获准执行的 `run_command` / `edit verify` 仍以本机客户端进程权限运行（`hostShellIsolated: false`）。需要完全禁用宿主命令时可在本机启用 `--disable-host-commands`。
- **`ReadOnly` vs 紧急停止锁**：`ReadOnly` 仅禁止写入、删除与非严格只读命令；Web 控制台顶部的**停止全部自动化**会持久化拦截该设备的全部工具调用（含只读与外部工具）并撤回待审批，须人工确认后恢复至 `ReadOnly`。
- **浏览器安全默认**：对 Playwright 而言，`allowedDomains: []` 不等于“仅允许可信站点”，如需白名单请同时开启 `strictAllowlist: true` 并配置 `allowedDomains`，并始终使用独立 Profile。
- **默认保守策略**：项目自带外部诊断器（`allowProjectDiagnostics`）、全局上下文扫描、同任务短期授权（`taskGrantTools`）、写入前预检（`preflightEdits`）及受限测试引擎（`project_test`）均默认关闭。

完整安全策略、审批留存机制与可选增强模块说明见 [SECURITY.md](SECURITY.md) 与 [docs/ADVANCED.md](docs/ADVANCED.md)。

---

## 本地验证与测试

在独立测试副本中运行 `node scripts/init-test-vars.mjs`，脚本会在该副本的仓库根目录生成随机 `.dev.vars`，已有文件不会被覆盖。运行测试或 `wrangler dev` 时不要使用生产凭据。完整 Windows 回归需要已安装 Chrome 或 Edge。

```powershell
npm test                  # 资产同步校验 + 全部 42 项离线/E2E/Chromium 回归套件
npm run check:worker-size # 本地 dry-run 校验 Worker minify 产物体积预算
npm run test:maintenance  # 域名策略、超时预算、版本与 Schema/README 一致性
npm run test:safety       # 文件事务、路径锁、崩溃恢复、5 MiB 安全快照与 CAS 回归
npm run test:e2e          # Worker + 本地客户端全链路 E2E 测试
npm run test:browser      # 真实 Chromium Web 控制台回归测试
npm run sync:assets       # 同步 shared/domain-policy.mjs -> public/domain-policy.js
```

更多单模块测试命令与运维说明见 [docs/ADVANCED.md](docs/ADVANCED.md#9-完整本地测试命令)。

---

## 相关文档与许可证

- **进阶配置与运维参考**：[docs/ADVANCED.md](docs/ADVANCED.md)（多根工作区、升级顺序、浏览器详解、`servers.json` 字段、可选安全模块与指标）
- **架构决策记录（ADR）**：[docs/decisions/](docs/decisions/)（ADR-001 至 ADR-007 核心设计取舍与不可逆约束）
- **Agent 协作约束与模块地图**：[AGENTS.md](AGENTS.md)
- **安全策略与边界说明**：[SECURITY.md](SECURITY.md)
- **开源协议**：[LICENSE](LICENSE)
