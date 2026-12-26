<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo.svg" />
    <img src="docs/assets/logo.svg" alt="GmnPort" width="280" height="76" />
  </picture>
</p>

<p align="center">
  <strong>GmnPort</strong> — 把本机工作区、终端、浏览器与外部 MCP 安全接入 Gemini 网页版与桌面端。
</p>

<p align="center">
  <em>自托管 Cloudflare Workers · OAuth 2.1 + 审批闸门 · 一键急停 · CAS 事务回滚 · 零打包 Web 控制台</em>
</p>

<p align="center">
  <strong>简体中文</strong> ·
  <a href="README.en.md">English</a> ·
  <a href="docs/ADVANCED.md">进阶配置</a> ·
  <a href="SECURITY.md">安全边界</a> ·
  <a href="docs/decisions/">架构决策</a> ·
  <a href="CHANGELOG.md">更新日志</a>
</p>

<p align="center">
  <a href="https://github.com/QqqqXxxx72/gmnport/actions/workflows/ci.yml"><img src="https://github.com/QqqqXxxx72/gmnport/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/version-v1.0.0-47C6FF?style=flat-square" alt="Version v1.0.0" />
  <img src="https://img.shields.io/badge/node-%3E%3D%2022.19.0-339933?style=flat-square" alt="Node >= 22.19.0" />
  <img src="https://img.shields.io/badge/Cloudflare_Workers-Free_Tier-F38020?style=flat-square" alt="Cloudflare Workers Free" />
  <img src="https://img.shields.io/badge/tests-42_suites-1F3FFF?style=flat-square" alt="Tests 42 suites" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0F1E34?style=flat-square" alt="License MIT" /></a>
</p>

---

<p align="center">
  <img src="docs/assets/console-preview.png" alt="GmnPort Web 控制台预览（合成演示数据）" width="100%" />
</p>

<p align="center">
  <sub>零打包 <strong>Night Halftone</strong> 液态玻璃 Web 控制台（100% 合成演示数据，运行态界面仍保留旧名 <code>GeminiMcpHub</code> 标题以保持兼容）。</sub>
</p>

> [!IMPORTANT]
> - **前置条件**：需要 **Node.js `>= 22.19.0`** 与一个 **Cloudflare 账号**（Free 套餐即可运行 Workers 与 Durable Objects SQLite）。可选 `project_test` 需要 Windows x64 + Node 24.14+。
> - **默认只读（fail-closed）**：新注册设备默认处于 **`ReadOnly`** 模式，仅允许只读检查；核对工作区后再在控制台手动切到 `Auto` 以启用写入与受控命令。
> - **权限边界**：工作区文件围栏**不是**操作系统级进程沙箱。获准执行的 `run_command` / `edit verify` 仍以本机客户端进程权限运行（`hostShellIsolated: false`）；如需彻底禁用宿主命令，请在本机启用 `--disable-host-commands`。

---

## 为什么用 GmnPort？

想让 Gemini 网页版或桌面端直接帮你读代码、改文件、跑命令、查文档甚至操作浏览器，但又不想把整台电脑的权限毫无防备地交出去，也不想折腾公网 IP、内网穿透或付费服务器？

**GmnPort** 是一个让你自己掌控的个人 MCP 网关。你只需把网关免费部署到自己的 Cloudflare 账号，再在本机启动客户端，就能通过反向长连接把本地目录、终端、浏览器与外部 MCP 工具安全接入 Gemini——**所有高危操作都看得见、拦得住、撤得回**：

- **默认只读，高危操作由你拍板**：新设备连上后默认只允许查看，不会擅自改删文件；核对好开放目录后再手动开启写入。执行高危命令、删除文件或调用敏感工具时，都会弹到 Web 控制台等你确认；发现异常，点一下顶部「停止全部自动化」即可立刻全局叫停并撤回待批操作。
- **放心批量改代码，改错随时回滚**：支持一次并发读多份文件、全仓极速搜索，并带自动校验地批量修改代码；每次改写前自动生成安全快照，不满意随时在控制台单文件或整批回滚（`restore_batch`）。
- **更省上下文，慢命令不卡死**：没改过的文件复读自动跳过正文，冗长的构建和测试日志自动精简输出；运行超过 38 秒的慢命令会自动转到后台任务（`JOB_RUNNING`）继续跑，避免超时后反复重复提交。
- **手机与电脑都能管，按需扩展浏览器与外部工具**：打开专属的 Web 控制台即可实时看状态、点审批、查命令与文件 Diff 记录；还可以按需开启独立环境的浏览器自动化（默认关闭、自动拦截内网地址），或一键接入 Context7 等外部 MCP 工具查最新文档，按需调用不塞满上下文。
- **免费自托管，密钥握在自己手里**：可直接运行在 Cloudflare Workers Free 套餐，无需第三方中转；通过 OAuth 2.1 与 2 分钟一次性配对码接入 Gemini，设备密钥与令牌全部单向哈希保存，不留明文。

---

## 功能详解

GmnPort 由 **自托管 Cloudflare Worker（双 Durable Object SQLite）**、**本地 Node.js 客户端** 与 **零打包 Web 控制台** 组成，通过反向 WSS 长连接把本机开发与自动化能力安全桥接到 Gemini 网页版与桌面端。

### 1. 文件读取、批量检索与事务级编辑

- **作用域条件读取（`if_sha256` / `read_tag`）**：`read_file` 与 `read_files_batch`（单次并发 1–10 文件）在完整未截断读取时签发带作用域指纹 `read_tag`（`full:<16hex>` 或 `L<start>-<end>:<16hex>`）。模型复读时携带 `if_sha256`，内容未变直接返回 `[UNCHANGED]` 短回执以节省上下文；一旦发生裁剪或截断，客户端与 Worker 自动剥离 `read_tag` 防止错配。
- **并发批量检索（`search_batch`）**：单次最多并发 8 组查询，统一整合 `grep`、`find`（自动利用 Windows Everything / macOS Spotlight 加速）、`tree` 与 `list`，全程遵循工作区边界并过滤 `.env`、`servers.json`、`.git/config` 等敏感路径与越界符号链接。
- **事务编辑、CAS 防覆盖与 5 MiB 安全快照**：`edit_files_batch` 支持 1–10 文件全量预检、CAS 指纹防并发覆盖、内联 `verify` 校验与 `rollback_on_fail` 自动回滚；落盘前自动保存 ≤ 5 MiB 安全快照，支持通过 `checkpoints` 执行单点 `restore` 或整批 `restore_batch`。所有编辑统一返回 `[edit_status]` 状态行，明确区分可安全重试与禁止盲目重试的终态。
- **代码大纲、静态诊断与加固 `git_diff`**：`code_outline` 提取符号结构；`code_diagnostics` 默认仅运行受信任静态 `node --check`（仅在显式开启本机 `allowProjectDiagnostics` 后才运行项目 `tsc`/`eslint`/`ruff`）；`git_diff` 强制关闭 `hooks`/`fsmonitor`/`ssh`/`filter` 防仓库配置注入；`system_info` 可选 `project_path` 在不拉起子进程的前提下只读预检 `.git/HEAD` 与 `package.json`/lockfile 依赖一致性。

### 2. 受控命令、输出压缩与长任务自动后台化

- **字面只读白名单（无 Shell 执行）**：`pwd`、`whoami`、`hostname`、`node -v`、简单字面 `echo` 及无开关 `ls`/`dir` 统一由 Node 内置 API 实现（不拉起系统 Shell），在 `ReadOnly` / `Auto` 下安全直行；其余命令均按模式进入人工审批。
- **RTK 紧凑输出（默认 `compact: true`）**：`run_command` 与 `edit verify` 内置零依赖输出压缩器，自动折叠冗余构建/测试噪声以节省上下文；排障需要原始日志时显式传入 `compact: false` 即可。
- **复合编排与长任务升格（`JOB_RUNNING`）**：`batch_tools` 支持最多 12 步顺序或并发编排；`run_command`、`batch_tools` 等调用超过约 38 秒时自动升格为后台 `JOB_RUNNING` 任务，返回 `outcome: "awaiting_fetch"` 与 `do_not_resubmit: true` 回执防止重复触发，随后通过 `job_status` 轮询结果或主动取消。

### 3. 多层安全治理、本机上限与零明文凭据

- **三档网关策略 + 按设备一键急停**：新注册设备默认 `ReadOnly`（fail-closed）；核对工作区后可在控制台切换 `Auto`（只读放行、高危写入/命令审批）或 `Bypass`（跳过普通审批，**绝不降级强制审批工具**）。顶部**停止全部自动化**会在网关持久化停止锁，拦截含只读与外部工具在内的全部调用并撤回待批，断线重连不会自动解除，须人工点击**恢复（进入只读）**。
- **本机硬上限与单调收窄**：通过本机 `config.json` 或 `--workspaces-file` 声明多根工作区与 `disableHostCommands` / `allowProjectDiagnostics` 上限；远端 Web 控制台只能在上限内收窄（启用/禁用、设为只读、追加 `allowedWriteGlobs` / `forbiddenPaths`），不可越权放宽；强制阻断 `.git` 写入、NTFS ADS 与符号链接逃逸。
- **OAuth 2.1 + SHA-256 凭据哈希 + 密文短期审批**：接入采用 OAuth 2.1 与 2 分钟一次性配对码绑定；DO SQLite schema v4 对 `gatewayToken`、`deviceSecret`、`client_secret`、`oauth_codes`、`oauth_tokens` 与 `refresh_token` 统一单向 **SHA-256 哈希落盘**（明文仅创建/轮换时显示一次，拒绝 `sha256:` pass-the-hash）。5 类待批原始可执行载荷经 HKDF-SHA256 + AES-256-GCM 密文暂存（10 分钟 TTL），消费、拒绝、断连或急停即刻销毁。
- **规则脱敏与占位符防回写**：工具输出、诊断信息、审计日志（`0o600`）与初始上下文统一执行凭据脱敏，并拦截将新引入 `[REDACTED]` 占位符误写回代码文件的操作。

### 4. 零打包液态玻璃 Web 控制台

- **无构建直出、双端自适应**：纯原生 ES Modules + CSS 零打包部署，基于 **Night Halftone** 液态玻璃视觉与中文防伪粗体排版规范，覆盖 `320px–1920px` 桌面与移动视口。
- **实时运维与审计闭环**：通过 WSS 实时推送设备在线状态、待审批高危操作（含 Diff 展开、桌面通知、批准/拒绝与批次回滚）、最近命令审计与文件变更 Diff 搜索筛选、工作区围栏与域名黑白名单管理、外部 MCP 热配置、2 分钟配对码、设备密钥轮换以及持久化于 DO SQLite 的**低风险自动执行指标**。

### 5. 浏览器自动化、外部 MCP 聚合与作用域上下文

- **双浏览器引擎（默认关闭）**：内置进程内 `playwright-core`（稳定版 `1.66.1`，支持独立持久化 Profile `${STATE_DIR}/pw-profile` 或手动登录后的 CDP 附着），默认拦截私网/回环/元数据 IP 并带短 TTL DNS 校验，保留 `browser_evaluate` 强制审批；可选并存受控 `ego-browser`（8 工具全强制审批、显式本机资料授权，登录/验证码/2FA 通过 `handoff` / `resume` 交由真人完成）。
- **外部 MCP 聚合与 Catalog 省上下文模式**：支持 `STDIO`（限本机 `servers.json`）、`Streamable HTTP` 与 `Legacy SSE`（控制台热管理），内置一键 **Context7** 预设；支持 **Catalog 目录模式**（仅暴露 `hub_search` / `hub_call` 按需检索）与 **Direct 直出模式**切换，支持按服务设置 `auto` / `bypass` / `always` 审批策略、工具黑白名单与域名围栏。
- **作用域受控的上下文注入**：默认仅收集已启用工作区内的 `AGENTS.md` / `GUIDE.md` 与 Skills 元数据（不扫描用户主目录全局文件），经脱敏截断后通过 `initialize.instructions` 注入，断连或工作区变更即清理持久化缓存。

### 6. 可选进阶安全模块（默认关闭）

以下增强模块默认关闭，按需在本机显式配置启用，详见 [docs/ADVANCED.md](docs/ADVANCED.md#6-可选安全与自动化增强默认关闭) 与 [SECURITY.md](SECURITY.md)：

| 可选模块 | 适用环境 | 核心作用 |
| --- | --- | --- |
| **`windowsSyntaxCheck`** | Windows 10+ x64 | 工作区外 SHA-256 固定的零权限 AppContainer 助手（`GmhSyntaxCheck.exe`），不经宿主 Shell 执行 JS/ESM 静态语法检查 |
| **`preflightEdits`** | 全平台（`json`）/ Windows（`json-js`） | 在写锁落盘前预检候选 JSON/JS 语法，`edit_files_batch` 预检失败整批不写 |
| **`project_test` / `allowTaskEdits`** | Windows x64 + Node 24.14+ | 受限独立测试助手（`GmhProjectTest.exe`），在显式文件清单内执行固定入口测试或“知情同意 + 测试通过才落盘”的受限任务编辑 |
| **`taskGrantTools`** | 支持 `X-MCP-Task: new` 的独占会话宿主 | 对显式白名单内的只读外部 HTTP/SSE 工具建立可撤销的 `1+3`（5 分钟）同任务免批复用 |

---

## 架构总览

```mermaid
flowchart LR
  G["Gemini 网页版 / 桌面端"] -->|HTTPS + OAuth 2.1| W["Cloudflare Worker<br/>RegistryHub / RelayHub DO SQLite"]
  U["管理员浏览器"] -->|HTTPS + 会话 Cookie| W
  W <-->|WSS 反向长连接| C["本地 Node.js 客户端<br/>本机上限 / 审批校验 / 脱敏"]
  C --> FS["内置工具 (事务编辑 / 检索 / Git / 命令)"]
  C --> BR["浏览器引擎 (Playwright / 可选 ego)"]
  C --> MCP["外部 MCP 聚合 (STDIO / HTTP / SSE)"]
```

---

## 快速开始

### 1. 克隆仓库并安装依赖

```powershell
git clone https://github.com/QqqqXxxx72/gmnport.git
cd gmnport
npm ci --ignore-scripts
```

> 既有本机配置目录 `~/.gemini-mcp-hub` 与 `wrangler.jsonc` 中的 Worker 名称保持完全兼容，无需迁移。仅使用内置工具时无需创建 `servers.json`；需要浏览器或外部 MCP 时，再把 `servers.example.json` 复制到所有授权工作区之外的 `~/.gemini-mcp-hub/servers.json`。

**预期结果**：依赖按 `package-lock.json` 完成安装，且未执行任何安装脚本。

### 2. 部署 Cloudflare Worker

先确认目标 Cloudflare 账号与 `wrangler.jsonc` 名称。为三项密钥分别生成不同的高熵随机值（`SESSION_SECRET` 至少 32 个字符），切勿使用示例值。

```powershell
npx wrangler login
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put CLIENT_TOKEN
npx wrangler secret put SESSION_SECRET
npm run deploy:worker
```

**预期结果**：部署前自动完成资产同步与体积预算检查，并输出固定公网地址，例如 `https://gmnport.<你的子域>.workers.dev`。

### 3. 启动本地客户端

在本机交互终端运行以下命令，按提示输入 Worker HTTPS 地址、`CLIENT_TOKEN`（零回显输入）、设备别名和一个低敏工作目录。不要在命令行参数或截图中放入令牌。

```powershell
node client/index.mjs
```

**预期结果**：凭据保存到 `%USERPROFILE%\.gemini-mcp-hub\config.json`，终端输出连接成功日志与 `MCP URL`。新注册设备默认处于 `ReadOnly`，核对工作区后再到 Web 控制台切换至 `Auto`。

<details>
<summary>日常后台守护与开机自启命令（Windows）</summary>

改用后台守护前，先停止前台客户端进程：

| 命令 | 说明 |
| --- | --- |
| `npm run client:start` | 后台静默启动（自动检测并启用 `--use-system-ca`） |
| `npm run client:status` | 查看运行状态、在线情况与工具数 |
| `npm run client:restart` | 重启后台客户端 |
| `npm run client:stop` | 停止后台客户端并清理子 MCP 进程树 |
| `npm run autostart:install` | 注册 Windows 开机自启任务 `GeminiMcpHubClient` |
| `npm run autostart:uninstall` | 卸载 Windows 开机自启任务 |

</details>

### 4. 接入 Gemini 网页版与桌面端

1. 登录 Web 控制台（你的 Worker 地址），选择设备并点击 **生成 2 分钟配对码**。
2. 打开 [gemini.google.com](https://gemini.google.com)，进入 **关联应用 → + 自定义**（`Customize → Connectors → + Custom`）。
3. 填入本地客户端输出的 **`MCP URL`**：`https://gmnport.<你的子域>.workers.dev/mcp/<deviceId>`。
4. 在授权页核对域名后输入配对码并点击 **授权连接**；随后刷新 Gemini 桌面端即可同步。

**预期结果**：Gemini 中出现已连接的自定义 MCP，可先用只读指令确认工具列表与工作区读取正常。

---

## 使用示例与工具清单

### 在 Gemini 中可以直接这样说

- “检查当前工作区的 `git diff`，列出风险点但不要修改文件。”（只读即可执行）
- “用 `search_batch` 找到所有处理 `timeoutMs` 的位置，再批量补上默认值并先跑 `node --check`。”（`Auto` 模式下走事务编辑与 5 MiB 安全快照）
- “运行完整测试套件；如果超过 38 秒转入后台，帮我跟进 `job_status` 直到完成。”
- “先通过 Context7 查一下某个库的最新 API 文档，再按文档调整 `src/server.mjs`。”（启用 Context7 预设后可用）

### 内置工具清单模式

可通过 MCP URL 参数 `?schemaMode=compat` 或请求头 `X-MCP-Schema-Mode` 切换；被隐藏的旧工具名仍可直接调用且权限校验不变。

| 模式 | 内置工具数 | 适用场景 |
| --- | ---: | --- |
| `default` | **14** | 默认推荐（`<= 10 KiB`）：合并检索/编辑入口，保留 Git 差异、大纲与诊断 |
| `compat` | 19 | 兼容旧宿主，显式列出 `grep_search`、`find_files`、`project_tree`、`list_dir`、`edit_file` |
| `compact` | 12 | 极简模式（比 `compat` 小 >30%）：进一步隐藏 Git 差异、大纲与诊断 |

### 内置工具分类（`default`）

| 分类 | 工具 | 核心能力 |
| --- | --- | --- |
| 读取 | `read_file`、`read_files_batch` | 单文件或 1–10 文件并发读取；支持 `if_sha256` 条件读取与 `[UNCHANGED]` 短回执 |
| 检索 | `search_batch` | 单次并发最多 8 组查询，统一覆盖 `grep`、`find`（支持 Everything / Spotlight）、`tree`、`list` |
| 写入与事务 | `write_file`、`edit_files_batch`、`delete_file`、`checkpoints` | 1–10 文件全量预检、CAS 防覆盖、内联 `verify` / `rollback_on_fail`、5 MiB 安全快照与 `restore_batch` |
| 诊断与信息 | `git_diff`、`code_outline`、`code_diagnostics`、`system_info` | 默认静态 `node --check`、代码大纲、加固后的 Git 差异与只读项目预检（`project_path`） |
| 命令与编排 | `run_command`、`batch_tools`、`job_status` | 受控命令（默认 RTK 紧凑输出）、最多 12 步复合编排；约 38 秒自动转 `JOB_RUNNING` |

### 浏览器自动化与外部 MCP

所有示例条目在 [servers.example.json](servers.example.json) 中**默认关闭（`enabled: false`）**，详见 [docs/ADVANCED.md](docs/ADVANCED.md#3-浏览器自动化模式详解)。

| 能力 | 默认状态 | 说明 |
| --- | --- | --- |
| **Playwright 独立 Chrome**（`pw__`） | 关闭 | 进程内 `playwright-core`，独立 Profile `${STATE_DIR}/pw-profile`，保留 `browser_evaluate` 强制审批 |
| **Playwright CDP 附着**（`pw__`） | 关闭 | 运行 `scripts/launch-debug-chrome.ps1` 手动登录后启用 `playwright_cdp` |
| **可选 `ego-browser`**（`ego__`） | 关闭 | 8 个受控工具，全部强制人工审批；需显式本机资料授权，支持与 Playwright 并存 |
| **Context7 / 自定义外部 MCP** | 关闭 | 控制台一键 `+ 接入 Context7`，或配置 STDIO / HTTP / SSE 与 Catalog 模式（`hub_search` / `hub_call`） |

---

## 仓库结构

```text
gmnport/
├── worker/     # Cloudflare Worker 入口、双 DO SQLite（RegistryHub / RelayHub）、OAuth 与管理路由
├── client/     # 本地 Node.js 客户端、沙箱/锁/事务编辑、命令压缩、浏览器与外部 MCP 聚合
├── shared/     # Worker 与客户端共享策略、协议清单、敏感规则、风险分级与超时预算
├── public/     # 零打包 Web 控制台（Night Halftone 静态资源与生成的 domain-policy.js）
├── scripts/    # 资产同步、体积预算、发布隐私闸门、Windows 守护与可选助手构建脚本
├── docs/       # 进阶运维文档、架构决策记录（ADR-001..007）与品牌视觉资产
└── test/       # 42 项默认回归套件（含 E2E、Chromium 控制台与维护检查）+ 可选 ego-live
```

---

## 常见问题与排错

| 现象 / 报错 | 根因 | 处理方式 |
| --- | --- | --- |
| `401` / `403` 或配对码无效/过期 | 配对码超出 2 分钟、已被消费，或 `CLIENT_TOKEN` / 授权源域名不匹配 | 在控制台重新生成 2 分钟配对码，核对 `MCP URL` 与 Worker 域名，确认未混用旧凭据 |
| Windows 下 `node` 报 TLS / CA 证书错误 | 本地代理或企业根证书未被 Node 默认 CA 存储信任 | 改用 `npm run client:start`（自动检测并启用 `--use-system-ca`），或手动传入 `--use-system-ca` |
| 新设备无法写文件或执行命令 | 新设备默认 `ReadOnly`，或顶部**停止全部自动化**锁处于激活态 | 先查看顶部急停栏：若已停止需点击**恢复（进入只读）**；再在策略区手动切到 `Auto` 并确认工作区未设只读 |
| 刷新或切换设备后看不到 `gatewayToken` | DO SQLite v4 已对凭据做单向 SHA-256 哈希落盘，明文仅创建/轮换时显示一次 | 正常安全行为；若丢失需点击**轮换设备密钥**并立即更新本机 `config.json`（旧密钥随即失效） |
| Playwright 提示缺少 Chrome 或域名被拦截 | 本机未安装 Chrome/Edge，或命中 `blockedDomains` / `strictAllowlist: true` 白名单 | 安装 Google Chrome 后重试；如需访问特定本地端口或外部站点，请按需配置 `allowedDomains`（勿盲目放开回环地址） |
| 升级后控制台提示缺少能力或旧端行为不一致 | 本地客户端版本落后于新部署的 Worker | 严格遵守升级顺序：**先部署新版 Worker，再逐台更新并重启本地客户端** |

---

## 本地验证

在独立测试副本中运行 `node scripts/init-test-vars.mjs` 生成随机 `.dev.vars`（禁止使用生产凭据）：

```powershell
npm test                                    # 资产校验 + 42 项默认测试套件（需本机 Chrome 或 Edge）
npm run test:maintenance                    # 域名策略同源、超时预算、Node 版本与 README 一致性
node scripts/check-release.mjs --self-test  # 发布隐私闸门自测
npm run check:release                       # 扫描 Git 索引（或加 --working-tree 扫工作区）
npm run check:worker-size                   # Worker minify 产物体积预算 dry-run
```

---

## 文档索引与许可证

| 文档 | 内容 |
| --- | --- |
| [README.en.md](README.en.md) | 英文版项目说明 |
| [docs/ADVANCED.md](docs/ADVANCED.md) | 多根工作区、升级迁移、浏览器细则、`servers.json` 字段与可选增强模块 |
| [SECURITY.md](SECURITY.md) | 完整威胁模型、审批留存限制、凭据哈希边界与漏洞报告渠道 |
| [docs/decisions/](docs/decisions/) | ADR-001 至 ADR-007 架构决策记录 |
| [CHANGELOG.md](CHANGELOG.md) | 版本发布与安全加固变更日志 |
| [DESIGN.md](DESIGN.md) | Night Halftone 液态玻璃设计系统与 CJK 排版规范 |
| [AGENTS.md](AGENTS.md) | 仓库协作约束与模块地图 |

本项目基于 [MIT License](LICENSE) 开源。
