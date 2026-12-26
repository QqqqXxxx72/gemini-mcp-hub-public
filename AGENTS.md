# AGENTS.md — GeminiMcpHub

自托管 Cloudflare Workers + 本地 Node.js MCP Hub 网关。

## 技术栈与基线
- 纯 ESM，零前端打包器；`wrangler@^4` + DO SQLite（`compatibility_date: 2025-10-01`）。
- Node `>= 22.12.0`；可选 `project_test` 需 **Windows x64 + Node 24.14+**。
- 运行时依赖仅 `playwright-core`（浏览器默认关闭）。

## 常用命令
- `npm test`：资产校验 + 42 项默认测试（不含 `test/ego-live.test.mjs`）。
- `npm run sync:assets` / `sync:check`：`shared/domain-policy.mjs -> public/domain-policy.js`。
- `npm run check:worker-size`：Worker 体积预算 dry-run（`predeploy:worker` 自动跑）。
- `npm run dev:worker` / `deploy:worker`：本地调试 / 部署。
- 专项：`test:{maintenance,safety,protocol,regressions,features,hub,e2e,browser}`。

## 五层模块地图
- `worker/`：`index`、`admin-routes`、`http-util`、`crypto`、`registry-do`、`ui-{oauth,styles}`（`ui.mjs` 已删）、`relay-do`（委托 `relay-{approvals-exec,external,jobs,ws-protocol}`，配 `relay-{approval,audit,batch,metrics,retention,task-grant}`）。
- `client/`：`index`、`local-authority`、`sandbox`、`path-locks`、`diff-util`、`checkpoints`、`file-tx`、`tools`、`native-read-command`、`command-compact`、`context-discovery`、`fs-index`、`fast-search`、`diagnostics`、`outline`、`shell-pool`、`proc-util`、`ocr`、`mcp-{hub,util}`、`{stdio,http}-mcp`、`browser-{engine,snapshot}`、`ego-*`、`task-grant`、`windows-syntax`、`edit-preflight`、`project-*`、`windows/`。
- `shared/`：`{domain,operation,workspace}-policy`、`project-task`、`protocol`、`risk`、`sensitive`、`text-util`、`timeouts`（`result-retention.mjs` 已迁至 `worker/relay-retention.mjs`）。
- `public/`：`index.html`、`console.js`、`console-{state,metrics,approvals,external,api,diffs}.js`、`{console,oauth}.css`、`domain-policy.js`（生成）、`_headers`。
- `docs/decisions/`（ADR-001..007）& `test/`（42 默认 + `ego-live`，含 `helpers/mock-dom.mjs`）。

## 不变量与陷阱
- **SSOT**：改 `shared/domain-policy.mjs` 必跑 `sync:assets`，禁手改 `public/domain-policy.js`。
- **Worker 预算**：`<=256` ok / `<320` warn / `<384` review / `>=384 KiB` fail（现 ~296 KiB warn）。
- **Schema 预算**：`default` 14 项 `<=10 KiB`（10,069 B）；`compact` 12 项比 `compat`（19 项）小 >30%（9,850 B）。
- **懒加载/兼容**：`client/index.mjs` 禁静态导入 `tools`、`shell-pool`、`stdio-mcp`、`browser-engine`、`ego-browser`、`shared/protocol`；宿主禁 `module.registerHooks`。
- **控制台多挂载**：`mock-dom.mjs` 仅重载 `console.js`，子模块复用；`console-*.js` 须无状态或工厂化，禁 `innerHTML`/`eval`。
- **安全/运维**：配置与 helper 放工作区外；禁提交 `.dev.vars`/`servers.json`；先部署 Worker 再升 Client；Windows 路径小写归一，`fs.rm` 带 `maxRetries: 5, retryDelay: 50`。
- **前端视觉/排版**：见 `DESIGN.md`（`Night Halftone` 液态玻璃；标题 `font-weight: 590` 防 `Noto Sans SC` 跳 `700`；按钮禁嵌套 `backdrop-filter`）。

参考：[README.md](README.md) · [DESIGN.md](DESIGN.md) · [SECURITY.md](SECURITY.md) · [docs/ADVANCED.md](docs/ADVANCED.md) · [docs/decisions/](docs/decisions/)
