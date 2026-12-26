<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo.svg" />
    <img src="docs/assets/logo.svg" alt="GmnPort" width="280" height="76" />
  </picture>
</p>

<p align="center">
  <strong>GmnPort</strong> — Securely connect local workspaces, terminals, browsers, and external MCP servers to Gemini Web &amp; Desktop.
</p>

<p align="center">
  <em>Self-hosted Cloudflare Workers · OAuth 2.1 + Approval Gate · Emergency Stop · CAS Rollback · Zero-Bundler Web Console</em>
</p>

<p align="center">
  <a href="README.md">简体中文</a> ·
  <strong>English</strong> ·
  <a href="docs/ADVANCED.md">Advanced</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="docs/decisions/">Decisions</a> ·
  <a href="CHANGELOG.md">Changelog</a>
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
  <img src="docs/assets/console-preview.png" alt="GmnPort Web Console preview (synthetic demo data)" width="100%" />
</p>

<p align="center">
  <sub>Zero-bundler <strong>Night Halftone</strong> liquid-glass Web Console rendered with 100% synthetic demo data (the live console UI currently retains the legacy <code>GeminiMcpHub</code> title for runtime compatibility).</sub>
</p>

> [!IMPORTANT]
> - **Prerequisites**: Requires **Node.js `>= 22.19.0`** and a **Cloudflare account** (Free tier supports Workers and Durable Objects SQLite). Optional `project_test` requires Windows x64 + Node 24.14+.
> - **Fail-closed default**: Newly registered devices start in **`ReadOnly`** mode (read-only checks only). Review workspaces first, then manually switch to `Auto` in the console to allow writes and controlled commands.
> - **Security boundary**: Workspace path fencing is **not** an OS-level process sandbox. Approved `run_command` / `edit verify` calls execute with the local client's OS privileges (`hostShellIsolated: false`). Pass `--disable-host-commands` locally to block host commands completely.

---

## Why GmnPort?

Want Gemini Web or Desktop to read your codebase, edit files, run commands, look up docs, or automate a browser—without handing over unrestricted machine access or paying for a VPS and wrestling with port forwarding?

**GmnPort** is a self-hosted personal MCP gateway that puts you in control. Deploy the gateway to your own Cloudflare account for free, start the local client on your machine, and connect your local workspaces, terminal, browser, and external MCP tools to Gemini over a reverse tunnel—**so every sensitive action stays visible, reviewable, and reversible**:

- **Read-only by default, human approval when it matters**: Newly connected devices start read-only so Gemini can inspect code safely before you allow writes. High-risk commands, deletions, and sensitive tools pause for your approval in the Web Console—and if anything looks off, one click on **Stop All Automation** halts everything and withdraws pending requests immediately.
- **Batch edits without the anxiety**: Read multiple files at once, search across workspaces fast, and apply verified batch edits with automatic pre-change snapshots. If an edit misses the mark, roll back a single file or the entire batch (`restore_batch`) straight from the console.
- **Less context noise, no timed-out retries**: Re-reading unchanged files skips resending full contents, noisy build and test logs are compacted automatically, and slow commands past ~38s shift cleanly into background jobs (`JOB_RUNNING`) so Gemini tracks completion instead of re-running the same command.
- **One console for desktop & mobile, plus on-demand extensions**: Check live status, approve actions, and inspect command and diff logs from your laptop or phone. Turn on isolated browser automation (off by default, with private/local IP protection) or connect external MCP servers like Context7 in one click—loaded on demand so they never bloat your context.
- **Free self-hosting with your keys in your hands**: Runs on the Cloudflare Workers Free tier with zero third-party relays. Devices connect via OAuth 2.1 and 2-minute one-time pairing codes, and all device secrets and tokens are stored as one-way hashes with no plaintext echo.

---

## Detailed Features

GmnPort combines a **self-hosted Cloudflare Worker (dual Durable Object SQLite)**, a **local Node.js client**, and a **zero-bundler Web Console**, bridging local development and automation capabilities to Gemini Web & Desktop over a reverse WSS tunnel.

### 1. Scoped Reads, Batch Search & Transaction-Safe Editing

- **Scoped conditional reads (`if_sha256` / `read_tag`)**: `read_file` and `read_files_batch` (1–10 concurrent files) emit scoped fingerprints (`full:<16hex>` or `L<start>-<end>:<16hex>`) on complete, untruncated reads. Subsequent reads passing `if_sha256` return a compact `[UNCHANGED]` receipt when content is unchanged; whenever output is truncated or trimmed, both client and Worker strip `read_tag` to prevent false matches.
- **Concurrent batch search (`search_batch`)**: Executes up to 8 concurrent queries unifying `grep`, `find` (accelerated by Windows Everything / macOS Spotlight), `tree`, and `list` while enforcing workspace boundaries and filtering sensitive files (`.env`, `servers.json`, `.git/config`) and escaping symlinks.
- **Transaction editing, CAS guards & 5 MiB safety snapshots**: `edit_files_batch` runs full preflight validation across 1–10 files with CAS fingerprint protection, inline `verify`, and `rollback_on_fail`. Pre-change snapshots (up to 5 MiB) are recorded automatically for single-file `restore` or whole-batch `restore_batch` via `checkpoints`. Every edit returns a structured `[edit_status]` contract clearly distinguishing safe-to-retry failures from states that must not be blindly retried.
- **Code outline, static diagnostics & hardened `git_diff`**: `code_outline` extracts symbol outlines; `code_diagnostics` runs trusted static `node --check` by default (project `tsc`/`eslint`/`ruff` require explicit local `allowProjectDiagnostics`); `git_diff` disables hooks/fsmonitor/ssh/filters to block repository config injection; `system_info` supports an optional `project_path` for zero-subprocess read-only inspection of `.git/HEAD` and `package.json`/lockfile dependency parity.

### 2. Controlled Commands, Output Compaction & Background Escalation

- **Built-in literal read-only allowlist (no shell)**: `pwd`, `whoami`, `hostname`, `node -v`, simple literal `echo`, and switchless `ls`/`dir` run via Node built-in APIs without spawning a system shell, allowing safe inspection in `ReadOnly` and `Auto` modes; all other commands follow approval policy.
- **RTK compact output (`compact: true` by default)**: Built-in zero-dependency output compaction trims noisy build/test logs to preserve context window; pass `compact: false` whenever full raw output is needed.
- **Multi-step orchestration & `JOB_RUNNING` escalation**: `batch_tools` chains up to 12 sequential or parallel steps; slow `run_command` / `batch_tools` calls exceeding ~38s automatically escalate to background `JOB_RUNNING` tasks returning `outcome: "awaiting_fetch"` and `do_not_resubmit: true` to prevent duplicate execution, with polling and cancellation via `job_status`.

### 3. Layered Security Governance, Local Ceilings & Hashed Credentials

- **Three gateway modes + per-device emergency stop**: New devices start in fail-closed `ReadOnly`; switch in the console to `Auto` (safe reads auto-run, writes/high-risk commands require approval) or `Bypass` (skips standard approvals while **never downgrading mandatory-approval tools**). The top **Stop All Automation** control persists a per-device lock blocking every tool call (including read-only and external tools) and withdrawing pending approvals until manually resumed into `ReadOnly`.
- **Local ceilings & monotonic narrowing**: Local `config.json` or `--workspaces-file` defines multi-root workspaces plus `disableHostCommands` / `allowProjectDiagnostics` ceilings. The remote Web Console can only narrow permissions (toggle enabled/read-only, add `allowedWriteGlobs` / `forbiddenPaths`), never expand beyond local limits; `.git` writes, NTFS ADS, and symlink escapes are blocked.
- **OAuth 2.1 + SHA-256 at-rest hashing + encrypted ephemeral approvals**: Paired via OAuth 2.1 and 2-minute one-time codes; DO SQLite schema v4 stores `gatewayToken`, `deviceSecret`, `client_secret`, `oauth_codes`, `oauth_tokens`, and `refresh_token` as one-way **SHA-256 hashes** (plaintext shown once on create/rotate; `sha256:` pass-the-hash rejected). Raw executable payloads for all 5 approval types are stored encrypted via HKDF-SHA256 + AES-256-GCM (10-minute TTL) and purged immediately on consume, deny, disconnect, or emergency stop.
- **Redaction & placeholder write-back guard**: Tool outputs, diagnostics, local logs (`0o600`), and initial workspace context pass through credential redaction, and writes introducing `[REDACTED]` placeholders back into source files are rejected.

### 4. Zero-Bundler Liquid-Glass Web Console

- **Zero build step, desktop & mobile responsive**: Pure native ES Modules + CSS using the **Night Halftone** liquid-glass design system and CJK anti-faux-bold typography across `320px–1920px` viewports.
- **Real-time operations & audit workbench**: Live WSS updates for device online status, high-risk approval cards (with expandable diffs, desktop notifications, approve/deny, and batch rollback), searchable command audit & file diff logs, workspace fencing and domain allow/block lists, hot external MCP management, 2-minute pairing codes, one-time-reveal key rotation, and DO SQLite-persisted **low-risk automation metrics**.

### 5. Browser Automation, External MCP Hub & Scoped Context

- **Dual browser engines (off by default)**: Built-in in-process `playwright-core` (stable `1.66.1`, isolated persistent `${STATE_DIR}/pw-profile` or manual CDP attach) blocks private/loopback/metadata IPs with short-TTL DNS checks and enforces mandatory approval on `browser_evaluate`; optional coexisting `ego-browser` exposes 8 mandatory-approval tools with explicit local profile authorization and `handoff` / `resume` human takeover for sign-ins, CAPTCHAs, and 2FA.
- **External MCP aggregation & Catalog mode**: Aggregates `STDIO` (local `servers.json` only), `Streamable HTTP`, and `Legacy SSE` (hot-managed in the console) with a one-click **Context7** preset; switch between **Catalog mode** (`hub_search` / `hub_call` on-demand discovery) and **Direct mode**, with per-server `auto` / `bypass` / `always` policies, tool allow/deny filters, and domain fences.
- **Scoped workspace context injection**: Collects only `AGENTS.md` / `GUIDE.md` and Skills metadata inside enabled workspaces by default (never scanning home-directory globals), redacted and truncated into `initialize.instructions` and cleared immediately on disconnect or workspace change.

### 6. Optional Advanced Security Modules (Off by Default)

The following opt-in modules ship disabled and require explicit local setup (see [docs/ADVANCED.md](docs/ADVANCED.md#6-可选安全与自动化增强默认关闭) and [SECURITY.md](SECURITY.md)):

| Optional Module | Platform | Capability |
| --- | --- | --- |
| **`windowsSyntaxCheck`** | Windows 10+ x64 | Out-of-workspace SHA-256-pinned zero-capability AppContainer helper (`GmhSyntaxCheck.exe`) for shell-free static JS/ESM syntax checks |
| **`preflightEdits`** | Cross-platform (`json`) / Windows (`json-js`) | Pre-write syntax validation inside the write lock; aborts entire `edit_files_batch` on preflight failure |
| **`project_test` / `allowTaskEdits`** | Windows x64 + Node 24.14+ | Scoped local test helper (`GmhProjectTest.exe`) running a pinned test entry or consent-gated edits that commit only after tests pass |
| **`taskGrantTools`** | Hosts with exclusive `X-MCP-Task: new` sessions | Revocable `1+3` (5-minute) same-task reuse for explicitly allowlisted read-only external HTTP/SSE tools |

---

## Architecture Overview

```mermaid
flowchart LR
  G["Gemini Web / Desktop"] -->|HTTPS + OAuth 2.1| W["Cloudflare Worker<br/>RegistryHub / RelayHub DO SQLite"]
  U["Admin Browser"] -->|HTTPS + Session Cookie| W
  W <-->|WSS Reverse Tunnel| C["Local Node.js Client<br/>Local Ceiling / Approval Check / Redaction"]
  C --> FS["Built-in Tools (Tx Edit / Search / Git / Shell)"]
  C --> BR["Browser Engine (Playwright / Optional ego)"]
  C --> MCP["External MCP Hub (STDIO / HTTP / SSE)"]
```

---

## Quick Start

### 1. Clone and install dependencies

```powershell
git clone https://github.com/QqqqXxxx72/gmnport.git
cd gmnport
npm ci --ignore-scripts
```

> Existing local state under `~/.gemini-mcp-hub` and Worker names in `wrangler.jsonc` remain fully compatible. Built-in tools need no `servers.json`; when enabling browser or external MCP servers, copy `servers.example.json` to `~/.gemini-mcp-hub/servers.json` outside all authorized workspaces.

**Expected result**: Dependencies install cleanly from `package-lock.json` without running install scripts.

### 2. Deploy the Cloudflare Worker

Confirm your target Cloudflare account and `wrangler.jsonc` name. Generate distinct high-entropy values for each secret (`SESSION_SECRET` must be at least 32 characters). Never use example values in production.

```powershell
npx wrangler login
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put CLIENT_TOKEN
npx wrangler secret put SESSION_SECRET
npm run deploy:worker
```

**Expected result**: Asset sync and bundle-size checks run automatically before deploy, outputting your HTTPS endpoint such as `https://gmnport.<your-subdomain>.workers.dev`.

### 3. Start the local client

Run the interactive wizard locally and enter your Worker HTTPS URL, `CLIENT_TOKEN` (zero-echo prompt), device alias, and a low-sensitivity workspace path. Never pass tokens in CLI flags or screenshots.

```powershell
node client/index.mjs
```

**Expected result**: Credentials are saved to `%USERPROFILE%\.gemini-mcp-hub\config.json` and the terminal prints your connection status plus `MCP URL`. Newly registered devices default to `ReadOnly`; verify your workspaces before switching to `Auto` in the Web Console.

<details>
<summary>Daily background daemon &amp; autostart commands (Windows)</summary>

Stop the foreground client first before switching to background daemon mode:

| Command | Description |
| --- | --- |
| `npm run client:start` | Start silently in background (auto-enables `--use-system-ca` when needed) |
| `npm run client:status` | Show daemon status, online state, and exposed tool count |
| `npm run client:restart` | Restart background client |
| `npm run client:stop` | Stop daemon and clean up child MCP process trees |
| `npm run autostart:install` | Register Windows logon task `GeminiMcpHubClient` |
| `npm run autostart:uninstall` | Remove Windows logon task |

</details>

### 4. Connect Gemini Web & Desktop

1. Open your Web Console, select the device, and click **生成 2 分钟配对码** (Generate 2-min pairing code).
2. Open [gemini.google.com](https://gemini.google.com) and go to **Customize → Connectors → + Custom**.
3. Enter the **`MCP URL`** printed by your local client: `https://gmnport.<your-subdomain>.workers.dev/mcp/<deviceId>`.
4. Verify the authorization page matches your Worker domain, enter the one-time pairing code, and approve. Refresh Gemini Desktop to sync.

**Expected result**: Your custom MCP appears connected in Gemini. Start with a read-only prompt to confirm tool discovery and workspace access.

---

## Usage Examples & Tool Catalog

### Prompts you can try right away

- "Inspect `git diff` in the current workspace and list potential risks without editing any files." (works in `ReadOnly`)
- "Use `search_batch` to find every reference to `timeoutMs`, then apply a batch edit with inline `node --check` verification." (`Auto` mode with 5 MiB safety snapshots)
- "Run the full test suite; if it escalates past 38 seconds, follow `job_status` until it finishes."
- "Look up the latest library docs via Context7 before updating `src/server.mjs`." (after enabling the Context7 preset)

### Built-in Schema Modes

Switch via MCP URL parameter `?schemaMode=compat` or header `X-MCP-Schema-Mode`. Hidden legacy names remain callable under the exact same security checks.

| Mode | Built-in Tools | Best For |
| --- | ---: | --- |
| `default` | **14** | Recommended (`<= 10 KiB`): consolidated search/edit entries with Git diff, outline, and diagnostics |
| `compat` | 19 | Legacy hosts expecting `grep_search`, `find_files`, `project_tree`, `list_dir`, `edit_file` |
| `compact` | 12 | Minimal footprint (>30% smaller than `compat`), hiding Git diff, outline, and diagnostics |

### Built-in Tool Categories (`default`)

| Category | Tools | Highlights |
| --- | --- | --- |
| Read | `read_file`, `read_files_batch` | Single or concurrent 1–10 file reads with scoped `if_sha256` conditional `[UNCHANGED]` replies |
| Search | `search_batch` | Up to 8 concurrent queries covering `grep`, `find` (Everything / Spotlight), `tree`, and `list` |
| Edit & Tx | `write_file`, `edit_files_batch`, `delete_file`, `checkpoints` | 1–10 file preflight, CAS guards, inline `verify` / `rollback_on_fail`, 5 MiB snapshots & `restore_batch` |
| Diagnostics | `git_diff`, `code_outline`, `code_diagnostics`, `system_info` | Static `node --check` by default, code outline, hardened `git_diff`, read-only `project_path` check |
| Shell & Jobs | `run_command`, `batch_tools`, `job_status` | Controlled commands (RTK compact output by default), up to 12 steps, ~38s escalation to `JOB_RUNNING` |

### Browser Automation & External MCP

All browser and external entries in [servers.example.json](servers.example.json) ship **disabled (`enabled: false`)**. See [docs/ADVANCED.md](docs/ADVANCED.md#3-浏览器自动化模式详解) for full configuration details (Chinese).

| Capability | Default | Notes |
| --- | --- | --- |
| **Playwright isolated Chrome** (`pw__`) | Off | In-process `playwright-core`, dedicated `${STATE_DIR}/pw-profile`, mandatory approval on `browser_evaluate` |
| **Playwright CDP attach** (`pw__`) | Off | Run `scripts/launch-debug-chrome.ps1`, sign in manually, then enable `playwright_cdp` |
| **Optional `ego-browser`** (`ego__`) | Off | 8 controlled tools, always require human approval; explicit local profile authorization required |
| **Context7 / custom external MCP** | Off | One-click Context7 preset in the console, or STDIO / HTTP / SSE with Catalog mode (`hub_search` / `hub_call`) |

---

## Repository Structure

```text
gmnport/
├── worker/     # Cloudflare Worker entrypoint, dual DO SQLite (RegistryHub / RelayHub), OAuth & admin API
├── client/     # Local Node.js client, sandbox/locks/file-tx, output compaction, browser & MCP hub
├── shared/     # Shared policies, tool schemas, sensitive-path rules, risk classifier & timeout math
├── public/     # Zero-bundler Web Console (Night Halftone static UI + generated domain-policy.js)
├── scripts/    # Asset sync, bundle-size budget, release hygiene gate, daemon & optional helper build
├── docs/       # Advanced operations guide, ADRs (001..007), and brand visual assets
└── test/       # 42 default test suites (incl. E2E, Chromium console & maintenance) + optional ego-live
```

---

## FAQ & Troubleshooting

| Symptom / Error | Root Cause | Resolution |
| --- | --- | --- |
| `401` / `403` or invalid/expired pairing code | Code exceeded 2 minutes, was already consumed, or `CLIENT_TOKEN` / origin mismatch | Generate a fresh 2-min pairing code in the console, verify your Worker URL and `MCP URL`, and confirm matching credentials |
| Windows `node` TLS / CA certificate error | Local proxy or enterprise root CA is not trusted by Node's bundled store | Start via `npm run client:start` (auto-enables `--use-system-ca`) or pass `--use-system-ca` manually |
| Newly added device cannot write or run commands | Default mode is `ReadOnly`, or the **Stop All Automation** lock is active | Check the top stop bar first (click Resume to enter `ReadOnly` if stopped), then manually switch to `Auto` and verify workspace read-only flags |
| `gatewayToken` hidden after reload or device switch | Schema v4 hashes tokens with SHA-256 at rest; plaintext is shown once on create/rotate | Expected security behavior. If lost, rotate the device key in the console and update local `config.json` immediately |
| Playwright Chrome missing or domain blocked | Chrome/Edge is not installed, or `blockedDomains` / `strictAllowlist: true` blocked the target | Install Google Chrome/Edge; configure `allowedDomains` explicitly rather than relaxing loopback blocks globally |
| Missing capabilities or mismatch after upgrading | Local client is older than the newly deployed Worker | Always **deploy the Worker first, then upgrade and restart every local client** |

---

## Local Verification

In an isolated test copy, generate random credentials with `node scripts/init-test-vars.mjs` (never use production secrets):

```powershell
npm test                                    # Asset check + all 42 default suites (requires Chrome or Edge)
npm run test:maintenance                    # Domain-policy parity, timeout math, Node version & README checks
node scripts/check-release.mjs --self-test  # Release hygiene gate self-test
npm run check:release                       # Scan Git index (pass --working-tree for unstaged files)
npm run check:worker-size                   # Dry-run Worker minified bundle-size budget
```

---

## Documentation Index & License

| Document | Contents |
| --- | --- |
| [README.md](README.md) | Chinese flagship documentation |
| [docs/ADVANCED.md](docs/ADVANCED.md) | Multi-root workspaces, upgrades, browser modes, `servers.json` fields & optional helpers (Chinese) |
| [SECURITY.md](SECURITY.md) | Full threat model, approval retention limits, credential hashing & reporting channel (Chinese) |
| [docs/decisions/](docs/decisions/) | Architecture Decision Records ADR-001 through ADR-007 |
| [CHANGELOG.md](CHANGELOG.md) | Release and security hardening history |
| [DESIGN.md](DESIGN.md) | Night Halftone liquid-glass design system and CJK typography rules |
| [AGENTS.md](AGENTS.md) | Repository conventions and module map |

Licensed under the [MIT License](LICENSE).
