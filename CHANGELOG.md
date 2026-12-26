# Changelog

All notable changes to **GmnPort** (formerly `GeminiMcpHub`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Upgraded `wrangler` to `4.177.0` (removing deprecated `cloudflare` SDK transitive dependencies) and aligned the minimum Node.js engine baseline to `>= 22.19.0`.
- Rebranded the open-source storefront, documentation, and repository URL to **GmnPort** (`QqqqXxxx72/gmnport`) while preserving full compatibility with existing `~/.gemini-mcp-hub` config paths, `wrangler.jsonc`, and runtime modules.
- Added horizontal light/dark brand lockups (`docs/assets/logo.svg`, `docs/assets/logo-dark.svg`) and a sanitized Chromium screenshot of the live console UI (`docs/assets/console-preview.png`).
- Rewrote `README.md` (Chinese flagship) and added `README.en.md` (English equivalent) following the mature open-source storefront structure.
- Updated the private vulnerability reporting link in `SECURITY.md` to `QqqqXxxx72/gmnport`.

## [1.0.0] - 2026-12-26

### Added
- **Self-hosted Cloudflare Workers + Dual DO SQLite Gateway** (`RegistryHub` & `RelayHub`) with WSS reverse tunneling, OAuth 2.1, DCR client eviction protection, and 2-minute one-time pairing codes.
- **Transaction-safe Local Tooling & Layered Schema Modes**: `default` (14 tools, `<= 10 KiB`), `compat` (19), and `compact` (12); cross-file `edit_files_batch` with preflight, CAS fingerprints, inline `verify`, `rollback_on_fail`, 5 MiB automatic checkpoints (`restore` / `restore_batch`), and structured `[edit_status]` / `awaiting_fetch` contracts.
- **Long-running Escalation & Output Compaction**: automatic escalation (~38s) to `JOB_RUNNING` tasks polled or cancelled via `job_status`, scoped conditional reads (`if_sha256` / `read_tag`) with truncation-safe tag stripping, and zero-dependency RTK default command compaction (`compact: true`).
- **Night Halftone Liquid-Glass Web Console**: zero-bundler static ES modules (`public/`) with approval cards, diff rollback workbench, workspace fencing, external MCP management, browser domain allow/block lists, and persistent `do_sqlite_bounded` low-risk automation metrics.
- **On-demand Browser Automation & External MCP Hub**: in-process `playwright-core` (isolated Chrome or CDP attach), optional coexisting `ego-browser` (mandatory human approval and explicit local profile authorization), Context7 preset, and Catalog discovery (`hub_search` / `hub_call`).
- **Hardened Security Milestones (S1–S14)**: local workspace ceiling with fail-closed `sync_config`, `.git` write blocks and hardened `git_diff`, native-executed literal read-only commands, HKDF-SHA256 + AES-256-GCM ephemeral approval payloads, per-device persistent emergency stop lock, optional Windows zero-capability AppContainer helpers (`windowsSyntaxCheck`, `preflightEdits`, `project_test` / `allowTaskEdits`), and explicit opt-in task grants (`X-MCP-Task: new`) separated from observe-only `stdSessionProbe`.
- **Documentation, CI & Release Hygiene**: `docs/ADVANCED.md`, `SECURITY.md`, `DESIGN.md`, `docs/decisions/ADR-001` through `ADR-007`, GitHub Actions CI (`windows-latest`, Node 26), and `scripts/check-release.mjs` privacy/secret gate.

### Security
- **DO SQLite Schema v4 Credential Hashing**: migrated `devices.gateway_token`, `devices.device_secret`, `oauth_clients.client_secret`, `oauth_codes.code`, `oauth_tokens.token`, and `oauth_refresh_tokens.refresh_token` to one-way `sha256:<base64url>` hashes at rest with automatic idempotent v3 → v4 migration, show-once plaintext issuance on create/rotation, and rejection of `sha256:`-prefixed pass-the-hash attempts.
- **Fail-Closed Default Gateway Mode**: switched newly registered devices (and devices without a persisted mode) to `ReadOnly` (`DEFAULT_GATEWAY_MODE = "readonly"`), preserving existing persisted modes for upgraded instances.
- **Windows Temp-Path Canonicalization**: canonicalized Windows temporary paths for diagnostic fault-injection tests.

### Changed
- Upgraded `playwright-core` from `1.66.0-alpha-2026-11-18` to stable **`1.66.1`**.
