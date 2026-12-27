# Design System: GeminiMcpHub
**Architecture:** Centered floating toolbar and stacked console panels (Zero-Bundler Pure ESM)
**Grounded In:** Apple Liquid Glass (`macOS Tahoe 26` / `iOS 26` / `visionOS` optical glass) + `apple.com.cn` & `linear.app` live CJK/Latin typography + `ui-ux-pro-max`

## 1. Visual Theme & Atmosphere
Refined, calm, optically tactile — modeled directly on **Apple Liquid Glass** over the **Night Halftone** backdrop (`#08090C` pitch obsidian swept by `#1F3FFF` electric cobalt, `#47C6FF` sky cyan, and `#D9FBFF` ice highlights through a `7px` halftone dot screen), paired with **Apple China (`apple.com.cn`)** and **Linear (`linear.app`)** typographic restraint. Every glass container — floating toolbar, Bento panel, KPI tile, and modal sheet — behaves like real beveled translucent glass refracting the halftone light field behind it — zero opaque flat dark boxes, zero garish neon magenta/purple, and zero faux-bold CJK compression.

## 2. Color Palette & Optical Glass Materials ("Night Halftone")
* **Pitch Obsidian Backdrop (`#08090C`) + Night Halftone Wave** — Deep obsidian foundation swept by Electric Cobalt (`#1F3FFF`), Sky Cyan (`#47C6FF`), and Ice Mist (`#D9FBFF`) diagonal light ribbons sculpted by a subtle `7px` CSS halftone dot screen so open margins display refined dot-matrix light while glass cards melt it into creamy optical refraction.
* **Liquid Glass Surface (`#0F1218` Translucent Tint)** — Translucent midnight charcoal glass (`rgba(15, 18, 24, 0.56)` + `#D9FBFF` ice sheen), `backdrop-filter: blur(28px) saturate(195%) brightness(1.05)`, masked `1.25px` directional caustic specular edge (`#D9FBFF` top-left → `#47C6FF` → `#1F3FFF` cobalt bottom-right), plus volumetric cyan-tinted inner refraction shadows.
* **Recessed Obsidian Wells** — `rgba(8, 9, 12, 0.62–0.72)` for code blocks, terminal logs, diffs, and form fields.
* **Luminous Ice-Ink Ladder (WCAG AA/AAA)**:
  * Primary Ink (`#F4FDFF`), Body Copy (`#D6E4EE`), Muted Metadata (`#A9BFD6`), Primary Ice-Cyan Capsule (`#F0FDFF` → `#D9FBFF` with `#08090C` ink, `18.2:1`), Electric Cyan Accent (`#47C6FF`).
* **Semantic Tints (Restrained)**: Emerald (`#6EE7B7`), Warm Amber (`#FDE68A`), Crimson Rose (`#FECDD3` / `#EF4444`) used exclusively for live state, pending approval alerts, and emergency stop controls.

## 3. Typography Rules (Direct Apple China + Linear Calibration)
* **Zero-CDN Variable Font Stack (macOS + Windows Native)**:
  * Body/UI: `"SF Pro SC", "SF Pro Text", "PingFang SC", "Segoe UI Variable Text", "Segoe UI Variable", "Noto Sans SC", -apple-system, BlinkMacSystemFont, "Helvetica Neue", "Microsoft YaHei UI", sans-serif`
  * Display Headings: `"SF Pro SC", "SF Pro Display", "PingFang SC", "Segoe UI Variable Display", "Segoe UI Variable", "Noto Sans SC", ...`
  * Monospace: `"JetBrains Mono", "Cascadia Code", "Ubuntu Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace`
* **CJK Anti-Faux-Bold & Tracking Discipline**:
  * `font-synthesis: none` and `text-rendering: optimizeLegibility` prevent muddy Windows YaHei faux-bolding; `Noto Sans SC` Variable Font and `SF Pro SC` render crisp native **`400` / `500` / `590`** optical weights.
  * **Windows DirectWrite calibration (CDP-verified):** `font-weight: 600` snaps `Noto Sans SC` to heavy `Bold (700)`, whereas `font-weight: 590` pairs `Segoe UI Variable Semibold` with `Noto Sans SC Medium`. Always use `590` for headings, primary buttons, and KPI numerals.
  * Natural **`letter-spacing: 0`** on all Chinese body copy and headings (directly matching `apple.com.cn` and `linear.app`); negative tracking (`-0.02em` to `-0.03em`) reserved strictly for Latin wordmarks and large `tabular-nums` KPI counters.
* **Scale**: `1rem` (`16px`, `line-height: 1.65`) body, `0.9375rem` (`15px`) UI/controls/code, `1.3125rem` (`21px`) section headings, `clamp(1.875rem, 1.55rem + 0.8vw, 2.375rem)` display titles, `clamp(2.125rem, 1.75rem + 0.85vw, 2.625rem)` tabular-nums KPI figures.

## 4. Component Stylings
* **Floating Liquid Glass Toolbar** — The sticky toolbar shares the centered panel stack’s width. On narrower screens the section links move below the device controls. Keep anchor targets clear of both rows.
* **Liquid Glass Cards & Bento KPI Tiles**: Generous squircle-inspired radii (`24px` panels, `22px` KPI tiles, `28px` Login/OAuth sheets), `26–30px` internal breathing room, tiered glass elevation (primary focal surfaces `.ops-identity`, `.surface-focus`, `.auth-sheet`, `.sheet` use a `1.35px` curved specular rim plus a feathered `1.5px` top-center catchlight strictly inset by `2 * radius` — never a full-width `100%` flat bar that clips across rounded corners — and full `blur(28px)`, while secondary config panels `.surface-quiet` use calmer `blur(16px)` and lighter hairline framing), subtle cursor-tracking optical sheen reserved for `.ops-identity` and `.kpi-tile` (`--mx`, `--my` registered via `@property { inherits: false }` to prevent descendant style recalc), zero card-in-card nesting.
* **Liquid Glass Capsule Buttons & Controls**: `9999px` capsule buttons — Ice-Cyan Pearl primary CTAs (`#F0FDFF` → `#D9FBFF` with `#08090C` ink), translucent refractive secondary glass pills using gradient fill + specular border + highlights (`backdrop-filter` stays strictly on glass containers, never nested buttons, avoiding redundant GPU layers), and pill-shaped Apple Liquid Glass segmented mode selector (`ReadOnly / Auto / Bypass`).
