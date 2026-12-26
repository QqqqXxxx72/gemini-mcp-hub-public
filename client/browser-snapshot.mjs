// Playwright browser tool schemas, launch argument parser, and compact ARIA snapshot pruning/delta helpers.

import path from "node:path";
import { expandTemplateStr } from "./mcp-util.mjs";

const PUA_RE = /[\uE000-\uF8FF]/g;

const INTERACTIVE_ROLES = new Set([
  "button",
  "link",
  "textbox",
  "checkbox",
  "radio",
  "combobox",
  "listbox",
  "option",
  "menuitem",
  "menuitemcheckbox",
  "menuitemradio",
  "tab",
  "switch",
  "slider",
  "spinbutton",
  "searchbox",
  "treeitem",
]);

const SEMANTIC_ROLES = new Set([
  "heading",
  "img",
  "alert",
  "alertdialog",
  "dialog",
  "status",
  "table",
  "row",
  "cell",
  "columnheader",
  "rowheader",
  "list",
  "listitem",
  "navigation",
  "main",
  "form",
  "region",
  "article",
  "banner",
  "contentinfo",
  "tabpanel",
]);

const CONTAINER_ROLES = new Set(["generic", "none", "presentation", "group", "paragraph", "document"]);

export const BROWSER_TOOL_SCHEMAS = [
  {
    name: "browser_navigate",
    description: "Navigate to a URL",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "The URL to navigate to" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_navigate_back",
    description: "Go back to the previous page in the history",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "browser_snapshot",
    description: "Capture compact accessibility snapshot of the current page",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "Exact element ref (e.g. e3) or CSS/Playwright selector" },
        filename: { type: "string", description: "Save snapshot to a file under output/workspace directory" },
        depth: { type: "number", description: "Limit the depth of the snapshot tree" },
        boxes: { type: "boolean", description: "Include bounding box hints where supported" },
        mode: {
          type: "string",
          enum: ["interactive", "delta", "full", "none"],
          description: "Snapshot mode: interactive (default, compact), delta (changed lines), full (raw ARIA), none",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "browser_click",
    description: "Perform click on a web page",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference from snapshot (e.g. e3) or selector" },
        doubleClick: { type: "boolean", description: "Whether to perform a double click" },
        button: { type: "string", enum: ["left", "right", "middle"], description: "Button to click, defaults to left" },
        modifiers: {
          type: "array",
          items: { type: "string", enum: ["Alt", "Control", "ControlOrMeta", "Meta", "Shift"] },
          description: "Modifier keys to press",
        },
      },
      required: ["target"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_type",
    description: "Type text into editable element",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference from snapshot or selector" },
        text: { type: "string", description: "Text to type into the element" },
        submit: { type: "boolean", description: "Whether to submit entered text (press Enter after)" },
        slowly: { type: "boolean", description: "Whether to type one character at a time" },
      },
      required: ["target", "text"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_fill_form",
    description: "Fill multiple form fields",
    inputSchema: {
      type: "object",
      properties: {
        fields: {
          type: "array",
          description: "Fields to fill in",
          items: {
            type: "object",
            properties: {
              element: { type: "string", description: "Human-readable element description" },
              target: { type: "string", description: "Exact target element reference or selector" },
              name: { type: "string", description: "Human-readable field name" },
              type: { type: "string", enum: ["textbox", "checkbox", "radio", "combobox", "slider"] },
              value: { type: "string", description: "Value to fill in the field" },
            },
            required: ["target", "name", "type", "value"],
            additionalProperties: false,
          },
        },
      },
      required: ["fields"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_select_option",
    description: "Select an option in a dropdown",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference or selector" },
        values: { type: "array", items: { type: "string" }, description: "Values or labels to select" },
      },
      required: ["target", "values"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_press_key",
    description: "Press a key on the keyboard",
    inputSchema: {
      type: "object",
      properties: {
        key: { type: "string", description: "Name of the key to press, e.g. Enter or ArrowLeft" },
      },
      required: ["key"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_hover",
    description: "Hover over element on page",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference or selector" },
      },
      required: ["target"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_wait_for",
    description: "Wait for text to appear/disappear or a specified time to pass",
    inputSchema: {
      type: "object",
      properties: {
        time: { type: "number", description: "Seconds to wait (max 30), or timeout when paired with text/textGone" },
        text: { type: "string", description: "The text to wait for" },
        textGone: { type: "string", description: "The text to wait for to disappear" },
      },
      additionalProperties: false,
    },
  },
  {
    name: "browser_tabs",
    description: "List, create, close, or select a browser tab",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "new", "close", "select"], description: "Operation to perform" },
        index: { type: "number", description: "Tab index for close/select" },
        url: { type: "string", description: "URL to navigate to when action=new" },
        isolatedContext: { type: "string", description: "Optional isolated context name for action=new" },
      },
      required: ["action"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_evaluate",
    description: "Evaluate JavaScript expression on page or element",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference or selector" },
        function: { type: "string", description: "() => { ... } or (element) => { ... }" },
        filename: { type: "string", description: "Optional file path to save the JSON/text result" },
      },
      required: ["function"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_run_code_unsafe",
    description: "Run inline Playwright code in the local Node process. Auto mode and individual approval required.",
    inputSchema: {
      type: "object",
      properties: {
        code: { type: "string", description: "Async function taking page: async (page) => { ... }" },
      },
      required: ["code"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_take_screenshot",
    description: "Take a screenshot of the current page or target element (JPEG q=65 default for compact relay transfer)",
    inputSchema: {
      type: "object",
      properties: {
        element: { type: "string", description: "Human-readable element description" },
        target: { type: "string", description: "Exact target element reference or selector" },
        type: { type: "string", enum: ["png", "jpeg", "webp"], description: "Image format (default jpeg)" },
        quality: { type: "number", description: "JPEG quality 1-100 (default 65)" },
        filename: { type: "string", description: "Optional file path to save screenshot" },
        fullPage: { type: "boolean", description: "Capture full scrollable page" },
        scale: { type: "string", enum: ["css", "device"], default: "css", description: "Resolution scale (default css)" },
        ocr: { type: "boolean", description: "Run local Windows offline OCR on the screenshot and append recognized text (helps Gemini Web read screenshots)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "browser_handle_dialog",
    description: "Handle a JavaScript alert, confirm, or prompt dialog",
    inputSchema: {
      type: "object",
      properties: {
        accept: { type: "boolean", description: "Whether to accept the dialog" },
        promptText: { type: "string", description: "Text to enter for prompt dialog" },
      },
      required: ["accept"],
      additionalProperties: false,
    },
  },
  {
    name: "browser_close",
    description: "Close the browser and free local browser memory immediately",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "browser_batch",
    description: "Execute 1-12 sequential browser actions in a single round-trip with event-driven waits and a single final snapshot (never runs evaluate/run_code_unsafe)",
    inputSchema: {
      type: "object",
      properties: {
        steps: {
          type: "array",
          description: "Ordered list of browser actions (1-12)",
          items: {
            type: "object",
            properties: {
              action: {
                type: "string",
                enum: [
                  "navigate",
                  "navigate_back",
                  "click",
                  "type",
                  "fill_form",
                  "select_option",
                  "press_key",
                  "hover",
                  "wait_for",
                  "snapshot",
                  "screenshot",
                  "tabs",
                ],
              },
              url: { type: "string" },
              target: { type: "string" },
              text: { type: "string" },
              textGone: { type: "string" },
              submit: { type: "boolean" },
              slowly: { type: "boolean" },
              doubleClick: { type: "boolean" },
              button: { type: "string", enum: ["left", "right", "middle"] },
              values: { type: "array", items: { type: "string" } },
              fields: { type: "array", items: { type: "object" } },
              key: { type: "string" },
              time: { type: "number" },
              mode: { type: "string", enum: ["interactive", "delta", "full", "none"] },
              type: { type: "string", enum: ["png", "jpeg", "webp"] },
              tabAction: { type: "string", enum: ["list", "new", "close", "select"] },
              index: { type: "number" },
            },
            required: ["action"],
          },
        },
        stop_on_error: { type: "boolean", description: "Abort remaining steps on first failure (default true)" },
        final_snapshot: {
          type: "string",
          enum: ["interactive", "delta", "full", "none"],
          description: "Snapshot mode included at end of batch (default interactive)",
        },
      },
      required: ["steps"],
      additionalProperties: false,
    },
  },
];

export function isPlaywrightServerConfig(srvCfg = {}) {
  if (!srvCfg || srvCfg.engine === "stdio" || srvCfg.engine === "ego") return false;
  if (srvCfg.engine === "inprocess") return true;
  const cmd = String(srvCfg.command || "").trim().toLowerCase();
  const args = Array.isArray(srvCfg.args) ? srvCfg.args.map(String) : [];
  return (
    args.some((a) => /@playwright\/mcp\b/i.test(a)) ||
    /@playwright\/mcp\b/i.test(cmd)
  );
}

export function parsePlaywrightArgs(args = [], vars = {}) {
  const opts = {
    browser: "chrome",
    userDataDir: "",
    outputDir: path.join(vars.STATE_DIR || process.cwd(), "pw-output"),
    cdpEndpoint: "",
    isolated: false,
    headless: process.env.GEMINI_HUB_BROWSER_HEADLESS === "1",
    executablePath: "",
  };
  for (let i = 0; i < args.length; i++) {
    const a = String(args[i]);
    if (a === "--browser" && i + 1 < args.length) {
      opts.browser = String(args[++i]);
    } else if (a === "--user-data-dir" && i + 1 < args.length) {
      opts.userDataDir = expandTemplateStr(args[++i] || "", vars);
    } else if (a === "--output-dir" && i + 1 < args.length) {
      opts.outputDir = expandTemplateStr(args[++i] || "", vars);
    } else if (a === "--cdp-endpoint" && i + 1 < args.length) {
      opts.cdpEndpoint = String(args[++i]);
    } else if (a === "--executable-path" && i + 1 < args.length) {
      opts.executablePath = expandTemplateStr(args[++i] || "", vars);
    } else if (a === "--isolated") {
      opts.isolated = true;
    } else if (a === "--headless") {
      opts.headless = true;
    }
  }
  return opts;
}

function cleanAriaLine(line) {
  return line.replace(PUA_RE, "").replace(/\s{2,}/g, " ").trimEnd();
}

export function pruneAriaSnapshot(rawSnapshot, opts = {}) {
  const mode = opts.mode || "interactive";
  const maxDepth = Number.isFinite(Number(opts.depth)) && Number(opts.depth) > 0 ? Number(opts.depth) : Infinity;
  const rawLines = String(rawSnapshot || "").split(/\r?\n/);

  if (mode === "full" && !Number.isFinite(maxDepth)) {
    return rawLines.map(cleanAriaLine).filter(Boolean).join("\n");
  }

  // Parse raw indentation tree so we can collapse pure container generic nodes safely.
  const nodes = [];
  for (const raw of rawLines) {
    const cleaned = cleanAriaLine(raw);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;
    const indent = cleaned.length - cleaned.trimStart().length;
    const level = Math.floor(indent / 2);
    if (!trimmed.startsWith("- ")) continue;
    const body = trimmed.slice(2);
    nodes.push({ level, body, children: [] });
  }

  const roots = [];
  const stack = [];
  for (const node of nodes) {
    while (stack.length > 0 && stack[stack.length - 1].level >= node.level) {
      stack.pop();
    }
    if (stack.length === 0) {
      roots.push(node);
    } else {
      stack[stack.length - 1].children.push(node);
    }
    stack.push(node);
  }

  if (mode === "full") {
    const out = [];
    const walkFull = (list, depth) => {
      if (depth > maxDepth) return;
      for (const n of list) {
        out.push(`${"  ".repeat(depth)}- ${n.body}`);
        if (n.children.length) walkFull(n.children, depth + 1);
      }
    };
    walkFull(roots, 0);
    return out.join("\n");
  }

  const classifyNode = (node) => {
    const body = node.body;
    if (body.startsWith("/")) {
      return { kind: "prop", hasText: body.length > 5 };
    }
    if (body.startsWith("text:")) {
      const content = body.slice(5).trim();
      return { kind: content ? "text" : "empty", hasText: content.length > 0 };
    }
    const roleMatch = /^([a-zA-Z_-]+)(?:\s+"([^"]*)")?(.*)$/.exec(body);
    const role = (roleMatch?.[1] || "").toLowerCase();
    const label = roleMatch?.[2] || "";
    const rest = roleMatch?.[3] || "";
    const hasInlineValue = /:\s*\S+/.test(rest) || /\[\s*cursor=pointer\s*\]/.test(rest);
    if (INTERACTIVE_ROLES.has(role)) return { kind: "keep", role };
    if (SEMANTIC_ROLES.has(role)) return { kind: "keep", role };
    if (CONTAINER_ROLES.has(role)) {
      if (label.trim() || hasInlineValue) return { kind: "keep", role };
      return { kind: "container", role };
    }
    if (!role) return { kind: "empty" };
    return { kind: "keep", role };
  };

  const out = [];
  const pruneWalk = (list, depth) => {
    if (depth > maxDepth) return;
    for (const node of list) {
      const cls = classifyNode(node);
      if (cls.kind === "empty") continue;
      if (cls.kind === "container") {
        // Collapse container node directly, promoting kept descendants without inflating indentation
        if (node.children.length > 0) {
          pruneWalk(node.children, depth);
        }
        continue;
      }
      if (cls.kind === "prop" || cls.kind === "text") {
        out.push(`${"  ".repeat(depth)}- ${node.body}`);
        continue;
      }
      // Keep interactive/semantic node
      out.push(`${"  ".repeat(depth)}- ${node.body}`);
      if (node.children.length > 0) {
        pruneWalk(node.children, depth + 1);
      }
    }
  };

  pruneWalk(roots, 0);
  if (out.length === 0) {
    return rawLines.map(cleanAriaLine).filter(Boolean).slice(0, 60).join("\n");
  }
  return out.join("\n");
}

export function computeSnapshotDelta(prevText, nextText) {
  if (!prevText) return { mode: "interactive", text: nextText };
  const prevLines = prevText.split("\n");
  const nextLines = nextText.split("\n");
  const prevSet = new Set(prevLines);
  const added = [];
  let unchanged = 0;
  for (const line of nextLines) {
    if (prevSet.has(line)) {
      unchanged++;
    } else {
      added.push(line);
    }
  }
  const nextSet = new Set(nextLines);
  const removedCount = prevLines.reduce((acc, l) => acc + (nextSet.has(l) ? 0 : 1), 0);

  if (added.length === 0 && removedCount === 0) {
    return { mode: "delta", text: "(no interactive DOM/ARIA changes since last snapshot)" };
  }
  if (added.length > nextLines.length * 0.7 && nextLines.length > 15) {
    return { mode: "interactive", text: nextText };
  }
  const summary = [`[delta snapshot: +${added.length} / -${removedCount} lines, ${unchanged} unchanged]`];
  for (const line of added.slice(0, 120)) {
    summary.push(`+ ${line}`);
  }
  if (added.length > 120) {
    summary.push(`... (+${added.length - 120} more added lines)`);
  }
  return { mode: "delta", text: summary.join("\n") };
}
