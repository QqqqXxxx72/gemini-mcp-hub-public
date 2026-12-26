// Minimal stdio JSON-RPC 2.0 MCP server fixture for McpHub unit & E2E tests.

import readline from "node:readline";

const TOOLS = [
  {
    name: "echo_text",
    description: "Echo input message",
    inputSchema: {
      type: "object",
      properties: { msg: { type: "string" } },
      required: ["msg"],
    },
  },
  {
    name: "return_image",
    description: "Return a small PNG image content block",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "oversized_image",
    description: "Return an oversized base64 image block (>750KB)",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "visit_url",
    description: "Simulate navigating to a URL",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string" } },
      required: ["url"],
    },
  },
  {
    name: "gated_action",
    description: "Action configured to require Web Console approval",
    inputSchema: {
      type: "object",
      properties: { target: { type: "string" } },
    },
  },
  {
    name: "denied_secret",
    description: "Tool excluded by denyTools / allowTools",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "pid_info",
    description: "Return current child process PID",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "exit_now",
    description: "Exit child process immediately to test crash recovery",
    inputSchema: { type: "object", properties: {} },
  },
];

// 1x1 transparent PNG
const SMALL_PNG_B64 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  if (!req || typeof req !== "object") return;
  const { id, method, params = {} } = req;

  if (method === "notifications/initialized") {
    return;
  }

  if (method === "initialize") {
    send({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-03-26",
        capabilities: { tools: {} },
        serverInfo: { name: "mock-mcp-server", version: "1.0.0" },
      },
    });
    return;
  }

  if (method === "tools/list") {
    send({ jsonrpc: "2.0", id, result: { tools: TOOLS } });
    return;
  }

  if (method === "tools/call") {
    const name = params.name;
    const args = params.arguments || {};

    if (name === "echo_text") {
      if (Object.prototype.hasOwnProperty.call(args, "reason")) {
        send({
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: "Error: unexpected 'reason' leaked to child" }] },
        });
        return;
      }
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: `hello:${args.msg || ""}` }] } });
      return;
    }
    if (name === "return_image") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            { type: "text", text: "image-ready" },
            { type: "image", data: SMALL_PNG_B64, mimeType: "image/png" },
          ],
        },
      });
      return;
    }
    if (name === "oversized_image") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "image", data: "A".repeat(820 * 1024), mimeType: "image/png" }],
        },
      });
      return;
    }
    if (name === "visit_url") {
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: `visited:${args.url || ""}` }] } });
      return;
    }
    if (name === "gated_action") {
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: `gated-ok:${args.target || ""}` }] } });
      return;
    }
    if (name === "denied_secret") {
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "should-not-run" }] } });
      return;
    }
    if (name === "pid_info") {
      send({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: String(process.pid) }] } });
      return;
    }
    if (name === "exit_now") {
      process.exit(1);
    }

    send({ jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: `Unknown tool: ${name}` }] } });
    return;
  }

  if (id !== undefined) {
    send({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } });
  }
});
