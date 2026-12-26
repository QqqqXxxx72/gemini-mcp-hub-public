import { randomBytes } from "node:crypto";
import { writeFile } from "node:fs/promises";

const file = new URL("../.dev.vars", import.meta.url);
const keys = ["ADMIN_PASSWORD", "CLIENT_TOKEN", "SESSION_SECRET"];
const content = keys.map(key => key + "=" + randomBytes(32).toString("hex")).join("\n") + "\n";
try {
  await writeFile(file, content, { flag: "wx", mode: 0o600 });
  console.log("Created local test credentials in .dev.vars.");
} catch (error) {
  if (error.code !== "EEXIST") throw error;
  console.error("Existing .dev.vars left untouched. Verify it contains only local test credentials.");
  process.exitCode = 1;
}
