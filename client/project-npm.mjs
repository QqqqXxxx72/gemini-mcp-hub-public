// Read-only npm metadata inspector for a project root.
// Accepts only an injected read(relativePath, maxBytes) helper; never executes code or echoes raw data.

const PACKAGE_JSON_MAX_BYTES = 256 * 1024;
const PACKAGE_LOCK_MAX_BYTES = 2 * 1024 * 1024;
const SCRIPT_NAMES = ["build", "test", "lint", "typecheck"];
const DEP_GROUPS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseJsonObject(raw) {
  const clean = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  try {
    const parsed = JSON.parse(clean);
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function readFixedFile(read, relPath, maxBytes) {
  try {
    const data = await read(relPath, maxBytes);
    if (data === null) return { state: "absent", text: "" };
    if (typeof data !== "string") return { state: "unavailable", text: "" };
    return { state: "ok", text: data };
  } catch {
    return { state: "unavailable", text: "" };
  }
}

function extractScripts(pkg) {
  const hasScripts = Object.hasOwn(pkg, "scripts");
  if (hasScripts && !isPlainObject(pkg.scripts)) {
    return null;
  }
  const src = hasScripts ? pkg.scripts : null;
  const scripts = { build: false, test: false, lint: false, typecheck: false };
  if (src) {
    for (const name of SCRIPT_NAMES) {
      if (Object.hasOwn(src, name) && typeof src[name] === "string" && src[name].trim().length > 0) {
        scripts[name] = true;
      }
    }
  }
  return scripts;
}

function extractDepGroups(obj) {
  const groups = [];
  for (const groupName of DEP_GROUPS) {
    const map = new Map();
    if (Object.hasOwn(obj, groupName)) {
      const rawGroup = obj[groupName];
      if (!isPlainObject(rawGroup)) return null;
      for (const key of Object.keys(rawGroup)) {
        const val = rawGroup[key];
        if (typeof val !== "string") return null;
        map.set(key, val);
      }
    }
    groups.push(map);
  }
  return groups;
}

function depGroupsMatch(left, right) {
  for (let i = 0; i < left.length; i++) {
    const a = left[i];
    const b = right[i];
    if (a.size !== b.size) return false;
    for (const [key, val] of a) {
      if (!b.has(key) || b.get(key) !== val) return false;
    }
  }
  return true;
}

function compareLockfile(manifestDeps, rawLockText) {
  const lock = parseJsonObject(rawLockText);
  if (!lock || !Object.hasOwn(lock, "lockfileVersion")) return "invalid";
  const version = lock.lockfileVersion;
  if (typeof version !== "number" || !Number.isInteger(version) || version < 1) return "invalid";
  if (version !== 2 && version !== 3) return "unsupported";
  if (!Object.hasOwn(lock, "packages") || !isPlainObject(lock.packages)) return "invalid";
  if (!Object.hasOwn(lock.packages, "") || !isPlainObject(lock.packages[""])) return "invalid";
  const lockDeps = extractDepGroups(lock.packages[""]);
  if (!lockDeps) return "invalid";
  return depGroupsMatch(manifestDeps, lockDeps) ? "match" : "mismatch";
}

export async function inspectNpm(read) {
  if (typeof read !== "function") {
    return { status: "unavailable" };
  }
  const pkgRead = await readFixedFile(read, "package.json", PACKAGE_JSON_MAX_BYTES);
  if (pkgRead.state !== "ok") {
    return { status: pkgRead.state };
  }
  const pkg = parseJsonObject(pkgRead.text);
  if (!pkg) {
    return { status: "invalid" };
  }
  const scripts = extractScripts(pkg);
  if (!scripts) {
    return { status: "invalid" };
  }
  const manifestDeps = extractDepGroups(pkg);
  if (!manifestDeps) {
    return { status: "invalid" };
  }

  const lockRead = await readFixedFile(read, "package-lock.json", PACKAGE_LOCK_MAX_BYTES);
  if (lockRead.state !== "ok") {
    return { status: "ok", scripts, lock: lockRead.state, compared: false };
  }
  const lock = compareLockfile(manifestDeps, lockRead.text);
  return {
    status: "ok",
    scripts,
    lock,
    compared: lock === "match" || lock === "mismatch",
  };
}
