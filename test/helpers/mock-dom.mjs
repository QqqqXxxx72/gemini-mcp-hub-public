// Minimal browser DOM + WebSocket + fetch test harness for testing public/console.js in Node.mjs.

import fs from "node:fs/promises";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "../..");

class FakeClassList {
  constructor(el) {
    this.el = el;
    this._set = new Set();
  }
  _syncFromAttr(val) {
    this._set = new Set(String(val || "").split(/\s+/).filter(Boolean));
  }
  _syncToAttr() {
    this.el._attrs.set("class", [...this._set].join(" "));
  }
  add(...names) {
    for (const n of names) if (n) this._set.add(n);
    this._syncToAttr();
  }
  remove(...names) {
    for (const n of names) this._set.delete(n);
    this._syncToAttr();
  }
  toggle(name, force) {
    if (force === undefined) {
      if (this._set.has(name)) this._set.delete(name);
      else this._set.add(name);
    } else if (force) {
      this._set.add(name);
    } else {
      this._set.delete(name);
    }
    this._syncToAttr();
    return this._set.has(name);
  }
  contains(name) {
    return this._set.has(name);
  }
}

class FakeStyle {
  constructor() {
    this._props = new Map();
    this.cssText = "";
    this.display = "";
    this.position = "";
    this.opacity = "";
  }
  setProperty(k, v) {
    this._props.set(String(k), String(v));
  }
  getPropertyValue(k) {
    return this._props.get(String(k)) || "";
  }
}

class FakeElement {
  constructor(tagName = "div", ownerDocument = null) {
    this.tagName = String(tagName || "div").toUpperCase();
    this.ownerDocument = ownerDocument;
    this.children = [];
    this.parentNode = null;
    this._attrs = new Map();
    this.classList = new FakeClassList(this);
    this.style = new FakeStyle();
    const toAttr = (prop) =>
      "data-" + String(prop).replace(/[A-Z]/g, (m) => "-" + m.toLowerCase());
    this.dataset = new Proxy(
      {},
      {
        get: (_t, prop) => (typeof prop === "string" ? this._attrs.get(toAttr(prop)) : undefined),
        set: (_t, prop, val) => {
          if (typeof prop === "string") this._attrs.set(toAttr(prop), String(val));
          return true;
        },
        deleteProperty: (_t, prop) => {
          if (typeof prop === "string") this._attrs.delete(toAttr(prop));
          return true;
        },
        has: (_t, prop) => (typeof prop === "string" ? this._attrs.has(toAttr(prop)) : false),
      }
    );
    this._listeners = new Map();
    this.textContent = "";
    this.value = "";
    this.checked = false;
    this.disabled = false;
    this.readOnly = false;
    this.open = false;
    this.returnValue = "";
    this.type = "";
    this.title = "";
    this.id = "";
    this.options = [];
  }

  get className() {
    return this._attrs.get("class") || "";
  }
  set className(val) {
    this._attrs.set("class", String(val || ""));
    this.classList._syncFromAttr(val);
  }

  get firstElementChild() {
    return this.children[0] || null;
  }
  get nextElementSibling() {
    if (!this.parentNode) return null;
    const idx = this.parentNode.children.indexOf(this);
    return idx >= 0 ? this.parentNode.children[idx + 1] || null : null;
  }

  setAttribute(k, v) {
    const key = String(k);
    const val = String(v);
    this._attrs.set(key, val);
    if (key === "id") {
      this.id = val;
      if (this.ownerDocument) this.ownerDocument._byId.set(val, this);
    } else if (key === "class") {
      this.classList._syncFromAttr(val);
    } else if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      this.dataset[camel] = val;
    }
  }

  getAttribute(k) {
    return this._attrs.has(String(k)) ? this._attrs.get(String(k)) : null;
  }

  hasAttribute(k) {
    return this._attrs.has(String(k));
  }

  removeAttribute(k) {
    const key = String(k);
    this._attrs.delete(key);
    if (key.startsWith("data-")) {
      const camel = key.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      delete this.dataset[camel];
    }
  }

  appendChild(node) {
    if (!node) return node;
    if (node.tagName === "#fragment") {
      const list = [...node.children];
      for (const ch of list) this.appendChild(ch);
      node.children = [];
      return node;
    }
    if (node.parentNode) {
      const oldIdx = node.parentNode.children.indexOf(node);
      if (oldIdx >= 0) node.parentNode.children.splice(oldIdx, 1);
    }
    node.parentNode = this;
    this.children.push(node);
    if (this.tagName === "SELECT" && node.tagName === "OPTION") {
      this.options.push(node);
    }
    return node;
  }

  insertBefore(node, ref) {
    if (!ref) return this.appendChild(node);
    if (node.parentNode) {
      const oldIdx = node.parentNode.children.indexOf(node);
      if (oldIdx >= 0) node.parentNode.children.splice(oldIdx, 1);
    }
    const idx = this.children.indexOf(ref);
    if (idx < 0) return this.appendChild(node);
    node.parentNode = this;
    this.children.splice(idx, 0, node);
    return node;
  }

  replaceWith(node) {
    if (!this.parentNode) return;
    const p = this.parentNode;
    const idx = p.children.indexOf(this);
    if (idx < 0) return;
    if (node.parentNode) {
      const oldIdx = node.parentNode.children.indexOf(node);
      if (oldIdx >= 0) node.parentNode.children.splice(oldIdx, 1);
    }
    node.parentNode = p;
    p.children[idx] = node;
    this.parentNode = null;
  }

  remove() {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }

  replaceChildren(...nodes) {
    for (const ch of this.children) ch.parentNode = null;
    this.children = [];
    this.options = [];
    for (const n of nodes) this.appendChild(n);
    if (this.tagName === "SELECT" && this.options.length > 0 && !this.options.some((o) => o.value === this.value)) {
      this.value = this.options[0].value;
    }
  }

  addEventListener(type, fn) {
    if (!this._listeners.has(type)) this._listeners.set(type, []);
    this._listeners.get(type).push(fn);
  }

  removeEventListener(type, fn) {
    const arr = this._listeners.get(type);
    if (!arr) return;
    const idx = arr.indexOf(fn);
    if (idx >= 0) arr.splice(idx, 1);
  }

  async dispatchEvent(ev) {
    const event = ev && typeof ev === "object" ? ev : { type: String(ev) };
    event.target = event.target || this;
    event.currentTarget = this;
    event.preventDefault = event.preventDefault || (() => {});
    event.stopPropagation = event.stopPropagation || (() => {});
    const arr = [...(this._listeners.get(event.type) || [])];
    for (const fn of arr) {
      await fn.call(this, event);
    }
    const handlerProp = `on${event.type}`;
    if (typeof this[handlerProp] === "function") {
      await this[handlerProp](event);
    }
  }

  matches(sel) {
    const s = String(sel || "").trim();
    if (!s) return false;
    if (s.includes(",")) return s.split(",").some((part) => this.matches(part));
    const attrParts = [];
    const withoutAttrs = s.replace(/\[([a-zA-Z0-9_-]+)(?:(\^?=)(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/g, (_m, attr, op, dq, sq, bare) => {
      const expectedVal = dq !== undefined ? dq : sq !== undefined ? sq : bare;
      attrParts.push({ attr, op, expectedVal });
      return "";
    });
    const parts = withoutAttrs.split(".");
    const tagPart = parts[0];
    if (tagPart && tagPart !== "*" && tagPart.toUpperCase() !== this.tagName) return false;
    for (let i = 1; i < parts.length; i++) {
      if (parts[i] && !this.classList.contains(parts[i])) return false;
    }
    for (const { attr, op, expectedVal } of attrParts) {
      if (!this.hasAttribute(attr)) return false;
      if (expectedVal !== undefined) {
        const actual = String(this.getAttribute(attr) ?? "");
        if (op === "^=" ? !actual.startsWith(expectedVal) : actual !== expectedVal) return false;
      }
    }
    return true;
  }

  _walk(pred, out = []) {
    for (const ch of this.children) {
      if (pred(ch)) out.push(ch);
      ch._walk(pred, out);
    }
    return out;
  }

  querySelectorAll(sel) {
    // Like a static NodeList, allow indexing, iteration and forEach but no Array.find.
    const nodes = this._matchingNodes(sel);
    return Object.assign({
      length: nodes.length,
      [Symbol.iterator]: nodes.values.bind(nodes),
      forEach: nodes.forEach.bind(nodes),
      item: (i) => nodes[i] ?? null,
    }, nodes);
  }

  _matchingNodes(sel) {
    const s = String(sel || "").trim();
    if (s.startsWith("#")) {
      const m = s.match(/^#([a-zA-Z0-9_-]+)\s+(.+)$/);
      if (m) {
        const root = this.ownerDocument?.getElementById(m[1]);
        return root ? root._matchingNodes(m[2]) : [];
      }
    }
    if (s.startsWith(":scope > ")) {
      const inner = s.slice(":scope > ".length).trim();
      return this.children.filter((ch) => ch.matches(inner));
    }
    if (s.includes("[")) {
      const attrMatch = s.match(/^([a-zA-Z0-9_-]*)\[([a-zA-Z0-9_-]+)(?:(\^?=)(?:"([^"]*)"|'([^']*)'|([^\]]*)))?\]/);
      if (attrMatch) {
        const [, tag, attr, op, dq, sq, bare] = attrMatch;
        const expectedVal = dq !== undefined ? dq : sq !== undefined ? sq : bare;
        return this._walk((el) => {
          if (tag && el.tagName !== tag.toUpperCase()) return false;
          if (!el.hasAttribute(attr)) return false;
          if (expectedVal !== undefined) {
            const actual = String(el.getAttribute(attr) ?? "");
            return op === "^=" ? actual.startsWith(expectedVal) : actual === expectedVal;
          }
          return true;
        });
      }
    }
    return this._walk((el) => el.matches(s));
  }

  querySelector(sel) {
    return this.querySelectorAll(sel)[0] || null;
  }

  closest(sel) {
    let cur = this;
    while (cur) {
      if (cur.matches && cur.matches(sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  focus() {}
  select() {}
  reportValidity() { return true; }
  requestSubmit() {
    return this.dispatchEvent({ type: "submit" });
  }
  showModal() {
    this.open = true;
  }
  close(ret = "") {
    const wasOpen = this.open;
    this.open = false;
    this.returnValue = ret;
    if (wasOpen) {
      void this.dispatchEvent({ type: "close" });
    }
  }
  getBoundingClientRect() {
    return { left: 0, top: 0, width: 100, height: 100 };
  }
  getAnimations() { return []; }
  get offsetWidth() { return 0; }
}

export function makeJsonRes(data, status = 200, extraHeaders = {}) {
  const txt = typeof data === "string" ? data : JSON.stringify(data);
  const headers = { "content-type": "application/json", ...extraHeaders };
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (k) => headers[String(k || "").toLowerCase()] || null,
    },
    text: async () => txt,
    json: async () => JSON.parse(txt),
  };
}

export class FakeConsoleWs {
  constructor(url, onConstruct = null) {
    this.url = url;
    this.readyState = 0;
    this.sent = [];
    if (typeof onConstruct === "function") onConstruct(this);
    setTimeout(() => {
      if (this.readyState === 0) {
        this.readyState = 1;
        this.onopen?.();
      }
    }, 5);
  }
  send(data) {
    this.sent.push(data);
  }
  close() {
    this.readyState = 3;
    this.onclose?.();
  }
  emitMessage(obj) {
    this.onmessage?.({ data: typeof obj === "string" ? obj : JSON.stringify(obj) });
  }
}

export async function createConsoleHarness({
  fetchImpl,
  WebSocketImpl,
  sessionResponse = () => makeJsonRes({ authenticated: true }),
}) {
  const html = await fs.readFile(path.join(ROOT, "public", "index.html"), "utf-8");
  const doc = {
    title: "GeminiMcpHub 控制台",
    visibilityState: "visible",
    _byId: new Map(),
    _listeners: new Map(),
    documentElement: null,
    body: null,
    createElement(tag) {
      return new FakeElement(tag, doc);
    },
    createElementNS(_ns, tag) {
      return new FakeElement(tag, doc);
    },
    createDocumentFragment() {
      return new FakeElement("#fragment", doc);
    },
    getElementById(id) {
      if (!this._byId.has(id)) {
        const el = new FakeElement("div", doc);
        el.setAttribute("id", id);
        this._byId.set(id, el);
      }
      return this._byId.get(id);
    },
    querySelectorAll(sel) {
      return this.body.querySelectorAll(sel);
    },
    querySelector(sel) {
      return this.body.querySelector(sel);
    },
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    },
    removeEventListener() {},
    async dispatchEvent(ev) {
      const arr = [...(this._listeners.get(ev.type) || [])];
      for (const fn of arr) await fn.call(this, ev);
    },
  };
  doc.documentElement = new FakeElement("html", doc);
  doc.body = new FakeElement("body", doc);
  doc.documentElement.appendChild(doc.body);

  const tagRe = /<([a-zA-Z0-9-]+)([^>]*)>/g;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    const tag = m[1].toLowerCase();
    const attrs = m[2] || "";
    const idMatch = attrs.match(/\bid="([^"]+)"/);
    if (idMatch) {
      const el = new FakeElement(tag, doc);
      el.setAttribute("id", idMatch[1]);
      if (/\bclass="([^"]+)"/.test(attrs)) {
        el.className = attrs.match(/\bclass="([^"]+)"/)[1];
      }
      doc.body.appendChild(el);
    }
  }

  const topbar = doc.getElementById("topbar");
  for (const id of ["sectionNav", "topActions"]) {
    const el = doc.getElementById(id);
    if (el && el.parentNode !== topbar) topbar.appendChild(el);
  }
  const topActions = doc.getElementById("topActions");
  for (const id of ["deviceSelect", "btnRefresh", "btnLogout"]) {
    const el = doc.getElementById(id);
    if (el && el.parentNode !== topActions) topActions.appendChild(el);
  }
  const loginCard = doc.getElementById("loginCard");
  const loginForm = doc.getElementById("loginForm");
  if (loginForm && loginForm.parentNode !== loginCard) loginCard.appendChild(loginForm);
  for (const id of ["loginPw", "toggleLoginPw", "loginErr", "btnLoginSubmit"]) {
    const el = doc.getElementById(id);
    if (el && el.parentNode !== loginForm) loginForm.appendChild(el);
  }
  const btnLoginSubmit = doc.getElementById("btnLoginSubmit");
  if (btnLoginSubmit) {
    btnLoginSubmit.setAttribute("type", "submit");
    btnLoginSubmit.type = "submit";
    if (!btnLoginSubmit.textContent) btnLoginSubmit.textContent = "登录控制台";
  }

  // Ensure key structural containers hold their child controls so querySelectorAll works accurately
  const deviceContent = doc.getElementById("deviceContent");
  for (const id of [
    "btnEditDevName", "devNameForm", "devNameInput", "btnSaveDevName", "btnCancelDevName",
    "btnGenPairingCode", "btnRotateToken", "btnDeleteDevice",
    "btnEmergencyReadonly", "modeReadonly", "modeAuto", "modeBypass",
    "btnOcrOff", "btnOcrWin", "btnStdSessionProbe", "btnQuickContext7", "btnAddExtServer", "btnReloadExtHub",
    "wsForm", "wsInput", "wsList", "allowDomainForm", "allowDomainInput", "blockDomainForm", "blockDomainInput",
    "strictAllowToggle", "btnQuickAllowSsh", "btnResetDomainPolicy", "allowDomainList", "blockDomainList",
    "approvalList", "approvalHistoryList", "jobsList", "extServerList", "extToolList", "diffList", "pwForm"
  ]) {
    const el = doc.getElementById(id);
    if (el && el.parentNode !== deviceContent) {
      deviceContent.appendChild(el);
    }
  }
  const segTrack = new FakeElement("div", doc);
  segTrack.className = "seg-track";
  for (const id of ["modeReadonly", "modeAuto", "modeBypass"]) {
    segTrack.appendChild(doc.getElementById(id));
  }
  deviceContent.appendChild(segTrack);

  const win = {
    CSS: { supports: () => false },
    confirm: () => true,
    Notification: { permission: "default", requestPermission: async () => "default" },
    addEventListener() {},
  };

  const prevDesc = {};
  const setGlobal = (key, val) => {
    prevDesc[key] = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, {
      configurable: true,
      writable: true,
      enumerable: true,
      value: val,
    });
  };

  const wrappedFetch = async (url, opts) => {
    if (String(url) === "/api/auth/session" && sessionResponse !== null) {
      if (typeof sessionResponse === "function") {
        const custom = await sessionResponse(url, opts);
        if (custom !== undefined) return custom;
      } else {
        return sessionResponse;
      }
    }
    return await fetchImpl(url, opts);
  };

  setGlobal("window", win);
  setGlobal("document", doc);
  setGlobal("location", { origin: "http://127.0.0.1:8787", protocol: "http:", host: "127.0.0.1:8787" });
  setGlobal("fetch", wrappedFetch);
  setGlobal("WebSocket", WebSocketImpl);
  setGlobal("Notification", win.Notification);
  setGlobal("navigator", { clipboard: { writeText: async () => {} } });
  setGlobal("getComputedStyle", () => ({ display: "none" }));
  setGlobal("requestAnimationFrame", (fn) => setTimeout(fn, 0));

  return {
    doc,
    win,
    async mount(tag = Date.now()) {
      const url = new URL(`../../public/console.js?case=${encodeURIComponent(String(tag))}`, import.meta.url);
      await import(url.href);
      await new Promise((r) => setTimeout(r, 20));
    },
    restore() {
      for (const [k, d] of Object.entries(prevDesc)) {
        if (!d) delete globalThis[k];
        else Object.defineProperty(globalThis, k, d);
      }
    },
  };
}
