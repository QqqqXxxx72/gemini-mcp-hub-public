// Stateless state-merging, validation, keyed DOM reconciliation, and WS lifecycle controller for Web Console.

export function isPlainObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function isValidStopEpoch(epoch) {
  return typeof epoch === "number" && Number.isSafeInteger(epoch) && epoch > 0;
}

export function getStopRev(stop) {
  return typeof stop?.rev === "number" && Number.isSafeInteger(stop.rev) && stop.rev > 0 ? stop.rev : 0;
}

export function shouldApplyAutomationStop(curStop, nextStop) {
  if (!nextStop || typeof nextStop !== "object") return false;
  if (!curStop || typeof curStop !== "object") return true;
  const curEpoch = isValidStopEpoch(curStop.epoch) ? curStop.epoch : 0;
  const nextEpoch = isValidStopEpoch(nextStop.epoch) ? nextStop.epoch : 0;
  if (nextEpoch < curEpoch) return false;
  if (nextEpoch > curEpoch) return true;
  const curRev = getStopRev(curStop);
  const nextRev = getStopRev(nextStop);
  if (curRev > 0 && nextRev > 0 && nextRev !== curRev) {
    return nextRev > curRev;
  }
  if (curStop.active && nextStop.active) {
    const curConfirmedAt = curStop.lastOutcome?.clientConfirmedAt;
    const nextConfirmedAt = nextStop.lastOutcome?.clientConfirmedAt;
    const curConfirmed = typeof curConfirmedAt === "number" && Number.isFinite(curConfirmedAt) && curConfirmedAt > 0;
    const nextConfirmed = typeof nextConfirmedAt === "number" && Number.isFinite(nextConfirmedAt) && nextConfirmedAt > 0;
    if (curConfirmed && !nextConfirmed) {
      const curConn = typeof curStop.lastOutcome?.clientConfirmedConnId === "string"
        ? curStop.lastOutcome.clientConfirmedConnId
        : "";
      const hasNextTarget = Object.prototype.hasOwnProperty.call(nextStop.lastOutcome || {}, "targetConnId");
      const nextTarget = hasNextTarget && typeof nextStop.lastOutcome?.targetConnId === "string"
        ? nextStop.lastOutcome.targetConnId
        : "";
      if (hasNextTarget && nextTarget !== curConn) return true;
      return false;
    }
  }
  return true;
}

export function isSafePublicGrantId(id) {
  return typeof id === "string" && id.length > 0 && id.length <= 128 && !/[\s\u0000-\u001f\u007f]/.test(id);
}

export function isValidTaskGrantTag(tag) {
  return typeof tag === "string" && /^[A-Za-z0-9._:-]{1,32}$/.test(tag);
}

export function normalizeProjectScope(raw) {
  if (typeof raw !== "string" || !raw || raw.includes("\r")) return "";
  const lines = raw.split("\n");
  if (lines.length < 1 || lines.length > 17) return "";
  for (const line of lines) {
    if (!line || line.length > 120 || !/^[a-zA-Z0-9_./-]+$/.test(line)) return "";
    if (line.startsWith("/") || line.endsWith("/") || line.includes("//")) return "";
    if (line.split("/").some((seg) => !seg || seg === "." || seg === "..")) return "";
  }
  return raw;
}

export function normalizeTaskGrant(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (!isSafePublicGrantId(raw.id)) return null;
  if (!isValidTaskGrantTag(raw.tag)) return null;
  if (typeof raw.tool !== "string" || !raw.tool.trim() || raw.tool.length > 160) return null;
  if (typeof raw.remaining !== "number" || !Number.isSafeInteger(raw.remaining) || raw.remaining < 0) return null;
  if (typeof raw.expiresAt !== "number" || !Number.isFinite(raw.expiresAt) || raw.expiresAt <= 0) return null;
  const out = {
    id: raw.id,
    tag: raw.tag,
    tool: raw.tool,
    remaining: raw.remaining,
    expiresAt: raw.expiresAt,
  };
  if (raw.kind === "project_test") {
    const scope = normalizeProjectScope(raw.projectScope);
    if (!scope) return null;
    out.kind = "project_test";
    out.projectScope = scope;
    if (raw.projectTaskEdits === true) out.projectTaskEdits = true;
  }
  return out;
}

export function recordRevokedTaskGrantId(revokedTaskGrantIds, id) {
  if (!revokedTaskGrantIds || !isSafePublicGrantId(id)) return;
  revokedTaskGrantIds.add(id);
  if (revokedTaskGrantIds.size > 64) {
    const first = revokedTaskGrantIds.values().next().value;
    if (first !== undefined) revokedTaskGrantIds.delete(first);
  }
}

export function shouldApplyTaskGrant(curRaw, nextRaw, revokedTaskGrantIds = null) {
  const cur = normalizeTaskGrant(curRaw);
  const next = normalizeTaskGrant(nextRaw);
  if (next === null) {
    if (cur) recordRevokedTaskGrantId(revokedTaskGrantIds, cur.id);
    return true;
  }
  if (revokedTaskGrantIds && revokedTaskGrantIds.has(next.id)) return false;
  if (cur && cur.id === next.id) {
    if (next.remaining > cur.remaining) return false;
    if (next.expiresAt > cur.expiresAt) return false;
    return true;
  }
  if (cur && cur.id !== next.id) {
    recordRevokedTaskGrantId(revokedTaskGrantIds, cur.id);
  }
  return true;
}

export function mergeMonotonicDeviceState(prevState, incoming, { isPatch = false, revokedTaskGrantIds = null } = {}) {
  const base = isPatch
    ? { ...prevState, ...incoming, type: "snapshot" }
    : incoming;
  const overrides = {};
  if (prevState && incoming.automationStop && !shouldApplyAutomationStop(prevState.automationStop, incoming.automationStop)) {
    overrides.automationStop = prevState.automationStop;
  }
  if (Object.prototype.hasOwnProperty.call(incoming, "taskGrant")) {
    const normTg = normalizeTaskGrant(incoming.taskGrant);
    overrides.taskGrant = shouldApplyTaskGrant(prevState?.taskGrant, normTg, revokedTaskGrantIds)
      ? normTg
      : normalizeTaskGrant(prevState?.taskGrant);
  }
  if (Object.keys(overrides).length === 0) return base;
  return { ...base, ...overrides };
}

export function upsertBoundedList(list, item, maxLen, keyField = "id") {
  const arr = Array.isArray(list) ? list.filter((x) => x && x[keyField] !== item[keyField]) : [];
  arr.unshift(item);
  if (arr.length > maxLen) arr.length = maxLen;
  return arr;
}

export function mergeUiEvent(currentState, msg) {
  if (!currentState || !msg || !msg.item) return null;
  if (msg.op === "cmd_append") {
    return {
      section: "commands",
      state: { ...currentState, commands: upsertBoundedList(currentState.commands, msg.item, 40) },
    };
  }
  if (msg.op === "diff_append") {
    return {
      section: "diffs",
      state: { ...currentState, diffs: upsertBoundedList(currentState.diffs, msg.item, 30) },
    };
  }
  if (msg.op === "approval_upsert") {
    const prevList = Array.isArray(currentState.approvals) ? currentState.approvals : [];
    const idx = prevList.findIndex((a) => a && a.id === msg.item.id);
    const nextList = idx >= 0
      ? prevList.map((a, i) => (i === idx ? { ...a, ...msg.item } : a))
      : upsertBoundedList(prevList, msg.item, 30);
    return {
      section: "approvals",
      state: { ...currentState, approvals: nextList },
    };
  }
  if (msg.op === "job_upsert") {
    const prevList = Array.isArray(currentState.jobs) ? currentState.jobs : [];
    const idx = prevList.findIndex((j) => j && j.id === msg.item.id);
    const nextList = idx >= 0
      ? prevList.map((j, i) => (i === idx ? { ...j, ...msg.item } : j))
      : upsertBoundedList(prevList, msg.item, 20);
    return {
      section: "jobs",
      state: { ...currentState, jobs: nextList },
    };
  }
  return null;
}

export function reconcileKeyedList(container, items, getKey, getSig, buildNode, emptyText) {
  if (!items.length) {
    if (container.dataset.empty !== "1" || container.dataset.emptyText !== emptyText) {
      const emptyEl = document.createElement("div");
      emptyEl.className = "muted";
      emptyEl.textContent = emptyText;
      container.replaceChildren(emptyEl);
      container.dataset.empty = "1";
      container.dataset.emptyText = emptyText;
    }
    return;
  }

  if (container.dataset.empty === "1") {
    container.replaceChildren();
    delete container.dataset.empty;
    delete container.dataset.emptyText;
  }

  const existing = new Map();
  for (let i = 0; i < container.children.length; i++) {
    const child = container.children[i];
    const k = child.dataset && child.dataset.itemKey;
    if (k && !existing.has(k)) existing.set(k, child);
  }

  const keepKeys = new Set();
  const desired = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const key = String(getKey(item, i));
    const sig = String(getSig(item, i));
    keepKeys.add(key);

    const oldNode = existing.get(key);
    if (oldNode && oldNode.dataset.itemSig === sig) {
      desired.push(oldNode);
      continue;
    }

    const nextNode = buildNode(item, i);
    nextNode.dataset.itemKey = key;
    nextNode.dataset.itemSig = sig;
    if (oldNode && oldNode.parentNode === container) {
      oldNode.replaceWith(nextNode);
    }
    desired.push(nextNode);
  }

  for (let i = container.children.length - 1; i >= 0; i--) {
    const child = container.children[i];
    const k = child.dataset && child.dataset.itemKey;
    if (!k || !keepKeys.has(k)) {
      child.remove();
    }
  }

  let cursor = container.firstElementChild;
  for (let i = 0; i < desired.length; i++) {
    const node = desired[i];
    if (node === cursor) {
      cursor = cursor.nextElementSibling;
    } else {
      container.insertBefore(node, cursor);
    }
  }
}

export function createWsController(deps) {
  let uiWs = null;
  let uiWsTimer = null;
  let uiPingTimer = null;
  let uiLastPongAt = 0;
  let uiWsBackoff = 1000;
  let uiManualClose = false;

  const stopUiPing = () => {
    if (uiPingTimer) {
      clearInterval(uiPingTimer);
      uiPingTimer = null;
    }
  };

  const disconnect = () => {
    uiManualClose = true;
    stopUiPing();
    if (uiWsTimer) {
      clearTimeout(uiWsTimer);
      uiWsTimer = null;
    }
    if (uiWs) {
      try { uiWs.close(); } catch {}
      uiWs = null;
    }
  };

  const connect = (id, expectedSeq = deps.getDeviceLoadSeq()) => {
    disconnect();
    if (!id || expectedSeq !== deps.getDeviceLoadSeq() || deps.getCurrentDeviceId() !== id) return;
    uiManualClose = false;
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(proto + "//" + location.host + "/ws/ui?deviceId=" + encodeURIComponent(id));
    uiWs = ws;
    const isCurrentSocket = () =>
      !uiManualClose &&
      uiWs === ws &&
      deps.getCurrentDeviceId() === id &&
      deps.getDeviceLoadSeq() === expectedSeq;

    ws.onopen = () => {
      if (!isCurrentSocket()) {
        try { ws.close(); } catch {}
        return;
      }
      uiWsBackoff = 1000;
      uiLastPongAt = Date.now();
      if (deps.getMetricsConnState() === "disconnected") {
        deps.setMetricsConnState("reconnecting");
        deps.renderMetricsOnly(null);
      }
      stopUiPing();
      uiPingTimer = setInterval(() => {
        if (!isCurrentSocket() || ws.readyState !== 1) return;
        if (Date.now() - uiLastPongAt > 75000) {
          try { ws.close(4002, "UI pong timeout"); } catch {}
          return;
        }
        try { ws.send("ping"); } catch {}
      }, 30000);
    };

    ws.onmessage = (ev) => {
      if (!isCurrentSocket()) return;
      if (ev.data === "pong") {
        uiLastPongAt = Date.now();
        return;
      }
      try {
        const msg = JSON.parse(ev.data);
        if (!isCurrentSocket()) return;
        if (msg.type === "pong") {
          uiLastPongAt = Date.now();
          return;
        }
        if (msg.deviceId && msg.deviceId !== id) return;
        const curState = deps.getCurrentState();
        const revokedIds = deps.getRevokedTaskGrantIds();
        if (msg.type === "snapshot") {
          deps.setMetricsConnState("live");
          deps.onRenderState(mergeMonotonicDeviceState(curState, msg, { isPatch: false, revokedTaskGrantIds: revokedIds }));
        } else if (msg.type === "patch" && curState) {
          const patchKeys = Object.keys(msg).filter((k) => k !== "type" && k !== "deviceId");
          if (patchKeys.length === 1 && patchKeys[0] === "automationMetrics") {
            deps.setMetricsConnState("live");
            const nextState = { ...curState, automationMetrics: msg.automationMetrics };
            deps.setCurrentState(nextState);
            deps.renderMetricsOnly(nextState);
            return;
          }
          if (Object.prototype.hasOwnProperty.call(msg, "automationMetrics")) {
            deps.setMetricsConnState("live");
          }
          deps.onRenderState(mergeMonotonicDeviceState(curState, msg, { isPatch: true, revokedTaskGrantIds: revokedIds }));
        } else if (msg.type === "event") {
          deps.onApplyUiEvent(msg);
        }
      } catch {}
    };

    ws.onclose = () => {
      if (uiWs === ws) stopUiPing();
      if (!isCurrentSocket()) return;
      deps.setMetricsConnState("disconnected");
      const curState = deps.getCurrentState();
      if (curState && Object.prototype.hasOwnProperty.call(curState, "automationMetrics")) {
        const next = { ...curState };
        delete next.automationMetrics;
        deps.setCurrentState(next);
      }
      deps.renderMetricsOnly(null);
      uiWsTimer = setTimeout(() => {
        if (uiManualClose || deps.getCurrentDeviceId() !== id || deps.getDeviceLoadSeq() !== expectedSeq) return;
        uiWsBackoff = Math.min(uiWsBackoff * 2, 15000);
        connect(id, expectedSeq);
      }, uiWsBackoff);
    };
  };

  const handleVisibilityChange = () => {
    if (document.visibilityState !== "visible" || !deps.isDeviceReady() || !deps.getCurrentDeviceId() || uiManualClose) {
      return;
    }
    if (!uiWs || uiWs.readyState === WebSocket.CLOSING || uiWs.readyState === WebSocket.CLOSED) {
      uiWsBackoff = 1000;
      connect(deps.getCurrentDeviceId(), deps.getDeviceLoadSeq());
      return;
    }
    if (uiWs.readyState === WebSocket.OPEN) {
      if (uiLastPongAt && Date.now() - uiLastPongAt > 75000) {
        connect(deps.getCurrentDeviceId(), deps.getDeviceLoadSeq());
      } else {
        try { uiWs.send("ping"); } catch {}
      }
    }
  };

  return {
    connect,
    disconnect,
    handleVisibilityChange,
  };
}
