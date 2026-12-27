import { normalizeDomainRule } from "./domain-policy.js";
import {
  apiRequest,
  closeDialogAnimated,
  showToast,
  supportsTopLayerExit,
} from "./console-api.js";
import {
  buildDiffFragment,
  buildDiffNode,
  diffItemKey,
  diffItemSig,
  runRollbackCheckpoint,
} from "./console-diffs.js";
import {
  createWsController,
  isValidStopEpoch,
  mergeUiEvent,
  reconcileKeyedList,
  shouldApplyAutomationStop,
} from "./console-state.js";
import { renderAutomationMetrics } from "./console-metrics.js";
import { createApprovalsController } from "./console-approvals.js";
import {
  createExternalMcpController,
  renderExternalServers,
  renderExternalTools,
} from "./console-external.js";

let devices = [];
let currentDeviceId = "";
let currentDeviceName = "";
let currentState = null;
let deviceLoadSeq = 0;
let initSeq = 0;
let deviceReady = false;
let loadAbortController = null;
let wsFenceCtx = null;
let pendingDeleteCtx = null;
let pendingResumeCtx = null;
let stdSessionProbeInFlight = false;
const revokedTaskGrantIds = new Set();
let metricsConnState = "loading";
let rawGwToken = "";
let hasGwToken = false;
let gwRevealed = false;
let pendingDeleteId = "";
let cmdFilterText = "";
let diffFilterText = "";
let modeInitialized = false;
let sectionSigs = { ws: "", dom: "", apPending: "", apHistory: "", cmd: "", diff: "", ext: "", extSrv: "", jobs: "" };
const dialogReturnFocus = new WeakMap();
let cmdFilterDebounceTimer = null;
let diffFilterDebounceTimer = null;
let pairingTimer = null;
let pairingExpiresAt = 0;
let currentPairingCode = "";
let lastNavBadgeSig = "";
let editingWsFenceIdx = -1;
let bulkTogglingCmd = false;
let loginInFlight = false;
let cardSpotlightInitialized = false;
let syncNavHighlight = () => {};

function clearPairingBox() {
  if (pairingTimer) {
    clearInterval(pairingTimer);
    pairingTimer = null;
  }
  pairingExpiresAt = 0;
  currentPairingCode = "";
  const box = document.getElementById("pairingCodeBox");
  const valEl = document.getElementById("pairingCodeValue");
  const timerEl = document.getElementById("pairingCountdown");
  if (box) box.classList.add("hidden");
  if (valEl) valEl.textContent = "----";
  if (timerEl) timerEl.textContent = "";
}

function resetSectionSigs() {
  sectionSigs = { ws: "", dom: "", apPending: "", apHistory: "", cmd: "", diff: "", ext: "", extSrv: "", jobs: "" };
  modeInitialized = false;
  cmdFilterText = "";
  diffFilterText = "";
  const cf = document.getElementById("cmdFilter");
  const df = document.getElementById("diffFilter");
  if (cf) cf.value = "";
  if (df) df.value = "";
}

function maskToken(t) {
  const s = String(t || "");
  if (s.length <= 8) return "••••••••";
  return s.slice(0, 4) + "••••••••••••" + s.slice(-4);
}

function renderGwToken() {
  const el = document.getElementById("gwToken");
  const toggleBtn = document.getElementById("toggleGwBtn");
  const copyBtn = document.getElementById("btnCopyGw");
  const canView = Boolean(rawGwToken);
  if (el) {
    if (canView) {
      el.textContent = gwRevealed ? rawGwToken : maskToken(rawGwToken);
    } else if (hasGwToken) {
      el.textContent = "已哈希存储（仅创建/轮换时显示一次）";
    } else {
      el.textContent = "";
    }
  }
  if (toggleBtn) {
    toggleBtn.disabled = !canView;
    toggleBtn.textContent = canView && gwRevealed ? "隐藏" : "显示";
    toggleBtn.setAttribute("aria-pressed", canView && gwRevealed ? "true" : "false");
  }
  if (copyBtn) {
    copyBtn.disabled = !canView;
  }
}

function toggleGwReveal() {
  if (!rawGwToken) {
    showToast("设备密钥已哈希存储，仅创建或轮换时显示一次", true);
    return;
  }
  gwRevealed = !gwRevealed;
  renderGwToken();
}

function bindPasswordToggle(btnId, inputId) {
  const btn = document.getElementById(btnId);
  const inp = document.getElementById(inputId);
  if (!btn || !inp) return;
  btn.addEventListener("click", () => {
    const showing = inp.type === "text";
    inp.type = showing ? "password" : "text";
    btn.textContent = showing ? "显示" : "隐藏";
    btn.setAttribute("aria-pressed", showing ? "false" : "true");
  });
}

function syncNotifyBtn() {
  const btn = document.getElementById("btnNotify");
  if (!btn) return;
  if (!("Notification" in window)) {
    btn.disabled = true;
    btn.textContent = "不支持桌面通知";
    return;
  }
  if (Notification.permission === "granted") {
    btn.textContent = "通知已开启";
    btn.disabled = true;
  } else if (Notification.permission === "denied") {
    btn.textContent = "通知已被禁用";
    btn.disabled = true;
  } else {
    btn.textContent = "开启桌面通知";
    btn.disabled = false;
  }
}

const DEVICE_MUTATION_CONTROL_IDS = [
  "btnEditDevName",
  "btnSaveDevName",
  "btnCancelDevName",
  "devNameInput",
  "btnGenPairingCode",
  "btnRotateToken",
  "btnDeleteDevice",
  "btnStopAllAutomation",
  "btnResumeAutomation",
  "btnRevokeTaskGrant",
  "btnStdSessionProbe",
  "btnEmergencyReadonly",
  "modeReadonly",
  "modeAuto",
  "modeBypass",
  "btnOcrOff",
  "btnOcrWin",
  "btnQuickContext7",
  "btnAddExtServer",
  "btnReloadExtHub",
  "wsInput",
  "strictAllowToggle",
  "btnQuickAllowSsh",
  "btnResetDomainPolicy",
  "allowDomainInput",
  "blockDomainInput",
];

function setDeviceInteractive(ready) {
  deviceReady = Boolean(ready);
  const disabled = !deviceReady;
  for (let i = 0; i < DEVICE_MUTATION_CONTROL_IDS.length; i++) {
    const el = document.getElementById(DEVICE_MUTATION_CONTROL_IDS[i]);
    if (el) el.disabled = disabled;
  }
  const submitSelectors = ["#wsForm", "#allowDomainForm", "#blockDomainForm"];
  for (let i = 0; i < submitSelectors.length; i++) {
    const form = document.querySelector(submitSelectors[i]);
    const btn = form?.querySelector("button[type='submit']") || form?.querySelector("button");
    if (btn) btn.disabled = disabled;
  }
  const devContent = document.getElementById("deviceContent");
  if (devContent) {
    devContent.setAttribute("aria-busy", disabled ? "true" : "false");
  }
}

function captureActionContext() {
  if (!deviceReady || !currentDeviceId || !currentState) return null;
  return {
    deviceId: currentDeviceId,
    seq: deviceLoadSeq,
    state: currentState,
  };
}

function isSameActionContext(ctx) {
  return Boolean(ctx && ctx.deviceId === currentDeviceId && ctx.seq === deviceLoadSeq);
}

async function api(url, opts = {}) {
  return await apiRequest(url, opts, showLogin);
}

function openDialogModal(dlg) {
  if (!dlg || typeof dlg.showModal !== "function") return;
  const activeEl = document.activeElement;
  if (activeEl && activeEl !== document.body && typeof activeEl.focus === "function") {
    dialogReturnFocus.set(dlg, activeEl);
  }
  dlg.removeAttribute("data-closing");
  dlg.showModal();
}

function restoreDialogFocus(dlg) {
  if (!dlg) return;
  const trigger = dialogReturnFocus.get(dlg);
  dialogReturnFocus.delete(dlg);
  if (trigger && trigger.isConnected !== false && !trigger.disabled && typeof trigger.focus === "function") {
    try { trigger.focus(); } catch {}
  }
}

function forceCloseDialog(dlg) {
  if (!dlg) return;
  dialogReturnFocus.delete(dlg);
  dlg.removeAttribute("data-closing");
  if (dlg.open && typeof dlg.close === "function") {
    try { dlg.close(""); } catch {}
  }
}

function closeResumeDialog() {
  pendingResumeCtx = null;
  const confirmBtn = document.getElementById("btnConfirmResumeAutomation");
  if (confirmBtn) confirmBtn.disabled = false;
  forceCloseDialog(document.getElementById("resumeAutomationDialog"));
}

const wsCtrl = createWsController({
  getCurrentDeviceId: () => currentDeviceId,
  getDeviceLoadSeq: () => deviceLoadSeq,
  isDeviceReady: () => deviceReady,
  getCurrentState: () => currentState,
  setCurrentState: (s) => { currentState = s; },
  getRevokedTaskGrantIds: () => revokedTaskGrantIds,
  getMetricsConnState: () => metricsConnState,
  setMetricsConnState: (st) => { metricsConnState = st; },
  renderMetricsOnly: (s) => renderAutomationMetrics(s, metricsConnState),
  onRenderState: (s) => renderState(s),
  onApplyUiEvent: (msg) => applyUiEvent(msg),
});

const approvalsCtrl = createApprovalsController({
  api,
  getCurrentDeviceId: () => currentDeviceId,
  getDeviceLoadSeq: () => deviceLoadSeq,
  isDeviceReady: () => deviceReady,
  getCurrentState: () => currentState,
  captureActionContext,
  isSameActionContext,
  renderState: (s) => renderState(s),
  showToast,
  revokedTaskGrantIds,
  getSectionSigs: () => sectionSigs,
  setSectionSig: (key, val) => { sectionSigs[key] = val; },
});

const externalCtrl = createExternalMcpController({
  api,
  getCurrentState: () => currentState,
  captureActionContext,
  isSameActionContext,
  renderState: (s) => renderState(s),
  showToast,
  openDialogModal,
  closeDialogAnimated,
  supportsTopLayerExit,
});

function resetDeviceViewForSwitch(nextDeviceId = "") {
  deviceLoadSeq++;
  if (loadAbortController) {
    try { loadAbortController.abort(); } catch {}
    loadAbortController = null;
  }
  wsCtrl.disconnect();
  deviceReady = false;
  currentState = null;
  currentDeviceName = "";
  rawGwToken = "";
  hasGwToken = false;
  gwRevealed = false;
  pendingDeleteId = "";
  pendingDeleteCtx = null;
  stdSessionProbeInFlight = false;
  revokedTaskGrantIds.clear();
  approvalsCtrl.reset();
  externalCtrl.reset();
  metricsConnState = nextDeviceId ? "loading" : "idle";
  renderAutomationMetrics(null, metricsConnState);

  const stdProbeBtn = document.getElementById("btnStdSessionProbe");
  if (stdProbeBtn) {
    stdProbeBtn.textContent = "标准会话探测: 关闭";
    stdProbeBtn.className = "sec compact";
    stdProbeBtn.setAttribute("aria-pressed", "false");
    stdProbeBtn.disabled = true;
  }
  editingWsFenceIdx = -1;
  wsFenceCtx = null;

  if (cmdFilterDebounceTimer) {
    clearTimeout(cmdFilterDebounceTimer);
    cmdFilterDebounceTimer = null;
  }
  if (diffFilterDebounceTimer) {
    clearTimeout(diffFilterDebounceTimer);
    diffFilterDebounceTimer = null;
  }
  clearPairingBox();
  resetSectionSigs();
  closeRenameForm(false);

  forceCloseDialog(document.getElementById("deleteDialog"));
  closeResumeDialog();
  forceCloseDialog(document.getElementById("extServerDialog"));
  forceCloseDialog(document.getElementById("wsFenceDialog"));

  for (const inpId of [
    "devNameInput",
    "wsInput",
    "allowDomainInput",
    "blockDomainInput",
    "extSrvId",
    "extSrvPrefix",
    "extSrvCommand",
    "extSrvArgs",
    "extSrvCwd",
    "extSrvUrl",
    "wsFenceAllowed",
    "wsFenceForbidden",
  ]) {
    const el = document.getElementById(inpId);
    if (el) el.value = "";
  }
  document.getElementById("extKvRows")?.replaceChildren();
  document.getElementById("extExistingKeysList")?.replaceChildren();
  document.getElementById("extExistingKeysList")?.classList.add("hidden");

  const titleEl = document.getElementById("devTitle");
  if (titleEl) titleEl.textContent = nextDeviceId ? "加载中..." : "我的设备";
  document.getElementById("deviceSelect")?.removeAttribute("title");
  const devIdEl = document.getElementById("devId");
  if (devIdEl) devIdEl.textContent = nextDeviceId || "";
  const mcpUrlEl = document.getElementById("mcpUrl");
  if (mcpUrlEl) mcpUrlEl.textContent = "";
  const toggleBtn = document.getElementById("toggleGwBtn");
  if (toggleBtn) {
    toggleBtn.textContent = "显示";
    toggleBtn.setAttribute("aria-pressed", "false");
  }
  renderGwToken();

  const pill = document.getElementById("onlinePill");
  const onlineTxt = document.getElementById("onlineText");
  const modePill = document.getElementById("modePill");
  const policyDesc = document.getElementById("policyDesc");
  if (pill) pill.className = "status-line";
  if (onlineTxt) onlineTxt.textContent = nextDeviceId ? "加载中..." : "离线";
  setHostMetaMessage(nextDeviceId ? "正在加载设备状态..." : "等待客户端上报主机信息");
  if (modePill) modePill.textContent = "-";
  if (policyDesc) policyDesc.textContent = "";
  for (const metricId of ["metricPending", "metricWorkspaces", "metricCommands", "metricDiffs"]) {
    const mEl = document.getElementById(metricId);
    if (mEl) mEl.textContent = "0";
  }
  const navBadge = document.getElementById("navPendingBadge");
  if (navBadge) {
    navBadge.textContent = "0";
    navBadge.classList.add("hidden");
  }
  for (const listId of [
    "wsList",
    "approvalList",
    "approvalHistoryList",
    "jobsList",
    "cmdList",
    "diffList",
    "extServerList",
    "extToolList",
    "allowDomainList",
    "blockDomainList",
  ]) {
    document.getElementById(listId)?.replaceChildren();
  }
  document.getElementById("approvalHistoryWrap")?.classList.add("hidden");
  document.getElementById("jobsSection")?.classList.add("hidden");
  document.getElementById("extToolListWrap")?.classList.add("hidden");
  document.title = "GmnPort 控制台";
  setDeviceInteractive(false);
}

function showLogin() {
  initSeq++;
  currentDeviceId = "";
  resetDeviceViewForSwitch("");
  document.getElementById("loginCard")?.classList.remove("hidden");
  document.querySelector(".topbar")?.classList.add("hidden");
  document.getElementById("appMain")?.classList.add("hidden");
  document.getElementById("topActions")?.classList.add("hidden");
  document.getElementById("sectionNav")?.classList.add("hidden");
}

function showApp({ hasDevices = true, showNav = hasDevices } = {}) {
  document.getElementById("loginCard")?.classList.add("hidden");
  document.querySelector(".topbar")?.classList.remove("hidden");
  document.getElementById("topActions")?.classList.remove("hidden");
  document.getElementById("appMain")?.classList.remove("hidden");
  document.getElementById("emptyDeviceCard")?.classList.toggle("hidden", hasDevices);
  document.getElementById("deviceContent")?.classList.toggle("hidden", !hasDevices);
  document.getElementById("sectionNav")?.classList.toggle("hidden", !showNav);
  if (showNav) syncNavHighlight(true);
}

function setLoginError(msg) {
  const errBox = document.getElementById("loginErr");
  if (!errBox) return;
  if (msg) {
    errBox.textContent = msg;
    errBox.classList.remove("hidden");
  } else {
    errBox.textContent = "";
    errBox.classList.add("hidden");
  }
}

function setHostMetaMessage(msg) {
  const hostMetaEl = document.getElementById("hostMeta");
  if (!hostMetaEl) return;
  delete hostMetaEl.dataset.hostSig;
  if (hostMetaEl.children?.length) hostMetaEl.replaceChildren();
  if (hostMetaEl.textContent !== msg) hostMetaEl.textContent = msg;
}

function showAppErrorFallback(errMsg) {
  const sel = document.getElementById("deviceSelect");
  if (sel && (!sel.options || !sel.options.length)) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "加载失败";
    sel.replaceChildren(opt);
  }
  resetDeviceViewForSwitch("");
  const titleEl = document.getElementById("devTitle");
  if (titleEl) titleEl.textContent = "加载失败";
  const onlineTxt = document.getElementById("onlineText");
  if (onlineTxt) onlineTxt.textContent = "加载失败";
  setHostMetaMessage(errMsg);
  showApp({ hasDevices: true, showNav: false });
}

async function logout() {
  initSeq++;
  currentDeviceId = "";
  resetDeviceViewForSwitch("");
  try {
    await fetch("/logout", { method: "POST" });
  } finally {
    showLogin();
  }
}

async function initApp({ probeSession = false } = {}) {
  const myInitSeq = ++initSeq;
  const appWasHidden = Boolean(document.getElementById("appMain")?.classList.contains("hidden"));
  let sessionConfirmed = !probeSession;
  try {
    if (probeSession) {
      const session = await api("/api/auth/session", { cache: "no-store" });
      if (myInitSeq !== initSeq) return false;
      if (typeof session?.authenticated !== "boolean") {
        throw new Error("会话状态响应异常");
      }
      if (!session.authenticated) {
        setLoginError("");
        showLogin();
        return false;
      }
      sessionConfirmed = true;
    }

    const data = await api("/api/admin/devices");
    if (myInitSeq !== initSeq) return false;
    if (!Array.isArray(data?.devices)) {
      throw new Error("设备列表响应异常");
    }
    devices = data.devices;
    const sel = document.getElementById("deviceSelect");
    const optNodes = devices.length
      ? devices.map((d) => {
          const opt = document.createElement("option");
          opt.value = d.device_id;
          opt.textContent = String(d.name || "") + " (" + String(d.device_id || "") + ")";
          return opt;
        })
      : [(() => {
          const opt = document.createElement("option");
          opt.value = "";
          opt.textContent = "暂无已注册设备";
          return opt;
        })()];
    sel.replaceChildren(...optNodes);

    if (devices.length) {
      if (!currentDeviceId || !devices.some((d) => d.device_id === currentDeviceId)) {
        currentDeviceId = devices[0].device_id;
      }
      sel.value = currentDeviceId;
      sel.onchange = () => {
        currentDeviceId = sel.value;
        void loadDevice(currentDeviceId);
      };
      const loaded = await loadDevice(currentDeviceId);
      if (myInitSeq !== initSeq) return false;
      return loaded;
    } else {
      currentDeviceId = "";
      resetDeviceViewForSwitch("");
      showApp({ hasDevices: false });
      return true;
    }
  } catch (err) {
    if (myInitSeq !== initSeq) return false;
    if (err?.message === "Unauthorized") return false;
    const errMsg = err?.message || "加载设备列表失败";
    if (appWasHidden) {
      if (!sessionConfirmed) {
        showLogin();
        setLoginError(errMsg);
      } else {
        showAppErrorFallback(errMsg);
      }
    }
    showToast(errMsg, true);
    return false;
  }
}

async function refreshAll() {
  const ok = await initApp();
  if (ok) showToast("设备状态已刷新");
}

function applyDeviceName(name) {
  const clean = String(name || "").trim();
  if (!clean) return;
  currentDeviceName = clean;
  const titleEl = document.getElementById("devTitle");
  if (titleEl) titleEl.textContent = clean;
  const dev = devices.find((d) => d.device_id === currentDeviceId);
  if (dev) dev.name = clean;
  const sel = document.getElementById("deviceSelect");
  if (sel) {
    const opt = Array.from(sel.options).find((o) => o.value === currentDeviceId);
    if (opt) {
      opt.textContent = clean + " (" + currentDeviceId + ")";
      sel.title = opt.textContent;
    }
  }
}

function openRenameForm() {
  if (!deviceReady || !currentDeviceId) return;
  const disp = document.getElementById("devTitleDisplay");
  const form = document.getElementById("devNameForm");
  const inp = document.getElementById("devNameInput");
  if (!disp || !form || !inp) return;
  disp.classList.add("hidden");
  form.classList.remove("hidden");
  inp.value = currentDeviceName || document.getElementById("devTitle")?.textContent || "";
  inp.focus();
  inp.select();
}

function closeRenameForm(restoreFocus = false) {
  const disp = document.getElementById("devTitleDisplay");
  const form = document.getElementById("devNameForm");
  if (!disp || !form) return;
  form.classList.add("hidden");
  disp.classList.remove("hidden");
  if (restoreFocus) {
    document.getElementById("btnEditDevName")?.focus();
  }
}

async function loadDevice(id) {
  resetDeviceViewForSwitch(id);
  if (!id) return false;
  const seq = deviceLoadSeq;
  const ac = typeof AbortController !== "undefined" ? new AbortController() : null;
  loadAbortController = ac;
  try {
    const info = await api(
      "/api/admin/devices/" + encodeURIComponent(id) + "?meta=1",
      ac ? { signal: ac.signal } : {}
    );
    if (seq !== deviceLoadSeq || currentDeviceId !== id) return false;
    if (loadAbortController === ac) loadAbortController = null;
    if (!info || !info.device) {
      throw new Error("设备详情响应异常");
    }
    setDeviceInteractive(true);
    applyDeviceName(info.device.name || info.device.device_id);
    document.getElementById("devId").textContent = info.device.device_id;
    document.getElementById("mcpUrl").textContent = location.origin + "/mcp/" + info.device.device_id;
    rawGwToken = info.device.gateway_token || "";
    hasGwToken = !rawGwToken && info.device.has_gateway_token !== false;
    gwRevealed = false;
    renderGwToken();
    if (info.state) {
      if (Object.prototype.hasOwnProperty.call(info.state, "automationMetrics")) {
        metricsConnState = "live";
      }
      renderState(info.state);
    } else if (info.meta) {
      renderState({ ...info.meta, approvals: [], commands: [], diffs: [], type: "snapshot" });
    }
    showApp({ hasDevices: true });
    wsCtrl.connect(id, seq);
    return true;
  } catch (err) {
    if (loadAbortController === ac) loadAbortController = null;
    if (err?.name === "AbortError" || seq !== deviceLoadSeq || currentDeviceId !== id) return false;
    setDeviceInteractive(false);
    const titleEl = document.getElementById("devTitle");
    if (titleEl) titleEl.textContent = "加载失败";
    const onlineTxt = document.getElementById("onlineText");
    if (onlineTxt) onlineTxt.textContent = "加载失败";
    setHostMetaMessage(err?.message || "无法加载设备状态");
    if (document.getElementById("appMain")?.classList.contains("hidden") || document.getElementById("deviceContent")?.classList.contains("hidden")) {
      showApp({ hasDevices: true });
    }
    showToast(err?.message || "加载设备状态失败", true);
    return false;
  }
}

function applyUiEvent(msg) {
  const merged = mergeUiEvent(currentState, msg);
  if (!merged) return;
  currentState = merged.state;
  if (msg.op === "cmd_append") {
    renderCommandsSection(currentState);
    updateCountersAndTelemetry(currentState);
  } else if (msg.op === "diff_append") {
    renderDiffsSection(currentState);
    updateCountersAndTelemetry(currentState);
  } else if (msg.op === "approval_upsert") {
    approvalsCtrl.renderApprovalsSection(currentState);
    updateCountersAndTelemetry(currentState);
  } else if (msg.op === "job_upsert") {
    renderJobsSection(currentState);
  }
}

function getNormalizedDomainPolicy(state) {
  const dp = (state && state.domainPolicy) || {};
  return {
    blockedDomains: Array.isArray(dp.blockedDomains) ? [...dp.blockedDomains] : [],
    allowedDomains: Array.isArray(dp.allowedDomains) ? [...dp.allowedDomains] : [],
    strictAllowlist: Boolean(dp.strictAllowlist),
  };
}

function buildDomainNode(rule, listType) {
  const item = document.createElement("div");
  item.className = "list-item";
  const top = document.createElement("div");
  top.className = "item-top";

  const pathWrap = document.createElement("div");
  pathWrap.className = "ws-path-wrap";
  const dot = document.createElement("span");
  dot.className = "ws-dot " + (listType === "allow" ? "on" : "block");
  dot.setAttribute("aria-hidden", "true");
  const ruleEl = document.createElement("span");
  ruleEl.className = "mono";
  ruleEl.textContent = String(rule || "");
  pathWrap.appendChild(dot);
  pathWrap.appendChild(ruleEl);

  const actions = document.createElement("div");
  actions.className = "row-actions-wrap";
  if (listType === "block") {
    const releaseBtn = document.createElement("button");
    releaseBtn.type = "button";
    releaseBtn.className = "ok compact";
    releaseBtn.dataset.domAction = "allow-from-block";
    releaseBtn.dataset.domRule = String(rule || "");
    releaseBtn.textContent = "放行";

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "sec compact";
    rmBtn.dataset.domAction = "remove-block";
    rmBtn.dataset.domRule = String(rule || "");
    rmBtn.textContent = "移除";

    actions.appendChild(releaseBtn);
    actions.appendChild(rmBtn);
  } else {
    const blockBtn = document.createElement("button");
    blockBtn.type = "button";
    blockBtn.className = "sec compact";
    blockBtn.dataset.domAction = "block-from-allow";
    blockBtn.dataset.domRule = String(rule || "");
    blockBtn.textContent = "移入黑名单";

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "danger-outline compact";
    rmBtn.dataset.domAction = "remove-allow";
    rmBtn.dataset.domRule = String(rule || "");
    rmBtn.textContent = "移除";

    actions.appendChild(blockBtn);
    actions.appendChild(rmBtn);
  }

  top.appendChild(pathWrap);
  top.appendChild(actions);
  item.appendChild(top);
  return item;
}

function renderDomainPolicy(rawPolicy) {
  const dp = getNormalizedDomainPolicy({ domainPolicy: rawPolicy });
  const toggle = document.getElementById("strictAllowToggle");
  const toggleLabel = document.getElementById("strictAllowLabel");
  const note = document.getElementById("domainModeNote");
  const quickBtn = document.getElementById("btnQuickAllowSsh");
  const allowCnt = document.getElementById("allowDomainCount");
  const blockCnt = document.getElementById("blockDomainCount");

  if (toggle) toggle.checked = dp.strictAllowlist;
  if (toggleLabel) toggleLabel.classList.toggle("is-strict", dp.strictAllowlist);
  if (note) {
    note.textContent = dp.strictAllowlist
      ? "严格白名单模式已开启：仅允许访问白名单内域名/端口，其余所有网站（含公网）将被拦截。"
      : "白名单优先覆盖黑名单：可精确放行 127.0.0.1:3456，同时继续拦截其他本机端口且不限制公网访问。";
  }
  const hasSshPanel = dp.allowedDomains.includes("127.0.0.1:3456") || dp.allowedDomains.includes("127.0.0.1");
  if (quickBtn) {
    quickBtn.disabled = hasSshPanel;
    quickBtn.className = (hasSshPanel ? "sec" : "ok") + " compact";
    quickBtn.textContent = hasSshPanel ? "已放行 127.0.0.1:3456" : "一键放行 127.0.0.1:3456";
  }
  if (allowCnt) allowCnt.textContent = dp.allowedDomains.length + " 项";
  if (blockCnt) blockCnt.textContent = dp.blockedDomains.length + " 项";

  const allowListEl = document.getElementById("allowDomainList");
  const blockListEl = document.getElementById("blockDomainList");
  if (allowListEl) {
    reconcileKeyedList(
      allowListEl,
      dp.allowedDomains,
      (r) => "allow:" + String(r),
      (r) => "allow:" + String(r),
      (r) => buildDomainNode(r, "allow"),
      "白名单为空，可在上方输入域名或 host:port 添加放行"
    );
  }
  if (blockListEl) {
    reconcileKeyedList(
      blockListEl,
      dp.blockedDomains,
      (r) => "block:" + String(r),
      (r) => "block:" + String(r),
      (r) => buildDomainNode(r, "block"),
      "黑名单为空（当前未拦截任何本地或外部域名）"
    );
  }
}

function buildWsNode(w, idx) {
  const item = document.createElement("div");
  item.className = "list-item";
  const top = document.createElement("div");
  top.className = "item-top";

  const pathWrap = document.createElement("div");
  pathWrap.className = "ws-path-wrap";

  const dot = document.createElement("span");
  dot.className = "ws-dot" + (w.enabled ? " on" : "");
  dot.setAttribute("aria-hidden", "true");

  const pathEl = document.createElement("span");
  pathEl.className = "mono";
  pathEl.textContent = w.path || "";

  pathWrap.appendChild(dot);
  pathWrap.appendChild(pathEl);

  if (w.readOnly) {
    const roBadge = document.createElement("span");
    roBadge.className = "ws-badge-ro";
    roBadge.textContent = "只读";
    pathWrap.appendChild(roBadge);
  }

  const actions = document.createElement("div");
  actions.className = "row-actions";

  const roBtn = document.createElement("button");
  roBtn.type = "button";
  roBtn.className = "sec compact";
  roBtn.dataset.wsAction = "toggle-ro";
  roBtn.dataset.wsIdx = String(idx);
  roBtn.textContent = w.readOnly ? "设可写" : "设只读";

  const fenceBtn = document.createElement("button");
  fenceBtn.type = "button";
  fenceBtn.className = "sec compact";
  fenceBtn.dataset.wsAction = "fence";
  fenceBtn.dataset.wsIdx = String(idx);
  fenceBtn.textContent = "围栏";

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "sec compact";
  toggleBtn.dataset.wsAction = "toggle";
  toggleBtn.dataset.wsIdx = String(idx);
  toggleBtn.textContent = w.enabled ? "已启用" : "已禁用";

  const removeBtn = document.createElement("button");
  removeBtn.type = "button";
  removeBtn.className = "danger-outline compact";
  removeBtn.dataset.wsAction = "remove";
  removeBtn.dataset.wsIdx = String(idx);
  removeBtn.textContent = "移除";

  actions.appendChild(roBtn);
  actions.appendChild(fenceBtn);
  actions.appendChild(toggleBtn);
  actions.appendChild(removeBtn);
  top.appendChild(pathWrap);
  top.appendChild(actions);
  item.appendChild(top);

  const allowList = Array.isArray(w.allowedWriteGlobs) ? w.allowedWriteGlobs : [];
  const forbidList = Array.isArray(w.forbiddenPaths) ? w.forbiddenPaths : [];
  if (allowList.length > 0 || forbidList.length > 0) {
    const summary = document.createElement("div");
    summary.className = "ws-fence-summary";
    const parts = [];
    if (allowList.length > 0) parts.push("允许: " + allowList.join(", "));
    if (forbidList.length > 0) parts.push("禁止: " + forbidList.join(", "));
    summary.textContent = parts.join("  |  ");
    item.appendChild(summary);
  }

  return item;
}

function buildJobNode(j) {
  const row = document.createElement("div");
  row.className = "job-row";

  const main = document.createElement("div");
  main.className = "job-main";

  const meta = document.createElement("div");
  meta.className = "item-meta";

  const idSpan = document.createElement("span");
  idSpan.className = "mono";
  idSpan.textContent = String(j.id || "");

  const toolSpan = document.createElement("strong");
  toolSpan.textContent = String(j.tool_name || "");

  const stSpan = document.createElement("span");
  const stCls = j.status === "completed" ? "ok" : (j.status === "running" ? "pending" : "error");
  stSpan.className = "state-txt " + stCls;
  stSpan.textContent = String(j.status || "");

  meta.appendChild(idSpan);
  meta.appendChild(toolSpan);
  meta.appendChild(stSpan);

  const sumEl = document.createElement("div");
  sumEl.className = "job-summary";
  sumEl.textContent = String(j.summary || "");

  main.appendChild(meta);
  main.appendChild(sumEl);
  row.appendChild(main);

  if (j.status === "running") {
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "danger-outline compact";
    cancelBtn.dataset.jobCancel = String(j.id || "");
    cancelBtn.textContent = "取消任务";
    actions.appendChild(cancelBtn);
    row.appendChild(actions);
  }
  return row;
}

function renderJobsSection(s) {
  const sec = document.getElementById("jobsSection");
  const container = document.getElementById("jobsList");
  const note = document.getElementById("jobsCountNote");
  if (!sec || !container) return;

  const jobs = Array.isArray(s.jobs) ? s.jobs : [];
  const runningJobs = jobs.filter((j) => j && j.status === "running");
  if (!runningJobs.length) {
    sec.classList.add("hidden");
    sectionSigs.jobs = "__empty__";
    container.replaceChildren();
    if (note) note.textContent = "";
    return;
  }
  sec.classList.remove("hidden");
  if (note) {
    note.textContent = runningJobs.length + " 个任务运行中";
  }
  const sig = runningJobs.map((j) => String(j.id || "") + ":" + String(j.status || "") + ":" + String(j.updated_at || "")).join("\u001f");
  if (sig !== sectionSigs.jobs) {
    sectionSigs.jobs = sig;
    reconcileKeyedList(
      container,
      runningJobs,
      (j) => String(j.id || ""),
      (j) => String(j.id || "") + ":" + String(j.status || "") + ":" + String(j.updated_at || ""),
      buildJobNode,
      "暂无后台任务"
    );
  }
}

function buildCmdNode(c) {
  const item = document.createElement("details");
  item.className = "list-item cmd-item";

  const summary = document.createElement("summary");
  summary.className = "cmd-summary";

  const chev = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  chev.setAttribute("class", "cmd-chevron");
  chev.setAttribute("width", "14");
  chev.setAttribute("height", "14");
  chev.setAttribute("viewBox", "0 0 24 24");
  chev.setAttribute("fill", "none");
  chev.setAttribute("stroke", "currentColor");
  chev.setAttribute("stroke-width", "2");
  chev.setAttribute("stroke-linecap", "round");
  chev.setAttribute("stroke-linejoin", "round");
  chev.setAttribute("aria-hidden", "true");
  const chevPath = document.createElementNS("http://www.w3.org/2000/svg", "path");
  chevPath.setAttribute("d", "m6 9 6 6 6-6");
  chev.appendChild(chevPath);
  summary.appendChild(chev);

  const main = document.createElement("div");
  main.className = "cmd-summary-main";

  const meta = document.createElement("div");
  meta.className = "item-meta";

  const stSpan = document.createElement("span");
  stSpan.className = "state-txt " + String(c.status || "");
  stSpan.textContent = c.status || "";

  const exitSpan = document.createElement("span");
  exitSpan.className = "muted";
  exitSpan.textContent = "exit " + String(c.exit_code ?? "") + " · " + String(c.duration_ms ?? "") + "ms";

  const riskSpan = document.createElement("span");
  riskSpan.className = "muted";
  riskSpan.textContent = c.risk_level || "";

  meta.appendChild(stSpan);
  meta.appendChild(exitSpan);
  meta.appendChild(riskSpan);

  if (c.created_at) {
    const timeSpan = document.createElement("span");
    timeSpan.className = "muted cmd-time-meta";
    try {
      timeSpan.textContent = new Date(Number(c.created_at)).toLocaleTimeString([], { hour12: false });
    } catch {
      timeSpan.textContent = "";
    }
    meta.appendChild(timeSpan);
  }

  const rawCmd = String(c.command || "");
  const firstLine = (rawCmd.split(/\r?\n/).find((l) => l.trim()) || rawCmd).trim();
  const singleLineCmd = rawCmd.replace(/\s+/g, " ").trim();

  const preview = document.createElement("div");
  preview.className = "cmd-preview";
  preview.textContent = "$ " + firstLine;
  if (singleLineCmd) preview.title = singleLineCmd;

  main.appendChild(meta);
  main.appendChild(preview);
  summary.appendChild(main);

  const body = document.createElement("div");
  body.className = "cmd-body";

  const outText = String(c.stdout !== undefined ? c.stdout : (c.stdout_preview || ""));
  const errText = String(c.stderr !== undefined ? c.stderr : (c.stderr_preview || ""));
  const outBody = outText + (outText && errText && !outText.endsWith("\n") ? "\n" : "") + errText;

  const pre = document.createElement("pre");
  pre.className = "code-block";
  pre.textContent = "$ " + rawCmd + (outBody ? "\n" + outBody : "") + (c.has_full_output && c.stdout === undefined ? "\n... [展开加载完整输出]" : "");

  item.dataset.cmdId = String(c.id || "");
  item.dataset.hasFull = c.has_full_output && c.stdout === undefined ? "1" : "0";
  item.dataset.fullLoaded = item.dataset.hasFull === "1" ? "0" : "1";

  body.appendChild(pre);
  item.appendChild(summary);
  item.appendChild(body);
  return item;
}

function syncCmdToggleAllBtn() {
  const btn = document.getElementById("btnToggleAllCmd");
  const list = document.getElementById("cmdList");
  if (!btn || !list) return;
  const items = list.querySelectorAll(":scope > details.cmd-item");
  if (!items.length) {
    btn.classList.add("hidden");
    btn.setAttribute("aria-expanded", "false");
    btn.textContent = "全部展开";
    return;
  }
  btn.classList.remove("hidden");
  const allOpen = Array.prototype.every.call(items, (d) => d.open);
  btn.setAttribute("aria-expanded", String(allOpen));
  btn.textContent = allOpen ? "全部收起" : "全部展开";
}

function updateTelemetryDeck(online, mode, pendingCount, enabledWsCount, automationStopped = false) {
  const dot = document.getElementById("telemetryStateDot");
  const label = document.getElementById("telemetryStateLabel");
  const modeTag = document.getElementById("telemetryModeTag");
  const summary = document.getElementById("telemetrySummary");
  const loadTxt = document.getElementById("telemetryLoadText");
  const deck = dot ? dot.closest(".telemetry-deck") : null;

  let stateCls = "is-live";
  let stateText = "ONLINE · WSS";
  let summaryText = String(enabledWsCount) + " 个授权工作区 · 网关已就绪";
  let loadLabel = "WS ACTIVE";

  if (automationStopped) {
    stateCls = "is-danger";
    stateText = "AUTOMATION STOPPED";
    summaryText = "已紧急停止全部 Hub 自动化（持久锁生效，需确认恢复为只读）";
    loadLabel = "STOPPED";
  } else if (!online) {
    stateCls = "is-danger";
    stateText = "OFFLINE";
    summaryText = "等待本机客户端重连 WSS";
    loadLabel = "OFFLINE";
  } else if (mode === "readonly") {
    stateCls = "is-danger";
    stateText = "WRITES PAUSED";
    summaryText = String(enabledWsCount) + " 个授权工作区 · 仅只读检查";
    loadLabel = "READ-ONLY";
  } else if (pendingCount > 0) {
    stateCls = "is-amber";
    stateText = "PENDING APPROVAL";
    summaryText = String(enabledWsCount) + " 个授权工作区 · " + String(pendingCount) + " 条待审批";
    loadLabel = String(pendingCount) + " PENDING";
  }

  if (dot) dot.className = "t-dot " + stateCls;
  if (label) {
    label.className = "t-state " + stateCls;
    if (label.textContent !== stateText) label.textContent = stateText;
  }
  if (modeTag) {
    modeTag.textContent = mode === "bypass" ? "BYPASS" : (mode === "readonly" ? "READ-ONLY" : "AUTO");
    modeTag.className = "t-mode" + (mode === "bypass" ? " is-bypass" : (mode === "readonly" ? " is-readonly" : ""));
  }
  if (summary && summary.textContent !== summaryText) summary.textContent = summaryText;
  if (loadTxt && loadTxt.textContent !== loadLabel) loadTxt.textContent = loadLabel;
  if (deck) deck.classList.toggle("is-amber", Boolean(online && pendingCount > 0));
}

function updateCountersAndTelemetry(s) {
  const wss = s.workspaces || [];
  const aps = s.approvals || [];
  const cmds = s.commands || [];
  const diffs = s.diffs || [];
  const mode = (s.mode === "bypass" || s.mode === "auto") ? s.mode : "readonly";
  const pendingCount = aps.filter((a) => a.status === "pending").length;
  const enabledWsCount = wss.filter((w) => w.enabled !== false).length;

  const metricPending = document.getElementById("metricPending");
  const nextPendingStr = String(pendingCount);
  const nextPendingCls = "kpi-value " + (pendingCount > 0 ? "warn" : "accent");
  if (metricPending) {
    if (metricPending.className !== nextPendingCls) metricPending.className = nextPendingCls;
    setKpiNumber(metricPending, nextPendingStr);
  }
  setKpiNumber(document.getElementById("metricWorkspaces"), String(enabledWsCount));
  setKpiNumber(document.getElementById("metricCommands"), String(cmds.length));
  setKpiNumber(document.getElementById("metricDiffs"), String(diffs.length));
  document.getElementById("approvalCountNote").textContent = pendingCount ? (pendingCount + " 条等待人工确认") : "当前无待处理请求";
  const navBadge = document.getElementById("navPendingBadge");
  if (navBadge) {
    const nextBadgeSig = pendingCount > 0 ? ("v:" + nextPendingStr) : "h";
    if (nextBadgeSig !== lastNavBadgeSig) {
      lastNavBadgeSig = nextBadgeSig;
      if (pendingCount > 0) {
        navBadge.textContent = nextPendingStr;
        navBadge.classList.remove("hidden");
      } else {
        navBadge.textContent = "0";
        navBadge.classList.add("hidden");
      }
      syncNavHighlight(true);
    }
  }

  updateTelemetryDeck(Boolean(s.online), mode, pendingCount, enabledWsCount, Boolean(s.automationStop?.active));
}

function renderAutomationStopBar(s) {
  const bar = document.getElementById("automationStopBar");
  const statusEl = document.getElementById("automationStopStatus");
  const noteEl = document.getElementById("automationStopNote");
  const resumeBtn = document.getElementById("btnResumeAutomation");
  const stopBtn = document.getElementById("btnStopAllAutomation");
  if (!bar || !statusEl || !noteEl || !resumeBtn) return;

  const stop = s?.automationStop && typeof s.automationStop === "object" ? s.automationStop : { active: false };
  const isStopped = Boolean(stop.active);
  if (pendingResumeCtx) {
    const curEpoch = stop.epoch;
    if (
      pendingResumeCtx.deviceId !== currentDeviceId ||
      pendingResumeCtx.seq !== deviceLoadSeq ||
      !isStopped ||
      !isValidStopEpoch(curEpoch) ||
      curEpoch !== pendingResumeCtx.epoch
    ) {
      const wasSubmitting = Boolean(pendingResumeCtx.submitting);
      closeResumeDialog();
      if (!wasSubmitting) {
        showToast("停止状态已变更，旧恢复确认弹窗已失效关闭", true);
      }
    }
  }
  bar.classList.toggle("is-stopped", isStopped);
  resumeBtn.classList.toggle("hidden", !isStopped);
  if (stopBtn) {
    stopBtn.textContent = isStopped ? "再次发送停止" : "停止全部自动化";
  }

  if (!isStopped) {
    statusEl.textContent = "自动化运行中";
    noteEl.textContent = "仅控制 GmnPort 管理的自动化调用；无法强杀用户自行打开的浏览器、终端或其他不受管程序。";
    return;
  }

  statusEl.textContent = "全部自动化已紧急停止（停止锁已持久生效）";
  const out = stop.lastOutcome || {};
  const parts = [];
  if (Number(out.pendingApprovalsCancelled) > 0) parts.push("撤回待批 " + out.pendingApprovalsCancelled + " 条");
  if (Number(out.executingApprovalsUncertain) > 0) parts.push("在途审批取消待核实 " + out.executingApprovalsUncertain + " 条");
  if (Number(out.runningJobsUncertain) > 0) parts.push("运行中任务取消待核实 " + out.runningJobsUncertain + " 个");
  if (Number(out.inFlightRpcsCancelRequested) > 0) parts.push("已发取消信号 " + out.inFlightRpcsCancelRequested + " 项");
  if (Number(out.inFlightRpcsWithoutCancelCap) > 0) parts.push("无法发取消信号 " + out.inFlightRpcsWithoutCancelCap + " 项");
  const hasUncertain =
    Number(out.executingApprovalsUncertain) > 0 ||
    Number(out.runningJobsUncertain) > 0 ||
    Number(out.inFlightRpcsCancelRequested) > 0 ||
    Number(out.inFlightRpcsWithoutCancelCap) > 0;
  const ackNote = out.clientConfirmedAt
    ? (hasUncertain ? "本机客户端已确认停止（已发出取消信号的在途外部操作可能已完成，请人工核查）。" : "本机客户端已确认停止。")
    : "未收到本机客户端确认（可能离线或为旧版客户端，在途外部操作请人工核查）。";
  const stats = parts.length ? (parts.join(" · ") + " · ") : "";
  noteEl.textContent = stats + ackNote + " 仅停止 Hub 管理的自动化，无法强杀用户自行打开的浏览器或其他程序；恢复后将进入只读模式。";
}

function renderCommandsSection(s) {
  const cmds = s.commands || [];
  const cf = cmdFilterText.trim().toLowerCase();
  const filteredCmds = cf
    ? cmds.filter((c) => (
        String(c.command || "").toLowerCase().includes(cf)
        || String(c.status || "").toLowerCase().includes(cf)
        || String(c.risk_level || "").toLowerCase().includes(cf)
        || String(c.stdout !== undefined ? c.stdout : (c.stdout_preview || "")).toLowerCase().includes(cf)
        || String(c.stderr !== undefined ? c.stderr : (c.stderr_preview || "")).toLowerCase().includes(cf)
      ))
    : cmds;
  const cmdCountNote = document.getElementById("cmdCountNote");
  if (cmdCountNote) {
    cmdCountNote.textContent = cf ? ("匹配 " + filteredCmds.length + " / " + cmds.length + " 条") : (cmds.length ? ("共 " + cmds.length + " 条") : "");
  }
  const cmdItemKey = (c) => String(c.id || "");
  const cmdItemSig = (c) => String(c.id || "") + ":" + String(c.created_at || "") + ":" + String(c.status || "");
  const cmdSig = cf + "\u001e" + (filteredCmds.map(cmdItemSig).join("\u001f") || "__empty__");
  if (cmdSig !== sectionSigs.cmd) {
    sectionSigs.cmd = cmdSig;
    reconcileKeyedList(
      document.getElementById("cmdList"),
      filteredCmds,
      cmdItemKey,
      cmdItemSig,
      buildCmdNode,
      cmds.length && cf ? "未匹配到符合条件的命令记录" : "暂无命令记录"
    );
    syncCmdToggleAllBtn();
  }
}

function renderDiffsSection(s) {
  const diffs = s.diffs || [];
  const df = diffFilterText.trim().toLowerCase();
  const filteredDiffs = df
    ? diffs.filter((d) => (
        String(d.file_path || "").toLowerCase().includes(df)
        || String(d.tool || "").toLowerCase().includes(df)
        || String(d.diff_text || "").toLowerCase().includes(df)
      ))
    : diffs;
  const diffCountNote = document.getElementById("diffCountNote");
  if (diffCountNote) {
    diffCountNote.textContent = df ? ("匹配 " + filteredDiffs.length + " / " + diffs.length + " 条") : (diffs.length ? ("共 " + diffs.length + " 条") : "");
  }
  const diffSig = df + "\u001e" + (filteredDiffs.map(diffItemSig).join("\u001f") || "__empty__");
  if (diffSig !== sectionSigs.diff) {
    sectionSigs.diff = diffSig;
    reconcileKeyedList(
      document.getElementById("diffList"),
      filteredDiffs,
      diffItemKey,
      diffItemSig,
      buildDiffNode,
      diffs.length && df ? "未匹配到符合条件的文件变更" : "暂无文件 Diff 记录"
    );
  }
}

function renderState(s) {
  currentState = s;

  if (s.deviceName && document.getElementById("devNameForm")?.classList.contains("hidden")) {
    applyDeviceName(s.deviceName);
  }

  const pill = document.getElementById("onlinePill");
  const onlineTxt = document.getElementById("onlineText");
  const nextPillClass = "status-line" + (s.online ? " on" : "");
  const nextOnlineTxt = s.online ? "在线 (WSS 已连接)" : "离线";
  if (pill.className !== nextPillClass) pill.className = nextPillClass;
  if (onlineTxt.textContent !== nextOnlineTxt) onlineTxt.textContent = nextOnlineTxt;

  const meta = s.clientInfo || {};
  const hostMetaEl = document.getElementById("hostMeta");
  if (meta.host) {
    const osStr = meta.os || "未知";
    const nextHostSig = String(meta.host) + "\u0000" + String(osStr);
    if (hostMetaEl && hostMetaEl.dataset.hostSig !== nextHostSig) {
      hostMetaEl.dataset.hostSig = nextHostSig;
      const hostSpan = document.createElement("span");
      hostSpan.className = "host-meta-item";
      hostSpan.textContent = "主机: " + meta.host;
      const sepSpan = document.createElement("span");
      sepSpan.className = "host-meta-sep";
      sepSpan.setAttribute("aria-hidden", "true");
      sepSpan.textContent = "|";
      const osSpan = document.createElement("span");
      osSpan.className = "host-meta-item";
      osSpan.textContent = "系统: " + osStr;
      hostMetaEl.replaceChildren(hostSpan, sepSpan, osSpan);
    }
  } else {
    setHostMetaMessage("等待客户端上报主机信息");
  }

  const mode = (s.mode === "bypass" || s.mode === "auto") ? s.mode : "readonly";
  const modePill = document.getElementById("modePill");
  if (modePill.textContent !== mode) modePill.textContent = mode;
  const segTrack = document.querySelector(".seg-track");
  if (!modeInitialized && segTrack) segTrack.classList.add("no-anim");
  document.getElementById("modeReadonly").checked = mode === "readonly";
  document.getElementById("modeAuto").checked = mode === "auto";
  document.getElementById("modeBypass").checked = mode === "bypass";
  if (!modeInitialized && segTrack) {
    void segTrack.offsetWidth;
    segTrack.classList.remove("no-anim");
  }
  modeInitialized = true;
  const emergencyBtn = document.getElementById("btnEmergencyReadonly");
  if (emergencyBtn) {
    const isRo = mode === "readonly";
    emergencyBtn.className = (isRo ? "ok" : "danger-outline") + " compact";
    emergencyBtn.textContent = isRo ? "恢复写入 (Auto)" : "紧急暂停写入";
    emergencyBtn.setAttribute("aria-pressed", isRo ? "true" : "false");
  }
  const policyDesc = document.getElementById("policyDesc");
  const nextPolicyDesc = mode === "readonly"
    ? "ReadOnly 紧急只读模式: 已拦截所有文件写删改、快照恢复（含批量恢复）、非安全命令及写入型外部工具，仅允许只读检查。"
    : (mode === "bypass"
      ? "Bypass 模式: 跳过普通命令与删除的人工确认（强制审批工具如 ego、always 及脚本求值工具仍须人工批准；保留完整审计与 Diff）。"
      : "Auto 模式: 仅只读安全白名单命令免审批直接运行，高危命令、删除与受控工具需在此点击批准。");
  if (policyDesc.textContent !== nextPolicyDesc) policyDesc.textContent = nextPolicyDesc;

  const ocrMode = s.ocrMode === "win_ocr" ? "win_ocr" : "off";
  const btnOcrOff = document.getElementById("btnOcrOff");
  const btnOcrWin = document.getElementById("btnOcrWin");
  if (btnOcrOff && btnOcrWin) {
    btnOcrOff.className = "compact " + (ocrMode === "off" ? "is-mode-active" : "sec");
    btnOcrOff.setAttribute("aria-pressed", ocrMode === "off" ? "true" : "false");
    btnOcrWin.className = "compact " + (ocrMode === "win_ocr" ? "is-mode-active" : "sec");
    btnOcrWin.setAttribute("aria-pressed", ocrMode === "win_ocr" ? "true" : "false");
  }
  const stdProbeOn = s.stdSessionProbe === true;
  const btnStdProbe = document.getElementById("btnStdSessionProbe");
  if (btnStdProbe) {
    btnStdProbe.className = "compact " + (stdProbeOn ? "is-mode-active" : "sec");
    btnStdProbe.textContent = stdProbeOn ? "标准会话探测: 开启（仅观测）" : "标准会话探测: 关闭";
    btnStdProbe.setAttribute("aria-pressed", stdProbeOn ? "true" : "false");
  }

  const wss = s.workspaces || [];
  renderAutomationStopBar(s);
  approvalsCtrl.renderTaskGrantBar(s);
  renderAutomationMetrics(s, metricsConnState);
  approvalsCtrl.renderApprovalsSection(s);
  renderJobsSection(s);
  updateCountersAndTelemetry(s);

  const isStopped = Boolean(s.automationStop?.active);
  if (deviceReady) {
    const modeAutoEl = document.getElementById("modeAuto");
    const modeBypassEl = document.getElementById("modeBypass");
    if (modeAutoEl) modeAutoEl.disabled = isStopped;
    if (modeBypassEl) modeBypassEl.disabled = isStopped;
    if (btnStdProbe) btnStdProbe.disabled = (isStopped && !stdProbeOn) || stdSessionProbeInFlight;
  }

  const extSrvList = s.externalServersState || [];
  const onlineFlag = Boolean(s.online);
  const readonlyFlag = mode === "readonly";
  const extSrvSig = (onlineFlag ? "1" : "0") + (readonlyFlag ? "1" : "0") + "\u001e" +
    (extSrvList.map((srv) => [
      srv.serverId,
      srv.mode,
      srv.status,
      srv.enabled ? "1" : "0",
      srv.activeTools,
      srv.totalTools,
      srv.mandatoryTools || 0,
      srv.approvalPolicy || "",
      srv.transport,
      srv.command,
      (srv.args || []).join("\u001e"),
      srv.url,
      srv.error,
      srv.warning || "",
      srv.builtinEngine || "",
      srv.readOnlyConfig ? "1" : "0",
      (srv.envKeys || []).join(","),
      (srv.headerKeys || []).join(","),
    ].join(":")).join("\u001f") || "__empty__");
  if (extSrvSig !== sectionSigs.extSrv) {
    sectionSigs.extSrv = extSrvSig;
    renderExternalServers(extSrvList, onlineFlag, readonlyFlag);
  }

  const extList = s.externalToolsState || [];
  const extSig = extList.map((t) => [
    String(t.name || ""),
    String(t.engine || ""),
    String(t.mode || ""),
    t.mandatoryApproval ? "1" : "0",
    t.noBatch ? "1" : "0",
    String(t.approvalPolicy || ""),
  ].join(":")).join("\u001f") || "__empty__";
  if (extSig !== sectionSigs.ext) {
    sectionSigs.ext = extSig;
    renderExternalTools(extList);
  }

  const dp = getNormalizedDomainPolicy(s);
  const domSig = (dp.strictAllowlist ? "1" : "0") + "\u001e" + dp.allowedDomains.join("\u001f") + "\u001e" + dp.blockedDomains.join("\u001f");
  if (domSig !== sectionSigs.dom) {
    sectionSigs.dom = domSig;
    renderDomainPolicy(dp);
  }

  const wsItemKey = (w, i) => String(i) + ":" + String(w.path || "");
  const wsItemSig = (w, i) => [
    String(i),
    String(w.path || ""),
    w.enabled ? "1" : "0",
    w.readOnly ? "1" : "0",
    (Array.isArray(w.allowedWriteGlobs) ? w.allowedWriteGlobs : []).join(","),
    (Array.isArray(w.forbiddenPaths) ? w.forbiddenPaths : []).join(","),
  ].join(":");
  const wsSig = wss.map(wsItemSig).join("\u001f") || "__empty__";
  if (wsSig !== sectionSigs.ws) {
    sectionSigs.ws = wsSig;
    reconcileKeyedList(
      document.getElementById("wsList"),
      wss,
      wsItemKey,
      wsItemSig,
      buildWsNode,
      "暂无工作区，等待客户端上报或在上方添加目录"
    );
  }

  renderCommandsSection(s);
  renderDiffsSection(s);
}

function initDialogFocusRestore() {
  for (const id of ["deleteDialog", "resumeAutomationDialog", "extServerDialog", "wsFenceDialog"]) {
    const dlg = document.getElementById(id);
    if (!dlg) continue;
    dlg.addEventListener("close", () => restoreDialogFocus(dlg));
  }
}

const kpiBoundEls = new WeakSet();
const kpiRafMap = new WeakMap();

function isReducedMotion() {
  return Boolean(
    typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)")?.matches
  );
}

function setKpiNumber(el, nextStr) {
  if (!el) return;
  const prev = el.textContent;
  const hadInit = Boolean(el.dataset && el.dataset.kpiInit === "1");
  if (el.dataset) el.dataset.kpiInit = "1";
  if (prev === nextStr) return;
  el.textContent = nextStr;
  if (!hadInit || !el.classList || typeof el.addEventListener !== "function") return;
  if (isReducedMotion()) {
    const rafId = kpiRafMap.get(el);
    if (rafId && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(rafId);
      kpiRafMap.delete(el);
    }
    el.classList.remove("is-tick");
    return;
  }
  const alreadyBound = el.dataset ? el.dataset.kpiBound === "1" : kpiBoundEls.has(el);
  if (!alreadyBound) {
    el.addEventListener("animationend", () => {
      el.classList.remove("is-tick");
    });
    if (el.dataset) el.dataset.kpiBound = "1";
    else kpiBoundEls.add(el);
  }
  if (el.classList.contains("is-tick")) {
    if (typeof requestAnimationFrame === "function") {
      const prevRaf = kpiRafMap.get(el);
      if (prevRaf && typeof cancelAnimationFrame === "function") cancelAnimationFrame(prevRaf);
      el.classList.remove("is-tick");
      const nextRaf = requestAnimationFrame(() => {
        kpiRafMap.delete(el);
        if (!isReducedMotion()) el.classList.add("is-tick");
      });
      kpiRafMap.set(el, nextRaf);
    }
    return;
  }
  el.classList.add("is-tick");
}

function initSectionNav() {
  const nav = document.getElementById("sectionNav");
  if (!nav || typeof nav.querySelectorAll !== "function") return;
  const links = Array.from(nav.querySelectorAll('a[href^="#"]'));
  if (!links.length) return;
  const highlight = document.getElementById("navHighlight");
  let lastHighlightKey = "";
  let highlightRafId = 0;
  const positionHighlight = (instant = false) => {
    if (!highlight || !highlight.style || typeof nav.classList?.add !== "function") return;
    const active = links.find((a) => a.getAttribute("aria-current") === "location") || links[0];
    if (!active || typeof active.offsetWidth !== "number" || active.offsetWidth <= 0) return;
    const nextX = active.offsetLeft + "px";
    const nextY = active.offsetTop + "px";
    const nextW = active.offsetWidth + "px";
    const nextH = active.offsetHeight + "px";
    const key = (active.getAttribute("href") || "") + "|" + nextX + "|" + nextY + "|" + nextW + "|" + nextH;
    if (key === lastHighlightKey) return;
    lastHighlightKey = key;
    if (instant) {
      highlight.classList.add("no-anim");
      if (highlightRafId && typeof cancelAnimationFrame === "function") {
        cancelAnimationFrame(highlightRafId);
        highlightRafId = 0;
      }
    }
    highlight.style.setProperty("--nav-x", nextX);
    highlight.style.setProperty("--nav-y", nextY);
    highlight.style.setProperty("--nav-w", nextW);
    highlight.style.setProperty("--nav-h", nextH);
    nav.classList.add("has-highlight");
    if (instant) {
      if (typeof requestAnimationFrame === "function") {
        highlightRafId = requestAnimationFrame(() => {
          highlightRafId = 0;
          highlight.classList.remove("no-anim");
        });
      } else {
        highlight.classList.remove("no-anim");
      }
    }
  };
  syncNavHighlight = positionHighlight;
  const setActive = (id) => {
    for (const a of links) {
      if (a.getAttribute("href") === "#" + id) a.setAttribute("aria-current", "location");
      else a.removeAttribute("aria-current");
    }
    positionHighlight(false);
  };
  nav.addEventListener("click", (e) => {
    const a = e.target?.closest?.('a[href^="#"]');
    if (!a) return;
    const href = a.getAttribute("href") || "";
    if (href.length > 1) setActive(href.slice(1));
  });
  positionHighlight(true);
  const bar = nav.closest?.(".topbar");
  if (!bar || typeof ResizeObserver !== "function") return;
  const targets = links.map(a => document.getElementById(a.hash.slice(1))).filter(Boolean);
  const root = document.documentElement;
  let frame;
  let trackEdge = 2;
  const refreshTrackEdge = () => {
    // Cache the fragment-navigation offset on resize/breakpoint changes instead of per scroll frame.
    const pad = root ? parseFloat(getComputedStyle(root).scrollPaddingTop) : 0;
    trackEdge = (Number.isFinite(pad) ? pad : 0) + 2;
  };
  refreshTrackEdge();
  const trackSection = () => {
    frame = 0;
    if (!nav.offsetWidth || !targets.length) return;
    const atEnd = window.scrollY + root.clientHeight >= root.scrollHeight - 1;
    const current = atEnd
      ? targets.at(-1)
      : targets.findLast(el => el.getBoundingClientRect().top <= trackEdge) || targets[0];
    if (nav.querySelector('[aria-current="location"]')?.hash !== "#" + current.id) setActive(current.id);
  };
  const scheduleTrack = () => {
    if (!frame) frame = requestAnimationFrame(trackSection);
  };
  const ro = new ResizeObserver(() => {
    root.style.setProperty("--bar-height", bar.offsetHeight + "px");
    refreshTrackEdge();
    positionHighlight(true);
    scheduleTrack();
  });
  ro.observe(bar);
  ro.observe(nav);
  // A badge or a padding breakpoint can change the link bounds inside a fixed-width bar.
  ro.observe(links[0], { box: "border-box" });
  if (root) ro.observe(root);
  window.addEventListener("scroll", scheduleTrack, { passive: true });
}

function initCardSpotlight() {
  if (cardSpotlightInitialized) return;
  if (typeof document === "undefined" || typeof document.addEventListener !== "function") return;
  cardSpotlightInitialized = true;
  const reducedMotionMql =
    typeof window !== "undefined" && typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : null;
  let rafPending = false;
  let lastEvent = null;
  document.addEventListener("pointermove", (e) => {
    if (reducedMotionMql?.matches) return;
    if (e.pointerType && e.pointerType !== "mouse") return;
    lastEvent = e;
    if (rafPending) return;
    rafPending = true;
    const update = () => {
      rafPending = false;
      if (reducedMotionMql?.matches) return;
      const ev = lastEvent;
      const card = ev?.target?.closest?.(".ops-identity, .kpi-tile");
      if (!card || typeof card.getBoundingClientRect !== "function" || !card.style) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty("--mx", Math.round(ev.clientX - r.left) + "px");
      card.style.setProperty("--my", Math.round(ev.clientY - r.top) + "px");
    };
    if (typeof requestAnimationFrame === "function") requestAnimationFrame(update);
    else update();
  }, { passive: true });
}

function initNativeTooltips() {
  if (
    typeof document === "undefined" ||
    typeof HTMLButtonElement === "undefined" ||
    !("interestForElement" in HTMLButtonElement.prototype) ||
    typeof CSS === "undefined" ||
    typeof CSS.supports !== "function" ||
    !CSS.supports("position-area", "block-end")
  ) {
    return;
  }
  for (const trigger of document.querySelectorAll("[interestfor][title]")) {
    trigger.removeAttribute("title");
  }
}

async function setOcrMode(mode) {
  const ctx = captureActionContext();
  if (!ctx) return;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/ocr-mode", {
      method: "POST",
      body: JSON.stringify({ mode }),
    });
    if (!isSameActionContext(ctx)) return;
    if (currentState) {
      renderState({ ...currentState, ocrMode: res.ocrMode || mode });
    }
    showToast(mode === "win_ocr" ? "已开启 Windows 原生离线 OCR 兜底" : "已关闭截图离线 OCR 兜底");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

async function toggleStdSessionProbe() {
  const ctx = captureActionContext();
  if (!ctx || stdSessionProbeInFlight) return;
  const next = !(ctx.state?.stdSessionProbe === true);
  stdSessionProbeInFlight = true;
  const btn = document.getElementById("btnStdSessionProbe");
  if (btn) btn.disabled = true;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/std-session-probe", {
      method: "POST",
      body: JSON.stringify({ enabled: next }),
    });
    if (!isSameActionContext(ctx)) return;
    const applied = res.stdSessionProbe === true;
    if (currentState) {
      renderState({ ...currentState, stdSessionProbe: applied });
    }
    showToast(applied ? "已开启标准 MCP 会话探测（仅观测，不启用临时授权）" : "已关闭标准 MCP 会话探测并清理观测会话");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  } finally {
    if (isSameActionContext(ctx)) {
      stdSessionProbeInFlight = false;
      const isStopped = Boolean(currentState?.automationStop?.active);
      const isOn = currentState?.stdSessionProbe === true;
      if (btn) btn.disabled = !deviceReady || (isStopped && !isOn);
    }
  }
}

async function generatePairingCode() {
  const ctx = captureActionContext();
  if (!ctx) return;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/pairing-code", {
      method: "POST",
    });
    if (!isSameActionContext(ctx) || !res?.code) return;
    if (pairingTimer) {
      clearInterval(pairingTimer);
      pairingTimer = null;
    }
    currentPairingCode = String(res.code);
    pairingExpiresAt = Number(res.expiresAt || (Date.now() + 120000));
    const box = document.getElementById("pairingCodeBox");
    const valEl = document.getElementById("pairingCodeValue");
    const timerEl = document.getElementById("pairingCountdown");
    if (valEl) valEl.textContent = currentPairingCode;
    if (box) box.classList.remove("hidden");
    const tick = () => {
      if (!isSameActionContext(ctx)) {
        clearPairingBox();
        return;
      }
      const remainSec = Math.max(0, Math.ceil((pairingExpiresAt - Date.now()) / 1000));
      if (timerEl) timerEl.textContent = remainSec > 0 ? (remainSec + "s 后过期") : "已过期";
      if (remainSec <= 0 && pairingTimer) {
        clearInterval(pairingTimer);
        pairingTimer = null;
      }
    };
    tick();
    pairingTimer = setInterval(tick, 1000);
    showToast("已生成 2 分钟一次性配对码");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

async function cancelRunningJob(jobId) {
  const ctx = captureActionContext();
  if (!ctx || !jobId) return;
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/jobs/" + encodeURIComponent(jobId) + "/cancel", {
      method: "POST",
    });
    if (!isSameActionContext(ctx)) return;
    showToast("已取消后台任务 " + jobId);
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

async function stopAllAutomation() {
  const ctx = captureActionContext();
  if (!ctx) return;
  const stopBtn = document.getElementById("btnStopAllAutomation");
  if (stopBtn) stopBtn.disabled = true;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/automation-stop", {
      method: "POST",
      body: JSON.stringify({}),
    });
    if (!isSameActionContext(ctx)) return;
    if (!res?.ok || !res?.automationStop) {
      showToast("停止请求未能确认设备已停止，请重试或检查网络", true);
      return;
    }
    let effectiveStop = res.automationStop;
    if (currentState) {
      const curEpoch = isValidStopEpoch(currentState.automationStop?.epoch) ? currentState.automationStop.epoch : 0;
      const resEpoch = isValidStopEpoch(res.automationStop.epoch) ? res.automationStop.epoch : 0;
      if (resEpoch < curEpoch) return;
      if (!shouldApplyAutomationStop(currentState.automationStop, res.automationStop)) {
        effectiveStop = currentState.automationStop;
      } else {
        renderState({ ...currentState, automationStop: res.automationStop });
      }
    }
    const confirmed = Boolean(effectiveStop.lastOutcome?.clientConfirmedAt);
    showToast(
      confirmed
        ? "已紧急停止全部自动化，本机客户端已确认"
        : "网关已持久锁定并阻止新调用；未收到本机客户端确认，请核查在途操作",
      !confirmed
    );
  } catch (err) {
    if (!isSameActionContext(ctx)) return;
    showToast("停止请求失败，未能确认设备已停止：" + err.message, true);
  } finally {
    if (stopBtn && isSameActionContext(ctx) && deviceReady) stopBtn.disabled = false;
  }
}

async function resumeAutomationConfirmed() {
  const ctx = pendingResumeCtx;
  if (!ctx || ctx.submitting || !isSameActionContext(ctx) || !isValidStopEpoch(ctx.epoch)) {
    closeResumeDialog();
    return;
  }
  ctx.submitting = true;
  const confirmBtn = document.getElementById("btnConfirmResumeAutomation");
  if (confirmBtn) confirmBtn.disabled = true;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/automation-resume", {
      method: "POST",
      body: JSON.stringify({ confirm: true, expectedEpoch: ctx.epoch }),
    });
    if (!isSameActionContext(ctx)) return;
    if (!res?.ok || !res?.automationStop) {
      if (pendingResumeCtx === ctx) closeResumeDialog();
      showToast("恢复请求未能确认设备状态，请重试或检查网络", true);
      return;
    }
    if (pendingResumeCtx === ctx) closeResumeDialog();
    if (!shouldApplyAutomationStop(currentState?.automationStop, res.automationStop)) {
      showToast("停止状态已变更为更新轮次，已忽略过期恢复响应", true);
      return;
    }
    if (currentState) {
      renderState({
        ...currentState,
        mode: res.mode || "readonly",
        automationStop: res.automationStop,
      });
    }
    showToast("已恢复设备并进入 ReadOnly（只读）模式");
  } catch (err) {
    if (!isSameActionContext(ctx)) return;
    if (pendingResumeCtx === ctx) closeResumeDialog();
    showToast("恢复失败：" + err.message, true);
  } finally {
    if (confirmBtn && isSameActionContext(ctx) && (!pendingResumeCtx || pendingResumeCtx === ctx)) {
      confirmBtn.disabled = false;
    }
    if (pendingResumeCtx === ctx) pendingResumeCtx = null;
  }
}

async function setMode(mode) {
  const ctx = captureActionContext();
  if (!ctx) return;
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/policy", {
      method: "POST",
      body: JSON.stringify({ mode }),
    });
    if (!isSameActionContext(ctx)) return;
    if (currentState) {
      renderState({ ...currentState, mode });
    }
    showToast("命令策略已切换为 " + mode);
  } catch (err) {
    if (!isSameActionContext(ctx)) return;
    if (currentState) renderState(currentState);
    showToast(err.message, true);
  }
}

async function toggleWs(idx) {
  const ctx = captureActionContext();
  if (!ctx) return;
  const next = (ctx.state.workspaces || []).map((w, i) => i === idx ? { ...w, enabled: !w.enabled } : w);
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/workspaces", {
      method: "POST",
      body: JSON.stringify({ workspaces: next }),
    });
    if (!isSameActionContext(ctx)) return;
    showToast("工作区状态已更新");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

async function toggleWsReadOnly(idx) {
  const ctx = captureActionContext();
  if (!ctx) return;
  const next = (ctx.state.workspaces || []).map((w, i) => i === idx ? { ...w, readOnly: !w.readOnly } : w);
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/workspaces", {
      method: "POST",
      body: JSON.stringify({ workspaces: next }),
    });
    if (!isSameActionContext(ctx)) return;
    showToast("工作区只读状态已更新");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

const wsFenceDialogEl = document.getElementById("wsFenceDialog");

function openWsFenceDialog(idx) {
  const ctx = captureActionContext();
  if (!ctx) return;
  const wss = ctx.state.workspaces || [];
  const target = wss[idx];
  if (!target || !wsFenceDialogEl) return;
  wsFenceCtx = ctx;
  editingWsFenceIdx = idx;
  document.getElementById("wsFencePathDesc").textContent = target.path || "";
  document.getElementById("wsFenceReadOnly").checked = Boolean(target.readOnly);
  document.getElementById("wsFenceAllowed").value = (Array.isArray(target.allowedWriteGlobs) ? target.allowedWriteGlobs : []).join("\n");
  document.getElementById("wsFenceForbidden").value = (Array.isArray(target.forbiddenPaths) ? target.forbiddenPaths : []).join("\n");
  openDialogModal(wsFenceDialogEl);
}

function parseGlobTextarea(val) {
  return String(val || "").split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
}

async function removeWs(idx) {
  const ctx = captureActionContext();
  if (!ctx) return;
  const next = (ctx.state.workspaces || []).filter((_, i) => i !== idx);
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/workspaces", {
      method: "POST",
      body: JSON.stringify({ workspaces: next }),
    });
    if (!isSameActionContext(ctx)) return;
    showToast("已移除工作区");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

async function saveDomainPolicy(payload, toastMsg, ctx = captureActionContext()) {
  if (!ctx) return;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/domain-policy", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!isSameActionContext(ctx)) return;
    if (currentState && res && res.domainPolicy) {
      renderState({
        ...currentState,
        domainPolicy: res.domainPolicy,
        defaultDomainPolicy: res.defaultDomainPolicy || currentState.defaultDomainPolicy,
      });
    }
    if (toastMsg) showToast(toastMsg);
  } catch (err) {
    if (!isSameActionContext(ctx)) return;
    if (currentState) renderDomainPolicy(getNormalizedDomainPolicy(currentState));
    showToast(err.message, true);
  }
}

async function rollbackCheckpoint(target, filePath, btn) {
  return await runRollbackCheckpoint({
    target,
    filePath,
    btn,
    apiFn: api,
    captureActionContext,
    isSameActionContext,
    showToast,
  });
}

async function rotateToken() {
  const ctx = captureActionContext();
  if (!ctx) return;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/rotate-token", { method: "POST" });
    if (!isSameActionContext(ctx)) return;
    rawGwToken = res.gatewayToken || "";
    if (rawGwToken) hasGwToken = false;
    gwRevealed = false;
    renderGwToken();
    showToast("已轮换设备密钥并推送同步");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
}

function openDeleteDialog() {
  const ctx = captureActionContext();
  if (!ctx) return;
  pendingDeleteCtx = ctx;
  pendingDeleteId = ctx.deviceId;
  const dlg = document.getElementById("deleteDialog");
  dlg.removeAttribute("data-closing");
  document.getElementById("deleteDialogDesc").textContent =
    "确认删除设备 " + pendingDeleteId + "？删除后该设备的 WSS 连接以及所有 OAuth 令牌将立即失效。";
  dlg.returnValue = "";
  openDialogModal(dlg);
}

async function copyText(id, btn) {
  if (id === "gwToken" && !rawGwToken) {
    showToast("设备密钥已哈希存储，仅创建或轮换时显示一次", true);
    return;
  }
  const txt = id === "gwToken"
    ? rawGwToken
    : (id === "pairingCodeValue" ? currentPairingCode : (document.getElementById(id)?.textContent || ""));
  let copied = false;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try { await navigator.clipboard.writeText(txt); copied = true; } catch {}
  }
  if (!copied) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { copied = document.execCommand("copy"); } catch {}
    document.body.removeChild(ta);
  }
  if (copied) {
    showToast("已复制到剪贴板");
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = "已复制";
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }
  } else {
    showToast("复制失败，请手动复制", true);
  }
}

async function loadCommandDetail(det, ctx) {
  if (!ctx || !det || !det.open || det.dataset.hasFull !== "1" || det.dataset.fullLoaded === "1" || det.dataset.fullLoaded === "loading" || !det.dataset.cmdId) {
    return;
  }
  det.dataset.fullLoaded = "loading";
  try {
    const detail = await api(
      "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/commands/" + encodeURIComponent(det.dataset.cmdId)
    );
    if (!isSameActionContext(ctx)) return;
    if (detail && detail.command) {
      const c = detail.command;
      const pre = det.querySelector(".cmd-body > pre");
      if (pre) {
        const outText = String(c.stdout || "");
        const errText = String(c.stderr || "");
        const outBody = outText + (outText && errText && !outText.endsWith("\n") ? "\n" : "") + errText;
        pre.textContent = "$ " + String(c.command || "") + (outBody ? "\n" + outBody : "");
      }
      if (currentState && Array.isArray(currentState.commands)) {
        currentState.commands = currentState.commands.map((row) => (row && row.id === c.id ? c : row));
      }
      det.dataset.fullLoaded = "1";
    }
  } catch {
    if (isSameActionContext(ctx)) det.dataset.fullLoaded = "0";
  }
}

/* Validation & ARIA sync (after interaction) */
(function initAriaValidation() {
  const flagged = new WeakSet();
  const linkError = (el, shown) => {
    const errorId = el.dataset.error;
    if (!errorId) return;
    const ids = (el.getAttribute("aria-describedby") || "").split(/\s+/).filter((x) => x && x !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) el.setAttribute("aria-describedby", ids.join(" "));
    else el.removeAttribute("aria-describedby");
  };
  const syncAria = (el) => {
    if (!el.matches || !el.matches("input, select")) return;
    let isInvalid = false;
    try { isInvalid = el.matches(":user-invalid"); } catch { isInvalid = el.classList.contains("user-invalid-fallback"); }
    if (isInvalid) {
      el.setAttribute("aria-invalid", "true");
      linkError(el, true);
      flagged.add(el);
    } else if (flagged.has(el) || el.getAttribute("aria-invalid") !== "true") {
      el.setAttribute("aria-invalid", "false");
      linkError(el, false);
      flagged.delete(el);
    }
  };
  document.querySelectorAll("input, select").forEach((el) => syncAria(el));
  document.addEventListener("blur", (e) => syncAria(e.target), true);
  document.addEventListener("input", (e) => { if (e.target.hasAttribute("aria-invalid")) syncAria(e.target); });
  document.addEventListener("invalid", (e) => syncAria(e.target), true);
})();

/* Event bindings */
bindPasswordToggle("toggleLoginPw", "loginPw");
bindPasswordToggle("toggleNewPw", "newPw");
syncNotifyBtn();
initSectionNav();
initCardSpotlight();
initNativeTooltips();
initDialogFocusRestore();
approvalsCtrl.bindEvents();
externalCtrl.bindEvents();

document.getElementById("btnRefresh").addEventListener("click", refreshAll);
document.getElementById("btnLogout").addEventListener("click", logout);
document.getElementById("btnEditDevName").addEventListener("click", openRenameForm);
document.getElementById("devTitle").addEventListener("click", openRenameForm);
document.getElementById("btnCancelDevName").addEventListener("click", () => closeRenameForm(true));
document.getElementById("devNameInput").addEventListener("keydown", (event) => {
  if (event.key === "Enter") {
    event.preventDefault();
    if (event.isComposing || event.keyCode === 229) return;
    document.getElementById("devNameForm").requestSubmit();
  } else if (event.key === "Escape") {
    event.preventDefault();
    if (event.isComposing || event.keyCode === 229) return;
    closeRenameForm(true);
  }
});
document.getElementById("devNameForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ctx = captureActionContext();
  if (!ctx) return;
  const inp = document.getElementById("devNameInput");
  const saveBtn = document.getElementById("btnSaveDevName");
  const nextName = inp.value.trim();
  if (!nextName || nextName.length > 64) {
    showToast("设备名称长度需在 1 到 64 个字符之间", true);
    inp.focus();
    return;
  }
  if (nextName === currentDeviceName) {
    closeRenameForm(true);
    return;
  }
  saveBtn.disabled = true;
  try {
    const res = await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId), {
      method: "PATCH",
      body: JSON.stringify({ name: nextName }),
    });
    if (!isSameActionContext(ctx)) return;
    applyDeviceName(res.name || nextName);
    closeRenameForm(true);
    showToast("设备名称已更新");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  } finally {
    if (isSameActionContext(ctx) || deviceReady) saveBtn.disabled = false;
  }
});
document.getElementById("btnCopyMcp").addEventListener("click", (e) => copyText("mcpUrl", e.currentTarget));
document.getElementById("toggleGwBtn").addEventListener("click", (e) => toggleGwReveal(e.currentTarget));
document.getElementById("btnCopyGw").addEventListener("click", (e) => copyText("gwToken", e.currentTarget));
document.getElementById("btnGenPairingCode").addEventListener("click", generatePairingCode);
document.getElementById("btnCopyPairingCode").addEventListener("click", (e) => copyText("pairingCodeValue", e.currentTarget));
document.getElementById("btnRotateToken").addEventListener("click", rotateToken);
document.getElementById("btnDeleteDevice").addEventListener("click", openDeleteDialog);
document.getElementById("btnStdSessionProbe")?.addEventListener("click", toggleStdSessionProbe);

document.getElementById("btnNotify").addEventListener("click", async () => {
  if (!("Notification" in window)) return;
  try {
    await Notification.requestPermission();
  } finally {
    syncNotifyBtn();
    if (Notification.permission === "granted") {
      showToast("已开启桌面审批提醒");
    }
  }
});

document.getElementById("wsList").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-ws-action]");
  if (!btn) return;
  const idx = Number(btn.dataset.wsIdx);
  if (btn.dataset.wsAction === "toggle") toggleWs(idx);
  else if (btn.dataset.wsAction === "toggle-ro") toggleWsReadOnly(idx);
  else if (btn.dataset.wsAction === "fence") openWsFenceDialog(idx);
  else if (btn.dataset.wsAction === "remove") removeWs(idx);
});

if (wsFenceDialogEl) {
  document.getElementById("btnCancelWsFenceDialog")?.addEventListener("click", () => {
    closeDialogAnimated(wsFenceDialogEl, "cancel");
  });
  wsFenceDialogEl.addEventListener("cancel", (e) => {
    if (!supportsTopLayerExit()) {
      e.preventDefault();
      closeDialogAnimated(wsFenceDialogEl, "cancel");
    }
  });
  wsFenceDialogEl.addEventListener("close", () => {
    wsFenceDialogEl.removeAttribute("data-closing");
    editingWsFenceIdx = -1;
    wsFenceCtx = null;
  });
  document.getElementById("wsFenceForm")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const ctx = wsFenceCtx;
    const targetIdx = editingWsFenceIdx;
    if (!isSameActionContext(ctx) || targetIdx < 0) return;
    const readOnly = Boolean(document.getElementById("wsFenceReadOnly")?.checked);
    const allowedWriteGlobs = parseGlobTextarea(document.getElementById("wsFenceAllowed")?.value);
    const forbiddenPaths = parseGlobTextarea(document.getElementById("wsFenceForbidden")?.value);
    const next = (ctx.state.workspaces || []).map((w, i) =>
      i === targetIdx ? { ...w, readOnly, allowedWriteGlobs, forbiddenPaths } : w
    );
    try {
      await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/workspaces", {
        method: "POST",
        body: JSON.stringify({ workspaces: next }),
      });
      if (!isSameActionContext(ctx)) return;
      await closeDialogAnimated(wsFenceDialogEl, "saved");
      showToast("工作区围栏已保存");
    } catch (err) {
      if (isSameActionContext(ctx)) showToast(err.message, true);
    }
  });
}

document.getElementById("cmdFilter").addEventListener("input", (e) => {
  cmdFilterText = String(e.target.value || "");
  if (cmdFilterDebounceTimer) clearTimeout(cmdFilterDebounceTimer);
  cmdFilterDebounceTimer = setTimeout(() => {
    cmdFilterDebounceTimer = null;
    if (currentState) renderCommandsSection(currentState);
  }, 120);
});
document.getElementById("diffFilter").addEventListener("input", (e) => {
  diffFilterText = String(e.target.value || "");
  if (diffFilterDebounceTimer) clearTimeout(diffFilterDebounceTimer);
  diffFilterDebounceTimer = setTimeout(() => {
    diffFilterDebounceTimer = null;
    if (currentState) renderDiffsSection(currentState);
  }, 120);
});

document.getElementById("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (loginInFlight) return;
  const form = e.currentTarget;
  const pwInput = document.getElementById("loginPw");
  const toggleBtn = document.getElementById("toggleLoginPw");
  const submitBtn = document.getElementById("btnLoginSubmit") || form?.querySelector?.("button[type='submit']") || form?.querySelector?.("button");
  const origSubmitText = submitBtn ? submitBtn.textContent : "";

  loginInFlight = true;
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = "登录中...";
  }
  if (pwInput) pwInput.disabled = true;
  if (toggleBtn) toggleBtn.disabled = true;
  setLoginError("");

  try {
    const res = await fetch("/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: pwInput ? pwInput.value : "" }),
    });
    const rawText = await res.text();
    let data = null;
    if (rawText && rawText.trim()) {
      try {
        data = JSON.parse(rawText);
      } catch {
        data = null;
      }
    }
    if (!res.ok) {
      const msg =
        (data && typeof data === "object" && (data.error || data.message)) ||
        (res.status === 401 ? "密码错误" : ("登录失败（HTTP " + res.status + "，服务端返回非预期响应）"));
      setLoginError(String(msg));
      return;
    }
    if (!data || typeof data !== "object") {
      setLoginError("登录失败：服务器返回了无效响应（非 JSON）");
      return;
    }
    if (data.ok === false) {
      setLoginError(String(data.error || data.message || "登录失败"));
      return;
    }
    if (pwInput) pwInput.value = "";
    setLoginError("");
    const ok = await initApp();
    if (!ok && !document.getElementById("loginCard")?.classList.contains("hidden")) {
      const errBox = document.getElementById("loginErr");
      if (errBox && !errBox.textContent) {
        setLoginError("登录会话未生效，请检查浏览器 Cookie 设置后重试");
      }
    }
  } catch (err) {
    setLoginError("登录请求异常：" + (err?.message || "网络错误，请稍后重试"));
  } finally {
    loginInFlight = false;
    if (submitBtn) {
      submitBtn.disabled = false;
      if (origSubmitText) submitBtn.textContent = origSubmitText;
    }
    if (pwInput) pwInput.disabled = false;
    if (toggleBtn) toggleBtn.disabled = false;
  }
});

document.getElementById("modeReadonly").addEventListener("change", (e) => { if (e.target.checked) setMode("readonly"); });
document.getElementById("modeAuto").addEventListener("change", (e) => { if (e.target.checked) setMode("auto"); });
document.getElementById("modeBypass").addEventListener("change", (e) => { if (e.target.checked) setMode("bypass"); });
document.getElementById("btnStopAllAutomation")?.addEventListener("click", stopAllAutomation);
document.getElementById("btnResumeAutomation")?.addEventListener("click", () => {
  const ctx = captureActionContext();
  if (!ctx) return;
  const stop = ctx.state.automationStop;
  const epoch = stop?.epoch;
  if (!stop?.active || !isValidStopEpoch(epoch)) {
    showToast("当前未处于有效紧急停止状态，无法打开恢复确认", true);
    return;
  }
  pendingResumeCtx = { deviceId: ctx.deviceId, seq: ctx.seq, epoch, submitting: false };
  const confirmBtn = document.getElementById("btnConfirmResumeAutomation");
  if (confirmBtn) confirmBtn.disabled = false;
  openDialogModal(document.getElementById("resumeAutomationDialog"));
});
document.getElementById("btnCancelResumeAutomation")?.addEventListener("click", () => {
  pendingResumeCtx = null;
  const confirmBtn = document.getElementById("btnConfirmResumeAutomation");
  if (confirmBtn) confirmBtn.disabled = false;
  const dlg = document.getElementById("resumeAutomationDialog");
  if (dlg) closeDialogAnimated(dlg, "cancel");
});
document.getElementById("btnConfirmResumeAutomation")?.addEventListener("click", resumeAutomationConfirmed);
const resumeDialogEl = document.getElementById("resumeAutomationDialog");
if (resumeDialogEl) {
  resumeDialogEl.addEventListener("cancel", (e) => {
    if (!supportsTopLayerExit()) {
      e.preventDefault();
      closeDialogAnimated(resumeDialogEl, "cancel");
    }
  });
  resumeDialogEl.addEventListener("close", () => {
    resumeDialogEl.removeAttribute("data-closing");
    if (!pendingResumeCtx?.submitting) {
      pendingResumeCtx = null;
      const confirmBtn = document.getElementById("btnConfirmResumeAutomation");
      if (confirmBtn) confirmBtn.disabled = false;
    }
  });
}
document.getElementById("btnEmergencyReadonly").addEventListener("click", () => {
  if (currentState?.automationStop?.active) {
    showToast("设备处于紧急停止锁，请先点击「恢复（进入只读）」并确认。", true);
    return;
  }
  setMode(currentState?.mode === "readonly" ? "auto" : "readonly");
});
document.getElementById("btnOcrOff").addEventListener("click", () => setOcrMode("off"));
document.getElementById("btnOcrWin").addEventListener("click", () => setOcrMode("win_ocr"));

document.getElementById("wsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ctx = captureActionContext();
  if (!ctx) return;
  const inp = document.getElementById("wsInput");
  const val = inp.value.trim();
  if (!val) return;
  const next = [
    ...(ctx.state.workspaces || []),
    { path: val, enabled: true, readOnly: false, allowedWriteGlobs: [], forbiddenPaths: [] },
  ];
  try {
    await api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/workspaces", {
      method: "POST",
      body: JSON.stringify({ workspaces: next }),
    });
    if (!isSameActionContext(ctx)) return;
    inp.value = "";
    showToast("已添加工作区");
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message, true);
  }
});

document.getElementById("allowDomainForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ctx = captureActionContext();
  if (!ctx) return;
  const inp = document.getElementById("allowDomainInput");
  const rule = normalizeDomainRule(inp.value);
  if (!rule) {
    showToast("请输入有效的域名、IP 或 host:port（如 127.0.0.1:3456）", true);
    inp.focus();
    return;
  }
  const cur = getNormalizedDomainPolicy(ctx.state);
  const nextAllow = cur.allowedDomains.includes(rule) ? cur.allowedDomains : [...cur.allowedDomains, rule];
  const nextBlock = cur.blockedDomains.filter((r) => r !== rule);
  await saveDomainPolicy({ ...cur, allowedDomains: nextAllow, blockedDomains: nextBlock }, "已加入白名单并放行: " + rule, ctx);
  if (isSameActionContext(ctx)) inp.value = "";
});

document.getElementById("blockDomainForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const ctx = captureActionContext();
  if (!ctx) return;
  const inp = document.getElementById("blockDomainInput");
  const rule = normalizeDomainRule(inp.value);
  if (!rule) {
    showToast("请输入有效的域名、IP 或 host:port", true);
    inp.focus();
    return;
  }
  const cur = getNormalizedDomainPolicy(ctx.state);
  const nextBlock = cur.blockedDomains.includes(rule) ? cur.blockedDomains : [...cur.blockedDomains, rule];
  const nextAllow = cur.allowedDomains.filter((r) => r !== rule);
  await saveDomainPolicy({ ...cur, blockedDomains: nextBlock, allowedDomains: nextAllow }, "已加入黑名单: " + rule, ctx);
  if (isSameActionContext(ctx)) inp.value = "";
});

document.getElementById("strictAllowToggle").addEventListener("change", async (e) => {
  const ctx = captureActionContext();
  if (!ctx) return;
  const cur = getNormalizedDomainPolicy(ctx.state);
  const strict = Boolean(e.target.checked);
  await saveDomainPolicy(
    { ...cur, strictAllowlist: strict },
    strict ? "已开启严格白名单模式" : "已切换为白名单例外放行模式",
    ctx
  );
});

document.getElementById("btnQuickAllowSsh").addEventListener("click", async () => {
  const ctx = captureActionContext();
  if (!ctx) return;
  const cur = getNormalizedDomainPolicy(ctx.state);
  const rule = "127.0.0.1:3456";
  const nextAllow = cur.allowedDomains.includes(rule) ? cur.allowedDomains : [...cur.allowedDomains, rule];
  await saveDomainPolicy({ ...cur, allowedDomains: nextAllow }, "已放行 SSH 面板 http://127.0.0.1:3456/", ctx);
});

document.getElementById("btnResetDomainPolicy").addEventListener("click", async () => {
  const ctx = captureActionContext();
  if (!ctx) return;
  await saveDomainPolicy({ reset: true }, "已恢复默认域名策略", ctx);
});

function handleDomainListClick(e) {
  const btn = e.target.closest("button[data-dom-action]");
  const ctx = captureActionContext();
  if (!btn || !ctx) return;
  const action = btn.dataset.domAction;
  const rule = btn.dataset.domRule || "";
  if (!rule) return;
  const cur = getNormalizedDomainPolicy(ctx.state);
  if (action === "allow-from-block") {
    const nextBlock = cur.blockedDomains.filter((r) => r !== rule);
    const nextAllow = cur.allowedDomains.includes(rule) ? cur.allowedDomains : [...cur.allowedDomains, rule];
    saveDomainPolicy({ ...cur, blockedDomains: nextBlock, allowedDomains: nextAllow }, "已放行并加入白名单: " + rule, ctx);
  } else if (action === "remove-block") {
    const nextBlock = cur.blockedDomains.filter((r) => r !== rule);
    saveDomainPolicy({ ...cur, blockedDomains: nextBlock }, "已从黑名单移除: " + rule, ctx);
  } else if (action === "block-from-allow") {
    const nextAllow = cur.allowedDomains.filter((r) => r !== rule);
    const nextBlock = cur.blockedDomains.includes(rule) ? cur.blockedDomains : [...cur.blockedDomains, rule];
    saveDomainPolicy({ ...cur, allowedDomains: nextAllow, blockedDomains: nextBlock }, "已移入黑名单: " + rule, ctx);
  } else if (action === "remove-allow") {
    const nextAllow = cur.allowedDomains.filter((r) => r !== rule);
    saveDomainPolicy({ ...cur, allowedDomains: nextAllow }, "已从白名单移除: " + rule, ctx);
  }
}

document.getElementById("allowDomainList").addEventListener("click", handleDomainListClick);
document.getElementById("blockDomainList").addEventListener("click", handleDomainListClick);

document.getElementById("pwForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const form = e.currentTarget;
  if (!form.reportValidity()) return;
  const curPw = document.getElementById("curPw");
  const newPw = document.getElementById("newPw");
  const msgEl = document.getElementById("pwMsg");
  try {
    const res = await api("/api/admin/change-password", {
      method: "POST",
      body: JSON.stringify({ currentPassword: curPw.value, newPassword: newPw.value }),
    });
    if (res.ok) {
      msgEl.textContent = "密码已更新，请重新登录";
      curPw.value = "";
      newPw.value = "";
      wsCtrl.disconnect();
      showToast("管理员密码已更新");
      setTimeout(() => showLogin(), 800);
    }
  } catch (err) {
    msgEl.textContent = err.message || "修改失败";
    showToast(err.message || "修改失败", true);
  }
});

document.getElementById("jobsList").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-job-cancel]");
  if (btn) cancelRunningJob(btn.dataset.jobCancel);
});

document.getElementById("btnToggleAllCmd").addEventListener("click", (e) => {
  const btn = e.currentTarget;
  const list = document.getElementById("cmdList");
  if (!list) return;
  const expand = btn.getAttribute("aria-expanded") !== "true";
  const items = list.querySelectorAll(":scope > details.cmd-item");
  const toFetch = [];
  bulkTogglingCmd = true;
  try {
    for (let i = 0; i < items.length; i++) {
      const det = items[i];
      det.open = expand;
      if (expand && det.dataset.hasFull === "1" && det.dataset.fullLoaded !== "1" && det.dataset.fullLoaded !== "loading" && det.dataset.cmdId) {
        toFetch.push(det);
      }
    }
  } finally {
    bulkTogglingCmd = false;
  }
  syncCmdToggleAllBtn();
  const ctx = expand ? captureActionContext() : null;
  if (ctx && toFetch.length) {
    let nextIdx = 0;
    const workers = Math.min(4, toFetch.length);
    for (let w = 0; w < workers; w++) {
      void (async () => {
        while (nextIdx < toFetch.length) {
          const det = toFetch[nextIdx++];
          if (!isSameActionContext(ctx)) break;
          await loadCommandDetail(det, ctx);
        }
      })();
    }
  }
});

document.getElementById("cmdList").addEventListener("toggle", async (e) => {
  if (bulkTogglingCmd) return;
  const det = e.target;
  if (!det || !det.matches || !det.matches("details.cmd-item")) return;
  syncCmdToggleAllBtn();
  const ctx = captureActionContext();
  if (ctx) await loadCommandDetail(det, ctx);
}, { capture: true });

document.getElementById("diffList").addEventListener("toggle", (e) => {
  const det = e.target;
  if (!det || !det.matches || !det.matches("details.diff-item") || !det.open) return;
  const pre = det.querySelector(".diff-body > pre");
  if (!pre || pre.dataset.diffRendered === "1") return;
  const diffId = det.dataset.diffId || "";
  const rec = currentState && Array.isArray(currentState.diffs)
    ? currentState.diffs.find((d) => d && String(d.id || "") === diffId)
    : null;
  pre.replaceChildren(buildDiffFragment(rec ? rec.diff_text : ""));
  pre.dataset.diffRendered = "1";
}, { capture: true });

document.getElementById("diffList").addEventListener("click", (e) => {
  const batchBtn = e.target.closest("button[data-rollback-batch]");
  if (batchBtn && !batchBtn.disabled) {
    e.preventDefault();
    e.stopPropagation();
    let ids = [];
    try {
      ids = JSON.parse(batchBtn.dataset.rollbackBatch || "[]");
    } catch {}
    if (Array.isArray(ids) && ids.length > 0) {
      rollbackCheckpoint(
        { checkpointIds: ids, batchId: batchBtn.dataset.rollbackBatchId || "" },
        batchBtn.dataset.rollbackPath || "",
        batchBtn
      );
    }
    return;
  }
  const btn = e.target.closest("button[data-rollback-id]");
  if (!btn) return;
  e.preventDefault();
  e.stopPropagation();
  rollbackCheckpoint(btn.dataset.rollbackId, btn.dataset.rollbackPath || "", btn);
});

const deleteDialogEl = document.getElementById("deleteDialog");
deleteDialogEl.addEventListener("cancel", (e) => {
  if (!supportsTopLayerExit()) {
    e.preventDefault();
    closeDialogAnimated(deleteDialogEl, "cancel");
  }
});
deleteDialogEl.querySelector('form[method="dialog"]')?.addEventListener("submit", (e) => {
  if (!supportsTopLayerExit()) {
    e.preventDefault();
    closeDialogAnimated(deleteDialogEl, e.submitter?.value || "");
  }
});
deleteDialogEl.addEventListener("close", async (e) => {
  const dlg = e.currentTarget;
  dlg.removeAttribute("data-closing");
  const decision = dlg.returnValue;
  dlg.returnValue = "";
  const id = pendingDeleteId;
  const ctx = pendingDeleteCtx;
  pendingDeleteId = "";
  pendingDeleteCtx = null;
  if (decision === "confirm" && id && isSameActionContext(ctx)) {
    try {
      await api("/api/admin/devices/" + encodeURIComponent(id), { method: "DELETE" });
      if (!isSameActionContext(ctx)) return;
      wsCtrl.disconnect();
      currentDeviceId = "";
      showToast("设备已删除");
      await initApp();
    } catch (err) {
      if (isSameActionContext(ctx)) showToast(err.message, true);
    }
  }
});

document.addEventListener("visibilitychange", () => wsCtrl.handleVisibilityChange());

initApp({ probeSession: true });
