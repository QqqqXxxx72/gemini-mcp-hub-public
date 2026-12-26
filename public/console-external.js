// External MCP server/tool list renderers, Context7 preset helpers, and extServerDialog CRUD controller for Web Console.
import { reconcileKeyedList } from "./console-state.js";

export function isContext7ServerLike(serverId, url) {
  const id = String(serverId || "").trim().toLowerCase();
  const u = String(url || "").trim().toLowerCase();
  return id === "context7" || u.includes("mcp.context7.com");
}

export function hasContext7AuthHeader(headerKeys) {
  if (!Array.isArray(headerKeys)) return false;
  return headerKeys.some((k) => {
    const low = String(k || "").trim().toLowerCase();
    return low === "authorization" || low === "context7-api-key" || low === "x-api-key" || low === "context7_api_key";
  });
}

export function isPriorityExtTool(t) {
  const n = String(t.name || "");
  return (
    Boolean(t.mandatoryApproval) ||
    n.endsWith("browser_run_code_unsafe") ||
    n.endsWith("browser_evaluate") ||
    t.mode === "disabled" ||
    t.mode === "approval"
  );
}

export function buildExtToolRow(t) {
  const row = document.createElement("div");
  row.className = "ext-row";

  const nameWrap = document.createElement("div");
  nameWrap.className = "ext-name-wrap";
  const nameEl = document.createElement("span");
  nameEl.className = "ext-name";
  nameEl.textContent = String(t.name || "");
  nameWrap.appendChild(nameEl);
  if (t.mandatoryApproval) {
    const mBadge = document.createElement("span");
    mBadge.className = "srv-badge mandatory";
    mBadge.textContent = "强制审批";
    mBadge.title = "网关强制人工审批，不可被全局 Bypass 或直通降级";
    nameWrap.appendChild(mBadge);
  }
  row.appendChild(nameWrap);

  const actions = document.createElement("div");
  actions.className = "ext-actions";
  const modes = [
    { key: "disabled", label: "禁用", activeCls: "is-mode-disabled" },
    { key: "approval", label: "需审批", activeCls: "is-mode-approval" },
    { key: "allow", label: "直通", activeCls: "is-mode-allow" },
  ];
  for (let i = 0; i < modes.length; i++) {
    const m = modes[i];
    const btn = document.createElement("button");
    btn.type = "button";
    const isActive = t.mode === m.key;
    btn.className = "compact " + (isActive ? m.activeCls : "sec");
    btn.dataset.extTool = String(t.name || "");
    btn.dataset.extMode = m.key;
    btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    if (t.mandatoryApproval && m.key === "allow") {
      btn.disabled = true;
      btn.title = "此工具要求强制人工审批，不可降级为直通";
    }
    btn.textContent = m.label;
    actions.appendChild(btn);
  }
  row.appendChild(actions);
  return row;
}

export function renderExternalTools(list) {
  const wrap = document.getElementById("extToolListWrap");
  const container = document.getElementById("extToolList");
  const note = document.getElementById("extToolNote");
  if (!wrap || !container) return;

  const items = Array.isArray(list) ? list : [];
  if (!items.length) {
    wrap.classList.add("hidden");
    container.replaceChildren();
    if (note) note.textContent = "";
    return;
  }
  wrap.classList.remove("hidden");

  let approvalCnt = 0;
  let disabledCnt = 0;
  for (let i = 0; i < items.length; i++) {
    if (items[i].mode === "approval") approvalCnt++;
    else if (items[i].mode === "disabled") disabledCnt++;
  }
  if (note) {
    note.textContent = items.length + " 个外部工具 · " + approvalCnt + " 审批 / " + disabledCnt + " 禁用";
  }

  const wasOpen = Boolean(container.querySelector("details[data-ext-more]")?.open);
  const priority = [];
  const rest = [];
  for (let i = 0; i < items.length; i++) {
    if (isPriorityExtTool(items[i])) priority.push(items[i]);
    else rest.push(items[i]);
  }

  const frag = document.createDocumentFragment();
  for (let i = 0; i < priority.length; i++) {
    frag.appendChild(buildExtToolRow(priority[i]));
  }
  if (rest.length) {
    const det = document.createElement("details");
    det.className = "pw-disclosure ext-disclosure-gap";
    det.dataset.extMore = "1";
    if (wasOpen) det.open = true;

    const sum = document.createElement("summary");
    sum.className = "pw-summary";
    const sumTxt = document.createElement("span");
    sumTxt.textContent = "展开其余 " + rest.length + " 个外部工具";
    sum.appendChild(sumTxt);
    const chev = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    chev.setAttribute("class", "pw-chevron");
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
    sum.appendChild(chev);
    det.appendChild(sum);

    const body = document.createElement("div");
    body.className = "pw-disclosure-body ext-more-body";
    for (let i = 0; i < rest.length; i++) {
      body.appendChild(buildExtToolRow(rest[i]));
    }
    det.appendChild(body);
    frag.appendChild(det);
  }
  container.replaceChildren(frag);
}

export function buildExtServerRow(srv, opts = {}) {
  const online = Boolean(opts.online);
  const isReadonly = Boolean(opts.isReadonly);
  const status =
    srv.status === "running" || srv.status === "disabled" || srv.status === "error"
      ? srv.status
      : (srv.enabled === false ? "disabled" : "running");
  const tr = srv.transport === "http" || srv.transport === "sse" ? srv.transport : "stdio";

  const card = document.createElement("div");
  card.className = "ext-server-card";

  const top = document.createElement("div");
  top.className = "ext-server-top";

  const meta = document.createElement("div");
  meta.className = "ext-server-meta";

  const nameEl = document.createElement("strong");
  nameEl.className = "mono";
  nameEl.textContent = String(srv.serverId || "hub");

  const isProjectTest = srv.builtinEngine === "project_test";
  const isEgoBuiltin = srv.builtinEngine === "ego" || (Boolean(srv.readOnlyConfig) && !isProjectTest);
  const isLocalOnlyBuiltin = isProjectTest || isEgoBuiltin;
  const trBadge = document.createElement("span");
  trBadge.className = "srv-badge";
  trBadge.textContent = isProjectTest
    ? "内置受限测试"
    : (isEgoBuiltin ? "内置 ego-browser" : (srv.isBuiltinBrowser ? "内置浏览器" : tr.toUpperCase()));

  const stBadge = document.createElement("span");
  stBadge.className = "srv-badge " + status;
  stBadge.textContent = status === "running" ? "运行中" : (status === "disabled" ? "已停用" : "连接失败");

  const cntEl = document.createElement("span");
  cntEl.className = "muted";
  cntEl.textContent = String(srv.activeTools ?? 0) + "/" + String(srv.totalTools ?? 0) + " 工具";

  meta.appendChild(nameEl);
  meta.appendChild(trBadge);
  meta.appendChild(stBadge);
  if (isLocalOnlyBuiltin || srv.approvalPolicy === "always") {
    const mandBadge = document.createElement("span");
    mandBadge.className = "srv-badge mandatory";
    mandBadge.textContent = "强制审批";
    meta.appendChild(mandBadge);
  } else if (Number(srv.mandatoryTools || 0) > 0) {
    const mandBadge = document.createElement("span");
    mandBadge.className = "srv-badge mandatory";
    mandBadge.textContent = "含 " + String(srv.mandatoryTools) + " 个强制审批工具";
    mandBadge.title = "这些工具不受全局 Bypass 或逐工具直通降级影响";
    meta.appendChild(mandBadge);
  }
  if (isContext7ServerLike(srv.serverId, srv.url)) {
    const hasKey = hasContext7AuthHeader(srv.headerKeys);
    const keyBadge = document.createElement("span");
    keyBadge.className = "srv-badge" + (hasKey ? " running" : "");
    keyBadge.textContent = hasKey ? "已配置 API Key" : "匿名配额";
    meta.appendChild(keyBadge);
  }
  meta.appendChild(cntEl);
  top.appendChild(meta);

  const actions = document.createElement("div");
  actions.className = "ext-server-actions";

  const directBtn = document.createElement("button");
  directBtn.type = "button";
  const isDirect = srv.mode !== "catalog";
  directBtn.className = "compact " + (isDirect ? "is-mode-active" : "sec");
  directBtn.dataset.srvId = String(srv.serverId || "");
  directBtn.dataset.srvMode = "direct";
  directBtn.setAttribute("aria-pressed", isDirect ? "true" : "false");
  directBtn.textContent = "直出";

  const catalogBtn = document.createElement("button");
  catalogBtn.type = "button";
  const isCatalog = srv.mode === "catalog";
  catalogBtn.className = "compact " + (isCatalog ? "is-mode-catalog" : "sec");
  catalogBtn.dataset.srvId = String(srv.serverId || "");
  catalogBtn.dataset.srvMode = "catalog";
  catalogBtn.setAttribute("aria-pressed", isCatalog ? "true" : "false");
  catalogBtn.textContent = "目录";

  const reloadBtn = document.createElement("button");
  reloadBtn.type = "button";
  reloadBtn.className = "sec compact";
  reloadBtn.dataset.srvId = String(srv.serverId || "");
  reloadBtn.dataset.srvAction = "reload";
  reloadBtn.disabled = !online || isReadonly || srv.enabled === false || isProjectTest || isEgoBuiltin;
  if (isEgoBuiltin) {
    reloadBtn.title = "ego-browser 禁止远程单服务重载，请编辑本地 servers.json 后执行全局重载或重启客户端";
  }
  reloadBtn.textContent = "重连";

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "sec compact";
  toggleBtn.dataset.srvId = String(srv.serverId || "");
  toggleBtn.dataset.srvAction = "toggle-enabled";
  toggleBtn.disabled = !online || isReadonly || isProjectTest || (isEgoBuiltin && srv.enabled === false);
  if (isProjectTest) {
    toggleBtn.title = "project_test 仅支持在本地 --servers 配置文件管理（禁止远程启停/变更）";
  } else if (isEgoBuiltin && srv.enabled === false) {
    toggleBtn.title = "请在本地 servers.json 核对资料授权后启用 ego-browser（控制台禁止远程启用）";
  }
  toggleBtn.textContent = srv.enabled === false ? "启用" : "停用";

  const editBtn = document.createElement("button");
  editBtn.type = "button";
  editBtn.className = "sec compact";
  editBtn.dataset.srvId = String(srv.serverId || "");
  editBtn.dataset.srvAction = "edit";
  editBtn.disabled = !online || isReadonly || isLocalOnlyBuiltin;
  editBtn.title = isProjectTest
    ? "project_test 仅支持在本地 --servers 配置文件管理（控制台只读）"
    : (isEgoBuiltin ? "ego-browser 仅支持在本地 servers.json 配置（控制台只读）" : "");
  editBtn.textContent = isLocalOnlyBuiltin ? "本机配置" : "编辑";

  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "danger-outline compact";
  delBtn.dataset.srvId = String(srv.serverId || "");
  delBtn.dataset.srvAction = "delete";
  const canRemoteDelete = tr === "http" || tr === "sse";
  delBtn.disabled = !online || isReadonly || isProjectTest || isEgoBuiltin || Boolean(srv.isBuiltinBrowser) || !canRemoteDelete;
  if (isEgoBuiltin || srv.isBuiltinBrowser || !canRemoteDelete) {
    delBtn.title = "仅支持远程删除 http / sse 服务；本机 stdio 与内置浏览器请在本地 servers.json 管理";
  }
  delBtn.textContent = "删除";

  actions.appendChild(directBtn);
  actions.appendChild(catalogBtn);
  actions.appendChild(reloadBtn);
  actions.appendChild(toggleBtn);
  actions.appendChild(editBtn);
  actions.appendChild(delBtn);
  top.appendChild(actions);
  card.appendChild(top);

  const subParts = [];
  if (tr === "http" || tr === "sse") {
    if (srv.url) subParts.push(String(srv.url));
    if (Array.isArray(srv.headerKeys) && srv.headerKeys.length) {
      subParts.push("headers: " + srv.headerKeys.join(", "));
    }
  } else {
    const cmdLine = [srv.command || ""].concat(Array.isArray(srv.args) ? srv.args : []).filter(Boolean).join(" ");
    if (cmdLine) subParts.push(cmdLine);
    if (Array.isArray(srv.envKeys) && srv.envKeys.length) {
      subParts.push("env: " + srv.envKeys.join(", "));
    }
  }
  if (subParts.length) {
    const subEl = document.createElement("div");
    subEl.className = "ext-server-sub";
    subEl.textContent = subParts.join(" · ");
    card.appendChild(subEl);
  }

  if (status === "error" && srv.error) {
    const errEl = document.createElement("div");
    errEl.className = "ext-server-err";
    errEl.textContent = "失败原因: " + String(srv.error);
    card.appendChild(errEl);
  } else if (srv.warning) {
    const warnEl = document.createElement("div");
    warnEl.className = "ext-server-hint";
    warnEl.textContent = "诊断提示: " + String(srv.warning);
    card.appendChild(warnEl);
  } else if (isProjectTest) {
    const hintEl = document.createElement("div");
    hintEl.className = "ext-server-hint";
    hintEl.textContent = "本机只读配置：受限测试引擎仅限本地 --servers 指定文件维护，禁止远程修改、启停、重载或删除。";
    card.appendChild(hintEl);
  } else if (isEgoBuiltin) {
    const hintEl = document.createElement("div");
    hintEl.className = "ext-server-hint";
    hintEl.textContent = "本机只读配置：CLI 路径、域名白名单与强制审批策略请在本地 servers.json 修改，防止远程降级。";
    card.appendChild(hintEl);
  } else if (isContext7ServerLike(srv.serverId, srv.url) && srv.enabled !== false && !hasContext7AuthHeader(srv.headerKeys)) {
    const hintEl = document.createElement("div");
    hintEl.className = "ext-server-hint";
    hintEl.textContent = "未配置 API Key（匿名出口易触发月度限额）；可点「编辑」添加 context7-api-key 或 Authorization 请求头。";
    card.appendChild(hintEl);
  }

  return card;
}

export function renderExternalServers(list, online = false, isReadonly = false) {
  const container = document.getElementById("extServerList");
  const quickC7Btn = document.getElementById("btnQuickContext7");
  const addBtn = document.getElementById("btnAddExtServer");
  const reloadAllBtn = document.getElementById("btnReloadExtHub");
  const roHint = document.getElementById("extReadonlyHint");
  if (!container) return;

  const items = Array.isArray(list) ? list : [];
  const hasContext7 = items.some((s) => isContext7ServerLike(s?.serverId, s?.url));
  if (roHint) roHint.classList.toggle("hidden", !isReadonly);
  if (quickC7Btn) {
    quickC7Btn.classList.toggle("hidden", hasContext7);
    quickC7Btn.disabled = !online || isReadonly;
  }
  if (addBtn) addBtn.disabled = !online || isReadonly;
  if (reloadAllBtn) reloadAllBtn.disabled = !online || isReadonly;

  reconcileKeyedList(
    container,
    items,
    (s) => String(s.serverId || ""),
    (s) => [
      s.serverId,
      s.mode,
      s.status,
      s.enabled ? "1" : "0",
      s.activeTools,
      s.totalTools,
      s.mandatoryTools || 0,
      s.approvalPolicy || "",
      s.transport,
      s.command,
      (s.args || []).join("\u001e"),
      s.url,
      s.error,
      s.warning || "",
      s.builtinEngine || "",
      s.readOnlyConfig ? "1" : "0",
      (s.envKeys || []).join(","),
      (s.headerKeys || []).join(","),
      online ? "1" : "0",
      isReadonly ? "1" : "0",
    ].join(":"),
    (s) => buildExtServerRow(s, { online, isReadonly }),
    "暂未挂载外部 MCP 服务，点击「+ 新增 MCP」即可配置。"
  );
}

export function createExternalMcpController(deps) {
  let editingExtServerId = "";
  let extDialogCtx = null;
  let extSrvUnsetKeys = new Set();

  const reset = () => {
    editingExtServerId = "";
    extDialogCtx = null;
    extSrvUnsetKeys = new Set();
  };

  const setExternalToolMode = async (toolName, mode) => {
    const ctx = deps.captureActionContext();
    if (!ctx || !toolName) return;
    try {
      const res = await deps.api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-tools", {
        method: "POST",
        body: JSON.stringify({ toolName, mode }),
      });
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState && Array.isArray(res.externalToolsState)) {
        deps.renderState({
          ...curState,
          externalToolsState: res.externalToolsState,
          ...(Array.isArray(res.externalServersState) ? { externalServersState: res.externalServersState } : {}),
        });
      }
      deps.showToast("已切换 " + toolName + " 为 " + mode);
    } catch (err) {
      if (deps.isSameActionContext(ctx)) deps.showToast(err.message, true);
    }
  };

  const setExternalServerMode = async (serverId, mode) => {
    const ctx = deps.captureActionContext();
    if (!ctx || !serverId) return;
    try {
      const res = await deps.api("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers", {
        method: "POST",
        body: JSON.stringify({ serverId, mode }),
      });
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState && Array.isArray(res.externalServersState)) {
        deps.renderState({ ...curState, externalServersState: res.externalServersState });
      }
      deps.showToast("已切换 MCP 服务 " + serverId + " 为 " + (mode === "catalog" ? "目录模式" : "直出模式"));
    } catch (err) {
      if (deps.isSameActionContext(ctx)) deps.showToast(err.message, true);
    }
  };

  const showExtSrvFormError = (msg, invalidEl = null) => {
    for (const id of ["extSrvId", "extSrvUrl", "extSrvCommand"]) {
      document.getElementById(id)?.removeAttribute("aria-invalid");
    }
    const errEl = document.getElementById("extSrvFormErr");
    if (!errEl) return;
    if (!msg) {
      errEl.textContent = "";
      errEl.classList.add("hidden");
      return;
    }
    errEl.textContent = String(msg);
    errEl.classList.remove("hidden");
    if (invalidEl) {
      invalidEl.setAttribute("aria-invalid", "true");
      invalidEl.focus();
    }
  };

  const syncContext7Guide = () => {
    const guideEl = document.getElementById("extContext7Guide");
    if (!guideEl) return;
    const tr = document.getElementById("extSrvTransport")?.value || "http";
    const idVal = document.getElementById("extSrvId")?.value || "";
    const urlVal = document.getElementById("extSrvUrl")?.value || "";
    const show = (tr === "http" || tr === "sse") && isContext7ServerLike(idVal, urlVal);
    guideEl.classList.toggle("hidden", !show);
  };

  const syncExtTransportFields = () => {
    const trSel = document.getElementById("extSrvTransport");
    const stdioEl = document.getElementById("extStdioFields");
    const httpEl = document.getElementById("extHttpFields");
    const kvHead = document.getElementById("extKvHeading");
    const tr = trSel ? trSel.value : "http";
    const isRemote = tr === "http" || tr === "sse";
    if (stdioEl) stdioEl.classList.toggle("hidden", isRemote);
    if (httpEl) httpEl.classList.toggle("hidden", !isRemote);
    if (kvHead) kvHead.textContent = isRemote ? "自定义请求头 (headers)" : "环境变量 (env)";
    syncContext7Guide();
  };

  const renderExtExistingKeys = (keys) => {
    const wrap = document.getElementById("extExistingKeysList");
    if (!wrap) return;
    const list = Array.isArray(keys) ? keys : [];
    if (!list.length) {
      wrap.replaceChildren();
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    const frag = document.createDocumentFragment();
    for (let i = 0; i < list.length; i++) {
      const k = String(list[i] || "");
      const markedUnset = extSrvUnsetKeys.has(k);
      const pill = document.createElement("span");
      pill.className = "ext-kv-pill" + (markedUnset ? " is-unset" : "");
      const nameSpan = document.createElement("span");
      nameSpan.className = "mono";
      nameSpan.textContent = k + (markedUnset ? " (将移除)" : " (已保存)");
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "sec compact";
      toggleBtn.textContent = markedUnset ? "撤销" : "移除";
      toggleBtn.addEventListener("click", () => {
        if (extSrvUnsetKeys.has(k)) extSrvUnsetKeys.delete(k);
        else extSrvUnsetKeys.add(k);
        renderExtExistingKeys(list);
      });
      pill.appendChild(nameSpan);
      pill.appendChild(toggleBtn);
      frag.appendChild(pill);
    }
    wrap.replaceChildren(frag);
  };

  const addExtKvRow = (key = "", valPlaceholder = "") => {
    const rowsWrap = document.getElementById("extKvRows");
    if (!rowsWrap) return null;
    const row = document.createElement("div");
    row.className = "ext-kv-row";

    const keyInp = document.createElement("input");
    keyInp.type = "text";
    keyInp.className = "ext-kv-key mono";
    keyInp.spellcheck = false;
    keyInp.autocomplete = "off";
    keyInp.setAttribute("autocorrect", "off");
    keyInp.setAttribute("autocapitalize", "none");
    keyInp.placeholder = "键名 (如 context7-api-key / Authorization)";
    keyInp.value = String(key || "");

    const valWrap = document.createElement("div");
    valWrap.className = "input-wrap";
    const valInp = document.createElement("input");
    valInp.type = "password";
    valInp.className = "ext-kv-val mono";
    valInp.spellcheck = false;
    valInp.autocomplete = "new-password";
    valInp.placeholder = valPlaceholder || "新值（留空仅忽略，不修改已保存键）";

    const visBtn = document.createElement("button");
    visBtn.type = "button";
    visBtn.className = "sec compact";
    visBtn.textContent = "显示";
    visBtn.setAttribute("aria-pressed", "false");
    visBtn.addEventListener("click", () => {
      const show = valInp.type === "password";
      valInp.type = show ? "text" : "password";
      visBtn.textContent = show ? "隐藏" : "显示";
      visBtn.setAttribute("aria-pressed", show ? "true" : "false");
    });
    valWrap.appendChild(valInp);
    valWrap.appendChild(visBtn);

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "danger-outline compact";
    rmBtn.textContent = "删除";
    rmBtn.addEventListener("click", () => row.remove());

    row.appendChild(keyInp);
    row.appendChild(valWrap);
    row.appendChild(rmBtn);
    rowsWrap.appendChild(row);
    return { row, keyInp, valInp };
  };

  const addContext7AuthHeaderRow = () => {
    const rows = document.querySelectorAll("#extKvRows .ext-kv-row");
    for (let i = 0; i < rows.length; i++) {
      const k = rows[i].querySelector(".ext-kv-key")?.value.trim().toLowerCase() || "";
      if (k === "context7-api-key" || k === "authorization" || k === "x-api-key") {
        rows[i].querySelector(".ext-kv-val")?.focus();
        return rows[i].querySelector(".ext-kv-val");
      }
    }
    const created = addExtKvRow("context7-api-key", "粘贴 ctx7sk-...（留空则匿名试用）");
    return created ? created.valInp : null;
  };

  const applyContext7Preset = () => {
    showExtSrvFormError("");
    document.getElementById("extSrvId").value = "context7";
    document.getElementById("extSrvPrefix").value = "context7__";
    document.getElementById("extSrvTransport").value = "http";
    document.getElementById("extSrvExposure").value = "direct";
    document.getElementById("extSrvApproval").value = "auto";
    document.getElementById("extSrvTimeout").value = "45";
    document.getElementById("extSrvEnabled").checked = true;
    document.getElementById("extSrvCommand").value = "";
    document.getElementById("extSrvArgs").value = "";
    document.getElementById("extSrvCwd").value = "";
    document.getElementById("extSrvUrl").value = "https://mcp.context7.com/mcp";
    syncExtTransportFields();
    document.getElementById("extKvRows")?.replaceChildren();
    const focusEl = addContext7AuthHeaderRow();
    if (focusEl) focusEl.focus();
  };

  const openExtServerDialog = (existingSrv = null, preset = "") => {
    const ctx = deps.captureActionContext();
    if (!ctx) return;
    const dlg = document.getElementById("extServerDialog");
    const form = document.getElementById("extServerForm");
    if (!dlg || !form) return;
    extDialogCtx = ctx;

    dlg.removeAttribute("data-closing");
    showExtSrvFormError("");
    extSrvUnsetKeys = new Set();
    document.getElementById("extKvRows")?.replaceChildren();

    const isEdit = Boolean(existingSrv && existingSrv.serverId);
    if (isEdit && (existingSrv.builtinEngine === "ego" || existingSrv.builtinEngine === "project_test" || existingSrv.readOnlyConfig)) {
      deps.showToast(
        existingSrv.builtinEngine === "project_test"
          ? "project_test 为本机只读配置，请直接编辑本地 --servers 文件。"
          : "ego-browser 为本机只读配置，请直接编辑本地 servers.json 并执行全局重载或重启客户端。",
        true
      );
      return;
    }
    editingExtServerId = isEdit ? String(existingSrv.serverId) : "";

    const presetBar = document.getElementById("extPresetBar");
    if (presetBar) presetBar.classList.toggle("hidden", isEdit);

    document.getElementById("extSrvDialogTitle").textContent = isEdit
      ? ("编辑外部 MCP: " + editingExtServerId)
      : "新增外部 MCP 服务";

    const idInp = document.getElementById("extSrvId");
    const pfxInp = document.getElementById("extSrvPrefix");
    const trSel = document.getElementById("extSrvTransport");
    const expSel = document.getElementById("extSrvExposure");
    const apSel = document.getElementById("extSrvApproval");
    const toInp = document.getElementById("extSrvTimeout");
    const enChk = document.getElementById("extSrvEnabled");
    const cmdInp = document.getElementById("extSrvCommand");
    const argsInp = document.getElementById("extSrvArgs");
    const cwdInp = document.getElementById("extSrvCwd");
    const urlInp = document.getElementById("extSrvUrl");

    idInp.value = isEdit ? editingExtServerId : "";
    idInp.readOnly = isEdit;
    idInp.disabled = isEdit;
    pfxInp.value = isEdit ? String(existingSrv.toolPrefix ?? "") : "";
    const tr = isEdit && (existingSrv.transport === "http" || existingSrv.transport === "sse" || existingSrv.transport === "stdio")
      ? existingSrv.transport
      : "http";
    const stdioOpt = trSel.querySelector ? trSel.querySelector('option[value="stdio"]') : null;
    if (stdioOpt) stdioOpt.disabled = !isEdit;
    trSel.value = tr;
    trSel.disabled = Boolean(isEdit && (existingSrv.isBuiltinBrowser || tr === "stdio"));
    expSel.value = isEdit ? (existingSrv.mode === "catalog" ? "catalog" : "direct") : "catalog";
    apSel.value = isEdit
      ? (["bypass", "auto", "always"].includes(existingSrv.approvalPolicy)
          ? existingSrv.approvalPolicy
          : (existingSrv.builtinEngine === "ego" || existingSrv.builtinEngine === "project_test" ? "always" : "bypass"))
      : "auto";
    toInp.value = String(isEdit ? (existingSrv.timeoutSec || 60) : 60);
    enChk.checked = isEdit ? (existingSrv.enabled !== false) : true;

    cmdInp.value = isEdit && tr === "stdio" ? String(existingSrv.command || "") : "";
    argsInp.value = isEdit && tr === "stdio" && Array.isArray(existingSrv.args) ? existingSrv.args.join("\n") : "";
    cwdInp.value = isEdit && tr === "stdio" ? String(existingSrv.cwd || "") : "";
    urlInp.value = isEdit && (tr === "http" || tr === "sse") ? String(existingSrv.url || "") : "";

    let initialFocusEl = null;
    if (!isEdit && preset === "context7") {
      applyContext7Preset();
      initialFocusEl = document.querySelector("#extKvRows .ext-kv-val");
    } else {
      syncExtTransportFields();
      if (isEdit && isContext7ServerLike(existingSrv.serverId, existingSrv.url) && !hasContext7AuthHeader(existingSrv.headerKeys)) {
        initialFocusEl = addContext7AuthHeaderRow();
      }
    }
    const savedKeys = isEdit ? (tr === "stdio" ? existingSrv.envKeys : existingSrv.headerKeys) : [];
    renderExtExistingKeys(savedKeys);
    deps.openDialogModal(dlg);
    if (initialFocusEl) initialFocusEl.focus();
    else if (!isEdit) idInp.focus();
  };

  const reloadExternalServer = async (serverId = "") => {
    const ctx = deps.captureActionContext();
    if (!ctx) return;
    try {
      const path = serverId
        ? "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers/" + encodeURIComponent(serverId) + "/reload"
        : "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers/reload";
      const res = await deps.api(path, { method: "POST", body: "{}" });
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState) {
        deps.renderState({
          ...curState,
          ...(Array.isArray(res.externalServersState) ? { externalServersState: res.externalServersState } : {}),
          ...(Array.isArray(res.externalToolsState) ? { externalToolsState: res.externalToolsState } : {}),
        });
      }
      if (res?.runtime?.status === "error") {
        deps.showToast((serverId || "MCP") + " 重连失败: " + (res.runtime.error || "连接异常"), true);
      } else {
        deps.showToast(serverId ? ("已重载 " + serverId + "（" + (res?.runtime?.toolCount ?? 0) + " 个工具）") : "已重载全部外部 MCP 服务");
      }
    } catch (err) {
      if (deps.isSameActionContext(ctx)) deps.showToast(err.message, true);
    }
  };

  const toggleExternalServerEnabled = async (srv) => {
    const ctx = deps.captureActionContext();
    if (!ctx || !srv?.serverId) return;
    const nextEnabled = srv.enabled === false;
    try {
      const res = await deps.api(
        "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers/" + encodeURIComponent(srv.serverId),
        {
          method: "PUT",
          body: JSON.stringify({ enabled: nextEnabled }),
        }
      );
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState) {
        deps.renderState({
          ...curState,
          ...(Array.isArray(res.externalServersState) ? { externalServersState: res.externalServersState } : {}),
          ...(Array.isArray(res.externalToolsState) ? { externalToolsState: res.externalToolsState } : {}),
        });
      }
      deps.showToast((nextEnabled ? "已启用 " : "已停用 ") + srv.serverId);
    } catch (err) {
      if (deps.isSameActionContext(ctx)) deps.showToast(err.message, true);
    }
  };

  const deleteExternalServer = async (serverId) => {
    const ctx = deps.captureActionContext();
    if (!ctx || !serverId) return;
    if (!window.confirm("确认删除外部 MCP 服务 " + serverId + "？将从本地 servers.json 移除并停止对应进程。")) {
      return;
    }
    if (!deps.isSameActionContext(ctx)) return;
    try {
      const res = await deps.api(
        "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers/" + encodeURIComponent(serverId),
        { method: "DELETE" }
      );
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState) {
        deps.renderState({
          ...curState,
          ...(Array.isArray(res.externalServersState) ? { externalServersState: res.externalServersState } : {}),
          ...(Array.isArray(res.externalToolsState) ? { externalToolsState: res.externalToolsState } : {}),
        });
      }
      deps.showToast("已删除外部 MCP 服务 " + serverId);
    } catch (err) {
      if (deps.isSameActionContext(ctx)) deps.showToast(err.message, true);
    }
  };

  const handleCloseDialog = (dlg) => {
    if (dlg) dlg.removeAttribute("data-closing");
    document.getElementById("extServerForm")?.reset();
    editingExtServerId = "";
    extDialogCtx = null;
  };

  const handleSubmitExtServerForm = async (e) => {
    e.preventDefault();
    const ctx = extDialogCtx;
    if (!deps.isSameActionContext(ctx)) return;
    showExtSrvFormError("");

    const isEdit = Boolean(editingExtServerId);
    const idInp = document.getElementById("extSrvId");
    const serverId = isEdit ? editingExtServerId : idInp.value.trim();
    if (!/^[a-zA-Z0-9_-]{1,48}$/.test(serverId)) {
      showExtSrvFormError("serverId 需为 1–48 位字母、数字、下划线或短横线。", isEdit ? null : idInp);
      return;
    }

    const transport = document.getElementById("extSrvTransport").value;
    if (!isEdit && transport === "stdio") {
      showExtSrvFormError("控制台仅允许远程新建 http 或 sse 外部 MCP 服务；stdio 请在本机 servers.json 配置。");
      return;
    }
    const rawPrefix = document.getElementById("extSrvPrefix").value.trim();
    const exposureMode = document.getElementById("extSrvExposure").value;
    const approvalPolicy = document.getElementById("extSrvApproval").value;
    const timeoutSec = Math.max(10, Math.min(300, Number(document.getElementById("extSrvTimeout").value || 60) || 60));
    const enabled = Boolean(document.getElementById("extSrvEnabled").checked);

    const payload = {
      enabled,
      transport,
      exposureMode,
      approvalPolicy,
      timeoutSec,
      toolPrefix: rawPrefix || (serverId + "__"),
    };

    const kvRows = document.querySelectorAll("#extKvRows .ext-kv-row");
    const kvMap = {};
    for (let i = 0; i < kvRows.length; i++) {
      const k = kvRows[i].querySelector(".ext-kv-key")?.value.trim() || "";
      const v = kvRows[i].querySelector(".ext-kv-val")?.value ?? "";
      if (!k && !v) continue;
      if (!k) {
        showExtSrvFormError("请填写键名后再提交，或删除多余键值行。");
        return;
      }
      if (v !== "") kvMap[k] = v;
    }

    if (transport === "http" || transport === "sse") {
      const urlInp = document.getElementById("extSrvUrl");
      const urlStr = urlInp.value.trim();
      try {
        const parsed = new URL(urlStr);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
          throw new Error("URL 仅支持 http:// 或 https://");
        }
      } catch {
        showExtSrvFormError("请输入合法的 http:// 或 https:// MCP 服务地址。", urlInp);
        return;
      }
      payload.url = urlStr;
      if (Object.keys(kvMap).length) payload.setHeaders = kvMap;
      if (extSrvUnsetKeys.size) payload.unsetHeaderKeys = [...extSrvUnsetKeys];
    } else {
      const cmdInp = document.getElementById("extSrvCommand");
      const command = cmdInp.value.trim();
      if (!command) {
        showExtSrvFormError("STDIO 模式必须填写启动命令 (command)。", cmdInp);
        return;
      }
      const rawArgs = document.getElementById("extSrvArgs").value;
      const argsList = rawArgs.split(/\r?\n/).map((line) => line.trimEnd()).filter((line) => line.length > 0);
      const cwd = document.getElementById("extSrvCwd").value.trim();
      payload.command = command;
      payload.args = argsList;
      payload.cwd = cwd;
      if (Object.keys(kvMap).length) payload.setEnv = kvMap;
      if (extSrvUnsetKeys.size) payload.unsetEnvKeys = [...extSrvUnsetKeys];
    }

    const extServerDialogEl = document.getElementById("extServerDialog");
    const saveBtn = document.getElementById("btnSaveExtSrv");
    if (saveBtn) {
      saveBtn.disabled = true;
      saveBtn.textContent = "保存并挂载中...";
    }
    try {
      const res = await deps.api(
        "/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/external-servers/" + encodeURIComponent(serverId),
        {
          method: "PUT",
          body: JSON.stringify(payload),
        }
      );
      if (!deps.isSameActionContext(ctx)) return;
      const curState = deps.getCurrentState();
      if (curState) {
        deps.renderState({
          ...curState,
          ...(Array.isArray(res.externalServersState) ? { externalServersState: res.externalServersState } : {}),
          ...(Array.isArray(res.externalToolsState) ? { externalToolsState: res.externalToolsState } : {}),
        });
      }
      await deps.closeDialogAnimated(extServerDialogEl, "saved");
      if (res?.runtime?.status === "error") {
        deps.showToast("配置已保存，但 " + serverId + " 暂未连接成功（可稍后点「重连」）", true);
      } else if (res?.runtime?.status === "disabled") {
        deps.showToast("已保存外部 MCP 服务 " + serverId + "（已停用）");
      } else {
        deps.showToast("已保存并挂载 " + serverId + "（" + (res?.runtime?.toolCount ?? 0) + " 个工具）");
      }
    } catch (err) {
      if (deps.isSameActionContext(ctx)) showExtSrvFormError(err.message || "保存失败");
    } finally {
      if (saveBtn) {
        saveBtn.disabled = false;
        saveBtn.textContent = "保存并重载";
      }
    }
  };

  const bindEvents = () => {
    document.getElementById("btnQuickContext7")?.addEventListener("click", () => openExtServerDialog(null, "context7"));
    document.getElementById("btnPresetContext7")?.addEventListener("click", () => applyContext7Preset());
    document.getElementById("btnAddContext7AuthHeader")?.addEventListener("click", () => {
      const focusEl = addContext7AuthHeaderRow();
      if (focusEl) focusEl.focus();
    });
    document.getElementById("btnAddExtServer").addEventListener("click", () => openExtServerDialog(null));
    document.getElementById("btnReloadExtHub").addEventListener("click", () => reloadExternalServer(""));
    document.getElementById("btnCancelExtSrvDialog").addEventListener("click", () => {
      deps.closeDialogAnimated(document.getElementById("extServerDialog"), "cancel");
    });
    document.getElementById("btnAddExtKvRow").addEventListener("click", () => addExtKvRow(""));
    document.getElementById("extSrvId")?.addEventListener("input", (e) => {
      e.currentTarget.removeAttribute("aria-invalid");
      syncContext7Guide();
    });
    document.getElementById("extSrvUrl")?.addEventListener("input", (e) => {
      e.currentTarget.removeAttribute("aria-invalid");
      syncContext7Guide();
    });
    document.getElementById("extSrvCommand")?.addEventListener("input", (e) => {
      e.currentTarget.removeAttribute("aria-invalid");
    });
    document.getElementById("extSrvTransport").addEventListener("change", () => {
      extSrvUnsetKeys = new Set();
      syncExtTransportFields();
      const curState = deps.getCurrentState();
      const srv = editingExtServerId && curState && Array.isArray(curState.externalServersState)
        ? curState.externalServersState.find((x) => x && x.serverId === editingExtServerId)
        : null;
      const tr = document.getElementById("extSrvTransport").value;
      renderExtExistingKeys(srv && srv.transport === tr ? (tr === "stdio" ? srv.envKeys : srv.headerKeys) : []);
    });

    const extServerDialogEl = document.getElementById("extServerDialog");
    extServerDialogEl.addEventListener("cancel", (e) => {
      if (!deps.supportsTopLayerExit()) {
        e.preventDefault();
        deps.closeDialogAnimated(extServerDialogEl, "cancel");
      }
    });
    extServerDialogEl.addEventListener("close", () => handleCloseDialog(extServerDialogEl));

    document.getElementById("extServerForm").addEventListener("submit", handleSubmitExtServerForm);

    document.getElementById("extServerList").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-srv-id]");
      if (!btn) return;
      const serverId = btn.dataset.srvId || "";
      if (btn.dataset.srvMode) {
        setExternalServerMode(serverId, btn.dataset.srvMode);
        return;
      }
      const action = btn.dataset.srvAction;
      const curState = deps.getCurrentState();
      const srv = curState && Array.isArray(curState.externalServersState)
        ? curState.externalServersState.find((x) => x && x.serverId === serverId)
        : null;
      if (action === "reload") reloadExternalServer(serverId);
      else if (action === "edit") openExtServerDialog(srv || { serverId });
      else if (action === "toggle-enabled" && srv) toggleExternalServerEnabled(srv);
      else if (action === "delete") deleteExternalServer(serverId);
    });

    document.getElementById("extToolList").addEventListener("click", (e) => {
      const btn = e.target.closest("button[data-ext-tool]");
      if (btn) setExternalToolMode(btn.dataset.extTool, btn.dataset.extMode);
    });
  };

  return {
    openExtServerDialog,
    applyContext7Preset,
    handleCloseDialog,
    setExternalToolMode,
    setExternalServerMode,
    reloadExternalServer,
    toggleExternalServerEnabled,
    deleteExternalServer,
    reset,
    bindEvents,
  };
}
