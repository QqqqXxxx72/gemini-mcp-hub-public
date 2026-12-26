// Diff syntax rendering, single vs whole-batch rollback UI nodes, and rollback execution for Web Console.

export function buildDiffFragment(diffText) {
  const frag = document.createDocumentFragment();
  const lines = String(diffText || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    let cls = "diff-ctx";
    if (line.startsWith("--- ")) cls = "diff-hdr";
    else if (line.startsWith("@@ ")) cls = "diff-hunk";
    else if (line.startsWith("+")) cls = "diff-add";
    else if (line.startsWith("-")) cls = "diff-del";
    const span = document.createElement("span");
    span.className = "diff-line " + cls;
    span.textContent = line || " ";
    frag.appendChild(span);
  }
  return frag;
}

export function diffItemKey(d) {
  return String(d.id || "");
}

export function diffItemSig(d) {
  const bSig = Array.isArray(d.batch_items)
    ? d.batch_items
        .map(
          (x) =>
            String(x?.filePath || "") +
            ":" +
            String(x?.checkpointId || "") +
            ":" +
            String(x?.status || x?.rollbackStatus || "") +
            ":" +
            String(x?.remainingModified ? "1" : "0")
        )
        .join(",")
    : "";
  return (
    String(d.id || "") +
    ":" +
    String(d.created_at || "") +
    ":" +
    String(d.checkpoint_id || "") +
    ":" +
    String(d.batch_id || "") +
    ":" +
    bSig
  );
}

export function buildDiffNode(d) {
  const item = document.createElement("details");
  item.className = "list-item diff-item";
  item.dataset.diffId = String(d.id || "");

  const summary = document.createElement("summary");
  summary.className = "diff-summary";

  const chev = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  chev.setAttribute("class", "diff-chevron");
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

  const meta = document.createElement("div");
  meta.className = "item-meta diff-summary-meta";

  const toolEl = document.createElement("strong");
  toolEl.textContent = d.tool || "";

  const pathEl = document.createElement("span");
  pathEl.className = "mono";
  pathEl.textContent = d.file_path || "";

  meta.appendChild(toolEl);
  meta.appendChild(pathEl);

  const batchItems = Array.isArray(d.batch_items) && d.batch_items.length > 1 ? d.batch_items : null;
  if (batchItems) {
    const allIds = batchItems.map((x) => String(x?.checkpointId || "").trim());
    const validIds = allIds.filter(Boolean);
    const allPresent = validIds.length === batchItems.length;
    const batchBtn = document.createElement("button");
    batchBtn.type = "button";
    batchBtn.className = "sec compact diff-rollback-btn diff-rollback-batch-btn";
    batchBtn.dataset.rollbackBatch = JSON.stringify(allPresent ? validIds : []);
    batchBtn.dataset.rollbackBatchId = String(d.batch_id || "");
    batchBtn.dataset.rollbackPath = String(d.file_path || (batchItems.length + " 个文件"));
    if (allPresent) {
      batchBtn.title = "预检并回滚整批 " + validIds.length + " 个文件（任一文件 > 5 MiB 或快照缺失时整批不改写）";
      batchBtn.textContent = "回滚整批 (" + validIds.length + " 个文件)";
    } else {
      batchBtn.disabled = true;
      batchBtn.title = "部分文件缺少变更前快照，无法执行整批回滚（可展开对单个有快照的文件单独回滚）";
      batchBtn.textContent = "整批不可用 (部分快照缺失)";
    }
    meta.appendChild(batchBtn);
  } else if (d.checkpoint_id) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "sec compact diff-rollback-btn";
    btn.dataset.rollbackId = String(d.checkpoint_id);
    btn.dataset.rollbackPath = String(d.file_path || "");
    btn.title = "恢复到此变更前的快照（仅当当前文件 ≤ 5 MiB 时可执行，回滚前会自动保存当前快照）";
    btn.textContent = "回滚此变更";
    meta.appendChild(btn);
  }

  summary.appendChild(meta);

  const body = document.createElement("div");
  body.className = "diff-body";
  if (batchItems) {
    const filesWrap = document.createElement("div");
    filesWrap.className = "diff-batch-files";
    for (const f of batchItems) {
      const row = document.createElement("div");
      row.className = "diff-batch-file-row";
      const fp = document.createElement("span");
      fp.className = "mono";
      fp.textContent = String(f?.filePath || "");
      row.appendChild(fp);
      const stText = String(f?.status || f?.rollbackStatus || "").trim();
      if (stText) {
        const badge = document.createElement("span");
        badge.className = "muted";
        badge.textContent = "[" + stText + (f?.remainingModified ? " · 仍被修改" : "") + "]";
        row.appendChild(badge);
      }
      const chkId = String(f?.checkpointId || "").trim();
      if (chkId) {
        const fBtn = document.createElement("button");
        fBtn.type = "button";
        fBtn.className = "sec compact diff-rollback-btn";
        fBtn.dataset.rollbackId = chkId;
        fBtn.dataset.rollbackPath = String(f?.filePath || "");
        fBtn.title = "仅回滚此文件（不影响批内其他文件）";
        fBtn.textContent = "回滚此文件";
        row.appendChild(fBtn);
      } else {
        const miss = document.createElement("span");
        miss.className = "muted";
        miss.textContent = "无快照";
        row.appendChild(miss);
      }
      filesWrap.appendChild(row);
    }
    body.appendChild(filesWrap);
  }
  const pre = document.createElement("pre");
  pre.className = "code-block";
  pre.dataset.diffRendered = "0";
  body.appendChild(pre);

  item.appendChild(summary);
  item.appendChild(body);
  return item;
}

export async function runRollbackCheckpoint({
  target,
  filePath,
  btn,
  apiFn,
  captureActionContext,
  isSameActionContext,
  showToast,
}) {
  const ctx = captureActionContext();
  if (!ctx || !target) return;
  const isBatch = typeof target === "object" && Array.isArray(target.checkpointIds);
  const checkpointIds = isBatch ? target.checkpointIds.filter(Boolean) : [];
  const checkpointId = isBatch ? "" : String(target || "");
  if (isBatch && checkpointIds.length === 0) return;
  if (!isBatch && !checkpointId) return;

  const label = filePath || (isBatch ? ("整批 " + checkpointIds.length + " 个文件") : checkpointId);
  const confirmMsg = isBatch
    ? ("确认预检并回滚整批 " + checkpointIds.length + " 个文件（" + label + "）？\n（要求所有目标文件当前 ≤ 5 MiB 且快照均完整，任一失败将整批中止不写入；回滚前会先保存各文件当前快照）")
    : ("确认将 " + label + " 回滚到此变更之前的状态？\n（仅当当前文件 ≤ 5 MiB 且快照可用时可执行；回滚前会自动保存当前内容快照以支持再次撤销）");
  if (!window.confirm(confirmMsg)) {
    return;
  }
  if (!isSameActionContext(ctx)) return;
  const origText = btn ? btn.textContent : "";
  if (btn) {
    btn.disabled = true;
    btn.textContent = "回滚中...";
  }
  try {
    const reqBody = isBatch
      ? { checkpointIds, ...(target.batchId ? { batchId: target.batchId } : {}) }
      : { checkpointId };
    await apiFn("/api/admin/devices/" + encodeURIComponent(ctx.deviceId) + "/rollback", {
      method: "POST",
      body: JSON.stringify(reqBody),
    });
    if (!isSameActionContext(ctx)) return;
    showToast("已回滚: " + label);
  } catch (err) {
    if (isSameActionContext(ctx)) showToast(err.message || "回滚失败", true);
  } finally {
    if (btn && isSameActionContext(ctx)) {
      btn.disabled = false;
      btn.textContent = origText;
    }
  }
}
