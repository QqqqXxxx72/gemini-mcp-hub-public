// Shared API request wrapper, toast notifications, and dialog exit transitions for Web Console.

export function announce(text) {
  const sr = document.getElementById("srAnnouncer");
  if (!sr) return;
  sr.textContent = "";
  setTimeout(() => { sr.textContent = text; }, 50);
}

export function showToast(message, isError = false) {
  const dlg = document.getElementById("deleteDialog");
  if (dlg && dlg.open) return;
  const region = document.getElementById("toastRegion");
  if (!region) return;

  const toast = document.createElement("div");
  toast.className = "toast" + (isError ? " is-error" : "");

  const span = document.createElement("span");
  span.textContent = (isError ? "! " : "") + message;
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "toast-close";
  closeBtn.textContent = "关闭";

  toast.appendChild(span);
  toast.appendChild(closeBtn);
  region.appendChild(toast);

  if (typeof region.showPopover === "function") {
    try {
      if (!region.matches(":popover-open")) region.showPopover();
    } catch {
      region.classList.add("is-open-fallback");
    }
  } else {
    region.classList.add("is-open-fallback");
  }
  announce(message);

  let timer = null;
  let fallbackTimer = null;
  let leaving = false;
  let removed = false;
  let hovered = false;
  let focused = false;

  const clearAutoTimer = () => {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
  };
  const finalize = () => {
    if (removed) return;
    removed = true;
    clearAutoTimer();
    if (fallbackTimer) {
      clearTimeout(fallbackTimer);
      fallbackTimer = null;
    }
    toast.removeEventListener("transitionend", onEnd);
    toast.remove();
    if (!region.children.length) {
      if (typeof region.hidePopover === "function") {
        try {
          if (region.matches(":popover-open")) region.hidePopover();
        } catch {}
      }
      region.classList.remove("is-open-fallback");
    }
  };
  const onEnd = (ev) => {
    if (ev.target === toast && ev.propertyName === "opacity") finalize();
  };
  const dismiss = () => {
    if (leaving || removed) return;
    leaving = true;
    clearAutoTimer();
    toast.addEventListener("transitionend", onEnd);
    toast.classList.add("is-leaving");
    fallbackTimer = setTimeout(finalize, 320);
  };
  const startTimer = () => {
    if (leaving || removed || hovered || focused) return;
    clearAutoTimer();
    timer = setTimeout(dismiss, isError ? 6000 : 4000);
  };

  closeBtn.addEventListener("click", dismiss);
  toast.addEventListener("pointerenter", () => { hovered = true; clearAutoTimer(); });
  toast.addEventListener("pointerleave", () => { hovered = false; startTimer(); });
  toast.addEventListener("focusin", () => { focused = true; clearAutoTimer(); });
  toast.addEventListener("focusout", (ev) => {
    if (ev.relatedTarget && toast.contains(ev.relatedTarget)) return;
    focused = false;
    startTimer();
  });
  startTimer();
}

export async function apiRequest(url, opts = {}, onUnauthorized = null) {
  const res = await fetch(url, { ...opts, headers: { "Content-Type": "application/json", ...(opts.headers || {}) } });
  if (res.status === 401) {
    if (typeof onUnauthorized === "function") onUnauthorized();
    throw new Error("Unauthorized");
  }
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
    const errMsg =
      (data && (data.error || data.text || data.message)) ||
      (rawText && rawText.trim() ? rawText.trim().slice(0, 200) : "") ||
      ("HTTP " + res.status);
    throw new Error(String(errMsg));
  }
  if (!data || typeof data !== "object") {
    throw new Error("服务器返回了无效响应（非 JSON）");
  }
  if (data.ok === false) {
    const errMsg = data.error || data.text || data.message || "操作执行失败";
    throw new Error(String(errMsg));
  }
  return data;
}

const displayTransitions = new WeakMap();
export function canTransitionDisplay() {
  const doc = document;
  const cached = displayTransitions.get(doc);
  if (cached !== undefined) return cached;
  if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !doc.body) return false;

  const probe = doc.createElement("div");
  try {
    probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
    doc.body.appendChild(probe);
    if (getComputedStyle(probe).display !== "block") return false;
    probe.style.display = "none";
    const supported = getComputedStyle(probe).display === "block";
    displayTransitions.set(doc, supported);
    return supported;
  } catch {
    return false;
  } finally {
    probe.remove();
  }
}

export function supportsTopLayerExit() {
  return Boolean(window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay());
}

export async function closeDialogAnimated(dlg, returnValue = "") {
  if (!dlg || !dlg.open) return;
  if (!supportsTopLayerExit()) {
    if (dlg.hasAttribute("data-closing")) return;
    dlg.setAttribute("data-closing", "");
    const animations = dlg.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise((r) => setTimeout(r, 400)),
      ]);
    }
    if (!dlg.hasAttribute("data-closing") || !dlg.open) return;
    dlg.removeAttribute("data-closing");
  }
  dlg.close(returnValue);
}
