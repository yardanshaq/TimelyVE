// TimelyVE component library — keyrafara design language, ported.
// Every interactive atom renders with its own UI: select becomes a
// custom listbox popup, title attributes become themed tooltips,
// toast is a themed auto-dismissing card, details/summary keeps
// native semantics with themed disclosure.
// The native <select> stays in the DOM (visually hidden) so form
// submission, .value reads and change listeners keep working exactly
// as before; only the presentation is replaced. Same principle as
// keyrafara's Checkbox/Disclosure components.
//
// Component inventory (UI lives in the app.css design system):
//   select listbox ...... kf-select / kf-select-*        (this file)
//   tooltip ............. kf-tooltip                     (this file)
//   toast ............... showToast() -> .toast          (this file)
//   dropdown ............ <details class="action-menu">  (app.js closes it)
//   modal ............... <dialog class="modal">         (app.js / core.js)
//   context menu ........ #tree-ctx-menu (.ctx-menu)     (app.js)
//   form controls ....... native input/select/textarea   (app.css paints them)

let openPopup = null;

function closePopup() {
  if (!openPopup) return;
  openPopup.list.remove();
  openPopup.btn.setAttribute("aria-expanded", "false");
  openPopup = null;
}

// A modal <dialog> opened with showModal() lives in the browser top
// layer: anything appended to <body> paints UNDER it no matter the
// z-index (the wizard template dropdown hid behind the wizard).
// Popups therefore mount inside the open dialog that owns their
// trigger, falling back to body outside modals.
function popupHost(el) {
  return el?.closest?.("dialog[open]") || document.body;
}

// position:fixed inside a modal dialog is offset by the dialog's
// containing block (transform/animation), so set the viewport
// coordinates, measure the error, and correct by the delta.
function placeFixed(el, x, y) {
  el.style.left = `${x}px`;
  el.style.top = `${y}px`;
  const r = el.getBoundingClientRect();
  if (Math.abs(r.left - x) > 0.5) el.style.left = `${x - (r.left - x)}px`;
  if (Math.abs(r.top - y) > 0.5) el.style.top = `${y - (r.top - y)}px`;
}

document.addEventListener("pointerdown", (e) => {
  if (openPopup && !openPopup.wrap.contains(e.target) && !openPopup.list.contains(e.target)) closePopup();
}, true);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closePopup(); });
window.addEventListener("resize", closePopup);
window.addEventListener("scroll", (e) => {
  if (openPopup && !openPopup.list.contains(e.target)) closePopup();
}, true);

function enhanceSelect(sel) {
  if (sel.dataset.kfEnhanced || sel.multiple || sel.size > 1) return;
  sel.dataset.kfEnhanced = "1";
  const wrap = document.createElement("span");
  wrap.className = "kf-select";
  // Carry layout-affecting inline styles (width/flex) onto the wrapper.
  if (sel.style.cssText) wrap.style.cssText = sel.style.cssText;
  if (sel.className) wrap.classList.add(...sel.className.split(/\s+/).filter(Boolean));
  sel.parentNode.insertBefore(wrap, sel);
  wrap.appendChild(sel);
  sel.classList.add("kf-select-native");
  sel.setAttribute("aria-hidden", "true");
  sel.tabIndex = -1;

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "kf-select-btn";
  btn.setAttribute("aria-haspopup", "listbox");
  btn.setAttribute("aria-expanded", "false");
  const label = sel.getAttribute("aria-label") || sel.labels?.[0]?.textContent?.trim();
  if (label) btn.setAttribute("aria-label", label);
  const text = document.createElement("span");
  text.className = "kf-select-text";
  const chev = document.createElement("span");
  chev.className = "kf-select-chev";
  chev.setAttribute("aria-hidden", "true");
  chev.innerHTML = '<svg viewBox="0 0 16 16" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="m3.5 6 4.5 4.5L12.5 6"/></svg>';
  btn.append(text, chev);
  wrap.appendChild(btn);

  const sync = () => {
    const opt = sel.options[sel.selectedIndex];
    text.textContent = opt ? opt.textContent : "";
    btn.disabled = sel.disabled;
    wrap.classList.toggle("is-disabled", sel.disabled);
  };
  sync();
  sel.addEventListener("change", sync);
  // Options/value are often rewritten by view code without a change
  // event; observe and resync so the button never shows stale text.
  new MutationObserver(sync).observe(sel, { childList: true, attributes: true, attributeFilter: ["disabled"] });
  const valueDesc = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value");
  Object.defineProperty(sel, "value", {
    get() { return valueDesc.get.call(this); },
    set(v) { valueDesc.set.call(this, v); sync(); },
    configurable: true,
  });

  const open = () => {
    if (sel.disabled) return;
    if (openPopup?.btn === btn) { closePopup(); return; }
    closePopup();
    const list = document.createElement("div");
    list.className = "kf-select-list";
    list.setAttribute("role", "listbox");
    if (label) list.setAttribute("aria-label", label);
    let activeEl = null;
    [...sel.options].forEach((opt, i) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "kf-select-item";
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", String(i === sel.selectedIndex));
      if (i === sel.selectedIndex) { item.classList.add("is-selected"); activeEl = item; }
      item.disabled = opt.disabled;
      const tick = document.createElement("span");
      tick.className = "kf-select-tick";
      tick.setAttribute("aria-hidden", "true");
      tick.innerHTML = i === sel.selectedIndex
        ? '<svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.5l3.5 3.5L13 4.5"/></svg>'
        : "";
      const t = document.createElement("span");
      t.textContent = opt.textContent;
      item.append(tick, t);
      item.addEventListener("click", () => {
        if (sel.selectedIndex !== i) {
          sel.selectedIndex = i;
          sel.dispatchEvent(new Event("input", { bubbles: true }));
          sel.dispatchEvent(new Event("change", { bubbles: true }));
        }
        sync();
        closePopup();
        btn.focus();
      });
      list.appendChild(item);
    });
    const host = popupHost(btn);
    host.appendChild(list);
    if (host !== document.body) host.addEventListener("close", closePopup, { once: true });
    const r = btn.getBoundingClientRect();
    const maxH = Math.min(264, Math.floor(window.innerHeight * 0.45), window.innerHeight - 24);
    list.style.width = `${Math.min(r.width, window.innerWidth - 16)}px`;
    list.style.maxHeight = `${maxH}px`;
    const lh = Math.min(list.scrollHeight, maxH);
    const below = window.innerHeight - r.bottom;
    placeFixed(list,
      Math.max(8, Math.min(r.left, window.innerWidth - list.offsetWidth - 8)),
      below >= lh + 8 || below >= r.top ? r.bottom + 6 : Math.max(8, r.top - lh - 6));
    btn.setAttribute("aria-expanded", "true");
    openPopup = { wrap, btn, list };
    (activeEl || list.firstElementChild)?.focus();
  };

  btn.addEventListener("click", open);
  btn.addEventListener("keydown", (e) => {
    if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { e.preventDefault(); open(); }
    if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      const idx = e.key === "Home" ? 0 : sel.options.length - 1;
      if (sel.options[idx] && !sel.options[idx].disabled) {
        sel.selectedIndex = idx;
        sel.dispatchEvent(new Event("change", { bubbles: true }));
        sync();
      }
    }
  });
  wrap.addEventListener("keydown", (e) => {
    if (!openPopup || openPopup.wrap !== wrap) return;
    const items = [...openPopup.list.querySelectorAll(".kf-select-item:not(:disabled)")];
    const cur = items.indexOf(document.activeElement);
    if (e.key === "ArrowDown") { e.preventDefault(); items[Math.min(cur + 1, items.length - 1)]?.focus(); }
    if (e.key === "ArrowUp") { e.preventDefault(); items[Math.max(cur - 1, 0)]?.focus(); }
    if (e.key === "Tab") closePopup();
  });
}

// Themed tooltip: replaces native title rendering. The title text is
// moved to data-kf-tip so the browser never draws its own tooltip.
let tipEl = null;
function showTip(target) {
  hideTip();
  tipEl = document.createElement("div");
  tipEl.className = "kf-tooltip";
  tipEl.setAttribute("role", "tooltip");
  tipEl.textContent = target.dataset.kfTip;
  popupHost(target).appendChild(tipEl);
  const r = target.getBoundingClientRect();
  const tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
  placeFixed(tipEl,
    Math.max(8, Math.min(r.left + r.width / 2 - tw / 2, window.innerWidth - tw - 8)),
    r.top - th - 8 >= 8 ? r.top - th - 8 : r.bottom + 8);
  requestAnimationFrame(() => tipEl?.classList.add("is-visible"));
}
function hideTip() { tipEl?.remove(); tipEl = null; }

function enhanceTitle(el) {
  if (!el.title || el.dataset.kfTip) return;
  el.dataset.kfTip = el.title;
  el.removeAttribute("title");
  if (!el.getAttribute("aria-label")) el.setAttribute("aria-label", el.dataset.kfTip);
  el.addEventListener("mouseenter", () => showTip(el));
  el.addEventListener("mouseleave", hideTip);
  el.addEventListener("focus", () => showTip(el));
  el.addEventListener("blur", hideTip);
  el.addEventListener("click", hideTip);
}

// Toast component: one themed card per message, stacked in #toast-slot,
// auto-dismissing. flash() in ui/core.js keeps the no-slot fallback (it
// routes the message into the view) and delegates rendering to here.
export function showToast(msg, isErr = false, slot = null) {
  let host = slot || document.getElementById("toast-slot");
  const dlg = [...document.querySelectorAll("dialog[open]")].at(-1);
  if (dlg) {
    // Toast slot in body paints under a showModal() dialog (top layer).
    host = dlg.querySelector(":scope > .toast-slot");
    if (!host) {
      host = document.createElement("div");
      host.className = "toast-slot";
      dlg.appendChild(host);
    }
  }
  if (!host) return false;
  const el = document.createElement("div");
  el.className = isErr ? "toast err" : "toast";
  el.textContent = msg;
  host.appendChild(el);
  setTimeout(() => { el.remove(); }, 4500);
  return true;
}

function scan(root) {
  if (root.nodeType !== 1 && root !== document) return;
  const scope = root === document ? document : root;
  if (scope.matches?.("select")) enhanceSelect(scope);
  scope.querySelectorAll?.("select").forEach(enhanceSelect);
  if (scope.matches?.("[title]")) enhanceTitle(scope);
  scope.querySelectorAll?.("[title]").forEach(enhanceTitle);
}

export function initComponents() {
  scan(document);
  new MutationObserver((muts) => {
    for (const m of muts) for (const n of m.addedNodes) scan(n);
  }).observe(document.body, { childList: true, subtree: true });
}
