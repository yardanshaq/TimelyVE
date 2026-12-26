// Core state, API client, formatters, dialogs, ACL/FW shared helpers, and preferences
// Toast presentation lives in the component library (ui/components.js).
import { showToast } from "./components.js?v=20261226b";
import { showLanguage } from "./i18n.js?v=20261226b";

let _onAuthErr = () => {};
let _onRenderMain = () => {};
export function setAuthErrCallback(fn) { _onAuthErr = fn; }
export function setRenderMainCallback(fn) { _onRenderMain = fn; }

export const state = {
  authed: false,
  // Proxmox 1:1 3-pane selection: scopeType = 'datacenter' | 'node' | 'vm' | 'ct' | 'storage'
  scopeType: "datacenter",
  scopeId: "datacenter",
  tab: "summary",
  search: "",
  treeView: "server",
  dcCollapsed: false,
  collapsedNodes: {},
  expandedCtxGroups: {},
  dockTab: "tasks",
  dockCollapsed: false,
  openDrawer: "",
  diskSubTab: "physical",
  detailedDisks: [],
  raidArrays: [],
  smb: { installed: false, active: false, shares: [], users: [] },
  activeDiskDevice: "",
  wizStep: 0,
  ctWizStep: 0,
  services: [],
  sysInfo: { dns: "", hosts: "", time: "" },
  syslog: [],
  updates: [],
  upgrading: false,
  upgradeLog: [],
  notes: {},
  ceph: null,
  quorum: null,
  realms: [],
  acme: { domain: "", email: "", enabled: false },
  ctSnapshots: [],
  notifications: { webhook_url: "", notify_on_backup: true, notify_on_ha: true },
  alertStatus: null,
  telemetry: null,
  disks: [],
  vms: [],
  containers: [],
  isos: [],
  backups: [],
  tasks: [],
  cluster: null,
  ha: [],
  firewall: [],
  nat: null,
  history: [],
  ctHistory: {},
  vmHistory: {},
  interfaces: [],
  schedules: [],
  users: [],
  tokens: [],
  pools: [],
  zfsPools: [],
  zfsSnaps: [],
  lvmThin: [],
  acls: [],
  rpools: [],
  fwAliases: [],
  fwGroups: [],
  fwIpsets: [],
  fwOptions: { enabled: true, policy_in: "ACCEPT", policy_out: "ACCEPT", log_level: "nolog" },
  fwLog: [],
  monitorLog: "",
  clusterPeers: [],
  cephPools: [],
  iscsi: [],
  remoteBackup: {},
  secPolicy: { enforce_2fa: false },
  auditLog: [],
  backupFiles: [],
  backupFileArchive: "",
  haGroups: [],
  haAffinity: [],
  haWatchdog: { softdog_enabled: false, device_present: false },
  groups: [],
  mappings: [],
  sdnIpam: [],
  ksm: null,
  netPendingDiff: "",
  selectedHwRow: "",
  permSubTab: "users",
  fwSubTab: "rules",
  lastPower: {},
  activeTaskId: "",
  version: "1.1.0",
  authChecked: false,
  currentUser: "root",
  currentRole: "Administrator",
  hostAudit: true,
  damagedFiles: [],
  loadFailures: [],
  tlsCert: null,
  aptRepos: [],
  guestFwOptions: {},
  poolVolumes: [],
  snippets: [],
  dcSearch: "",
  dcSearchKind: "",
  dcNodesSort: { col: "name", dir: 1 },
  dcSearchSort: { col: "id", dir: 1 },
  editingNet: null,
  editingPool: null,
  historyRange: "hour",
  lxcTemplates: [],
  localTemplates: [],
  tplSearch: "",
  tplSection: "all",
  tplLocalSearch: "",
  selectedTplId: "",
  tplUpdating: false,
  tplModalTarget: null,
  sdn: [],
  replications: [],
  pciDevices: [],
  usbDevices: [],
  peerDetail: null,
  peerDetailStatus: "idle",
  peerDetailError: "",
  clusterTasks: [],
  lastClusterTasksMs: 0,
  haMaintenance: { maintenance_nodes: [] },
  metricConfig: null,
  cephOsds: [],
  lastRecoveryCodes: [],
  taskPollTimer: null,
  activeTaskNode: "",
  taskViewerTab: "output",
  taskLogText: "",
  taskFilterStatus: "all",
  taskFilterQuery: "",
  cpuModels: [],
  aptHistory: [],
  updatesSubTab: "packages",
  uiLang: "en",
  loginOpenId: false,
  tfaPending: null,
  tfaActiveTab: "totp",
  prefConsole: "novnc",
  notesPreview: true,
  lastCreatedToken: "",
  cloud: null,
  lastCloudKey: "",
  lastTotpSecret: "",
  snapshots: [],
  shellTarget: "host",
  shellOutput: "",
  notice: "",
  error: "",
  uploading: false,
  refreshing: false,
  ctResizing: false,
  dcOptions: null,
  roles: [],
  sdnSubTab: "zones",
  cephSubTab: "status",
  pbsSnapshots: null,
  pbsFilterNs: "",
  pbsJobs: [],
  esxiSources: [],
  esxiSelectedSource: "",
  esxiVms: null,
  frrConfig: null,
  cephDiag: null,
  hiddenCols: {},
  colWidths: {},
  tableFilters: {},
  fwVnet: "",
  webauthnCreds: [],
  searchTag: "",
  vmBakStorage: "local",
  ctBakStorage: "local",
  editingCtMpIdx: null,
  editingCtNicIdx: null,
  pruneSim: { keep_last: 5, keep_daily: 0, keep_weekly: 0, keep_monthly: 0 },
};

export function filterTaskList(tasks = []) {
  const st = state.taskFilterStatus || "all";
  const q = String(state.taskFilterQuery || "").trim().toLowerCase();
  return tasks.filter((tk) => {
    const ts = String(tk.status || "").toLowerCase();
    if (st === "ok" && ts !== "ok") return false;
    if (st === "running" && ts !== "running") return false;
    if (st === "error" && (ts === "ok" || ts === "running")) return false;
    if (!q) return true;
    const hay = `${tk.id || ""} ${tk.node || ""} ${tk.user || ""} ${tk.action || tk.kind || ""} ${tk.target || ""} ${tk.output || tk.message || ""}`.toLowerCase();
    return hay.includes(q);
  });
}

export function renderTableFilter(tbodyId, placeholder = "Filter...") {
  return `<input type="search" data-table-filter="${esc(tbodyId)}" placeholder="${esc(placeholder)}" aria-label="${esc(placeholder)}" />`;
}

export function openQuickFormModal(title, html) {
  const modal = $("#quick-form-modal");
  const titleEl = $("#qfm-title");
  const bodyEl = $("#qfm-body");
  if (!modal || !bodyEl) return;
  if (titleEl) titleEl.textContent = title;
  bodyEl.innerHTML = html;
  modal.showModal();
  const first = bodyEl.querySelector("input:not([type=hidden]),select,textarea");
  first?.focus();
}

export function getCpuModelOptions(current = "") {
  const builtin = ["host", "x86-64-v2-AES", "x86-64-v2", "x86-64-v3", "x86-64-v4", "kvm64", "qemu64", "max", "EPYC", "EPYC-Rome", "EPYC-Milan", "Skylake-Client", "Cascadelake-Server", "SapphireRapids"];
  const custom = (state.cpuModels || []).map((m) => m.id).filter(Boolean);
  const merged = [...builtin, ...custom];
  if (current && !merged.includes(current)) merged.unshift(current);
  return merged;
}

export function applyUiLang(lang) {
  state.uiLang = lang === "id" ? "id" : "en";
  document.documentElement.lang = state.uiLang;
  try { localStorage.setItem("timely-lang", state.uiLang); } catch {}
  const loginLang = document.getElementById("login-lang");
  if (loginLang) loginLang.value = state.uiLang;
  const loginSubmit = document.getElementById("login-submit-btn");
  if (loginSubmit && loginSubmit.getAttribute("aria-busy") !== "true") {
    loginSubmit.textContent = state.loginOpenId ? "Login (OpenID redirect)" : "Login";
  }
  showLanguage(state.uiLang);
}

/* "Datacenter - Summary": where it is, small, above what it is. */
export function setMainHeading(text) {
  const el = document.getElementById("main-heading");
  if (el.dataset.text === text) return;
  el.dataset.text = text;
  const at = text.lastIndexOf(" - ");
  el.innerHTML = at < 0
    ? `<span class="heading-title">${esc(text)}</span>`
    : `<span class="heading-scope">${esc(text.slice(0, at))}</span> <span class="heading-title">${esc(text.slice(at + 3))}</span>`;
}

export function applyHiddenCols(table, key) {
  const hidden = state.hiddenCols?.[key] || [];
  const rows = table.querySelectorAll("tr");
  rows.forEach((tr) => {
    const cells = tr.children;
    if (cells.length === 1 && cells[0].colSpan > 1) return;
    for (let i = 0; i < cells.length; i++) {
      cells[i].classList.toggle("col-hidden", hidden.includes(i));
    }
  });
}

/* On phones a table row is a card, and each value needs the name of its column. */
function nameCells(root) {
  root.querySelectorAll(".table-wrap > table:not(.kv-table)").forEach((table) => {
    const names = [...table.querySelectorAll(":scope > thead > tr:first-child > th")].map((th) => (th.textContent || "").replace(/[▲▼]/g, "").trim());
    if (!names.length) return;
    table.classList.add("as-cards");
    table.querySelectorAll(":scope > tbody > tr").forEach((tr) => {
      let col = 0;
      for (const td of tr.cells) {
        if (td.colSpan === 1 && names[col] && !td.dataset.col) td.dataset.col = names[col];
        if (td.colSpan === 1 && col > 0) td.classList.toggle("no-value", !td.querySelector("button, input, select, svg") && /^\s*-?\s*$/.test(td.textContent));
        col += td.colSpan;
      }
    });
  });
}

/* The actions of a page as one menu for small screens. The buttons are told
   apart by their data attributes, so a copy does the same as the original. */
export function compactActions(toolbar) {
  const all = [...toolbar.querySelectorAll(":scope > button, .action-menu-pop > .ctx-menu-item")];
  if (all.length < 2) return "";
  const item = (el) => {
    const copy = el.cloneNode(true);
    const danger = /danger/.test(copy.className);
    copy.className = `ctx-menu-item${danger ? " danger" : ""}${copy.classList.contains("muted") ? " muted" : ""}`;
    return copy.outerHTML;
  };
  const risky = all.filter((el) => /danger/.test(el.className));
  const usual = all.filter((el) => !risky.includes(el) && !el.classList.contains("btn-primary"));
  const parts = [usual, risky].map((list) => list.map(item).join("")).filter(Boolean);
  return `<details class="btn-menu action-menu compact-actions"><summary class="btn-secondary btn-sm">Actions<svg class="chev" viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg></summary>
    <div class="btn-menu-pop action-menu-pop">${parts.join('<div class="ctx-menu-sep"></div>')}</div></details>`;
}

export function enhanceDataTables(root) {
  if (!root) return;
  nameCells(root);
  const skipLabels = new Set(["", "action", "actions", "on", "order", "configure", "aksi"]);
  const tables = root.querySelectorAll(".table-wrap > table:not(.kv-table):not([data-no-enhance])");
  tables.forEach((table, tIdx) => {
    const ths = [...table.querySelectorAll(":scope > thead > tr:first-child > th")];
    const tbody = table.querySelector(":scope > tbody");
    if (ths.length < 2 || !tbody) return;
    const panel = table.closest("section.panel");
    const hSlug = (panel?.querySelector(".panel-head h2")?.textContent || `t${tIdx}`)
      .toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 36);
    const tblKey = table.dataset.tblKey || `${state.scopeType}:${state.tab}:${hSlug}:${tIdx}`;
    table.dataset.tblKey = tblKey;
    if (!tbody.id) tbody.id = `auto-tb-${tblKey.replace(/[^a-z0-9_-]/gi, "_")}`;

    ths.forEach((th, idx) => {
      const label = (th.textContent || "").trim().toLowerCase();
      const hasSort = th.hasAttribute("data-sort-table") || th.hasAttribute("data-sort-tbody");
      if (!hasSort && !skipLabels.has(label) && !th.querySelector("input,button,select")) {
        th.classList.add("sortable-th");
        th.dataset.sortTbody = tbody.id;
        th.dataset.sortColIdx = String(idx);
        if (!th.hasAttribute("tabindex")) th.setAttribute("tabindex", "0");
        if (!th.hasAttribute("aria-sort")) th.setAttribute("aria-sort", "none");
      }
      const savedW = state.colWidths?.[tblKey]?.[idx];
      if (savedW && savedW >= 56) {
        th.style.width = `${savedW}px`;
        th.style.minWidth = `${savedW}px`;
      }
      if (!th.querySelector(".col-resizer")) {
        const handle = document.createElement("span");
        handle.className = "col-resizer";
        handle.setAttribute("aria-hidden", "true");
        handle.addEventListener("pointerdown", (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          const startX = ev.clientX;
          const startW = th.getBoundingClientRect().width;
          let lastW = Math.round(startW);
          const onMove = (mv) => {
            lastW = Math.max(56, Math.round(startW + (mv.clientX - startX)));
            th.style.width = `${lastW}px`;
            th.style.minWidth = `${lastW}px`;
          };
          const onUp = () => {
            window.removeEventListener("pointermove", onMove);
            window.removeEventListener("pointerup", onUp);
            state.colWidths[tblKey] = { ...(state.colWidths[tblKey] || {}), [idx]: lastW };
            saveUiPref("timely-col-widths", state.colWidths);
          };
          window.addEventListener("pointermove", onMove);
          window.addEventListener("pointerup", onUp);
        });
        handle.addEventListener("click", (ev) => ev.stopPropagation());
        th.appendChild(handle);
      }
    });

    if (ths.length >= 4 && panel) {
      let head = panel.querySelector(".panel-head");
      let actions = head?.querySelector(".action-row");
      if (head && !actions) {
        actions = document.createElement("div");
        actions.className = "action-row";
        head.appendChild(actions);
      }
      const existingFilter = panel.querySelector(`[data-table-filter="${tbody.id}"], #dc-search-input, #task-filter-status, #pbs-ns-filter`);
      if (actions && !existingFilter) {
        const inp = document.createElement("input");
        inp.type = "search";
        inp.className = "auto-tbl-filter";
        inp.dataset.tableFilter = tbody.id;
        inp.placeholder = "Filter rows...";
        inp.setAttribute("aria-label", "Filter rows...");
        actions.prepend(inp);
      }
      if (actions && !panel.querySelector(`.col-picker-menu[data-col-for="${tblKey}"]`)) {
        const hidden = state.hiddenCols?.[tblKey] || [];
        const det = document.createElement("details");
        det.className = "btn-menu col-picker-menu";
        det.dataset.colFor = tblKey;
        const sum = document.createElement("summary");
        sum.className = "btn-secondary btn-xs";
        sum.textContent = "Columns";
        const pop = document.createElement("div");
        pop.className = "btn-menu-pop col-picker-list";
        ths.forEach((th, idx) => {
          const title = (th.textContent || "").trim();
          if (!title) return;
          const lbl = document.createElement("label");
          lbl.className = "check-row";
          const cb = document.createElement("input");
          cb.type = "checkbox";
          cb.checked = !hidden.includes(idx);
          cb.addEventListener("change", () => {
            const cur = new Set(state.hiddenCols?.[tblKey] || []);
            if (cb.checked) cur.delete(idx);
            else if (ths.length - cur.size > 1) cur.add(idx);
            else { cb.checked = true; return; }
            state.hiddenCols[tblKey] = [...cur].sort((a, b) => a - b);
            saveUiPref("timely-hidden-cols", state.hiddenCols);
            applyHiddenCols(table, tblKey);
          });
          const sp = document.createElement("span");
          sp.textContent = title;
          lbl.appendChild(cb);
          lbl.appendChild(sp);
          pop.appendChild(lbl);
        });
        det.appendChild(sum);
        det.appendChild(pop);
        actions.appendChild(det);
      }
    }

    const filterInput = panel?.querySelector(`[data-table-filter="${tbody.id}"]`);
    const savedQ = state.tableFilters?.[tbody.id] || "";
    if (filterInput && savedQ) {
      filterInput.value = savedQ;
      const q = savedQ.trim().toLowerCase();
      tbody.querySelectorAll("tr").forEach((tr) => {
        if (tr.children.length === 1 && tr.children[0].colSpan > 1) return;
        tr.hidden = q ? !tr.textContent.toLowerCase().includes(q) : false;
      });
    }
    applyHiddenCols(table, tblKey);
  });
}

export function renderHelpContent(scopeType, tab) {
  const tips = {
    "datacenter:summary": "The whole cluster at a glance: CPU, memory and disk together, and its nodes. Bulk Actions starts, stops, backs up or moves many guests at once.",
    "datacenter:storage": "Storage pools: directories, NFS, SMB, ZFS, LVM-Thin and Ceph. New ZFS pools can set ashift, compression and checksum.",
    "datacenter:backup": "Schedule backups, preview what the retention keeps, prune by hand, or set a remote target (S3, rclone, SSH, PBS).",
    "datacenter:sdn": "Create VNets (vxlan, simple, vlan, qinq), note BGP ASN and EVPN peers, and take the next free IP address with IPAM.",
    "datacenter:notifications": "Set up Webhook, Gotify and SMTP, the text of the messages ({title}, {message}) and which alerts go where. Each target can be tested.",
    "datacenter:permissions": "Users, groups, API tokens, realms (LDAP, AD, OIDC), roles, two-factor login, and access per object.",
    "datacenter:cloud": "Connects a public website where people manage their own servers. Set what it may offer and how much each customer gets.",
    "node:summary": "CPU, memory, disk and power of this node, with live charts.",
    "node:network": "Change interfaces, bridges, bonds and VLANs step by step. Nothing takes effect until you press Apply Configuration.",
    "node:updates": "APT repositories, update history, package changelogs, and system updates.",
    "node:syslog": "The journalctl log of this node. It keeps your place while you read older lines.",
    "storage:backups": "Restore, inspect, protect, verify, encrypt (AES-256) or copy backups to the remote target.",
    "peernode:summary": "Another node of the cluster, managed from here: DNS, time zone, bridges, firewall and guests.",
  };
  const key = `${scopeType}:${tab}`;
  const body = tips[key] || "Pick a part of the panel on the left, or search at the top. These keys work everywhere:";
  return `<p class="helper-text" style="margin:0 0 12px;">${esc(body)}</p>
    <div class="table-wrap" data-say><table><thead><tr><th>Shortcut / Tip</th><th>Function</th></tr></thead><tbody>
      <tr><td><code>/</code></td><td>Focus global VM/CT/node search bar</td></tr>
      <tr><td><code>f</code></td><td>Focus active table filter input</td></tr>
      <tr><td><code>r</code></td><td>Refresh data from host</td></tr>
      <tr><td><code>j / k</code></td><td>Move focused table row down / up</td></tr>
      <tr><td><code>Enter</code></td><td>Open row editor or task log on focused row</td></tr>
      <tr><td><code>?</code></td><td>Open this contextual help dialog</td></tr>
      <tr><td><code>Ctrl + Alt + Del</code></td><td>Send reboot combo to active noVNC console</td></tr>
      <tr><td><code>Esc</code></td><td>Close active modal dialog or menu</td></tr>
      <tr><td>Double-click row</td><td>Quick-edit VM & CT Hardware / Options rows</td></tr>
    </tbody></table></div>`;
}

export function renderTaskFilterBar() {
  const st = state.taskFilterStatus || "all";
  return `<div class="action-row">
    <select id="task-filter-status" aria-label="Filter task status">
      <option value="all" ${st === "all" ? "selected" : ""}>All Status</option>
      <option value="running" ${st === "running" ? "selected" : ""}>Running</option>
      <option value="ok" ${st === "ok" ? "selected" : ""}>OK</option>
      <option value="error" ${st === "error" ? "selected" : ""}>Errors</option>
    </select>
    <input id="task-filter-query" type="search" value="${esc(state.taskFilterQuery || "")}" placeholder="Filter tasks..." aria-label="Filter tasks" />
  </div>`;
}

export const FW_MACROS = [
  ["", "None (Manual)"],
  ["SSH", "SSH (22/tcp)"],
  ["HTTP", "HTTP (80/tcp)"],
  ["HTTPS", "HTTPS (443/tcp)"],
  ["HTTP_HTTPS", "HTTP+HTTPS (80,443)"],
  ["Ping", "Ping (ICMP/v6)"],
  ["DNS", "DNS (53/tcp+udp)"],
  ["TimelyVE", "TimelyVE (8006/tcp)"],
  ["SMB", "SMB (445/tcp)"],
  ["NFS", "NFS (2049/tcp)"],
  ["NTP", "NTP (123/udp)"],
  ["SMTP", "SMTP (25,465,587)"],
];

export function hydrateGuestRrd(targetHist, rows, cores) {
  if (!Array.isArray(rows) || rows.length < 2 || targetHist.cpu.length >= 4) return;
  const cpu = [], mem = [], net = [], io = [];
  const c = Math.max(1, cores || 1);
  for (let i = 1; i < rows.length; i += 1) {
    const p = rows[i - 1], n = rows[i];
    const dt = Math.max(1, (n.ts || 0) - (p.ts || 0));
    const dCpu = n.cpu_usage_usec >= p.cpu_usage_usec ? n.cpu_usage_usec - p.cpu_usage_usec : 0;
    const dNet = n.net_bytes >= p.net_bytes ? n.net_bytes - p.net_bytes : 0;
    const dIo = n.disk_io_bytes >= p.disk_io_bytes ? n.disk_io_bytes - p.disk_io_bytes : 0;
    cpu.push(Math.min(100, Number(((dCpu / (dt * 10000 * c)) * 1).toFixed(1))));
    mem.push(n.mem_total_bytes > 0 ? Math.min(100, Math.round((n.mem_used_bytes / n.mem_total_bytes) * 100)) : 0);
    net.push(Number(((dNet / dt) / 1024).toFixed(1)));
    io.push(Number(((dIo / dt) / 1024).toFixed(1)));
  }
  targetHist.cpu = cpu.slice(-40);
  targetHist.mem = mem.slice(-40);
  targetHist.net = net.slice(-40);
  targetHist.io = io.slice(-40);
  targetHist.cpuPct = targetHist.cpu[targetHist.cpu.length - 1] || 0;
}

export function computePruneSim(sim) {
  const real = (state.backups || []).filter((b) => !b.protected).map((b) => ({ name: b.name, ts: b.modified_at || Math.floor(Date.now() / 1000) }));
  const now = Math.floor(Date.now() / 1000);
  const items = real.length ? real : Array.from({ length: 14 }, (_, i) => ({ name: `sim-backup-day-${i}.tar.zst`, ts: now - i * 86400 }));
  const sorted = [...items].sort((a, b) => b.ts - a.ts);
  const keep = new Set();
  for (const b of sorted.slice(0, Math.max(0, sim.keep_last || 0))) keep.add(b.name);
  const days = new Set(), weeks = new Set(), months = new Set();
  for (const b of sorted) {
    const d = Math.floor(b.ts / 86400);
    if ((sim.keep_daily || 0) > 0 && days.size < sim.keep_daily && !days.has(d)) { days.add(d); keep.add(b.name); }
    const w = Math.floor((d + 3) / 7);
    if ((sim.keep_weekly || 0) > 0 && weeks.size < sim.keep_weekly && !weeks.has(w)) { weeks.add(w); keep.add(b.name); }
    const dt = new Date(b.ts * 1000);
    const ym = `${dt.getUTCFullYear()}-${dt.getUTCMonth()}`;
    if ((sim.keep_monthly || 0) > 0 && months.size < sim.keep_monthly && !months.has(ym)) { months.add(ym); keep.add(b.name); }
  }
  return sorted.map((b) => ({ ...b, action: keep.has(b.name) ? "keep" : "prune" }));
}

export const $ = (sel) => document.querySelector(sel);

export function formatBytes(b = 0) {
  if (!b || b <= 0) return "0 B";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(Math.floor(Math.log(b) / Math.log(1024)), u.length - 1);
  const v = b / Math.pow(1024, i);
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${u[i]}`;
}

export function formatUptime(sec = 0) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatTime(epoch) {
  if (!epoch) return "-";
  return new Date(epoch * 1000).toLocaleTimeString();
}

export function formatDateTime(epoch) {
  if (!epoch) return "-";
  return new Date(epoch * 1000).toLocaleString();
}

export function pct(used = 0, total = 0) {
  return total ? Math.min(100, Math.round((used / total) * 100)) : 0;
}

export function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function openTimelyDialog({ title = "Confirm", message = "", mode = "confirm", defaultValue = "", inputLabel = "", expectedId = "", actionLabel = "", danger = false }) {
  const dlg = $("#timely-dialog");
  if (!dlg) {
    // Nobody can answer, so nothing is confirmed.
    return Promise.resolve(mode === "alert" ? true : mode === "prompt" ? null : false);
  }
  return new Promise((resolve) => {
    const titleEl = $("#timely-dialog-title");
    const msgEl = $("#timely-dialog-msg");
    const inpWrap = $("#timely-dialog-input-wrap");
    const inpLbl = $("#timely-dialog-input-lbl");
    const inp = $("#timely-dialog-input");
    const cancelBtn = $("#timely-dialog-cancel");
    const okBtn = $("#timely-dialog-ok");
    const xBtn = $("#timely-dialog-x");
    const needId = mode === "confirm-id";
    if (titleEl) titleEl.textContent = title;
    if (msgEl) msgEl.textContent = message;
    if (inpWrap) inpWrap.hidden = mode !== "prompt" && !needId;
    if (inpLbl) inpLbl.textContent = needId ? (inputLabel || `Type "${expectedId}" to confirm:`) : (inputLabel || "Value");
    if (inp) {
      inp.value = mode === "prompt" ? String(defaultValue ?? "") : "";
      inp.placeholder = "";
    }
    if (cancelBtn) cancelBtn.hidden = mode === "alert";
    if (okBtn) {
      okBtn.textContent = actionLabel || (mode === "confirm" ? "Confirm" : needId ? "Remove" : "OK");
      okBtn.classList.toggle("btn-danger", needId || danger);
      okBtn.classList.toggle("btn-primary", !needId && !danger);
      okBtn.disabled = needId;
    }
    let settled = false;
    const onInput = () => {
      if (needId && okBtn && inp) okBtn.disabled = inp.value.trim() !== String(expectedId);
    };
    const finish = (val) => {
      if (settled) return;
      settled = true;
      dlg.removeEventListener("close", onClose);
      cancelBtn?.removeEventListener("click", onCancel);
      xBtn?.removeEventListener("click", onCancel);
      inp?.removeEventListener("input", onInput);
      $("#timely-dialog-form")?.removeEventListener("submit", onSubmit);
      if (okBtn) {
        okBtn.disabled = false;
        okBtn.classList.remove("btn-danger");
        okBtn.classList.add("btn-primary");
      }
      if (inp) inp.placeholder = "";
      if (dlg.open) dlg.close();
      resolve(val);
    };
    const onSubmit = (ev) => {
      ev.preventDefault();
      if (needId && inp && inp.value.trim() !== String(expectedId)) return;
      if (mode === "prompt") finish(inp ? inp.value : "");
      else finish(true);
    };
    const onCancel = () => finish(mode === "prompt" ? null : false);
    const onClose = () => finish(mode === "prompt" ? null : false);
    $("#timely-dialog-form")?.addEventListener("submit", onSubmit);
    inp?.addEventListener("input", onInput);
    cancelBtn?.addEventListener("click", onCancel);
    xBtn?.addEventListener("click", onCancel);
    dlg.addEventListener("close", onClose);
    dlg.showModal();
    if (mode === "prompt" || needId) inp?.focus();
    else okBtn?.focus();
  });
}

// Call sites pass (title, message) — keep this order.
export function uiAlert(title, message = "") {
  return openTimelyDialog({ title: String(title ?? "Notice"), message: String(message ?? ""), mode: "alert" });
}
export function uiConfirm(title, message = "", opts = {}) {
  return openTimelyDialog({ title: String(title ?? "Confirm Action"), message: String(message ?? ""), mode: "confirm", danger: !!opts.danger, actionLabel: opts.actionLabel || "" });
}
export function uiConfirmId(message, expectedId, title = "Confirm Destruction", actionLabel = "Remove") {
  return openTimelyDialog({ title, message: String(message ?? ""), mode: "confirm-id", expectedId: String(expectedId ?? ""), actionLabel });
}
// Call sites pass (title, message, defaultValue) — keep this order.
export function uiPrompt(title, message = "", defaultValue = "") {
  return openTimelyDialog({ title: String(title ?? "Input Required"), message: String(message ?? ""), mode: "prompt", defaultValue });
}

export function flash(msg, isErr = false) {
  const slot = $("#toast-slot");
  if (!slot) {
    if (isErr) state.error = msg;
    else state.notice = msg;
    _onRenderMain();
    return;
  }
  showToast(msg, isErr, slot);
}

export function storageQS() {
  if (state.scopeType === "storage" && state.scopeId) return `?storage=${encodeURIComponent(state.scopeId)}`;
  if (state.scopeType === "vm" && state.tab === "backup" && state.vmBakStorage) return `?storage=${encodeURIComponent(state.vmBakStorage)}`;
  if (state.scopeType === "ct" && state.tab === "backup" && state.ctBakStorage) return `?storage=${encodeURIComponent(state.ctBakStorage)}`;
  return "";
}

let authEpoch = 0;

export async function api(path, method = "GET", body = null) {
  const reqEpoch = authEpoch;
  const opts = { method, credentials: "include", headers: {} };
  if (body) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  // Classify by the real operation; peer calls hide it in the proxy body path.
  const effectivePath = path === "/cluster/proxy" && body && typeof body.path === "string"
    ? body.path.replace(/^\/api\/v1/, "")
    : path;
  const effectiveMethod = path === "/cluster/proxy" && body && typeof body.method === "string" ? body.method : method;
  const cleanPath = effectivePath.split("?")[0];
  const longOp = effectiveMethod !== "GET" && /(\/(backup|restore|clone|migrate|upgrade|install|download|resize|move-disk|move-volume|import-disk|snapshot|rollback|template)(\/|$)|acme\/renew|updates\/refresh|ceph\/bootstrap|raid\/create|disks\/(format|wipe|init-gpt)|cluster\/(bulk|join|create))/.test(cleanPath)
    || (effectiveMethod === "POST" && /^\/(containers|vms)$/.test(cleanPath));
  const timeoutMs = longOp ? 600000 : 30000;
  let ctrl = null;
  let timer = null;
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    opts.signal = AbortSignal.timeout(timeoutMs);
  } else if (typeof AbortController !== "undefined") {
    ctrl = new AbortController();
    opts.signal = ctrl.signal;
    timer = setTimeout(() => ctrl.abort(), timeoutMs);
  }
  let res;
  try {
    res = await fetch(`/api/v1${path}`, opts);
  } catch (err) {
    err.path = cleanPath;
    throw err;
  } finally {
    if (timer) clearTimeout(timer);
  }
  const json = await res.json().catch(() => ({}));
  if (res.status === 401) {
    if (path !== "/auth/login" && path !== "/auth/tfa" && path !== "/auth/tfa/webauthn-start") {
      if (reqEpoch === authEpoch) {
        state.authChecked = true;
        state.authed = false;
        state.clusterPeers = [];
        try { sessionStorage.removeItem("timely-cluster-peers"); } catch {}
        _onAuthErr();
      }
      throw new Error("AUTH_REQUIRED");
    }
    throw new Error(json.error || "Invalid credentials");
  }
  if (!res.ok) throw Object.assign(new Error(json.error || `HTTP ${res.status}`), { status: res.status, path: cleanPath });
  return json;
}


export function getAuthEpoch() { return authEpoch; }
export function bumpAuthEpoch() { authEpoch += 1; return authEpoch; }
export const ICONS = {
  datacenter: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  node: '<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/>',
  vm: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/>',
  template: '<rect x="4" y="4" width="14" height="12" rx="1.5"/><path d="M8 20h10a2 2 0 0 0 2-2V8"/>',
  ct: '<path d="M12 3 4 7.5v9L12 21l8-4.5v-9L12 3z"/><path d="M12 12 4 7.5M12 12l8-4.5M12 12v9"/>',
  storage: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.66 3.58 3 8 3s8-1.34 8-3V5"/><path d="M4 12c0 1.66 3.58 3 8 3s8-1.34 8-3"/>',
  summary: '<path d="M4 19h16M7 15V9M12 15V5M17 15v-3"/>',
  cluster: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M12 7.5V12m0 0-5.5 4M12 12l5.5 4"/>',
  ha: '<path d="M12 2 4 6v6c0 5 3.4 9.4 8 10 4.6-.6 8-5 8-10V6l-8-4z"/><path d="m9 12 2 2 4-4"/>',
  backup: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>',
  replication: '<path d="M17 2l4 4-4 4"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><path d="M7 22l-4-4 4-4"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/>',
  sdn: '<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="15" y="3" width="6" height="6" rx="1"/><rect x="9" y="15" width="6" height="6" rx="1"/><path d="M6 9v3h12V9M12 12v3"/>',
  firewall: '<path d="M12 2 4 5v6c0 5.5 3.8 10.2 8 11 4.2-.8 8-5.5 8-11V5l-8-3z"/>',
  natgateway: '<circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M8.5 10.5 15.5 7.5M8.5 13.5l7 3"/>',
  permissions: '<circle cx="9" cy="8" r="3.5"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/><path d="M16 11h5M18.5 8.5v5"/>',
  shell: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 10 3 2-3 2M12 14h5"/>',
  network: '<path d="M5 12h14M12 5v14"/><circle cx="12" cy="12" r="9"/>',
  localnetwork: '<rect x="3" y="3" width="4" height="4" rx=".5"/><rect x="10" y="3" width="4" height="4" rx=".5"/><rect x="17" y="3" width="4" height="4" rx=".5"/><rect x="3" y="10" width="4" height="4" rx=".5"/><rect x="10" y="10" width="4" height="4" rx=".5"/><rect x="17" y="10" width="4" height="4" rx=".5"/><rect x="3" y="17" width="4" height="4" rx=".5"/><rect x="10" y="17" width="4" height="4" rx=".5"/><rect x="17" y="17" width="4" height="4" rx=".5"/>',
  pci: '<rect x="4" y="6" width="16" height="12" rx="1.5"/><path d="M8 6V3M12 6V3M16 6V3M8 21v-3M12 21v-3M16 21v-3"/>',
  disks: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.5"/>',
  hardware: '<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  cloudinit: '<path d="M6.5 19h11a4.5 4.5 0 0 0 .9-8.9A6 6 0 0 0 7 8a4 4 0 0 0-.5 11z"/>',
  snapshots: '<path d="M4 7h4l2-2h4l2 2h4v12H4z"/><circle cx="12" cy="13" r="3"/>',
  isos: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="2.5"/>',
  cttemplates: '<path d="M12 3v12m0 0-4-4m4 4 4-4M4 19h16"/>',
  backups: '<path d="M4 6h16v12H4zM4 10h16"/>',
  services: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  syslog: '<path d="M4 6h16M4 12h16M4 18h10"/>',
  updates: '<path d="M21 12a9 9 0 0 0-9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M3 12a9 9 0 0 0 9 9 9.75 9.75 0 0 0 6.74-2.74L21 16"/><path d="M21 21v-5h-5"/>',
  notifications: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.73 21a2 2 0 0 1-3.46 0"/>',
  cloud: '<path d="M7 18h10a4 4 0 0 0 .6-8A6 6 0 0 0 6 9.2 4.5 4.5 0 0 0 7 18Z"/>',
  metrics: '<path d="M3 3v18h18"/><path d="m7 14 4-4 4 3 5-6"/>',
  console: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 10 3 2-3 2M12 14h5"/>',
  options: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
  ceph: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 3v5M12 16v5M3 12h5M16 12h5"/>',
  acme: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  certificates: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  smb: '<path d="M4 12h16M4 6h16M4 18h10"/><circle cx="18" cy="18" r="2.5"/>',
  resources: '<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
  dns: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  tasks: '<path d="M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01"/>',
  vmdisks: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.5"/>',
  ctvolumes: '<path d="M12 3 4 7.5v9L12 21l8-4.5v-9L12 3z"/><path d="M12 12v9"/>',
  monitor: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 10 3 2-3 2M12 14h5"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  chevRight: '<path d="m9 6 6 6-6 6"/>',
  chevDown: '<path d="m6 9 6 6 6-6"/>',
  power: '<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z"/>',
  mappings: '<rect x="3" y="4" width="7" height="7" rx="1"/><rect x="14" y="13" width="7" height="7" rx="1"/><path d="M10 7.5h4.5a2 2 0 0 1 2 2V13"/>',
  cpumodels: '<rect x="6" y="6" width="12" height="12" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  accesslog: '<path d="M12 2 4 5v6c0 5.5 3.8 10.2 8 11 4.2-.8 8-5.5 8-11V5l-8-3z"/><path d="M9 12h6M9 9h4M9 15h5"/>',
  content: '<path d="M4 6h16M4 12h16M4 18h10"/>',
};

export const TAB_TITLES = {
  summary: "Summary",
  options: "Options",
  search: "Search",
  cluster: "Cluster",
  ha: "HA",
  backup: "Backup",
  backups: "Backups",
  replication: "Replication",
  sdn: "SDN",
  firewall: "Firewall",
  natgateway: "NAT Gateway",
  permissions: "Permissions",
  storage: "Storage",
  acme: "ACME / TLS",
  notifications: "Notifications",
  metrics: "Metric Server",
  cloud: "Timely Cloud",
  shell: "Shell",
  services: "System / Services",
  network: "Network",
  certificates: "Certificates",
  syslog: "System Log",
  updates: "Updates",
  tasks: "Task History",
  ceph: "Ceph",
  pci: "PCIe / GPU",
  disks: "Disks",
  smb: "NAS / SMB Shares",
  console: "Console",
  monitor: "Monitor",
  hardware: "Hardware",
  cloudinit: "Cloud-Init",
  snapshots: "Snapshots",
  resources: "Resources",
  dns: "DNS",
  vmdisks: "VM Disks",
  ctvolumes: "CT Volumes",
  isos: "ISO Images",
  cttemplates: "CT Templates",
  snippets: "Snippets",
  mappings: "Resource Mappings",
  cpumodels: "CPU Models",
  accesslog: "Access Log",
  content: "Content",
};

export function formatTabTitle(tab) {
  return TAB_TITLES[tab] || (tab ? tab[0].toUpperCase() + tab.slice(1) : "");
}

export function renderFwRuleForm(scope, ipPlaceholder, submitCls = "btn-secondary") {
  const macroOpts = FW_MACROS.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join("");
  return `<form id="fw-form" class="field-row" style="margin-bottom:12px;align-items:end;">
    <input type="hidden" name="scope" value="${esc(scope)}" />
    <div class="field-group" style="margin:0;"><label for="fw-dir-${esc(scope)}">Dir</label><select id="fw-dir-${esc(scope)}" name="direction"><option value="IN">IN</option><option value="OUT">OUT</option></select></div>
    <div class="field-group" style="margin:0;"><label for="fw-act-${esc(scope)}">Action</label><select id="fw-act-${esc(scope)}" name="action"><option value="ACCEPT">ACCEPT</option><option value="DROP">DROP</option><option value="REJECT">REJECT</option></select></div>
    <div class="field-group" style="margin:0;"><label for="fw-mac-${esc(scope)}">Macro</label><select id="fw-mac-${esc(scope)}" name="macro_name">${macroOpts}</select></div>
    <div class="field-group" style="margin:0;"><label for="fw-sg-${esc(scope)}">Sec Group</label><select id="fw-sg-${esc(scope)}" name="security_group"><option value="">Manual</option>${(state.fwGroups || []).map((g) => `<option value="${esc(g.name)}">${esc(g.name)}</option>`).join("")}</select></div>
    <div class="field-group" style="margin:0;"><label for="fw-sip-${esc(scope)}">Source IP (opt.)</label><input id="fw-sip-${esc(scope)}" name="src_ip" placeholder="any" /></div>
    <div class="field-group" style="margin:0;"><label for="fw-sp-${esc(scope)}">Source Port</label><input id="fw-sp-${esc(scope)}" name="src_port" placeholder="any" /></div>
    <div class="field-group" style="margin:0;"><label for="fw-tip-${esc(scope)}">Dest IP / Alias / +IPSet</label><input id="fw-tip-${esc(scope)}" name="target_ip" placeholder="${esc(ipPlaceholder)}" /></div>
    <div class="field-group" style="margin:0;"><label for="fw-pr-${esc(scope)}">Proto</label><select id="fw-pr-${esc(scope)}" name="protocol"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option><option value="icmpv6">ICMPv6</option></select></div>
    <div class="field-group" style="margin:0;"><label for="fw-dp-${esc(scope)}">Port</label><input id="fw-dp-${esc(scope)}" name="port" placeholder="80,443" /></div>
    <div class="field-group" style="margin:0;"><label for="fw-lg-${esc(scope)}">Log</label><select id="fw-lg-${esc(scope)}" name="log_level"><option value="nolog">nolog</option><option value="info">info</option><option value="warning">warning</option></select></div>
    <div class="field-group" style="margin:0;"><label for="fw-cm-${esc(scope)}">Comment</label><input id="fw-cm-${esc(scope)}" name="comment" placeholder="Note" /></div>
    <button type="submit" class="${submitCls}">Add Rule</button>
  </form>`;
}

export function renderFwRuleRows(rules, emptyMsg) {
  if (!rules.length) return `<tr><td colspan="12">${esc(emptyMsg)}</td></tr>`;
  return rules.map((r) => {
    const srcCell = `${r.src_ip || "any"}${r.src_port && r.src_port !== "any" ? `:${r.src_port}` : ""}`;
    const dstCell = r.target_ip || r.iface || "any";
    const protoCell = r.security_group
      ? `<span class="tag-pill">${esc(r.security_group)}</span>`
      : (r.macro_name ? `<span class="tag-pill t1">${esc(r.macro_name)}</span>` : esc(r.protocol));
    return `<tr data-fw-row-edit="${r.id}"><td><input type="checkbox" data-fw-toggle="${r.id}" ${r.enabled !== false ? "checked" : ""} aria-label="Toggle rule ${r.id}" /></td><td><button type="button" class="btn-secondary btn-xs" data-fw-move="${r.id}|up" title="Move Up">&uarr;</button> <button type="button" class="btn-secondary btn-xs" data-fw-move="${r.id}|down" title="Move Down">&darr;</button></td><td>${r.id}</td><td>${esc(r.direction)}</td><td><strong>${esc(r.action)}</strong></td><td><code>${esc(srcCell)}</code></td><td><code>${esc(dstCell)}</code></td><td>${protoCell}</td><td>${r.macro_name ? "macro" : esc(r.port)}</td><td><code>${esc(r.log_level || "nolog")}</code></td><td>${esc(r.comment || "-")}</td><td><button type="button" class="btn-secondary btn-xs" data-fw-edit="${r.id}">Edit</button> <button type="button" class="btn-danger btn-xs" data-fw-del="${r.id}">Delete</button></td></tr>`;
  }).join("");
}

export function renderObjectAclSection(path, title) {
  const pathAcls = (state.acls || []).filter((a) => a.path === path);
  return `<section class="panel"><div class="panel-head"><h2>${esc(title)} (<code>${esc(path)}</code>)</h2></div>
    <form id="acl-form" class="field-row" style="margin-bottom:12px;align-items:end;">
      <input type="hidden" name="path" value="${esc(path)}" />
      <div class="field-group" style="margin:0;"><label for="obj-acl-user">User or @Group</label><input id="obj-acl-user" name="user" required placeholder="ops or @devops" /></div>
      <div class="field-group" style="margin:0;"><label for="obj-acl-role">Role</label><select id="obj-acl-role" name="role"><option value="PVEVMUser">PVEVMUser</option><option value="PVEAdmin">PVEAdmin</option><option value="PVEAuditor">PVEAuditor</option><option value="Administrator">Administrator</option></select></div>
      <label class="check-row" style="margin-bottom:8px;"><input type="checkbox" name="propagate" value="1" checked /> Propagate</label>
      <button type="submit" class="btn-primary">Add Permission</button>
    </form>
    <div class="table-wrap"><table><thead><tr><th>Path</th><th>User / Group</th><th>Role</th><th>Propagate</th><th>Action</th></tr></thead>
    <tbody>${pathAcls.map((a) => `<tr><td><code>${esc(a.path)}</code></td><td><strong>${esc(a.user)}</strong></td><td><code>${esc(a.role)}</code></td><td>${a.propagate !== false ? "Yes" : "No"}</td><td><button type="button" class="btn-danger btn-xs" data-acl-del="${a.id}">Remove</button></td></tr>`).join("") || `<tr><td colspan="5">No ACL entries on <code>${esc(path)}</code> (global or /pool rules may apply).</td></tr>`}</tbody></table></div></section>`;
}

export function peerFallbackRow(cols, emptyHtml) {
  if (state.peerDetailStatus === "loading" || state.peerDetail === null) {
    if (state.peerDetailStatus === "error") {
      return `<tr><td colspan="${cols}"><span class="error-inline" style="display:inline-flex;align-items:center;gap:8px;margin:0;">Failed to load peer data: ${esc(state.peerDetailError || "Peer unreachable")} <button type="button" class="btn-secondary btn-xs" data-peer-retry="1">Retry</button></span></td></tr>`;
    }
    return `<tr><td colspan="${cols}" class="muted">Loading peer data...</td></tr>`;
  }
  return `<tr><td colspan="${cols}">${emptyHtml}</td></tr>`;
}

export function ico(name, cls = "") {
  const path = ICONS[name] || ICONS.summary;
  return `<svg class="ico ${cls}" viewBox="0 0 24 24" aria-hidden="true">${path}</svg>`;
}

export function renderMarkdown(raw = "") {
  const txt = String(raw || "").trim();
  if (!txt) {
    return `<span class="helper-text" style="margin:0;">No notes yet. Click <strong>Edit</strong> to add Markdown notes.</span>`;
  }
  let h = esc(txt);
  h = h.replace(/```([\s\S]*?)```/g, (_, code) => `<pre><code>${code.trim()}</code></pre>`);
  h = h.replace(/^### (.+)$/gm, "<h3>$1</h3>");
  h = h.replace(/^## (.+)$/gm, "<h2>$1</h2>");
  h = h.replace(/^# (.+)$/gm, "<h1>$1</h1>");
  h = h.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  h = h.replace(/`([^`\n]+)`/g, "<code>$1</code>");
  h = h.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  h = h.replace(/(?:^|\n)((?:- .+(?:\n|$))+)/g, (_, block) => `<ul>${block.trim().split("\n").map((l) => `<li>${l.replace(/^- /, "")}</li>`).join("")}</ul>`);
  return h.replace(/\n/g, "<br/>");
}

export function getNotesKey() {
  return `timely-notes:${state.scopeType}:${state.scopeId}`;
}


// Guest access rows for Summary: IPv6 public, IPv4 private, host public IPv4
// (+ forwarded SSH port), CGNAT-labelled when IPv4 inbound is impossible.
export function renderGuestAccessRows(ipv4Raw, ipv6Raw) {
  const t = state.telemetry || {};
  const clean = (v) => String(v || "").split(",")[0].trim().replace(/\/\d+$/, "");
  const v4 = clean(ipv4Raw) === "-" ? "" : clean(ipv4Raw);
  const v6 = clean(ipv6Raw) === "-" ? "" : clean(ipv6Raw);
  const v6pub = v6 && !v6.startsWith("fe80") ? v6 : "";
  const copyBtn = (txt) => `<button type="button" class="btn-secondary btn-xs" data-copy-text="${esc(txt)}">Copy</button>`;
  const rows = [];
  if (v6pub) rows.push(`<tr><td>IPv6 (public)</td><td><code>${esc(v6pub)}</code></td></tr>`);
  if (v4) rows.push(`<tr><td>IPv4 (private)</td><td><code>${esc(v4)}</code></td></tr>`);
  const fwd = (t.port_forwards || []).map((f) => { const [dport, dest] = String(f).split(">"); const [ip, port] = String(dest || "").split(":"); return { dport, ip, port }; })
    .filter((f) => v4 && f.ip === v4 && f.port === "22");
  if (t.ipv4_cgnat) {
    rows.push(`<tr><td>Host IPv4</td><td><code>${esc(t.public_ipv4 || t.wan_ipv4 || "-")}</code> <span class="badge warn">shared / CGNAT</span><div class="helper-text" style="margin:2px 0 0;">IPv4 inbound is not possible on this node; informational only. Use IPv6.</div></td></tr>`);
  } else if (t.public_ipv4 || t.wan_ipv4) {
    const pub = t.public_ipv4 || t.wan_ipv4;
    rows.push(`<tr><td>Host IPv4 (public)</td><td><code>${esc(pub)}</code>${fwd.length ? ` · SSH port <code>${esc(fwd[0].dport)}</code> forwarded` : ""}</td></tr>`);
  }
  const sshCmds = [];
  if (v6pub) sshCmds.push(`ssh root@${v6pub}`);
  if (!t.ipv4_cgnat && fwd.length && (t.public_ipv4 || t.wan_ipv4)) sshCmds.push(`ssh -p ${fwd[0].dport} root@${t.public_ipv4 || t.wan_ipv4}`);
  for (const cmd of sshCmds) rows.push(`<tr><td>SSH</td><td><code>${esc(cmd)}</code> ${copyBtn(cmd)}</td></tr>`);
  return rows.join("");
}

// NAT rules grouped per guest: one card per CT/VM, full port list on expand.
export function natConnLine(pub, r) {
  return r.guest_port === 22 && r.proto === "tcp" ? `ssh -p ${r.public_port} root@${pub}` : `${pub}:${r.public_port}`;
}
export function groupNatRules(nat) {
  const guests = nat?.guests || [];
  const groups = new Map();
  for (const r of nat?.rules || []) {
    const g = guests.find((x) => x.ipv4 && x.ipv4 === r.guest_ip) || guests.find((x) => x.name && x.name === r.guest_name);
    const key = g ? `${g.kind}:${g.name}` : `ip:${r.guest_ip}`;
    if (!groups.has(key)) groups.set(key, {
      key, kind: g?.kind || "", id: g?.id ?? null,
      name: g?.name || r.guest_name || r.guest_ip, ip: r.guest_ip, rules: [],
    });
    groups.get(key).rules.push(r);
  }
  for (const grp of groups.values()) grp.rules.sort((a, b) => a.guest_port - b.guest_port);
  return [...groups.values()].sort((a, b) => String(a.name).localeCompare(String(b.name)));
}
function natStatusTag(r) {
  const cls = r.status === "active" || r.status === "external" ? "running" : "stopped";
  return `<span class="status-tag status-${cls}">${esc(r.status || "inactive")}</span>`;
}
export function pairNatRules(rules) {
  const out = []; const seen = new Map();
  for (const r of rules) {
    const k = `${r.public_port}|${r.guest_port}|${r.guest_ip}|${r.source}`;
    const prev = seen.get(k);
    if (prev && prev.proto !== r.proto && (prev.proto === "tcp" || prev.proto === "udp")) {
      prev.proto = "all"; prev.ids = [...(prev.ids || [prev.id]), r.id];
      prev.enabled = prev.enabled && r.enabled;
    } else { const c = { ...r, ids: [r.id] }; seen.set(k, c); out.push(c); }
  }
  return out;
}
export function renderNatRuleRows(pub, rules) {
  return pairNatRules(rules).map((r) => `<tr>
    <td><code>${esc(pub)}:${r.public_port}</code></td>
    <td><code>${r.guest_port}</code>${r.label ? `<br/><span class="helper-text">${esc(r.label)}</span>` : ""}</td>
    <td>${esc(String(r.proto).toUpperCase())}</td>
    <td>${natStatusTag(r)}${r.orphan ? ` <span class="badge warn">orphan</span>` : ""}</td>
    <td><code>${esc(natConnLine(pub, r))}</code> <button type="button" class="btn-secondary btn-xs" data-copy-text="${esc(natConnLine(pub, r))}">Copy</button></td>
    <td>${r.source === "external"
      ? `<span class="helper-text">existing host rule, read-only</span>`
      : `<div class="action-row">
           <button type="button" class="btn-secondary btn-xs" data-nat-toggle="${esc(r.ids.join(","))}|${r.enabled ? "0" : "1"}">${r.enabled ? "Disable" : "Enable"}</button>
           <button type="button" class="btn-danger btn-xs" data-nat-del="${esc(r.ids.join(","))}">Remove</button>
         </div>`}</td>
  </tr>`).join("");
}
// Clean forwardable text for one guest: header, SSH line, full port list.
export function natCopyAllText(pub, grp) {
  const title = grp.kind ? `${grp.kind.toUpperCase()}${grp.id != null ? ` ${grp.id}` : ""} ${grp.name} (${grp.ip})` : `${grp.name} (${grp.ip})`;
  const lines = [title];
  const ssh = grp.rules.find((r) => r.guest_port === 22 && r.proto === "tcp");
  if (ssh) lines.push(`SSH: ${natConnLine(pub, ssh)}`);
  lines.push("Ports:");
  for (const r of pairNatRules(grp.rules)) {
    lines.push(`${r.public_port} -> ${r.guest_port}/${r.proto} (${natConnLine(pub, r)})`);
  }
  return lines.join("\n");
}
export function natGroupActions(grp) {
  const managed = grp.rules.filter((r) => r.source !== "external").length;
  const external = grp.rules.length - managed;
  const scopeBtn = grp.kind
    ? `<button type="button" class="btn-secondary btn-xs" data-scope="${esc(grp.kind)}" data-id="${esc(grp.kind === "vm" ? grp.id : grp.name)}">Open ${esc(grp.kind.toUpperCase())}</button>`
    : "";
  return `<div class="action-row" style="margin-bottom:8px;">${scopeBtn}
    <button type="button" class="btn-secondary btn-xs" data-nat-copy-all="${esc(grp.key)}">Copy all</button>
    <button type="button" class="btn-danger btn-xs" data-nat-del-all="${esc(grp.ip)}|${esc(grp.name)}|${managed}|${external}">Delete all</button>
  </div>`;
}
export function renderNatGuestGroups(nat) {
  const pub = nat?.public_ipv4 || nat?.wan_ipv4 || "-";
  const groups = groupNatRules(nat);
  if (!groups.length) return `<p class="helper-text">No port forwarding rules yet. Add one below.</p>`;
  return `<div class="nat-groups">${groups.map((grp) => {
    const ssh = grp.rules.find((r) => r.guest_port === 22 && r.proto === "tcp");
    return `<details class="nat-group">
      <summary class="nat-group-head">
        <span class="nat-group-name">${grp.kind ? `<span class="badge">${esc(grp.kind.toUpperCase())}${grp.id != null ? ` ${grp.id}` : ""}</span>` : ""}<strong>${esc(grp.name)}</strong><code>${esc(grp.ip)}</code></span>
        <span class="nat-group-meta">${ssh ? `<code>${esc(natConnLine(pub, ssh))}</code>` : ""}${grp.rules.some((r) => r.orphan) ? `<span class="badge warn">orphan</span>` : ""}<span class="badge">${grp.rules.length} port${grp.rules.length === 1 ? "" : "s"}</span><span class="nat-group-chev" aria-hidden="true">▾</span></span>
      </summary>
      <div class="nat-group-body">
        ${natGroupActions(grp)}
        <div class="table-wrap"><table data-no-enhance><thead><tr><th>Public</th><th>Guest Port</th><th>Proto</th><th>Status</th><th>Connect</th><th>Actions</th></tr></thead>
        <tbody>${renderNatRuleRows(pub, grp.rules)}</tbody></table></div>
      </div>
    </details>`;
  }).join("")}</div>`;
}
// Full NAT port list inside a guest's own Summary page.
export function renderGuestNatSection(kind, name, ipv4Raw) {
  const nat = state.nat;
  const clean = String(ipv4Raw || "").split(",")[0].trim().replace(/\/\d+$/, "");
  let body;
  if (!nat) body = `<p class="helper-text">Loading port forwarding...</p>`;
  else if (nat.error) body = `<p class="helper-text">Administrator role required to view NAT port forwarding.</p>`;
  else {
    const pub = nat.public_ipv4 || nat.wan_ipv4 || "-";
    const mine = (nat.rules || []).filter((r) => (clean && r.guest_ip === clean) || r.guest_name === name)
      .sort((a, b) => a.guest_port - b.guest_port);
    const grp = { key: `${kind}:${name}`, kind, id: null, name, ip: clean, rules: mine };
    body = mine.length
      ? `${natGroupActions(grp)}${nat.ipv4_cgnat ? `<div class="pending-box" style="margin-bottom:12px;"><strong>IPv4 inbound is impossible on this host</strong> (CGNAT/shared). These forwards only work on a VPS with a public IPv4; use public IPv6 here.</div>` : ""}
        <div class="table-wrap"><table data-no-enhance><thead><tr><th>Public</th><th>Guest Port</th><th>Proto</th><th>Status</th><th>Connect</th><th>Actions</th></tr></thead>
        <tbody>${renderNatRuleRows(pub, mine)}</tbody></table></div>`
      : `<p class="helper-text">No NAT port forwards for this ${kind.toUpperCase()} yet. Add them in Node → NAT Gateway.</p>`;
  }
  return `<section class="panel"><div class="panel-head"><h2>Port Forwarding (NAT)</h2></div>${body}</section>`;
}

export function renderNotesPanel() {
  const key = getNotesKey();
  const saved = state.notes[key] ?? localStorage.getItem(key) ?? "";
  return `<section class="panel">
    <div class="panel-head"><h2>Notes</h2>
      <div class="action-row">
        <button type="button" class="btn-secondary btn-xs" id="toggle-notes-preview-btn">${state.notesPreview ? "Edit" : "Preview"}</button>
        ${!state.notesPreview ? `<button type="button" class="btn-primary btn-xs" id="save-notes-btn">Save Notes</button>` : ""}
      </div>
    </div>
    ${state.notesPreview ? `<div class="notes-md">${renderMarkdown(saved)}</div>` : `<textarea id="scope-notes" class="notes-area" placeholder="Add Markdown notes (# Title, **bold**, \`cmd\`, - list, https://...)...">${esc(saved)}</textarea>`}
  </section>`;
}

export function getTagColorMap() {
  const raw = state.notes["timely-tag-colors"] ?? localStorage.getItem("timely-tag-colors") ?? "";
  const map = {};
  for (const part of String(raw).split(",")) {
    const [k, c] = part.split(":");
    const key = (k || "").trim().toLowerCase();
    const col = (c || "").trim();
    if (key && /^#[0-9a-fA-F]{3,8}$/.test(col)) map[key] = col;
  }
  return map;
}

export function renderTagPills(tags = []) {
  const cmap = getTagColorMap();
  return (tags || []).map((tg, i) => {
    const custom = cmap[String(tg).toLowerCase()];
    const style = custom ? ` style="background:${custom}22;color:${custom};border-color:${custom}66;"` : "";
    return `<span class="tag-pill t${i % 4}"${style}>${esc(tg)}</span>`;
  }).join("");
}

export function renderStorageBar(pool, fallbackPct = 0) {
  const uPct = pool?.total_bytes > 0
    ? Math.min(100, Math.round((pool.used_bytes / pool.total_bytes) * 100))
    : Math.min(100, Math.max(0, Math.round(fallbackPct || 0)));
  const cls = uPct >= 90 ? " crit" : (uPct >= 80 ? " warn" : "");
  return `<span class="tree-usage" title="${uPct}% used"><span class="tree-usage-fill${cls}" style="height:${uPct}%"></span></span>`;
}

export function sortRows(list, sortState, getters) {
  const get = getters[sortState?.col] || Object.values(getters)[0];
  const dir = sortState?.dir === -1 ? -1 : 1;
  return [...list].sort((a, b) => {
    const va = get(a);
    const vb = get(b);
    if (typeof va === "number" && typeof vb === "number") return (va - vb) * dir;
    return String(va ?? "").localeCompare(String(vb ?? ""), undefined, { numeric: true }) * dir;
  });
}

export function sortArrow(sortState, col) {
  return sortState?.col === col ? (sortState.dir === -1 ? " ▼" : " ▲") : "";
}

export function saveUiPref(key, val) {
  try { localStorage.setItem(key, JSON.stringify(val)); } catch {}
}

export function b64uToBytes(b64u) {
  const pad = "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(String(b64u).replace(/-/g, "+").replace(/_/g, "/") + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

export function bytesToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function loadUiPrefs() {
  try {
    const dock = localStorage.getItem("timely-dock-collapsed");
    if (dock !== null) {
      state.dockCollapsed = JSON.parse(dock) === true;
      $("#app-shell")?.classList.toggle("dock-collapsed", state.dockCollapsed);
    }
    const tv = localStorage.getItem("timely-tree-view");
    if (tv && ["server", "storage", "tag", "folder", "pool"].includes(tv)) {
      state.treeView = tv;
      if ($("#tree-view-select")) $("#tree-view-select").value = tv;
    }
    const tc = JSON.parse(localStorage.getItem("timely-tree-collapsed") || "null");
    if (tc && typeof tc === "object" && !Array.isArray(tc)) state.collapsedNodes = tc;
    const cc = JSON.parse(localStorage.getItem("timely-ctx-expanded") || "null");
    if (cc && typeof cc === "object" && !Array.isArray(cc)) state.expandedCtxGroups = cc;
    const lang = localStorage.getItem("timely-lang");
    if (lang === "id" || lang === "en") applyUiLang(lang);
    const pcon = localStorage.getItem("timely-pref-console");
    if (pcon === "novnc" || pcon === "xtermjs") state.prefConsole = pcon;
    const hc = JSON.parse(localStorage.getItem("timely-hidden-cols") || "null");
    if (hc && typeof hc === "object" && !Array.isArray(hc)) state.hiddenCols = hc;
    const cw = JSON.parse(localStorage.getItem("timely-col-widths") || "null");
    if (cw && typeof cw === "object" && !Array.isArray(cw)) state.colWidths = cw;
  } catch {}
}

export function syncVmNetModeFields(form) {
  const sel = form?.querySelector('[name="net_mode"]');
  if (!sel) return;
  const mode = sel.value || "bridge";
  ["bridge", "vlan", "net0_rate_mbps"].forEach((n) => {
    const el = form.querySelector(`[name="${n}"]`);
    if (el) el.disabled = mode !== "bridge";
  });
  ["nic_model", "mac_addr"].forEach((n) => {
    const el = form.querySelector(`[name="${n}"]`);
    if (el) el.disabled = mode === "none";
  });
}

export function syncCtNetModeFields(form) {
  const sel = form?.querySelector('[name="net_mode"]');
  if (!sel) return;
  const mode = sel.value || "bridge";
  ["bridge", "vlan"].forEach((n) => {
    const el = form.querySelector(`[name="${n}"]`);
    if (el) el.disabled = mode !== "bridge";
  });
  ["mac_addr", "rate_mbps", "ipv6_cidr", "ipv6_gateway"].forEach((n) => {
    const el = form.querySelector(`[name="${n}"]`);
    if (el) el.disabled = mode === "none";
  });
  const modeRadios = form.querySelectorAll('input[name="ct_ip4_mode"]');
  modeRadios.forEach((r) => { r.disabled = mode === "none"; });
  const ipIn = form.querySelector('[name="ip_cidr"]');
  const gwIn = form.querySelector('[name="gateway"]');
  if (mode === "none") {
    if (ipIn) ipIn.disabled = true;
    if (gwIn) gwIn.disabled = true;
    if (form.getAttribute("id") === "create-ct-form" && $("#ct-ip4-row")) $("#ct-ip4-row").style.opacity = "0.55";
  } else if (form.getAttribute("id") === "create-ct-form") {
    const isStatic = form.querySelector('input[name="ct_ip4_mode"]:checked')?.value === "static";
    if ($("#ct-ip4-row")) $("#ct-ip4-row").style.opacity = isStatic ? "1" : "0.55";
    if (ipIn) ipIn.disabled = !isStatic;
    if (gwIn) gwIn.disabled = !isStatic;
  } else {
    if (ipIn) ipIn.disabled = false;
    if (gwIn) gwIn.disabled = false;
  }
}

