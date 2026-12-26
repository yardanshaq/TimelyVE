// Datacenter -> Timely Cloud: the connection of a public website, its
// customers, and what they may use.
import { $, api, esc, flash, formatBytes, state, uiConfirm, uiConfirmId } from "./core.js?v=20261226b";

const n = (v) => Number(v) || 0;

function limitFields(prefix, limits) {
  const field = (key, label, min) =>
    `<div class="field-group" style="margin:0;"><label>${label}</label><input name="${prefix}${key}" type="number" min="${min}" value="${n(limits?.[key])}" required /></div>`;
  return `<div class="cloud-limits">${field("servers", "Servers", 0)}${field("cores", "Cores", 0)}${field("memory_mb", "Memory (MiB)", 0)}${field("disk_gb", "Disk (GiB)", 0)}</div>`;
}

function readLimits(fd, prefix) {
  return Object.fromEntries(["servers", "cores", "memory_mb", "disk_gb"].map((key) => [key, Math.max(0, Math.round(n(fd.get(prefix + key))))]));
}

function usage(text, used, max) {
  const pct = max > 0 ? Math.min(100, Math.round((used / max) * 100)) : used > 0 ? 100 : 0;
  return `<div class="cloud-use"><span>${esc(text)}</span><div class="gauge-bar"><i style="width:${pct}%;background:var(--${pct >= 100 ? "warn" : "blue"})"></i></div></div>`;
}

const gib = (mb) => formatBytes(n(mb) * 1048576);

function serverRow(c, s) {
  const running = s.status === "running";
  const act = (action, label) => `<button type="button" class="btn-secondary btn-xs" data-cloud-act="${action}" data-cust="${esc(c.id)}" data-server="${esc(s.id)}">${label}</button>`;
  const ready = !["making", "missing"].includes(s.status);
  const power = !ready ? "" : running ? act("restart", "Restart") + act("stop", "Stop") : act("start", "Start");
  const away = s.status === "making" ? "" : s.removable
    ? `<button type="button" class="btn-danger btn-xs" data-cloud-remove="${esc(s.id)}" data-cust="${esc(c.id)}">Remove</button>`
    : `<button type="button" class="btn-secondary btn-xs" data-cloud-take="${esc(s.id)}" data-kind="${esc(s.kind)}">Take back</button>`;
  return `<tr><td><strong>${esc(s.label)}</strong> <span class="muted">${esc(s.kind.toUpperCase())} ${esc(s.id)}</span></td>
    <td><span class="status-tag status-${running ? "running" : "stopped"}">${esc(s.status)}</span></td>
    <td>${s.ip ? `<code>${esc(s.ip)}</code>` : "-"}${s.ssh ? `<div class="muted">${esc(`SSH ${s.ssh.host}:${s.ssh.port}`)}</div>` : ""}</td>
    <td>${n(s.cores)} CPU, ${gib(s.memory_mb)}, ${n(s.disk_gb)} GiB</td>
    <td><div class="action-row">${power}${away}</div></td></tr>`;
}

function customerPanel(c) {
  const u = c.used, m = c.limits;
  return `<section class="panel">
    <div class="panel-head"><h2 data-raw>${esc(c.name || c.id)}</h2><span class="muted" data-raw>${esc(c.id)}</span>
      <span class="status-tag status-${c.suspended ? "stopped" : "running"}">${c.suspended ? "Suspended" : "Active"}</span>
      <div class="action-row">
        <button type="button" class="btn-primary btn-sm" data-cloud-new="${esc(c.id)}" ${c.suspended ? "disabled" : ""}>New server</button>
        <button type="button" class="btn-secondary btn-sm" data-cloud-give="${esc(c.id)}">Hand over a guest</button>
        <button type="button" class="btn-secondary btn-sm" data-cloud-edit="${esc(c.id)}">Edit</button>
        <button type="button" class="btn-danger btn-sm" data-cloud-drop="${esc(c.id)}">Remove</button>
      </div></div>
    <div class="cloud-uses">
      ${usage(`${u.servers} of ${m.servers} servers`, u.servers, m.servers)}
      ${usage(`${u.cores} of ${m.cores} cores`, u.cores, m.cores)}
      ${usage(`${gib(u.memory_mb)} of ${gib(m.memory_mb)} memory`, u.memory_mb, m.memory_mb)}
      ${usage(`${u.disk_gb} of ${m.disk_gb} GiB disk`, u.disk_gb, m.disk_gb)}
    </div>
    <div class="table-wrap"><table data-no-enhance><thead><tr><th>Name</th><th>Status</th><th>Address</th><th>Size</th><th>Action</th></tr></thead>
      <tbody>${c.servers.map((s) => serverRow(c, s)).join("") || `<tr><td colspan="5">No servers yet.</td></tr>`}</tbody></table></div>
  </section>`;
}

export function renderCloudView() {
  const c = state.cloud;
  if (!c) return `<section class="panel"><p class="helper-text">Loading...</p></section>`;
  const pools = (state.pools || []).filter((p) => p.enabled !== false && !["lvmthin", "rbd"].includes(p.kind));
  const status = c.enabled && c.has_key ? ["running", "Switched on"] : ["stopped", c.has_key ? "Switched off" : "No key yet"];
  return `<section class="panel">
      <div class="panel-head"><h2>Connection</h2><span class="status-tag status-${status[0]}">${status[1]}</span></div>
      <p class="helper-text">A public website where people manage their own servers can connect here. It has its own key, which reaches only the servers of its customers: no other guest, and no setting of this host.</p>
      ${state.lastCloudKey ? `<div class="pending-box" style="margin-bottom:12px;">Save this key in the settings of the website now. It is shown only once: <code>${esc(state.lastCloudKey)}</code></div>` : ""}
      <form id="cloud-settings-form">
        <label class="check-row"><input type="checkbox" name="enabled" id="cloud-enabled" ${c.enabled ? "checked" : ""} /> Allow the connection</label>
        <div class="field-row" style="align-items:end;">
          <div class="field-group" style="margin:0;"><label>Storage for new servers</label><select name="storage" id="cloud-storage">${pools.map((p) => `<option value="${esc(p.id)}" ${p.id === c.storage ? "selected" : ""}>${esc(p.id)}</option>`).join("")}</select></div>
          <div class="field-group" style="margin:0;flex:1;"><label>Images on offer</label><input name="images" id="cloud-images" value="${esc(c.images.join(", "))}" placeholder="debian/trixie, ubuntu/noble" /></div>
        </div>
        <h3 class="cloud-sub">How people reach their servers</h3>
        <div class="cloud-reach">
          <div class="field-group" style="margin:0;"><label>Public name or address</label><input name="public_host" id="cloud-public-host" value="${esc(c.public_host)}" placeholder="${esc(c.found_host || "cloud.example.com")}" autocapitalize="none" spellcheck="false" /></div>
          <div class="field-group" style="margin:0;"><label>First port</label><input name="port_from" type="number" min="1024" max="65535" value="${n(c.ports?.from)}" required /></div>
          <div class="field-group" style="margin:0;"><label>Last port</label><input name="port_to" type="number" min="1024" max="65535" value="${n(c.ports?.to)}" required /></div>
        </div>
        <p class="helper-text">Every new server gets a port of this host for SSH, and customers can open more. If the host is behind a router, forward these ports there.</p>
        <h3 class="cloud-sub">Limits for all customers together</h3>
        <p class="helper-text">${esc(`This host has ${n(c.host?.cores)} cores and ${gib(c.host?.memory_mb)} of memory, and ${n(c.host?.disk_gb)} GiB of its disk are free.`)}</p>${limitFields("total_", c.total)}
        <h3 class="cloud-sub">Limits for a new customer</h3>${limitFields("new_", c.limits)}
        <div class="action-row" style="margin-top:14px;">
          <button type="submit" class="btn-primary">Save</button>
          <button type="button" class="btn-secondary" data-cloud-key="1">${c.has_key ? "New key" : "Create key"}</button>
        </div>
      </form>
    </section>
    <div class="cloud-title"><h2>Customers (${c.customers.length})</h2><button type="button" class="btn-primary btn-sm" data-cloud-add="1">Add customer</button></div>
    ${c.customers.map(customerPanel).join("") || `<section class="panel"><p class="helper-text">No customers yet. The website adds them, or add one here to try it out.</p></section>`}`;
}

function openForm(title, html) {
  $("#qfm-title").textContent = title;
  $("#qfm-body").innerHTML = html;
  $("#quick-form-modal").showModal();
  $("#qfm-body").querySelector("input:not([type=hidden]), select")?.focus();
}

const text = (name, label, attrs = "") => `<div class="field-group"><label>${label}</label><input name="${name}" ${attrs} /></div>`;
const save = (label) => `<div class="action-row" style="margin-top:14px;"><button type="submit" class="btn-primary">${label}</button></div>`;
const customer = (id) => state.cloud?.customers.find((c) => c.id === id);
const url = (id, server) => `/cloud/customers/${encodeURIComponent(id)}${server === undefined ? "" : `/servers/${encodeURIComponent(server)}`}`;

/** Runs `work`; says what came of it, in the dialog that is open or on the page. */
async function run(work, done, refreshAll) {
  try {
    await work();
    $("#quick-form-modal")?.close();
    if (done) flash(done);
  } catch (err) {
    flash(err.message, true);
  }
  await refreshAll();
}

export async function handleCloudClick(e, { refreshAll, renderMain }) {
  const on = (name) => e.target.closest?.(`[data-cloud-${name}]`);
  let b;
  if (on("key")) {
    if (state.cloud?.has_key && !(await uiConfirm("New Key", "The key in use stops working. Create a new one?", { danger: true }))) return true;
    await run(async () => { state.lastCloudKey = (await api("/cloud/key", "POST", {})).data.header; }, "", refreshAll);
    renderMain();
  } else if (on("add")) {
    openForm("Add Customer", `<form id="cloud-customer-form">${text("id", "ID", 'required pattern="[a-z0-9]{2,20}" maxlength="20" autocapitalize="none" placeholder="budi"')}<p class="helper-text">Lowercase letters and digits</p>${text("name", "Name", 'maxlength="80" placeholder="Budi Santoso"')}${limitFields("", state.cloud?.limits)}${save("Add")}</form>`);
  } else if ((b = on("edit"))) {
    const c = customer(b.dataset.cloudEdit);
    if (c) openForm(`Edit customer '${c.id}'`, `<form id="cloud-customer-form" data-edit="${esc(c.id)}">${text("name", "Name", `maxlength="80" value="${esc(c.name)}"`)}${limitFields("", c.limits)}<label class="check-row"><input type="checkbox" name="suspended" ${c.suspended ? "checked" : ""} /> Suspend customer</label>${save("Save")}</form>`);
  } else if ((b = on("drop"))) {
    const id = b.dataset.cloudDrop;
    if (await uiConfirm("Remove Customer", `Remove customer '${id}'?`, { danger: true, actionLabel: "Remove" })) await run(() => api(url(id), "DELETE"), "Customer removed.", refreshAll);
  } else if ((b = on("new"))) {
    const c = customer(b.dataset.cloudNew);
    if (!c) return true;
    // What is left, if that is less than usual.
    const left = (key, usual, min) => Math.max(min, Math.min(usual, c.limits[key] - c.used[key]));
    const images = (state.cloud?.images || []).map((i) => `<option value="${esc(i)}">${esc(i)}</option>`).join("");
    openForm(`New server for '${b.dataset.cloudNew}'`, `<form id="cloud-server-form" data-cust="${esc(b.dataset.cloudNew)}">${text("label", "Name", 'required pattern="[a-z0-9]([a-z0-9\\-]*[a-z0-9])?" maxlength="30" autocapitalize="none" placeholder="web"')}
      <div class="field-group"><label>Image</label><select name="image">${images}</select></div>
      <div class="field-row"><div class="field-group"><label>Cores</label><input name="cores" type="number" min="1" value="${left("cores", 1, 1)}" required /></div><div class="field-group"><label>Memory (MiB)</label><input name="memory_mb" type="number" min="128" value="${left("memory_mb", 512, 128)}" required /></div><div class="field-group"><label>Disk (GiB)</label><input name="disk_gb" type="number" min="1" value="${left("disk_gb", 5, 1)}" required /></div></div>
      ${text("password", "Root password", 'type="password" minlength="8" autocomplete="new-password"')}${text("ssh_key", "SSH Public Key (optional)", 'placeholder="ssh-ed25519 AAAA..."')}${save("Create")}</form>`);
  } else if ((b = on("give"))) {
    const taken = new Set((state.cloud?.customers || []).flatMap((c) => c.servers.map((s) => `${s.kind}:${s.id}`)));
    const free = [...(state.vms || []).map((v) => [`vm:${v.id}`, `VM ${v.id} (${v.name})`]), ...(state.containers || []).map((c) => [`ct:${c.name}`, `CT ${c.ctid} (${c.name})`])].filter(([key]) => !taken.has(key));
    openForm("Hand over a guest", free.length
      ? `<form id="cloud-give-form" data-cust="${esc(b.dataset.cloudGive)}"><div class="field-group"><label>Guest</label><select name="guest">${free.map(([key, label]) => `<option value="${esc(key)}">${esc(label)}</option>`).join("")}</select></div>${save("Hand Over")}</form>`
      : `<p class="helper-text">All guests belong to someone already.</p>`);
  } else if ((b = on("take"))) {
    const { cloudTake: id, kind } = b.dataset;
    if (await uiConfirm("Take Back", `Take server '${id}' back from this customer? The server itself stays.`)) await run(() => api("/cloud/guests", "POST", { customer: "", kind, id }), "Server taken back.", refreshAll);
  } else if ((b = on("remove"))) {
    const id = b.dataset.cloudRemove;
    if (await uiConfirmId(`Permanently delete server '${id}' and its disk?`, id, "Remove Server", "Remove")) await run(() => api(url(b.dataset.cust, id), "DELETE"), "Server removed.", refreshAll);
  } else if ((b = on("act"))) {
    b.disabled = true;
    await run(() => api(`${url(b.dataset.cust, b.dataset.server)}/${b.dataset.cloudAct}`, "POST", {}), "", refreshAll);
    b.disabled = false;
  } else return false;
  return true;
}

export async function handleCloudSubmit(e, { refreshAll }) {
  const form = e.target;
  // form.id would be the field that is called "id".
  const formId = form.getAttribute("id") || "";
  if (!formId.startsWith("cloud-")) return false;
  e.preventDefault();
  const fd = new FormData(form);
  const button = form.querySelector("[type=submit]");
  button.disabled = true;
  if (formId === "cloud-settings-form") {
    const body = { enabled: fd.has("enabled"), storage: String(fd.get("storage") || "local"), images: String(fd.get("images") || "").split(","), limits: readLimits(fd, "new_"), total: readLimits(fd, "total_"), public_host: String(fd.get("public_host") || ""), ports: { from: n(fd.get("port_from")), to: n(fd.get("port_to")) } };
    await run(() => api("/cloud", "PUT", body), "Timely Cloud settings saved.", refreshAll);
  } else if (formId === "cloud-customer-form") {
    const id = form.dataset.edit;
    const body = { name: String(fd.get("name") || ""), limits: readLimits(fd, "") };
    await run(() => id ? api(url(id), "PUT", { ...body, suspended: fd.has("suspended") }) : api("/cloud/customers", "POST", { ...body, id: String(fd.get("id")).trim() }), id ? "Customer saved." : "Customer added.", refreshAll);
  } else if (formId === "cloud-server-form") {
    const body = { label: String(fd.get("label")).trim(), image: String(fd.get("image")), cores: n(fd.get("cores")), memory_mb: n(fd.get("memory_mb")), disk_gb: n(fd.get("disk_gb")), password: String(fd.get("password") || ""), ssh_key: String(fd.get("ssh_key") || "").trim() };
    await run(() => api(`${url(form.dataset.cust)}/servers`, "POST", body), "The server is being made. The task log shows when it is ready.", refreshAll);
  } else if (formId === "cloud-give-form") {
    const [kind, ...id] = String(fd.get("guest")).split(":");
    await run(() => api("/cloud/guests", "POST", { customer: form.dataset.cust, kind, id: id.join(":") }), "Server handed over.", refreshAll);
  }
  button.disabled = false;
  return true;
}
