const state = {
  token: localStorage.getItem("netscanner_token") || "",
  devices: [],
  filter: { q: "", status: "all", type: "all" },
  seenAlertIds: new Set(JSON.parse(localStorage.getItem("netscanner_seen_alerts") || "[]")),
  view: "dashboard",
  settingsTab: "network",
  settings: null,
  selectedDeviceId: null,
  busy: false,
};

const $ = (id) => document.getElementById(id);

function toast(msg, kind = "info") {
  const host = $("toastHost");
  if (!host) return;
  const el = document.createElement("div");
  el.className = `toast ${kind === "error" ? "error" : ""}`;
  el.textContent = msg;
  host.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateY(8px)";
    el.style.transition = "opacity .25s, transform .25s";
    setTimeout(() => el.remove(), 260);
  }, 3200);
}

function setStatus(msg) {
  if (msg) toast(msg);
}

function setBusy(on, label) {
  state.busy = !!on;
  ["runDiscovery", "runEnrich", "runExposure", "runIds", "captureBaseline", "saveSettings", "saveToken"].forEach((id) => {
    const btn = $(id);
    if (btn) btn.disabled = !!on;
  });
  if (on && label) toast(label);
}

async function api(path, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (state.token) headers["X-API-Token"] = state.token;
  const res = await fetch(`/api/v1${path}`, { ...options, headers });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || res.statusText);
  }
  if (res.status === 204) return null;
  return res.json();
}

function sevClass(sev) {
  return `sev ${sev || "info"}`;
}

function fmtTime(v) {
  if (!v) return "—";
  try {
    return new Date(v).toLocaleString();
  } catch {
    return String(v);
  }
}

function typeCode(t) {
  const map = {
    router: "RT",
    laptop: "LP",
    phone: "PH",
    printer: "PR",
    media: "AV",
    nas: "NS",
    iot: "IO",
    server: "SV",
    computer: "PC",
    "apple-device": "AP",
    unknown: "??",
  };
  return map[t] || "DV";
}

function deviceLabel(d) {
  return d.display_name || d.hostname || d.ip || "—";
}

function persistSeenAlerts() {
  localStorage.setItem("netscanner_seen_alerts", JSON.stringify([...state.seenAlertIds].slice(-200)));
}

function animateValue(el, next) {
  if (!el) return;
  const prev = el.textContent;
  el.textContent = next;
  if (prev !== String(next) && prev !== "—") {
    el.animate(
      [{ transform: "translateY(4px)", opacity: 0.4 }, { transform: "none", opacity: 1 }],
      { duration: 280, easing: "cubic-bezier(.22,1,.36,1)" }
    );
  }
}

function riskMeter(score) {
  const n = Math.max(0, Math.min(100, Number(score) || 0));
  return `<span class="risk-bar"><span class="risk-track"><span class="risk-fill" style="width:${n}%"></span></span>${n}</span>`;
}

function renderPulse(o) {
  const strip = $("pulseStrip");
  const level = o.pulse_level || "healthy";
  if (strip) {
    strip.dataset.level = level;
    strip.classList.remove("pulse-enter");
    void strip.offsetWidth;
    strip.classList.add("pulse-enter");
  }
  if ($("pulseLabel")) $("pulseLabel").textContent = o.pulse_label || "—";
  if ($("pulseSummary")) $("pulseSummary").textContent = o.pulse_summary || "";

  const meta = $("pulseMeta");
  if (meta) {
    const chips = [
      { k: "Online", v: `${o.online_count ?? 0}/${o.device_count ?? 0}` },
      { k: "Unknown", v: o.unknown_count ?? 0, tone: o.unknown_count ? "warn" : "" },
      { k: "Findings", v: o.open_findings ?? 0, tone: o.open_findings ? "warn" : "" },
      {
        k: "WAN",
        v: o.wan_up == null ? "—" : o.wan_up ? (o.wan_latency_ms != null ? `${Math.round(o.wan_latency_ms)}ms` : "up") : "down",
        tone: o.wan_up === false ? "danger" : o.wan_up ? "ok" : "",
      },
      {
        k: "Wi‑Fi",
        v: o.wifi_ssid || "—",
        tone: o.wifi_ssid ? "ok" : "",
      },
    ];
    meta.innerHTML = chips
      .map(
        (c) =>
          `<span class="pulse-chip ${c.tone || ""}"><span class="pulse-chip-k">${escapeHtml(c.k)}</span><span class="pulse-chip-v">${escapeHtml(String(c.v))}</span></span>`
      )
      .join("");
  }
}

function renderInsightAttention(o) {
  const root = $("insightAttention");
  if (!root) return;
  const items = o.attention_items || [];
  root.innerHTML =
    items
      .map(
        (it, idx) => `<button type="button" class="insight-item" data-insight-action="${escapeHtml(it.action || "all")}" style="--i:${idx}">
        <span class="${sevClass(it.severity === "info" ? "info" : it.severity)}">${escapeHtml(it.severity || "info")}</span>
        <span class="insight-item-body">
          <strong>${escapeHtml(it.title || "")}</strong>
          <span class="muted">${escapeHtml(it.detail || "")}</span>
        </span>
      </button>`
      )
      .join("") || `<p class="muted">No attention items</p>`;
  root.querySelectorAll("[data-insight-action]").forEach((btn) => {
    btn.onclick = () => handleInsightAction(btn.getAttribute("data-insight-action"));
  });
}

function renderInsightSnapshot(o) {
  const root = $("insightSnapshot");
  if (!root) return;
  const intervalSec = Number(o.discovery_interval_sec || 0);
  const intervalLabel = intervalSec
    ? intervalSec >= 60
      ? `${Math.round(intervalSec / 60)} min`
      : `${intervalSec}s`
    : "—";
  const rows = [
    ["SSID", o.wifi_ssid || "—"],
    ["Security", o.wifi_security || "—"],
    ["Band / ch", [o.wifi_band ? `${o.wifi_band} GHz` : null, o.wifi_channel != null ? `ch ${o.wifi_channel}` : null].filter(Boolean).join(" · ") || "—"],
    ["Subnet", o.subnet || "—"],
    ["Local IP", o.local_ip || "—"],
    ["Last scan", o.last_scan_at ? fmtTime(o.last_scan_at) : "—"],
    ["Cadence", intervalLabel],
    ["Firewall", o.firewall_provider || "—"],
    [
      "WAN / DNS",
      [
        o.wan_up == null ? null : o.wan_up ? "WAN up" : "WAN down",
        o.dns_ok == null ? null : o.dns_ok ? "DNS ok" : "DNS fail",
        o.wan_latency_ms != null ? `${Math.round(o.wan_latency_ms)} ms` : null,
      ]
        .filter(Boolean)
        .join(" · ") || "—",
    ],
    ["Wireless / wired", `${o.wireless_count ?? 0} / ${o.wired_count ?? 0}`],
  ];
  root.innerHTML = rows
    .map(
      ([k, v], idx) =>
        `<div class="snapshot-row" style="--i:${idx}"><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(String(v))}</dd></div>`
    )
    .join("");
}

async function refreshInsightActivity() {
  const root = $("insightActivity");
  if (!root) return;
  try {
    const items = await api("/timeline?days=1&limit=8");
    root.innerHTML =
      items
        .map(
          (i, idx) => `<div class="insight-item static" style="--i:${idx}">
          <span class="${sevClass(i.severity || "info")}">${escapeHtml(i.kind || "event")}</span>
          <span class="insight-item-body">
            <strong>${escapeHtml(i.title || "")}</strong>
            <span class="muted">${escapeHtml(i.detail || "")} · ${fmtTime(i.created_at)}</span>
          </span>
        </div>`
        )
        .join("") || `<p class="muted">No activity in the last 24 hours</p>`;
  } catch {
    root.innerHTML = `<p class="muted">Activity unavailable</p>`;
  }
}

function handleInsightAction(action) {
  if (action === "consent") {
    $("consentBanner")?.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  if (action === "health") {
    setView("health");
    return;
  }
  if (action === "findings" || action === "ids") {
    document.getElementById("findings")?.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  if (action === "exposures") {
    document.getElementById("exposuresTable")?.scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  if (["unknown", "anomaly", "online", "all"].includes(action)) {
    document.querySelectorAll(".stat").forEach((s) => s.classList.remove("active"));
    const stat = document.querySelector(`.stat[data-filter="${action === "all" ? "all" : action}"]`);
    if (stat) stat.classList.add("active");
    state.filter.status = action === "all" ? "all" : action;
    if ($("filterStatus") && ["online", "offline", "unknown", "trusted", "all", "anomaly"].includes(state.filter.status)) {
      $("filterStatus").value = state.filter.status === "anomaly" ? "anomaly" : state.filter.status;
    }
    renderDevices();
    document.getElementById("devicesTable")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

async function refreshOverview() {
  const o = await api("/overview");
  state.lastOverview = o;
  animateValue($("statDevices"), o.device_count);
  animateValue($("statOnline"), o.online_count);
  animateValue($("statUnknown"), o.unknown_count);
  animateValue($("statFindings"), o.open_findings);
  animateValue($("statExposures"), o.high_risk_exposures);
  if ($("statAnomaly")) animateValue($("statAnomaly"), o.high_anomaly_count || 0);
  if ($("statIds")) animateValue($("statIds"), o.ids_open_findings || 0);

  renderPulse(o);
  renderInsightAttention(o);
  renderInsightSnapshot(o);

  const chip = $("liveChip");
  const live = o.scan_mode !== "demo" && o.scanning_enabled;
  chip.classList.toggle("live", live && o.scan_mode === "live");
  chip.classList.toggle("demo", o.scan_mode === "demo");
  $("liveLabel").textContent = !o.scanning_enabled
    ? "Consent needed"
    : o.scan_mode === "demo"
      ? "Demo mode"
      : "Live";

  const intervalSec = Number(o.discovery_interval_sec || 0);
  const intervalLabel = intervalSec
    ? `every ${intervalSec >= 60 ? `${Math.round(intervalSec / 60)}m` : `${intervalSec}s`}`
    : null;
  const probesTotal = Number(o.probes_total || 7);
  const probesOn = Number(o.probes_enabled ?? probesTotal);
  const probesLabel =
    probesOn < probesTotal ? `probes ${probesOn}/${probesTotal}` : null;
  const parts = [
    o.scan_mode === "demo" ? "DEMO" : "LIVE",
    o.local_ip ? `IP ${o.local_ip}` : null,
    o.subnet || null,
    o.wifi_ssid ? `SSID ${o.wifi_ssid}` : null,
    intervalLabel,
    probesLabel,
    o.last_scan_at ? `last ${fmtTime(o.last_scan_at)}` : null,
  ].filter(Boolean);
  $("networkMeta").textContent = parts.join(" · ");

  if (!o.scanning_enabled) {
    $("consentBanner").classList.remove("hidden");
    if (o.subnet) $("subnetInput").value = o.subnet;
  } else {
    $("consentBanner").classList.add("hidden");
  }
}

function openDrawer() {
  const drawer = $("detailDrawer");
  drawer.classList.remove("hidden");
  drawer.setAttribute("aria-hidden", "false");
  document.body.style.overflow = "hidden";
}

function closeDrawer() {
  const drawer = $("detailDrawer");
  drawer.classList.add("hidden");
  drawer.setAttribute("aria-hidden", "true");
  document.body.style.overflow = "";
  state.selectedDeviceId = null;
  document.querySelectorAll("#devicesTable tbody tr.selected").forEach((tr) => tr.classList.remove("selected"));
}

async function showDetail(id) {
  state.selectedDeviceId = id;
  document.querySelectorAll("#devicesTable tbody tr").forEach((tr) => {
    tr.classList.toggle("selected", Number(tr.dataset.id) === id);
  });
  const d = await api(`/devices/${id}/detail`);
  openDrawer();
  $("detailTitle").textContent = deviceLabel(d);
  const notes = (d.enrichment_json && d.enrichment_json.notes) || {};
  const ports = (d.exposures || [])
    .filter((e) => e.open)
    .map((e) => `${e.port}/${e.protocol} (${e.service_name || "unknown"})`)
    .join(", ") || "None inventoried yet";
  const presence = d.presence || [];
  const strip = presence.length
    ? `<div class="presence-strip" title="Hourly presence (online=green)">${presence
        .map((p) => `<span class="presence-cell ${p.online ? "on" : "off"}" title="${escapeHtml(p.bucket_hour)}"></span>`)
        .join("")}</div>`
    : `<p class="muted">No presence samples yet — run discover a few times.</p>`;
  $("detailBody").innerHTML = `
    <div class="rename-row">
      <input id="displayNameInput" type="text" placeholder="Custom display name" value="${escapeHtml(d.display_name || "")}" />
      <input id="ownerInput" type="text" placeholder="Owner" value="${escapeHtml(d.owner || "")}" />
      <button type="button" class="secondary" id="saveDisplayName">Save</button>
    </div>
    <h3>Presence (7 days)</h3>
    ${strip}
    <div class="detail-grid">
      <div><label>Type</label><div><span class="type-badge">${typeCode(d.device_type)}</span>${escapeHtml(d.device_type || "unknown")}</div></div>
      <div><label>Status</label><div><span class="pill ${d.online ? "online" : "offline"}">${d.online ? "online" : "offline"}</span></div></div>
      <div><label>Hostname</label><div>${escapeHtml(d.hostname || "—")}</div></div>
      <div><label>Owner</label><div>${escapeHtml(d.owner || "—")}</div></div>
      <div><label>IP</label><div><code>${escapeHtml(d.ip)}</code></div></div>
      <div><label>MAC</label><div><code>${escapeHtml(d.mac)}</code></div></div>
      <div><label>Stable ID</label><div><code>${escapeHtml(d.stable_id || "—")}</code></div></div>
      <div><label>Identity</label><div>${Number(d.identity_confidence || 1).toFixed(2)}</div></div>
      <div><label>Vendor</label><div>${escapeHtml(d.vendor || "—")}</div></div>
      <div><label>Brand</label><div>${escapeHtml(d.brand || "—")}</div></div>
      <div><label>Model</label><div>${escapeHtml(d.model || "—")}</div></div>
      <div><label>OS</label><div>${escapeHtml(d.os_guess || "—")}</div></div>
      <div><label>SSID / link</label><div>${escapeHtml(d.wifi_ssid || notes.ssid || "—")} / ${escapeHtml(d.link_type || notes.link || "—")}</div></div>
      <div><label>AP / signal</label><div>${escapeHtml(d.wifi_ap || notes.ap || "—")} · ${escapeHtml(String(d.wifi_signal ?? notes.signal ?? "—"))}</div></div>
      <div><label>Band / channel</label><div>${escapeHtml(d.wifi_band || notes.band || "—")} · ${escapeHtml(String(d.wifi_channel ?? notes.channel ?? "—"))}</div></div>
      <div><label>Protocols</label><div>${escapeHtml(d.protocols || "—")}</div></div>
      <div><label>First seen</label><div>${fmtTime(d.first_seen)}</div></div>
      <div><label>Last seen</label><div>${fmtTime(d.last_seen)}</div></div>
      <div><label>Risk</label><div>${riskMeter(d.risk_score)}</div></div>
      <div><label>Anomaly</label><div>${riskMeter(d.anomaly_score)}</div></div>
      <div><label>Port baseline</label><div>${
        d.baseline_ports_json
          ? `<code>${escapeHtml(d.baseline_ports_json)}</code>`
          : d.is_trusted
            ? "not captured yet"
            : "—"
      }</div></div>
      <div><label>Alerts</label><div>${d.alert_muted ? "muted" : "on"}</div></div>
    </div>
    <div class="detail-actions">
      <button type="button" data-disp="trust">Trust</button>
      <button type="button" class="secondary" data-disp="guest">Guest</button>
      <button type="button" class="danger" data-disp="block">Block</button>
      <button type="button" class="secondary" data-tool="ping">Ping</button>
      <button type="button" class="secondary" data-tool="traceroute">Traceroute</button>
      <button type="button" class="secondary" data-tool="wol">Wake-on-LAN</button>
      <button type="button" class="danger" data-fw="quarantine_mac">Quarantine</button>
      <button type="button" class="secondary" data-fw="unquarantine_mac">Unquarantine</button>
      <button type="button" class="danger" data-fw="pause_mac">Pause</button>
      <button type="button" class="secondary" data-fw="unpause_mac">Unpause</button>
      <button type="button" class="secondary" id="toggleMute">${d.alert_muted ? "Unmute alerts" : "Mute alerts"}</button>
    </div>
    ${(d.mac_history || []).length
      ? `<h3>MAC history</h3><ul>${(d.mac_history || [])
          .map((h) => `<li><code>${escapeHtml(h.mac)}</code> · ${escapeHtml(h.last_seen || "")}</li>`)
          .join("")}</ul>`
      : ""}
    <h3>Signal history (48h)</h3>
    <div id="signalHistory" class="muted">Loading…</div>
    <pre class="notes" id="toolOutput" hidden></pre>
    <h3>Open ports</h3>
    <p>${escapeHtml(ports)}</p>
    <h3>Fingerprint notes</h3>
    <pre class="notes">${escapeHtml(JSON.stringify(notes, null, 2) || "{}")}</pre>
    <h3>Recent events</h3>
    <div class="list">
      ${(d.recent_events || [])
        .map(
          (e) =>
            `<div class="card"><strong>${escapeHtml(e.event_type)}</strong><p>${escapeHtml(e.message)}</p><p>${fmtTime(e.created_at)}</p></div>`
        )
        .join("") || "<p class='muted'>No events</p>"}
    </div>
  `;
  const signalEl = $("signalHistory");
  if (signalEl) {
    api(`/devices/${id}/signal?hours=48`)
      .then((pts) => {
        if (!pts.length) {
          signalEl.textContent = "No signal samples yet (needs router wireless inventory).";
          return;
        }
        signalEl.innerHTML = `<div class="presence-strip" title="Signal samples">${pts
          .map((p) => {
            const s = p.signal;
            const cls = s == null ? "off" : s > -60 || s > 60 ? "on" : "off";
            return `<span class="presence-cell ${cls}" title="${escapeHtml(
              `${p.sampled_at} · ${s ?? "—"} · ${p.ssid || ""} · ${p.ap || ""}`
            )}"></span>`;
          })
          .join("")}</div>
          <p class="muted">${pts.length} sample(s); latest ${escapeHtml(String(pts[pts.length - 1].signal ?? "—"))}</p>`;
      })
      .catch(() => {
        signalEl.textContent = "Signal history unavailable.";
      });
  }
  $("saveDisplayName").onclick = async () => {
    const display_name = $("displayNameInput").value.trim() || null;
    const owner = $("ownerInput").value.trim() || null;
    await api(`/devices/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ display_name, owner, is_known: true }),
    });
    toast(display_name ? `Saved “${display_name}”` : "Saved device labels");
    await reload();
    showDetail(id);
  };
  $("detailBody").querySelectorAll("[data-tool]").forEach((btn) => {
    btn.onclick = async () => {
      const tool = btn.getAttribute("data-tool");
      btn.disabled = true;
      try {
        const r = await api(`/devices/${id}/tools/${tool}`, { method: "POST", body: "{}" });
        const out = $("toolOutput");
        out.hidden = false;
        out.textContent = `${r.summary}\n\n${r.output || ""}`;
        toast(r.summary);
      } catch (e) {
        toast(String(e.message || e), "error");
      } finally {
        btn.disabled = false;
      }
    };
  });
  $("detailBody").querySelectorAll("[data-fw]").forEach((btn) => {
    btn.onclick = async () => {
      const action = btn.getAttribute("data-fw");
      if (!confirm(`Apply firewall action ${action} for ${d.mac}?`)) return;
      try {
        await api("/firewall/actions", {
          method: "POST",
          body: JSON.stringify({
            action,
            device_id: d.id,
            target: d.mac,
            reason: "User-approved defensive action from NetScanner",
            confirm: true,
          }),
        });
        toast(`${action} applied for ${d.mac}`);
      } catch (e) {
        toast(String(e.message || e), "error");
      }
    };
  });
  $("detailBody").querySelectorAll("[data-disp]").forEach((btn) => {
    btn.onclick = async () => {
      const action = btn.getAttribute("data-disp");
      const needConfirm = action === "block" || action === "guest";
      if (needConfirm && !confirm(`${action} ${deviceLabel(d)}?`)) return;
      try {
        const r = await api(`/devices/${id}/disposition`, {
          method: "POST",
          body: JSON.stringify({ action, confirm: action !== "trust", reason: "Dashboard disposition" }),
        });
        toast(r.message || action);
        await reload();
        showDetail(id);
      } catch (e) {
        toast(String(e.message || e), "error");
      }
    };
  });
  const muteBtn = $("toggleMute");
  if (muteBtn) {
    muteBtn.onclick = async () => {
      await api(`/devices/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ alert_muted: !d.alert_muted }),
      });
      toast(d.alert_muted ? "Alerts unmuted" : "Alerts muted");
      showDetail(id);
    };
  }
}

function filteredDevices() {
  const q = (state.filter.q || "").trim().toLowerCase();
  const status = state.filter.status;
  const type = state.filter.type;
  return state.devices.filter((d) => {
    if (status === "online" && !d.online) return false;
    if (status === "offline" && d.online) return false;
    if (status === "unknown" && d.is_known) return false;
    if (status === "trusted" && !d.is_trusted) return false;
    if (status === "anomaly" && !(Number(d.anomaly_score) >= 40)) return false;
    if (type !== "all" && (d.device_type || "unknown") !== type) return false;
    if (!q) return true;
    const blob = [
      d.display_name,
      d.hostname,
      d.ip,
      d.mac,
      d.vendor,
      d.brand,
      d.model,
      d.device_type,
      d.os_guess,
      d.notes,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    return blob.includes(q);
  });
}

function refreshTypeFilterOptions() {
  const select = $("filterType");
  const current = state.filter.type;
  const types = [...new Set(state.devices.map((d) => d.device_type || "unknown"))].sort();
  select.innerHTML =
    `<option value="all">All types</option>` +
    types.map((t) => `<option value="${escapeHtml(t)}">${escapeHtml(t)}</option>`).join("");
  select.value = types.includes(current) || current === "all" ? current : "all";
  state.filter.type = select.value;
}

function renderDevices() {
  const rows = filteredDevices();
  $("deviceCountLabel").textContent = `${rows.length} shown · ${state.devices.length} total`;
  const tbody = $("devicesTable").querySelector("tbody");
  tbody.innerHTML = "";
  for (const d of rows) {
    const tr = document.createElement("tr");
    tr.dataset.id = String(d.id);
    if (state.selectedDeviceId === d.id) tr.classList.add("selected");
    const vendorBrand =
      [d.brand, d.vendor]
        .filter(Boolean)
        .filter((v, i, a) => a.indexOf(v) === i)
        .join(" · ") || "—";
    tr.innerHTML = `
      <td>
        <div class="host-cell">
          <button type="button" class="linkish">${escapeHtml(deviceLabel(d))}</button>
          <div class="host-meta">
            <span class="pill ${d.online ? "online" : "offline"}">${d.online ? "online" : "offline"}</span>
            ${d.display_name && d.hostname ? `<span class="muted">${escapeHtml(d.hostname)}</span>` : ""}
          </div>
        </div>
      </td>
      <td><span class="type-badge">${typeCode(d.device_type)}</span>${escapeHtml(d.device_type || "unknown")}</td>
      <td>${linkBadge(d)}</td>
      <td><code>${escapeHtml(d.ip)}</code></td>
      <td><code>${escapeHtml(d.mac)}</code></td>
      <td>${escapeHtml(vendorBrand)}</td>
      <td>${escapeHtml(d.os_guess || "—")}</td>
      <td>${fmtTime(d.last_seen)}</td>
      <td>${riskMeter(d.risk_score)}</td>
      <td>${riskMeter(d.anomaly_score)}</td>
      <td>${d.is_trusted ? '<span class="pill">trusted</span> ' : ""}${
        d.is_known ? '<span class="pill">known</span>' : '<span class="pill">unknown</span>'
      }</td>
      <td></td>
    `;

    const open = () => showDetail(d.id).catch((e) => toast(String(e.message || e), "error"));
    tr.querySelector("button.linkish").onclick = (ev) => {
      ev.stopPropagation();
      open();
    };
    tr.onclick = (ev) => {
      if (ev.target.closest("button")) return;
      open();
    };

    const actions = document.createElement("td");
    const detailsBtn = document.createElement("button");
    detailsBtn.className = "secondary";
    detailsBtn.textContent = "Open";
    detailsBtn.onclick = (ev) => {
      ev.stopPropagation();
      open();
    };

    const trustBtn = document.createElement("button");
    trustBtn.className = "ghost";
    trustBtn.textContent = d.is_trusted ? "Untrust" : "Trust";
    trustBtn.onclick = async (ev) => {
      ev.stopPropagation();
      await api(`/devices/${d.id}`, {
        method: "PATCH",
        body: JSON.stringify({ is_trusted: !d.is_trusted, is_known: true }),
      });
      toast(d.is_trusted ? "Untrusted" : "Trusted");
      await reload();
    };

    const blockBtn = document.createElement("button");
    blockBtn.className = "danger";
    blockBtn.textContent = "Block";
    blockBtn.onclick = async (ev) => {
      ev.stopPropagation();
      if (!confirm(`Propose & apply firewall block for ${d.ip}?`)) return;
      await api("/firewall/actions", {
        method: "POST",
        body: JSON.stringify({
          action: "block_ip",
          device_id: d.id,
          target: d.ip,
          reason: "User-approved quarantine from NetScanner dashboard",
          confirm: true,
        }),
      });
      toast(`Blocked ${d.ip}`);
      await reload();
    };
    actions.append(detailsBtn, trustBtn, blockBtn);
    tr.lastElementChild.replaceWith(actions);
    tbody.appendChild(tr);
  }
}

async function refreshDevices() {
  state.devices = await api("/devices");
  refreshTypeFilterOptions();
  renderDevices();
}

function linkBadge(d) {
  const link = d.link_type || "";
  if (link === "wireless") {
    const bits = [d.wifi_ssid, d.wifi_band ? `${d.wifi_band}G` : null, d.wifi_signal != null ? `${d.wifi_signal}` : null]
      .filter(Boolean)
      .join(" · ");
    return `<span class="pill">${escapeHtml(bits || "wireless")}</span>`;
  }
  if (link === "wired") return `<span class="pill">wired</span>`;
  return `<span class="muted">—</span>`;
}

async function refreshWifi() {
  const [status, checklist, aps] = await Promise.all([
    api("/wifi/status").catch(() => null),
    api("/wifi/checklist"),
    api("/wifi/access-points").catch(() => []),
  ]);
  const statusEl = $("wifiStatus");
  if (statusEl) {
    if (status && (status.ssid || status.source !== "none")) {
      const bits = [
        status.ssid ? `SSID ${status.ssid}` : null,
        status.security ? status.security.toUpperCase() : null,
        status.band ? `${status.band} GHz` : null,
        status.channel != null ? `ch ${status.channel}` : null,
        status.bssid ? `BSSID ${status.bssid}` : null,
        status.source ? `via ${status.source}` : null,
      ].filter(Boolean);
      statusEl.className = "card";
      statusEl.innerHTML = `<strong>Live Wi‑Fi</strong><p>${escapeHtml(bits.join(" · ") || status.detail || "—")}</p>`;
    } else {
      statusEl.className = "card muted";
      statusEl.textContent = (status && status.detail) || "No live Wi‑Fi association (env / router fallback).";
    }
  }
  const apRoot = $("wifiAps");
  if (apRoot) {
    apRoot.innerHTML = "";
    if ((aps || []).length) {
      const head = document.createElement("div");
      head.className = "card";
      head.innerHTML = `<h3>Access points (${aps.length})</h3>`;
      apRoot.appendChild(head);
      for (const ap of aps.slice(0, 12)) {
        const div = document.createElement("div");
        div.className = "card";
        div.innerHTML = `
          <h3>${escapeHtml(ap.name || ap.mac || ap.ap_id)} <span class="pill">${escapeHtml(ap.state || "?")}</span></h3>
          <p>${escapeHtml([ap.model, ap.ip, ap.mac, ap.clients != null ? `${ap.clients} clients` : null].filter(Boolean).join(" · "))}</p>
        `;
        apRoot.appendChild(div);
      }
    }
  }
  const root = $("wifiChecks");
  if (!root) return;
  root.innerHTML = "";
  for (const c of checklist.checks || []) {
    const div = document.createElement("div");
    div.className = "card";
    div.innerHTML = `
      <h3><span class="${sevClass(c.status === "fail" ? "high" : c.status === "warn" ? "medium" : "info")}">${escapeHtml(c.status)}</span> ${escapeHtml(c.title)}</h3>
      <p>${escapeHtml(c.detail)}</p>
      <p><em>${escapeHtml(c.action)}</em></p>
    `;
    root.appendChild(div);
  }
}

async function refreshFindings() {
  const findings = await api("/findings");
  const root = $("findings");
  root.innerHTML = "";
  for (const f of findings.slice(0, 30)) {
    const div = document.createElement("div");
    div.className = "card";
    div.innerHTML = `
      <h3><span class="${sevClass(f.severity)}">${escapeHtml(f.severity)}</span> ${escapeHtml(f.title)}</h3>
      <p>${escapeHtml(f.detail)}</p>
      <p><em>${escapeHtml(f.recommended_action || "")}</em> · ${escapeHtml(f.status)}</p>
    `;
    if (f.status === "open") {
      const btn = document.createElement("button");
      btn.className = "secondary";
      btn.textContent = "Acknowledge";
      btn.style.marginTop = ".55rem";
      btn.onclick = async () => {
        await api(`/findings/${f.id}`, { method: "PATCH", body: JSON.stringify({ status: "acked" }) });
        toast("Finding acknowledged");
        await reload();
      };
      div.appendChild(btn);
    }
    root.appendChild(div);
  }
  if (!findings.length) root.innerHTML = `<p class="muted">No findings</p>`;
}

async function refreshExposures() {
  const exposures = await api("/exposures");
  const byId = Object.fromEntries(state.devices.map((d) => [d.id, d]));
  const tbody = $("exposuresTable").querySelector("tbody");
  tbody.innerHTML = "";
  for (const e of exposures) {
    const d = byId[e.device_id];
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${escapeHtml((d && deviceLabel(d)) || `#${e.device_id}`)}</td>
      <td>${e.port}/${e.protocol}</td>
      <td>${escapeHtml(e.service_name || "—")}</td>
      <td><span class="${sevClass(e.severity)}">${escapeHtml(e.severity)}</span></td>
      <td>${escapeHtml(e.hardening_hint || "")}</td>
    `;
    tbody.appendChild(tr);
  }
}

async function refreshEvents() {
  const events = await api("/events?limit=40");
  const root = $("events");
  root.innerHTML = "";
  for (const e of events) {
    const div = document.createElement("div");
    div.className = "card";
    div.innerHTML = `
      <h3><span class="${sevClass(e.severity)}">${escapeHtml(e.event_type)}</span></h3>
      <p>${escapeHtml(e.message)}</p>
      <p>${fmtTime(e.created_at)}</p>
    `;
    root.appendChild(div);
  }
  if (!events.length) root.innerHTML = `<p class="muted">No recent events</p>`;

  const alertWorthy = events.filter((e) =>
    ["device_joined", "device_offline", "device_online"].includes(e.event_type)
  );
  const fresh = alertWorthy.find((e) => !state.seenAlertIds.has(e.id));
  if (fresh) {
    $("alertText").textContent = fresh.message;
    $("alertBanner").classList.remove("hidden");
    if (Notification.permission === "granted") {
      try {
        new Notification("NetScanner", { body: fresh.message });
      } catch {
        /* ignore */
      }
    }
  }
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function setSettingsTab(tab) {
  const next = tab || "network";
  state.settingsTab = next;
  document.querySelectorAll(".settings-tab").forEach((btn) => {
    const active = btn.dataset.settingsTab === next;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll("[data-settings-pane]").forEach((pane) => {
    pane.classList.toggle("hidden", pane.dataset.settingsPane !== next);
  });
  const saveBtn = $("saveSettings");
  if (saveBtn) saveBtn.classList.toggle("hidden", next === "users");
  const msg = $("settingsMsg");
  if (msg) msg.classList.toggle("hidden", next === "users");
}

function setView(view) {
  state.view = view;
  document.querySelectorAll("nav.tabs .tab").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === view);
  });
  $("view-dashboard").classList.toggle("hidden", view !== "dashboard");
  $("view-scans").classList.toggle("hidden", view !== "scans");
  $("view-settings").classList.toggle("hidden", view !== "settings");
  const health = $("view-health");
  const timeline = $("view-timeline");
  if (health) health.classList.toggle("hidden", view !== "health");
  if (timeline) timeline.classList.toggle("hidden", view !== "timeline");
  $("dashboardActions").classList.toggle("hidden", view !== "dashboard");
  $("stats").classList.toggle("hidden", view !== "dashboard");
  if (view === "settings") {
    setSettingsTab(state.settingsTab || "network");
    loadSettings().catch((e) => toast(String(e.message || e), "error"));
    refreshUsers().catch(() => {});
  }
  if (view === "scans") {
    refreshScans().catch((e) => toast(String(e.message || e), "error"));
  }
  if (view === "health") {
    refreshHealth().catch((e) => toast(String(e.message || e), "error"));
  }
  if (view === "timeline") {
    refreshTimeline().catch((e) => toast(String(e.message || e), "error"));
  }
}

function fillSettingsForm(s) {
  const form = $("settingsForm");
  const fields = [
    "host", "port", "data_dir", "subnet",
    "discovery_interval_sec", "exposure_interval_sec", "monitor_interval_sec",
    "exposure_timeout_sec", "exposure_concurrency",
    "firewall_provider", "firewall_url", "history_days", "log_level",
  ];
  for (const name of fields) {
    if (form.elements[name] != null && s[name] != null) form.elements[name].value = s[name];
  }
  form.elements.firewall_api_key.value = "";
  form.elements.own_network_confirmed.checked = !!s.own_network_confirmed;
  form.elements.firewall_verify_tls.checked = !!s.firewall_verify_tls;
  form.elements.force_demo.checked = !!s.force_demo;
  form.elements.skip_sweep.checked = !!s.skip_sweep;
  [
    "probe_dns",
    "probe_netbios",
    "probe_http",
    "probe_ssdp",
    "probe_mdns",
    "probe_snmp",
    "probe_smb",
  ].forEach((name) => {
    if (form.elements[name]) form.elements[name].checked = s[name] !== false;
  });
  [
    "notify_webhook_url",
    "notify_quiet_start_hour",
    "notify_quiet_end_hour",
    "report_interval_sec",
    "mqtt_url",
    "mqtt_topic_prefix",
    "backup_webhook_url",
    "wan_check_host",
    "wan_check_dns",
  ].forEach((name) => {
    if (form.elements[name] != null && s[name] != null) form.elements[name].value = s[name];
  });
  if (form.elements.notify_unknown_only) {
    form.elements.notify_unknown_only.checked = !!s.notify_unknown_only;
  }
  if (form.elements.webhook_secret) form.elements.webhook_secret.value = "";
  if (form.elements.sync_passphrase) form.elements.sync_passphrase.value = "";
  $("firewallKeyHint").textContent = s.firewall_api_key_set
    ? `API key on file: ${s.firewall_api_key_hint || "(set)"} — leave blank to keep`
    : "No firewall API key stored";
  const hint = $("subnetsHint");
  if (hint) {
    const list = Array.isArray(s.subnets) ? s.subnets : [];
    hint.textContent = list.length
      ? `${list.length} subnet${list.length === 1 ? "" : "s"} in scope: ${list.join(" · ")}`
      : "Scan scope accepts multiple RFC1918 CIDRs (comma or space separated).";
  }
}

function updateDiscoveryHint() {
  const form = $("settingsForm");
  const hint = $("discoveryIntervalHint");
  if (!form || !hint) return;
  const sec = Number(form.elements.discovery_interval_sec.value || 0);
  if (!sec) {
    hint.textContent = "Default 1800 = 30 minutes. Used by the agent scheduler and make watch-discover.";
    return;
  }
  const mins = Math.round((sec / 60) * 10) / 10;
  hint.textContent = `${sec} seconds ≈ ${mins} minute${mins === 1 ? "" : "s"}. Used by the agent scheduler and make watch-discover.`;
}

async function loadSettings() {
  const s = await api("/settings");
  state.settings = s;
  fillSettingsForm(s);
  updateDiscoveryHint();
  $("settingsMsg").textContent = s.updated_at ? `Last saved ${fmtTime(s.updated_at)}` : "";
}

async function saveSettings() {
  const form = $("settingsForm");
  const body = {
    host: form.elements.host.value.trim(),
    port: Number(form.elements.port.value),
    data_dir: form.elements.data_dir.value.trim(),
    subnet: form.elements.subnet.value.trim(),
    own_network_confirmed: form.elements.own_network_confirmed.checked,
    discovery_interval_sec: Number(form.elements.discovery_interval_sec.value),
    exposure_interval_sec: Number(form.elements.exposure_interval_sec.value),
    monitor_interval_sec: Number(form.elements.monitor_interval_sec.value),
    exposure_timeout_sec: Number(form.elements.exposure_timeout_sec.value),
    exposure_concurrency: Number(form.elements.exposure_concurrency.value),
    firewall_provider: form.elements.firewall_provider.value,
    firewall_url: form.elements.firewall_url.value.trim(),
    firewall_verify_tls: form.elements.firewall_verify_tls.checked,
    history_days: Number(form.elements.history_days.value),
    log_level: form.elements.log_level.value,
    force_demo: form.elements.force_demo.checked,
    skip_sweep: form.elements.skip_sweep.checked,
    probe_dns: form.elements.probe_dns.checked,
    probe_netbios: form.elements.probe_netbios.checked,
    probe_http: form.elements.probe_http.checked,
    probe_ssdp: form.elements.probe_ssdp.checked,
    probe_mdns: form.elements.probe_mdns.checked,
    probe_snmp: form.elements.probe_snmp.checked,
    probe_smb: form.elements.probe_smb.checked,
    notify_webhook_url: form.elements.notify_webhook_url?.value?.trim() || "",
    notify_quiet_start_hour: Number(form.elements.notify_quiet_start_hour?.value ?? -1),
    notify_quiet_end_hour: Number(form.elements.notify_quiet_end_hour?.value ?? -1),
    notify_unknown_only: !!form.elements.notify_unknown_only?.checked,
    report_interval_sec: Number(form.elements.report_interval_sec?.value || 604800),
    mqtt_url: form.elements.mqtt_url?.value?.trim() || "",
    mqtt_topic_prefix: form.elements.mqtt_topic_prefix?.value?.trim() || "netscanner",
    backup_webhook_url: form.elements.backup_webhook_url?.value?.trim() || "",
    wan_check_host: form.elements.wan_check_host?.value?.trim() || "1.1.1.1",
    wan_check_dns: form.elements.wan_check_dns?.value?.trim() || "dns.google",
  };
  const key = form.elements.firewall_api_key.value;
  if (key) body.firewall_api_key = key;
  const wh = form.elements.webhook_secret?.value;
  if (wh) body.webhook_secret = wh;
  const sp = form.elements.sync_passphrase?.value;
  if (sp) body.sync_passphrase = sp;
  setBusy(true, "Saving settings…");
  try {
    const r = await api("/settings", { method: "PUT", body: JSON.stringify(body) });
    state.settings = r.settings;
    fillSettingsForm(r.settings);
    $("settingsMsg").textContent = r.message;
    toast(r.message);
    await refreshOverview();
  } finally {
    setBusy(false);
  }
}

async function refreshScans() {
  const rows = await api("/scans?limit=100");
  const tbody = $("scansTable").querySelector("tbody");
  tbody.innerHTML =
    rows
      .map((r) => {
        let detail = "—";
        try {
          const d = r.detail_json ? JSON.parse(r.detail_json) : null;
          detail = d
            ? escapeHtml(JSON.stringify(d))
            : r.error_message
              ? escapeHtml(r.error_message)
              : "—";
        } catch {
          detail = escapeHtml(r.detail_json || r.error_message || "—");
        }
        const sev =
          r.status === "success" ? "success" : r.status === "error" ? "high" : "medium";
        return `<tr>
      <td>${fmtTime(r.started_at)}</td>
      <td>${escapeHtml(r.scan_type)}</td>
      <td>${escapeHtml(r.source)}</td>
      <td><code>${escapeHtml(r.subnet || "—")}</code></td>
      <td><span class="sev ${sev}">${escapeHtml(r.status)}</span></td>
      <td>${r.device_count}</td>
      <td><code style="font-size:.75rem">${detail}</code></td>
      <td>${fmtTime(r.finished_at)}</td>
    </tr>`;
      })
      .join("") || `<tr><td colspan="8" class="muted">No scan runs yet — run discovery.</td></tr>`;
}

async function reload() {
  await refreshOverview();
  await refreshInsightActivity();
  await refreshDevices();
  await refreshWifi();
  await refreshFindings();
  await refreshExposures();
  await refreshEvents();
  if (state.view === "scans") await refreshScans();
  if (state.view === "settings") await loadSettings();
  if (state.view === "health") await refreshHealth();
  if (state.view === "timeline") await refreshTimeline();
}

async function refreshHealth() {
  const r = await api("/reports/health");
  $("healthSummary").textContent = r.summary;
  $("healthMarkdown").textContent = r.markdown;
}

async function refreshTimeline() {
  const items = await api("/timeline?days=7&limit=150");
  const root = $("timelineList");
  root.innerHTML =
    items
      .map(
        (i) => `<div class="card">
        <strong>${escapeHtml(i.kind)} · ${escapeHtml(i.title)}</strong>
        <p>${escapeHtml(i.detail)}</p>
        <p class="muted">${fmtTime(i.created_at)}${i.device_id ? ` · device #${i.device_id}` : ""}</p>
      </div>`
      )
      .join("") || `<p class="muted">No timeline items yet</p>`;
}

async function refreshUsers() {
  const root = $("usersList");
  if (!root) return;
  try {
    const users = await api("/users");
    root.innerHTML =
      users
        .map(
          (u) =>
            `<div class="card"><strong>${escapeHtml(u.username)}</strong> · ${escapeHtml(u.role)}
            <button type="button" class="secondary" data-del-user="${u.id}">Delete</button></div>`
        )
        .join("") || `<p class="muted">No household users yet</p>`;
    root.querySelectorAll("[data-del-user]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm("Delete user?")) return;
        await api(`/users/${btn.getAttribute("data-del-user")}`, { method: "DELETE" });
        refreshUsers();
      };
    });
  } catch (e) {
    root.innerHTML = `<p class="muted">${escapeHtml(String(e.message || e))}</p>`;
  }
}

document.querySelectorAll("nav.tabs .tab").forEach((btn) => {
  btn.onclick = () => setView(btn.dataset.view);
});
document.querySelectorAll(".settings-tab").forEach((btn) => {
  btn.onclick = () => setSettingsTab(btn.dataset.settingsTab);
});

document.querySelectorAll(".stat[data-filter]").forEach((btn) => {
  btn.onclick = () => {
    const f = btn.dataset.filter;
    document.querySelectorAll(".stat").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    if (f === "findings") {
      document.getElementById("findings")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    if (f === "exposures") {
      document.getElementById("exposuresTable")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    if (f === "ids") {
      document.getElementById("findings")?.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }
    state.filter.status = f === "all" ? "all" : f;
    if ($("filterStatus") && ["online", "offline", "unknown", "trusted", "all"].includes(state.filter.status)) {
      $("filterStatus").value = state.filter.status;
    }
    renderDevices();
  };
});

$("saveSettings").onclick = () =>
  saveSettings().catch((e) => {
    $("settingsMsg").textContent = String(e.message || e);
    toast(String(e.message || e), "error");
  });
$("refreshScans").onclick = () => refreshScans().catch((e) => toast(String(e.message || e), "error"));
$("refreshHealth")?.addEventListener("click", () =>
  refreshHealth().catch((e) => toast(String(e.message || e), "error"))
);
$("notifyHealth")?.addEventListener("click", async () => {
  try {
    const r = await api("/reports/health/notify", { method: "POST", body: "{}" });
    toast(r.summary || "Report sent");
  } catch (e) {
    toast(String(e.message || e), "error");
  }
});
$("refreshTimeline")?.addEventListener("click", () =>
  refreshTimeline().catch((e) => toast(String(e.message || e), "error"))
);
$("refreshUsers")?.addEventListener("click", () => refreshUsers());
$("userCreateForm")?.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fd = new FormData(ev.target);
  try {
    await api("/users", {
      method: "POST",
      body: JSON.stringify({
        username: fd.get("username"),
        password: fd.get("password"),
        role: fd.get("role") || "viewer",
      }),
    });
    ev.target.reset();
    toast("User created");
    refreshUsers();
  } catch (e) {
    toast(String(e.message || e), "error");
  }
});
$("exportRoster")?.addEventListener("click", async () => {
  try {
    const r = await api("/sync/export");
    $("rosterBlob").value = JSON.stringify(r, null, 2);
    toast(r.message || "Exported");
  } catch (e) {
    toast(String(e.message || e), "error");
  }
});
$("importRoster")?.addEventListener("click", async () => {
  try {
    const raw = JSON.parse($("rosterBlob").value || "{}");
    const r = await api("/sync/import", {
      method: "POST",
      body: JSON.stringify({
        ciphertext: raw.ciphertext,
        salt: raw.salt,
      }),
    });
    toast(r.message || "Imported");
    await reload();
  } catch (e) {
    toast(String(e.message || e), "error");
  }
});
$("privacyLink")?.addEventListener("click", (ev) => {
  ev.preventDefault();
  window.open("http://localhost:8088/#privacy", "_blank");
});

$("saveToken").onclick = () => {
  state.token = $("token").value.trim();
  localStorage.setItem("netscanner_token", state.token);
  toast("Connected");
  reload().catch((e) => toast(String(e.message || e), "error"));
};

$("confirmConsent").onclick = async () => {
  const subnet = $("subnetInput").value.trim() || null;
  await api("/consent", {
    method: "POST",
    body: JSON.stringify({ own_network_confirmed: true, subnet_scope: subnet }),
  });
  toast("Scanning enabled");
  await reload();
};

async function runScan(path, label) {
  setBusy(true, label);
  try {
    const r = await api(path, { method: "POST", body: "{}" });
    toast(r.message);
    await reload();
  } catch (e) {
    toast(String(e.message || e), "error");
  } finally {
    setBusy(false);
  }
}

$("runDiscovery").onclick = () => runScan("/scans/discovery", "Running discovery…");
$("runEnrich").onclick = () => runScan("/scans/enrich", "Enriching devices…");
$("runExposure").onclick = () => runScan("/scans/exposure", "Running exposure inventory…");
function renderIdsSignals(r) {
  const root = $("idsSignals");
  const meta = $("idsMeta");
  if (!root) return;
  const signals = r?.signals || [];
  if (meta) {
    meta.textContent = signals.length
      ? `${signals.length} signal(s) · ${r.high_anomaly_devices || 0} high-anomaly · ARP neighbors ${r.arp_neighbors || 0}`
      : `No active signals · ${r?.high_anomaly_devices || 0} high-anomaly device(s) · ARP neighbors ${r?.arp_neighbors || 0}`;
  }
  root.innerHTML =
    signals
      .map(
        (s) =>
          `<div class="card"><strong>[${escapeHtml(s.severity)}] ${escapeHtml(s.kind)}</strong>
           <p>${escapeHtml(s.title)}</p>
           <p class="muted">${escapeHtml(s.detail || "")}</p>
           ${s.recommended_action ? `<p>${escapeHtml(s.recommended_action)}</p>` : ""}</div>`
      )
      .join("") || `<p class="muted">Clear — run IDS check after discovery / exposure.</p>`;
}

$("runIds")?.addEventListener("click", async () => {
  try {
    setBusy(true);
    toast("Running IDS checks…");
    const r = await api("/ids/status");
    renderIdsSignals(r);
    const n = (r.signals || []).length;
    toast(
      n
        ? `IDS: ${n} signal(s), ${r.high_anomaly_devices || 0} high-anomaly device(s)`
        : `IDS clear · ${r.high_anomaly_devices || 0} high-anomaly · baselines +${r.baselines_captured || 0}`
    );
    document.getElementById("idsSignals")?.scrollIntoView({ behavior: "smooth", block: "start" });
    await reload();
  } catch (e) {
    toast(String(e.message || e), "error");
  } finally {
    setBusy(false);
  }
});
$("captureBaseline")?.addEventListener("click", async () => {
  try {
    setBusy(true);
    const r = await api("/ids/baseline", { method: "POST", body: "{}" });
    toast(r.message || `Captured ${r.captured} baseline(s)`);
    await reload();
  } catch (e) {
    toast(String(e.message || e), "error");
  } finally {
    setBusy(false);
  }
});
$("manualReload").onclick = () => reload().then(() => toast("Refreshed")).catch((e) => toast(String(e.message || e), "error"));

async function downloadExport(format) {
  const headers = {};
  if (state.token) headers["X-API-Token"] = state.token;
  const res = await fetch(`/api/v1/export/devices?format=${format}`, { headers });
  if (!res.ok) throw new Error(await res.text());
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = format === "csv" ? "netscanner-devices.csv" : "netscanner-devices.json";
  a.click();
  URL.revokeObjectURL(url);
  toast(`Exported ${format.toUpperCase()}`);
}

$("exportJson").onclick = () => downloadExport("json").catch((e) => toast(String(e.message || e), "error"));
$("exportCsv").onclick = () => downloadExport("csv").catch((e) => toast(String(e.message || e), "error"));

$("closeDetail").onclick = closeDrawer;
$("closeDetailBackdrop").onclick = closeDrawer;
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeDrawer();
});

$("deviceSearch").oninput = () => {
  state.filter.q = $("deviceSearch").value;
  renderDevices();
};
$("filterStatus").onchange = () => {
  state.filter.status = $("filterStatus").value;
  document.querySelectorAll(".stat").forEach((s) => s.classList.remove("active"));
  renderDevices();
};
$("filterType").onchange = () => {
  state.filter.type = $("filterType").value;
  renderDevices();
};

$("dismissAlert").onclick = async () => {
  try {
    const events = await api("/events?limit=40");
    for (const e of events) {
      if (["device_joined", "device_offline", "device_online"].includes(e.event_type)) {
        state.seenAlertIds.add(e.id);
      }
    }
    persistSeenAlerts();
  } catch {
    /* ignore */
  }
  $("alertBanner").classList.add("hidden");
};

$("enableNotify").onclick = async () => {
  if (!("Notification" in window)) {
    toast("Browser notifications not supported", "error");
    return;
  }
  const perm = await Notification.requestPermission();
  toast(perm === "granted" ? "Browser alerts enabled" : `Notification permission: ${perm}`);
};

const discoveryInput = $("settingsForm")?.elements?.discovery_interval_sec;
if (discoveryInput) {
  discoveryInput.addEventListener("input", updateDiscoveryHint);
}
$("discoveryPresets")?.querySelectorAll("[data-discovery-sec]").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    e.preventDefault();
    const form = $("settingsForm");
    if (!form) return;
    form.elements.discovery_interval_sec.value = btn.getAttribute("data-discovery-sec");
    updateDiscoveryHint();
  });
});

$("token").value = state.token;
if (state.token) {
  reload().catch((e) => toast(String(e.message || e), "error"));
} else {
  toast("Enter API token to connect");
}

// Gentle auto-refresh while dashboard is open
setInterval(() => {
  if (!state.token || state.busy || state.view !== "dashboard") return;
  if (document.hidden) return;
  reload().catch(() => {});
}, 45000);
