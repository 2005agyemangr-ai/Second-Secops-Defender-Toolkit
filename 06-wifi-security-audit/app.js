(function (root) {
  "use strict";

  function normalizeSecurity(value) {
    const text = String(value || "").trim().toLowerCase();
    if (!text || text.includes("open")) return "Open";
    if (text.includes("wep")) return "WEP";
    if (text.includes("802.1x") || text.includes("enterprise")) return "WPA2-Enterprise";
    if (text.includes("wpa3")) return "WPA3";
    if (text.includes("wpa2") && text.includes("enterprise")) return "WPA2-Enterprise";
    if (text.includes("wpa2")) return "WPA2";
    if (text.includes("wpa")) return "WPA";
    return "Unknown";
  }

  function assessNetwork(raw) {
    const security = normalizeSecurity(raw.security || raw.encryption || raw.protocol);
    const signal = Number.isFinite(Number(raw.signal)) ? Number(raw.signal) : null;
    let risk = "Low";
    let reasons = [];
    if (security === "Open") { risk = "Critical"; reasons.push("No wireless encryption"); }
    if (security === "WEP") { risk = "Critical"; reasons.push("Deprecated WEP encryption"); }
    if (security === "WPA") { risk = "High"; reasons.push("Legacy WPA/PSK configuration"); }
    if (security === "Unknown") { risk = "Medium"; reasons.push("Security mode could not be verified"); }
    if (security === "WPA2") { risk = "Medium"; reasons.push("Verify WPA2 transition or PMF settings"); }
    if (security === "WPA2-Enterprise") { risk = "Low"; reasons.push("Enterprise authentication detected"); }
    if (security === "WPA3") { risk = "Low"; reasons.push("Modern security mode detected"); }
    if (signal !== null && signal < -80) reasons.push("Weak signal observation");
    return {
      ssid: String(raw.ssid || raw.name || "(hidden)").trim(),
      bssid: String(raw.bssid || raw.mac || "Unknown").trim(),
      security,
      band: String(raw.band || raw.frequency || "Unknown").trim(),
      signal,
      risk,
      reasons
    };
  }

  function parseCSV(text) {
    const rows = [];
    let row = [], field = "", quoted = false;
    for (let i = 0; i < text.length; i++) {
      const char = text[i];
      if (char === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (char === '"') quoted = !quoted;
      else if (char === "," && !quoted) { row.push(field.trim()); field = ""; }
      else if ((char === "\n" || char === "\r") && !quoted) {
        if (char === "\r" && text[i + 1] === "\n") i++;
        row.push(field.trim()); if (row.some(v => v)) rows.push(row); row = []; field = "";
      } else field += char;
    }
    if (field || row.length) { row.push(field.trim()); if (row.some(v => v)) rows.push(row); }
    if (!rows.length) throw new Error("CSV is empty");
    const headers = rows.shift().map(v => v.toLowerCase());
    return rows.map(values => Object.fromEntries(headers.map((h, i) => [h, values[i] || ""])));
  }

  function normalizeImport(text, name) {
    let records;
    if (name.toLowerCase().endsWith(".csv")) records = parseCSV(text);
    else {
      const parsed = JSON.parse(text);
      records = Array.isArray(parsed) ? parsed : (parsed.networks || parsed.access_points || []);
      if (!Array.isArray(records)) throw new Error("JSON must contain a networks or access_points array");
    }
    if (!records.length) throw new Error("No network records found");
    const networks = records.map(assessNetwork);
    const counts = {};
    networks.forEach(n => counts[n.ssid] = (counts[n.ssid] || 0) + 1);
    networks.forEach(n => {
      if (counts[n.ssid] > 1 && n.risk === "Low") n.reasons.push("Duplicate SSID or roaming infrastructure");
    });
    return networks;
  }

  function summary(networks) {
    const totals = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    networks.forEach(n => totals[n.risk]++);
    const uniqueSsids = new Set(networks.map(n => n.ssid)).size;
    return { total: networks.length, uniqueSsids, ...totals };
  }

  function createReport(networks) {
    const s = summary(networks);
    return {
      title: "Authorized Wi-Fi Security Assessment",
      scope: "Authorized import review only; no radio traffic was captured or modified",
      summary: s,
      findings: networks.map(n => ({ ssid: n.ssid, bssid: n.bssid, security: n.security, risk: n.risk, reasons: n.reasons })),
      recommendations: [
        "Remove or replace open and WEP access networks.",
        "Prefer WPA3-Personal or WPA2/WPA3 transition with PMF where compatible.",
        "Use WPA2/WPA3-Enterprise with certificate-based authentication for managed environments.",
        "Review duplicate SSIDs and verify every AP is authorized.",
        "Retire legacy protocols and rotate unmanaged/shared credentials."
      ]
    };
  }

  const api = { normalizeSecurity, assessNetwork, parseCSV, normalizeImport, summary, createReport };
  root.WifiAudit = api;

  if (typeof document === "undefined") return;

  let networks = [];
  let activeRisk = "All";

  const metricsEl = document.getElementById("metrics");
  const tableEl = document.getElementById("network-table");
  const statusEl = document.getElementById("status");
  const downloadEl = document.getElementById("download-report");
  const dropzone = document.getElementById("dropzone");

  function render() {
    const s = summary(networks);
    metricsEl.innerHTML = [
      ["total", s.total, "observations"],
      ["uniqueSsids", s.uniqueSsids, "unique SSIDs"],
      ["Critical", s.Critical, "critical findings"],
      ["High", s.High, "high findings"]
    ].map(([key, value, label]) => `<article class="metric"><strong>${value}</strong><span>${label}</span></article>`).join("");

    const visible = networks.filter(n => activeRisk === "All" || n.risk === activeRisk);
    tableEl.innerHTML = visible.map(n => `<tr>
      <td>${escapeHtml(n.ssid)}</td><td><code>${escapeHtml(n.bssid)}</code></td>
      <td>${escapeHtml(n.security)}</td><td>${escapeHtml(n.band)}</td>
      <td>${n.signal === null ? "Unknown" : `${n.signal} dBm`}</td>
      <td><span class="badge ${n.risk}">${n.risk}</span></td>
    </tr>`).join("") || `<tr><td colspan="6">No findings match this filter.</td></tr>`;

    const modes = {};
    networks.forEach(n => modes[n.security] = (modes[n.security] || 0) + 1);
    document.getElementById("security-chart").innerHTML = Object.entries(modes).map(([mode, count]) =>
      `<div class="chart-row"><strong>${escapeHtml(mode)}</strong><div class="bar"><i style="width:${Math.max(5, count / networks.length * 100)}%"></i></div><span>${count}</span></div>`
    ).join("");

    const actions = [
      s.Critical ? "Immediately isolate or remove open and WEP networks." : null,
      s.High ? "Plan migration for legacy WPA configurations." : null,
      s.Medium ? "Verify PMF, transition mode and credential rotation policies." : null,
      "Confirm duplicate SSIDs belong to authorized managed infrastructure."
    ].filter(Boolean);
    document.getElementById("actions").innerHTML = actions.map(x => `<li>${escapeHtml(x)}</li>`).join("");
    downloadEl.disabled = networks.length === 0;
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#039;" }[c]));
  }

  async function loadFile(file) {
    try {
      if (!file) return;
      if (file.size > 5 * 1024 * 1024) throw new Error("Choose an export smaller than 5 MB");
      networks = normalizeImport(await file.text(), file.name);
      statusEl.textContent = `Loaded ${networks.length} authorized observations.`;
      render();
    } catch (err) {
      statusEl.textContent = `Import error: ${err.message}`;
    }
  }

  document.getElementById("file-input").addEventListener("change", e => loadFile(e.target.files[0]));
  ["dragenter", "dragover"].forEach(type => dropzone.addEventListener(type, e => { e.preventDefault(); dropzone.style.borderStyle = "solid"; }));
  ["dragleave", "drop"].forEach(type => dropzone.addEventListener(type, e => { e.preventDefault(); dropzone.style.borderStyle = "dashed"; }));
  dropzone.addEventListener("drop", e => loadFile(e.dataTransfer.files[0]));
  document.querySelectorAll(".filter").forEach(button => button.addEventListener("click", () => {
    activeRisk = button.dataset.risk;
    document.querySelectorAll(".filter").forEach(b => b.classList.remove("active"));
    button.classList.add("active");
    render();
  }));
  document.getElementById("theme-toggle").addEventListener("click", () => document.body.classList.toggle("light"));
  document.getElementById("load-sample").addEventListener("click", async () => {
    try {
      const response = await fetch("sample.json");
      if (!response.ok) throw new Error(`Could not load sample (${response.status})`);
      networks = normalizeImport(await response.text(), "sample.json");
      statusEl.textContent = "Loaded fictional sample data.";
      render();
    } catch (err) {
      statusEl.textContent = `Sample error: ${err.message}`;
    }
  });
  downloadEl.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(createReport(networks), null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url; link.download = "wifi-security-audit-report.json"; link.click();
    URL.revokeObjectURL(url);
  });
  render();
})(typeof globalThis !== "undefined" ? globalThis : this);
