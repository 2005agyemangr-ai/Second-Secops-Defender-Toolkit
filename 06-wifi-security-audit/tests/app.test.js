const test = require("node:test");
const assert = require("node:assert/strict");
require("../app.js");

const api = globalThis.WifiAudit;

test("normalizes open, WEP, WPA2 and WPA3 modes", () => {
  assert.equal(api.normalizeSecurity("OPEN"), "Open");
  assert.equal(api.normalizeSecurity("WEP"), "WEP");
  assert.equal(api.normalizeSecurity("WPA2-PSK"), "WPA2");
  assert.equal(api.normalizeSecurity("WPA3-Personal"), "WPA3");
});

test("normalizes enterprise authentication before WPA2", () => {
  assert.equal(api.normalizeSecurity("WPA2-Enterprise 802.1X"), "WPA2-Enterprise");
  assert.equal(api.normalizeSecurity("Enterprise WPA2"), "WPA2-Enterprise");
});

test("flags open and WEP networks as critical", () => {
  assert.equal(api.assessNetwork({ ssid: "demo", security: "open" }).risk, "Critical");
  assert.equal(api.assessNetwork({ ssid: "legacy", security: "WEP" }).risk, "Critical");
});

test("parses JSON and CSV exports", () => {
  const json = api.normalizeImport(JSON.stringify({ networks: [{ ssid: "Lab", security: "WPA3", bssid: "02:00:00:00:00:01" }] }), "lab.json");
  assert.equal(json[0].ssid, "Lab");
  const csv = api.normalizeImport("ssid,bssid,security,band,signal\nLab,02:00:00:00:00:01,WPA2,5 GHz,-55", "lab.csv");
  assert.equal(csv[0].risk, "Medium");
});

test("builds report summary", () => {
  const networks = api.normalizeImport(JSON.stringify({ networks: [
    { ssid: "Open", security: "Open" },
    { ssid: "Secure", security: "WPA3" }
  ] }), "report.json");
  const report = api.createReport(networks);
  assert.equal(report.summary.Critical, 1);
  assert.equal(report.summary.Low, 1);
  assert.equal(report.findings.length, 2);
});
