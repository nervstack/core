"use strict";

const byId = (id) => document.getElementById(id);
const token = byId("token");
const scan = byId("btn-scan");
const exportButton = byId("btn-pr");
const message = byId("status-text");
let currentScanId = null;

const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });

function element(tag, value = "", className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = value;
  return node;
}

function patternBadgeClass(pattern) {
  if (pattern === "zombie" || pattern === "idle_waste") return "badge zombie";
  if (pattern === "periodic_batch") return "badge batch";
  return pattern === "healthy" ? "badge healthy" : "badge";
}

function renderScan(data) {
  byId("kpi-spend").textContent = money.format(data.total_monthly_spend_usd);
  byId("kpi-savings").textContent = money.format(data.total_potential_savings_usd);
  byId("kpi-patches").textContent = String(data.patches.length);
  byId("kpi-scan-id").textContent = data.scan_id;

  const tbody = byId("findings-body");
  tbody.replaceChildren();
  for (const row of data.offenders) {
    const tr = element("tr");
    const resource = element("td");
    resource.append(element("strong", row.name || row.resource_id), element("span", row.region, "region"));
    const pattern = row.workload_pattern || "unknown";
    const badge = element("td");
    badge.append(element("span", pattern === "zombie" ? "low activity" : pattern, patternBadgeClass(pattern)));
    const action = element("td");
    action.append(element("code", row.recommended_action || "no_action"));
    tr.append(resource, element("td", row.resource_type), badge, action,
      element("td", money.format(row.estimated_monthly_savings_usd), "savings"));
    const evidence = element("tr");
    const explanation = element("td", "", "evidence");
    explanation.colSpan = 5;
    explanation.append(element("strong", row.evidence_status || "unverified"),
      " · ", row.rationale || "No verified evidence.");
    evidence.append(explanation);
    tbody.append(tr, evidence);
  }

  const list = byId("patch-list");
  const viewer = byId("diff-viewer");
  list.replaceChildren();
  viewer.textContent = "No Terraform proposals for this scan.";
  data.patches.forEach((patch, index) => {
    const item = element("div", "", "patch-item");
    item.append(element("strong", patch.resource_block), " — ", element("code", patch.action_type),
      element("span", money.format(patch.monthly_savings_usd) + "/mo", "savings"));
    function select() {
      list.querySelectorAll(".active").forEach((node) => node.classList.remove("active"));
      item.classList.add("active");
      viewer.textContent = patch.unified_diff || patch.proposed_hcl;
    }
    item.addEventListener("click", select);
    list.append(item);
    if (index === 0) select();
  });
  currentScanId = data.scan_id;
}

function controls(busy = false) {
  token.disabled = busy;
  scan.disabled = busy || !token.value;
  exportButton.disabled = scan.disabled || !currentScanId;
}

async function request(path, options, failure, success) {
  if (!token.value) return;
  controls(true);
  try {
    const response = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + token.value },
      body: JSON.stringify(options),
      cache: "no-store",
      redirect: "error",
      mode: "same-origin",
      credentials: "omit",
    });
    if (response.status === 401) {
      token.value = "";
      message.textContent = "Authentication failed. Enter the local API token.";
    } else if (response.status === 404) {
      currentScanId = null;
      message.textContent = "Preview unavailable. Run a new synthetic scan.";
    } else if (response.status === 410) {
      currentScanId = null;
      message.textContent = "Cached evidence expired. Run a new synthetic scan.";
    } else if (response.status === 409) {
      message.textContent = "Another operation is in progress. Try again later.";
    } else if (!response.ok) {
      message.textContent = failure + " Check the local API configuration.";
    } else {
      success(await response.json());
    }
  } catch {
    message.textContent = failure + " Check the local connection and response.";
  } finally {
    controls();
  }
}

function runScan() {
  currentScanId = null;
  message.textContent = "Analyzing synthetic AWS data…";
  return request("/api/scans", { demo: true, lookback_days: 14 }, "Scan failed.", (data) => {
    renderScan(data);
    message.textContent = data.incomplete_inventory?.length
      ? "Incomplete inventory in " + data.incomplete_inventory.join(", ")
      : "Completed synthetic scan " + data.scan_id;
  });
}

function exportBundle() {
  if (!currentScanId) return;
  message.textContent = "Checking local policy and source against the cached scan…";
  return request("/api/patches/preview", { scan_id: currentScanId, export: true },
    "Bundle export failed.", (data) => {
      if (!Number.isInteger(data.patch_count) || data.scan_id !== currentScanId) {
        throw new Error("Invalid preview response");
      }
      message.textContent = "Exported " + data.patch_count + " proposals to the configured directory.";
    });
}

token.addEventListener("input", () => controls());
window.addEventListener("pagehide", () => { token.value = ""; controls(); });
scan.addEventListener("click", runScan);
exportButton.addEventListener("click", exportBundle);
