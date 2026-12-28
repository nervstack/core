"use strict";

const byId = (id) => document.getElementById(id);
const token = byId("token");
const scan = byId("btn-scan");
const exportButton = byId("btn-pr");
const message = byId("status-text");
const drawer = document.querySelector("dialog");
const details = byId("details");
const navigation = document.querySelectorAll("nav button");
const views = [...navigation].map((button) => button.dataset.view);
const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
const usd = (amount) => Number.isFinite(amount) ? money.format(amount) : "—";
const types = {
  ec2_instance: ["EC2 instance", "box"],
  ebs_volume: ["EBS volume", "disk"],
  ebs_snapshot: ["EBS snapshot", "layers"],
  elastic_ip: ["Elastic IP", "network"],
  rds_instance: ["RDS instance", "database"],
  nat_gateway: ["NAT gateway", "network"],
  load_balancer: ["Load balancer", "network"],
  s3_bucket: ["S3 bucket", "box"],
};
const patterns = {
  zombie: "Low activity", periodic_batch: "Periodic batch",
  over_provisioned: "Over-provisioned", healthy: "Healthy", unknown: "Unknown",
};
const statuses = {
  observed: ["Observed", "A workload observation alone cannot justify a change. Low activity may be intentional."],
  protected: ["Protected", "Protection blocks a proposal. Operational risks still require investigation."],
  insufficient: ["Insufficient evidence", "The available evidence does not establish whether a change is appropriate."],
  eligible: ["Eligible for review", "A person must validate identity, dependencies, performance and recovery before deciding. Eligibility never authorizes deletion."],
  unverified: ["Unverified", "This finding lacks verified evidence for a change."],
};
const statusOf = (row) => Object.hasOwn(statuses, row.evidence_status) ? row.evidence_status : "unverified";
const pattern = (row) => Object.hasOwn(patterns, row.workload_pattern) ? patterns[row.workload_pattern] : "Unknown";
const typeOf = (row) => Object.hasOwn(types, row.resource_type) ? types[row.resource_type] : ["Unknown", "box"];
const nameOf = (row) => row.name || row.resource_id;
const action = (row) => row.recommended_action === "upgrade_gp3" ? "Review gp2 to gp3" : "No change proposed";
const historyPath = "/api/scans?demo=true&limit=20";
const validId = (id) => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(id);
let credential = "";
let pending = null;
let current = null;
let invalidReason = "";
let view = "overview";
// Reuse rows during local search and sorting. Keys disappear with the scan.
const findingRows = new WeakMap();

function element(tag, value = "", className = "") {
  const node = document.createElement(tag);
  node.className = className;
  node.textContent = value;
  return node;
}

function svg(tag, attributes = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return node;
}

function icon(id, className = "") {
  const node = svg("svg", { "aria-hidden": true, class: className });
  node.append(svg("use", { href: "#" + id }));
  return node;
}

function button(label, handler, className = "link") {
  const node = element("button", label, className);
  node.addEventListener("click", handler);
  return node;
}

function badge(row) {
  const key = statusOf(row);
  return element("span", statuses[key][0], "badge " + key);
}

function facts(entries) {
  const list = element("dl", "", "facts");
  for (const [label, value] of entries) {
    if (value == null || value === "") continue;
    const pair = element("div");
    const description = element("dd");
    description.append(value);
    pair.append(element("dt", label), description);
    list.append(pair);
  }
  return list;
}

function empty(title, description, symbol = "search") {
  const block = element("div", "", "empty");
  block.append(icon(symbol), element("h2", title), element("p", description));
  return block;
}

function announce(text, state = "") {
  message.className = state;
  message.textContent = text;
}

function controls() {
  const busy = Boolean(pending);
  const locked = !credential;
  token.disabled = busy;
  byId("unlock").disabled = busy || !token.value.trim();
  byId("auth").hidden = !locked || busy;
  byId("session").hidden = locked;
  byId("auth-state").textContent = locked ? "API locked" : "Authenticated";
  byId("auth-state").classList.toggle("authenticated", !locked);
  scan.disabled = busy || locked;
  exportButton.disabled = scan.disabled || !current || Boolean(invalidReason);
  byId("refresh").disabled = busy;
  for (const item of navigation) item.disabled = busy || locked;
  byId("metadata").hidden = !current || view === "history";
  byId("refresh").hidden = view !== "history";
  byId("warning").hidden = view === "history" || !current?.incomplete_inventory.length;
  byId("stale").hidden = !invalidReason || view === "history" || view === "proposals";
  byId("welcome").hidden = Boolean(current) || view === "history" || busy;
  byId("welcome-title").textContent = locked ? "Unlock local workspace" : "Ready for a synthetic scan";
  byId("intro").textContent = locked
    ? "Enter the API token from your local server. It stays in memory for this page only."
    : "Choose Run Synthetic Demo to analyze 14 days of simulated AWS activity. No AWS credentials are needed.";
  for (const id of views) byId(id).hidden = id !== view || (!current && !["history", "overview"].includes(id));
}

function navigate(id, focus = true) {
  view = id;
  announce("");
  for (const item of navigation) {
    if (item.dataset.view === view) {
      item.setAttribute("aria-current", "page");
      document.querySelector("h1").textContent = byId("view-name").textContent = item.textContent;
    } else item.removeAttribute("aria-current");
  }
  controls();
  if (focus) {
    window.scrollTo(0, 0);
    document.querySelector("h1").focus();
  }
  if (view === "history") loadHistory();
}

function clearScan() {
  current = null;
  invalidReason = "";
  byId("results").hidden = true;
  for (const node of document.querySelectorAll(".kpis dd")) node.textContent = "—";
  for (const id of ["warning", "total", "services", "donut", "legend", "top", "rows", "review",
    "region", "type", "evidence", "result-count", "records", "details"]) {
    byId(id).replaceChildren();
  }
  byId("query").value = "";
}

function lock() {
  pending?.abort();
  pending = null;
  credential = token.value = "";
  drawer.close();
  clearScan();
  navigate("overview", false);
  token.focus();
}

// Single flight, including history reads. Locking cancels in-flight UI updates.
async function request(path, body, loading, failure, success, bearer = credential) {
  if (pending || !bearer) return;
  const controller = new AbortController();
  pending = controller;
  controls();
  announce(loading, "progress");
  const exporting = path === "/api/patches/preview";
  try {
    const response = await fetch(path, {
      method: body ? "POST" : "GET",
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bearer },
      body: JSON.stringify(body),
      cache: "no-store",
      redirect: "error",
      mode: "same-origin",
      credentials: "omit",
      signal: controller.signal,
    });
    if (controller !== pending) return;
    if (response.status === 401) {
      lock();
      announce("Authentication failed. Enter the local API token.", "error");
    } else if (exporting && [404, 410, 422].includes(response.status)) {
      invalidReason = response.status === 410 ? "Cached evidence expired."
        : response.status === 404 ? "Preview unavailable."
        : "Preview rejected. Scan data, proposals, policy or local configuration may have changed.";
      byId("stale").textContent = invalidReason + " Run a new scan before review.";
      renderProposals();
      announce(invalidReason + " Run a new synthetic scan.", "sr-only");
    } else if (response.status === 409) {
      announce("Another local operation is in progress. Try again later.", "error");
    } else if (!response.ok) {
      announce(failure + " Check the local API configuration.", "error");
    } else {
      const data = await response.json();
      if (controller === pending) success(data);
    }
  } catch {
    if (controller !== pending) return;
    if (path === "/api/scans") clearScan();
    announce(failure + " Check the local connection and response.", "error");
  } finally {
    if (controller === pending) {
      pending = null;
      controls();
    }
  }
}

function runScan() {
  if (pending || !credential) return;
  clearScan();
  navigate("overview");
  request("/api/scans", { demo: true, lookback_days: 14 }, "Analyzing synthetic AWS data…", "Scan failed.", (data) => {
    if (data.account_mode !== "demo" || !validId(data.scan_id) ||
        ![data.verdicts, data.offenders, data.waste_by_service, data.patches, data.incomplete_inventory].every(Array.isArray) ||
        data.offenders.length > 50 || data.patches.some((patch) => patch.action_type !== "upgrade_gp3")) {
      throw new Error("Invalid demo result");
    }
    current = data;
    renderOverview();
    setupFilters();
    renderProposals();
    announce("Completed synthetic scan. " + data.verdicts.length + " findings.", "sr-only");
  });
}

function exportBundle() {
  if (!current || invalidReason) return;
  window.scrollTo(0, 0);
  request("/api/patches/preview", { scan_id: current.scan_id, demo: true, export: true },
    "Checking local policy and source against the cached scan…", "Bundle export failed.", (data) => {
      if (data.patch_count !== current.patches.length || data.scan_id !== current.scan_id ||
          data.provider_evidence_refreshed !== false) throw new Error("Invalid preview response");
      announce("Exported a local review bundle with " + data.patch_count + " proposals to the configured directory.", "success");
    });
}

function renderOverview() {
  const { verdicts, waste_by_service: services, patches, incomplete_inventory: gaps } = current;
  byId("kpi-spend").textContent = usd(current.total_monthly_spend_usd);
  byId("kpi-savings").textContent = usd(current.total_potential_savings_usd);
  byId("kpi-patches").textContent = patches.length;
  byId("kpi-count").textContent = byId("total").textContent = verdicts.length;
  if (gaps.length) byId("warning").textContent = "Incomplete inventory in " + gaps.join(", ") + ". Totals may be partial.";
  byId("results").hidden = false;
  byId("top-title").textContent = verdicts.length > current.offenders.length
    ? "Highest costs among loaded findings" : "Highest-cost findings";

  const counts = new Map();
  for (const row of verdicts) counts.set(statusOf(row), (counts.get(statusOf(row)) || 0) + 1);
  let offset = 0;
  for (const [key, [label]] of Object.entries(statuses)) {
    const count = counts.get(key);
    if (!count) continue;
    const length = count / verdicts.length * 100;
    const gap = counts.size > 1 ? Math.min(0.8, length / 3) : 0;
    byId("donut").append(svg("circle", {
      cx: 60, cy: 60, r: 50, pathLength: 100, class: "segment " + key,
      "stroke-dasharray": (length - gap) + " 100", "stroke-dashoffset": -offset,
    }));
    offset += length;
    const item = button("", () => {
      resetFilters();
      byId("evidence").value = key;
      filterRows();
      navigate("findings");
    }, "");
    item.append(element("span", "", "dot " + key), label, element("strong", count), icon("right"));
    byId("legend").append(item);
  }
  if (!verdicts.length) byId("legend").textContent = "No verdicts returned.";
  const maximum = Math.max(0, ...services.map((s) => Number.isFinite(s.monthly_spend_usd) ? s.monthly_spend_usd : 0));
  for (const service of [...services].sort((a, b) => b.monthly_spend_usd - a.monthly_spend_usd)) {
    const [label, symbol] = typeOf(service);
    const type = element("span", "", "type");
    type.append(icon(symbol), label);
    const track = svg("svg", { class: "track", "aria-hidden": true });
    if (maximum && service.monthly_spend_usd > 0) {
      track.append(svg("rect", { width: service.monthly_spend_usd / maximum * 100 + "%", height: 8, rx: 4 }));
    }
    byId("services").append(type, element("small", "× " + service.resource_count), track,
      element("strong", usd(service.monthly_spend_usd)));
  }
  if (!services.length) byId("services").textContent = "No resource totals returned.";
  renderRows(byId("top"), sortedRows("cost").slice(0, 5), true);
}

const filters = [
  ["type", "All types", (row) => typeOf(row)[0]],
  ["region", "All regions", (row) => row.region],
  ["evidence", "All evidence", statusOf],
];

function setupFilters() {
  for (const [id, label, field] of filters) {
    const values = id === "evidence" ? Object.keys(statuses) : [...new Set(current.offenders.map(field))].sort();
    byId(id).add(new Option(label, ""));
    for (const value of values) byId(id).add(new Option(id === "evidence" ? statuses[value][0] : value, value));
  }
  resetFilters();
  filterRows();
}

function resetFilters() {
  byId("query").value = "";
  for (const select of document.querySelectorAll("#filters select")) select.selectedIndex = 0;
}

function sortedRows(sort) {
  const rows = [...current.offenders];
  if (sort.startsWith("name")) {
    const direction = sort === "name" ? 1 : -1;
    return rows.sort((a, b) => direction * nameOf(a).localeCompare(nameOf(b)));
  }
  const key = sort.startsWith("cost") ? "monthly_cost_usd" : "estimated_monthly_savings_usd";
  const direction = sort.endsWith("-up") ? 1 : -1;
  return rows.sort((a, b) => {
    if (!Number.isFinite(a[key])) return Number.isFinite(b[key]) ? 1 : 0;
    return Number.isFinite(b[key]) ? direction * (a[key] - b[key]) : -1;
  });
}

function filterRows() {
  const query = byId("query").value.trim().toLowerCase();
  const rows = sortedRows(byId("sort").value).filter((row) => {
    if (filters.some(([id, , field]) => byId(id).value && byId(id).value !== field(row))) return false;
    return !query || [row.name, row.resource_id, typeOf(row)[0], row.region, row.state, pattern(row),
      statuses[statusOf(row)][0], action(row), row.rationale].join(" ").toLowerCase().includes(query);
  });
  for (const node of document.querySelectorAll("#filters input, #filters select")) {
    node.classList.toggle("filtered", Boolean(node.value && node.value !== "cost"));
  }
  byId("result-count").textContent = rows.length + " of " + current.offenders.length +
    " loaded · Search and filters cover up to 50 ranked findings per scan.";
  renderRows(byId("rows"), rows);
}

function table(target, label, headers) {
  const scroll = element("div", "", "scroll");
  scroll.tabIndex = 0;
  scroll.setAttribute("role", "region");
  scroll.setAttribute("aria-label", label);
  const grid = element("table");
  const head = grid.createTHead().insertRow();
  for (const header of headers) {
    const th = element("th", header, header.endsWith("/mo") ? "number" : "");
    th.scope = "col";
    head.append(th);
  }
  scroll.append(grid);
  target.replaceChildren(scroll);
  return grid.createTBody();
}

function interactiveRow(body, label, open) {
  const tr = body.insertRow();
  const trigger = button(label, open, "resource");
  trigger.setAttribute("aria-haspopup", "dialog");
  tr.insertCell().append(trigger);
  tr.addEventListener("click", (event) => {
    if (!event.target.closest("button") && !trigger.disabled) {
      trigger.focus({ preventScroll: true });
      trigger.click();
    }
  });
  return tr;
}

function renderRows(target, rows, compact = false) {
  if (!rows.length) {
    target.replaceChildren(current.offenders.length || byId("evidence").value
      ? empty("No matching findings", "Try a different search or reset the filters.")
      : empty("No findings returned", "This scan returned no ranked resources to investigate."));
    return;
  }
  const headers = ["Resource", "Evidence status", "Type", "Region", "Workload pattern", "Cost/mo", "Savings/mo"];
  if (!compact) headers.push("Recommendation");
  const body = table(target, compact ? "Highest costs among loaded findings" : "Loaded findings", [...headers, ""]);
  for (const row of rows) {
    if (!compact && findingRows.has(row)) {
      body.append(findingRows.get(row));
      continue;
    }
    const tr = interactiveRow(body, nameOf(row), () => investigate(row));
    if (!compact) findingRows.set(row, tr);
    const [type, symbol] = typeOf(row);
    const label = element("span", "", "type");
    label.append(icon(symbol), type);
    tr.insertCell().append(badge(row));
    tr.insertCell().append(label);
    tr.insertCell().textContent = row.region;
    tr.insertCell().textContent = pattern(row);
    tr.append(element("td", usd(row.monthly_cost_usd), "number"),
      element("td", usd(row.estimated_monthly_savings_usd), "number"));
    if (!compact) tr.append(element("td", action(row)));
    tr.insertCell().append(icon("right", "next"));
  }
}

function showDrawer(title, ...content) {
  byId("drawer-title").textContent = title;
  details.replaceChildren(...content);
  drawer.showModal();
  drawer.scrollTop = 0;
}

function investigate(row) {
  const context = element("div", "", "explanation");
  context.append(element("h3", statuses[statusOf(row)][0]), element("p", statuses[statusOf(row)][1]));
  showDrawer("Finding details", element("h3", nameOf(row)), row.name && row.name !== row.resource_id ? element("code", row.resource_id) : "",
    facts([["Resource type", typeOf(row)[0]], ["Region", row.region], ["State", row.state],
      ["Tier", row.instance_type_or_tier], ["Workload pattern", pattern(row)], ["Evidence status", badge(row)],
      ["Modeled cost / mo", usd(row.monthly_cost_usd)], ["Actionable savings / mo", usd(row.estimated_monthly_savings_usd)]]),
    element("h3", "Evidence rationale"), element("p", row.rationale || "No rationale supplied."), context,
    element("h3", "Recommendation"), element("p", action(row)));
  const index = current.patches.findIndex((patch) => patch.finding_id === row.resource_id &&
    patch.action_type === row.recommended_action);
  if (index >= 0 && statusOf(row) === "eligible" && !invalidReason) {
    details.append(button("Review Terraform proposal", () => {
      drawer.close();
      navigate("proposals");
      selectProposal(index);
    }));
  }
}

function renderProposals() {
  const review = byId("review");
  if (invalidReason) {
    review.replaceChildren(empty("Review unavailable", invalidReason + " Run a new synthetic scan.", "clock"));
    return;
  }
  if (!current.patches.length) {
    const reason = current.verdicts.some((v) => statusOf(v) === "eligible")
      ? "No matching Terraform proposal was returned for the eligible findings."
      : "This scan did not establish enough evidence for a reviewable Terraform change.";
    const block = empty("No Terraform proposals", reason, "code");
    block.append(element("p", "Estimated actionable savings per month · " + usd(current.total_potential_savings_usd)));
    block.append(button("Back to findings", () => navigate("findings"), ""));
    review.replaceChildren(block);
    return;
  }
  const head = element("div", "", "panel-head");
  const select = element("select");
  select.id = "patch-list";
  select.setAttribute("aria-label", "Select proposal");
  current.patches.forEach((patch, i) => select.add(new Option(patch.resource_block, i)));
  select.addEventListener("change", () => selectProposal(select.selectedIndex));
  select.hidden = current.patches.length === 1;
  head.append(element("h2", "Human review required"), select);
  const article = element("article");
  article.id = "proposal";
  review.replaceChildren(head, article);
  selectProposal(0);
}

function selectProposal(index) {
  byId("patch-list").selectedIndex = index;
  const patch = current.patches[index];
  const article = byId("proposal");
  const verdict = current.verdicts.find((v) => v.resource_id === patch.finding_id && statusOf(v) === "eligible");
  article.replaceChildren(element("h3", patch.resource_block), element("code", patch.finding_id),
    facts([["Proposed action", "Review gp2 to gp3"], ["Estimated savings / mo", usd(patch.monthly_savings_usd)],
      ["Risk level", patch.risk_level], ["Evidence", verdict && badge(verdict)]]));
  if (verdict?.rationale) article.append(element("p", verdict.rationale));
  if (patch.rollback_steps?.length) {
    const recovery = element("ol");
    for (const step of patch.rollback_steps) recovery.append(element("li", step));
    article.append(element("h3", "Recovery review"), recovery);
  }
  const viewer = element("pre");
  viewer.tabIndex = 0;
  viewer.setAttribute("aria-label", "Unified diff");
  viewer.setAttribute("role", "region");
  const code = element("code");
  const lines = patch.unified_diff.split("\n");
  lines.forEach((line, i) => {
    const kind = i < 2 || line.startsWith("@@") ? "hunk" : line.startsWith("+") ? "addition"
      : line.startsWith("-") ? "removal" : "";
    code.append(element("span", line, kind));
  });
  viewer.append(code);
  article.append(element("h3", "Unified diff"), viewer);
}

function loadHistory() {
  const records = byId("records");
  records.replaceChildren();
  request(historyPath, undefined, "Loading scan history…", "History unavailable.", ({ scans }) => {
    if (!Array.isArray(scans) || scans.some((s) => s.account_mode !== "demo" || !validId(s.scan_id))) {
      throw new Error("Invalid history");
    }
    announce("");
    if (!scans.length) {
      records.append(empty("No historical scans", "Run the synthetic demo to record your first scan.", "clock"));
      return;
    }
    const body = table(records, "Historical synthetic scans",
      ["Started (UTC)", "Modeled cost/mo", "Est. savings/mo", "Protected", "Insufficient evidence", "Unverified"]);
    for (const row of scans.reverse()) {
      const date = new Date(row.started_at).toISOString().slice(0, 19).replace("T", " ");
      const tr = interactiveRow(body, date, () => historicalDetails(row.scan_id));
      tr.append(element("td", usd(row.total_monthly_spend_usd), "number"),
        element("td", usd(row.total_potential_savings_usd), "number"),
        element("td", row.protected_count), element("td", row.insufficient_count), element("td", row.unverified_count));
    }
  });
}

function historicalDetails(id) {
  request("/api/scans/" + encodeURIComponent(id) + "?demo=true&limit=50", undefined,
    "Loading historical evidence…", "Historical record unavailable.", (data) => {
      if (data.historical !== true || data.provider_evidence_refreshed !== false || data.scan_id !== id) {
        throw new Error("Invalid historical detail");
      }
      const content = element("div");
      content.append(element("code", id),
        element("p", "Stored evidence only. No refresh or export. Showing up to 50 ranked findings."),
        facts([["Stored proposals", data.patches.length], ["Rows returned", data.offenders.length]]));
      for (const row of data.offenders) {
        const item = element("article");
        item.append(element("h3", nameOf(row)), row.name && row.name !== row.resource_id ? element("code", row.resource_id) : "",
          element("p", [typeOf(row)[0], row.region, pattern(row), usd(row.monthly_cost_usd) + "/mo"].join(" · ")),
          badge(row), element("p", row.rationale));
        content.append(item);
      }
      announce("");
      showDrawer("Historical scan", content);
    });
}

byId("auth").addEventListener("submit", (event) => {
  event.preventDefault();
  if (pending || !token.value.trim()) return;
  const value = token.value.trim();
  token.value = "";
  request("/api/scans?demo=true&limit=1", undefined, "Checking API token…", "Unable to unlock.", (data) => {
    if (!Array.isArray(data.scans)) throw new Error("Invalid history");
    credential = value;
    announce("Workspace unlocked. Ready to scan.", "sr-only");
    queueMicrotask(() => scan.focus());
  }, value);
});
token.addEventListener("input", controls);
byId("session").addEventListener("click", lock);
window.addEventListener("pagehide", lock);
scan.addEventListener("click", runScan);
exportButton.addEventListener("click", exportBundle);
byId("refresh").addEventListener("click", loadHistory);
byId("scan-info").addEventListener("click", () => {
  showDrawer("Scan details", element("h3", "Synthetic AWS Demo"), element("code", current.scan_id),
    facts([["Lookback", "14 days"], ["Findings", current.verdicts.length], ["Loaded rows", current.offenders.length]]),
    element("p", "Evidence covers all scan verdicts. Cost totals cover all scanned resources. The findings table and highest costs use up to 50 rows ranked by savings, then cost."));
});
byId("dismiss").addEventListener("click", () => drawer.close());
for (const item of document.querySelectorAll("[data-view]")) {
  item.addEventListener("click", () => navigate(item.dataset.view));
}
byId("query").addEventListener("input", filterRows);
for (const select of document.querySelectorAll("#filters select")) select.addEventListener("change", filterRows);
byId("reset").addEventListener("click", () => {
  resetFilters();
  filterRows();
  byId("query").focus();
});
byId("theme").addEventListener("click", (event) => {
  event.currentTarget.setAttribute("aria-pressed", document.documentElement.classList.toggle("dark"));
});
controls();
