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
  over_provisioned: "Over-provisioned", healthy: "Activity observed", unknown: "Unknown",
};
const statuses = {
  observed: ["Observed", "A workload observation alone cannot justify a change. Low activity may be intentional."],
  protected: ["Protected", "Protection blocks a proposal. Operational risks still require investigation."],
  insufficient: ["Insufficient evidence", "The available evidence does not establish whether a change is appropriate."],
  eligible: ["Eligible for review", "A person must validate identity, dependencies, performance and recovery before deciding. Eligibility never authorizes deletion."],
  unverified: ["Unverified", "This finding lacks verified evidence for a change."],
};
const statusOf = (row) => Object.hasOwn(statuses, row.evidence_status) ? row.evidence_status : "unverified";
function pattern(row) {
  if (row.seasonal_evidence?.state === "observed_recurrence") return "Observed recurrence";
  if (row.seasonal_evidence?.state === "possible_recurrence") return "Possible recurrence";
  return Object.hasOwn(patterns, row.workload_pattern) ? patterns[row.workload_pattern] : "Unknown";
}
const typeOf = (row) => Object.hasOwn(types, row.resource_type) ? types[row.resource_type] : ["Unknown", "box"];
const nameOf = (row) => row.name || row.resource_id;
const action = (row) => row.recommended_action === "upgrade_gp3" ? "Review gp2 to gp3" : "No change proposed";
const proposalRequirements = "Proposals require sufficient evidence, a policy-eligible change and a matching Terraform workspace.";
const demoOptions = { demo: true, lookback_days: 14 };
const livePath = "/api/live-reports";
const utc = (value) => new Date(value).toISOString().slice(0, 19).replace("T", " ");
const validId = (id) => typeof id === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(id);
let credential = "";
let live = false;
let guided = false;
let options = null;
let connection = null;
let selectedProfile = "";
const accountHistory = "/api/aws/history";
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
  byId("modes").hidden = locked;
  byId("mode-demo").disabled = byId("mode-live").disabled = locked;
  byId("mode-live").hidden = !options?.guided && !options?.external;
  byId("mode-external").hidden = !options?.guided || !options?.external;
  byId("mode-external").setAttribute("aria-pressed", live && !guided && options?.guided);
  byId("aws-setup").hidden = !guided || view !== "overview";
  byId("connect-step").hidden = Boolean(connection);
  byId("connected-step").hidden = !connection;
  const unavailable = Boolean(options?.profile_error);
  const selection = byId("profile").selectedOptions[0];
  byId("connect").disabled = locked || busy || !guided || unavailable || !selection || selection.disabled;
  byId("retry-profiles").hidden = !guided || Boolean(connection);
  byId("retry-profiles").disabled = busy || locked;
  for (const input of document.querySelectorAll("#aws-setup input, #aws-setup select, #disconnect")) {
    input.disabled = busy || !guided || (input.id === "profile" && unavailable);
  }
  reviewScope();
  byId("mode-demo").setAttribute("aria-pressed", !live);
  byId("mode-live").setAttribute("aria-pressed", live && (guided || !options?.guided));
  byId("history-mode").textContent = connection ? "AWS account " + connection.account
    : live ? "stored Live AWS" : "synthetic";
  byId("patch-label").textContent = live ? "Recorded proposals" : "Terraform proposals";
  byId("stored").hidden = !live || view === "history" || (guided && !connection);
  byId("reload").hidden = !live || guided || view === "history";
  byId("reload").disabled = !live || busy || locked;
  scan.hidden = live;
  scan.disabled = live || busy || locked;
  exportButton.disabled = scan.disabled || !current || Boolean(invalidReason);
  document.querySelector(".bundle").hidden = live || !current;
  byId("filters").hidden = byId("result-count").hidden = !current;
  byId("refresh").disabled = busy;
  const blockNavigation = locked || (busy && view !== "history");
  for (const item of navigation) item.disabled = blockNavigation;
  byId("home").disabled = blockNavigation;
  byId("metadata").hidden = !current || view === "history";
  byId("refresh").hidden = view !== "history" || (guided && !connection);
  document.querySelector("#history > p").hidden = guided && !connection;
  byId("warning").hidden = view === "history" || !byId("warning").textContent;
  byId("stale").hidden = !invalidReason || view === "history" || view === "proposals";
  byId("welcome").hidden = guided || Boolean(current) || view !== "overview" || busy;
  byId("welcome-title").textContent = locked ? "Unlock local workspace"
    : live ? "No stored report loaded" : "Ready for a synthetic scan";
  byId("intro").textContent = locked
    ? "Enter the API token from your local server. It stays in memory for this page only."
    : live ? "Use Reload latest report or choose a saved scan from Scan History."
    : "Choose Run Synthetic Demo to analyze " + demoOptions.lookback_days + " days of simulated AWS activity. No AWS credentials are needed.";
  for (const id of views) byId(id).hidden = id !== view;
}

function analysisHint() {
  if (!live) return "Choose Run Synthetic Demo to explore the offline sample.";
  if (!guided) return "Reload the latest report or open a stored CLI report from Scan History.";
  if (!connection) return "Choose Connect AWS on Overview to see saved analyses or run your first one.";
  return "Review scope on Overview and choose Run Analysis, or open a saved analysis from Scan History.";
}

function navigate(id, focus = true) {
  if (view === "history" && pending) {
    // A delayed history response must not open a drawer after the user leaves.
    if (id === view) return;
    pending.abort();
    pending = null;
  }
  view = id;
  announce("");
  for (const item of navigation) {
    if (item.dataset.view === view) {
      item.setAttribute("aria-current", "page");
      document.querySelector("h1").textContent = byId("view-name").textContent = item.textContent;
    } else item.removeAttribute("aria-current");
  }
  if (!current && id === "findings") {
    byId("rows").replaceChildren(empty("No analysis loaded", analysisHint()));
  }
  if (!current && id === "proposals") {
    byId("review").replaceChildren(empty("No proposals to review",
      proposalRequirements + " " +
      (live ? "Inventory analysis and stored reports cannot generate proposals." : analysisHint()), "code"));
  }
  controls();
  if (focus) {
    window.scrollTo(0, 0);
    document.querySelector("h1").focus();
  }
  if (view === "history") loadHistory();
}

function clearScan() {
  drawer.close();
  current = null;
  byId("stored").textContent = guided && connection ? "Connected AWS account " + connection.account : "";
  invalidReason = "";
  byId("results").hidden = true;
  for (const node of document.querySelectorAll(".kpis dd")) node.textContent = "—";
  for (const id of ["warning", "total", "services", "donut", "legend", "top", "rows", "review",
    "region", "type", "evidence", "result-count", "records", "details", "drawer-title", "stale", "timing", "top-title"]) {
    byId(id).replaceChildren();
  }
  resetFilters();
  for (const node of document.querySelectorAll("#filters .filtered")) node.classList.remove("filtered");
}

function profileHelp(guidance = "") {
  byId("profile-guidance").textContent = guidance;
  byId("profile-help").hidden = !guidance;
  byId("profile-help").open = Boolean(guidance);
}

function profileNote() {
  const problem = options.profile_error;
  byId("profile-note").className = problem ? "error" : "meta";
  byId("profile-note").textContent = problem || (options.profiles?.length
    ? "Choose the profile you want to verify. The default SDK chain may use environment credentials."
    : "No named profiles found. Configure a local AWS profile or use the default SDK credentials.");
  profileHelp(options.profile_guidance);
}

function listProfiles() {
  const profile = byId("profile");
  profile.replaceChildren();
  profileNote();
  if (options.profile_error) {
    profile.add(new Option("Profiles unavailable", ""));
    return;
  }
  profile.add(new Option("Default AWS SDK credentials", ""));
  for (const name of options.profiles || []) profile.add(new Option(name, name));
  profile.value = selectedProfile;
  if (profile.selectedIndex < 0) {
    // Keep the explicit selection across retries. Never substitute the default chain.
    const missing = new Option("Choose an available profile", selectedProfile, true, true);
    missing.disabled = true;
    profile.add(missing);
    byId("profile-note").textContent = "The selected profile is unavailable. Choose a profile to continue.";
  }
}

function retryProfiles() {
  if (!guided || connection || pending) return;
  request("/api/session", undefined, "Checking local AWS profiles…", "Cannot check local profiles.", (data) => {
    if (!data.guided || (!data.profile_error && !Array.isArray(data.profiles))) throw new Error();
    options = data;
    listProfiles();
    announce("");
  });
}

function resetWorkspace(useLive, useGuided = false, profile = "") {
  pending?.abort();
  pending = null;
  live = useLive;
  guided = useGuided;
  connection = null;
  selectedProfile = profile;
  profileHelp();
  for (const id of ["identity", "profile", "regions", "selection", "profile-note"]) byId(id).replaceChildren();
  byId("days").value = "14";
  byId("region-list").open = false;
  byId("scope").open = true;
  clearScan();
  navigate("overview", false);
  if (guided) {
    listProfiles();
    for (const name of options.regions) {
      const label = element("label");
      const check = element("input");
      check.type = "checkbox";
      check.value = name;
      check.checked = name === "us-east-1";
      label.append(check, name);
      byId("regions").append(label);
    }
    controls();
  } else if (live) loadLiveReport();
}

function lock() {
  credential = token.value = "";
  options = null;
  resetWorkspace(false);
  token.focus();
}

function switchMode(useLive, useGuided = false) {
  if (!credential || (live === useLive && guided === useGuided)) return;
  resetWorkspace(useLive, useGuided);
}

function reviewScope() {
  const regions = [...document.querySelectorAll("#regions :checked")].map((item) => item.value);
  const days = byId("days").valueAsNumber;
  const valid = regions.length > 0 && regions.length <= 32 && byId("days").validity.valid;
  byId("analyze").disabled = !valid || Boolean(pending) || !guided || !connection?.ticket;
  byId("selection").textContent = !connection ? "" : valid
    ? regions.join(", ") + " · " + days + " days"
    : "Choose 1–32 regions and a window of 7–90 whole days.";
  return { regions, lookback_days: days };
}

function connectAWS() {
  if (!guided || !credential || pending || connection || byId("connect").disabled) return;
  profileHelp();
  const profile = byId("profile").value || null;
  request("/api/aws/connect", { profile, confirm: true }, "Checking identity with AWS STS…",
    "Could not connect.", (data) => {
      if (!/^[0-9]{12}$/.test(data.account) || !data.connection || !data.ticket || !data.principal) {
        throw new Error("Invalid AWS identity");
      }
      connection = data;
      byId("identity").textContent = "Connected · " + data.account + " · " + data.principal;
      byId("stored").textContent = "Choose Scan History to reopen saved results without contacting AWS.";
      announce("");
    });
}

function analyzeAWS() {
  const scope = reviewScope();
  if (!credential || byId("analyze").disabled) return;
  const ticket = connection.ticket;
  connection.ticket = null;
  clearScan();
  navigate("overview");
  request("/api/aws/analyses", { ...scope, ticket, confirm: true },
    "Analysis requested. Waiting for AWS collection and local processing. Locking does not cancel the scan.",
    "Analysis unconfirmed. Reconnect and check history before retrying.", (data) => {
      if (!data.ticket) throw new Error("Missing analysis ticket");
      acceptLiveReport(data, null, false);
      connection.ticket = data.ticket;
    });
}

function requireReconnect() {
  resetWorkspace(true, true, selectedProfile);
}

// The controller identity also protects against late responses after switching back.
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
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + bearer,
        ...(guided && connection ? { "X-NervStack-Connection": connection.connection } : {}) },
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
    } else if (!response.ok && guided) {
      const error = await response.json();
      if (controller !== pending) return;
      const submitted = path === "/api/aws/analyses";
      if (submitted || (connection && response.status === 403)) requireReconnect();
      if (submitted || path === "/api/aws/connect") profileHelp(error.guidance);
      const advice = submitted ? " Reconnect and check history before retrying." : "";
      announce((error.detail || failure) + advice, "error");
    } else if (live && response.status === 403) {
      announce("Stored reports are disabled. Set NERVSTACK_LIVE_REPORT_DIR on the local server.", "error");
    } else if (live && response.status === 404) {
      announce("No matching Live AWS scan was found in the configured directory.", "error");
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
    if (path === "/api/aws/analyses") requireReconnect();
    else if (path === "/api/scans" || (live && view === "overview")) clearScan();
    announce(failure + " Check the local connection and response.", "error");
  } finally {
    if (controller === pending) {
      pending = null;
      controls();
    }
  }
}

function runScan() {
  if (live || pending || !credential) return;
  clearScan();
  navigate("overview");
  request("/api/scans", demoOptions, "Analyzing synthetic AWS data…", "Scan failed.", (data) => {
    if (data.account_mode !== "demo" || !validId(data.scan_id) ||
        ![data.verdicts, data.offenders, data.waste_by_service, data.patches, data.incomplete_inventory].every(Array.isArray) ||
        data.offenders.length > 50 || data.patches.some((patch) => patch.action_type !== "upgrade_gp3")) {
      throw new Error("Invalid demo result");
    }
    const counts = {};
    for (const row of data.verdicts) counts[statusOf(row)] = (counts[statusOf(row)] || 0) + 1;
    showReport({ ...data, evidence_counts: counts, finding_count: data.verdicts.length,
      patch_count: data.patches.length, lookback_days: demoOptions.lookback_days });
    announce("Completed synthetic scan. " + data.verdicts.length + " findings.", "sr-only");
  });
}

function loadLiveReport(id) {
  if (!live || pending || !credential) return;
  clearScan();
  navigate("overview");
  const path = id ? "/scans/" + encodeURIComponent(id) : "/latest";
  const endpoint = guided ? accountHistory + "/" + encodeURIComponent(id) : livePath + path + "?limit=50";
  request(endpoint, undefined, "Reading stored AWS evidence…", "Stored report unavailable.",
    (data) => acceptLiveReport(data, id, true));
}

function acceptLiveReport(data, id, historical) {
    const counts = Object.keys(statuses).map((key) => data.evidence_counts?.[key]);
    if (data.account_mode !== "live" || !validId(data.scan_id) || (id && data.scan_id !== id) ||
        data.historical !== historical || data.provider_evidence_refreshed !== !historical ||
        (guided && data.account !== connection.account) ||
        !data.started_at || !Number.isFinite(Date.parse(data.started_at)) ||
        ![data.offenders, data.waste_by_service].every(Array.isArray) ||
        ![...counts, data.patch_count].every((n) => Number.isSafeInteger(n) && n >= 0) ||
        counts.reduce((a, b) => a + b) !== data.finding_count ||
        data.offenders.length !== Math.min(50, data.finding_count)) {
      throw new Error("Invalid stored report");
    }
    showReport(data);
    byId("scope").open = false;
    announce(historical ? "Loaded stored Live AWS evidence." : "AWS analysis returned.", "sr-only");
}

function showReport(data) {
  current = data;
  byId("timing").textContent = live ? "Started " + utc(data.started_at) + " UTC" : data.lookback_days + "-day window";
  if (live) {
    const inventory = data.inventory_complete === false ? "Partial inventory recorded. Totals may be incomplete."
      : data.inventory_complete === true ? "" : "Inventory completeness unavailable. Totals may be partial.";
    const completion = data.completed_at ? "" : "Scan completion time unavailable.";
    byId("warning").textContent = [completion, inventory, ...(data.collection_notes || [])].filter(Boolean).join(" ");
    const origin = data.historical ? "Stored Live AWS evidence · No provider refresh"
      : data.inventory_complete === false ? "AWS analysis returned partial inventory" : "AWS evidence collected for this analysis";
    byId("stored").textContent = [origin, data.account, data.regions?.join(", "),
      data.lookback_days && data.lookback_days + " days", "Modeled costs of findings in USD"].filter(Boolean).join(" · ");
  } else if (data.incomplete_inventory.length) {
    byId("warning").textContent = "Incomplete inventory in " + data.incomplete_inventory.join(", ") + ". Totals may be partial.";
  }
  renderOverview();
  setupFilters();
  renderProposals();
}

function exportBundle() {
  if (live || !current || invalidReason) return;
  window.scrollTo(0, 0);
  request("/api/patches/preview", { scan_id: current.scan_id, demo: true, export: true },
    "Checking local policy and source against the cached scan…", "Bundle export failed.", (data) => {
      if (data.patch_count !== current.patches.length || data.scan_id !== current.scan_id ||
          data.provider_evidence_refreshed !== false) throw new Error("Invalid preview response");
      announce("Exported a local review bundle with " + data.patch_count + " proposals to the configured directory.", "success");
    });
}

function renderOverview() {
  const { finding_count: total, evidence_counts: counts, waste_by_service: services } = current;
  byId("kpi-spend").textContent = usd(current.total_monthly_spend_usd);
  byId("kpi-savings").textContent = usd(current.total_potential_savings_usd);
  byId("kpi-patches").textContent = current.patch_count;
  byId("kpi-count").textContent = byId("total").textContent = total;
  byId("results").hidden = false;
  byId("top-title").textContent = total > current.offenders.length
    ? "Highest costs among loaded findings" : "Highest-cost findings";

  let offset = 0;
  for (const [key, [label]] of Object.entries(statuses)) {
    const count = counts[key];
    if (!count) continue;
    const length = count / total * 100;
    const gap = count < total ? Math.min(0.8, length / 3) : 0;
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
  if (!total) byId("legend").textContent = "No verdicts returned.";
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
  if (!current) return;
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
    " loaded · " + current.finding_count + " in scan · Search and filters cover up to 50 ranked findings per scan.";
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

function interactiveRow(body, label, open, opensDialog = true) {
  const tr = body.insertRow();
  const trigger = button(label, open, "resource");
  if (opensDialog) trigger.setAttribute("aria-haspopup", "dialog");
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

function signalSummary(q) {
  if (!q || q.state === "unverified") return "Telemetry unverified · Coverage unknown";
  if (q.state === "not_applicable") return "Telemetry not applicable";
  const coverage = Number.isInteger(q.valid) && Number.isInteger(q.expected)
    ? q.valid + " of " + q.expected + " valid hours" : "Coverage unknown";
  const reason = q.suitable ? "" : " · " + q.reason.replaceAll("_", " ");
  return "Telemetry " + q.state + " · " + coverage + reason;
}

function telemetrySummary(row) {
  const evidence = row.workload_evidence;
  if (!evidence || evidence.state === "unverified") {
    return "Multi-metric history unverified · Primary only · " + signalSummary(row.telemetry_quality);
  }
  if (evidence.state === "not_applicable") return "Telemetry not applicable";
  return "Combined telemetry " + evidence.state + " · " + evidence.sufficient_count +
    " of " + evidence.required_count + " sufficient · " + evidence.explanation;
}

function seasonalDetails(content, evidence) {
  if (evidence?.state === "not_applicable") return;
  content.append(element("h3", "Seasonal evidence"));
  if (!evidence || evidence.state === "unverified") {
    content.append(element("p", "Seasonal history unverified. Earlier workload labels may use different criteria."));
    return;
  }
  if (evidence.state === "insufficient_evidence") {
    content.append(element("p", "Insufficient telemetry to assess recurrence."));
    return;
  }
  for (const period of evidence.periods) {
    const label = period.period === "daily" ? "Daily" : "Weekly";
    const state = period.state === "insufficient_history" ? "insufficient seasonal history"
      : period.state.replaceAll("_", " ");
    content.append(element("p", label + " · " + state + " · " + period.complete_cycles +
      " complete cycles, " + period.minimum_cycles + " required"));
    for (const signal of period.signals) {
      if (signal.reason === "daily_harmonic_suppressed") {
        content.append(element("p", signal.metric_name + " counted as daily only."));
      } else if (period.recurring_metrics.includes(signal.metric_name)) {
        content.append(element("p", signal.metric_name + " · " + signal.matching_cycles +
          " cycles matched · Final cycle shared " + signal.holdout_overlap + " active hours with the " +
          signal.candidate_phases + "-hour template."));
      }
    }
  }
  content.append(element("p", "Past matches cannot establish future demand or safe shutdown times."));
}

function dependencyDetails(content, evidence) {
  content.append(element("h3", "Dependencies"));
  if (!evidence || evidence.state === "unverified") {
    content.append(element("p", "Dependency history unverified. Other dependencies may exist."));
    return;
  }
  if (evidence.state === "unavailable") {
    content.append(element("p", "Relationship evidence unavailable. Dependency context unknown."));
  } else {
    const observed = evidence.incoming + evidence.outgoing;
    content.append(element("p", observed
      ? evidence.incoming + " incoming · " + evidence.outgoing + " outgoing · Other dependencies may exist."
      : "No relationships observed in this collection. Other dependencies may exist."));
    for (const link of evidence.direct) {
      content.append(element("p", link.direction + " · " + link.relation.replaceAll("_", " ") +
        " · " + link.kind.replaceAll("_", " ") + " " + link.node_id.slice(0, 10) +
        (link.resolution === "referenced" ? " · referenced, undiscovered" : " · discovered")));
    }
    for (const target of evidence.registrations) {
      content.append(element("p", "Registered target via group " + target.group.slice(0, 10) +
        " · " + target.kind.replaceAll("_", " ") + " " + target.node_id.slice(0, 10) +
        " · " + target.resolution + " · " + target.registrations + " registration(s)"));
    }
    if (evidence.truncated) content.append(element("p", "Showing selected relationships only."));
    if (evidence.unresolved) {
      content.append(element("p", evidence.unresolved + " unresolved relationship observation(s)."));
    }
  }
  if (evidence.limitations.length) {
    content.append(element("p", "Collection limitations · " +
      evidence.limitations.map(reason => reason.replaceAll("_", " ")).join(", ")));
  }
}

function workloadDetails(row) {
  const evidence = row.workload_evidence;
  const content = element("div");
  content.append(element("p", telemetrySummary(row)));
  for (const metric of evidence?.metrics || []) {
    content.append(element("p", metric.metric_name + " (" + metric.unit + ") · " + signalSummary(metric)));
  }
  if (Number.isInteger(evidence?.joint_quiet_hours)) {
    content.append(element("p", "Joint quiet hours · " + evidence.joint_quiet_hours));
  }
  seasonalDetails(content, row.seasonal_evidence);
  dependencyDetails(content, row.dependencies);
  return content;
}

function investigate(row) {
  const context = element("div", "", "explanation");
  context.append(element("h3", statuses[statusOf(row)][0]), element("p", statuses[statusOf(row)][1]));
  showDrawer("Finding details", element("h3", nameOf(row)), row.name && row.name !== row.resource_id ? element("code", row.resource_id) : "",
    facts([["Resource type", typeOf(row)[0]], ["Region", row.region], ["State", row.state],
      ["Tier", row.instance_type_or_tier], ["Workload pattern", pattern(row)], ["Evidence status", badge(row)],
      ["Modeled cost / mo", usd(row.monthly_cost_usd)], ["Actionable savings / mo", usd(row.estimated_monthly_savings_usd)]]),
    workloadDetails(row),
    element("h3", "Evidence rationale"), element("p", row.rationale || "No rationale supplied."), context,
    element("h3", live ? "Recorded recommendation" : "Recommendation"), element("p", action(row)));
  if (live) {
    details.append(element("p", byId("stored").textContent + " · " + utc(current.started_at) + " UTC"));
    return;
  }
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
  if (live) {
    const reason = current.historical ? "Historical evidence only."
      : "Inventory-only analysis. No Terraform workspace was used.";
    review.replaceChildren(empty("Recorded Terraform proposals · " + current.patch_count,
      reason + " Preview and export are unavailable. " + proposalRequirements, "code"));
    return;
  }
  if (invalidReason) {
    review.replaceChildren(empty("Review unavailable", invalidReason + " Run a new synthetic scan.", "clock"));
    return;
  }
  if (!current.patches.length) {
    const reason = current.verdicts.some((v) => statusOf(v) === "eligible")
      ? "No matching Terraform proposal was returned for the eligible findings."
      : "This scan did not establish enough evidence for a reviewable Terraform change.";
    const block = empty("No Terraform proposals", reason + " " + proposalRequirements, "code");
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
  if (pending || !credential) return;
  const records = byId("records");
  records.replaceChildren();
  if (guided && !connection) {
    records.append(empty("Connect AWS to view account history",
      "On Overview, choose Connect AWS to verify the account whose saved analyses you want to see.", "clock"));
    return;
  }
  const historyPath = live ? (guided ? accountHistory : livePath) + "?limit=20" : "/api/scans?demo=true&limit=20";
  request(historyPath, undefined, "Loading scan history…", "History unavailable.", ({ scans, account }) => {
    if ((guided && account !== connection.account) || !Array.isArray(scans) || scans.length > 20 || scans.some((s) =>
        s.account_mode !== (live ? "live" : "demo") || !validId(s.scan_id) ||
        !s.started_at || !Number.isFinite(Date.parse(s.started_at)))) {
      throw new Error("Invalid history");
    }
    announce("");
    if (!scans.length) {
      records.append(empty("No historical scans", live ? "No stored Live AWS scans found."
        : "Run the synthetic demo to record your first scan.", "clock"));
      return;
    }
    const body = table(records, live ? "Stored Live AWS scans" : "Historical synthetic scans",
      ["Started (UTC)", "Modeled cost of findings/mo", "Est. savings/mo", "Protected", "Insufficient evidence", "Unverified",
        ...(live ? ["Inventory", "Regions"] : [])]);
    for (const row of scans.reverse()) {
      const tr = interactiveRow(body, utc(row.started_at), () => live
        ? loadLiveReport(row.scan_id) : historicalDetails(row.scan_id), !live);
      tr.append(element("td", usd(row.total_monthly_spend_usd), "number"),
        element("td", usd(row.total_potential_savings_usd), "number"),
        element("td", row.protected_count), element("td", row.insufficient_count), element("td", row.unverified_count));
      if (live) tr.append(element("td", row.inventory_complete === false ? "Partial"
        : row.inventory_complete === true ? "Collected" : "Unknown"),
        element("td", row.regions?.join(", ") || "Unknown"));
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
          badge(row), element("p", telemetrySummary(row)), element("p", row.rationale));
        dependencyDetails(item, row.dependencies);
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
  request("/api/session", undefined, "Checking API token…", "Unable to unlock.", (data) => {
    if (typeof data.guided !== "boolean" || typeof data.external !== "boolean" ||
        (data.guided && !Array.isArray(data.regions))) throw new Error("Invalid session");
    options = data;
    credential = value;
    resetWorkspace(data.guided || data.external, data.guided);
  }, value);
});
token.addEventListener("input", controls);
byId("session").addEventListener("click", lock);
window.addEventListener("pagehide", lock);
byId("mode-demo").addEventListener("click", () => switchMode(false));
byId("mode-live").addEventListener("click", () => switchMode(true, options.guided));
byId("mode-external").addEventListener("click", () => switchMode(true));
byId("connect").addEventListener("click", connectAWS);
byId("retry-profiles").addEventListener("click", retryProfiles);
byId("profile").addEventListener("change", () => {
  selectedProfile = byId("profile").value;
  announce("");
  profileNote();
  controls();
});
byId("disconnect").addEventListener("click", () => resetWorkspace(true, true));
byId("regions").addEventListener("change", reviewScope);
byId("days").addEventListener("input", reviewScope);
byId("analyze").addEventListener("click", analyzeAWS);
byId("reload").addEventListener("click", () => loadLiveReport());
scan.addEventListener("click", runScan);
exportButton.addEventListener("click", exportBundle);
byId("refresh").addEventListener("click", loadHistory);
byId("scan-info").addEventListener("click", () => {
  showDrawer("Scan details", element("h3", live ? (current.historical ? "Stored Live AWS evidence" : "AWS analysis") : "Synthetic AWS Demo"), element("code", current.scan_id),
    facts([["Started (UTC)", live ? utc(current.started_at) : null],
      ["Completed (UTC)", live && current.completed_at ? utc(current.completed_at) : null],
      ["Lookback", current.lookback_days == null ? "Unavailable" : current.lookback_days + " days"],
      ["Findings", current.finding_count], ["Loaded rows", current.offenders.length]]),
    live ? element("p", byId("stored").textContent + " " + byId("warning").textContent) : "",
    element("p", byId("cost-scope").textContent),
    element("p", "Evidence covers all scan verdicts. Costs include all findings, even when the table shows only the top 50 ranked by savings, then cost."));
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
