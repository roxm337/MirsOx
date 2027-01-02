import {
  icon,
  escape as h,
  num,
  stamp,
  reasons,
  actionNames,
  badge,
  intervalLabel,
  summary,
} from "./visuals.js";
const $ = (id) => document.getElementById(id);
const pages = {
  overview: "Security overview",
  events: "Traffic explorer",
  endpoints: "API inventory",
  bots: "Bot analytics",
  geography: "Attack map",
  incidents: "Incidents",
  policies: "Security policies",
  bans: "IP bans",
  feeds: "IP intelligence",
  health: "System health",
  audit: "Audit log",
  reports: "Security reports",
};
const labels = {
  malicious: "Malicious IP reputation",
  bots: "Bots & scripted clients",
  vpn: "VPN networks",
  proxy: "Public proxies",
  tor: "Tor exits",
};
const times = {
  "15m": "Last 15 minutes",
  "1h": "Last hour",
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
};
const binWidth = { "15m": 15000, "1h": 60000, "24h": 1440000, "7d": 10080000 };
let session, token = "",
  operator = false,
  sites = [],
  site,
  page = "overview",
  range = "1h",
  filters = {},
  live = true;
let snapshot,
  records = [],
  history = [],
  offset = 0,
  closed = false,
  accountLog = false,
  serial = 0,
  loading = false,
  dirty = false,
  busy = false,
  polling,
  toastTimer;
const options = (entries, current) =>
  Object.entries(entries)
    .map(
      ([k, v]) =>
        `<option value="${h(k)}" ${k === current ? "selected" : ""}>${h(v)}</option>`,
    )
    .join("");
const empty = (name, msg) => `<div class="empty">${icon(name)}${h(msg)}</div>`;
const table = (heads, rows) =>
  `<div class="scroll"><table><thead><tr>${heads.map((t) => `<th>${h(t)}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
const heading = (title, sub) => `<h2>${h(title)}</h2><p>${h(sub)}</p>`;
const pair = (key, value) =>
  `<div class="row"><span class="muted">${h(key)}</span><b>${h(value)}</b></div>`;
const routeName = (id) =>
  site.routes.find((r) => r.id === id)?.path || (id === "-" ? "Unmatched" : id);
const plural = (n, word) => num(n) + " " + word + (n === 1 ? "" : "s");
const path = (suffix) => `sites/${site.id}${suffix}`;
const eventQuery = (limit = 30) =>
  new URLSearchParams({
    window: range,
    ...filters,
    limit,
    ...(history.length ? { before: history.at(-1) } : {}),
  });
const on = (id, fn) => $(id).addEventListener("click", fn);

async function api(url, method = "GET", data) {
  const res = await fetch("/v1/" + url, {
    method,
    body: data ? JSON.stringify(data) : undefined,
    headers: {
      ...(token ? { Authorization: "Bearer " + token } : {}),
      "Content-Type": "application/json",
    },
    cache: "no-store",
    signal: AbortSignal.timeout(10000),
  });
  if (res.status === 401 && !$("app").hidden) signedOut();
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    const detail = err.detail;
    if (Array.isArray(detail))
      throw Error(
        detail
          .map((e) => e.loc.slice(1).join(" · ") + " — " + e.msg)
          .join(". "),
      );
    throw Error(detail || "The management API is unavailable.");
  }
  return res.status === 204 ? null : res.json();
}
// The session ended. Keep unpublished changes in the page until the same person signs in.
function signedOut() {
  if (!dirty) return location.reload();
  token = "";
  syncStream();
  $("drawer").close();
  $("app").hidden = true;
  $("gate").hidden = false;
  $("loginError").textContent =
    "Your session ended. Sign in again to continue with your unpublished changes.";
}
function toast(text) {
  clearTimeout(toastTimer);
  $("toast").textContent = text;
  $("toast").hidden = false;
  toastTimer = setTimeout(() => ($("toast").hidden = true), 4200);
}
function notice(text) {
  $("notice").textContent = text;
  $("notice").hidden = !text;
}
function countryCredit() {
  return site.geo?.dbip_country || site.geo?.dbip_asn
    ? '<footer class="countryCredit"><a href="https://db-ip.com/" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a> · Lite · <a href="https://creativecommons.org/licenses/by/4.0/" target="_blank" rel="noopener noreferrer">CC BY 4.0</a></footer>'
    : "";
}
function drawer(title, content) {
  $("dialogTitle").textContent = title;
  $("detail").innerHTML = content + countryCredit();
  $("dialogError").textContent = "";
  if (!$("drawer").open) $("drawer").showModal();
  $("drawer").scrollTop = 0;
}
function showMenu(open) {
  $("sidebar").classList.toggle("show", open);
  $("scrim").hidden = !open;
}
function navigation() {
  document.querySelector(".content > .countryCredit")?.remove();
  $("view").insertAdjacentHTML("afterend", countryCredit());
  $("nav").innerHTML = Object.entries({
    Monitor: ["overview", "events", "endpoints", "bots", "geography", "incidents"],
    Protection: ["policies", "bans", "feeds"],
    Operations: ["reports", "health", "audit"],
  })
    .map(
      ([group, links]) =>
        `<h3>${group}</h3>${links
          .filter((key) => operator || !["bans", "audit"].includes(key))
          .map(
            (k) =>
              `<button data-page="${k}" ${k === page ? 'aria-current="page"' : ""}>${icon(k)}${k === "overview" ? "Overview" : pages[k]}${k === "incidents" ? '<small id="openCount" hidden></small>' : ""}</button>`,
          )
          .join("")}`,
    )
    .join("");
  $("title").textContent = pages[page];
  $("context").hidden = true;
  document.title = pages[page] + " · " + site.host + " · MirsOx";
  const timeRanges = `<div class="ranges" role="group" aria-label="Time range">
    ${Object.entries(times)
      .map(
        ([id, label]) =>
          `<button data-range="${id}" title="${label}" aria-pressed="${id === range}">${id}</button>`,
      )
      .join("")}
  </div>`;
  const timeControls =
    timeRanges +
    `<button id="export">${icon("download")}Export events</button>`;
  $("tools").innerHTML =
    {
      overview: timeControls,
      reports: `<div class="ranges" role="group" aria-label="Report window">${["24h", "7d"].map((key) => `<button data-period="${key}" aria-pressed="${!filters.archive && key === reportWindow}">${key}</button>`).join("")}</div><button id="reportCsv" disabled>Export CSV</button><button id="reportPrint" disabled>Print / PDF</button>`,
      events: timeControls,
      endpoints: timeRanges,
      bots: timeRanges,
      geography: timeRanges,
      incidents: `<button id="thresholds">Alert rules</button><select id="queue" aria-label="Incident status">${options({ active: "Active incidents", closed: "Resolved incidents" }, closed ? "closed" : "active")}</select>`,
      bans: `<button class="primary" data-ban="">${icon("plus")}Ban an IP</button>`,
      policies: `<button id="versions">${icon("audit")}Revision history</button>`,
      feeds: `${operator ? '<button id="lookupIP">IP lookup</button>' : ""}<button data-page="policies">${operator ? "Edit" : "View"} filters</button>`,
      health: '<button data-page="events">Explore traffic</button>',
      audit: session.activity
        ? `<select id="auditView" aria-label="Audit log">${options({ site: "Site changes", accounts: "Account activity" }, accountLog ? "accounts" : "site")}</select>`
        : "",
    }[page] || "";
}
function go(key, nextFilters = {}, changeSite = false) {
  if (busy) return;
  if (dirty && !confirm("Discard unpublished policy changes?")) {
    $("site").value = site.id;
    return;
  }
  if (changeSite) {
    site = sites.find((s) => s.id === $("site").value);
    applyRole();
    if (!operator && ["bans", "audit"].includes(key)) key = "overview";
    $("edgeStatus").replaceChildren();
    $("updated").textContent = "";
    $("alerts").classList.remove("pending");
  }
  dirty = false;
  page = key;
  filters = nextFilters;
  records = [];
  history = [];
  offset = 0;
  closed = accountLog = false;
  $("drawer").close();
  window.scrollTo(0, 0);
  showMenu(false);
  $("view").innerHTML = empty("refresh", "Loading…");
  notice("");
  navigation();
  reportData = null;
  $("live").hidden = page === "reports";
  $("pulse").hidden = page !== "overview";
  syncStream();
  refresh();
}
function eventTable(rows, overview = false) {
  return `<section class="card tableCard eventsPanel">${overview ? `<div class="bar"><h2>Recent requests</h2><button class="link" data-page="events">View all ${icon("arrow")}</button></div>` : ""}
 ${
   !rows.length
     ? empty("events", "No requests match this time range and filter.")
     : table(
         [
           "Time",
           "Client",
           "Route",
           "Decision",
           "Reason",
           "HTTP",
           "Duration",
           "",
         ],
         rows.map(
           (e, i) =>
             `<tr data-event="${i}"><td class="muted">${stamp(e.at)}</td><td class="mono">${h(e.address || e.client.slice(0, 10))}</td><td><span class="mono">${h(e.method)} ${h(routeName(e.route))}</span></td><td>${badge(e.action)}</td><td>${h(e.crs?.rules[0]?.category || (["custom", "monitor", "exception"].includes(e.reason) && e.rule_id) || reasons[e.reason] || e.reason)}</td><td class="mono">${e.status}</td><td>${num(e.ms)} ms</td><td><button class="icon" aria-label="Inspect request ${i + 1}">${icon("chevron")}</button></td></tr>`,
         ),
       )
 }
 </section>`;
}
function pagination(more, hasPrevious) {
  return more || hasPrevious
    ? `<div class="bar"><button id="previous" ${hasPrevious ? "" : "disabled"}>Previous</button><button id="next" ${more ? "" : "disabled"}>Next</button></div>`
    : "";
}
function explorer(data) {
  const interval = filters.bucket_end
    ? `<input type="hidden" name="bucket_end" value="${h(filters.bucket_end)}">
    <button type="button" id="clearInterval" title="Remove interval filter">${icon("clock")} ${h(intervalLabel(Number(filters.bucket_end), binWidth[range]))} ${icon("close")}</button>`
    : "";
  return `<form class="card filters" id="filters">${interval}${filters.country ? `<input type="hidden" name="country" value="${h(filters.country)}"><button id="clearCountry" type="button">${h(countryName(filters.country))} ×</button>` : ""}${filters.crawler ? `<input type="hidden" name="crawler" value="${h(filters.crawler)}"><button id="clearCrawler" type="button" title="Clear crawler filter">Crawler · ${h(filters.crawler)} ×</button>` : ""}<input id="search" name="q" aria-label="Search requests" placeholder="Client, request or rule ID, method or status" value="${h(filters.q)}" maxlength="64">
 <select name="action" aria-label="Decision">${options({ "": "All decisions", denied: "All denials", ...Object.fromEntries(Object.entries(actionNames).slice(0, 6)) }, filters.action)}</select>
 <select name="reason" aria-label="Reason">${options({ "": "All reasons", ...reasons }, filters.reason)}</select>
 <select name="route" aria-label="Route">${options({ "": "All routes", ...Object.fromEntries(site.routes.map((r) => [r.id, r.path])), "-": "Unmatched" }, filters.route)}</select>
 <input name="min_ms" type="number" min="0" max="9007199254740991" value="${h(filters.min_ms)}" placeholder="Min ms" aria-label="Minimum duration in milliseconds">
 <button class="primary">${icon("search")}Apply</button><button type="button" class="quiet" data-page="events">Reset</button></form>
 <div class="events" id="results">${eventTable(data.events)}${pagination(data.more, history.length)}</div>`;
}
function incidentForm(e) {
  return `<form class="stack" id="triage" data-id="${h(e.request_id)}">
 <h3>${e.state ? "Incident review" : "Open an incident"}</h3>
 <input type="hidden" name="expected_revision" value="${h(e.incident_revision || 0)}">
 <label>Status<select name="state">${options({ open: "Open", reviewing: "In review", resolved: "Resolved" }, e.state)}</select></label>
 <label>Investigation notes<textarea maxlength="500" name="note" placeholder="What happened? Do not include secrets.">${h(e.note)}</textarea></label>
 <button class="primary">${e.state ? "Save incident" : "Create incident"}</button></form>`;
}
function crsEvidence(e) {
  if (!e.crs)
    return e.reason === "inspection"
      ? '<p class="muted">No matching CRS evidence was recorded for this request.</p>'
      : "";
  const severity = [
    "Emergency",
    "Alert",
    "Critical",
    "Error",
    "Warning",
    "Notice",
    "Info",
    "Debug",
  ];
  const { score, blocking_rule, rules, response, observed } = e.crs;
  const strikes =
    e.crs_strikes == null
      ? ""
      : pair("Confirmed blocks in 15 min", num(e.crs_strikes)) +
        '<p class="muted">For this client and site, ending at this request.</p>';
  const note = observed
    ? `CRS would have blocked this ${response ? "response" : "request"}. It only observes this route, so the ${response ? "visitor received it" : "application received it"}.`
    : response
      ? "The application answered, and CRS stopped the response. The visitor may have received part of it. This does not count toward automatic bans."
      : "";
  const fixable = rules.filter(
    (r) => operator && !response && r.id >= 911000 && r.id <= 944999,
  );
  const exceptions = fixable
    .flatMap((r) => (r.fields || []).map((f) => [r.id, f]))
    .map(
      ([id, f]) =>
        `<div class="row"><span class="mono">${h(id)} · ${h(f)}</span><button type="button" data-except="${h(id)}" data-field="${h(f)}" data-route="${h(e.route)}">Create exception</button></div>`,
    )
    .join("");
  return `<section class="crsEvidence">
    <h3>OWASP CRS evidence</h3>
    ${note ? `<p>${note}</p>` : ""}
    ${score == null ? "" : pair(response ? "Outbound anomaly score" : "Inbound anomaly score", score)}
    ${pair(observed ? "Rule that would have blocked" : "Blocking rule", blocking_rule)}
    ${observed ? "" : strikes}
    ${
      rules.length
        ? table(
            operator ? ["Rule", "Category", "Severity", "Field"] : ["Rule", "Category", "Severity"],
            rules.map(
              (r) =>
                `<tr><td class="mono">${h(r.id)}</td><td>${h(r.category)}</td><td>${h(severity[r.severity])}</td>${operator ? `<td class="mono wrap">${h(r.fields?.join(", ") || "—")}</td>` : ""}</tr>`,
            ),
          )
        : '<p class="muted">Individual rule details unavailable.</p>'
    }
    ${exceptions && `<details><summary>Correct a false block</summary>${exceptions}</details>`}
  </section>`;
}
function inventoryView(data) {
  const counts = (groups) =>
    Object.entries(groups)
      .map(([label, n]) => h(label) + " " + num(n))
      .join(" · ") || "—";
  const rows = data.entries.map(({ template, owner, registered, route, stats }) =>
    `<tr><td><b>${h(template)}</b><small>${h(route)} · ${h(owner || "No owner")}</small></td>
    <td>${registered ? (stats.requests ? badge("observed", "Registered") : "Unseen") : badge("limited", "Unknown")}</td>
    <td>${num(stats.requests)}</td><td>${counts(stats.methods)}<small>${counts(stats.media)}</small></td>
    <td>${counts(stats.statuses)}</td><td>${stamp(stats.last_seen)}</td></tr>`,
  );
  return `<section class="card"><h2>${plural(data.classified, "classified request")}</h2>
    <p>${num(data.unknown)} on unknown paths · ${num(data.unavailable)} without classification</p>
    <p class="muted">Current configuration only. Unknown paths of the same depth share a row. The last group includes five or more segments. Registration does not enforce a schema.</p></section>
    <section class="card tableCard"><div class="bar"><h2>Endpoints</h2><small>${h(site.host)}</small></div>
    ${table(["Path and owner", "Inventory", "Requests", "Method and media", "Responses", "Last seen"], rows)}</section>`;
}

function botAnalytics({ groups }) {
  const total = groups.reduce((sum, g) => sum + g.total, 0);
  const unlisted = groups.find((g) => g.source === "unlisted")?.total || 0;
  const denied = groups.reduce((sum, g) => sum + g.denied, 0);
  const ai = groups.reduce((sum, g) => sum + (g.ai_provider ? g.total : 0), 0);
  const cards = [
    ["Recorded bot traffic", total, "all"],
    ["Publisher IP match", total - unlisted, "listed"],
    ["No list match", unlisted, "unlisted"],
    ["Denied", denied, "denied"],
  ];
  return `<div class="metrics">${cards.map(([label, value, key]) => `<button class="card metric botMetric" data-crawler="${key}"><span>${label}</span><strong>${num(value)}</strong><small>Explore requests →</small></button>`).join("")}</div>
 <section class="card"><h2>AI provider networks</h2>
 <p>${num(ai)} requests matched published IP ranges from OpenAI, Anthropic or Perplexity. An address match alone cannot confirm the software or purpose of a request.</p></section>
 <section class="card tableCard"><div class="bar"><h2>Recorded crawler sources</h2><button class="link" data-group="bots">View IP lists</button></div>
 ${
   groups.length
     ? table(
         ["Source", "Requests", "Clients", "Denied", "Latest request"],
         groups.map(
           (g) =>
             `<tr><td><button class="link" data-crawler="${h(g.source)}">${h(g.source === "unlisted" ? "No list match" : g.label)}</button> ${g.ai_provider ? badge("observed", "AI provider") : ""}</td><td>${num(g.total)}</td><td>${num(g.clients)}</td><td>${num(g.denied)}</td><td>${stamp(g.last)}</td></tr>`,
         ),
       )
     : empty("bots", "No recorded bot activity in this period.")
 }</section>
 <small>Includes requests with a recorded crawler IP list or a bot filter decision. Other rules can take priority. Each request appears once.</small>`;
}
function lookupForm() {
  drawer(
    "IP lookup",
    `<form id="lookup" class="stack">
 <p>Check current IP lists, local network data and bans for ${h(site.host)}.</p>
 <label>IPv4 or IPv6 address<input required name="address" autocomplete="off" maxlength="45" spellcheck="false"></label>
 <button class="primary">Look up address</button></form>`,
  );
}
function ipEvidence({ address, intel, ban_seconds }) {
  if (!address)
    return operator ? "<p>The one-hour address record is unavailable.</p>" : "";
  const field = (key, value) =>
    value ?? (intel.databases[key] ? "No match" : "Database not loaded");
  return `<section>
 ${pair("Address", address)}
 ${pair("Site ban", ban_seconds == null ? "Status unavailable" : ban_seconds > 0 ? "Active · " + num(ban_seconds) + "s remaining" : "No active ban")}
 ${
   intel
     ? `${pair("Country", field("country", intel.country))}${pair("ASN", field("asn", intel.asn))}${intel.organization ? pair("Network organization", intel.organization) : ""}
 ${pair("Current feed matches", intel.active ? intel.sources.map((s) => s.label).join(", ") || "No match" : "No active feeds")}
 <small>Checked ${stamp(intel.checked * 1000)} against ${num(intel.active)} active feeds. Results may differ from earlier requests.</small>`
     : "<p>Current IP intelligence unavailable.</p>"
 }
 </section>
 <div class="cluster">${ban_seconds === 0 ? `<button class="danger" data-ban="${h(address)}">Ban IP</button>` : ""}
 ${intel?.sources.length ? `<button data-mistake="${h(address)}" data-lists="${h(JSON.stringify(intel.sources))}">Report a wrong match</button>` : ""}</div>`;
}
function mistakeForm({ mistake, lists }) {
  const sources = Object.fromEntries(JSON.parse(lists).map((s) => [s.id, s.label]));
  drawer(
    "Report a wrong match",
    `<form id="mistakeForm" class="stack" data-address="${h(mistake)}">
 <p>Record that a list names a legitimate client of ${h(site.host)}. This helps you judge the list and changes no traffic. The address is not stored. To let this client through, add a filter exception under Security policies.</p>
 <label>List<select name="source">${options(sources)}</select></label>
 <label>What is wrong?<input name="note" required maxlength="240"></label>
 <button class="primary">Report</button></form>`,
  );
}
async function investigate(reference) {
  const c = await api(path("/clients/" + encodeURIComponent(reference)));
  drawer(
    "Client activity",
    `<div class="stack">
 <div><h3>${h(site.host)} · Last 7 days</h3>
 ${c.cutoff ? `<p>Storage limit reached. Of the records through ${stamp(c.cutoff)}, only those with CRS evidence remain.</p>` : ""}
 ${pair("Client reference", reference)}${pair("Retained requests", num(c.total))}${pair("Denied", num(c.denied))}
 ${pair("Confirmed CRS blocks", num(c.crs))}${pair("Active incidents", num(c.incidents))}
 ${pair("First seen", stamp(c.first))}${pair("Last seen", stamp(c.last))}</div>
 ${ipEvidence(c)}
 <section><h3>Latest requests</h3>
 ${c.events
   .map(
     (
       e,
     ) => `<div class="row"><div><button class="link" data-request="${h(e.request_id)}">${stamp(e.at)}</button>
 <small>${h(e.method)} ${h(routeName(e.route))} · ${h(reasons[e.reason] || e.reason)}${e.state ? " · " + h(actionNames[e.state]) : ""}</small></div>${badge(e.action, e.status)}</div>`,
   )
   .join("")}</section>
 <button data-client="${h(reference)}">All related requests</button></div>`,
  );
}

function decidedBy(e) {
  const current = e.generation === snapshot?.generation;
  return `<section class="crsEvidence"><h3>Decided by</h3>
    ${
      e.revision
        ? `<div class="row"><span class="muted">Policy revision</span><button class="link" data-version="${h(e.revision)}">Revision ${h(e.revision)}${snapshot && e.revision === snapshot.revision ? " · current" : ""}</button></div>`
        : pair("Policy revision", e.generation ? "None · no policy check was completed" : "Unknown")
    }
    ${pair("Configuration", e.generation ? e.generation + (current ? " · current" : " · earlier") : "Unknown")}
    ${pair("Gateway engine", e.engine || "Unknown")}</section>`;
}
function inspect(e) {
  const actions = `<div class="cluster actions">
 ${e.client ? `<button data-investigate="${h(e.client)}">Investigate client</button><button data-client="${h(e.client)}">Related requests</button>` : ""}
 ${e.address && operator ? `<button class="danger" data-ban="${h(e.address)}">Ban IP</button>` : ""}</div>`;
  drawer(
    e.state ? "Incident review" : "Request details",
    `<div class="stack">
 ${
   e.at
     ? `<div class="bar">${badge(e.action)}<span>${stamp(e.at)}</span></div>
 <div>${pair("Site", site.host)}${pair("Route", e.method + " " + routeName(e.route))}${pair("Reason", reasons[e.reason])}${e.rule_id ? pair("Firewall rule", e.rule_id) : ""}${e.bot_source ? pair("Published crawler IP list", e.bot_source) : e.reason === "bots" ? pair("Crawler IP list", "No confirmed match") : ""}${e.country ? pair("Recorded country", countryName(e.country)) : ""}${pair("HTTP status", e.status)}${pair("Duration", e.ms + " ms")}${pair("Client reference", e.client)}${e.address ? pair("Peer IP", e.address) : ""}${pair("Request ID", e.request_id)}</div>${decidedBy(e)}${riskEvidence(e)}${crsEvidence(e)}${actions}`
     : pair("Expired request", e.request_id)
 }
 ${operator ? incidentForm(e) : e.state ? `<p>${h(e.note)}</p>` : ""}</div>`,
  );
}
function incidents(rows) {
  return `<section class="card tableCard"><div class="bar"><h2>${closed ? "Resolved" : "Active"} incidents</h2><button class="link" data-page="events">Review requests ${icon("arrow")}</button></div>
 ${
   !rows.length
     ? empty(
         "incidents",
         closed
           ? "No resolved incidents."
           : "No active incidents. Open a request to start an investigation.",
       )
     : table(
         ["Updated", "Status", "Reason", "Notes", ""],
         rows
           .slice(0, 50)
           .map(
             (e, i) =>
               `<tr data-event="${i}"><td>${stamp(e.updated)}</td><td>${badge(e.state)}</td><td>${h(reasons[e.reason] || "Request expired")}</td><td class="wrap">${h(e.note || "—")}</td><td><button class="link">Review ${icon("arrow")}</button></td></tr>`,
           ),
       )
 }</section>${pagination(rows.length > 50, offset)}`;
}

function bans(rows) {
  return `<section class="card tableCard"><div class="bar"><h2>Active bans</h2><small>Expires automatically · ${h(site.host)}</small></div>
 ${
   rows.length
     ? table(
         ["IP address", "Expires", "Operator note", ""],
         rows
           .slice(0, 50)
           .map(
             (r) =>
               `<tr><td class="mono">${h(r.network || r.address)}</td><td>${stamp(r.expires * 1000)}</td><td class="wrap">${h(r.note || "—")}</td><td><button class="link" data-lift="${h(r.address)}">Lift ban</button></td></tr>`,
           ),
       )
     : empty("bans", "No active manual bans for this site.")
 }</section>${pagination(rows.length > 50, offset)}`;
}
function banForm(ip) {
  drawer(
    "Ban an IP",
    `<form id="ban" class="stack"><p>Block new requests to <strong>${h(site.host)}</strong>. Check for shared addresses before blocking a gateway or office network. An IPv6 ban covers the whole /64 network.</p>
 <label>IP address<input name="address" required value="${h(ip)}" maxlength="45" placeholder="192.0.2.50" pattern="[0-9a-fA-F:.]+"></label>
 <label>Duration<select name="seconds">${options({ 900: "15 minutes", 3600: "1 hour", 86400: "1 day", 604800: "7 days", 2592000: "30 days" }, "3600")}</select></label>
 <label>Reason<textarea name="note" maxlength="160" required placeholder="Why are you blocking this address?"></textarea></label>
 <button class="danger">Ban IP</button></form>`,
  );
}
function audit(rows) {
  return `<section class="card tableCard"><div class="bar"><h2>Operator actions</h2><small>90-day retention</small></div>
 ${
   rows.length
     ? table(
         ["Time", "Account", "Operation", "Subject", "Details"],
         rows
           .slice(0, 50)
           .map(
             (e) =>
               `<tr><td>${stamp(e.at)}</td><td>${h(e.actor || "—")}</td><td>${h(e.operation)}</td><td class="mono">${h(e.subject)}</td><td class="wrap">${h(e.detail || "—")}</td></tr>`,
           ),
       )
     : empty("audit", "No operator changes recorded yet.")
 }</section>${pagination(rows.length > 50, history.length)}`;
}
function accountActivity(rows) {
  const detail = (e) =>
    e.latest
      ? `${e.detail} · ${num(e.attempts)} ${e.attempts === 1 ? "attempt" : "attempts"}, latest ${stamp(e.latest)}`
      : e.detail || "—";
  return `<section class="card tableCard"><div class="bar"><h2>Account activity</h2><small>All sites · 90-day retention</small></div>
 ${
   rows.length
     ? table(
         ["Time", "Account", "Event", "Details"],
         rows
           .slice(0, 50)
           .map(
             (e) =>
               `<tr><td>${stamp(e.at)}</td><td>${h(e.account || "Unknown")}</td><td>${h(e.operation)}</td><td class="wrap">${h(detail(e))}</td></tr>`,
           ),
       )
     : empty("audit", "No sign-ins or account changes recorded yet.")
 }</section>${pagination(rows.length > 50, history.length)}`;
}
function feedList(data) {
  const items = Object.entries(data.sources);
  const groups = {
    malicious: "Malicious IPs",
    proxy: "Proxies",
    tor: "Tor",
    vpn: "VPNs",
    bots: "Bots",
  };
  const selected = filters.group;
  const enabled = items.filter(([, s]) => s.enabled);
  const active = enabled.filter(([, s]) => s.active);
  const count = (key) =>
    active.filter(([, s]) => !key || key === s.group).length;
  const category = (key, label) =>
    `<button data-group="${key}" aria-pressed="${(selected || "") === key}">${h(label)} <b>${count(key)}</b></button>`;
  const cadence = (seconds) =>
    seconds < 3600 ? seconds / 60 + " min" : seconds / 3600 + " h";
  const when = (t) => (t ? stamp(t * 1000) : "—");
  const { matches, reports } = data.usage;
  const rows = items
    .filter(([, s]) => !selected || s.group === selected)
    .map(([key, s]) => {
      const { held, suspended, pinned } = s.review || {};
      const waiting = held && !held.rejected;
      const state = !s.enabled
        ? "Disabled"
        : suspended
          ? "Suspended"
          : s.active
            ? waiting
              ? "Held"
              : s.error
                ? "Cached"
                : pinned
                  ? "Restored"
                  : "Active"
            : s.fresh
              ? "Unconfirmed"
              : s.updated
                ? "Expired"
                : s.error
                  ? "Unavailable"
                  : "Pending";
      const mode = snapshot.policy.filters[s.group];
      const used = matches?.sources?.[key];
      const unique =
        s.quality && s.ranges
          ? Math.round((s.quality.unique / s.ranges) * 100) + "% unique"
          : "—";
      return `<tr><td><b>${h(s.label)}</b><small>${h(groups[s.group])} · ${h(key)}</small></td>
      <td>${badge(!s.enabled || suspended ? "off" : s.active && !s.error && !waiting ? "ok" : "warning", state)}
      ${s.error ? `<small>${h(s.error)}</small>` : waiting ? "<small>New version needs review</small>" : ""}</td>
      <td>${num(s.ranges)}<small>${unique}</small></td>
      <td>${s.group === "bots" ? "—" : matches ? num(used?.matched ?? 0) : "Unknown"}<small>${reports[key] ? plural(reports[key], "mistake") + " reported" : ""}</small></td>
      <td title="Last change to ranges · ${when(s.changed)}">${when(s.updated)}
      <small>${s.published ? "Source · " + when(s.published) : "Changed · " + when(s.changed)}</small></td>
      <td>${suspended ? "Not checked" : when(s.next_check)}<small>${cadence(s.interval)} interval</small></td>
      <td>${badge(mode === "block" ? "blocked" : mode === "observe" ? "observed" : "off", mode)}</td>
      <td><button data-feed="${h(key)}">Details</button></td></tr>`;
    });
  return `<section class="card tableCard feedPanel"><div class="bar"><h2>Reputation sources</h2>
    ${badge(enabled.length && active.length === enabled.length && !active.some(([, s]) => s.error) ? "ok" : "warning", enabled.length ? active.length + " of " + enabled.length + " loaded" : "Downloads disabled")}</div>
    <div class="categories">${
      category("", "All") +
      Object.entries(groups)
        .map(([k, v]) => category(k, v))
        .join("")
    }</div>
    ${table(["Source", "Agent status", "Ranges", "Matches here", "Last verified", "Next check", "Site policy", ""], rows)}</section>
    <p>Active sources are confirmed by the agent. Cached sources still apply while the download retries. Matches count requests to this site${matches ? " since " + when(matches.since) : ""}, up to the first filter that blocks. A site policy can observe or ignore matches even when the source is active.</p>`;
}
const holdReasons = {
  growth: "It has far more entries.",
  coverage: "It covers far more addresses.",
  shrinkage: "It lost most of its entries.",
  replacement: "Almost none of the former entries are left.",
};
// Everyone who operates every site can decide about a list. The server checks this again.
const decides = () => session.activity;
function feedDetails(key, data) {
  const s = data.sources[key],
    q = s.quality,
    used = data.usage.matches?.sources?.[key],
    { held, versions = [], pinned, suspended } = s.review || {};
  const when = (t) => (t ? stamp(t * 1000) : "—");
  const share = (n) =>
    num(n) + (s.ranges ? " · " + Math.round((n / s.ranges) * 100) + "%" : "");
  const covered = q
    ? [
        q.v4_addresses && num(q.v4_addresses) + (q.v4_addresses === 1 ? " IPv4 address" : " IPv4 addresses"),
        q.v6_networks && plural(q.v6_networks, "IPv6 /64 network"),
      ]
        .filter(Boolean)
        .join(", ") || "None"
    : "Unknown";
  const overlap = Object.entries(q?.overlap || {}).sort((a, b) => b[1] - a[1]);
  const act = (action, label, version = "", kind = "") =>
    `<button type="button" class="${kind}" data-decide="${action}" data-source="${h(key)}" data-of="${h(version)}">${label}</button>`;
  const impact = (version) =>
    `<button type="button" data-impact="${h(version)}" data-source="${h(key)}">Check recent clients</button>`;
  const c = held?.change;
  return `<div class="stack">
    ${
      suspended
        ? `<section class="stack"><h3>Suspended</h3><p>Since ${when(suspended)} this list applies on no site and is not checked.</p>
        ${decides() ? act("resume", "Resume this list", "", "primary") : ""}</section>`
        : ""
    }
    ${pinned ? `<section class="stack"><h3>Former version restored</h3><p>New downloads start again ${when(pinned)}.</p>${decides() ? act("resume", "Check for a new version now") : ""}</section>` : ""}
    ${
      held
        ? `<section class="stack"><h3>${held.rejected ? "Rejected version" : "New version held"}</h3>
        <p>${held.reasons.map((r) => holdReasons[r]).join(" ")} The former list ${s.expires * 1000 > Date.now() ? "applies until " + when(s.expires) : "has expired, so this list applies nowhere"}. A normal download ends this by itself.</p>
        <div>${pair("Found", when(held.since))}${pair("Entries", num(c.before) + " → " + num(c.after))}${pair("Former entries still covered", num(c.kept))}${pair("New entries", num(c.added))}
        ${c.v4_before || c.v4_after ? pair("IPv4 addresses", num(c.v4_before) + " → " + num(c.v4_after)) : ""}${c.v6_before || c.v6_after ? pair("IPv6 /64 networks", num(c.v6_before) + " → " + num(c.v6_after)) : ""}</div>
        <div class="cluster">${impact(held.id)}${decides() ? act("accept", "Accept new version", held.id, "primary") + (held.rejected ? "" : act("reject", "Keep former list", held.id)) : ""}</div>
        <div data-result="${h(held.id)}" aria-live="polite"></div></section>`
        : ""
    }
    <section><h3>Quality</h3>
    ${pair("Coverage", covered)}
    ${q ? pair("On no other " + s.group + " list", share(q.unique)) + pair("Confirmed by another publisher", share(q.confirmed)) : ""}
    ${s.group === "bots" ? "" : pair("Requests matched on this site", used ? num(used.matched) + " · " + num(used.alone) + " by this list alone" : data.usage.matches ? "0" : "Unknown")}
    ${pair("Mistakes reported on this site", num(data.usage.reports[key] || 0))}
    ${
      overlap.length
        ? `<details><summary>Overlap with other lists</summary>${overlap.map(([id, n]) => pair(data.sources[id].label + (s.includes.includes(id) ? " · republished here" : data.sources[id].includes.includes(key) ? " · republishes this" : ""), share(n))).join("")}</details>`
        : ""
    }
    ${q && s.ranges ? `<details><summary>Entry sizes</summary>${Object.entries(q.prefixes).map(([size, n]) => pair(size, num(n))).join("")}</details>` : ""}</section>
    <section><h3>Origin</h3>
    ${pair("Publisher", s.publisher)}
    ${pair("License", s.license || "None stated. Check the terms of the publisher")}
    ${s.includes.length ? pair("Republishes", s.includes.map((id) => data.sources[id].label).join(", ")) : ""}
    <p><a href="${h(s.home)}" target="_blank" rel="noopener noreferrer">About this list</a></p></section>
    ${
      versions.length
        ? `<section class="stack"><h3>Former versions</h3>${versions
            .map(
              (v) =>
                `<div class="row"><div>${num(v.ranges)} entries<small>Replaced ${when(v.retired)}</small></div><div class="cluster">${impact(v.id)}${decides() ? act("restore", "Restore", v.id) : ""}</div></div><div data-result="${h(v.id)}" aria-live="polite"></div>`,
            )
            .join("")}</section>`
        : ""
    }
    ${decides() && s.enabled && !suspended ? `<section class="stack"><h3>Suspend</h3><p>Stop using this list on every site, for example when it names your customers.</p>${act("suspend", "Suspend this list", "", "danger")}</section>` : ""}
  </div>`;
}
const decisions = {
  accept: ["Accept new version", "The new version applies on every site at once."],
  reject: ["Keep former list", "The former list applies until it expires. You are asked again only if the publisher sends something else."],
  restore: ["Restore former version", "This version applies on every site and stays for a day. After that, downloads start again."],
  suspend: ["Suspend this list", "The list applies on no site until someone resumes it. This also holds after a restart."],
  resume: ["Resume downloads", "The list is checked again now."],
};
function decisionForm({ decide, source, of }) {
  const [title, effect] = decisions[decide];
  drawer(
    title,
    `<form id="feedDecision" class="stack" data-action="${h(decide)}" data-source="${h(source)}" data-of="${h(of)}">
    <p><b>${h(records.sources[source].label)}</b> · ${effect}</p>
    <label>Reason<input name="note" required maxlength="240"></label>
    <button class="primary">${title}</button></form>`,
  );
}
async function feedImpact({ impact, source }) {
  const output = document.querySelector(`[data-result="${CSS.escape(impact)}"]`);
  output.textContent = "Comparing…";
  try {
    const r = await api(path(`/feeds/${source}/preview?version=${impact}`));
    output.textContent = r.clients
      ? `Of ${plural(r.clients, "client")} seen on this site in the last hour, ${num(r.added)} would newly match and ${num(r.removed)} would no longer match.`
      : "No clients were seen on this site in the last hour.";
  } catch (err) {
    output.textContent = "Comparison unavailable. " + err.message;
  }
}
const causes = {
  not_received: "Never reached the collector",
  unverified: "Collector and gateway were both away",
  buffer_full: "Event buffer full",
  disk_error: "Event buffer disk error",
  expired: "Waited over seven days",
  unreadable: "Damaged buffer file",
  refused: "Refused by PostgreSQL",
};
const period = (gap) =>
  gap.from === gap.to
    ? stamp(gap.from * 1000)
    : stamp(gap.from * 1000) + " – " + stamp(gap.to * 1000);
function gapNotice(gaps) {
  if (!gaps?.length) return "";
  const shown = gaps.slice(-2).map((g) => period(g) + " (" + causes[g.cause].toLowerCase() + ")");
  const certain = gaps.some((g) => g.cause !== "unverified");
  return (
    `Some requests in this period ${certain ? "were not" : "may not have been"} recorded: ` +
    shown.join(", ") +
    (gaps.length > 2 ? " and " + (gaps.length - 2) + " earlier" : "") +
    "."
  );
}
function warningList(warnings) {
  if (!warnings?.length) return "";
  return `<section class="card settings"><div class="bar"><h2>Active warnings</h2>${badge("warning", num(warnings.length))}</div>
  ${warnings.map((w) => `<div class="row"><div>${h(w.summary)}<small>Since ${stamp(w.since * 1000)}</small></div></div>`).join("")}</section>`;
}
function coveragePanel(c) {
  if (!c)
    return `<section class="card settings">${heading("Event coverage", "No recent sample from the collector.")}</section>`;
  const { requests, received, missing } = c.coverage;
  const share = requests ? 100 * (1 - missing / Math.max(requests, missing)) : null;
  // Never round a loss up to a perfect score.
  const percent =
    share == null
      ? "No requests yet"
      : missing
        ? Math.min(share, 99.99).toFixed(2) + "%"
        : "100%";
  const d = c.discarded;
  return `<section class="card settings resourcePanel"><div class="bar"><h2>Event coverage</h2>${badge(missing ? "warning" : requests ? "ok" : "off", percent)}</div>
  <p>All sites. nginx counts finished requests in memory, apart from the event records, so a lost record still shows here. Totals grow for as long as the event buffer volume exists.</p>
  <div class="pair">
    <div><h3>Requests</h3>
    ${pair("Counted by the gateway", num(requests))}
    ${pair("Records received", num(received))}
    ${pair("Never recorded", num(missing))}</div>
    <div><h3>Received and not stored</h3>
    ${pair("Too large", num(d.oversized))}
    ${pair("Malformed", num(d.malformed))}
    ${pair("Unknown site", num(d.unknown_site))}
    ${pair("Duplicates ignored", num(d.duplicate))}</div>
  </div>
  <div class="pair">
    <div><h3>CRS evidence</h3>
    ${pair("Blocks stored without a rule", num(c.evidence_missing))}
    ${pair("Dropped, table full", num(c.evidence_dropped))}</div>
    <div><h3>Gateway</h3>
    ${pair("Serious nginx errors", num(c.gateway_errors))}
    <small>The collector log describes them without addresses or URLs.</small></div>
  </div>
  <h3>Periods with missing events</h3>
  ${
    c.gaps.length
      ? table(
          ["Period", "Cause", "Events", "Sites"],
          c.gaps
            .toReversed()
            .slice(0, 20)
            .map(
              (g) =>
                `<tr><td>${period(g)}</td><td>${h(causes[g.cause])}</td><td>${g.events ? num(g.events) : "Unknown"}</td><td>${h(g.sites.join(", ") || "Any")}</td></tr>`,
            ),
        )
      : "<p>None in the last seven days.</p>"
  }</section>`;
}
function enforcementPanel(resources) {
  const e = resources.agent?.enforcement;
  const g = resources.collector?.gateway;
  const mean = (t) =>
    t?.count ? (t.micros / t.count / 1000).toFixed(3) + " ms" : "—";
  const pressure = e && (e.queued > 0 || e.active >= e.limit);
  const capacity = (used, limit) =>
    limit ? num(used) + " / " + num(limit) : "Disabled";
  return `<section class="card settings resourcePanel">
  <div class="bar"><h2>Request diagnostics</h2>${
    !e
      ? badge("warning", "Agent unavailable")
      : pressure
        ? badge("warning", "At capacity")
        : badge("ok", "Capacity available")
  }</div>
  <p>All sites · Current check counts and average times since each service started.</p>
  <div class="pair">
    <div><h3>Enforcement agent</h3>
    ${pair("Active checks", e ? capacity(e.active, e.limit) : "—")}
    ${pair("Waiting checks", e ? capacity(e.queued, e.queue_limit) : "—")}
    ${pair("Admission wait", mean(e?.wait))}
    ${pair("Execution including Redis", mean(e?.execution))}
    ${pair("Redis calls together", mean(e?.redis))}
    ${pair("Ban store call", mean(e?.cache))}
    ${pair("Quota store call", mean(e?.limits))}</div>
    <div><h3>Gateway</h3>
    ${pair("Request duration", mean(g?.request))}
    ${pair("Authorization round trip", mean(g?.authorization))}
    ${pair("Round trip outside agent", mean(g?.outside_agent))}
    ${pair("Origin response", mean(g?.origin))}
    ${pair("Other request time", mean(g?.remaining))}</div>
  </div>
  <p>Other request time excludes authorization and origin time. It includes client transfers. Gateway timings are estimates with millisecond resolution.</p>
  <div class="pair">
    <div><h3>Agent failures</h3>
    ${pair("Queue full", num(e?.full))}
    ${pair("Queue deadline", num(e?.queue_timeouts))}
    ${pair("Decision deadline", num(e?.timeouts))}
    ${pair("Ban store errors", num(e?.cache_errors))}
    ${pair("Quota store errors", num(e?.limits_errors))}
    ${pair("Invalid checks", num(e?.invalid))}</div>
    <div><h3>Gateway check failures</h3>
    ${pair("Timeouts · 504", num(g?.timeouts))}
    ${pair("Bad gateway · 502", num(g?.connection_errors))}
    <small>Agent and gateway counters can overlap. A dash means no sample is available.</small></div>
  </div></section>`;
}

function age(seconds) {
  if (seconds == null) return "—";
  if (seconds < 120) return num(seconds) + " s";
  if (seconds < 7200) return num(Math.round(seconds / 60)) + " min";
  return (seconds / 3600).toFixed(1) + " h";
}
function resourcePanel(r) {
  if (session.all_sites === false) return empty("health", "Deployment metrics require access to all sites.");
  if (!r) return empty("health", "Resource samples unavailable.");
  const mib = (n) => (n == null ? "—" : (n / 1048576).toFixed(1) + " MiB");
  const duration = (n) =>
    n == null ? "Unavailable" : (n * 1000).toFixed(2) + " ms";
  const cpu = (n) => (n == null ? "—" : (n * 100).toFixed(2) + "%");
  const rows = [
    ["Enforcement agent", r.agent],
    ["Control service", r.control],
    ["Event collector", r.collector],
  ];
  const usage = (n, limit) =>
    limit && n != null
      ? `<meter min="0" max="${limit}" value="${n}" aria-label="Memory usage"></meter>${mib(n)} / ${mib(limit)}`
      : mib(n);
  const store = (name, s, note) =>
    `<div><div class="bar"><h3>${name}</h3>${badge(s ? "ok" : "warning", duration(s?.seconds))}</div>
 <small>${note}</small><div>${usage(s?.bytes, s?.limit)} memory</div>
 <div>${num(s?.evicted)} evictions · Running since ${stamp(s?.started && s.started * 1000)}</div></div>`;
  const b = r.buffer;
  return `${warningList(r.warnings)}<section class="card settings resourcePanel">
 <div class="bar"><h2>Resource usage</h2><small>All sites · ${stamp(r.measured * 1000)}</small></div>
 <p>Container totals include all sites. CPU at 100% uses one core. A dash indicates a missing sample.</p>
 <div class="resourceGrid">${rows
   .map(
     ([label, sample]) => `<div><h3>${label}</h3>
 ${sample ? `<strong>${cpu(sample.cpu_cores)} <small>CPU</small></strong><div>${usage(sample.memory_bytes, sample.limit_bytes)} memory</div><small>Sampled ${stamp(sample.at * 1000)}</small>` : badge("warning", "No recent heartbeat")}</div>`,
   )
   .join("")}</div>
 <div class="pair dependencies">
 ${store("Ban store", r.cache, "Redis cache. Bans must survive, so it never evicts.")}
 ${store("Quota store", r.limits, "Redis limits. A restart or eviction resets quotas.")}
 <div><div class="bar"><h3>PostgreSQL</h3>${badge(r.postgres_seconds == null ? "warning" : "ok", duration(r.postgres_seconds))}</div>
 <small>Control service connections</small><div>${num(r.pool_busy)} of ${num(r.pool_max)} busy · ${num(r.pool_waiting)} waiting</div></div>
 </div>
 <div class="bar"><h3>Traffic event buffer</h3>${!b ? badge("warning", "No recent sample") : b.pending ? badge("warning", num(b.pending) + " pending") : badge("ok", "Empty")}</div>
 ${b ? `<div>${usage(b.bytes, b.limit)} on disk · ${num(b.files)} of ${num(b.file_limit)} files</div>
 ${b.pending ? `<div>Oldest event waiting ${age(Math.max(0, r.measured - b.oldest))} · ${b.seconds_left == null ? "Not filling" : "Full in about " + age(b.seconds_left)}</div>` : ""}
 <div>${num(b.replayed)} replayed · ${num(b.dropped)} dropped · ${num(b.errors)} buffer errors</div>
 <small>Replay omits raw addresses.</small>` : ""}
 <small>Probe times include connection waits. They measure the control service’s connection to each dependency.</small></section>${coveragePanel(r.collection)}${enforcementPanel(r)}`;
}

function databaseStatus(data) {
  if (!data) return pair("Local IP databases", "Agent unavailable");
  const g = data.loaded;
  const version = (dbip, label, epoch) =>
    (dbip ? "DB-IP " + label + " Lite" : label) +
    " · " +
    new Date(epoch * 1000).toISOString().slice(0, 10);
  return (
    (g.country
      ? pair(
          "Country database",
          version(g.dbip_country, "Country", g.country_epoch),
        )
      : "") +
    (g.asn
      ? pair("ASN database", version(g.dbip_asn, "ASN", g.asn_epoch))
      : "") +
    (g.dbip_country || g.dbip_asn
      ? pair("DB-IP updates", data.updates ? "Automatic · monthly" : "Off")
      : "") +
    (!g.asn && !g.country ? pair("Local IP databases", "None loaded") : "")
  );
}
function clientLimits(limits) {
  const l = limits || { requests_per_second: 40, burst: 80, connections: 80 };
  return pair(
    "Limits per client",
    `${num(l.requests_per_second)} requests/s · burst ${num(l.burst)} · ${num(l.connections)} connections`,
  );
}
function pathMatching(paths) {
  if (!paths) return "";
  const aliases = Object.entries(paths.aliases).map(([a, b]) => a + " = " + b);
  return pair(
    "Path matching",
    [paths.ignore_case ? "Letter case ignored" : "Exact letter case", ...aliases]
      .join(" · "),
  );
}
function health(o, s, { feeds, resources, databases }) {
  const check = (name, ok, detail) =>
    `<div class="row"><div><h3>${h(name)}</h3><small>${h(detail)}</small></div>${badge(ok ? "ok" : "warning", ok ? "Healthy" : "Check")}</div>`;
  const rows = Object.values(feeds.sources).filter((s) => s.enabled),
    active = rows.filter((a) => a.active).length;
  return `${resourcePanel(resources)}<div class="pair">
 <section class="card settings">${heading("Service status", "Based on the latest probes and heartbeats.")}
 ${check("Gateway", o.health?.ready && o.health.probing, "Last probe · " + stamp(o.health?.probe))}
 ${check("Rust agent", s.agent_revision === s.revision, "Active revision " + (s.agent_revision ?? "unknown") + " / desired " + s.revision)}
 ${check("CRS exceptions", s.exceptions?.state === "applied", { applied: "Confirmed by the gateway", failed: "Refused by the gateway. The former ones still apply", pending: "Waiting for the gateway" }[s.exceptions?.state] || "No recent report")}
 ${check("Event collector", o.health?.collecting, "Last heartbeat · " + stamp(o.health?.beat))}
 ${check("Reputation feeds", active === rows.length && !rows.some((s) => s.error), rows.length ? active + " of " + rows.length + " loaded" + (rows.some((s) => s.error) ? " · Refresh delayed" : "") + (feeds.waiting.length ? " · " + feeds.waiting.length + " held for review" : "") : "Downloads disabled")}</section>
 <section class="card settings">${heading("Site configuration", site.host)}
 ${pair("Display name", s.profile?.name || site.host)}${pair("Responsible team", s.profile?.team || "Unassigned")}
 ${operator ? `<button id="editSite" data-revision="${s.profile?.revision || 0}" data-name="${h(s.profile?.name || "")}" data-team="${h(s.profile?.team || "")}">Edit site profile</button>` : ""}
 ${pair("CRS automatic bans", site.crs_bans ? site.crs_bans.threshold + " blocks / 15 min · " + site.crs_bans.seconds + "s to " + site.crs_bans.max_seconds + "s" : "Off · observation only")}
 ${session.all_sites === false ? "" : databaseStatus(databases)}
 ${exceptionStatus(s)}
 ${pair("Certificate ends", s.certificate_ends ? stamp(s.certificate_ends * 1000) : "No recent report")}
 ${pair("Client address", site.client_ip ? site.client_ip.header + " · " + num(site.client_ip.trusted_proxies.length) + " trusted ranges" : "Direct peer")}
 ${pathMatching(site.paths)}${clientLimits(site.client_limits)}${pair("Policy revision", s.revision)}${pair("Active bans", num(s.active_bans))}${pair("Invalid gateway records", num(o.health?.invalid))}
 ${site.routes.map((r) => pair(r.path, r.id + (r.websocket ? " · WebSocket" : " · HTTP") + " · " + (r.body_limit || site.body_limit || "1MiB") + " body")).join("")}
 <div class="row"><button data-page="policies">Review policies</button></div></section></div>`;
}
// The agent confirms a policy, and nginx itself confirms the CRS exceptions in it.
function applied(s) {
  return s.agent_revision === s.revision && s.exceptions?.state === "applied";
}
function revision(s) {
  if (applied(s)) return badge("ok", "Revision " + s.revision + " applied");
  if (s.agent_revision !== s.revision)
    return badge("warning", "Waiting for revision " + s.revision);
  return s.exceptions?.state === "failed"
    ? badge("blocked", "Gateway refused the CRS exceptions")
    : badge("warning", "Waiting for the gateway to load CRS exceptions");
}
function exceptionNotice(s) {
  const list = s.policy.crs?.exceptions || [];
  const now = Date.now() / 1000;
  const lost = (s.exceptions?.unknown_rules || []).filter((id) =>
    list.some((e) => e.rule === id && e.until > now),
  );
  return [
    s.exceptions?.state === "failed" &&
      "The gateway could not load the CRS exceptions of this policy. The former ones still apply.",
    lost.length &&
      "The installed CRS version has no rule " +
        lost.join(", ") +
        ". Review its exception.",
  ].filter(Boolean);
}
function exceptionStatus(s) {
  const now = Date.now() / 1000;
  const ends = (s.policy.crs?.exceptions || [])
    .map((e) => e.until)
    .filter((t) => t > now);
  return pair(
    "CRS exceptions",
    ends.length
      ? num(ends.length) + " active · next ends " + stamp(Math.min(...ends) * 1000)
      : "None",
  );
}
function exceptionEditor(e) {
  const month = Math.floor(Date.now() / 1000) + 30 * 86400;
  const until = new Date((e?.until || month) * 1000).toISOString().slice(0, 19);
  const ended = e?.until && e.until * 1000 <= Date.now();
  return `<article class="ruleRow exceptionRow">
    <div class="bar">
      <strong>Exception <span class="ruleNumber"></span>${ended ? " · Ended" : ""}</strong>
      ${operator ? '<button type="button" data-exception="remove">Remove</button>' : ""}
    </div>
    <div class="ruleGrid">
      <label>CRS rule<input type="number" name="exception_rule" min="911000" max="944999" required placeholder="942100" value="${h(e?.rule || "")}"></label>
      <label>Path and below<input name="exception_path" required maxlength="200" placeholder="/api/comment" value="${h(e?.path || "")}"></label>
      <label>Field<input name="exception_field" required maxlength="100" placeholder="comment or json.text" spellcheck="false" value="${h(e?.field || "")}"></label>
      <label>Ends (UTC)<input type="datetime-local" step="1" name="exception_until" required value="${until}"></label>
      <label>Owner<input name="exception_owner" required maxlength="80" value="${h(e?.owner || "")}"></label>
      <label>Reason<input name="exception_reason" required maxlength="240" value="${h(e?.reason || "")}"></label>
    </div>
  </article>`;
}
function exceptionPanel(list = []) {
  return `<section class="card settings rulePanel">
 <div class="bar"><div><h2>CRS exceptions</h2><small id="exceptionCount"></small></div>
 ${operator ? '<button type="button" data-exception="add" id="addException">Add exception</button>' : ""}</div>
 <p>Stop one CRS rule from checking one field that it blocks by mistake. All other rules still check that field, but an attack that only this rule recognizes would pass there. Use <span class="mono">comment</span> for a form or query field, <span class="mono">json.text</span> for JSON and <span class="mono">json.items[].note</span> for the first 50 items of a list. An exception ends within 90 days.</p>
 <div id="exceptionList">${list.map(exceptionEditor).join("")}</div>
 </section>`;
}
function readExceptions() {
  return Array.from(document.querySelectorAll(".exceptionRow"), (row) => {
    const value = (key) =>
      row.querySelector(`[name="exception_${key}"]`).value.trim();
    return {
      rule: Number(value("rule")),
      path: value("path"),
      field: value("field"),
      until: Date.parse(value("until") + "Z") / 1000,
      owner: value("owner"),
      reason: value("reason"),
    };
  });
}
function exceptionSummary(e) {
  if (!e) return "None";
  const end = new Date(e.until * 1000).toISOString();
  return [e.rule, e.field, e.path, "until " + end, "Owner " + e.owner, e.reason].join(" · ");
}
function syncExceptions() {
  const count = $("exceptionList").children.length;
  $("exceptionCount").textContent = count + " / 20";
  if (operator) $("addException").disabled = count >= 20;
}
$("app").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-exception]");
  if (!btn || !operator || busy) return;
  if (btn.dataset.exception === "add") {
    $("exceptionList").insertAdjacentHTML("beforeend", exceptionEditor());
    $("exceptionList").lastElementChild.querySelector("input").focus();
  } else btn.closest(".exceptionRow").remove();
  dirty = true;
  syncExceptions();
});
// A route that CRS only observes. The gateway ends this by itself.
function observationEditor(o) {
  const until = new Date((o?.until || Math.floor(Date.now() / 1000) + 86400) * 1000)
    .toISOString()
    .slice(0, 19);
  const ended = o && o.until * 1000 <= Date.now();
  const routes = {
    "": "All routes",
    ...Object.fromEntries(site.routes.map((r) => [r.id, r.path + " · " + r.id])),
  };
  return `<article class="ruleRow observationRow">
    <div class="bar">
      <strong>Observation <span class="ruleNumber"></span>${ended ? " · Ended" : ""}</strong>
      ${operator ? '<button type="button" data-observation="remove">Remove</button>' : ""}
    </div>
    <div class="ruleGrid">
      <label>Route<select name="observe_route">${options(routes, o?.route || "")}</select></label>
      <label>Ends (UTC)<input type="datetime-local" step="1" name="observe_until" required value="${until}"></label>
      <label>Owner<input name="observe_owner" required maxlength="80" value="${h(o?.owner || "")}"></label>
      <label>Reason<input name="observe_reason" required maxlength="240" value="${h(o?.reason || "")}"></label>
    </div>
  </article>`;
}
function observationPanel(list = []) {
  return `<section class="card settings rulePanel">
 <div class="bar"><h2>CRS observation</h2>
 ${operator ? '<button type="button" data-observation="add" id="addObservation">Observe a route</button>' : ""}</div>
 <p>Record what CRS would block on a route and let it reach your application. This includes real attacks and malformed requests. Bans, quotas, firewall rules and network filters still apply. An observation ends within 7 days, and CRS then blocks again by itself.</p>
 <div id="observationList">${list.map(observationEditor).join("")}</div>
 </section>`;
}
function readObservations() {
  return Array.from(document.querySelectorAll(".observationRow"), (row) => {
    const value = (key) => row.querySelector(`[name="observe_${key}"]`).value.trim();
    return {
      ...(value("route") ? { route: value("route") } : {}),
      until: Date.parse(value("until") + "Z") / 1000,
      owner: value("owner"),
      reason: value("reason"),
    };
  });
}
function observationSummary(o) {
  if (!o) return "None";
  const end = new Date(o.until * 1000).toISOString();
  return [o.route || "All routes", "until " + end, "Owner " + o.owner, o.reason].join(" · ");
}
function observing(s) {
  return (s.policy.crs?.observe || []).filter((o) => o.until * 1000 > Date.now());
}
$("app").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-observation]");
  if (!btn || !operator || busy) return;
  if (btn.dataset.observation === "add") {
    $("observationList").insertAdjacentHTML("beforeend", observationEditor());
    $("observationList").lastElementChild.querySelector("select").focus();
  } else btn.closest(".observationRow").remove();
  dirty = true;
});
function inspectionPanel(rows) {
  const button = (r, field) =>
    operator && r.rule >= 911000 && r.rule <= 944999 && field
      ? `<button type="button" data-except="${h(r.rule)}" data-field="${h(field)}" data-route="${h(r.route)}">Add exception</button>`
      : "";
  return `<section class="card tableCard"><div class="bar"><div><h2>CRS matches</h2><small>Last 7 days on this site</small></div>
 <button type="button" data-observed="1">Would have blocked</button></div>
 ${
   rows.length
     ? table(
         ["Rule", "Route", "Field", "Blocked", "Would have blocked", "Clients", "Last", ""],
         rows.map(
           (r) =>
             `<tr><td class="mono">${h(r.rule)}<small>${h(r.category)}</small></td><td class="mono">${h(routeName(r.route))}</td><td class="mono wrap">${h(r.field || "—")}</td><td>${num(r.blocked)}</td><td>${num(r.observed)}</td><td>${num(r.clients)}</td><td>${stamp(r.last)}</td><td>${button(r, r.field)}</td></tr>`,
         ),
       )
     : empty("policies", "CRS matched nothing in this period.")
 }</section>`;
}
// Open the policy with a filled-in exception. Nothing changes until it is published.
let pendingException;
function startException({ except, field, route }) {
  const found = site.routes.find((r) => r.id === route);
  const below = found?.path.replace(/[/]$/, "") || "/";
  const entry = { rule: Number(except), field, path: below };
  if (page === "policies" && $("exceptionList")) return addException(entry);
  pendingException = entry;
  go("policies");
}
function addException(entry) {
  if ($("exceptionList").children.length >= 20)
    return toast("This site already has 20 exceptions.");
  $("drawer").close();
  $("exceptionList").insertAdjacentHTML("beforeend", exceptionEditor(entry));
  const row = $("exceptionList").lastElementChild;
  row.scrollIntoView({ block: "center" });
  row.querySelector('[name="exception_path"]').focus();
  dirty = true;
  syncExceptions();
  toast("Narrow the path, then add an owner and a reason.");
}
let crawlerOptions = {};
function ruleEditor(r = {}) {
  const methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
  const expiry = r.expires
    ? new Date(r.expires * 1000).toISOString().slice(0, 19)
    : "";
  const exempt = r.action === "except";
  return `<article class="ruleRow">
    <div class="bar">
      <strong>Rule <span class="ruleNumber"></span></strong>
      ${
        operator
          ? `<div class="cluster">
        <button type="button" data-edit-rule="up">Move up</button>
        <button type="button" data-edit-rule="down">Move down</button>
        <button type="button" data-edit-rule="remove">Remove</button>
      </div>`
          : ""
      }
    </div>
    <div class="ruleGrid">
      <label>Rule ID<input name="rule_id" placeholder="review-login" required pattern="[a-z][a-z0-9\\-]{0,31}" maxlength="32" value="${h(r.id || "")}"></label>
      <label>Action<select name="rule_action">${options({ observe: "Observe", monitor: "Identify monitor (CIDR + UA)", block: "Block", except: "Exempt one filter" }, r.action || "observe")}</select></label>
      <label>Route<select name="rule_route" ${exempt ? "required" : ""}>${options({ "": "All routes", ...Object.fromEntries(site.routes.map((x) => [x.id, x.path + " · " + x.id])) }, r.route)}</select></label>
      <label>Method<select name="rule_method">${options({ "": "Any method", ...Object.fromEntries(methods.map((m) => [m, m])) }, r.method)}</select></label>
      <label>Path prefix<input name="rule_path" placeholder="/admin" maxlength="200" value="${h(r.path || "")}"></label>
      <label>Client IP or CIDR<input name="rule_network" ${r.action === "monitor" ? "required" : ""} placeholder="192.0.2.1/32" value="${h(r.network || "")}"></label>
      <label>Country code<input name="rule_country" pattern="[A-Za-z]{2}" maxlength="2" placeholder="${site.geo?.country ? "Two letters, e.g. MA" : "Database not loaded"}" ${site.geo?.country ? "" : "disabled"} value="${h(r.country || "")}"></label>
      <label>ASN<input type="number" min="1" max="4294967295" name="rule_asn" placeholder="${site.geo?.asn ? "Network number" : "Database not loaded"}" ${site.geo?.asn ? "" : "disabled"} value="${h(r.asn || "")}"></label>
      <label>Content-Type<input name="rule_content_type" placeholder="application/json" maxlength="128" value="${h(r.content_type || "")}"></label>
      <label>Accept includes<input name="rule_accept" placeholder="text/html" maxlength="128" value="${h(r.accept || "")}"></label>
      <label>User-Agent contains<input name="rule_user_agent" ${r.action === "monitor" ? "required" : ""} placeholder="Case-sensitive text" maxlength="128" value="${h(r.user_agent || "")}"></label>
      <label>Crawler IP list<select name="rule_bot_source">${options({ "": "Any client", ...crawlerOptions }, r.bot_source)}</select></label>
      <label>Expires (UTC)<input type="datetime-local" step="1" name="rule_expires" ${exempt ? "required" : ""} value="${expiry}"></label>
      <label data-exempt ${exempt ? "" : "hidden"}>Exempt filter<select name="rule_except">${options(labels, r.except || "bots")}</select></label>
      <label data-exempt ${exempt ? "" : "hidden"}>Owner<input name="rule_owner" maxlength="100" ${exempt ? "required" : ""} value="${h(r.owner || "")}"></label>
    </div>
    <small data-exempt ${exempt ? "" : "hidden"}>Specify a route, owner, expiry and client network. For Bots, a published crawler IP list can replace the network. Bans, quotas and CRS checks still apply.</small>
  </article>`;
}

function readRules() {
  return Array.from(document.querySelectorAll("#ruleList .ruleRow"), (row) => {
    const value = (key) =>
      row.querySelector(`[name="rule_${key}"]`).value || null;
    let network = value("network")?.trim() || null;
    if (network && !network.includes("/"))
      network += network.includes(":") ? "/128" : "/32";
    const action = value("action");
    return {
      id: value("id"),
      action,
      route: value("route"),
      method: value("method"),
      country: value("country")?.toUpperCase() || null,
      asn: Number(value("asn")) || null,
      path: value("path"),
      network,
      content_type: value("content_type"),
      accept: value("accept"),
      user_agent: value("user_agent"),
      bot_source: value("bot_source"),
      except: action === "except" ? value("except") : null,
      owner: action === "except" ? value("owner") : null,
      expires: value("expires")
        ? Date.parse(value("expires") + "Z") / 1000
        : null,
    };
  });
}

function ruleSummary(r) {
  if (!r) return "None";
  return [
    r.id,
    r.action,
    r.route,
    r.method,
    r.path,
    r.network,
    r.country && "Country " + r.country,
    r.asn && "AS" + r.asn,
    r.content_type && "Content-Type " + r.content_type,
    r.accept && "Accept includes " + r.accept,
    r.user_agent && "UA contains " + r.user_agent,
    r.bot_source && "IP list " + r.bot_source,
    r.except,
    r.owner && "Owner " + r.owner,
    r.expires && new Date(r.expires * 1000).toISOString(),
  ]
    .filter(Boolean)
    .join(" · ");
}

function syncRuleButtons() {
  const rows = Array.from($("ruleList").children);
  $("ruleCount").textContent = rows.length + " / 64";
  if (!operator) return;
  $("addRule").disabled = rows.length >= 64;
  rows.forEach((row, i) => {
    row.querySelector('[data-edit-rule="up"]').disabled = i === 0;
    row.querySelector('[data-edit-rule="down"]').disabled =
      i === rows.length - 1;
  });
}

$("app").addEventListener("click", (e) => {
  const btn = e.target.closest("[data-edit-rule]");
  if (!btn || !operator || busy) return;
  const row = btn.closest(".ruleRow");
  const list = $("ruleList");
  switch (btn.dataset.editRule) {
    case "add":
      list.insertAdjacentHTML("beforeend", ruleEditor());
      list.lastElementChild.querySelector('[name="rule_id"]').focus();
      break;
    case "remove":
      row.remove();
      break;
    case "up":
      list.insertBefore(row, row.previousElementSibling);
      break;
    case "down":
      list.insertBefore(row.nextElementSibling, row);
      break;
  }
  dirty = true;
  syncRuleButtons();
});
$("app").addEventListener("change", (e) => {
  if (!e.target.matches('.ruleRow [name="rule_action"]')) return;
  const row = e.target.closest(".ruleRow");
  const exempt = e.target.value === "except";
  for (const key of ["network", "user_agent"])
    row.querySelector(`[name="rule_${key}"]`).required = e.target.value === "monitor";
  row.querySelectorAll("[data-exempt]").forEach((el) => (el.hidden = !exempt));
  for (const key of ["expires", "owner", "route"])
    row.querySelector(`[name="rule_${key}"]`).required = exempt;
});

const defenseDefaults = {
  mode: "off",
  threshold: 60,
  attack_until: 0,
  routes: [],
};
function defenseEditor(d = defenseDefaults) {
  const active = d.attack_until * 1000 > Date.now();
  const timers = {
    off: "Off",
    ...(active ? { keep: "Keep until " + stamp(d.attack_until * 1000) } : {}),
    short: "15 minutes",
    hour: "1 hour",
    extended: "4 hours",
  };
  return `<section class="card settings rulePanel">
 ${heading("Browser protection", "Start in Observe to see risk scores in Traffic explorer. Choose routes intended for browsers only.")}
 <div class="ruleGrid">
 <label>Risk scoring<select id="defenseMode">${options({ off: "Off", observe: "Observe", challenge: "Challenge" }, d.mode)}</select></label>
 <label>Challenge threshold<input type="number" id="defenseThreshold" required min="1" max="100" value="${d.threshold}"></label>
 <label>Under Attack<select id="attackDuration">${options(timers, active ? "keep" : "off")}</select></label>
 </div>
 <h3>Protected routes</h3>
 <div class="defenseRoutes">${
   site.routes
     .filter((r) => !r.websocket)
     .map(
       (r) =>
         `<label><input type="checkbox" name="defenseRoute" value="${h(r.id)}" ${d.routes.includes(r.id) ? "checked" : ""}>${h(r.path)} · ${h(r.id)}</label>`,
     )
     .join("") || "No eligible HTTP routes"
 }</div>
 <p>Challenge mode checks HTML GET requests at or above the threshold. Other requests at that score require an existing browser pass. Under Attack halves quotas and requires a pass on all selected routes until expiry, even when scoring is off.</p>
 </section>`;
}
function riskEvidence({ risk }) {
  if (!risk) return "";
  const labels = {
    no_agent: "Missing user agent",
    bot: "Bot filter",
    network: "Proxy, VPN or Tor",
    malicious: "Malicious network",
    high_usage: "At least 75% of quota used",
    half_usage: "At least half of quota used",
    recent_limit: "Recently rate limited",
    recent_crs: "Recent CRS block",
    under_attack: "Under Attack mode",
  };
  return `<section class="crsEvidence"><h3>Browser protection</h3>${pair("Risk score", risk.score + " / 100")}${pair("Threshold", risk.threshold)}${pair("Signals", risk.signals.map((k) => labels[k] || k).join(", ") || "None")}${pair("Browser pass", risk.cleared ? "Verified" : "No pass applied")}</section>`;
}
function trialPanel(t) {
  if (!t) return "";
  const report = t.report;
  const totals = report?.totals;
  const ready = totals?.sampled && (!t.canary || report.active);
  const stage = !t.canary
    ? "Live shadow"
    : report?.paused
      ? "Canary paused"
      : report?.active
        ? "5% canary"
        : "Canary awaiting confirmation";
  return `<section class="card stack">
    <div class="bar"><h2>${stage}</h2><small>Ends ${stamp(t.ends * 1000)}</small></div>
    <p>Only requests allowed by the current agent are sampled. ${t.canary ? "While active, these rules block matches for approximately 5% of client IPs." : "These additions do not block traffic."} Publishing a policy ends this trial.</p>
    ${report?.paused ? `<p role="status">${h(report.paused)}. Stop this trial and start a new shadow to try again.</p>` : ""}
    ${
      totals
        ? `<strong>${num(totals.sampled)} sampled · ${num(report.skipped)} skipped${t.canary ? " · " + num(report.enforced) + " blocked" : ""}</strong>
      ${t.rules.map((r) => pair(ruleSummary(r), num(totals.matches[r.id] ?? 0) + (totals.matches[r.id] === 1 ? " match" : " matches"))).join("")}
      <details><summary>Matches by route</summary>${
        Object.entries(totals.routes)
          .map(([id, n]) => pair(routeName(id), num(n)))
          .join("") || "<p>No matches yet.</p>"
      }</details>`
        : "<p>Waiting for a current agent report.</p>"
    }
    ${operator && ready ? `<button type="button" id="approveTrial">${t.canary ? "Review promotion" : "Review 5% canary"}</button>` : ""}
    ${operator ? '<button type="button" id="stopTrial">Stop trial</button>' : ""}
  </section>`;
}

function refreshTrial(t) {
  const panel = $("trialPanel");
  const expanded = panel.querySelector("details")?.open;
  panel.hidden = !t;
  panel.innerHTML = trialPanel(t);
  if (expanded && panel.querySelector("details"))
    panel.querySelector("details").open = true;
  if ($("approveTrial")) $("approveTrial").onclick = () => approveTrial(t);
  if ($("stopTrial"))
    $("stopTrial").onclick = () =>
      task(async () => {
        if (dirty && !confirm("Discard unsaved changes and stop this trial?"))
          return;
        await save(
          "/trial",
          "POST",
          { action: "stop", token: t.token },
          "Trial stop submitted.",
        );
      });
}

function approveTrial(t) {
  if (dirty && !confirm("Discard unsaved changes and review the trial?"))
    return;
  const title = t.canary ? "Publish for all clients" : "Start 5% canary";
  drawer(
    title,
    `<form id="trialApproval" class="stack">
    <p>${h(site.host)} · Revision ${t.revision}</p>
    <p>${
      t.canary
        ? "Append these rules to the site's policy for every client. This creates a new revision."
        : "Apply these rules to approximately 5% of client IPs for up to 15 minutes. Existing protections stay active."
    }</p>
    ${t.rules.map((r) => `<div>${h(ruleSummary(r))}</div>`).join("")}
    <label>Reason for approval<input name="note" required maxlength="240"></label>
    <button class="primary">${title}</button></form>`,
  );
  const target = t.canary ? "/trial/promote" : "/trial/canary";
  $("trialApproval").onsubmit = (event) => {
    event.preventDefault();
    event.stopPropagation();
    const note = new FormData(event.target).get("note");
    task(async () => {
      const submit = event.submitter;
      submit.disabled = true;
      submit.textContent = "Waiting for fresh telemetry…";
      try {
        await save(
          target,
          "POST",
          { token: t.token, note },
          "Approval saved. Check the applied status.",
        );
      } finally {
        submit.disabled = false;
        submit.textContent = title;
      }
    });
  };
}

function policies(s) {
  const p = s.policy;
  return `<form id="policy" class="stack"><section class="bar card"><div><h2>${h(site.host)}</h2><small>Changes apply only to this site.</small></div><span id="revision">${revision(s)}</span></section>
 <div id="trialPanel" hidden></div>
 <fieldset ${operator ? "" : "disabled"}><div class="pair">
 <section class="card settings">${heading("Network filters", "Observe logs matches without blocking requests.")}
 ${Object.entries(labels)
   .map(
     ([
       id,
       label,
     ]) => `<div class="row"><div><h3>${label}</h3></div><select id="mode-${id}" aria-label="${label}">${options({ block: "Block", observe: "Observe", off: "Off" }, p.filters[id])}</select></div>
 <details><summary>Custom ranges (${p.networks[id]?.length || 0})</summary><label>One IP address or CIDR per line<textarea id="nets-${id}" spellcheck="false" placeholder="192.0.2.0/24">${h(p.networks[id]?.join("\n"))}</textarea></label></details>`,
   )
   .join("")}
 <div class="row"><div><h3>Malicious IP confirmations</h3><small>Below this, a match is only observed</small></div><select id="confirmations" aria-label="Publishers that must list an address">${options({ 1: "1 publisher", 2: "2 publishers", 3: "3 publishers" }, String(p.confirmations || 1))}</select></div></section>
 <section class="card settings">${heading("Route limits", "Rolling quotas per IPv4 address or IPv6 /64 across all methods.")}
 ${site.routes
   .map(
     (
       r,
     ) => `<div class="row"><div><h3 class="mono">${h(r.path)}</h3><small>${h(r.id)}</small></div>
 <label>Requests<input id="n-${r.id}" type="number" min="1" max="10000" value="${p.quotas[r.id].requests}" required></label>
 <label>Seconds<input id="s-${r.id}" type="number" min="1" max="3600" value="${p.quotas[r.id].seconds}" required></label></div>`,
   )
   .join("")}
 </section></div>
 ${defenseEditor(p.defense)}
 <section class="card settings rulePanel">
 <div class="bar"><div><h2>Firewall rules</h2><small id="ruleCount"></small></div>
 ${operator ? '<button type="button" data-edit-rule="add" id="addRule">Add rule</button>' : ""}</div>
 <p>All conditions in a rule must match. Blocks take priority. Otherwise, the first matching rule applies.</p>
 <div id="ruleList">${(p.rules || []).map(ruleEditor).join("")}</div>
 </section>
 ${exceptionPanel(p.crs?.exceptions)}
 ${observationPanel(p.crs?.observe)}</fieldset>
 ${inspectionPanel(s.inspection)}
 ${operator ? '<section class="bar card"><small>Publish creates a new revision. Previous versions are available in history.</small><div class="cluster"><button type="button" data-page="policies">Discard</button><button class="primary">Review changes</button></div></section>' : ""}
 </form>`;
}
function editedPolicy() {
  const p = structuredClone(snapshot.policy);
  p.rules = readRules();
  const exceptions = readExceptions(),
    observe = readObservations();
  p.crs = {};
  if (exceptions.length) p.crs.exceptions = exceptions;
  if (observe.length) p.crs.observe = observe;
  if (!Object.keys(p.crs).length) delete p.crs;
  const confirmations = Number($("confirmations").value);
  if (confirmations > 1) p.confirmations = confirmations;
  else delete p.confirmations;
  const duration = $("attackDuration").value;
  const seconds = { short: 900, hour: 3600, extended: 14400 }[duration];
  const routes = Array.from(
    document.querySelectorAll('[name="defenseRoute"]:checked'),
    (el) => el.value,
  );
  const mode = $("defenseMode").value;
  const attack_until =
    duration === "keep"
      ? p.defense.attack_until
      : seconds
        ? Math.floor(Date.now() / 1000) + seconds
        : 0;
  if ((mode !== "off" || attack_until) && !routes.length)
    throw Error("Select at least one browser route.");
  p.defense = {
    mode,
    threshold: $("defenseThreshold").valueAsNumber,
    routes,
    attack_until,
  };
  for (const group of Object.keys(labels)) {
    p.filters[group] = $("mode-" + group).value;
    const ranges = $("nets-" + group)
      .value.split(/\s+/)
      .filter(Boolean);
    if (ranges.length) p.networks[group] = ranges;
    else delete p.networks[group];
  }
  for (const { id } of site.routes)
    p.quotas[id] = {
      requests: $("n-" + id).valueAsNumber,
      seconds: $("s-" + id).valueAsNumber,
    };
  return p;
}
function differences(old, p) {
  const rows = [];
  const a = old.defense ?? defenseDefaults,
    b = p.defense ?? defenseDefaults;
  const until = (t) => (t * 1000 > Date.now() ? stamp(t * 1000) : "Off");
  for (const [label, from, to] of [
    ["Risk scoring", a.mode, b.mode],
    ["Challenge threshold", a.threshold, b.threshold],
    [
      "Protected routes",
      a.routes.slice().sort().join(", ") || "None",
      b.routes.slice().sort().join(", ") || "None",
    ],
    ["Under Attack until", until(a.attack_until), until(b.attack_until)],
  ])
    if (from !== to) rows.push(pair(label, from + " → " + to));
  for (
    let i = 0;
    i < Math.max(old.rules?.length || 0, p.rules?.length || 0);
    i++
  ) {
    const before = ruleSummary(old.rules?.[i]),
      after = ruleSummary(p.rules?.[i]);
    if (before !== after)
      rows.push(pair("Rule " + (i + 1), before + " → " + after));
  }
  const former = old.crs?.exceptions || [],
    next = p.crs?.exceptions || [];
  for (let i = 0; i < Math.max(former.length, next.length); i++) {
    const before = exceptionSummary(former[i]),
      after = exceptionSummary(next[i]);
    if (before !== after)
      rows.push(pair("CRS exception " + (i + 1), before + " → " + after));
  }
  const watched = old.crs?.observe || [],
    watch = p.crs?.observe || [];
  for (let i = 0; i < Math.max(watched.length, watch.length); i++) {
    const before = observationSummary(watched[i]),
      after = observationSummary(watch[i]);
    if (before !== after)
      rows.push(pair("CRS observation " + (i + 1), before + " → " + after));
  }
  const publishers = (v) => plural(v.confirmations || 1, "publisher");
  if (publishers(old) !== publishers(p))
    rows.push(pair("Malicious IP confirmations", publishers(old) + " → " + publishers(p)));
  for (const [id, label] of Object.entries(labels)) {
    if (old.filters[id] !== p.filters[id])
      rows.push(pair(label, old.filters[id] + " → " + p.filters[id]));
    const a = old.networks[id] || [],
      b = p.networks[id] || [];
    if (a.join() !== b.join())
      rows.push(
        pair(
          label + " ranges",
          (a.join(", ") || "None") + " → " + (b.join(", ") || "None"),
        ),
      );
  }
  const fmt = (v) => (v ? v.requests + " per " + v.seconds + "s" : "Unset");
  for (const id of Object.keys(p.quotas)) {
    if (fmt(old.quotas[id]) !== fmt(p.quotas[id]))
      rows.push(
        pair("Quota · " + id, fmt(old.quotas[id]) + " → " + fmt(p.quotas[id])),
      );
  }
  return rows.join("");
}
function previewResults(result) {
  if (!result.sample) return "<p>No traffic recorded for this site yet.</p>";
  const impact = (x) =>
    `${x.added} new · ${x.removed} removed · ${x.unchanged} unchanged · ${x.unknown} unknown`;
  const missing = {
    policy_context: "policy check or matching configuration",
    network: "client IP",
    bot_source: "crawler list membership",
    user_agent: "user agent",
    content_type: "content type",
  };
  const rules = (items) =>
    items
      .map(({ id, action, counts }) => {
        const gaps = Object.entries(counts.missing)
          .map(([key, n]) => `${missing[key] || key} (${n})`)
          .join(", ");
        return (
          pair(
            `${id} · ${action}`,
            `${counts.matched} matched · ${counts.unmatched} unmatched · ${counts.unknown} unknown`,
          ) + (gaps ? `<small>Missing evidence for ${h(gaps)}</small>` : "")
        );
      })
      .join("");
  return `<h3>Custom rule blocks</h3>
    <p>Latest ${num(result.sample)} recorded requests · Compared with revision ${result.revision}</p>
    <strong>${impact(result.blocks)}</strong>
    <p>Other protections can still change the final decision. Unknown requests lack enough evidence to compare.</p>
    <details><summary>By route</summary>
    ${Object.entries(result.routes)
      .map(([id, counts]) => pair(routeName(id), impact(counts)))
      .join("")}</details>
    ${result.candidate.length ? `<details open><summary>Draft rule matches</summary>${rules(result.candidate)}</details>` : ""}
    ${result.current.length ? `<details><summary>Current rule matches</summary>${rules(result.current)}</details>` : ""}
    <small>Rules can overlap. Missing fields may refer to the same request.</small>`;
}

let draft;
function review(p, version, routes = [], restorable = true) {
  const changes = differences(snapshot.policy, p);
  const hasRules = p.rules?.length || snapshot.policy.rules?.length;
  const extra = p.rules?.slice(snapshot.policy.rules.length) || [];
  const canTrial =
    !snapshot.trial &&
    extra.length > 0 &&
    extra.length <= 8 &&
    extra.every((r) => r.action === "block") &&
    !differences(snapshot.policy, {
      ...p,
      rules: p.rules.slice(0, snapshot.policy.rules.length),
    });
  draft = { policy: p, expected_revision: snapshot.revision };
  drawer(
    version ? "Revision " + version : "Review changes",
    `<form id="publish" class="stack">
 <p>${h(site.host)} · Compared with revision ${snapshot.revision}</p>
 ${routes.length ? `<p>${restorable ? "Adapted to the current routes" : "This revision cannot be restored"}: ${h(routes.join(", "))}</p>` : ""}
 <div>${changes || "No changes from the current policy."}</div>
 ${version ? `<details><summary>View policy</summary><pre>${h(JSON.stringify(p, null, 2))}</pre></details>` : ""}
 ${
   operator && changes && restorable
     ? `${
         hasRules
           ? `<section class="stack">
 <button type="button" id="previewRules">Preview firewall rules</button>
 <div id="previewResults" class="stack" aria-live="polite">Compare custom rules on up to 2,000 recent site events without publishing.</div></section>`
           : ""
       }
 ${canTrial ? '<button type="button" id="startTrial">Observe live for 15 minutes</button><small>Observe the new block rules without publishing. The editor will reset.</small>' : ""}
 <label>Change note<input name="note" required maxlength="240" value="${version ? "Restore revision " + version : ""}" placeholder="Reason for this update"></label>
 <button class="primary">${version ? "Restore as new revision" : "Publish changes"}</button>`
     : ""
 }</form>`,
  );
  if ($("startTrial"))
    $("startTrial").onclick = () =>
      task(() =>
        save(
          "/trial",
          "POST",
          { action: "start", draft },
          "Shadow submitted. Check the agent report.",
        ),
      );
  const button = $("previewRules");
  if (button) {
    const output = $("previewResults");
    const url = path("/preview");
    const candidate = draft;
    button.onclick = async () => {
      button.disabled = true;
      output.textContent = "Comparing recent traffic…";
      try {
        const result = await api(url, "POST", candidate);
        if (output.isConnected) output.innerHTML = previewResults(result);
      } catch (err) {
        output.textContent = "Preview unavailable. " + err.message;
      } finally {
        button.disabled = false;
      }
    };
  }
}
async function versions() {
  const rows = await api(path("/revisions"));
  drawer(
    "Revision history",
    `<p>Compare with revision ${snapshot.revision}. Restoring a previous policy creates a new revision.</p>
 ${rows.map((r) => `<div class="row"><div>Revision ${r.revision}<small>${stamp(r.created_at)}</small></div><button data-version="${r.revision}">Compare</button></div>`).join("")}`,
  );
}

let streamController,
  retryStream,
  reportData,
  reportWindow = "24h";
const lastAlerts = new Map();
function displaySample(s) {
  const node = $("pulse");
  if (!node) return;
  if (!s.collecting) {
    node.textContent = "Live traffic unavailable · Check collection status";
    return;
  }
  const event = s.latest;
  node.innerHTML = `<span class="cluster">${icon("traffic")} Last 10 seconds</span>
 <span><b>${(s.requests / 10).toFixed(1)}</b> requests/s</span>
 <span><b>${s.sent == null ? "—" : num((s.sent * 8) / 10000)}</b> kbit/s out</span>
 <span><b>${num(s.denied)}</b> denied</span>
 <span class="latest">${event ? badge(event.action, event.status) + " " + h(event.method) + " " + h(routeName(event.route)) : "No recent requests"}</span>`;
  const previous = lastAlerts.get(site.id);
  const current = s.alerts || {};
  if (previous) {
    const changed = Object.keys(current).filter(
      (k) => previous[k] !== current[k],
    );
    if (changed.length)
      toast(
        site.host +
          " · New incident for " +
          changed
            .map((k) => (k === "denied" ? "denials" : "server errors"))
            .join(" and "),
      );
  }
  lastAlerts.set(site.id, current);
}
function syncStream() {
  clearTimeout(retryStream);
  streamController?.abort();
  if (!token || page !== "overview" || !live || document.hidden) {
    if ($("pulse")) $("pulse").textContent = "Live traffic paused";
    return;
  }
  streamController = new AbortController();
  readStream(streamController.signal);
}
async function readStream(signal) {
  const node = $("pulse");
  if (!node) return;
  node.textContent = "Connecting to live traffic…";
  let watchdog;
  try {
    const arm = () => {
      clearTimeout(watchdog);
      watchdog = setTimeout(() => {
        if (!signal.aborted) syncStream();
      }, 12000);
    };
    arm();
    const res = await fetch("/v1/" + path("/live"), {
      headers: { Authorization: "Bearer " + token },
      cache: "no-store",
      signal,
    });
    if (res.status === 401 && token) return signedOut();
    if (
      !res.ok ||
      !res.headers.get("Content-Type")?.startsWith("text/event-stream")
    )
      throw Error();
    const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
    let buffer = "";
    while (!signal.aborted) {
      const { done, value } = await reader.read();
      if (signal.aborted) return;
      if (done) break;
      buffer += value;
      const frames = buffer.split("\n\n");
      buffer = frames.pop();
      for (const frame of frames)
        if (frame.startsWith("data:")) {
          displaySample(JSON.parse(frame.slice(5)));
          arm();
        }
    }
  } catch {
    // The rest of the console can still refresh during a stream interruption.
  } finally {
    clearTimeout(watchdog);
    if (!signal.aborted) {
      node.textContent = "Live traffic disconnected · Retrying";
      retryStream = setTimeout(syncStream, 5000);
    }
  }
}
document.addEventListener("visibilitychange", syncStream);

let outlines;
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const countryName = (code) =>
  code === "unknown" ? "Unknown location" : regions.of(code) || code;
async function geographyData() {
  const rows = await api(path("/geography?window=" + range));
  if (!outlines) {
    const response = await fetch("/assets/world.json");
    if (!response.ok) throw Error("Map outlines unavailable.");
    outlines = await response.json();
  }
  return rows;
}
function geography(rows) {
  const total = rows.reduce((n, r) => n + r.total, 0);
  const byCode = Object.fromEntries(rows.map((r) => [r.code, r.total]));
  const located = total - (byCode.unknown || 0);
  const peak = Math.max(
    1,
    ...rows.filter((r) => r.code !== "unknown").map((r) => r.total),
  );
  const paths = Object.entries(outlines)
    .map(([code, d]) => {
      const n = byCode[code] || 0;
      const intensity = n ? Math.ceil(Math.sqrt(n / peak) * 4) : 0;
      return `<path class="level${intensity}" d="${h(d)}" ${n ? `data-country="${code}"` : ""}><title>${h(countryName(code))} · ${num(n)} denied</title></path>`;
    })
    .join("");
  return `<section class="card mapPanel"><div class="bar"><h2>Denied requests by country</h2><small>${num(located)} of ${num(total)} located</small></div>
 <p>${!site.geo?.country ? "Country data is off. Install country.mmdb to locate new denials." : !located ? "No country matches for this period." : "Select a highlighted country or table row to inspect requests."} IP location is approximate.</p>
 <svg viewBox="0 0 1440 586" role="img" aria-label="Denied requests by country. Counts and filters are in the table below.">${paths}</svg>
 <div class="bar"><small>Map data · Natural Earth</small>${located ? `<span class="mapScale">Fewer <i></i><i></i><i></i><i></i> More · peak ${num(peak)}</span>` : ""}</div></section>
 <section class="card tableCard"><div class="bar"><h2>Denial breakdown</h2><small>Includes locations outside the map</small></div>
 ${
   rows.length
     ? table(
         [
           "Location",
           "Denied",
           "Blocked",
           "Rate limited",
           "Confirmed CRS blocks",
         ],
         rows.map(
           (r) =>
             `<tr><td><button class="link" data-country="${h(r.code)}">${h(countryName(r.code))}</button></td><td>${num(r.total)}</td><td>${num(r.blocked)}</td><td>${num(r.total - r.blocked)}</td><td>${num(r.confirmed)}</td></tr>`,
         ),
       )
     : empty("geography", "No denied requests in this period.")
 }</section>
 <small>Denials include quotas, policy blocks and browser challenges. A denial alone does not confirm an attack.</small>`;
}

let scheduleData;
function waitingForReport(config) {
  return (
    config.schedule &&
    (Date.parse(config.schedule.due) <= Date.now() + 1000 ||
      config.archive?.[0]?.delivery === "pending")
  );
}
function watchSchedule(id, remaining = 10) {
  if (!remaining || !waitingForReport(scheduleData)) return;
  setTimeout(async () => {
    if (id !== serial || page !== "reports" || !token) return;
    if (
      !document.hidden &&
      !busy &&
      !$("drawer").open &&
      document.activeElement !== $("archiveSelect")
    ) {
      try {
        const config = await api(path("/schedule"));
        if (id !== serial || page !== "reports") return;
        if (JSON.stringify(config) !== JSON.stringify(scheduleData)) {
          scheduleData = config;
          document.querySelector(".schedulePanel").outerHTML =
            schedulePanel(config);
        }
      } catch {
        toast("Schedule check failed. Refresh to try again.");
        return;
      }
    }
    watchSchedule(id, remaining - 1);
  }, 2500);
}
function schedulePanel({ schedule, archive }) {
  const current = schedule
    ? `${schedule.cadence === "daily" ? "Daily" : "Weekly"} · ${schedule.deliver ? "Webhook requested" : "Local only"} · Next run ${stamp(schedule.due)}`
    : "Off";
  return `<section class="card schedulePanel"><div class="bar"><div><h2>Scheduled reports</h2><small>${h(current)}</small></div>
 ${operator ? '<button id="scheduleEdit">Edit schedule</button>' : ""}</div>
 ${archive?.length ? `<label>Saved reports · 30-day retention<select id="archiveSelect">${options({ "": "Current rolling report", ...Object.fromEntries(archive.map((r) => ["r" + r.seq, stamp(r.created) + " · " + r.cadence + " · " + r.delivery])) }, filters.archive ? "r" + filters.archive : "")}</select></label>` : schedule ? "<small>No saved reports yet. The first snapshot usually takes a few seconds.</small>" : "<small>No saved reports yet.</small>"}</section>`;
}
function editSchedule() {
  const { schedule, webhook } = scheduleData;
  drawer(
    "Report schedule",
    `<form id="scheduleForm" class="stack">
 <p>${h(site.host)} · The first report runs shortly after enabling or changing frequency. Daily reports cover the last 24 hours and weekly reports cover seven days.</p>
 <label>Frequency<select name="cadence">${options({ off: "Off", daily: "Daily", weekly: "Weekly" }, schedule?.cadence || "off")}</select></label>
 <label>Delivery<select name="delivery" ${webhook ? "" : "disabled"}>${options({ local: "Save locally", ...(webhook ? { send: "Save and send to the configured webhook" } : {}) }, schedule?.deliver && webhook ? "send" : "local")}</select></label>
 <small>Snapshots are retained for 30 days. ${webhook ? "Webhook delivery sends the aggregate report outside MirsOx." : "External delivery requires WAF_REPORT_WEBHOOK."}</small>
 <button class="primary">Save schedule</button></form>`,
  );
}
async function reportRequest() {
  const endpoint = filters.archive
    ? "/archive/" + filters.archive
    : "/report?window=" + reportWindow;
  const [report, config] = await Promise.all([
    api(path(endpoint)),
    api(path("/schedule")),
  ]);
  return { report, config };
}

function reportRows(r) {
  const rows = [
    ["Summary", "Requests", r.total],
    ["Summary", "Unique clients", r.clients],
    ["Summary", "Automatic incidents", r.incidents],
    ["Summary", "P95 latency (ms)", r.p95],
    ["Summary", "Outbound bytes", r.sent],
    ["Summary", "Metered requests", r.metered],
  ];
  for (const [section, data, labels] of [
    ["Actions", r.actions, actionNames],
    ["Denials", r.reasons, reasons],
    ["CRS categories", r.categories, {}],
  ]) {
    for (const [k, n] of Object.entries(data || {}).sort((a, b) => b[1] - a[1]))
      rows.push([section, labels[k] || k, n]);
  }
  for (const [code, n] of Object.entries(r.countries || {}))
    rows.push(["Country", countryName(code), n]);
  return rows;
}
function reportView(r) {
  const rows = reportRows(r);
  const panel = (section, title) =>
    `<section class="card"><h2>${title}</h2>${
      rows
        .filter((row) => row[0] === section)
        .map(([, key, value]) => pair(key, num(value)))
        .join("") || "<p>No matching requests</p>"
    }</section>`;
  return `<article id="report" class="stack"><section class="card">
 <h2>${h(site.host)} · ${filters.archive ? "Saved report #" + h(filters.archive) : times[reportWindow]}</h2>
 <p>${h(new Date(r.start).toLocaleString())} – ${h(new Date(r.end).toLocaleString())} · ${h(Intl.DateTimeFormat().resolvedOptions().timeZone)} · Received traffic</p>
 ${r.cutoff ? `<p>Storage limit reached. Records through ${stamp(r.cutoff)} were discarded.</p>` : ""}
 ${r.gaps?.length ? `<p>${h(gapNotice(r.gaps))} Totals are incomplete.</p>` : ""}
 ${r.metered < r.total ? "<p>Outbound volume covers only requests with byte counts.</p>" : ""}
 </section><div class="pair">${panel("Summary", "Traffic summary")}${panel("Actions", "Request outcomes")}</div>
 <div class="pair">${panel("Denials", "Reasons for denial")}${panel("CRS categories", "First matched CRS category per block")}</div>
 ${panel("Country", "Denied requests by country")}
 <section class="card tableCard"><div class="bar"><h2>Route activity</h2></div>
 ${
   r.routes
     ? table(
         ["Route", "Requests", "Denied", "Server errors"],
         r.routes.map(
           (row) =>
             `<tr><td>${h(routeName(row.route))}</td><td>${num(row.requests)}</td><td>${num(row.denied)}</td><td>${num(row.errors)}</td></tr>`,
         ),
       )
     : empty("events", "No requests in this period.")
 }</section></article>`;
}
function downloadReport() {
  const r = reportData;
  if (!r) return;
  const rows = reportRows(r);
  if (site.geo?.dbip_country)
    rows.push([
      "Source",
      "IP Geolocation by DB-IP",
      "https://db-ip.com/ (CC BY 4.0)",
    ]);
  for (const gap of r.gaps || [])
    rows.push(["Not recorded", causes[gap.cause], period(gap)]);
  for (const route of r.routes || [])
    for (const key of ["requests", "denied", "errors"])
      rows.push(["Route " + key, routeName(route.route), route[key]]);
  const csv = [
    ["site", "start", "end", "discarded_through", "section", "metric", "value"],
    ...rows.map((row) => [site.host, r.start, r.end, r.cutoff, ...row]),
  ]
    .map((row) =>
      row
        .map((v) => '"' + String(v ?? "").replaceAll('"', '""') + '"')
        .join(","),
    )
    .join("\r\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob([csv], { type: "text/csv;charset=utf-8" }),
  );
  link.download =
    site.id +
    "-" +
    (filters.archive ? "archive-" + filters.archive : reportWindow) +
    "-report.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}

function pageRequest() {
  switch (page) {
    case "endpoints":
      return api(path("/endpoints?window=" + range));
    case "bots":
      return api(path("/bots?window=" + range));
    case "reports":
      return reportRequest();
    case "geography":
      return geographyData();
    case "overview":
      return api(path("/events?" + eventQuery(6)));
    case "events":
      return api(path("/events?" + eventQuery()));
    case "incidents":
      return api(path(`/incidents?resolved=${closed}&offset=${offset}`));
    case "bans":
      return api(path("/bans?offset=" + offset));
    case "audit": {
      const older = history.length ? "?before=" + history.at(-1) : "";
      return api(accountLog ? "access" + older : path("/audit" + older));
    }
    case "health":
      return Promise.all([
        api("feeds"),
        session.all_sites === false ? null : api("resources").catch(() => null),
        session.all_sites === false ? null : api("databases").catch(() => null),
      ]).then(([feeds, resources, databases]) => ({
        feeds,
        resources,
        databases,
      }));
    case "policies":
      return Promise.all([
        api("feeds"),
        api(path("/trial")),
        api(path("/inspection?window=7d")),
      ]).then(([feeds, trial, inspection]) => ({ ...feeds, trial, inspection }));
    case "feeds":
      return Promise.all([api("feeds"), api(path("/feeds"))]).then(
        ([feeds, usage]) => ({ ...feeds, usage }),
      );
    default:
      return null;
  }
}
function reviewing() {
  return (
    $("drawer").open ||
    history.length ||
    offset ||
    $("view").querySelector(".bins:hover, button:focus-visible") ||
    $("context").querySelector(":focus-visible")
  );
}
async function refresh(background = false) {
  if (!token) return;
  if (
    background &&
    (page === "reports" ||
      busy ||
      loading ||
      !live ||
      document.hidden ||
      reviewing())
  )
    return;
  const id = ++serial;
  loading = true;
  try {
    const allowPartial = (promise) =>
      page === "health" ? promise.catch(() => null) : promise;
    const [s, o, data] = await Promise.all([
      allowPartial(api(path(""))),
      allowPartial(
        api(
          path(
            "/overview?window=" +
              range +
              (page === "overview" ? "" : "&compact=true"),
          ),
        ),
      ),
      pageRequest(),
    ]);
    if (id !== serial || (background && (!live || reviewing()))) return;
    $("live").title = "Updated " + stamp(Date.now());
    $("updated").textContent = new Date().toLocaleTimeString(undefined, {
      hourCycle: "h23",
    });
    if (page === "health" && (!s || !o)) {
      $("edgeStatus").innerHTML = badge("warning", "Check status");
      $("openCount").hidden = true;
      $("alerts").classList.remove("pending");
      notice("Site status unavailable. Showing the latest system probes.");
      $("view").innerHTML = resourcePanel(data.resources);
      return;
    }
    $("openCount").hidden = !o.open;
    $("openCount").textContent = num(o.open);
    $("alerts").classList.toggle("pending", !!o.open);
    const ready =
      o.health?.ready && o.health?.probing && applied(s);
    $("edgeStatus").innerHTML = badge(
      ready ? "ok" : "warning",
      ready ? "Protected" : "Check status",
    );
    const problems = [];
    if (s.policy.defense?.attack_until * 1000 > Date.now())
      problems.push(
        "Under Attack mode active until " +
          stamp(s.policy.defense.attack_until * 1000) +
          " on " +
          s.policy.defense.routes.join(", ") +
          ".",
      );
    if (!ready)
      problems.push(
        "Gateway or policy readiness is unconfirmed. Review System health.",
      );
    problems.push(...exceptionNotice(s));
    for (const o of observing(s))
      problems.push(
        `CRS only observes ${o.route ? "route " + o.route : "every route"} until ${stamp(o.until * 1000)}. Attacks that it recognizes reach the application.`,
      );
    if (s.certificate_ends && s.certificate_ends * 1000 < Date.now() + 14 * 86400000)
      problems.push(
        "The certificate of this site ends " + stamp(s.certificate_ends * 1000) + ". Install a new one.",
      );
    if (o.cutoff && ["overview", "events", "endpoints", "bots", "geography"].includes(page))
      problems.push(
        page === "events"
          ? `Storage limit reached. From before ${stamp(o.cutoff)}, only requests with CRS evidence remain.`
          : `Storage limit reached. This view includes only events after ${stamp(o.cutoff)}.`,
      );
    if (["overview", "events", "endpoints", "bots", "geography"].includes(page) && o.gaps?.length)
      problems.push(gapNotice(o.gaps));
    if (page !== "health")
      for (const w of o.warnings || [])
        if (!w.condition.startsWith("events_")) problems.push(w.summary);
    if (!o.health?.collecting)
      problems.push(
        "Event collection is delayed. Traffic totals may be incomplete.",
      );
    if (page === "policies" && $("policy") && (background || dirty)) {
      if (snapshot.revision !== s.revision)
        problems.push(
          "This policy has changed. Reload the current policy using Discard before editing.",
        );
      snapshot.trial = data.trial;
      refreshTrial(data.trial);
      $("revision").innerHTML = revision(s);
      notice(problems.join(" "));
      return;
    }
    notice(problems.join(" "));
    snapshot = s;
    records = data?.events || data || [];
    const view = $("view");
    switch (page) {
      case "geography":
        view.innerHTML = geography(data);
        break;
      case "endpoints":
        view.innerHTML = inventoryView(data);
        break;
      case "bots":
        view.innerHTML = botAnalytics(data);
        break;
      case "reports":
        reportData = data.report;
        scheduleData = data.config;
        watchSchedule(id);
        view.innerHTML = schedulePanel(data.config) + reportView(data.report);
        $("reportCsv").disabled = $("reportPrint").disabled = false;
        break;
      case "overview":
        $("context").hidden = false;
        $("context").innerHTML = `
          <button data-page="incidents" class="${o.open ? "attention" : ""}">${icon("incidents")} ${num(o.open)} active ${o.open === 1 ? "incident" : "incidents"}</button>
          ${operator ? `<button data-page="bans">${icon("bans")} ${s.active_bans == null ? "Bans unavailable" : num(s.active_bans) + (s.active_bans === 1 ? " active ban" : " active bans")}</button>` : ""}
          <button data-page="policies">${icon("policies")} Policy v${s.revision}${applied(s) ? "" : " · Unconfirmed"}</button>`;
        view.innerHTML = summary(o, routeName) + eventTable(records, true);
        connectChart();
        break;
      case "events":
        if ($("results"))
          $("results").innerHTML =
            eventTable(records) + pagination(data.more, history.length);
        else view.innerHTML = explorer(data);
        break;
      case "incidents":
        view.innerHTML = incidents(records);
        break;
      case "policies":
        crawlerOptions = Object.fromEntries(
          Object.entries(data.sources)
            .filter(([, source]) => source.group === "bots")
            .map(([key, source]) => [
              key,
              source.label + (source.active ? "" : " · inactive"),
            ]),
        );
        s.trial = data.trial;
        s.inspection = data.inspection;
        view.innerHTML = policies(s);
        refreshTrial(s.trial);
        syncRuleButtons();
        syncExceptions();
        if (pendingException && operator) addException(pendingException);
        pendingException = null;
        break;
      case "bans":
        view.innerHTML = bans(records);
        break;
      case "feeds":
        view.innerHTML = feedList(data);
        break;
      case "health":
        view.innerHTML = health(o, s, data);
        break;
      case "audit":
        view.innerHTML = accountLog ? accountActivity(records) : audit(records);
        break;
    }
  } catch (err) {
    if (id !== serial) return;
    $("edgeStatus").innerHTML = badge("warning", "Unavailable");
    if (!$("view").querySelector(".card"))
      $("view").innerHTML = empty(
        "health",
        "No data available. Use Refresh to try again.",
      );
    // These checks do not use PostgreSQL, so they can explain the failure.
    const { warnings = [] } =
      session?.all_sites === false ? {} : await api("resources").catch(() => ({}));
    if (id !== serial) return;
    notice(
      [err.message, ...warnings.map((w) => w.summary)].join(" ") +
        " Refresh to retry. Displayed data may be stale.",
    );
  } finally {
    if (id === serial) loading = false;
  }
}
async function exportEvents() {
  const query = eventQuery(500);
  query.delete("before");
  const { events, more } = await api(path("/events?" + query));
  if (!events.length) return toast("No matching events to export.");
  const keys = [
    "at",
    "request_id",
    "rule_id",
    "bot_source",
    "country",
    "client",
    "method",
    "route",
    "action",
    "reason",
    "status",
    "ms",
    "revision",
    "generation",
  ];
  if (site.geo?.dbip_country) {
    keys.push("country_source");
    for (const e of events)
      if (e.country) e.country_source = "DB-IP https://db-ip.com/ (CC BY 4.0)";
  }
  const csv = [
    keys.join(","),
    ...events.map((e) => keys.map((k) => e[k]).join(",")),
  ].join("\r\n");
  const a = document.createElement("a");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.href = url;
  a.download = site.id + "-" + range + "-events.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  toast(
    more
      ? "Exported the latest 500 matches."
      : "Exported " + events.length + " events.",
  );
}
async function task(fn) {
  if (busy) return;
  busy = true;
  $("site").disabled = true;
  $("dialogError").textContent = "";
  try {
    await fn();
  } catch (err) {
    if ($("drawer").open) $("dialogError").textContent = err.message;
    else toast(err.message);
  } finally {
    busy = false;
    $("site").disabled = false;
  }
}
async function save(resource, method, data, message) {
  await api(path(resource), method, data);
  dirty = false;
  $("drawer").close();
  toast(message);
  await refresh();
}
function applyRole() {
  operator = (session.grants?.[site.id] ?? session.role) === "operator";
  const role = operator ? "Operator" : "Viewer";
  $("role").textContent = session.name ? session.name + " · " + role : role;
  $("avatar").textContent = operator ? "OP" : "VI";
}
function loginMode() {
  const named = $("loginMode").value === "account";
  $("accountFields").hidden = !named;
  $("tokenFields").hidden = $("token").disabled = named;
  $("tokenHelp").hidden = named;
  $("enrollHelp").hidden = !named;
  for (const id of ["username", "password", "code"]) $(id).disabled = !named;
  $("loginError").textContent = $("password").value = $("code").value = $("token").value = "";
}
$("loginMode").addEventListener("change", loginMode);
loginMode();
api("login").then(({ shared }) => {
  if (shared === false) {
    $("loginMode").value = "account";
    $("modeLabel").hidden = true;
    loginMode();
  }
}).catch(() => {});
$("login").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("loginError").textContent = "";
  event.submitter.disabled = true;
  const former = session;
  try {
    if ($("loginMode").value === "account") {
      const pending = api("login", "POST", {
        name: $("username").value.trim(),
        password: $("password").value,
        code: $("code").value,
      });
      $("password").value = $("code").value = "";
      token = (await pending).token;
    } else {
      token = $("token").value.trim();
      $("token").value = "";
    }
    [session, sites] = await Promise.all([api("session"), api("sites")]);
    if (!sites.length) throw Error("No sites assigned. Contact your administrator.");
    const same = former && former.name === session.name && former.role === session.role;
    const kept = dirty && same && sites.find((s) => s.id === site.id);
    site = kept || sites[0];
    dirty = !!kept;
    applyRole();
    $("site").innerHTML = options(
      Object.fromEntries(sites.map((s) => [s.id, s.host])),
      site.id,
    );
    $("gate").hidden = true;
    $("app").hidden = false;
    // The open form still holds the changes. Publishing checks the revision they started from.
    if (!kept) go("overview");
    clearInterval(polling);
    polling = setInterval(() => refresh(true), 5000);
  } catch (err) {
    token = "";
    $("loginError").textContent = err.message;
    // Another attempt must still know whose changes these are.
    session = former;
  } finally {
    event.submitter.disabled = false;
  }
});
$("app").addEventListener("input", (e) => {
  if (e.target.closest("#policy")) dirty = true;
});
$("app").addEventListener("change", (e) => {
  if (e.target.id === "site") go(page, {}, true);
  if (e.target.id === "archiveSelect")
    return go(
      "reports",
      e.target.value ? { archive: e.target.value.slice(1) } : {},
    );
  if (e.target.id === "auditView") {
    accountLog = e.target.value === "accounts";
    history = [];
    refresh();
  }
  if (e.target.id === "queue") {
    closed = e.target.value === "closed";
    offset = 0;
    refresh();
  }
});
document.addEventListener("submit", (event) => {
  const f = event.target;
  if (f.id === "login") return;
  event.preventDefault();
  const data = Object.fromEntries(new FormData(f));
  if (f.id === "filters")
    return go(
      "events",
      Object.fromEntries(Object.entries(data).filter(([, v]) => v)),
    );
  if (f.id === "policy") return task(() => review(editedPolicy()));
  if (!operator) return;
  task(async () => {
    switch (f.id) {
      case "siteForm":
        await save("/profile", "PUT", {...data, revision: Number(data.revision)}, "Site profile saved.");
        break;
      case "scheduleForm":
        await save(
          "/schedule",
          "PUT",
          {
            cadence: data.cadence,
            deliver: data.cadence !== "off" && data.delivery === "send",
          },
          "Report schedule updated.",
        );
        break;
      case "lookup": {
        const info = await api(path("/lookup"), "POST", {
          address: data.address.trim(),
        });
        drawer(
          "IP lookup",
          `<div class="stack"><h3>${h(site.host)}</h3>${ipEvidence(info)}${info.reference ? `<button data-investigate="${h(info.reference)}">Investigate client</button>` : "<p>No address record in the last hour.</p>"}<button id="lookupIP">Look up another address</button></div>`,
        );
        break;
      }
      case "feedDecision": {
        const { action, source, of } = f.dataset;
        const body = { action, note: data.note };
        if (of) body.version = of;
        await api("feeds/" + source, "POST", body);
        $("drawer").close();
        toast("Decision saved. The agent loads the list within seconds.");
        await refresh();
        break;
      }
      case "mistakeForm":
        await save(
          "/feeds/reports",
          "POST",
          { source: data.source, address: f.dataset.address, note: data.note },
          "Mistake reported.",
        );
        break;
      case "thresholdForm":
        await save(
          "/thresholds",
          "PUT",
          { denied: Number(data.denied), errors: Number(data.errors) },
          "Alert rules saved.",
        );
        break;
      case "publish":
        await save(
          "",
          "PUT",
          { ...draft, note: data.note },
          "Revision published. Check the agent status.",
        );
        break;
      case "triage":
        await save(
          "/incidents/" + f.dataset.id,
          "PUT",
          { ...data, expected_revision: Number(data.expected_revision) },
          "Incident saved.",
        ).catch((err) => {
          // Reload the list behind the drawer, so that reopening shows the saved version.
          refresh();
          throw err;
        });
        break;
      case "ban":
        await save(
          "/bans",
          "POST",
          { ...data, seconds: Number(data.seconds) },
          "IP ban applied.",
        );
        break;
      case "lift":
        await save(
          "/bans/" + encodeURIComponent(f.dataset.address),
          "DELETE",
          undefined,
          "Manual ban removed.",
        );
        break;
    }
  });
});
document.addEventListener("click", (event) => {
  const btn = event.target.closest(
    "button[data-feed], button[data-decide], button[data-impact], button[data-mistake], button[data-except], #editSite, #scheduleEdit, [data-country], #clearCountry, #lookupIP, #clearCrawler, button[data-investigate], button[data-crawler], button[data-request], button[data-period], #reportCsv, #reportPrint, button[data-group], button[data-page], button[data-client], button[data-ban], button[data-lift], button[data-version], button[data-reason], button[data-observed], button[data-action], button[data-range], button[data-latency], button[data-rank], button[data-end], tr[data-event], #clearInterval, #export, #thresholds, #versions, #next, #previous",
  );
  if (!btn || busy) return;
  const d = btn.dataset;
  if (d.feed) return drawer(records.sources[d.feed].label, feedDetails(d.feed, records));
  if (d.decide) return decisionForm(d);
  if (d.impact) return feedImpact(d);
  if (d.mistake && operator) return mistakeForm(d);
  if (d.except && operator) return startException(d);
  if (btn.id === "scheduleEdit" && operator) return editSchedule();
  if (d.country) return go("events", { country: d.country, action: "denied" });
  if (btn.id === "clearCountry") {
    const next = { ...filters };
    delete next.country;
    return go("events", next);
  }
  if (btn.id === "editSite" && operator)
    return drawer("Edit site profile", `<form class="stack" id="siteForm">
      <p>${h(site.host)} · Leave fields empty to clear them. Both fields are visible to viewers.</p>
      <input type="hidden" name="revision" value="${btn.dataset.revision}">
      <label>Display name<input maxlength="80" name="name" value="${h(btn.dataset.name)}"></label>
      <label>Responsible team<input maxlength="80" name="team" value="${h(btn.dataset.team)}"></label>
      <button class="primary">Save profile</button></form>`);
  if (btn.id === "lookupIP" && operator) return lookupForm();
  if (d.investigate) return task(() => investigate(d.investigate));
  if (d.request) {
    range = "7d";
    return go("events", { q: d.request });
  }
  if (d.crawler)
    return go(
      "events",
      d.crawler === "denied"
        ? { crawler: "all", action: "denied" }
        : { crawler: d.crawler },
    );
  if (btn.id === "clearCrawler") {
    const next = { ...filters };
    delete next.crawler;
    return go("events", next);
  }
  if (d.period) {
    reportWindow = d.period;
    return go("reports");
  }
  if (btn.id === "reportCsv") return downloadReport();
  if (btn.id === "reportPrint") return window.print();
  if (d.range || btn.id === "clearInterval") {
    const form = $("filters");
    if (form && !form.reportValidity()) return;
    range = d.range || range;
    const next = form
      ? Object.fromEntries([...new FormData(form)].filter(([, v]) => v))
      : {};
    delete next.bucket_end;
    return go(page, next);
  }
  if (d.group != null) return go("feeds", { group: d.group });
  if (d.end) return go("events", { bucket_end: d.end });
  if (d.latency) return go("events", { min_ms: d.latency });
  if (d.rank)
    return go("events", {
      action: "denied",
      [d.rank === "route" ? "route" : "q"]: d.key,
    });
  if (d.page) return go(d.page);
  if (d.action != null)
    return go("events", d.action ? { action: d.action } : {});
  if (d.reason) return go("events", { action: "denied", reason: d.reason });
  if (d.observed) {
    range = "7d";
    return go("events", { action: "observed", reason: "inspection" });
  }
  if (d.event) return inspect(records[Number(d.event)]);
  if (d.client) {
    range = "7d";
    return go("events", { q: d.client });
  }
  if (d.ban != null) return banForm(d.ban);
  if (d.lift)
    return drawer(
      "Lift manual ban",
      `<form id="lift" class="stack" data-address="${h(d.lift)}"><p>Remove the ban on <b>${h(d.lift)}</b> for ${h(site.host)}? Other network filters will still apply.</p><button class="primary">Lift ban</button></form>`,
    );
  if (btn.id === "next" || btn.id === "previous") {
    if (loading) return;
    const next = btn.id === "next";
    if (page === "events" || page === "audit") {
      if (next)
        history.push(records[page === "audit" ? 49 : records.length - 1].seq);
      else history.pop();
    } else offset = Math.max(0, offset + (next ? 50 : -50));
    return refresh();
  }
  if (btn.id === "thresholds")
    return task(async () => {
      const rule = await api(path("/thresholds"));
      drawer(
        "Alert rules",
        `<form class="stack" id="thresholdForm">
    <p>Open an incident for ${h(site.host)} when either count reaches its threshold in a rolling minute. Each rule has a 15-minute cooldown. Set a threshold to zero to disable it.</p>
    <label>Blocked and rate-limited requests<input name="denied" type="number" required min="0" max="1000000" value="${rule.denied}" ${operator ? "" : "disabled"}></label>
    <label>Server errors<input name="errors" type="number" required min="0" max="1000000" value="${rule.errors}" ${operator ? "" : "disabled"}></label>
    ${operator ? '<button class="primary">Save rules</button>' : ""}</form>`,
      );
    });
  if (btn.id === "export") return task(exportEvents);
  if (btn.id === "versions" && $("policy")) return task(versions);
  if (d.version)
    return task(async () =>
      api(path("/revisions/" + d.version)).then((r) =>
        review(r.policy, d.version, r.route_changes, r.restorable),
      ),
    );
});
function connectChart() {
  const bins = document.querySelector(".bins");
  if (!bins) return;
  const footer = document.querySelector(".chartFoot");
  const output = footer.querySelector("output");
  const reset = () => {
    output.hidden = true;
    footer.classList.remove("reading");
  };
  const read = ({ target }) => {
    if (!target.dataset.end) return;
    output.textContent = target.getAttribute("aria-label");
    output.hidden = false;
    footer.classList.add("reading");
  };
  bins.addEventListener("pointerover", read);
  bins.addEventListener("pointerleave", reset);
  bins.addEventListener("focusin", read);
  bins.addEventListener("focusout", reset);
  bins.addEventListener("keydown", (event) => {
    const current = event.target;
    const next = {
      ArrowLeft: current.previousElementSibling,
      ArrowRight: current.nextElementSibling,
      Home: bins.firstElementChild,
      End: bins.lastElementChild,
    }[event.key];
    if (!next) return;
    event.preventDefault();
    current.tabIndex = -1;
    next.tabIndex = 0;
    next.focus();
  });
}
function syncLive() {
  $("live").textContent = live ? "Live" : "Paused";
  $("live").classList.toggle("on", live);
  $("live").setAttribute(
    "aria-label",
    live ? "Pause automatic refresh" : "Resume automatic refresh",
  );
}
for (const [id, key] of Object.entries({
  menu: "menu",
  logout: "logout",
  refresh: "refresh",
  close: "close",
  alerts: "bell",
  hostIcon: "feeds",
}))
  $(id).innerHTML = icon(key);
on("logout", async () => {
  if (session?.name) {
    try {
      await api("session", "DELETE");
    } catch {
      alert("Session revocation could not be confirmed. The session expires within one hour.");
    }
  }
  token = "";
  syncStream();
  location.reload();
});
on("refresh", () => refresh());
on("live", () => {
  live = !live;
  syncLive();
  syncStream();
  if (live) refresh(true);
});
on("menu", () => showMenu(true));
on("scrim", () => showMenu(false));
on("alerts", () => go("incidents"));
on("close", () => {
  if (!busy) $("drawer").close();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") showMenu(false);
});
syncLive();
