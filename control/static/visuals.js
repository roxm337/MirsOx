const paths = {
  geography: "M3 5l6-2 6 2 6-2v16l-6 2-6-2-6 2zM9 3v16m6-14v16",
  endpoints: "M3 4h6v6H3zM15 14h6v6h-6zM6 10v7h9M13 7h8M17 3v8",
  bots: "M12 3v4M5 7h14v12H5zM2 11v4m20-4v4M9 11v1m6-1v1m-6 4h6",
  reports: "M5 3h10l4 4v14H5zM14 3v5h5M9 16v-3m3 3v-6m3 6v-4",
  overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  events: "M4 4h16v16H4zM8 9h8m-8 5h8",
  incidents: "M12 3 2 21h20ZM12 10v4m0 3v.2",
  policies: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6ZM8 12l3 3 5-6",
  bans: "M5.6 5.6 18.4 18.4M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  feeds: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M3 12h18M12 3q-8 9 0 18 8-9 0-18",
  audit: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v6l3 2",
  health: "M2 12h4l4-9 4 18 4-9h4",
  menu: "M3 5h18M3 12h18M3 19h18",
  refresh:
    "M20 10a8 8 0 0 0-14-4l-3 4m0-6v6h6m-5 4a8 8 0 0 0 14 4l3-4m0 6v-6h-6",
  logout: "M9 3H4v18h5m-1-9h13m-5-5 5 5-5 5",
  close: "M5 5l14 14M19 5 5 19",
  arrow: "M5 12h14m-6-6 6 6-6 6",
  chevron: "m9 6 6 6-6 6",
  download: "M12 3v12m-5-5 5 5 5-5M4 16v5h16v-5",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l4 2",
  traffic: "M7 21V3m-5 5 5-5 5 5m5-5v18m-5-5 5 5 5-5",
  speed: "M3 18a10 10 0 1 1 18 0H3Zm9-4 5-6m-4 6a1 1 0 1 1-2 0 1 1 0 1 1 2 0",
  bell: "M4 17h16l-2-3V9a6 6 0 0 0-12 0v5ZM10 20q2 2 4 0",
  plus: "M12 4v16M4 12h16",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0m-2 5 6 6",
  layers: "M2 7l10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5",
};
export const icon = (name) =>
  `<svg class="glyph" aria-hidden="true" viewBox="0 0 24 24"><path d="${paths[name]}"/></svg>`;
export const escape = (value) =>
  String(value ?? "").replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ],
  );
export const num = (n) => (n == null ? "—" : n.toLocaleString());
export const stamp = (t) =>
  t
    ? new Date(t).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
      })
    : "—";
export const reasons = {
  challenge: "Browser challenge",
  verification: "Verification required",
  malicious: "Malicious IP reputation",
  bots: "Bot detection",
  proxy: "Public proxy",
  vpn: "VPN",
  tor: "Tor exit",
  ban: "IP ban",
  monitor: "Monitoring service",
  custom: "Firewall rule",
  canary: "Canary block",
  exception: "Filter exception",
  quota: "Route quota",
  burst: "Burst limit",
  inspection: "WAF inspection",
  response: "Response inspection",
  size: "Body size",
  gateway: "Gateway",
  upstream: "Upstream error",
  allow: "Policy passed",
  unavailable: "Unavailable",
};
export const actionNames = {
  allowed: "Allowed",
  observed: "Observed",
  blocked: "Blocked",
  limited: "Rate limited",
  rejected: "Rejected",
  error: "Error",
  open: "Open",
  reviewing: "In review",
  resolved: "Resolved",
};
export const badge = (value, text) =>
  `<span class="badge ${escape(value)}">${escape(text || actionNames[value] || value)}</span>`;
const sum = (xs) => xs.reduce((a, b) => a + b, 0);
const pct = (n, total) =>
  total ? Math.round((n * 1000) / total) / 10 + "%" : "—";

function sparkline(series, key) {
  const values = series.map((s) => s[key]);
  const max = Math.max(1, ...values);
  const line = values
    .map((n, i) => `${i * 2},${34 - (32 * n) / max}`)
    .join(" ");
  return `<svg class="spark" viewBox="0 0 118 36" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id="fill-${key}" x2="0" y2="1">
      <stop stop-color="currentColor" stop-opacity=".22"/><stop offset="1" stop-color="currentColor" stop-opacity=".03"/>
    </linearGradient></defs>
    <polygon fill="url(#fill-${key})" points="0,36 ${line} 118,36"/>
    <polyline points="${line}" fill="none" stroke="currentColor" stroke-width="1.7" vector-effect="non-scaling-stroke"/>
  </svg>`;
}

function metrics(o) {
  const total = sum(Object.values(o.counts));
  return `<div class="metrics">${[
    ["total", "traffic", "Total requests"],
    ["blocked", "policies", "Blocked"],
    ["limited", "speed", "Rate limited"],
    ["error", "incidents", "Server errors"],
  ]
    .map(([key, glyph, label]) => {
      const n = key === "total" ? total : o.counts[key] || 0;
      const detail =
        key === "total"
          ? num(o.clients) +
            (o.clients === 1 ? " unique client" : " unique clients")
          : total
            ? pct(n, total) + " of traffic"
            : "No traffic";
      return `<button class="card metric" data-action="${key === "total" ? "" : key}">
      <span class="cluster"><i>${icon(glyph)}</i>${label}</span>
      <strong class="${n >= 10000 ? "wide" : ""}">${num(n)}</strong><small>${detail}</small>${sparkline(o.series, key)}
    </button>`;
    })
    .join("")}</div>`;
}

export const intervalLabel = (end, width) => {
  const start = new Date(end - width);
  const finish = new Date(end);
  return (
    stamp(start) +
    " – " +
    (start.toDateString() === finish.toDateString()
      ? finish.toLocaleTimeString(undefined, {
          hourCycle: "h23",
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        })
      : stamp(finish))
  );
};

function timeline(o) {
  const values = o.series.map((s) => s.total);
  const peak = Math.max(...values);
  const top = Math.max(4, Math.ceil(peak / 4) * 4);
  const x = (i) => i * 10 + 5;
  const y = (v) => 160 - (v * 156) / top;
  const points = values.map((v, i) => x(i) + "," + y(v)).join(" ");
  const width = (o.seconds * 1000) / 60;
  const finish = Date.parse(o.measured);
  const ticks = Array.from({ length: 7 }, (_, i) =>
    new Date(finish - width * (60 - i * 10)).toLocaleString(
      undefined,
      o.seconds >= 604800
        ? { month: "short", day: "numeric" }
        : { hour: "2-digit", minute: "2-digit", hourCycle: "h23" },
    ),
  );
  const defaultIndex = values.lastIndexOf(peak);
  const caption = (s, end) =>
    `${intervalLabel(end, width)} · ${num(s.total)} total · ${num(s.blocked)} blocked · ${num(s.limited)} limited · ${num(s.error)} errors`;
  return `<section class="card chart"><div class="bar"><h2>Request volume</h2>
    <div class="legend"><span>All traffic</span><span>Blocked</span><span>Rate limited</span></div></div>
    <div class="plot"><div class="scale">${[4, 3, 2, 1, 0].map((n) => `<span>${num((top * n) / 4)}</span>`).join("")}</div>
    <div class="graph">
    <svg viewBox="0 0 600 164" preserveAspectRatio="none" aria-hidden="true">
    <defs><linearGradient id="area" x2="0" y2="1"><stop stop-color="#5268ec" stop-opacity=".23"/><stop offset="1" stop-color="#5268ec" stop-opacity=".025"/></linearGradient></defs>
    ${[0, 1, 2, 3, 4].map((n) => `<path d="M0 ${y((n * top) / 4)}h600" stroke="#dfe5f0" stroke-dasharray="4 4"/>`).join("")}
    <polygon fill="url(#area)" points="5,160 ${points} 595,160"/>
    ${o.series
      .map(
        (
          s,
          i,
        ) => `<rect x="${i * 10 + 2}" y="${y(s.blocked)}" width="6" height="${160 - y(s.blocked)}" fill="#f05470"/>
      <rect x="${i * 10 + 2}" y="${y(s.limited + s.blocked)}" width="6" height="${160 - y(s.limited)}" fill="#ef9a34"/>`,
      )
      .join("")}
    <polyline points="${points}" stroke="#495fea"/>
    </svg>
    ${
      peak
        ? `<div class="bins" role="group" aria-label="Request intervals. Use arrow keys to move and Enter to inspect.">
      ${o.series
        .map((s, i) => {
          const end = finish - (59 - i) * width;
          return `<button tabindex="${i === defaultIndex ? 0 : -1}" data-end="${end}" aria-label="${escape(caption(s, end))}"></button>`;
        })
        .join("")}
    </div>`
        : '<span class="nodata">No traffic in this time range</span>'
    }
    </div><div class="axis">${ticks.map((t) => `<span>${t}</span>`).join("")}</div></div>
    <div class="chartFoot"><span>${peak ? `<button class="link" data-end="${finish - (59 - defaultIndex) * width}">${icon("traffic")} Peak interval · ${num(peak)} ${peak === 1 ? "request" : "requests"} ${icon("chevron")}</button>` : "60 intervals"}</span>
    <output hidden></output>
    <button class="link" data-latency="${o.p95}" ${o.p95 == null ? "disabled" : ""} title="Inspect requests at or above the 95th percentile">${icon("clock")} P95 duration · ${o.p95 == null ? "—" : num(o.p95) + " ms"} ${icon("chevron")}</button>
    </div></section>`;
}

const colors = [
  "#5262e8",
  "#12af9b",
  "#ee9464",
  "#a078e6",
  "#e25578",
  "#499ddb",
  "#8cad40",
  "#7d89a9",
  "#a2684a",
];
function donut(reasonsData) {
  const rows = Object.entries(reasonsData).sort((a, b) => b[1] - a[1]);
  const total = sum(Object.values(reasonsData));
  let offset = 0;
  const parts = rows
    .map(([, n], i) => {
      const length = (n / total) * 100;
      const segment = `<circle cx="60" cy="60" r="50" pathLength="100" fill="none" stroke="${colors[i % colors.length]}" stroke-width="15" stroke-dasharray="${rows.length === 1 ? 100 : length - Math.min(length * 0.1, 0.8)} 100" stroke-dashoffset="-${offset}" transform="rotate(-90 60 60)"/>`;
      offset += length;
      return segment;
    })
    .join("");
  return `<section class="card enforcement"><div class="bar"><h2>Enforcement reasons</h2>
    <button class="link" data-action="denied">View all ${icon("arrow")}</button></div>
    <div class="distribution"><button class="donut" data-action="denied" aria-label="Inspect all ${total} denied requests"><svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="50" fill="none" stroke="#eef1f7" stroke-width="15"/>${parts}</svg><span><strong class="${total >= 10000 ? "wide" : ""}">${num(total)}</strong><small>Denied</small></span></button>
    <div class="reasonList">${rows.map(([key, n], i) => `<button data-reason="${escape(key)}"><svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="4" fill="${colors[i % colors.length]}"/></svg>${escape(reasons[key] || key)}<b>${num(n)}</b><small>${pct(n, total)}</small></button>`).join("") || "<p>No blocks or rate limits in this period.</p>"}</div></div></section>`;
}

function ranking(kind, rows, routeName) {
  return `<section class="card ranking"><div class="bar"><h2>Denials by ${kind}</h2><small>Blocked / Rate limited</small></div>
  ${rows
    .map(
      ({
        id,
        total,
        blocked,
      }) => `<button data-rank="${kind}" data-key="${escape(id)}">
    <span class="mono" title="${escape(id)}">${escape(kind === "route" ? routeName(id) : id.slice(0, 10))}</span>
    <svg viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true">
    <rect width="100" height="6" fill="#eef1f7"/>
    <rect width="${(100 * total) / rows[0].total}" height="6" fill="#ef9a34"/>
    <rect width="${(100 * blocked) / rows[0].total}" height="6" fill="#f05470"/>
    </svg>
    <span class="counts"><b>${num(blocked)}</b> / ${num(total - blocked)}</span>${icon("chevron")}
  </button>`,
    )
    .join("")}</section>`;
}

export function summary(o, routeName) {
  return (
    metrics(o) +
    `<div class="charts">${timeline(o)}${donut(o.reasons)}</div>` +
    (o.rankings.route.length
      ? `<div class="pair rankings">${ranking("route", o.rankings.route, routeName)}${ranking("client", o.rankings.client, routeName)}</div>`
      : "")
  );
}
