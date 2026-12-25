<img align="right" src="control/static/icon.svg" width="76" alt="">

# MirsOx

**MirsOx is a self-hosted web application firewall (WAF) with a Rust policy engine and a browser-based operations console.** Put it in front of multiple HTTP applications to inspect requests, set per-site rules and investigate blocks without changing application code.

The name combines two ideas.

- **Mirs** comes from **Mirsad (مرصاد)** and stands for watchful protection.
- **Ox** comes from **oxidation** and represents **Rust**, the language behind the policy engine.

[Quick start](#run-locally) · [Accounts](#named-console-accounts) · [Console](#operating-the-console) · [Site configuration](#integration-and-operations) · [API](#management-api) · [Recovery](#backup-and-disaster-recovery) · [Tests](#verification)

## What MirsOx does

| Task | How it works |
| --- | --- |
| Inspect requests | nginx terminates TLS. ModSecurity runs the OWASP Core Rule Set, and the Rust agent evaluates site policy. |
| Control automated traffic | Match crawler networks, reputation feeds, request patterns and rate limits. Observe matches before enabling enforcement. |
| Investigate a block | Follow a request from the live dashboard to its rule, reason and available CRS evidence. |
| Manage sites independently | Assign per-site roles, review policy revisions and check which signed revision the agent has applied. |
| Monitor operations | Track latency, resource use and collection health. Export reports or send alerts to an HTTPS webhook. |

The included Compose deployment is a local demo. It runs a storefront and a community site on separate private networks. Only the gateway and console publish ports, both on loopback. Read [Before production](#before-production) before exposing a site.

## Run locally

Use Docker Compose v2, Python 3.9 or newer and OpenSSL with Ed25519 and `-addext` support. Run the commands from the repository root.

**Upgrading an existing installation?** Keep its original Compose project name so Docker reuses its database, Redis and policy volumes. For a deployment created under the previous default, set `COMPOSE_PROJECT_NAME=isolated-waf` in the local `.env` before running Compose. New installations default to `mirsox`. Existing `WAF_*` settings, API paths, webhook events and Prometheus metric names still work.

### 1. Start MirsOx

```sh
./demo/init.sh
docker compose build
docker compose up -d --no-build --wait
docker compose ps
```

The initialization script creates secrets and two short-lived demo certificates under `.runtime/`. Keep this directory private and out of version control. The script preserves existing credentials. After renewing certificates, recreate the gateway.

### 2. Open the console

Visit [MirsOx Operations](http://127.0.0.1:18090/). For the demo, choose **Access token** and use `.runtime/admin_token` for operator access or `.runtime/viewer_token` for read-only access. On macOS, `pbcopy < .runtime/admin_token` copies the token without printing it.

Both shared tokens grant access across sites without MFA. Keep the HTTP management listener on loopback. For individual access, [create a named account](#named-console-accounts), verify sign-in and disable shared tokens.

### 3. Compare the two sites

Send these requests without editing DNS or installing a certificate in the system trust store.

```sh
curl --cacert .runtime/demo-ca.pem --resolve shop.test:18443:127.0.0.1 \
  -i -A 'Mozilla/5.0' https://shop.test:18443/
curl --cacert .runtime/demo-ca.pem --resolve shop.test:18443:127.0.0.1 \
  -i -A 'ExampleBot/1.0' https://shop.test:18443/
curl --cacert .runtime/demo-ca.pem --resolve community.test:18443:127.0.0.1 \
  -i -A 'ExampleBot/1.0' https://community.test:18443/
```

With the initial policies, the browser request returns **200**, the bot gets **403** on the shop, and the same bot gets **200** on the community site. Open **Traffic explorer** and switch sites to compare the decisions.

The shop also classifies the default curl client as scripted and limits `/login` to three requests in 30 seconds. The community site supports WebSocket upgrades at `/chat`. See [demo/sites.toml](demo/sites.toml) for the site definitions.

Use `docker compose logs --tail=30 gateway` to inspect recent decisions. Stop the demo with `docker compose down` to retain its volumes.

## How it works

- **Gateway** terminates TLS, checks host and SNI, selects a fixed upstream and route, limits bursts and inspects bodies with ModSecurity and CRS. Each worker keeps up to 32 idle origin connections per site for up to four seconds and retires connections after 1,000 requests. Configure origins to keep idle connections open longer than that. If an origin closes a reused connection, nginx retries once. It never repeats a request such as POST after sending it. Requests with an encoded separator, dot segment, repeated slash, `#` or `;` in the path receive 400, because the gateway, rule engine and origin could read them differently. Add `path_parameters = true` to a `[[sites]]` entry only if the application needs `;` in paths. On servers that ignore the text after `;`, path rules and route limits can then be sidestepped. The gateway removes common client-address and identity headers, such as `X-Client-IP` and `Remote-User`, before forwarding. HTTPS origins use the configured service name for SNI and certificate verification. [nginx subrequest semantics](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) require the agent to use 403 internally for controlled denials. The gateway maps quota refusals to 429 with a retry delay and dependency failures to 503. An agent allow cannot override a CRS block.
- **The Rust agent** handles checks on a Unix socket. Each gateway worker can reuse up to 32 idle Unix socket connections for checks, with a 10-second idle timeout and a limit of 1,000 requests per connection. The agent makes a fresh decision for every request and matches user agents and merged IPv4/IPv6 intervals locally. An [atomic Redis script](https://redis.io/docs/latest/develop/programmability/eval-intro/) enforces sliding windows by site, route and client on a separate `limits` Redis server. Bans, recent CRS blocks and used challenge tickets stay on the `cache` server, so visitor traffic cannot crowd them out. The agent asks both servers at once, except on routes with active risk scoring, which read the CRS signal first. When the limits server reaches 128 MB, it drops the least recently used clients, which resets their quotas. Restarting it resets all quotas. Only routes with active risk scoring send the additional risk keys and arguments to Redis. IPv6 quotas group by /64. Quotas retain their keys across policy edits. A longer window cannot recover events that already expired.
- **The Rust bootstrap job** validates the TOML file, renders nginx configuration and seeds new sites. It drops root privileges before reading configuration or connecting to PostgreSQL.
- **The Rust control service** serves the console and API with Axum. Reads share up to six PostgreSQL connections. Viewer requests can use at most four of them, and each read query stops after ten seconds. Policy publication, bans and other operator writes use two separate connections, so slow reads cannot hold them up. The service stores immutable policy revisions and publishes JSON by atomic rename to a local volume. The agent polls every 500 ms. A heartbeat reports the loaded revision every two seconds with a ten-second expiry. Policy publication can precede enforcement. Check the applied revision. If a saved policy cannot be published, the API returns 503 with that reason and the service retries until it succeeds. The audit log records **Policy saved** and **Policy published** as separate entries. A control or SQL outage leaves existing policy in memory. A cold start of the full stack requires the database.
- **IP intelligence** downloads public IP ranges in the background. Requests use only the local Rust index. The service never sends a visitor's IP to a provider or connects to listed proxies.

## Service credentials and signed policies

For an upgrade, back up the database and private `.runtime` directory together. Run `./demo/init.sh`, rebuild the agent image and run `docker compose up -d --no-build --wait`. Apply this change to all services together. The new Redis ACL and policy format require matching service versions. Expect a brief interruption while the cache and enforcement agent restart.

- Only PostgreSQL and the one-shot bootstrap job receive the database owner password. Bootstrap applies [explicit PostgreSQL grants](agent/src/bin/bootstrap/roles.sql) on each run. Control can append revisions and manage console accounts. The collector can ingest events and perform retention, with no account or policy access. Initialization preserves the existing client identifier key independently of future database password changes.
- Redis loads a generated [ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) with separate agent and control users. Anonymous login is disabled on the cache server and limited to PING on the limits server. The cache keeps its disabled default user unrestricted, because Redis uses those permissions to reload saved bans after a restart. The local benchmark uses a separate INFO-only credential. Redis ACL changes require rerunning initialization and recreating the cache.
- Bootstrap and control sign the exact policy JSON with Ed25519. The agent receives only the public verification key. It verifies on startup and reload, outside the request path. A rejected update keeps the current policy active. Startup requires a valid signed snapshot. Hot reload also rejects decreasing revisions within the same configuration generation.
- The publisher stores the active policy digest, configuration generation and each site's highest published revision in the separate `policy_trust` volume. Only bootstrap and control can update it. The agent checks this read-only checkpoint after signature verification, including after a restart. A valid older signature cannot authorize a replay. Publishers reject decreasing revisions and changes to an existing revision's contents. To revert a policy, publish its previous contents as a new revision.
- Preserve `policy_trust` independently of the snapshot volume. Bootstrap initializes a missing checkpoint from the database. A missing or invalid checkpoint prevents agent startup. If publication stops between the two atomic file replacements, rerun bootstrap or restart control to republish from PostgreSQL. Protect the private signing key, publishers and Docker host. Replacing the checkpoint and database together can defeat rollback detection. The signature covers policy data only.

Run `uv run --frozen python demo/verify_privileges.py` to exercise permission boundaries and rejection of changed policies on disposable volumes.

## Backup and disaster recovery

Back up the running deployment from the project root. Use a new directory for each backup. The command streams a PostgreSQL archive to disk, checks its directory of contents and saves the policy checkpoint, site configuration and SHA-256 checksums. Repeat the backup if a concurrent policy publication interrupts it.

```sh
python3 demo/recovery.py backup ".runtime/backup-$(date +%Y%m%d-%H%M%S)"
```

Keep an encrypted off-host copy of the backup and separately protect the matching deployment secrets, certificates, custom GeoIP files and environment settings. The database contains authenticator keys. Checksums detect accidental damage. Restore only trusted backups. Compare the backup's checkpoint with the most recent independently retained checkpoint before starting a replacement deployment.

On a clean recovery host, restore the matching project files and secrets first. Place the saved `sites.toml` at `demo/sites.toml`. Set `BACKUP` to the trusted backup directory, then run the following commands with the same Compose project throughout.

```sh
docker compose build agent
docker compose up -d --wait db
python3 demo/recovery.py restore "$BACKUP"
docker compose up -d --no-build --wait
docker compose exec -T gateway nginx -t
```

Restore requires an empty database, matching configuration and key fingerprints, and an absent or identical trusted checkpoint. It never clears existing data. The database import runs in one transaction. Check policy revisions, site health, feed freshness, account access and gateway traffic before routing clients to the replacement.

The backup omits active sessions, recent client IP mappings and pending webhook deliveries. Pending reports are marked failed. A fresh host starts with empty Redis quotas and temporary bans, an empty collector buffer and fresh feed downloads. Reconcile outstanding bans and undelivered alerts separately. Retain the original volumes during recovery.

Run `uv run --frozen python demo/verify_recovery.py` for a disposable restore drill. It checks corrupted backups, nonempty destinations, policy activation, account and audit recovery, session invalidation, replay of a previously signed policy and database rollback.

## IP intelligence

The [source registry](agent/sources.json) defines 29 HTTPS exports, their IDs, formats, minimum sizes and polling intervals. These are local polling targets. Actual freshness depends on the publisher and network. Sources can overlap, and each site's policy decides how to handle a match.

| Category | Sources | Checks |
| --- | --- | --- |
| Malicious IP reputation | [GreenSnow](https://greensnow.co/), [FireHOL 24h abuse](https://github.com/firehol/blocklist-ipsets), [Blocklist.de](https://www.blocklist.de/en/export.html), [CINS Army](https://cinsscore.com/), [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [IPsum level 3](https://github.com/stamparm/ipsum) | 1 min, 5 min, 30 min, 1 h, 12 h and 24 h respectively |
| Public proxies | [Proxifly endpoints](https://github.com/proxifly/free-proxy-list), [Monosans exit IPs](https://github.com/monosans/proxy-list), FireHOL SOCKS and web proxy history | 5 min, 1 h and 10 min respectively |
| Bots and scripted clients | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests), Bing, [Apple](https://support.apple.com/en-us/119829), [DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot), [Common Crawl](https://commoncrawl.org/ccbot), [Amazon](https://developer.amazon.com/amazonbot), [OpenAI](https://developers.openai.com/api/docs/bots), [Anthropic](https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler) and [Perplexity](https://docs.perplexity.ai/guides/bots) | 6 h |
| Tor and VPN | Tor Project exits and X4BNet IPv4/IPv6 | 30 min and 6 h respectively |

**Malicious IP reputation** defaults to **Observe**, including on existing sites. Review matches in Traffic explorer before choosing **Block** in Security policies. A block applies on a match from any enabled list in that category. Existing bot and proxy modes also apply to the new lists. Bot ranges include legitimate search crawlers and user-requested page fetches. Shared addresses and reused IPs can cause false positives. An endpoint may differ from its proxy's exit address. An observed event records one reason even if several categories match.

Use **IP intelligence** to filter by group, check the source date when available and see when the agent last confirmed a verified snapshot. A cached source continues to apply until expiration. Unconfirmed means the control service is waiting for a matching heartbeat. Management polls every five seconds. The agent checks for new snapshots every 500 ms and reports its loaded versions every two seconds.

The downloader uses conditional HTTP requests where supported, checks response sizes and address ranges, and rejects redirects and unexpected shrinkage. It also rejects a list that covers too much of the Internet in total: 40 million IPv4 addresses for a VPN list, 4 million for a crawler list and 1 million for the others, with matching IPv6 limits. A failed download preserves the last valid data and retries with increasing delays. All sources expire after 48 hours without verification. Proxy, malicious and Tor feeds also expire based on the reported source time or last observed change, allowing 72 hours for the daily list. Counts sum distinct entries within each feed and can overlap between feeds.

On each snapshot change, the agent reads the full JSON file in a background task and hashes each source’s range list. It shares unchanged IPv4 and IPv6 indexes across snapshots and rebuilds only new or modified lists. Group assignments and expiry times come from the new snapshot. Removed sources disappear on swap. If validation fails, the previous snapshot stays in use and its expiry times still apply.

Set `WAF_DISABLED_FEEDS=proxifly,amznuser` to exclude selected IDs or `WAF_FEEDS=0` to clear all downloaded feeds. Recreate the control service after changing its environment. These settings apply across sites. Operator CIDRs and signatures remain active. Review source terms before commercial use. Run one control process per state volume.

The source registry is compiled into the Rust image. Run `docker compose build agent` after changes to Rust code or the registry. The bootstrap job, control service, collector, agent and demo origins share this image and run in separate containers. The console assets are mounted from `control/static`.

When changing the gateway template, upgrading from the Python services or editing `demo/sites.toml`, recreate the gateway along with the application services. The deployment generation now hashes the TOML file bytes, so even a comment change requires a matching gateway reload. These commands preserve the database and Redis volumes.

```sh
docker compose build agent
docker compose up -d --no-build --force-recreate --wait
```

## Named console accounts

Run the account commands from a trusted host terminal. The bootstrap service applies the additive database migration when you start the rebuilt stack.

```sh
docker compose exec control control account create alice shop:operator community:viewer
docker compose exec control control account list
```

Use a lowercase username beginning with a letter, with up to 48 letters, digits, underscores or hyphens. Enter a password of at least 15 characters and at most 256 bytes at the prompt. The CLI prints a private enrollment key once. Add it to your authenticator using time-based SHA-1, six digits and 30 seconds. Select **Account and authenticator** in the console. Keep device clocks synchronized. Only the current [TOTP](https://www.rfc-editor.org/rfc/rfc6238) step is accepted, once per account. Five failed attempts within the account's one-minute window block login until that window ends.

The console keeps its bearer credential in page memory. Named sessions expire after one hour. **Sign out** revokes the session on the server. Closing or refreshing the page loses the local credential but leaves the session valid until expiry. PostgreSQL stores Argon2id password hashes, session digests and retrievable authenticator keys. Protect the database and backups accordingly.

Each grant applies to one site. Viewers can read policies and redacted event data. Operators can also modify the site and read bans and audit records. Named writes include the account name in the audit log. The feed catalog is shared. Deployment metrics, resources and database status require access to every site.

The following commands replace all grants or remove an account. Both revoke its sessions. For password or authenticator recovery, remove and recreate the account with a fresh key.

```sh
docker compose exec control control account access alice shop:viewer
docker compose exec control control account remove alice
```

**Shared tokens remain enabled by default** and give installation-wide access without MFA. Verify a named operator login first. To require MFA, set `WAF_SHARED_TOKENS=0` in the project's `.env` and run `docker compose up -d --no-deps --force-recreate control`. This also disables existing token-based API clients and Prometheus scraping. Keep the secret files mounted. Restore `WAF_SHARED_TOKENS=1` and recreate control to re-enable shared access.

For API access, POST JSON containing `name`, `password` and `code` to `/v1/login`. Send the returned `token` as a bearer credential. GET `/v1/session` returns the account and grants. DELETE the same endpoint to sign out. Run `uv run --frozen python demo/verify_accounts.py` to check account behavior on disposable volumes.

## Operating the console

The console shows requests that actually passed through the MirsOx gateway. It starts empty. Generate a few requests with the commands above to verify the pipeline. Select a site at the top before investigating traffic or editing policy. All dates use the browser's time zone.

- **Overview** shows 60 intervals over 15 minutes, one hour, one day or seven days. Select a chart interval or **Peak interval** to inspect the requests recorded during that period. With the chart focused, use the arrow keys to move between intervals and Enter to open one. The line shows total traffic. The bars split denials into blocks and rate limits. The two rankings show up to five routes and five site-specific client references with the most denials. Select a row or enforcement reason to investigate.
- **P95 duration** opens requests at or above the displayed 95th percentile. Duration covers the whole gateway request, including the origin and any open connection. A WebSocket contributes a single record when it closes. A forwarded request can receive a 4xx from the origin and still have an allowed decision.
- **Traffic explorer** filters by decision, route, reason and minimum duration in milliseconds. Search for a request ID prefix, client reference prefix, exact method, status or recent IP. Selecting a different time range clears a pinned chart interval. Open a row to see details, find related events, open an incident or apply a timed ban. CSV downloads include the latest 500 matching rows and omit addresses and notes. Live updates poll every five seconds and pause while inspecting a chart, reviewing a drawer or viewing older pages. The header shows the last successful refresh time on desktop.
- **Incidents** lets operators record notes, move investigations into review, resolve them and reopen them. Under **Alert rules**, configure thresholds for combined blocks and rate limits, and for server errors. Defaults are 20 denials or 5 errors in a rolling minute. A zero disables that signal. The collector checks every five seconds and links each automatic incident to the latest matching request. Each rule has a 15-minute cooldown per site. Alerts appear inside the console. External delivery is opt-in. Threshold alerts never trigger bans. CRS bans have their own opt-in policy.
- **Security policies** controls filter modes, extra IP ranges and route budgets. Expand a category to add one address or CIDR per line. Review the change and enter a reason before publishing. Confirm the applied revision. To revert, choose **Revision history**, compare an earlier revision and restore it as a new revision. Reload stale drafts after a conflict. Deployment bindings remain operator-managed on disk.
- **IP bans** lists active bans by expiry. A ban covers one IPv4 address or a whole IPv6 /64 network, because one IPv6 customer can switch between all addresses in a /64. Existing single-address IPv6 bans are widened to their /64 when the control service starts. Review the peer address before applying a ban. An office, carrier or local Docker network can share one peer IP. Lifting a ban leaves other filters in effect.
- **IP intelligence**, **System health** and **Audit log** show feed coverage, recent readiness signals, active revisions and operator actions. The collector also receives the gateway's internal readiness probes. An unavailable collector makes gateway status uncertain even if enforcement is still working.

### System resource monitoring

Open **System health** to see CPU and memory for the Rust enforcement agent, control service and collector. Each sample covers one container across all sites. The measurements exclude the gateway, origins and host. The services read their own Linux cgroup v2 counters every two seconds without access to the Docker API. Memory includes charged cache. CPU usage is averaged between samples and 100% represents one core. The first CPU reading and unavailable counters appear as a dash. A missing or expired heartbeat removes the entire service sample.

The agent sends its sample with the existing Redis heartbeat. The collector uses its PostgreSQL heartbeat. If a dependency fails, the corresponding heartbeat may be unavailable even while the process is running. After ten seconds the next probe excludes stale samples. The console refreshes every five seconds while Live is active.

The control service checks Redis memory use and its configured limit, PostgreSQL connection pool activity and probe times for both dependencies. The probes run concurrently on demand with a 1.5-second timeout per dependency and share a two-second cache. Probe times include connection waits. The P95 duration in Overview measures gateway requests separately.

**Prometheus** can scrape `http://127.0.0.1:18090/metrics` from the local machine with the viewer bearer token. Keep the management listener private. The viewer token also grants read access to the console. Configure the scraper to read the token from the protected `.runtime/viewer_token` file. Missing values are omitted from the text output. Monitor `waf_heartbeat_fresh` and `waf_dependency_up` alongside CPU, memory and pool metrics so missing data is visible.

### Request diagnostics and overload protection

**System health → Request diagnostics** shows current active and waiting checks across all sites. The two-second agent heartbeat samples both gauges, so brief spikes can be missed. Times are arithmetic means since the corresponding process started. Failure counters accumulate until restart. Missing data is shown as a dash. The control service reads the same heartbeats for authenticated `/v1/resources` and `/metrics` requests.

| Measurement | Meaning |
| --- | --- |
| Admission wait | Time to obtain capacity for admitted checks, including immediate admission |
| Execution | Time inside the agent after admission, including any Redis call |
| Redis quota call | Completed script invocations, including errors and connection waits. Cancelled calls have no duration sample. |
| Authorization round trip | Nginx upstream time for the private check |
| Round trip outside agent | Estimated authorization time minus the agent handler duration, for matched observations |
| Other request time | Estimated request duration minus authorization and origin times when both are available. Includes client transfer and gateway processing. |

The collector uses gateway events with millisecond resolution. Residuals are clamped at zero and include scheduling delays. They cannot isolate CPU time or a specific socket queue. Only events received by the collector contribute. Separate stages can have different sample counts, and gateway and agent failures can overlap.

The agent defaults to **256 active checks** (`WAF_CHECK_LIMIT`, range 1–65536) and **64 waiting checks** (`WAF_QUEUE_LIMIT`, range 0–65536). Use zero waiting slots for immediate rejection when busy. The waiting deadline is 10 ms within the existing 300 ms decision deadline. These are per-process settings shared by all sites. They apply to authorization checks, leaving readiness, verification and management requests outside the queue. Recreate the agent to apply configuration changes. A full queue or expired wait returns 503 before the quota call or origin request. The gateway does not retry the check.

Prometheus exposes `waf_checks_active`, `waf_checks_queued`, `waf_checks_limit`, `waf_checks_queue_limit`, `waf_check_failures_total` by cause, and `waf_gateway_check_errors_total` by upstream status. For recent mean Redis quota time in milliseconds use this expression while requests are flowing.

```promql
1000 * rate(waf_stage_duration_seconds_sum{stage="redis"}[5m])
  / rate(waf_stage_duration_seconds_count{stage="redis"}[5m])
```

The isolated diagnostics check in `demo/benchmark.py` verifies queue saturation, deadline handling, metrics and recovery without pausing the running sites.

### Bot analytics and client investigations

**Bot analytics** counts retained requests with a recorded crawler list or a bot filter decision. Select a source or metric to inspect the matching requests in Traffic explorer. Each request contributes to one group. The AI provider total includes the OpenAI, Anthropic and Perplexity lists in the feed registry. A publisher IP match cannot establish which program made a request. The unlisted group includes bot filter decisions without a recorded publisher match, such as user-agent signatures or custom bot networks. Disabled filters, earlier blocks and other decisions can leave automation unattributed.

**Investigate client** opens from a request or retained incident. It shows up to seven days of retained activity for that site and client reference, including denial and CRS counts, active incidents and the latest 12 requests. Select a timestamp to find a request, or open all related requests. Both roles can inspect the timeline. Only operators see the recent IP, current ban status and current IP intelligence. The address mapping expires one hour after the most recent request.

**IP intelligence → IP lookup** accepts a single IPv4 or IPv6 address for operators. Results include the network organization when the ASN database supplies one. It checks the selected site's ban for that address, or its /64 for IPv6, and recent address records. A separate Unix socket on the private `intel` volume queries the agent's in-memory feed indexes and optional [country and ASN databases](geoip/README.md). The lookup sends no IP to a third party and consumes no visitor quota. Results describe current feed membership. They exclude site-specific custom ranges. An expired list stops matching immediately, while historical events retain their recorded source. A missing match does not establish that an address is safe.

### Attack map and scheduled reports

**Attack map** groups blocked and rate-limited requests by the country of the client IP. It shows confirmed CRS blocks separately. Choose a time range and select a highlighted country or table entry to inspect matching events. The map uses simplified [Natural Earth country outlines](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_admin_0_countries.geojson) stored locally as `control/static/world.json`. Small territories may appear only in the table. Color intensity is relative to the largest known count in the selected period. Map data is [public domain](https://www.naturalearthdata.com/about/terms-of-use/).

The collector uses the optional [local country database](geoip/README.md) when ingesting denials. Older events, missing databases and unmatched addresses appear under **Unknown location**. The stored country code remains with the event after the address expires. Only new denials receive codes after installation. IP geography can reflect a proxy or network exit point.

**Security reports → Edit schedule** lets operators opt into daily or weekly snapshots for one site. Both roles can open saved reports, export CSV and print to PDF. Schedules default to Off. The worker checks every ten seconds. Enabling or changing the frequency starts a new rolling report covering the preceding 24 hours or seven days. Subsequent runs occur one or seven days after the previous run. After downtime, the worker generates one current report and resumes that interval. Turning off the schedule keeps previous snapshots. Refresh the page to update the saved list, which shows up to 60 snapshots from the last 30 days. Reports retain aggregate counts and route IDs without client references or addresses.

Delivery defaults to local storage. To enable external delivery, set `WAF_REPORT_WEBHOOK` to a trusted HTTPS receiver, recreate the control service and explicitly select webhook delivery for the site. All opted-in sites share the same receiver. Each JSON POST includes `event` set to `waf.report`, archive `id`, `site`, `cadence` and the aggregate `report`. Deduplicate by deployment and archive ID. The worker saves the report and queues delivery in one transaction. The archive records pending, sent and failed delivery states.

### Live traffic, reports and notifications

**Overview** streams a sample every two seconds while the page is visible and Live is enabled. The strip shows the last ten seconds of collected requests, average requests per second, average outbound kilobits per second including HTTP response headers, denial count and latest request. The overview charts and event list retain their five-second refresh. Each site shares one Rust sampler across its viewers. Slow subscribers skip older samples. The stream reconnects automatically and omits IPs, client references and request IDs.

**Security reports** takes a snapshot of the last 24 hours or seven days. Use Refresh to regenerate it, Export CSV for aggregate data or Print / PDF to save the displayed report through the browser. Reports include route activity, outcomes, denial reasons, first recorded CRS rule category per confirmed block, automatic incident count, unique client references, outbound bytes and p95 latency. A storage cutoff or missing byte counts are flagged. Traffic totals cover received events only. The incident count comes from audit history and can include alerts for discarded traffic.

**Notifications** appear on Overview when a new automatic alert arrives after the first sample. To also forward alerts, configure `WAF_ALERT_WEBHOOK` with a trusted HTTPS receiver before starting the control service. Leave it unset to keep alerts local. The receiver must be authorized for all configured sites. The URL cannot contain user credentials or a fragment. Protect the value as a secret and avoid committing it. Redirects are disabled.

The control service sends a JSON POST with `event` set to `waf.incident`, numeric audit `id`, site ID, timestamp `at` and an automatic `summary`. Manual notes, request contents and IP addresses are excluded. Return a 2xx response and deduplicate by deployment and audit ID. PostgreSQL queues new automatic incidents in the same transaction as the audit entry.

Both workers check for work every five seconds. Each job has a 90-second lease and up to six delivery rounds. Each round tries three HTTPS requests with a five-second timeout, waiting two then four seconds between attempts. Failed rounds back off for 30, 60, 120, 240 and 480 seconds. Delivery can repeat after a crash, so receivers must deduplicate by deployment, event type and ID. Exhausted incidents are logged. Disabling or changing a webhook pauses jobs for its previous URL. Restoring that URL resumes outstanding work within source retention (30 days for reports and 90 days for incidents). The queue stores a fingerprint of the URL. Existing audit history and reports from before this migration are excluded.

**Dashboard counts** use per-site, per-second totals for actions, reasons and bytes. The collector updates them on insertion and retention deletion. Overview and live traffic read raw rows at partial-second boundaries. Distinct clients, p95 and top denials still use retained traffic records. Initial deployment backfills retained rows and takes a write lock on traffic. Allow for that migration when scheduling an upgrade. The authenticated `/v1/sites/{site}/live-snapshot` endpoint returns one sample in the same format as a stream update.

### Browser protection

Open **Security policies → Browser protection**. Select dedicated browser routes, choose **Observe**, review the change and publish. Inspect the score and signals in **Traffic explorer** before enabling **Challenge**. Protection defaults to Off on every site. WebSocket routes are excluded. Keep APIs, callbacks and non-browser clients on separate routes.

An example policy field for the demo shop is `"defense": {"mode":"observe","threshold":60,"routes":["pages"],"attack_until":0}`. Thresholds range from 1 to 100. Existing filter and firewall blocks still take priority.

| Signal | Points |
| --- | --- |
| Observed malicious IP, VPN/proxy/Tor, bot, or missing user agent | 60, 35, 25 or 15 respectively, one signal per request |
| At least half or three quarters of the rolling quota already consumed | 25 or 45 respectively |
| Quota refusal on the route within two minutes while scoring | 25 |
| Recent confirmed CRS block for the IP on this site | 40 for five minutes after detection |

Scores stop at 100. CRS history depends on event collection and asynchronous processing. A missing signal can reflect processing delay or an outage. Inspect **Browser challenge** and **Verification required** events to see how the threshold affects visitors.

At or above the threshold in Challenge mode, an HTML GET receives a 403 page that exchanges a single-use, 60-second ticket at the reserved `POST /_waf_verify` endpoint and reloads the page. Other requests requiring verification receive a plain 403. The gateway never replays a submitted body. The check requires JavaScript and cookies. Automated clients can complete it too.

The five-minute `__Host-waf_clearance` cookie is Secure, HttpOnly and SameSite=Lax. It applies across selected routes on one site and is bound to the policy revision, IP and user agent. Bans, quotas and request inspection still apply. The signing key is local to one agent process. Restarting the agent invalidates passes, and multiple independent replicas cannot share them.

**Under Attack** sets the score to 100, requires verification and halves selected route quotas, rounding up. This overrides Off and Observe. Choose 15 minutes, one hour or four hours in the console. The timer starts at review. The API accepts an absolute Unix expiry in seconds up to 24 hours ahead. The agent returns to the configured mode automatically at expiry. Publish with the timer set to Off to end it early.

### Firewall rules and scoped exceptions

Open **Security policies → Firewall rules → Add rule**. Enter a unique lowercase ID, choose conditions and start in **Observe**. Review the change, publish with a note and check the applied revision. Use **Move up** or **Move down** to change priority. Review matches by rule ID in **Traffic explorer** before switching to **Block**.

Each site supports up to 64 ordered rules. All conditions on a rule must match. The first matching block wins even if an earlier rule observes or exempts traffic. Otherwise only the first matching rule applies. Built-in filters, bans, rate limits and CRS still run. A rule match may therefore accompany a different final decision. Expiration uses UTC and takes effect without republishing.

| Condition | Behavior |
| --- | --- |
| Route and method | Exact configured route ID and original HTTP method |
| Path prefix | Case-sensitive, decoded once, matching the path and its children on a segment boundary. For example, `/admin` matches `/admin/logs` and excludes `/administrator`. The agent receives the escaped path without the query over its private socket. |
| Client IP | IPv4 or IPv6 CIDR checked against the resolved client address. The console converts a single address to a host prefix. |
| User-Agent | Case-sensitive substring, up to 128 printable ASCII characters. This header alone cannot authorize an exception. |
| Content-Type | An explicit media type such as `application/json`, ignoring case and parameters. |
| Accept | Matches an explicit comma-separated media type, ignoring case and parameters including quality weights. Wildcards do not expand. |
| Crawler IP list | Requires membership in the selected unexpired publisher list. A claimed crawler name alone is insufficient. IP membership identifies an address range and does not authenticate the process sending the request. |
| Country and ASN | Optional [local databases](geoip/README.md). Missing data disables the corresponding controls. |

**Identify monitor** records a named monitoring service. Use the rule ID as the service name, enter a canonical address range controlled by the provider and a case-sensitive User-Agent substring, then optionally restrict the route, method or media type. A match records the rule ID and labels an otherwise allowed decision as Monitoring service. Normal blocks and quotas still apply. Review the provider ranges regularly. This is operator-defined attribution and provides no authentication. The gateway forwards media headers only for matching and excludes them from traffic records.

**Exempt one filter** requires a route, one filter, an owner, an expiry and a client CIDR. For the Bots filter only, a specific published crawler list can supply the address scope. A missing or expired list stops matching. Other filters and custom blocks remain active. For example, this entry under the policy's `rules` array exempts published Google crawler addresses from the bot filter for GET requests on the pages route until the specified Unix timestamp.

```json
{
  "id": "search-crawler",
  "action": "except",
  "route": "pages",
  "method": "GET",
  "bot_source": "google",
  "except": "bots",
  "owner": "site-operations",
  "expires": 1798761600
}
```

Use `observe`, `monitor`, `block` or `except` in the API. The media fields are `content_type` and `accept`. Omit unused conditions. Review all existing rules when replacing a policy through the API. Traffic records include the matched custom rule ID and, when attributed, the crawler list ID. Search either ID in Traffic explorer. Rules and exceptions follow normal revision history and rollback.

### Access and retention

Run `./demo/init.sh` when upgrading an existing installation to provision the additional `.runtime/viewer_token`. The viewer token works across all sites. It can read site policies, including custom ranges, and investigation notes. It cannot modify state or retrieve the ban list, audit log or exact client addresses in event records. Keep sensitive information out of notes. Both tokens grant installation-wide access and are shared credentials. Shared-token actions have no individual attribution.

The gateway sends structured access metadata and transient ModSecurity connector diagnostics to the Rust collector over a private [nginx syslog socket](https://nginx.org/en/docs/syslog.html). Diagnostics can contain sensitive request fragments. Restrict access to the telemetry volume. The collector parses diagnostics in memory and discards the original text before queuing events. It never writes the diagnostic text, URI, query, matched values, cookies, authorization headers or body to the database. ModSecurity file auditing remains off.

### CRS evidence and automatic bans

In **Traffic explorer**, search for a six-digit rule ID or select **WAF inspection** and open a request. Confirmed inbound CRS blocks show the blocking rule, inbound anomaly score and up to 32 distinct matched rules with categories and severities. A generic inspection response without a matching block record has no strike. Historical events are not backfilled.

The collector matches the site hostname and gateway request ID. It requires an inbound threshold denial (949110 or 949111) and a local inspection 403. It retains at most 4,096 pending requests for up to 30 seconds. Connector format changes, truncated messages and packet loss can leave evidence incomplete. Verify attribution with the integration suite after gateway upgrades.

Each confirmed request counts once per site and client in a rolling 15-minute window. The event detail shows that count at the time of the request. Bot, reputation, manual ban, rate limit and upstream responses do not add strikes. Automatic bans are **off by default**. Before opting in, verify client attribution and review observed blocks for false positives and shared client addresses.

To enable a site, add this example field inside its `[[sites]]` entry before nested tables, then recreate the stack.

```toml
crs_bans = { threshold = 5, seconds = 60, max_seconds = 900 }
```

The first five strikes in this example trigger a 60-second ban of the IPv4 address or IPv6 /64. Strikes from all addresses in one /64 count together. For each additional five strikes in the window, the duration of a new ban doubles up to 900 seconds. The threshold accepts 2–10,000 and durations accept 1–86,400 seconds with the maximum at least as long as the initial duration. Active bans keep their existing expiry. Check **System health** for the site setting, **IP bans** to review or lift bans and **Audit log** for requested and completed actions.

The control service checks new confirmed blocks every two seconds when any site opts in. It skips historical events at startup and ignores triggers older than 30 seconds. After restart, new blocks can still count earlier strikes inside the 15-minute window. Removing the field stops new automatic bans after redeployment. Existing bans expire normally and lifting one leaves the strike history intact.

### Retention and delivery

The collector container sets `net.unix.max_dgram_qlen` to 1,024 before binding the private syslog socket. This gives short bursts room to queue before the Rust reader receives them. The setting is confined to the collector network namespace. Override it with `WAF_EVENT_QUEUE` and recreate the collector to change the limit. A larger queue can hold more transient diagnostics in kernel memory. It does not provide disk persistence.

The Rust collector buffers up to 2,048 messages and writes up to 250 events per PostgreSQL batch. A partial batch flushes after at most 400 ms of collection time. The collector prunes once a minute. Traffic is retained for seven days with a target ceiling of 250,000 recent events per site. The console flags windows shortened by this ceiling. Durable traffic rows use a keyed, per-site client reference. Operators can see recent addresses through an unlogged PostgreSQL table for one hour after last activity. Cases and audit records expire after 90 days. Ban audit entries include the exact address. Redis holds active ban keys until expiry and an expiry index for listing them. Review database backups and retention before handling real visitor data.

#### Database outage recovery

The collector binds its socket without waiting for a database connection. Normal traffic goes directly to PostgreSQL. When an insert fails or takes longer than 500 ms, the collector writes a redacted batch to the private `event_buffer` volume. A separate connection replays the queue in order, with a ten-second limit per batch. While traffic is queued, newer batches join the end of the queue. An event that the database permanently refuses is discarded and counted as dropped, so it cannot hold up the others. The collector removes each file after PostgreSQL acknowledges the batch. Duplicate request IDs are ignored, including retries after an ambiguous commit.

Files contain the keyed client reference and sanitized event metadata. They omit raw addresses, headers, URLs, bodies and connector text. The collector keeps the addresses of buffered events in memory for up to 60 seconds, so recent-address lookups and automatic bans continue while the database is slow. After a restart or a longer outage, replayed events do not populate the lookup. Protect the volume as traffic history. Keep it across restarts and run one collector per volume. Removing volumes deletes pending events.

A sustained outage benchmark measured capacity and replay speed under synthetic traffic. Run `uv run --frozen python demo/benchmark.py --buffer-outage` to fill the current buffer in an isolated stack. To measure replay under concurrent traffic use `uv run --frozen python demo/benchmark.py --buffer-live`. Both fixtures use synthetic events and stop only their own database.

The Rust collector uses fast gzip compression when it reduces batch size. Both compressed `.batch.gz` files and earlier plain `.batch` files replay in sequence after a restart. Before downgrading to a collector without gzip support, let the queue drain and verify that pending events and bytes are zero. Each compressed file must decode to a single complete batch of at most 4 MiB. Compression provides no encryption.

The queue holds up to 32 MiB of batch data as stored on disk or 4,096 files, whichever comes first. File metadata and the status file use additional space. Full queues preserve older batches and drop incoming batches. Files expire after seven days. Malformed batches are discarded and counted. An outage of the collector itself, a socket overflow, disk errors or a crash before a batch reaches storage can still leave gaps. Historical replay restores event totals. It does not recreate expired alert windows.

Open **System health → Traffic event buffer** to check the backlog and disk use. The control service reads the status file independently of PostgreSQL. The authenticated `/v1/resources` response includes `buffer` and `/metrics` exports `waf_event_buffer_pending`, `waf_event_buffer_bytes`, `waf_event_buffer_limit_bytes`, `waf_event_buffer_replayed_total`, `waf_event_buffer_dropped_total` and `waf_event_buffer_errors_total`. Counts cover buffered records only. A replay counts acknowledged records including duplicates. The status snapshot refreshes every two seconds and expires after ten seconds. Counter changes since the last snapshot can be lost on restart. Investigate rising drops, errors or a queue that fails to drain after recovery.

MirsOx continues inspecting requests. Dashboard totals and alerts cover received records only. Audit writes around Redis changes record both intent and completion, which can differ if a dependency fails.

## Integration and operations

**System health → Edit site profile** lets an operator set a display name and responsible team for the selected site. Both are visible to viewers. Saving checks the profile revision and records an audit entry. Deployment bindings remain under host control.

Run this read-only preflight from the repository root before applying a staged site configuration. It needs Rust and OpenSSL on the host. Substitute the paths to your candidate configuration and certificate directory.

```sh
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- check demo/sites.toml .runtime/certs
```

It lists domain, origin, transport, route count, certificate expiry and configuration generation. It validates the site contract and initial policies, checks hostnames and public key matches, and requires at least one day of certificate life. The check treats the leaf certificate as locally trusted. Verify the public trust chain, origin connectivity and existing stored policies separately.

Use [demo/sites.toml](demo/sites.toml) as the deployment contract. Add a private origin service reachable only by the gateway, a separate internal network and an approved origin ID. Add the site with stable IDs, a unique lowercase hostname, one quota per route and matching `.runtime/certs/<id>.crt` and `.key`. Only the operator can edit these bindings. The example uses HTTP on isolated demo networks. For upstream HTTPS, set `tls = true` and provide a trusted certificate valid for the configured service name. Supply the relevant CA bundle to nginx if required. Keep direct public access to origins disabled.

Routes match the path and its children on a segment boundary across all methods. The longest match wins. A root route is an explicit fallback. Without it, unmatched requests return 404. All sites share the same CRS settings and 1 MiB body limit in this build. Recreate the stack after changing origins, certificates or routes. The bootstrap job seeds only new sites. Existing site policies come from PostgreSQL. Changing the route ID set of an existing site needs a policy migration. Never recycle a site ID for a different customer.

### Client IP behind a proxy

Each site uses the direct peer by default. To opt in, add a `client_ip` field inside that site's `[[sites]]` entry, before any nested tables. Replace the example addresses with the actual proxy egress addresses as seen by nginx.

```toml
client_ip = { header = "X-Forwarded-For", trusted_proxies = ["192.0.2.10/32", "2001:db8::10/128"] }
```

Use dedicated proxy ranges only. The bootstrap job accepts 1 to 1,024 distinct IPv4 or IPv6 network CIDRs and rejects default routes, host bits and unsupported headers. For a single proxy, prefer an exact /32 or /128. Never trust a shared Docker or NAT address that also carries direct visitor traffic.

- With `X-Forwarded-For`, [nginx](https://nginx.org/en/docs/http/ngx_http_realip_module.html) walks the chain from the right through trusted hops. Configure the edge proxy to overwrite untrusted input or append the actual caller address.
- With `CF-Connecting-IP` or `X-Real-IP`, use a trusted proxy that overwrites the header with one verified address. Maintain the trusted ranges in TOML. This setting does not restrict direct connections to the gateway.
- Untrusted peers keep their socket address. A request that still resolves to a trusted proxy address receives HTTP 400. This includes missing and unusable headers from a trusted peer.
- The resolved address feeds nginx limits, agent checks, bans, traffic records and upstream `X-Forwarded-For` and `X-Real-IP`. The gateway clears incoming `CF-Connecting-IP` and `True-Client-IP` before forwarding.

Recreate the stack after editing TOML. Check **System health → Site configuration** for the selected header and trust count. Verify separate addresses from two clients in Traffic explorer before relying on per-client bans.

### Management API

The API requires `Authorization: Bearer <operator token>`. Use the following routes on the management listener.

| Method and path | Purpose |
| --- | --- |
| GET /v1/databases | Agent database availability, DB-IP source flags, build timestamps and update setting |
| GET /v1/resources | Installation-wide resource snapshot and dependency probes for either authenticated role |
| GET /metrics | Authenticated Prometheus text exposition with fixed service labels |
| GET /v1/session | Check the authenticated role |
| GET /v1/sites/{id}/overview | Traffic aggregates for `window=15m`, `1h`, `24h` or `7d`. Use `compact=true` for status only. |
| GET /v1/sites/{id}/live | Authenticated server-sent events with rolling ten-second totals and latest alert timestamps |
| GET /v1/sites/{id}/geography | Denials by country for the selected overview window |
| GET or PUT /v1/sites/{id}/schedule | Read schedule and archive list. Operators can send `{"cadence":"daily","deliver":false}` with cadence `off`, `daily` or `weekly`. |
| GET /v1/sites/{id}/archive/{seq} | Saved aggregate report for the selected site |
| GET /v1/sites/{id}/report | Aggregate snapshot for `window=24h` or `window=7d` |
| GET /v1/sites/{id}/bots | Crawler counts for the selected overview window |
| GET /v1/sites/{id}/clients/{reference} | Seven-day activity for a 20-character client reference. Recent IP details require operator access. |
| POST /v1/sites/{id}/lookup | Operator only. Submit `{"address":"192.0.2.1"}` for current local intelligence and a recent client reference when available. |
| GET /v1/sites/{id}/events | Filter denied requests by `country` (two uppercase letters or `unknown`). Other filters include `crawler` (source ID, `all`, `listed` or `unlisted`), `window`, `action`, `route`, `reason`, `q`, `min_ms`, `bucket_end`, `limit` and `before`. Use `action=denied` for blocked and rate-limited traffic. Set `bucket_end` to an inclusive Unix timestamp in milliseconds to retrieve one interval of length `window / 60` ending at that time. |
| GET /v1/sites/{id}/incidents | List active investigations or use `resolved=true` |
| PUT /v1/sites/{id}/incidents/{request_id} | Set `state` to `open`, `reviewing` or `resolved` and supply `note` |
| GET or PUT /v1/sites/{id}/thresholds | Inspect or update the `denied` and `errors` thresholds |
| GET /v1/sites/{id}/audit | Read actions, newest first |
| GET /v1/sites/{id}/bans | List active bans and expiry times |
| GET /v1/sites/{id}/revisions/{revision} | Read a previous policy for comparison or restoration |
| GET /v1/sites | List enrolled hosts and routes |
| GET /v1/feeds | Inspect source URLs, refresh schedules, range counts, expiry and agent confirmation |
| GET /v1/sites/{id} | Read current policy, desired revision and agent heartbeat |
| PUT /v1/sites/{id} | Submit `expected_revision` and the full `policy` from GET. Conflicting edits return 409. Optional `policy.networks` maps `bots`, `vpn`, `proxy`, `malicious` or `tor` to arrays of CIDRs. |
| GET /v1/sites/{id}/revisions | List the last 50 revision numbers and publication times |
| POST /v1/sites/{id}/bans | Supply `address` and `seconds` from 1 to 2,592,000 |
| DELETE /v1/sites/{id}/bans/{address} | Remove that manual ban. Independent network policy still applies. |

## Optional gateway allocator

The default gateway uses glibc. In a local comparison, TCMalloc used lower CPU time per request with a small increase in peak sampled gateway memory. A mixed workload also recorded higher peak memory and more timeouts with TCMalloc on a shared host. The optional image keeps the same Nginx, ModSecurity and CRS configuration. Build and test it in an isolated project before switching the local gateway.

```sh
docker compose -f compose.yaml -f compose.tcmalloc.yaml build gateway
WAF_TEST_TCMALLOC=1 uv run --frozen python demo/verify.py
WAF_TEST_TCMALLOC=1 uv run --frozen python demo/verify_proxy.py
```

To switch a running demo, recreate the gateway with the override. This briefly interrupts connections. Use both Compose files on subsequent updates to retain the selection.

```sh
docker compose -f compose.yaml -f compose.tcmalloc.yaml up -d --no-deps --no-build --wait gateway
```

To restore the default image, run `docker compose up -d --no-deps --no-build --wait gateway`. To sample gateway CPU, use `demo/gateway_profile.py`, which runs a separate disposable image.

## Verification

Use a Unix Rust toolchain for unit tests, including offline checks for feed validation, revalidation and expiry. Use Python 3.12–3.14 with uv for the integration checks after initialization and build. The integration check creates and removes a separate randomly named Compose project, its volumes and temporary ports. It disables webhooks and external feed downloads, uses controlled CIDRs, and stops dependencies only inside that project.

```sh
(cd agent && cargo test --locked)
uv run --frozen python demo/verify.py
uv run --frozen python demo/verify_buffer.py
uv run --frozen python demo/verify_proxy.py
uv run --frozen python demo/verify_accounts.py
uv run --frozen python demo/verify_privileges.py
uv run --frozen python demo/verify_recovery.py
```

## Before production

The demo assumes a trusted Docker host, private project networks and trusted policy publishers. Before connecting MirsOx to a live application, review these deployment decisions.

- **Access** — Verify [named operator accounts](#named-console-accounts) with MFA, disable shared tokens and restrict management access. Shared tokens work across all sites by default.
- **Origin and client identity** — Keep origins private and [verify the client IP](#client-ip-behind-a-proxy) before trusting forwarded headers. Docker Desktop may present one shared address.
- **Recovery** — Protect service credentials and signing keys. Rehearse a [restore](#backup-and-disaster-recovery) with a trusted backup and the latest policy checkpoint.
- **Data and licensing** — Keep gateway diagnostics private. Review feed licenses, coverage and retention for your deployment.
- **Application controls** — Keep authorization, account limits and WebSocket message validation in the application. MirsOx inspects the WebSocket handshake only. Application failed-login signals are still pending.
