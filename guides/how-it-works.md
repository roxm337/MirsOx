# How MirsOx works

What each part does with a request, and how policies are protected.

```mermaid
flowchart LR
    visitor([Visitor]) -->|HTTPS| gateway["Gateway<br/>nginx, ModSecurity, CRS"]
    gateway -->|allowed requests| origins["Your applications"]
    gateway <-->|allow, block or challenge| agent["Policy agent<br/>Rust"]
    agent <--> redis[("Redis<br/>bans and quotas")]
    gateway -->|events| collector["Collector<br/>Rust"]
    collector --> postgres[("PostgreSQL")]
    operator([Operator]) --> control["Console and API<br/>Rust"]
    control <--> postgres
    control -->|bans| redis
    control -->|signed policies| agent
```

## Gateway

The gateway terminates TLS, checks host and SNI, selects a fixed upstream and route, limits bursts and inspects bodies with ModSecurity and CRS. CRS inspects a request before the agent checks bans and quotas. Only the [limits per client](sites.md#limits-per-client) come first.

Each worker keeps up to 32 idle origin connections per site for up to four seconds and retires connections after 1,000 requests. Configure origins to keep idle connections open longer than that. If an origin closes a reused connection, nginx retries once. It never repeats a request such as POST after sending it.

Requests with an encoded separator, dot segment, repeated slash, `#` or `;` in the path receive 400, because the gateway, rule engine and origin could read them differently. Add `path_parameters = true` to a `[[sites]]` entry only if the application needs `;` in paths. On servers that ignore the text after `;`, path rules and route limits can then be sidestepped. Letter case and front controllers can have the same effect. See [origins that serve one page under several paths](sites.md#origins-that-serve-one-page-under-several-paths).

The gateway removes the client-address and identity headers of common proxies and sign-in services, such as `X-Client-IP`, `Remote-User`, `X-Forwarded-Email` and `X-Auth-Request-User`, before forwarding. The [full list](../gateway/forward.inc) names single headers. If your origin trusts another one, such as `X-Remote-Extra-*`, add it there. Signed tokens, such as `Cf-Access-Jwt-Assertion`, pass through, so the origin must check their signature. HTTPS origins must present a valid certificate for their [configured name](sites.md#origins).

[nginx subrequest semantics](https://nginx.org/en/docs/http/ngx_http_auth_request_module.html) require the agent to use 403 internally for controlled denials. The gateway maps quota refusals to 429 with a retry delay and dependency failures to 503. An agent allow cannot override a CRS block.

[CRS exceptions](policies.md#correct-a-false-block) travel in the signed policy. The agent verifies the policy and writes a rule file for each site into a new folder on the socket volume, named after its contents. It builds the rules from the checked rule number, path, field and date. The owner and reason never reach nginx. A [script](../gateway/rules.sh) in the gateway copies the folder, runs `nginx -t` and reloads. If nginx refuses the files, the former ones stay. The rules sit inside the server block of their site, so they never depend on the Host header. Each readiness check carries the version that nginx has loaded. A change counts as applied only when that version holds the exceptions of the policy that the agent enforces.

## Policy agent

The Rust agent handles checks on a Unix socket. Each gateway worker can reuse up to 32 idle Unix socket connections for checks, with a 10-second idle timeout and a limit of 1,000 requests per connection. The agent makes a fresh decision for every request and matches user agents and merged IPv4/IPv6 intervals locally.

An [atomic Redis script](https://redis.io/docs/latest/develop/programmability/eval-intro/) enforces sliding windows by site, route and client on a separate `limits` Redis server.

Bans, recent CRS blocks and used challenge tickets stay on the `cache` server, so visitor traffic cannot crowd them out. The agent asks both servers at once, except on routes with active risk scoring, which read the CRS signal first.

When the limits server reaches 128 MB, it drops the least recently used clients, which resets their quotas. Restarting it resets all quotas. Only routes with active risk scoring send the additional risk keys and arguments to Redis.

IPv6 quotas, bans and burst limits group by /64. Quotas retain their keys across policy edits. A longer window cannot recover events that already expired.

## Control service

The Rust control service serves the console and API with Axum.

Reads share up to six PostgreSQL connections. Viewer requests can use at most four of them, and each read query stops after ten seconds. Policy publication, bans and other operator writes use two separate connections. Sign-ins, sign-outs and the session check on each named request use two more. Slow reads cannot hold up either group.

The service stores immutable policy revisions and publishes JSON by atomic rename to a local volume. The agent polls every 500 ms. A heartbeat reports the loaded revision every two seconds with a ten-second expiry. Policy publication can precede enforcement. Check the applied revision.

If a saved policy cannot be published, the API returns 503 with that reason and the service retries until it succeeds. The audit log records **Policy saved** and **Policy published** as separate entries.

A control or SQL outage leaves existing policy in memory. A cold start of the full stack requires the database. If the control service restarts while the database is down, it waits for it. Until then the console, the API and `/metrics` do not answer, and warnings reach only the log and the alert webhook.

If the database stops while the service runs, **System health** stays open for shared tokens and for everyone who was already signed in to an account with access to every site. Such a session still ends after an hour. Nobody can sign in until the database returns.

## Bootstrap job

The Rust bootstrap job validates the TOML file, renders nginx configuration and seeds new sites. It drops root privileges before reading configuration or connecting to PostgreSQL. The steps that plan, revert or restore a route change do the same.

## IP lists

The control service downloads public IP ranges in the background. Requests use only the local Rust index. The service never sends a visitor's IP to a provider or connects to listed proxies. See [IP intelligence](ip-intelligence.md).

## Service credentials and signed policies

MirsOx assumes that you trust the Docker host, the private project networks and the services that publish policies.

For an upgrade, back up the database and private `.runtime` directory together. Run `./demo/init.sh`, rebuild the agent image and run `docker compose up -d --no-build --wait`. Apply this change to all services together. The new Redis ACL and policy format require matching service versions. Expect a brief interruption while the cache and enforcement agent restart.

- Only PostgreSQL and the one-shot bootstrap job receive the database owner password. Bootstrap applies [explicit PostgreSQL grants](../agent/src/bin/bootstrap/roles.sql) on each run. Control can append revisions and manage console accounts. It can add to the audit log and the account activity log, but cannot delete from them. The collector can ingest events and perform retention, with no account or policy access. Initialization preserves the existing client identifier key independently of future database password changes.
- Redis loads a generated [ACL](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/) with separate agent and control users. Anonymous login is disabled on the cache server and limited to PING on the limits server. The cache keeps its disabled default user unrestricted, because Redis uses those permissions to reload saved bans after a restart. The local benchmark uses a separate INFO-only credential. Redis ACL changes require rerunning initialization and recreating the cache.
- Bootstrap and control sign the exact policy JSON with Ed25519. The agent receives only the public verification key. It verifies on startup and reload, outside the request path. A rejected update keeps the current policy active. Startup requires a valid signed snapshot. Hot reload also rejects decreasing revisions within the same configuration generation.
- The publisher stores the active policy digest, configuration generation and each site's highest published revision in the separate `policy_trust` volume. Only bootstrap and control can update it. The agent checks this read-only checkpoint after signature verification, including after a restart. A valid older signature cannot authorize a replay. Publishers reject decreasing revisions and changes to an existing revision's contents. To revert a policy, publish its previous contents as a new revision.
- Preserve `policy_trust` independently of the snapshot volume. Bootstrap initializes a missing checkpoint from the database. A missing or invalid checkpoint prevents agent startup. If publication stops between the two atomic file replacements, rerun bootstrap or restart control to republish from PostgreSQL. Protect the private signing key, publishers and Docker host. Replacing the checkpoint and database together can defeat rollback detection. The signature covers policy data only.

Run `uv run --frozen python demo/verify_privileges.py` to exercise permission boundaries and rejection of changed policies on disposable volumes.

## Data the gateway shares

The gateway sends structured access metadata, nginx request errors and transient ModSecurity connector diagnostics to the Rust collector over a private [nginx syslog socket](https://nginx.org/en/docs/syslog.html). Errors and diagnostics can contain sensitive request fragments. Restrict access to the telemetry volume. The collector parses them in memory and discards the original text before queuing events. It never writes the diagnostic text, URI, query, matched values, cookies, authorization headers or body to the database or to a log. ModSecurity file auditing remains off.

Each event names what decided it: the policy revision, the configuration generation and the versions of nginx, ModSecurity and CRS in the gateway. The generation is the start of the SHA-256 digest of `demo/sites.toml`. A request that the gateway or CRS refused before the policy check, or that the agent did not answer, has no revision. Events from before version 0.2 show these fields as unknown.

A request to the verification endpoint leaves an event only when CRS refuses it. Otherwise the gateway sends just its ID, so the collector can release its CRS evidence and count the request.

## Event delivery and retention

The table shows what a failure does to requests and records. The [operations guide](operations.md#when-a-part-fails) adds the warnings.

| Unavailable | Requests | Records |
| --- | --- | --- |
| PostgreSQL | Checked with the policy in memory | Buffered on disk, then replayed |
| Collector | Checked | Lost and counted |
| Control service | Checked with the policy in memory | Stored |
| Either Redis server, or the policy agent | Refused with 503 | Stored as errors |

The collector container sets `net.unix.max_dgram_qlen` to 1,024 before binding the private syslog socket. This gives short bursts room to queue before the Rust reader receives them. The setting is confined to the collector network namespace. Override it with `WAF_EVENT_QUEUE` and recreate the collector to change the limit. A larger queue can hold more transient diagnostics in kernel memory. It does not provide disk persistence.

The Rust collector buffers up to 2,048 messages and writes up to 250 events per PostgreSQL batch. A partial batch flushes after at most 400 ms of collection time. The collector prunes once a minute. Traffic is retained for seven days with a target ceiling of 250,000 recent events per site. Beyond the ceiling, up to 50,000 older events with CRS evidence stay, so a flood of ordinary requests cannot push out the record of an attack. Traffic explorer, CRS matches and client activity show them. Totals, charts, rankings and reports count only the period with every event, and the console flags windows shortened by the ceiling. Durable traffic rows use a keyed, per-site client reference. Operators can see recent addresses through an unlogged PostgreSQL table for one hour after last activity. Cases and audit records expire after 90 days. Ban audit entries include the exact address. Redis holds active ban keys until expiry and an expiry index for listing them. Review database backups and retention before handling real visitor data.

### Database outage recovery

The collector binds its socket without waiting for a database connection. Normal traffic goes directly to PostgreSQL. When an insert fails or takes longer than 500 ms, the collector writes a redacted batch to the private `event_buffer` volume. A separate connection replays the queue in order, with a ten-second limit per batch. While traffic is queued, newer batches join the end of the queue. An event that the database permanently refuses is discarded and counted as dropped, so it cannot hold up the others. The collector removes each file after PostgreSQL acknowledges the batch. Duplicate request IDs are ignored, including retries after an ambiguous commit.

Files contain the keyed client reference and sanitized event metadata. They omit raw addresses, headers, URLs, bodies and connector text. The collector keeps the addresses of buffered events in memory for up to 60 seconds, so recent-address lookups and automatic bans continue while the database is slow. After a restart or a longer outage, replayed events do not populate the lookup. Protect the volume as traffic history. Keep it across restarts and run one collector per volume. Removing volumes deletes pending events.

A sustained outage benchmark measured capacity and replay speed under synthetic traffic. Run `uv run --frozen python demo/benchmark.py --buffer-outage` to fill the current buffer in an isolated stack. To measure replay under concurrent traffic use `uv run --frozen python demo/benchmark.py --buffer-live`. Both fixtures use synthetic events and stop only their own database.

The Rust collector uses fast gzip compression when it reduces batch size. Both compressed `.batch.gz` files and earlier plain `.batch` files replay in sequence after a restart. Before downgrading to a collector without gzip support, let the queue drain and verify that pending events and bytes are zero. Each compressed file must decode to a single complete batch of at most 4 MiB. Compression provides no encryption.

The queue holds up to 32 MiB of batch data as stored on disk or 4,096 files, whichever comes first. File metadata and the status file use additional space. Full queues preserve older batches and drop incoming batches. On a busy site the file limit comes first: the collector writes a file at least every 400 ms, so the queue covers an outage of about 27 minutes. Files expire after seven days. Malformed batches are discarded and counted. A file that stays unreadable after five attempts is skipped and counted as a gap. An outage of the collector itself, a socket overflow, disk errors or a crash before a batch reaches storage can still leave gaps. After the collector restarts, each nginx worker also loses the first event it sends. Requests are still inspected and blocked during these gaps. The collector finds them by comparing its records with nginx's own request counter, and keeps the period and cause of the last 100 gaps for seven days. While the collector is away, the console and reports list the time since its last status as unverified. When it is stopped normally, it stores what it has received first. Historical replay restores event totals. It does not recreate expired alert windows.

Open **System health → Traffic event buffer** to check the backlog, disk use, the age of the oldest event and the estimated time until the buffer is full. The control service reads the status file independently of PostgreSQL. The authenticated `/v1/resources` response includes `buffer` and `/metrics` exports `waf_event_buffer_pending`, `waf_event_buffer_bytes`, `waf_event_buffer_limit_bytes`, `waf_event_buffer_replayed_total`, `waf_event_buffer_dropped_total` and `waf_event_buffer_errors_total`, with [more metrics](operations.md#system-resource-monitoring) for age and files. Counts cover buffered records only. A replay counts acknowledged records including duplicates. The status snapshot refreshes every two seconds and expires after ten seconds. Counter changes since the last snapshot can be lost on restart. Investigate rising drops, errors or a queue that fails to drain after recovery.

MirsOx continues inspecting requests. Dashboard totals and alerts cover received records only. Audit writes around Redis changes record both intent and completion, which can differ if a dependency fails.
