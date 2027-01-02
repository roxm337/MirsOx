# Run and monitor MirsOx

Upgrades, monitoring, warnings, failures, overload limits, and backup and restore.

## Upgrade or redeploy

These steps are for the demo profile. With the production profile, see [Update MirsOx](production.md#update-mirsox).

When changing the gateway template, upgrading from the Python services or editing `demo/sites.toml`, recreate the gateway along with the application services. The deployment generation now hashes the TOML file bytes, so even a comment change requires a matching gateway reload. These commands preserve the database and Redis volumes.

```sh
docker compose build agent
docker compose run --rm --no-deps bootstrap bootstrap plan
docker compose up -d --no-build --force-recreate --wait
```

The second command checks the site file against the stored policies and changes nothing. Stop there if it reports an error, because the last command stops the gateway before the bootstrap job runs. See [changing routes](sites.md#change-routes-on-a-live-site).

Services restart after a crash. They also come back after a reboot if Docker starts with the host. A service you stop with `docker compose stop` stays stopped.

`--wait` returns when every health check passes. The agent, control and collector checks need an answer from the running process, so a socket or file left by an earlier process does not count. Run `docker compose ps` to see the state of each service.

## When a part fails

The integration suites cause each of these failures and check what happens to requests and records.

| Failure | Requests | Records | What you see |
| --- | --- | --- | --- |
| PostgreSQL | Checked as usual | Wait in the disk buffer and are added later | Warning. Most console pages fail. **System health** still works. Policies cannot change. |
| Collector | Checked as usual | Lost, but counted | Warning, then a gap with its period |
| Event buffer full | Checked as usual | New ones are dropped, older ones are kept | Warning before it is full, then a gap |
| Control service | Checked as usual, with the current policy | Stored as usual | No console, warnings, policy changes or new automatic bans |
| Ban store (`cache`) | Refused with 503 | Stored as errors | Warning. Bans keep their expiry after a restart. |
| Quota store (`limits`) | Refused with 503 | Stored as errors | Warning. A restart resets every quota. |
| Quota store full | Checked as usual | Stored as usual | Warning. The least recently seen visitors get a new quota. |
| Policy agent | Refused with 503 | Stored as errors | The gateway turns not ready |

After a Redis server or the agent returns, the gateway accepts requests again within a few seconds.

## Warnings

The control service checks these conditions every five seconds and never needs PostgreSQL to report them. Lasting problems are reported after three checks in a row, so a normal restart stays quiet. Single events, such as dropped records, stay visible for five minutes.

| Condition | Meaning |
| --- | --- |
| `postgres` | PostgreSQL does not answer |
| `buffer` | The event buffer is 75% full, or full within 15 minutes at the current rate |
| `events_dropped`, `events_missing` | Events could not be stored, or never arrived |
| `collector`, `gateway` | No recent status from the collector, or the gateway is not ready |
| `ban_store`, `quota_store` | That Redis server does not answer |
| `ban_store_full` | The ban store uses over 90% of its memory. New bans fail when it is full. |
| `certificate` | The certificate that visitors of a site get ends within 14 days, or has ended. [Renew it](production.md#renew-certificates). |
| `ip_lists` | An IP list changed abnormally and [waits for review](ip-intelligence.md#review-an-abnormal-change). The former version applies until it expires. |
| `ip_lists_expired` | No new version of an IP list arrived before the last one expired, so it matches no visitor. [Check the download](ip-intelligence.md). |
| `crs_exceptions` | The latest [CRS exceptions](policies.md#correct-a-false-block) or [observed routes](policies.md#observe-crs-on-a-route) could not be loaded, or have waited for over 90 seconds. The former ones still apply. The gateway or agent log has the reason. |
| `quota_evictions`, `quota_reset` | Quotas were forgotten because the store was full or restarted |

Find them under **System health → Active warnings**, in the control service log, in the `warnings` field of `/v1/resources` and as `waf_warning{condition="..."}` in `/metrics`. If `WAF_ALERT_WEBHOOK` is set, each warning is also sent there when it starts and when it ends. See [notifications](console.md#live-traffic-reports-and-notifications).

A warning cannot report a failure of the control service itself. Watch the service from outside, for example by alerting when Prometheus cannot scrape `/metrics`.

## Container logs

Each service keeps up to three log files of 10 MB. The gateway keeps ten, because it writes a line per request. Older lines are deleted. To keep logs longer or send them elsewhere, set `logging` for the service in a `compose.override.yaml` file.

The logs of the MirsOx services contain no visitor address, path, query, header or body. nginx adds the address and full URL to its request errors, so the gateway sends those only to the collector. The collector prints a short description such as `Gateway alert: a response was cut off after it started`, at most once a minute for each kind, and counts all of them in `waf_gateway_severe_errors_total`. Errors at startup and crashed workers have no request and stay in the gateway log. While the collector is down, serious request errors are not reported.

## Demo certificates and secrets

`./demo/init.sh` creates the secrets and two self-signed certificates in `.runtime/`. The certificates last 30 days. Run the script again to renew them, then recreate the gateway. It keeps existing secrets. Never commit `.runtime/`.

## System resource monitoring

Open **System health** to see CPU and memory for the Rust enforcement agent, control service and collector. Each sample covers one container across all sites. The measurements exclude the gateway, origins and host. The services read their own Linux cgroup v2 counters every two seconds without access to the Docker API. Memory includes charged cache. CPU usage is averaged between samples and 100% represents one core. The first CPU reading and unavailable counters appear as a dash. A missing or expired heartbeat removes the entire service sample.

The agent sends its sample with the existing Redis heartbeat, so it is missing while the ban store is down. The collector writes its sample to PostgreSQL and to the event buffer volume, so it stays available during a database outage. After ten seconds the next probe excludes stale samples. The console refreshes every five seconds while Live is active.

The control service probes PostgreSQL and both Redis servers separately. It reports connection pool activity for PostgreSQL, and memory, evictions, start time and probe time for each Redis server. For the quota store it uses a credential that can only read statistics. The probes run concurrently with a 1.5-second timeout per dependency and share a two-second cache. Probe times include connection waits. The P95 duration in Overview measures gateway requests separately.

## Prometheus

Prometheus has its own credential in `.runtime/metrics/token`. It can read `/metrics` and nothing else, and it keeps working when shared tokens are off. `./demo/init.sh` creates it. After an upgrade from v0.1.2, run that script once and recreate the control service.

```sh
./demo/init.sh
docker compose up -d --no-deps --force-recreate control
```

The `.runtime` folder is private to your user, so give Prometheus its own copy.

```sh
sudo install -m 0400 -o prometheus .runtime/metrics/token /etc/prometheus/mirsox_token
```

```yaml
scrape_configs:
  - job_name: mirsox
    authorization:
      credentials_file: /etc/prometheus/mirsox_token
    static_configs:
      - targets: ["127.0.0.1:18090"]
```

**If you scrape with the viewer token today,** switch to this credential first and check that the target is up. Then [turn off shared tokens](accounts.md#turn-off-shared-tokens). The viewer token also opens the console, and it stops working at that point.

The console is published only on the server's loopback address, so a Prometheus container must join the `mirsox_management` network. Set its target to `control:8000`, add `control` to [`WAF_CONSOLE_HOSTS`](accounts.md#reach-the-console-from-another-computer) and recreate the control service. Keep the management listener private.

**Change the token** without missing a scrape. In production, run these commands from the installation directory. Staging adds a second token without printing it. Both tokens work until you finish or cancel.

```sh
./mirsox metrics stage
tail -n 1 .runtime/metrics/token | sudo install -m 0400 -o prometheus /dev/stdin /etc/prometheus/mirsox_token
```

Check that Prometheus has loaded the new file and that the target is up. Run `./mirsox metrics finish` to revoke the old token. To abandon the move, restore the first line to the scraper instead and run `./mirsox metrics cancel`. The overlap has no automatic expiry. These commands rotate only the Prometheus credential.

For the demo profile, change the token manually. The file can hold two tokens, one per line. Changes take effect without a restart. Each token needs at least 32 characters and must differ from the shared tokens. Otherwise the control service refuses to start the next time.

```sh
cd .runtime/metrics
# Add a new token. Both work now.
(cat token; openssl rand -hex 32) > next && chmod 444 next && mv -f next token
# Give the new one to Prometheus, then check that the target is still up.
tail -n 1 token | sudo install -m 0400 -o prometheus /dev/stdin /etc/prometheus/mirsox_token
# Keep only the new one. The old one stops working.
tail -n 1 token > next && chmod 444 next && mv -f next token
```

To revoke access at once, delete the file. Running `./demo/init.sh` again creates a new token.

Missing values are omitted from the text output. Monitor `waf_heartbeat_fresh` and `waf_dependency_up` alongside CPU, memory and pool metrics so missing data is visible.

| Metric | Meaning |
| --- | --- |
| `waf_gateway_ready`, `waf_gateway_probe_age_seconds` | Result and age of the last readiness check. An old result counts as not ready. |
| `waf_dependency_up`, `waf_probe_duration_seconds` | State and probe time. `redis` is the ban store and `redis_limits` the quota store. |
| `waf_redis_memory_bytes`, `waf_redis_memory_limit_bytes`, `waf_redis_evicted_keys_total`, `waf_redis_start_time_seconds` | Each Redis server, with `store="cache"` or `store="limits"`. A new start time means a restart. |
| `waf_event_buffer_oldest_age_seconds`, `waf_event_buffer_seconds_left` | Age of the oldest waiting event, and the estimated time until the buffer is full. The estimate is absent while the buffer is not filling. |
| `waf_event_buffer_files`, `waf_event_buffer_limit_files` | Files in the buffer. On quiet sites this limit is reached before the size limit. |
| `waf_warning` | 1 for each active warning |

## Event coverage

nginx counts finished requests in memory. The readiness check passes that number to the collector every five seconds, and the collector compares it with the records it received. A lost record therefore cannot hide itself. **System health → Event coverage** shows both numbers, and Overview, Traffic explorer and reports show the periods with missing events.

| Metric | Meaning |
| --- | --- |
| `waf_gateway_requests_total` | Finished requests according to nginx, for all sites |
| `waf_records_received_total`, `waf_records_missing_total` | Records that arrived, and requests without one |
| `waf_records_discarded_total` | Records that arrived and were not stored, with `cause` set to `oversized`, `malformed`, `unknown_site` or `duplicate` |
| `waf_crs_evidence_missing_total` | CRS blocks stored without the rule behind them |
| `waf_crs_evidence_pending`, `waf_crs_evidence_dropped_total` | Requests waiting for their record, and evidence dropped because too many were waiting |

Open requests, readiness checks and refused TLS handshakes are not counted. A loss is reported after two checks agree. Requests that finish between the last check and a gateway restart cannot be compared, because the counter starts again. If the collector was also away for more than 30 seconds, the period is listed as unverified. So is the time since the last status of a collector that does not answer. The totals are kept on the event buffer volume.

## Request diagnostics and overload protection

**System health → Request diagnostics** shows current active and waiting checks across all sites. The two-second agent heartbeat samples both gauges, so brief spikes can be missed. Times are arithmetic means since the corresponding process started. Failure counters accumulate until restart. Missing data is shown as a dash. The control service reads the same heartbeats for authenticated `/v1/resources` and `/metrics` requests.

| Measurement | Meaning |
| --- | --- |
| Admission wait | Time to obtain capacity for admitted checks, including immediate admission |
| Execution | Time inside the agent after admission, including any Redis call |
| Redis calls together, ban store call, quota store call | Completed calls, including errors and connection waits. Most routes ask both stores at once. Cancelled calls have no duration sample. The stages are `redis`, `redis_cache` and `redis_limits`. |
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

Each stage is a histogram, so percentiles are available as well. This is the 95th percentile of the authorization round trip in seconds.

```promql
histogram_quantile(0.95, rate(waf_stage_duration_seconds_bucket{stage="authorization"}[5m]))
```

The buckets end at 0.25, 0.5, 1, 2.5, 5, 10, 25, 50, 100 and 300 milliseconds, and 1 and 5 seconds. Gateway stages have millisecond resolution, so their first buckets are rough. CRS time cannot be measured on its own. It is part of other request time.

The isolated diagnostics check in `demo/benchmark.py` verifies queue saturation, deadline handling, metrics and recovery without pausing the running sites.

## Gateway capacity

All sites share the connections of the gateway. Each worker process, one per CPU core, holds up to 4,096. A request to an origin uses two of them, and an open WebSocket keeps two. Raise the number with `WAF_WORKER_CONNECTIONS` in `.env` and recreate the gateway. Stay below 32,768, because the container allows 65,536 open files per process.

Limits per client start once the gateway has read the request headers. A connection that never sends them closes after 10 seconds and is not limited by address. If someone opens thousands of such connections, limit new connections per address in the host firewall or the load balancer in front of MirsOx.

## IPv6 visitors

The gateway listens on IPv6 if the host supports it. By default Docker publishes the port on `127.0.0.1` only, and the gateway network has no IPv6. Without IPv6 on that network, Docker can present all IPv6 visitors as one address, so they would share one limit and one ban. Turn on both in `compose.override.yaml`.

```yaml
services:
  gateway:
    ports: ["[::]:443:8443"]
networks:
  edge:
    enable_ipv6: true
```

Docker must recreate the network, so run `docker compose down` and start the stack again. Volumes stay. Then check in Traffic explorer that two IPv6 visitors from different networks have different client addresses. Limits, quotas and bans count one /64 network as one client.

## Security monitoring and resource limits

Prometheus exposes `waf_failed_sign_ins_this_hour` as a gauge across all accounts. It resets at the start of each database clock hour and is absent if the database sample is unavailable. Alert on an unusual number for your installation and monitor PostgreSQL availability separately. The console access log provides individual details. The collector can delete audit and access records only after 90 days. Database administrators retain control of the logs, so keep separate copies when independent retention is required.

Each production service has a limit of 512 processes and threads combined. Core dumps are disabled. PostgreSQL closes control and collector connections left idle inside a transaction for 60 seconds. Use `docker stats` to monitor process counts and check capacity before increasing worker counts.

## Backup and disaster recovery

For encrypted production backups and offline verification, follow [Back up and restore](production.md#back-up-and-restore).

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
