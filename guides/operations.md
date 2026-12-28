# Run and monitor MirsOx

Upgrades, monitoring, overload limits, and backup and restore.

## Upgrade or redeploy

When changing the gateway template, upgrading from the Python services or editing `demo/sites.toml`, recreate the gateway along with the application services. The deployment generation now hashes the TOML file bytes, so even a comment change requires a matching gateway reload. These commands preserve the database and Redis volumes.

```sh
docker compose build agent
docker compose run --rm --no-deps bootstrap bootstrap plan
docker compose up -d --no-build --force-recreate --wait
```

The second command checks the site file against the stored policies and changes nothing. Stop there if it reports an error, because the last command stops the gateway before the bootstrap job runs. See [changing routes](sites.md#change-routes-on-a-live-site).

Services restart after a crash. They also come back after a reboot if Docker starts with the host. A service you stop with `docker compose stop` stays stopped.

## Demo certificates and secrets

`./demo/init.sh` creates the secrets and two self-signed certificates in `.runtime/`. The certificates last 30 days. Run the script again to renew them, then recreate the gateway. It keeps existing secrets. Never commit `.runtime/`.

## System resource monitoring

Open **System health** to see CPU and memory for the Rust enforcement agent, control service and collector. Each sample covers one container across all sites. The measurements exclude the gateway, origins and host. The services read their own Linux cgroup v2 counters every two seconds without access to the Docker API. Memory includes charged cache. CPU usage is averaged between samples and 100% represents one core. The first CPU reading and unavailable counters appear as a dash. A missing or expired heartbeat removes the entire service sample.

The agent sends its sample with the existing Redis heartbeat. The collector uses its PostgreSQL heartbeat. If a dependency fails, the corresponding heartbeat may be unavailable even while the process is running. After ten seconds the next probe excludes stale samples. The console refreshes every five seconds while Live is active.

The control service checks Redis memory use and its configured limit, PostgreSQL connection pool activity and probe times for both dependencies. The probes run concurrently on demand with a 1.5-second timeout per dependency and share a two-second cache. Probe times include connection waits. The P95 duration in Overview measures gateway requests separately.

**Prometheus** can scrape `http://127.0.0.1:18090/metrics` from the local machine with the viewer bearer token. Keep the management listener private. The viewer token also grants read access to the console. Configure the scraper to read the token from the protected `.runtime/viewer_token` file. Missing values are omitted from the text output. Monitor `waf_heartbeat_fresh` and `waf_dependency_up` alongside CPU, memory and pool metrics so missing data is visible.

## Request diagnostics and overload protection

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
