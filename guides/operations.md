# Run and monitor MirsOx

Upgrades, monitoring, overload limits, and backup and restore.

## Upgrade or redeploy

When changing the gateway template, upgrading from the Python services or editing `demo/sites.toml`, recreate the gateway along with the application services. The deployment generation now hashes the TOML file bytes, so even a comment change requires a matching gateway reload. These commands preserve the database and Redis volumes.

```sh
docker compose build agent
docker compose up -d --no-build --force-recreate --wait
```

Services restart after a crash. They also come back after a reboot if Docker starts with the host. A service you stop with `docker compose stop` stays stopped.

## Demo certificates and secrets

`./demo/init.sh` creates the secrets and two self-signed certificates in `.runtime/`. The certificates last 30 days. Run the script again to renew them, then recreate the gateway. It keeps existing secrets. Never commit `.runtime/`.

## System resource monitoring

Open **System health** to see CPU and memory for the Rust enforcement agent, control service and collector. Each sample covers one container across all sites. The measurements exclude the gateway, origins and host. The services read their own Linux cgroup v2 counters every two seconds without access to the Docker API. Memory includes charged cache. CPU usage is averaged between samples and 100% represents one core. The first CPU reading and unavailable counters appear as a dash. A missing or expired heartbeat removes the entire service sample.

The agent sends its sample with the existing Redis heartbeat. The collector uses its PostgreSQL heartbeat. If a dependency fails, the corresponding heartbeat may be unavailable even while the process is running. After ten seconds the next probe excludes stale samples. The console refreshes every five seconds while Live is active.

The control service checks Redis memory use and its configured limit, PostgreSQL connection pool activity and probe times for both dependencies. The probes run concurrently on demand with a 1.5-second timeout per dependency and share a two-second cache. Probe times include connection waits. The P95 duration in Overview measures gateway requests separately.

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

**Change the token** without missing a scrape. The file can hold two tokens, one per line. Changes take effect without a restart. Each token needs at least 32 characters and must differ from the shared tokens. Otherwise the control service refuses to start the next time.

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
