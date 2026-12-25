"""Run the fixed Rust HTTPS workload only against a disposable Compose project."""

import argparse
import http.client
import json
import re
import shutil
import statistics
import subprocess
import tempfile
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from verify import ENV, PROJECT, ROOT, eventually


def service_cpu(compose, service):
    raw = compose(
        "exec",
        "-T",
        service,
        "sh",
        "-c",
        "if test -r /sys/fs/cgroup/cpu.stat; then cat /sys/fs/cgroup/cpu.stat; fi",
    )
    return {
        key: int(value) for key, value in (line.split() for line in raw.splitlines())
    }


def redis_calls(compose):
    # Quota scripts run on the separate limits server.
    raw = compose(
        "exec", "-T", "limits", "sh", "-ec",
        'REDISCLI_AUTH="$(cat /run/secrets/redis_metrics)" redis-cli --user metrics INFO commandstats',
    )
    calls = dict(re.findall(r"^cmdstat_([^:]+):calls=(\d+)", raw, re.MULTILINE))
    return {
        name: int(calls.get(name, 0)) for name in ("evalsha", "script|load", "zadd")
    }


def sample(compose, binary, port, rate, cert, cap, mixed=False):
    ids = compose("ps", "-q").splitlines()
    assert ids
    redis_before = redis_calls(compose)
    before = {
        service: service_cpu(compose, service) for service in ("agent", "gateway")
    }
    with tempfile.TemporaryFile(mode="w+") as output:
        stats = subprocess.Popen(
            ["docker", "stats", "--format", "{{json .}}", *ids], stdout=output
        )
        try:
            result = subprocess.check_output(
                [binary],
                cwd=ROOT,
                env=dict(
                    ENV,
                    WAF_FIXTURE_PORT=port,
                    WAF_FIXTURE_MIXED="1" if mixed else "0",
                    WAF_FIXTURE_CAP=str(cap),
                    WAF_FIXTURE_RATE=str(rate),
                    WAF_FIXTURE_CERT=str(cert),
                ),
                text=True,
                timeout=50,
            )
        finally:
            stats.terminate()
            stats.wait(timeout=10)
        output.seek(0)
        samples = {}
        # Docker can join frames and emit terminal escapes between objects.
        for line in re.findall(r"\{[^{}]*\}", output.read()):
            row = json.loads(line)
            if not row["Name"].startswith(PROJECT + "-") or row["CPUPerc"] == "--":
                continue
            name = row["Name"].removeprefix(PROJECT + "-").removesuffix("-1")
            cpu = float(row["CPUPerc"].rstrip("%")) / 100
            mem = row["MemUsage"].split()[0]
            for unit, factor in (
                ("GiB", 1024),
                ("MiB", 1),
                ("KiB", 1 / 1024),
                ("B", 1 / 1048576),
            ):
                if mem.endswith(unit):
                    mib = float(mem.removesuffix(unit)) * factor
                    break
            else:
                raise ValueError(mem)
            samples.setdefault(name, []).append((cpu, mib))
    data = json.loads(result)
    for service, start in before.items():
        after = service_cpu(compose, service)
        data[f"{service}_cpu_us"] = {
            key: after[key] - start[key]
            for key in ("user_usec", "system_usec", "throttled_usec")
            if key in start and key in after and after[key] >= start[key]
        }
    data["redis_calls"] = {
        key: count - redis_before[key] for key, count in redis_calls(compose).items()
    }
    data["resources"] = {
        name: [round(statistics.mean(cpu), 3), round(max(memory), 2), len(rows)]
        for name, rows in samples.items()
        for cpu, memory in [zip(*rows)]
    }
    if mixed:
        data["memory_mib"] = {}
        for service in ("gateway", "agent", "cache", "db"):
            if service not in samples:
                continue
            memory = [mib for _, mib in samples[service]]
            data["memory_mib"][service] = {
                "first": round(statistics.median(memory[:5]), 2),
                "last": round(statistics.median(memory[-5:]), 2),
            }
    return data


def compare_connections(compose, gateway, binary, port, cert):
    # Only edit the copy mounted in this disposable Compose project.
    check = gateway / "check.inc"
    pooled = check.read_text()
    prefix = (
        "proxy_http_version 1.1;\n"
        'proxy_set_header Connection "";\n'
        "proxy_pass http://waf_checks/internal/v1/check;\n"
    )
    if not pooled.startswith(prefix):
        raise RuntimeError("Update the connection comparison for the current check.inc")
    fresh = (
        "proxy_pass http://unix:/run/waf/agent.sock:/internal/v1/check;\n"
        + pooled.removeprefix(prefix)
    )
    for reuse in (False, True, True, False):
        check.write_text(pooled if reuse else fresh)
        compose("exec", "-T", "gateway", "nginx", "-t")
        compose("exec", "-T", "gateway", "nginx", "-s", "reload")
        time.sleep(3)
        result = sample(compose, binary, port, 5000, cert, 256)
        print(json.dumps(dict(result, pooled=reuse)), flush=True)


def verify_failures(compose, port, cert):
    """Exercise the private diagnostics only inside this temporary project."""

    def probe():
        return subprocess.check_output(
            [
                "curl",
                "--silent",
                "--show-error",
                "--max-time",
                "4",
                "--noproxy",
                "*",
                "--resolve",
                f"shop.test:{port}:127.0.0.1",
                "--cacert",
                cert,
                "-A",
                "Mozilla/5.0",
                "-H",
                "X-Forwarded-For: 198.18.0.1",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}:%header{x-bench-check}:%header{x-bench-failure}",
                f"https://shop.test:{port}/",
            ],
            text=True,
        )

    healthy = "200:204:"
    results = {}
    eventually(lambda: probe() == healthy)
    for service, expected in (
        ("cache", "503:403:agent-timeout"),
        ("agent", "503:504:"),
    ):
        compose("pause", service)
        try:
            observed = probe()
            if observed != expected:
                raise RuntimeError(
                    f"Paused {service} returned {observed}, expected {expected}"
                )
            results[service] = observed
        finally:
            compose("unpause", service)
        eventually(lambda: probe() == healthy)
    # One active slot and one waiting slot in this fixture only.
    compose("pause", "cache")
    try:
        with ThreadPoolExecutor(max_workers=12) as workers:
            burst = Counter(workers.map(lambda _: probe(), range(12)))
    finally:
        compose("unpause", "cache")
    eventually(lambda: probe() == healthy)
    rejected = burst["503:403:queue-full"] + burst["503:403:queue-timeout"]
    if not rejected or rejected + burst["503:403:agent-timeout"] != 12:
        raise RuntimeError(f"Unexpected overload responses: {burst}")

    admin = compose("port", "control", "8000").split(":")[-1]
    viewer = (ROOT / ".runtime/viewer_token").read_text().strip()

    def fetch(path):
        req = urllib.request.Request(
            f"http://127.0.0.1:{admin}/{path}",
            headers={"Authorization": f"Bearer {viewer}"},
        )
        with urllib.request.urlopen(req, timeout=4) as res:
            return res.read().decode()

    def reflected():
        resources = json.loads(fetch("v1/resources"))
        e = (resources.get("agent") or {}).get("enforcement")
        g = (resources.get("collector") or {}).get("gateway")
        return (
            e
            and g
            and e["full"] + e["queue_timeouts"] >= rejected
            and e["timeouts"] >= 1
            and e["redis"]["count"] > 0
            and g["timeouts"] >= 1
            and g["outside_agent"]["count"] > 0
            and g["origin"]["count"] > 0
        )

    eventually(reflected)
    metrics = fetch("metrics")
    for metric in (
        "waf_checks_limit 1",
        "waf_check_failures_total",
        'waf_stage_duration_seconds_count{stage="redis"}',
        'waf_gateway_check_errors_total{status="504"}',
    ):
        if metric not in metrics:
            raise RuntimeError(f"Missing metric {metric}")
    print(json.dumps({"paused": results, "burst": burst, "recovered": True}))


def socket_probe(compose):
    # No generation header, so /ready returns before Redis or policy work.
    # This runs from a separate process in the gateway container, outside nginx.
    raw = compose(
        "exec",
        "-T",
        "gateway",
        "curl",
        "-sS",
        "--unix-socket",
        "/run/waf/agent.sock",
        "--max-time",
        "2",
        "--rate",
        "10/s",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code} %{time_total}\\n",
        "http://localhost/ready?i=[1-200]",
    )
    rows = [line.split() for line in raw.splitlines()]
    if len(rows) != 200 or any(status != "503" for status, _ in rows):
        raise RuntimeError("Unexpected direct socket probe response")
    elapsed = sorted(float(seconds) * 1e6 for _, seconds in rows)
    return {
        "samples": len(rows),
        "median_us": round(statistics.median(elapsed), 2),
        "p95_us": round(elapsed[189], 2),
    }


def scheduler(compose):
    raw = compose(
        "exec",
        "-T",
        "gateway",
        "sh",
        "-c",
        """for p in /proc/[0-9]*; do
        if [ "$(cat "$p/comm")" = nginx ] && [ -r "$p/schedstat" ]; then
            echo "$p $(cat "$p/schedstat")"
        fi
    done""",
    )
    return {pid: int(wait) for pid, _, wait, _ in map(str.split, raw.splitlines())}


def compare_live(compose):
    port = int(compose("port", "control", "8000").split(":")[-1])
    token = (ROOT / ".runtime/viewer_token").read_text().strip()
    headers = {"Authorization": "Bearer " + token}
    viewers = 4
    duration = 20
    for mode in ("poll", "sse"):

        def viewer(mode, start):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=6)
            samples = []
            try:
                if mode == "sse":
                    conn.request("GET", "/v1/sites/shop/live", headers=headers)
                    stream = conn.getresponse()
                    assert stream.status == 200
                while time.monotonic() < start + duration:
                    if mode == "sse":
                        line = stream.readline()
                        assert (
                            line.startswith(b"data:") and not stream.readline().strip()
                        )
                        data = line[5:]
                    else:
                        conn.request(
                            "GET", "/v1/sites/shop/live-snapshot", headers=headers
                        )
                        response = conn.getresponse()
                        assert response.status == 200
                        data = response.read()
                    received = time.monotonic() - start
                    if received >= duration:
                        break
                    measured = datetime.fromisoformat(
                        json.loads(data)["measured"]
                    ).timestamp()
                    samples.append(
                        (received, time.time() - measured, len(data.strip()))
                    )
                    if mode == "poll":
                        time.sleep(max(0, start + len(samples) * 5 - time.monotonic()))
                return samples
            finally:
                conn.close()

        before = {name: service_cpu(compose, name) for name in ("control", "db")}
        start = time.monotonic()
        with ThreadPoolExecutor(viewers) as pool:
            jobs = [pool.submit(viewer, mode, start) for _ in range(viewers)]
            time.sleep(max(0, start + duration - time.monotonic()))
            cpu = {
                name: service_cpu(compose, name)["usage_usec"] - values["usage_usec"]
                for name, values in before.items()
            }
            results = [job.result() for job in jobs]
        ages = []
        for samples in results:
            for index, (received, lag, _) in enumerate(samples):
                until = samples[index + 1][0] if index + 1 < len(samples) else duration
                ages.extend(
                    lag + i / 100 for i in range(round((until - received) * 100))
                )
        print(
            json.dumps(
                {
                    "mode": mode,
                    "viewers": viewers,
                    "seconds": duration,
                    "cpu_us": cpu,
                    "first_ms": round(
                        statistics.mean(r[0][0] for r in results) * 1000, 2
                    ),
                    "mean_display_age_ms": round(statistics.mean(ages) * 1000, 2),
                    "samples": sum(map(len, results)),
                    "json_bytes": sum(n for r in results for _, _, n in r),
                }
            ),
            flush=True,
        )


def buffer_outage(compose, binary, port, cert, live=False):
    """Measure full-queue recovery or replay with concurrent mixed traffic."""

    def status():
        return json.loads(
            compose("exec", "-T", "collector", "cat", "/buffer/status.json")
        )

    def sql(query):
        return compose("exec", "-T", "db", "psql", "-U", "waf", "-qAt", "-c", query)

    start_status = status()
    if (
        any(start_status[key] for key in ("pending", "replayed", "dropped", "errors"))
        or sql("SELECT count(*) FROM traffic") != "0"
    ):
        raise RuntimeError("Buffer benchmark requires a fresh disposable stack")
    # Preserve IDs of pruned fixture rows only. This allows an exact comparison
    # beyond the retention cap without changing the real collector policy.
    sql("""
        CREATE TABLE fixture_retired(request_id text PRIMARY KEY);
        CREATE FUNCTION record_retired() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO fixture_retired SELECT request_id FROM removed;
            RETURN NULL;
        END $$;
        CREATE TRIGGER track_retention AFTER DELETE ON traffic
            REFERENCING OLD TABLE AS removed FOR EACH STATEMENT EXECUTE FUNCTION record_retired();
    """)
    compose("stop", "-t", "3", "db")
    start = time.monotonic()
    issued = 0
    windows = []
    snapshots = []

    # Sample during load so the first observed rejection is distinguishable
    # from the end of a 30-second client window. Never capture batch contents.
    def observe():
        sample = status()
        snapshots.append({"seconds": round(time.monotonic() - start, 3), **sample})
        if sample["bytes"] > sample["limit"]:
            raise RuntimeError("Exceeded buffer size limit")
        return sample

    with ThreadPoolExecutor(1) as pool:
        for _ in range(3 if live else 16):
            job = pool.submit(sample, compose, binary, port, 5000, cert, 256, True)
            while not job.done():
                observe()
                time.sleep(2)
            window = job.result()
            issued += sum(window["statuses"].values()) + 1
            windows.append(window)
            if observe()["dropped"]:
                break
    # Wait for two fresh collector publications after the final request.
    last = observe()
    eventually(lambda: observe()["at"] >= last["at"] + 4, 15)
    full = snapshots[-1]
    if not full["pending"] or (not live and not full["dropped"]):
        raise RuntimeError("Queue did not reach the requested test condition")

    # Count bytes on the same immutable backlog. No event data leaves the
    # disposable collector. Plain batches are valid when compression loses.
    raw_bytes = int(
        compose(
            "exec",
            "-T",
            "collector",
            "sh",
            "-ec",
            """cd /buffer
        set -- *.batch.gz
        if [ -f "$1" ]; then gzip -t "$@"; fi
        {
            if [ -f "$1" ]; then gzip -cd "$@"; fi
            set -- *.batch
            if [ -f "$1" ]; then cat "$@"; fi
        } | wc -c""",
        )
    )
    if not full["bytes"] <= raw_bytes:
        raise RuntimeError("Invalid decoded buffer byte count")

    def ready():
        try:
            return sql("SELECT 1") == "1"
        except subprocess.CalledProcessError:
            return False

    def committed_count():
        return int(
            sql(
                "SELECT (SELECT count(*) FROM traffic)+(SELECT count(*) FROM fixture_retired)"
            )
        )

    recovery = []
    with ThreadPoolExecutor(1) as pool:
        if live:
            job = pool.submit(sample, compose, binary, port, 1000, cert, 256, True)
            # Confirm that the recovery workload is already reaching the collector.
            eventually(lambda: observe()["pending"] > full["pending"], 12)
        restore = time.monotonic()
        before_restore = snapshots[-1]
        compose("start", "db")
        eventually(ready, 45)
        available = time.monotonic()
        eventually(lambda: committed_count() >= before_restore["pending"], 120)
        committed = time.monotonic()
        while True:
            current = observe()
            if not current["pending"]:
                break
            if time.monotonic() - restore > 150:
                raise RuntimeError("Replay did not drain")
            if live and job.done():
                recovery.append(job.result())
                job = pool.submit(sample, compose, binary, port, 1000, cert, 256, True)
            time.sleep(0.5)
        drained = time.monotonic()
        if live:
            recovery.append(job.result())
            issued += sum(sum(w["statuses"].values()) + 1 for w in recovery)
    last = observe()
    eventually(lambda: observe()["at"] >= last["at"] + 4, 15)
    final = snapshots[-1]
    stored, distinct, retained, chart, addresses = map(
        int,
        sql("""
        WITH all_ids AS (
            SELECT request_id FROM traffic UNION ALL SELECT request_id FROM fixture_retired
        )
        SELECT count(*),count(DISTINCT request_id),(SELECT count(*) FROM traffic),
               (SELECT sum(n) FROM traffic_seconds),
               (SELECT count(*) FROM recent_clients) FROM all_ids
    """).split("|"),
    )
    elapsed = committed - restore
    report = {
        "windows": windows,
        "samples": snapshots,
        "recovery_windows": recovery,
        "issued_including_preflights": issued,
        "offline_seconds": round(restore - start, 3),
        "before_restore": before_restore,
        "offline_backlog": full,
        "uncompressed_bytes": raw_bytes,
        "saving_pct": round(100 * (1 - full["bytes"] / raw_bytes), 2),
        "first_drop_observed_s": next(
            (row["seconds"] for row in snapshots if row["dropped"]), None
        ),
        "unaccounted": issued - final["dropped"] - stored,
        "db_ready_s": round(available - restore, 3),
        "restore_to_commit_s": round(elapsed, 3),
        "restore_events_per_second": round(before_restore["pending"] / elapsed, 1),
        "observed_empty_s": round(drained - restore, 3),
        "stored": stored,
        "distinct": distinct,
        "retained": retained,
        "chart": chart,
        "recent_addresses": addresses,
        "final": final,
    }
    print(json.dumps(report), flush=True)
    if not (
        stored == distinct
        and retained == chart
        and final["pending"] == final["bytes"] == 0
        and before_restore["pending"] <= final["replayed"] <= stored
        and (live or (addresses == 0 and stored == final["replayed"]))
        and final["dropped"] == full["dropped"]
        and report["unaccounted"] == 0
    ):
        raise RuntimeError("Outage event accounting mismatch. Inspect the JSON report.")


def recorded_events(compose, after):
    # Each 30s window is smaller than the per-site retention cap. Count only
    # its committed records, even if earlier windows were pruned.
    raw = compose(
        "exec",
        "-T",
        "db",
        "psql",
        "-U",
        "waf",
        "-qAt",
        "-c",
        f"SELECT coalesce(max(seq),{int(after)}),count(*) FROM traffic WHERE site='shop' AND seq>{int(after)}",
    )
    return tuple(map(int, raw.split("|")))


def stages(compose):
    port = compose("port", "control", "8000").split(":")[-1]
    token = (ROOT / ".runtime/viewer_token").read_text().strip()

    def read():
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/resources",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.load(response)
        if all(
            data.get(service) and data["measured"] - data[service]["at"] <= 5
            for service in ("agent", "collector")
        ):
            return {
                "agent": data["agent"]["enforcement"],
                "gateway": data["collector"]["gateway"],
            }

    for _ in range(20):
        snapshot = read()
        if snapshot:
            return snapshot
        time.sleep(1)
    raise RuntimeError("Missing fresh stage counters")


def stage_delta(start, end):
    result = {}
    for service, values in end.items():
        for key, value in values.items():
            before = start[service][key]
            if isinstance(value, dict):
                count = value["count"] - before["count"]
                result[key] = {
                    "count": count,
                    "mean_us": round((value["micros"] - before["micros"]) / count, 2)
                    if count
                    else None,
                }
            elif key not in ("limit", "queue_limit", "active", "queued"):
                result[service + "_" + key] = value - before
    return result


def build_client():
    build = subprocess.check_output(
        [
            "cargo",
            "build",
            "--release",
            "--locked",
            "--example",
            "local_gateway",
            "--message-format=json",
        ],
        cwd=ROOT / "agent",
        text=True,
    )
    return next(
        row["executable"]
        for row in map(json.loads, build.splitlines())
        if row.get("executable")
    )


def run(directory, args):
    binary = None if args.verify_failures or args.compare_live else build_client()
    certs = directory / "certs"
    certs.mkdir()
    for site in ("shop", "community"):
        key = certs / f"{site}.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                key,
                "-out",
                certs / f"{site}.crt",
                "-subj",
                f"/CN={site}.test",
                "-addext",
                f"subjectAltName=DNS:{site}.test",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
            ],
            check=True,
        )
        key.chmod(0o444)
    config = directory / "sites.toml"
    config.write_text(
        (ROOT / "demo/sites.toml")
        .read_text()
        .replace(
            'host = "shop.test"',
            'host = "shop.test"\nclient_ip = {header="X-Forwarded-For", trusted_proxies=["172.16.0.0/12","192.168.0.0/16","10.0.0.0/8","127.0.0.1/32"]}',
        )
    )
    gateway = directory / "gateway"
    shutil.copytree(ROOT / "gateway", gateway)
    with (gateway / "forward.inc").open("a") as forward:
        forward.write(
            "\nauth_request_set $bench_time $upstream_response_time;\n"
            "add_header X-Bench-Time $bench_time;\n"
        )
    if args.mixed or args.verify_failures or args.buffer_outage or args.buffer_live:
        with (gateway / "forward.inc").open("a") as forward:
            forward.write(
                "auth_request_set $bench_status $upstream_status;\n"
                "auth_request_set $bench_failure $upstream_http_x_waf_failure;\n"
                "add_header X-Bench-Check $bench_status always;\n"
            )
        refused = gateway / "refused.inc"
        refused.write_text(
            refused.read_text().replace(
                "    modsecurity off;",
                """    modsecurity off;
    add_header X-Bench-Check $bench_status always;
    add_header X-Bench-Failure $bench_failure always;""",
            )
        )
    gateway_options = {"volumes": [f"{certs}:/certs:ro", f"{gateway}:/etc/waf:ro"]}
    if args.compare_allocators:
        subprocess.run(
            [
                "docker",
                "build",
                "-t",
                "mirsox-tcmalloc:dev",
                ROOT / "demo/allocator",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    if args.cpu_profile:
        from gateway_profile import configure

        configure(directory, gateway_options)
    override = directory / "fixture.json"
    override.write_text(
        json.dumps(
            {
                "services": {
                    "gateway": gateway_options,
                    "agent": {
                        "environment": {"WAF_CHECK_LIMIT": "1", "WAF_QUEUE_LIMIT": "1"}
                    }
                    if args.verify_failures
                    else {},
                    "bootstrap": {"volumes": [f"{config}:/config/sites.toml:ro"]},
                }
            }
        )
    )

    def compose(*args):
        return subprocess.check_output(
            [
                "docker",
                "compose",
                "-p",
                PROJECT,
                "-f",
                "compose.yaml",
                "-f",
                str(override),
                *args,
            ],
            cwd=ROOT,
            env=ENV,
            text=True,
        ).strip()

    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
        port = compose("port", "gateway", "8443").split(":")[-1]
        if args.buffer_outage or args.buffer_live:
            return buffer_outage(
                compose, binary, port, certs / "shop.crt", args.buffer_live
            )
        if args.compare_live:
            return compare_live(compose)
        if args.verify_failures:
            return verify_failures(compose, port, certs / "shop.crt")
        if args.compare_allocators:
            config_data = json.loads(override.read_text())
            gateway_config = config_data["services"]["gateway"]
            order = (False, True, True, False)
            for tcmalloc in order:
                if tcmalloc:
                    gateway_config["image"] = "mirsox-tcmalloc:dev"
                else:
                    gateway_config.pop("image", None)
                override.write_text(json.dumps(config_data))
                compose(
                    "up",
                    "-d",
                    "--no-build",
                    "--no-deps",
                    "--force-recreate",
                    "--wait",
                    "--wait-timeout",
                    "45",
                    "gateway",
                )
                port = compose("port", "gateway", "8443").split(":")[-1]
                loaded = "libtcmalloc_minimal" in compose(
                    "exec", "-T", "gateway", "cat", "/proc/1/maps"
                )
                if loaded != tcmalloc:
                    raise RuntimeError("Unexpected gateway allocator")
                result = sample(compose, binary, port, 5000, certs / "shop.crt", 256)
                result["allocator"] = "tcmalloc" if loaded else "glibc"
                print(json.dumps(result), flush=True)
            return
        if args.mixed:
            queue = int(
                compose(
                    "exec",
                    "-T",
                    "collector",
                    "cat",
                    "/proc/sys/net/unix/max_dgram_qlen",
                )
            )
            cursor, _ = recorded_events(compose, 0)
            start = stages(compose)
            for window in range(1, 4):
                sched = scheduler(compose)
                with ThreadPoolExecutor(1) as pool:
                    probe = pool.submit(socket_probe, compose)
                    result = sample(
                        compose, binary, port, 5000, certs / "shop.crt", 256, mixed=True
                    )
                    result["direct_socket"] = probe.result()
                after = scheduler(compose)
                if sched and sched.keys() == after.keys():
                    result["gateway_runnable_wait_ms"] = round(
                        (sum(after.values()) - sum(sched.values())) / 1e6, 2
                    )
                time.sleep(30 if window == 3 else 6)
                end = stages(compose)
                result["stages"] = stage_delta(start, end)
                cursor, stored = recorded_events(compose, cursor)
                # One verified preflight per invocation of the Rust client.
                expected = sum(result["statuses"].values()) + 1
                result["telemetry"] = {
                    "queue_limit": queue,
                    "expected": expected,
                    "stored": stored,
                    "missing": expected - stored,
                    "coverage_pct": round(100 * stored / expected, 4),
                }
                start = end
                if window == 3:
                    result["idle_30s"] = compose(
                        "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}"
                    ).splitlines()
                print(
                    json.dumps(dict(result, window=window, allocator="glibc")),
                    flush=True,
                )
            return
        if args.cpu_profile:
            from gateway_profile import summarize

            try:
                result = sample(compose, binary, port, 5000, certs / "shop.crt", 64)
            except subprocess.CalledProcessError:
                print(compose("ps", "-a", "gateway"), flush=True)
                print(compose("logs", "--tail=5", "gateway"), flush=True)
                raise
            compose("stop", "-t", "10", "gateway")
            result["profile"] = summarize(directory)
            print(json.dumps(result), flush=True)
            return
        if args.compare_connections:
            return compare_connections(
                compose, gateway, binary, port, certs / "shop.crt"
            )
        trials = (
            [(5000, cap) for cap in (64, 256, 512)]
            if args.profile
            else [(rate, 256) for rate in (1000, 5000, 10000)]
        )
        for rate, cap in trials:
            data = sample(compose, binary, port, rate, certs / "shop.crt", cap)
            print(json.dumps(data), flush=True)
            time.sleep(3)
    finally:
        compose("down", "--volumes", "--timeout", "3")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--verify-failures",
        action="store_true",
        help="Check 503 diagnostics and recovery by pausing the disposable Redis and agent containers",
    )
    modes.add_argument(
        "--compare-live",
        action="store_true",
        help="Compare four SSE viewers with 5-second polling of the same snapshot",
    )
    modes.add_argument(
        "--buffer-live",
        action="store_true",
        help="Replay three outage windows with mixed traffic at 1,000 target requests per second",
    )
    modes.add_argument(
        "--buffer-outage",
        action="store_true",
        help="Fill the disposable collector disk buffer while PostgreSQL is stopped and measure replay",
    )
    modes.add_argument(
        "--mixed",
        action="store_true",
        help="Run three mixed 30-second windows and measure committed events, memory and 503s",
    )
    modes.add_argument(
        "--compare-allocators",
        action="store_true",
        help="Compare glibc and TCMalloc in disposable gateways",
    )
    modes.add_argument(
        "--cpu-profile",
        action="store_true",
        help="Sample a single worker in a temporary profiling image",
    )
    modes.add_argument(
        "--compare-connections",
        action="store_true",
        help="Compare fresh and pooled gateway-to-agent connections in both orders",
    )
    modes.add_argument(
        "--profile",
        action="store_true",
        help="Hold 5,000 RPS fixed and vary outstanding request limits",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), args)
