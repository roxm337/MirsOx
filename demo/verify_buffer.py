"""Exercise redacted disk replay on an isolated stack without outbound hooks."""

import base64
import gzip
import http.client
import json
import socket
import ssl
import subprocess
import urllib.request

from verify import ROOT, compose, eventually


def run():
    compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "90")
    port = int(compose("port", "gateway", "8443").split(":")[-1])
    admin = compose("port", "control", "8000").split(":")[-1]
    ctx = ssl.create_default_context(cafile=str(ROOT / ".runtime/demo-ca.pem"))
    viewer = (ROOT / ".runtime/viewer_token").read_text().strip()

    def get(path):
        req = urllib.request.Request(
            f"http://127.0.0.1:{admin}/{path}",
            headers={"Authorization": f"Bearer {viewer}"},
        )
        with urllib.request.urlopen(req, timeout=5) as res:
            return res.read().decode()

    def buffer():
        return json.loads(get("v1/resources")).get("buffer") or {}

    def sql(query):
        return compose("exec", "-T", "db", "psql", "-U", "waf", "-qAt", "-c", query)

    def workers():
        children = compose("exec", "-T", "gateway", "cat", "/proc/1/task/1/children")
        return set(children.split())

    def visit(bot=False):
        conn = http.client.HTTPSConnection("shop.test", port, context=ctx, timeout=3)
        try:
            conn.sock = ctx.wrap_socket(
                socket.create_connection(("127.0.0.1", port), timeout=3),
                server_hostname="shop.test",
            )
            conn.request(
                "GET",
                "/private-marker?key=private-marker",
                headers={"User-Agent": "ExampleBot" if bot else "Mozilla/5.0"},
            )
            res = conn.getresponse()
            assert res.status == (403 if bot else 200), res.status
            return res.getheader("Demo-Peer")
        finally:
            conn.close()

    eventually(lambda: buffer().get("pending") == 0)
    compose("stop", "-t", "2", "db")
    peer = visit()
    assert peer
    visit(True)
    eventually(lambda: buffer().get("pending") == 2)
    assert "waf_event_buffer_pending 2" in get("metrics")
    encoded = compose(
        "exec", "-T", "collector", "sh", "-ec", "cat /buffer/*.batch.gz | base64"
    )
    raw = gzip.decompress(base64.b64decode(encoded)).decode()
    assert (
        raw and peer not in raw and "private-marker" not in raw and "peers" not in raw
    )
    print(
        "Database offline, requests enforced and redacted batches on disk", flush=True
    )

    # Simulate an ambiguous commit by replaying a second copy of the first batch.
    compose(
        "exec",
        "-T",
        "collector",
        "sh",
        "-ec",
        'cd /buffer; set -- *.batch.gz; cp "$1" "00000000000000000100-${1#*-}"',
    )
    compose("restart", "-t", "2", "collector")
    eventually(lambda: buffer().get("pending", 0) > 2)
    # Each nginx worker loses the first event it sends after the collector restarts.
    # New workers connect to the new socket, which keeps the counts below exact.
    old = workers()
    compose("exec", "-T", "gateway", "nginx", "-s", "reload")
    eventually(lambda: workers() and not old & workers())
    queued = buffer()["pending"]
    compose("start", "db")
    eventually(
        lambda: buffer().get("replayed") == queued and buffer()["pending"] == 0, 45
    )
    assert (
        sql(
            "SELECT count(*),count(distinct request_id),count(*) FILTER (WHERE action='blocked') FROM traffic"
        )
        == "2|2|1"
    )
    assert sql("SELECT sum(n) FROM traffic_seconds") == "2"
    assert sql("SELECT count(*) FROM recent_clients") == "0"
    assert buffer()["dropped"] == 0
    assert visit() == peer
    eventually(lambda: sql("SELECT count(*) FROM traffic") == "3")
    assert sql("SELECT count(*) FROM recent_clients") == "1"
    print("Restart, duplicate replay, aggregate counts and live recovery passed")

    # Writes slower than the direct limit are buffered and replayed. They must still
    # record the recent address, which automatic bans depend on.
    sql("DELETE FROM recent_clients")
    sql(
        "CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql AS"
        " 'BEGIN PERFORM pg_sleep(0.7); RETURN NULL; END';"
        "CREATE TRIGGER a_slow BEFORE INSERT ON traffic FOR EACH STATEMENT EXECUTE FUNCTION slow()"
    )
    visit()
    eventually(lambda: sql("SELECT count(*) FROM traffic") == "4")
    eventually(lambda: sql("SELECT count(*) FROM recent_clients") == "1")
    sql("DROP TRIGGER a_slow ON traffic")

    # An event the database always refuses must not hold up the ones behind it.
    sql("ALTER TABLE traffic ADD CONSTRAINT refused CHECK (action<>'blocked') NOT VALID")
    visit(True)
    visit()
    eventually(lambda: sql("SELECT count(*) FROM traffic") == "5")
    eventually(lambda: buffer().get("pending") == 0 and buffer()["dropped"] == 1)
    print("Slow writes keep addresses and refused events do not block the queue")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    try:
        run()
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")
