"""A trial block rule: observed first, then for some clients, then for everyone."""

import socket
import time

from verify import compose, eventually
from verify_exceptions import run

NOTE = {"note": "Canary check"}
RULE = {"id": "closed", "action": "block", "route": "login"}


def visit(stack, path="/login"):
    """One line of HTTP/1.1, so that the request can also be a malformed one."""
    with stack.raw() as link:
        head = f"GET {path} HTTP/1.1\r\nHost: shop.test\r\nUser-Agent: Mozilla/5.0\r\n"
        link.sendall((head + "Connection: close\r\n\r\n").encode())
        return int(link.recv(64).split()[1])


def report(stack):
    return ((stack.api("/trial") or {}).get("report")) or {}


def start(stack):
    """Observe the rule, then enforce it for about one in twenty clients."""
    state = stack.api()
    policy = state["policy"]
    policy["rules"] = [*policy.get("rules", []), RULE]
    draft = {"expected_revision": state["revision"], "policy": policy, **NOTE}
    shadow = stack.api("/trial", "POST", {"action": "start", "draft": draft})["token"]
    eventually(lambda: report(stack).get("token") == shadow)
    assert visit(stack) == 200
    eventually(lambda: report(stack)["totals"]["matches"] == {"closed": 1})
    canary = stack.api("/trial/canary", "POST", {"token": shadow, **NOTE})["token"]
    eventually(lambda: report(stack).get("active"))
    return canary


def some_clients(stack):
    """Every address of 127.0.0.0/8 works as a source inside the gateway."""
    script = (
        "for n in $(seq 1 200); do curl -sk --max-time 5 --interface 127.0.1.$n"
        " --resolve shop.test:8443:127.0.0.1 -A Mozilla/5.0 -o /dev/null"
        " -w '%{http_code}\\n' https://shop.test:8443/login; done"
    )
    codes = compose("exec", "-T", "gateway", "sh", "-c", script).split()
    blocked = codes.count("403")
    # With a share of 5%, no match at all happens once in 28,000 runs.
    assert codes.count("200") == 200 - blocked and 0 < blocked < 40, blocked
    eventually(lambda: report(stack)["enforced"] == blocked)
    print("A canary blocks a stable share of the clients", flush=True)


def strangers(stack):
    """What any visitor can send must not end the canary."""
    until = time.monotonic() + 14
    while time.monotonic() < until:
        # A request that no path rule can judge.
        visit(stack, "https://shop.test/")
        # Broken and interrupted TLS handshakes.
        for data in (b"\x16\x03\x01\x00\x05hello", b"GET / HTTP/1.1\r\n\r\n", b""):
            with socket.create_connection(("127.0.0.1", stack.port), timeout=5) as link:
                link.sendall(data)
        time.sleep(0.2)
    found = report(stack)
    assert found["active"] and found["paused"] is None, found
    print("Malformed requests and handshakes do not pause a canary", flush=True)


def outage(stack, token):
    """A fault does, and nobody can promote a paused canary."""
    compose("stop", "-t", "2", "limits")
    # Longer than the lease.
    time.sleep(12)
    restarted = int(time.time())
    compose("start", "limits")
    eventually(lambda: visit(stack, "/") == 200)
    eventually(lambda: report(stack).get("paused"))
    assert not report(stack)["active"]
    stack.api("/trial/promote", "POST", {"token": token, **NOTE}, 409)
    stack.api("/trial", "POST", {"action": "stop", "token": token})
    assert stack.api("/trial") is None

    # A successful request can precede the next published readiness probe.
    def recovered():
        snapshot = stack.root("/v1/resources")
        collection = snapshot.get("collection") or {}
        return (
            snapshot.get("limits") is not None
            and collection.get("ready")
            and (collection.get("probe") or 0) > restarted
        )

    eventually(recovered, 40)
    print("An outage pauses a canary for good", flush=True)


def promotion(stack):
    token = start(stack)
    # Each stage needs a request of its own.
    visit(stack)
    eventually(lambda: report(stack)["totals"]["sampled"])
    revision = stack.api("/trial/promote", "POST", {"token": token, **NOTE})["revision"]
    stack.settled(revision)
    assert stack.api()["policy"]["rules"][-1]["id"] == "closed"
    assert visit(stack) == 403 and visit(stack, "/") == 200
    print("A promoted rule applies to every client", flush=True)


def canary(stack):
    # The demo allows few requests to this route.
    stack.publish([])
    token = start(stack)
    some_clients(stack)
    strangers(stack)
    outage(stack, token)
    promotion(stack)


if __name__ == "__main__":
    run(canary)
