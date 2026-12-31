"""IP lists: independent confirmations, held changes, decisions and former versions."""

import json
import subprocess
import time

import verify
from verify import ROOT, compose, eventually, inside
from verify_exceptions import Stack

USED = ("blocklist", "cins", "ipsum")
OTHER = "198.51.100.7/32"
STORE = 'cat > "/state/$1.next" && mv "/state/$1.next" "/state/$1"'


def feed(*ranges):
    now = int(time.time())
    return {
        "group": "malicious",
        "ranges": sorted(ranges),
        "updated": now,
        "changed": now,
        "published": None,
        "expires": now + 7200,
        "etag": None,
        "modified": None,
    }


def seed(peer):
    """What a download would leave behind. The visitor is on two lists, and on a held one."""
    lists = {"blocklist": feed(peer), "ipsum": feed(peer), "cins": feed(OTHER)}
    change = dict.fromkeys(("v4_before", "v4_after", "v6_before", "v6_after"), 0)
    change.update(before=1, after=5000, kept=1, added=4999)
    held = {
        "id": "candidate",
        "feed": feed(peer, OTHER),
        "baseline": lists["cins"],
        "since": int(time.time()),
        "reasons": ["growth"],
        "change": change,
        "rejected": False,
    }
    former = {"id": "former", "feed": feed(OTHER), "retired": int(time.time())}
    review = {"held": held, "history": [former]}
    inside("control", STORE, "feeds.json", data=json.dumps(lists))
    inside("control", STORE, "feed-reviews/cins.json", data=json.dumps(review))


class Lists(Stack):
    def feeds(self):
        return self.root("/v1/feeds")

    def cins(self):
        return self.feeds()["sources"]["cins"]

    def decide(self, expected=200, source="cins", token=None, **decision):
        body = {"note": "Checked", **decision}
        return self.root("/v1/feeds/" + source, "POST", body, expected, token)

    def blocks(self, wanted):
        """One request is enough, because lists are checked before anything else."""
        eventually(lambda: self.post("/", {"text": "hello"}) == (403 if wanted else 200))

    def policy(self, **changes):
        state = self.api()
        policy = {**state["policy"], **changes}
        change = {"expected_revision": state["revision"], "policy": policy}
        self.settled(self.api("", "PUT", change)["revision"])


def confirmations(stack):
    policy = stack.api()["policy"]
    assert "confirmations" not in policy, "Stored policies changed"
    filters = {**policy["filters"], "malicious": "block"}
    quotas = {name: {"requests": 10000, "seconds": 1} for name in policy["quotas"]}
    stack.policy(filters=filters, quotas=quotas)
    stack.blocks(True)
    # IPsum republishes Blocklist.de, so the visitor is on two lists of one opinion.
    stack.policy(confirmations=2)
    stack.blocks(False)
    state = stack.api()
    for wrong in (0, 4, "2"):
        policy = {**state["policy"], "confirmations": wrong}
        change = {"expected_revision": state["revision"], "policy": policy}
        stack.api("", "PUT", change, 422)
    quality = stack.feeds()["sources"]["ipsum"]["quality"]
    assert quality["overlap"] == {"blocklist": 1}, quality
    assert (quality["unique"], quality["confirmed"]) == (0, 0), quality

    def counted():
        used = stack.api("/feeds")["matches"]["sources"]
        return used["ipsum"]["matched"] >= 2 and used["ipsum"]["alone"] == 0

    eventually(counted)
    assert stack.api("/feeds", site="community")["matches"]["sources"] == {}
    print("A copied list does not confirm the original", flush=True)


def mistakes(stack, address):
    report = {"source": "blocklist", "address": address, "note": "Our office"}
    stack.api("/feeds/reports", "POST", {**report, "source": "cins"}, 409)
    stack.api("/feeds/reports", "POST", {**report, "note": " "}, 422)
    eventually(lambda: stack.api("/events?limit=1")["events"][0]["address"])
    stack.api("/feeds/reports", "POST", report)
    stack.api("/feeds/reports", "POST", report, 409)
    assert stack.api("/feeds")["reports"] == {"blocklist": 1}
    query = "SELECT row_to_json(r) FROM feed_reports r"
    stored = compose("exec", "-T", "db", "psql", "-U", "waf", "-Atc", query)
    assert address not in stored and '"client":"' in stored, stored
    assert address not in json.dumps(stack.api("/audit"))
    print("A wrong match is recorded once and without the address", flush=True)


def decisions(stack, viewer):
    held = stack.cins()["review"]["held"]
    assert stack.feeds()["waiting"] == ["cins"] and held["id"] == "candidate"
    warned = "ip_lists"
    eventually(
        lambda: warned
        in [w["condition"] for w in stack.root("/v1/resources")["warnings"]],
        40,
    )
    preview = stack.api("/feeds/cins/preview?version=candidate")
    assert (preview["clients"], preview["added"], preview["removed"]) == (1, 1, 0)
    stack.api("/feeds/cins/preview?version=unknown", expected=404)
    accept = {"action": "accept", "version": "candidate"}
    stack.decide(403, token=viewer, **accept)
    stack.decide(404, source="unknown", **accept)
    stack.decide(409, source="tor", action="suspend")
    stack.decide(409, action="accept", version="older")
    stack.decide(422, **accept, note="")
    stack.decide(422, action="delete")
    stack.decide(action="reject", version="candidate")
    assert not stack.feeds()["waiting"]
    stack.blocks(False)

    stack.decide(**accept)
    stack.blocks(True)
    assert stack.cins()["review"]["held"] is None
    stack.decide(action="restore", version="former")
    stack.blocks(False)
    review = stack.cins()["review"]
    assert review["pinned"] > time.time() + 80000
    accepted = next(v["id"] for v in review["versions"] if v["ranges"] == 2)
    stack.decide(action="restore", version=accepted)
    stack.blocks(True)

    stack.decide(action="suspend")
    stack.decide(409, action="suspend")
    stack.blocks(False)
    compose("restart", "-t", "2", "control")
    compose("up", "--no-build", "-d", "--no-recreate", "--wait")
    stack.locate()
    assert stack.cins()["review"]["suspended"] and not stack.cins()["ranges"]
    assert stack.post("/", {"text": "hello"}) == 200
    stack.decide(action="resume")
    stack.blocks(True)
    for site in ("shop", "community"):
        audit = [r["operation"] for r in stack.api("/audit", site=site)]
        for word in ("accepted", "rejected", "restored", "suspended", "resumed"):
            assert "IP list " + word in audit, (site, word, audit)
    # Resuming asks the publisher again, who is out of reach here. The list still applies.
    eventually(lambda: stack.cins().get("error") == "Download failed")
    stack.blocks(True)
    print("Decisions apply on every site, survive a restart and are audited", flush=True)


def run():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    verify.COMPOSE_FILES.extend(["-f", "demo/compose.feeds.yaml"])
    registry = json.loads((ROOT / "agent/sources.json").read_text())
    disabled = ",".join(name for name in registry if name not in USED)
    verify.ENV.update(WAF_FEEDS="1", WAF_DISABLED_FEEDS=disabled)
    try:
        compose("up", "--no-build", "-d", "--wait", "--wait-timeout", "120")
        stack = Lists()
        stack.settled(stack.api()["revision"])
        assert stack.post("/", {"text": "hello"}) == 200
        address = None

        def seen():
            nonlocal address
            events = stack.api("/events?limit=1")["events"]
            address = events and events[0]["address"]
            return address

        eventually(seen)
        compose("stop", "-t", "2", "control")
        seed(address + ("/128" if ":" in address else "/32"))
        compose("up", "--no-build", "-d", "--no-recreate", "--wait")
        stack.locate()
        viewer = (ROOT / ".runtime/viewer_token").read_text().strip()
        confirmations(stack)
        mistakes(stack, address)
        decisions(stack, viewer)
    except subprocess.CalledProcessError as error:
        print(error.output)
        raise
    finally:
        compose("down", "-v", "-t", "2")


if __name__ == "__main__":
    run()
