"""The gateway keeps serving with working CRS rules through faults and restarts."""

from verify import compose, eventually
from verify_exceptions import ARABIC, exception, run, running


def broken(stack):
    """nginx refuses the new version. The former one keeps working, also after a restart."""
    text = {"text": ARABIC}
    stack.publish([exception("json.text")])
    good = running()
    write = "echo 'broken_setting on;' > /etc/nginx/conf.d/broken.conf"
    compose("exec", "-T", "gateway", "sh", "-c", write)
    stack.publish([exception("json.other")], wait="failed")
    assert running() == good
    assert stack.post("/api/comment", text) == 200
    assert stack.post("/api/comment", {"other": ARABIC}) == 403
    assert stack.api(site="community")["exceptions"]["state"] == "applied"
    warning = "could not load the latest CRS exceptions"
    eventually(lambda: warning in compose("logs", "control"))
    compose("exec", "-T", "gateway", "rm", "/etc/nginx/conf.d/broken.conf")
    # The gateway tries again by itself.
    stack.settled(stack.api()["revision"])
    assert stack.post("/api/comment", {"other": ARABIC}) == 200
    assert stack.post("/api/comment", text) == 403
    good = running()
    # A damaged file, which only a fault in MirsOx could write.
    script = (
        "cd /run/waf/crs && mkdir -p {0} && cp $(cat current)/version.inc {0}/"
        " && echo \"modsecurity_rules 'SecRule BROKEN';\" > {0}/shop.conf"
        " && echo {0} > current"
    ).format("0" * 32)
    compose("exec", "-T", "agent", "sh", "-c", script)
    eventually(lambda: "former ones still apply" in compose("logs", "gateway"))
    eventually(lambda: "0" * 32 in compose("logs", "gateway"))
    assert running() == good
    assert stack.post("/api/comment", {"other": ARABIC}) == 200
    # Leave out bootstrap, because the agent repairs the folder when it runs again.
    start = ("up", "--no-build", "-d", "--no-deps", "--wait")
    compose("restart", "-t", "2", "gateway")
    compose(*start, "--no-recreate", "gateway")
    stack.locate()
    assert running() == good
    assert stack.post("/api/comment", {"other": ARABIC}) == 200
    # A new container has no former version. It starts and blocks as usual.
    compose(*start, "--force-recreate", "gateway")
    stack.locate()
    assert stack.post("/api/comment", {"other": ARABIC}) == 403
    assert stack.post("/api/comment", {"other": "hello"}) == 200
    eventually(lambda: stack.api()["exceptions"]["state"] in ("pending", "failed"))
    # The agent repairs the folder when it starts.
    compose("restart", "-t", "2", "agent")
    stack.settled(stack.api()["revision"])
    assert stack.post("/api/comment", {"other": ARABIC}) == 200
    print(
        "Refused rules never replace the working ones or stop the gateway", flush=True
    )


def restarts(stack):
    revision = stack.publish([exception("json.text")])["revision"]
    for service in ("agent", "cache", "control", "gateway"):
        compose("restart", "-t", "2", service)
        compose("up", "--no-build", "-d", "--no-recreate", "--wait")
        stack.locate()
        stack.settled(revision)
        eventually(lambda: stack.post("/api/comment", {"text": ARABIC}) == 200)
        assert stack.post("/api/comment", {"text": ARABIC}, "community") == 403
    print("Exceptions survive a restart of each service", flush=True)


if __name__ == "__main__":
    run(broken, restarts)
