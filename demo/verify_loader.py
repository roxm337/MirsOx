"""Faults around CRS exceptions are shown, and never stop a site or look applied."""

from verify import compose, eventually
from verify_exceptions import ARABIC, exception, run, running

TEXT = {"text": ARABIC}
WARNING = "could not load the latest CRS exceptions"


def state(stack):
    return stack.api()["exceptions"]["state"]


def unwritable(stack):
    """The agent cannot write, as on a full disk. Removing an exception must not look done."""

    def owner(name):
        compose("exec", "-T", "-u", "0", "agent", "chown", name, "/run/waf/crs")

    stack.publish([exception("json.text")])
    owner("root")
    revision = stack.publish([], wait="failed")["revision"]
    assert stack.post("/api/comment", TEXT) == 200
    # The console tells the truth, and enforcement does not depend on these files.
    compose("restart", "-t", "2", "agent")
    eventually(lambda: stack.post("/", {"text": "hello"}) == 200)
    eventually(lambda: state(stack) == "failed")
    eventually(lambda: WARNING in compose("logs", "control"))
    owner("101")
    stack.settled(revision)
    assert stack.post("/api/comment", TEXT) == 403
    print(
        "A change that cannot be written shows as failed and stops nothing", flush=True
    )


def interrupted(stack):
    """Something ends the loader, such as a lack of memory."""
    # The brackets keep this command from finding itself.
    script = "for p in /proc/[0-9]*; do if grep -qs '[9]8-rules' $p/cmdline; then"
    children = script + " echo ${p#/proc/}; fi; done"
    pids = compose("exec", "-T", "gateway", "sh", "-c", children).split()
    # The parent starts the loop again. Its number is lower.
    loop = max(int(pid) for pid in pids)
    assert len(pids) >= 2, pids
    compose("exec", "-T", "gateway", "sh", "-c", f"kill -9 {loop}")
    stack.publish([exception("json.text")])
    assert stack.post("/api/comment", TEXT) == 200
    print("The loader starts again after a crash", flush=True)


def refused_reload(stack):
    """The test passes and nginx still refuses the reload. It cannot change a live zone."""
    good = running()
    file = "/etc/nginx/conf.d/default.conf"
    keys = "$server_name:$client_network", "$server_name$client_network"

    def rename(old, new):
        edit = f'sed -i \'s/"{old}" zone=visitor/"{new}" zone=visitor/\' {file}'
        compose("exec", "-T", "gateway", "sh", "-c", edit)

    rename(*keys)
    stack.publish([exception("json.other")], wait="failed")
    assert running() == good
    assert "nginx did not load CRS exceptions" in compose("logs", "gateway")
    assert stack.post("/api/comment", TEXT) == 200
    rename(*reversed(keys))
    stack.settled(stack.api()["revision"])
    assert stack.post("/api/comment", TEXT) == 403
    assert stack.post("/api/comment", {"other": ARABIC}) == 200
    print("A refused reload is reported and tried again", flush=True)


def silent(stack):
    compose("stop", "-t", "2", "gateway")
    eventually(lambda: state(stack) == "unknown", 45)
    print("Without a gateway, nothing counts as applied", flush=True)


if __name__ == "__main__":
    run(unwritable, interrupted, refused_reload, silent)
