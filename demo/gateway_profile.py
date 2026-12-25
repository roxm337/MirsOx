"""Optional CPU sampling for the disposable gateway benchmark."""

import struct
import subprocess
from collections import Counter
from pathlib import Path

IMAGE = "mirsox-profile:dev"


def configure(directory, options):
    subprocess.run(
        ["docker", "build", "-t", IMAGE, Path(__file__).with_name("profiling")],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    samples = directory / "samples"
    samples.mkdir()
    # The unprivileged gateway writes inside a private TemporaryDirectory.
    samples.chmod(0o733)
    options.update(image=IMAGE, pull_policy="never")
    options["volumes"].append(f"{samples}:/samples")


def module_samples(data):
    """Group leaf and inclusive samples from a 64-bit Linux gperftools profile."""
    if len(data) < 40 or struct.unpack_from("<3Q", data) != (0, 3, 0):
        raise ValueError("Expected a nonempty little-endian 64-bit CPU profile")
    offset = 40
    records = []
    while True:
        count, depth = struct.unpack_from("<2Q", data, offset)
        offset += 16
        if not 1 <= depth <= 1024:
            raise ValueError("Invalid profile stack depth")
        stack = struct.unpack_from(f"<{depth}Q", data, offset)
        offset += depth * 8
        if count == 0 and stack == (0,):
            break
        records.append((count, stack))

    regions = []
    for line in data[offset:].decode().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or "x" not in fields[1]:
            continue
        start, end = (int(x, 16) for x in fields[0].split("-"))
        name = Path(fields[5]).name if len(fields) == 6 else "anonymous"
        regions.append((start, end, name))
    if not regions or not records:
        raise ValueError("No executable mappings or CPU samples")

    def module(pc):
        return next(
            (name for start, end, name in regions if start <= pc < end), "unknown"
        )

    leaf = Counter()
    inclusive = Counter()
    for count, stack in records:
        leaf[module(stack[0])] += count
        # Recursion and multiple functions in a library count once per sample.
        for name in set(map(module, stack)):
            inclusive[name] += count
    return {
        "samples": leaf.total(),
        "leaf": dict(leaf.most_common()),
        "on_stack": dict(inclusive.most_common()),
    }


def summarize(directory):
    samples = directory / "samples"
    report = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "-v",
            f"{samples}:/samples:ro",
            "--entrypoint",
            "google-pprof",
            IMAGE,
            "--text",
            "/usr/sbin/nginx",
            "/samples/gateway.prof",
        ],
        text=True,
    )
    profile = module_samples((samples / "gateway.prof").read_bytes())
    profile["functions"] = report.splitlines()[:25]
    return profile
