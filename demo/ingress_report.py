"""Reconcile a bounded snapshot of private demo receipts from Compose logs."""

import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

PREFIX = "MIRSOX_RECEIPT "
MANIFEST = Path(__file__).with_name("routes.json")


def collect(lines):
    groups = defaultdict(dict)
    for line in lines:
        tagged = line.startswith(PREFIX)
        if not tagged and not line.startswith('{"site":'):
            continue
        record = json.loads(line.removeprefix(PREFIX))
        key = record["id"]
        if not re.fullmatch("[0-9a-f]{32}", key):
            raise ValueError("invalid request ID")
        source = record["source"] if tagged else "gateway"
        if tagged and source not in {
            "headers",
            "body",
            "verification",
            "edge",
            "origin",
        }:
            raise ValueError("unexpected source")
        group = groups[key]
        if source in group:
            group["duplicate"] = True
        group[source] = record
        if len(groups) > 10000:
            raise ValueError("snapshot exceeds 10000 requests")
    return groups


def reconcile(key, group, sites):
    edge = group.get("edge", {})
    gateway = group.get("gateway", {})
    origin = group.get("origin", {})
    site = sites.get(edge.get("host"), {})
    routes = {loc.get("route") for loc in site.get("locations", [])}
    route = edge.get("route")
    status = edge.get("status", gateway.get("status"))
    check = edge.get("check")
    forwarded = edge.get("upstream") not in (None, "", "-")
    issues = []
    if "duplicate" in group:
        issues.append("duplicate_record")
    if "verification" in group:
        # The endpoint records only requests that CRS refuses.
        refused = status == 403 and not forwarded and gateway.get("status") == 403
        recorded = (gateway or edge) and not refused
        if origin or recorded or "headers" not in group:
            issues.append("unexpected_verification_records")
    elif not gateway or not edge:
        issues.append("missing_gateway_or_edge")
    elif gateway["site"] != edge["host"] or gateway["status"] != status:
        issues.append("gateway_disagreement")
    if edge and (not site or (route and route not in routes)):
        issues.append("unknown_binding")
    if forwarded and not origin:
        issues.append("missing_origin")
    if origin and edge:
        if not forwarded or check != "204" or not route:
            issues.append("unconfirmed_forward")
        if origin["service"] != site.get("origin", {}).get("service"):
            issues.append("unexpected_origin")
        if "headers" not in group:
            issues.append("missing_header_marker")
    return {
        "id": key,
        "site": site.get("site"),
        "route": route if route in routes else None,
        "status": status if isinstance(status, int) else None,
        "verification": "verification" in group,
        "gateway": bool(gateway),
        "edge": bool(edge),
        "agent": int(check) if check and re.fullmatch("[0-9]{3}", check) else None,
        "headers": "headers" in group,
        "body": "body" in group,
        "origin": bool(origin),
        "issues": issues,
    }


def report(lines):
    manifest = json.loads(MANIFEST.read_text())
    sites = {s["host"]: s for s in manifest["sites"]}
    groups = collect(lines)
    rows = [reconcile(k, v, sites) for k, v in sorted(groups.items())]
    expected = {
        (site["site"], loc["route"])
        for site in sites.values()
        for loc in site["locations"]
        if loc["action"] == "forward"
    }
    observed = {(row["site"], row["route"]) for row in rows if not row["issues"]}
    return {
        "schema": 1,
        "reference_generation": manifest["generation"],
        "requests": len(rows),
        "unseen_routes": sorted(expected - observed),
        "verification_markers": sum(row["verification"] for row in rows),
        "gateway_records": sum(row["gateway"] for row in rows),
        "edge_records": sum(row["edge"] for row in rows),
        "header_markers": sum(row["headers"] for row in rows),
        "origins": sum(row["origin"] for row in rows),
        "body_markers": sum(row["body"] for row in rows),
        "issues": Counter(issue for row in rows for issue in row["issues"]),
        "records": rows,
    }


if __name__ == "__main__":
    try:
        print(json.dumps(report(sys.stdin), indent=2))
    except (ValueError, KeyError, TypeError, AttributeError):
        sys.exit("Invalid receipt snapshot. Check the private demo logs.")
