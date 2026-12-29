"""Reconcile private demo receipts. Exit with 1 unless every request is explained."""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote, unquote

PREFIX = "MIRSOX_RECEIPT "
INVENTORY = Path(__file__).with_name("routes.json")
SOURCES = {"headers", "body", "verification", "edge", "origin", "case"}
# The component that gave the final answer, worked out from evidence alone.
LAYERS = {"origin", "crs", "agent", "limits", "gateway", "unavailable", "verification"}
CASE = {
    "site": "shop",
    "method": "GET",
    "path": "/",
    "type": "",
    "headers": {},
    "body": "",
    "upload": 0,
    "chunked": False,
    "kind": "request",
    "connection": "",
    "http2": False,
    "returns": {},
    "count": 1,
    "status": 200,
    "by": "origin",
    "rules": [],
    "false_block": False,
    "note": "",
    "check": "",
    "logged": True,
    "body_marker": True,
}


def collect(lines):
    groups = defaultdict(dict)
    strays = []
    for line in lines:
        tagged = line.startswith(PREFIX)
        if not tagged and not line.startswith('{"site":'):
            continue
        record = json.loads(line.removeprefix(PREFIX))
        key = record["id"]
        source = record["source"] if tagged else "gateway"
        if tagged and source not in SOURCES:
            raise ValueError("unexpected source")
        if source == "origin" and key == "invalid":
            strays.append(record)
            continue
        if not re.fullmatch("[0-9a-f]{32}", key):
            raise ValueError("invalid request ID")
        group = groups[key]
        if source in group:
            group["duplicate"] = True
        group[source] = record
        if len(groups) + len(strays) > 10000:
            raise ValueError("snapshot exceeds 10000 requests")
    return groups, strays


def layer(status, agent, headers, origin):
    if origin:
        return "origin"
    if agent is None:
        if status == 429:
            return "limits"
        return "crs" if headers and status in (400, 403) else "gateway"
    if agent == 403 and status != 503:
        return "agent"
    return "unavailable"


def missing(gateway, edge, origin):
    if gateway and edge:
        return []
    if gateway:
        return ["missing_edge"]
    if edge:
        return ["missing_gateway"]
    return ["origin_without_gateway" if origin else "missing_gateway_and_edge"]


def reconcile(key, group, sites):
    edge = group.get("edge", {})
    gateway = group.get("gateway", {})
    origin = group.get("origin", {})
    site = sites.get(edge.get("host", gateway.get("site")), {})
    routes = {loc.get("route") for loc in site.get("locations", [])}
    route = edge.get("route")
    status = edge.get("status", gateway.get("status"))
    check = edge.get("check")
    agent = int(check) if check and re.fullmatch("[0-9]{3}", check) else None
    forwarded = edge.get("upstream") not in (None, "", "-")
    # The verification endpoint records only requests that CRS refuses.
    refused = status == 403 and agent is None and not forwarded and edge.get("rules")
    issues = []
    if "duplicate" in group:
        issues.append("duplicate_record")
    if "verification" in group:
        if refused:
            issues.extend(missing(gateway, edge, origin))
        recorded = (gateway or edge) and not refused
        if origin or recorded or "headers" not in group:
            issues.append("unexpected_verification_records")
    else:
        issues.extend(missing(gateway, edge, origin))
    same = (gateway.get("site"), gateway.get("status")) == (edge.get("host"), status)
    if gateway and edge and not same:
        issues.append("gateway_disagreement")
    # The default listener has no name. It must never select a route or an origin.
    unnamed = edge.get("host") == "" and not (route or forwarded or agent)
    if edge and not unnamed and (not site or (route and route not in routes)):
        issues.append("unknown_binding")
    if forwarded and not origin:
        issues.append("missing_origin")
    if origin and edge:
        if not forwarded or check != "204" or not route:
            issues.append("unconfirmed_forward")
        if origin["service"] != site.get("origin", {}).get("service"):
            issues.append("unexpected_origin")
    # Without an edge record the markers are lost too. That has its own label.
    if edge and (origin or agent) and "headers" not in group:
        issues.append("missing_header_marker")
    if edge and origin and origin.get("body", True) and "body" not in group:
        issues.append("missing_body_marker")
    return {
        "id": key,
        "case": group.get("case", {}).get("case"),
        "site": "gateway" if unnamed else site.get("site"),
        "route": route if route in routes else None,
        "status": status if isinstance(status, int) else None,
        "layer": layer(status, agent, "headers" in group, origin)
        if refused or "verification" not in group
        else "verification",
        "verification": "verification" in group,
        "gateway": bool(gateway),
        "edge": bool(edge),
        "agent": agent,
        "headers": "headers" in group,
        "body": "body" in group,
        "origin": bool(origin),
        "rules": [int(rule) for rule in edge.get("rules", [])],
        "issues": issues,
    }


def spread(entry):
    """One case per site, and per place that a visitor could put the text."""
    entry = dict(entry)
    sites = entry.pop("site", CASE["site"])
    text, places = entry.pop("text", None), entry.pop("as", [])
    if (text is None) == bool(places) or entry.keys() - CASE.keys() - {"id", "class"}:
        raise ValueError("unknown or incomplete case")
    for site in [sites] if isinstance(sites, str) else sites:
        case = {**CASE, **entry, "site": site}
        if not isinstance(sites, str):
            case["id"] += "-" + site
        if text is None:
            yield case
        for place in places:
            found = {**case, "id": f"{case['id']}-{place}"}
            if place == "query":
                found["path"] += "?q=" + quote(text)
            else:
                form = place == "form"
                found["method"] = "POST"
                found["body"] = (
                    "text=" + quote(text)
                    if form
                    else json.dumps({"text": text}, ensure_ascii=False)
                )
                found["type"] = "application/" + (
                    "x-www-form-urlencoded" if form else "json"
                )
            yield found


def load_cases(path):
    # Python 3.11. The commands in the guide also run on 3.9 and need no cases.
    import tomllib

    cases = {}
    for entry in tomllib.loads(Path(path).read_text())["case"]:
        for case in spread(entry):
            key, layers = case["id"], case["by"]
            case["by"] = [layers] if isinstance(layers, str) else layers
            if not re.fullmatch("[a-z0-9-]{1,64}", key) or key in cases:
                raise ValueError("invalid or duplicate case")
            if not case["by"] or set(case["by"]) - LAYERS or case["count"] < 1:
                raise ValueError("invalid expectation")
            if case["false_block"] and not (case["rules"] and case["note"]):
                raise ValueError("a known false block needs its rules and a note")
            cases[key] = case
    if not cases:
        raise ValueError("no cases")
    return cases


def locate(entries, path):
    """Choose the location the way nginx does: exact, then the longest prefix."""
    path = unquote(path.split("?")[0])
    names = {entry["match"]: entry for entry in entries}
    if "= " + path in names:
        return names["= " + path]
    prefixes = {m.removeprefix("^~ "): e for m, e in names.items() if m[0] in "/^"}
    found = [prefix for prefix in prefixes if path.startswith(prefix)]
    return prefixes[max(found, key=len)] if found else None


def judge(case, rows, observed, place):
    """Compare one declared case with the evidence for it."""
    problems = []
    logged = case["logged"] and case["by"] != ["verification"]
    found = Counter(row["layer"] for row in rows)
    if len(rows) != (case["count"] if logged else 0):
        problems.append(f"{len(rows)} records")
    if logged and set(found) != set(case["by"]):
        problems.append("answered by " + ("+".join(sorted(found)) or "nothing"))
    declared = case["status"] if isinstance(case["status"], list) else [case["status"]]
    if sum(observed.values()) != case["count"]:
        problems.append("client results missing")
    if set(observed) != {str(status) for status in declared}:
        problems.append("client saw " + ("+".join(sorted(observed)) or "nothing"))
    if logged and observed != Counter(str(row["status"]) for row in rows):
        problems.append("client and gateway statuses differ")
    deliveries = sum(row["origin"] for row in rows)
    if case["by"] == ["origin"] and deliveries != case["count"]:
        problems.append(f"{deliveries} deliveries instead of {case['count']}")
    if "origin" not in case["by"] and deliveries:
        problems.append(f"{deliveries} deliveries of a refused request")
    # The gateway and its limits refuse a request before the rule engine reads it.
    sent = bool(case["body"] or case["upload"]) and case["body_marker"]
    inspected = [row for row in rows if row["layer"] not in ("gateway", "limits")]
    if sum(row["body"] for row in rows) != (len(inspected) if sent else 0):
        problems.append("body inspection differs")
    for row in rows:
        if row["site"] != case["site"]:
            problems.append("wrong site")
        bound = place.get("route") if place and row["layer"] != "gateway" else None
        if row["route"] != bound:
            problems.append("wrong route")
        rules, expected = set(row["rules"]), set(case["rules"])
        if (rules != expected) if case["false_block"] else (expected - rules):
            problems.append(
                "CRS rules " + ("+".join(map(str, sorted(rules))) or "none")
            )
    return {
        "case": case["id"],
        "class": case["class"],
        "site": case["site"],
        "requests": case["count"],
        "expected": case["by"],
        "statuses": dict(sorted(observed.items())),
        "deliveries": deliveries,
        "problems": sorted(set(problems)),
    }


def coverage(inventory, cases, results, rows):
    """Count evidence for each class in the inventory, not only for each route ID."""
    table = []

    def add(site, entry, requests, deliveries=0):
        table.append(
            {
                "site": site,
                "match": entry.get("match", entry.get("bind")),
                "class": entry["class"],
                "requests": requests,
                "deliveries": deliveries,
            }
        )

    def total(kind, path=None):
        """Requests that belong to no site."""
        return sum(
            result["requests"]
            for key, result in results.items()
            if (cases[key]["kind"], cases[key]["site"]) == (kind, "gateway")
            and path in (None, cases[key]["path"])
        )

    for entry in inventory["listeners"]:
        if "match" not in entry:
            # These requests use IPv4. verify_routes.py covers the IPv6 listeners.
            hits = total("handshake") + total("unknown-host")
            add("gateway", entry, 0 if "requires" in entry else hits)
            continue
        kind = "http" if entry["bind"] == "8080" else "health"
        same = [e for e in inventory["listeners"] if e["bind"] == entry["bind"]]
        paths = {c["path"] for c in cases.values() if c["kind"] == kind}
        hits = [p for p in paths if locate(same, p) is entry]
        label = "port 80 " if kind == "http" else ""
        shown = {**entry, "match": label + entry["match"]}
        add("gateway", shown, sum(total(kind, p) for p in hits))
    for site in inventory["sites"]:
        name = site["site"]
        own = [row for row in rows if row["site"] == name]
        mine = {key: case for key, case in cases.items() if case["site"] == name}
        plain = {k: mine.pop(k) for k in list(mine) if mine[k]["kind"] == "http"}
        for entry in inventory["http"]:
            hits = sum(
                case["count"]
                for case in plain.values()
                if locate(inventory["http"], case["path"]) is entry
            )
            add(name, {**entry, "match": "port 80 " + entry["match"]}, hits)
        for check in site["checks"]:
            hits = sum(c["count"] for c in mine.values() if c["check"] == check)
            add(name, {"match": check, "class": "site_guard"}, hits)
        entries = site["locations"] + inventory["per_site"]
        for entry in entries:
            if entry["class"] == "internal":
                hits, delivered = sum(r["agent"] is not None for r in own), 0
            elif entry["match"] == "@refused":
                refused = [r for r in own if r["layer"] in ("agent", "crs")]
                hits, delivered = sum(r["status"] != 400 for r in refused), 0
            elif entry["match"] == "@unavailable":
                hits, delivered = sum(r["layer"] == "unavailable" for r in own), 0
            elif entry["match"] == "@unverified":
                refused = [
                    results[key]["requests"]
                    for key, case in mine.items()
                    if case["class"] == "verification" and case["status"] == 403
                ]
                hits, delivered = sum(refused), 0
            else:
                placed = [
                    results[key]
                    for key, case in mine.items()
                    if not case["check"] and locate(entries, case["path"]) is entry
                ]
                hits = sum(result["requests"] for result in placed)
                delivered = sum(result["deliveries"] for result in placed)
            add(name, entry, hits, delivered)
    return table


def judged(inventory, rows, cases, observed):
    owned = defaultdict(list)
    for row in rows:
        owned[row["case"]].append(row)
    sites = {site["site"]: site for site in inventory["sites"]}
    results = {}
    for key, case in cases.items():
        entries = []
        if case["site"] != "gateway":
            entries = sites[case["site"]]["locations"] + inventory["per_site"]
        seen = Counter(observed.get(key, {}))
        place = locate(entries, case["path"])
        results[key] = judge(case, owned.pop(key, []), seen, place)
    table = coverage(inventory, cases, results, rows)
    failures = []
    for key, result in results.items():
        if result["problems"] and cases[key]["false_block"]:
            failures.append(f"known false block {key} changed. Review its declaration")
        failures += [f"case {key}: {problem}" for problem in result["problems"]]
    undeclared = [row for group in owned.values() for row in group]
    # This endpoint does not say which case a request belongs to. Compare the totals.
    marked = Counter(row["layer"] for row in undeclared if row["verification"])
    for by in ("verification", "crs"):
        expected = sum(
            case["count"]
            for case in cases.values()
            if case["class"] == "verification" and case["by"] == [by]
        )
        if marked[by] != expected:
            failures.append(f"{marked[by]} verification records answered by {by}")
    refusals = [
        c for c in cases.values() if c["class"] == "verification" and c["rules"]
    ]
    for row in undeclared:
        named = any(set(case["rules"]) <= set(row["rules"]) for case in refusals)
        if row["verification"] and row["layer"] == "crs" and not named:
            failures.append("verification record with other CRS rules")
    verifications = sum(marked.values())
    if len(undeclared) != verifications:
        failures.append(f"{len(undeclared) - verifications} undeclared requests")
    forwards = {
        (site["site"], location["match"])
        for site in sites.values()
        for location in site["locations"]
        if location["action"] == "forward"
    }
    optional = {e["bind"] for e in inventory["listeners"] if "requires" in e}
    for line in table:
        if line["site"] == "gateway" and line["match"] in optional:
            continue
        needed = (
            "deliveries" if (line["site"], line["match"]) in forwards else "requests"
        )
        if not line[needed]:
            failures.append(f"unseen class: {line['site']} {line['match']}")
    known = [
        {
            "case": key,
            "site": case["site"],
            "rules": case["rules"],
            "note": case["note"],
            "unchanged": not results[key]["problems"],
        }
        for key, case in cases.items()
        if case["false_block"]
    ]
    found = {
        "matrix": table,
        "known_false_blocks": known,
        "cases": list(results.values()),
    }
    return found, failures


def read_images(text):
    """Lines of: compose service, image reference, image digest."""
    images = {}
    for line in text.splitlines():
        service, reference, digest = line.split()
        if not re.fullmatch("sha256:[0-9a-f]{64}", digest):
            raise ValueError("invalid image digest")
        images[service] = {"image": reference, "digest": digest}
    return images


def report(lines, inventory, config=None, images=None, cases=None, observed=None):
    sites = {s["host"]: s for s in inventory["sites"]}
    groups, strays = collect(lines)
    rows = [reconcile(k, v, sites) for k, v in sorted(groups.items())]
    rows += [reconcile(None, {"origin": record}, sites) for record in strays]
    expected = {
        (site["site"], loc["route"])
        for site in sites.values()
        for loc in site["locations"]
        if loc["action"] == "forward"
    }
    observed_routes = {
        (row["site"], row["route"])
        for row in rows
        if row["origin"] and not row["issues"]
    }
    unseen = sorted(expected - observed_routes)
    issues = Counter(issue for row in rows for issue in row["issues"])
    generation = (config or {}).get("generation")
    failures = [] if rows else ["no requests"]
    failures += [f"{count} x {issue}" for issue, count in sorted(issues.items())]
    failures += [f"no delivery on route {site}/{route}" for site, route in unseen]
    if not generation:
        failures.append("unknown generation")
    elif generation != inventory["generation"]:
        failures.append("the gateway runs another generation")
    if not {"gateway", "agent", "collector"} <= (images or {}).keys():
        failures.append("unknown images")
    failures += [
        f"nginx: {f['site']} {f['match']} {f['problem']}"
        for f in (config["findings"] if config else [])
    ]
    found = {}
    if cases is not None:
        found, wrong = judged(inventory, rows, cases, observed or {})
        failures += wrong
    return {
        "schema": 2,
        "passed": not failures,
        "failures": failures,
        "generation": generation,
        "reference_generation": inventory["generation"],
        "config_sha256": (config or {}).get("sha256"),
        "images": images or {},
        "requests": len(rows),
        "unseen_routes": unseen,
        "verification_markers": sum(row["verification"] for row in rows),
        "gateway_records": sum(row["gateway"] for row in rows),
        "edge_records": sum(row["edge"] for row in rows),
        "header_markers": sum(row["headers"] for row in rows),
        "origins": sum(row["origin"] for row in rows),
        "body_markers": sum(row["body"] for row in rows),
        "issues": issues,
        **found,
        "records": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=INVENTORY)
    parser.add_argument("--config", type=Path, help="output of ingress_config.py")
    parser.add_argument("--images", type=Path, help="service, reference and digest")
    parser.add_argument("--cases", type=Path, help="declared requests")
    parser.add_argument("--observed", type=Path, help="client statuses per case")
    args = parser.parse_args()

    def read(path):
        return json.loads(path.read_text()) if path else None

    try:
        result = report(
            sys.stdin,
            read(args.inventory),
            config=read(args.config),
            images=read_images(args.images.read_text()) if args.images else None,
            cases=load_cases(args.cases) if args.cases else None,
            observed=read(args.observed),
        )
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        sys.exit("Invalid receipt snapshot. Check the private demo logs.")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    for failure in result["failures"]:
        print("FAIL " + failure, file=sys.stderr)
    sys.exit(0 if result["passed"] else 1)


if __name__ == "__main__":
    main()
