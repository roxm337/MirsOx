"""Unit tests for the ingress evidence tools. They need no containers."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter, defaultdict
from pathlib import Path

from ingress_config import SYSTEM_CA, compare, parse, server_line, tokens
from ingress_report import load_cases, locate, read_images, report

DEMO = Path(__file__).parent
SOURCE = DEMO.parent / "agent/src/bin/bootstrap"
PREFIX = "MIRSOX_RECEIPT "
CONNECTIONS, RULES, CHECK = "limit:connections", "undeclared_rules", "check_request"
IMAGES = {
    name: {"image": name, "digest": "sha256:" + "0" * 64}
    for name in ("gateway", "agent", "collector")
}


def inventory(name):
    return json.loads((DEMO / name).read_text())


def render(manifest):
    """Expand the bootstrap templates. Unknown fields become empty."""

    def fill(template, **values):
        fields = defaultdict(str, generation=manifest["generation"], **values)
        fields["patience"] = 3
        return (SOURCE / template).read_text().format_map(fields)

    text = fill("health.conf")
    for site in manifest["sites"]:
        origin, places = site["origin"], ""
        for place in site["locations"]:
            places += (
                fill(
                    "route.conf",
                    pattern=place["match"],
                    route=place["route"],
                    upgrade="$ws" if place["websocket_handshake"] else '""',
                    scheme="https" if origin["tls"] else "http",
                    name=origin.get("tls_name", origin["service"]),
                    ca=SYSTEM_CA,
                    zone="",
                    burst=80,
                    connections=80,
                    idle=75,
                    body=place["body_limit"],
                    id=site["site"],
                )
                if place["action"] == "forward"
                else "location / { return 404; }\n"
            )
        guard = "if ($path_parameters) { return 400; }"
        text += fill(
            "site.conf",
            server=" ".join(server_line(origin)),
            host=site["host"],
            host_pattern=site["host"].replace(".", "[.]"),
            id=site["site"],
            parameters="" if site["path_parameters"] else guard,
            locations=places,
        )
        text += fill("http.conf", host=site["host"])
    return text


def dump(manifest, **changes):
    """The parts of `nginx -T` that the comparison reads."""
    files = {
        "/etc/nginx/nginx.conf": "http { include /etc/nginx/conf.d/*.conf; }",
        "/etc/nginx/conf.d/default.conf": "default.conf.template",
        "/etc/nginx/conf.d/modsecurity.conf": (
            "modsecurity on;\nmodsecurity_rules_file /etc/modsecurity.d/setup.conf;\n"
        ),
        "/rendered/sites.conf": render(manifest),
    }
    for path in (DEMO.parent / "gateway").iterdir():
        text = path.read_text()
        for old, new in changes.items():
            if old in text:
                text = text.replace(old, new)
        if path.suffix == ".inc":
            files["/etc/waf/" + path.name] = text
        elif path.suffix == ".template":
            files["/etc/nginx/conf.d/default.conf"] = text
    return files


def join(files):
    return "".join(f"# configuration file {n}:\n{t}\n" for n, t in files.items())


class Config(unittest.TestCase):
    def setUp(self):
        self.manifest = inventory("routes.json")

    def problems(self, files, manifest=None):
        manifest = dict(manifest or self.manifest)
        rendered = files["/rendered/sites.conf"].encode()
        manifest["sites_conf_sha256"] = hashlib.sha256(rendered).hexdigest()
        return {f["problem"] for f in compare(join(files), manifest)["findings"]}

    def test_reviewed_fixtures_match(self):
        for name in ("restricted.json", "acceptance.json"):
            manifest = inventory("fixtures/" + name)
            self.assertEqual(self.problems(dump(manifest), manifest), set())
        result = compare(join(dump(self.manifest)), self.manifest)
        self.assertEqual(result["generation"], self.manifest["generation"])

    def test_gateway_file_changes_are_found(self):
        for old, new, problem in (
            ("auth_request /_waf_check;", "", "missing_control:agent"),
            ("auth_request /_waf_check;", "auth_request off;", "missing_control:agent"),
            ("proxy_ssl_server_name on;", "modsecurity off;", "missing_control:crs"),
            ("proxy_ssl_server_name on;", "satisfy any;", "satisfy_any"),
            ("proxy_ssl_server_name on;", "return 200;", "local_content"),
            ("error_page 500 = @unavailable;", "", "error_handler"),
            (
                "proxy_ssl_server_name on;",
                "if ($arg_x) { modsecurity off; }",
                "nested_control",
            ),
            (
                "proxy_ssl_server_name on;",
                "if ($arg_x) { return 200; }",
                "nested_control",
            ),
            (
                "proxy_ssl_server_name on;",
                "modsecurity_rules 'SecRuleEngine DetectionOnly';",
                "undeclared_rules",
            ),
            (
                "server_tokens off;",
                "modsecurity_rules 'SecAction \"id:1,phase:1,nolog,allow\"';",
                "undeclared_rules",
            ),
            ("proxy_method POST;", "proxy_cache decisions;", "check_request"),
            ("X-Client $remote_addr;", "X-Client 192.0.2.1;", "check_request"),
            (
                "error_page 500 = @unavailable;",
                "error_page 500 = @unavailable; error_page 502 =200 @refused;",
                "error_handler",
            ),
            ("return 403;", "return 200;", "accepting_handler"),
            ("    return 503;\n", "", "accepting_handler"),
            (
                "location @unavailable {",
                "location /open { root /; } location @unavailable {",
                "undeclared_location",
            ),
            ("location @unavailable {", "location @other {", "missing_location"),
            (
                "location @unavailable {",
                "return 200; location @unavailable {",
                "server_answer",
            ),
            (
                "location @unavailable {",
                "rewrite ^/a /b last; location @unavailable {",
                "server_answer",
            ),
            (
                "location @unavailable {",
                "if ($arg_x) { return 200; } location @unavailable {",
                "undeclared_condition",
            ),
            (
                "location @unavailable {",
                "satisfy any; location @unavailable {",
                "satisfy_any",
            ),
            ("ssl_reject_handshake on;", "", "handshake_accepted"),
            ("return 421;", "return 200;", "default_answer"),
            ("return 421;", "return 421; if ($arg_x) {}", "default_answer"),
            ("listen 8080 default_server;", "listen 80;", "missing_listener"),
            ("location / { return 421; }", "", "missing_location"),
            ("location / { return 421; }", "return 200;", "server_answer"),
            ("location / { return 421; }", "location / { root /; }", "local_answer"),
            ("root /acme;", "root /;", "challenge_files"),
            ("return 421;", "return 421; listen 8080;", "extra_listener"),
            (
                "include /rendered/sites.conf;",
                "include /rendered/sites.conf; server { listen 8080; }",
                "undeclared_server",
            ),
            (
                '"$server_name:$client_network" zone=v',
                "$host zone=v",
                "limit_req_zone",
            ),
            ("rate=40r/s", "rate=400r/s", "limit_req_zone"),
            ("zone=connections:10m;", "zone=other:10m;", "limit_conn_zone"),
            ("http2 on;", "", "protocols"),
            (
                "location @unverified {",
                "location @unverified { proxy_pass http://x;",
                "forwarding_handler",
            ),
            ("server unix:/run/waf/agent.sock;", "server agent:1;", "agent_upstream"),
        ):
            with self.subTest(problem=problem, new=new):
                self.assertIn(problem, self.problems(dump(self.manifest, **{old: new})))

    def test_rendered_changes_are_found(self):
        for old, new, problem in (
            ("server catalog:8000;", "server other:8000;", "origin"),
            ("server catalog:8000;", "server catalog:8000 resolve;", "origin"),
            ("limit_conn connections 80;", "", "missing_control:connections"),
            ("limit_conn connections 80;", "limit_conn connections 800;", CONNECTIONS),
            ("limit_req zone=visitor burst=80 nodelay;", "", "missing_control:burst"),
            ("burst=80 nodelay;", "burst=8000 nodelay;", "limit:burst"),
            (
                "client_max_body_size 1048576;",
                "client_max_body_size 2097152;",
                "limit:body",
            ),
            ("'SecRequestBodyLimit 1048576'", "'SecRequestBodyLimit 9'", RULES),
            ("modsecurity_rules 'SecRequestBodyLimit 1048576';", "", RULES),
            ("'SecRequestBodyLimit 1048576'", "'SecRuleEngine Off'", RULES),
            ("error_page 403 = @unverified;", "", "error_handler"),
            ("= @unverified;", "=204 @unverified;", "error_handler"),
            ("X-Site shop;", "X-Site shop; proxy_set_header X-Waf-Paths '{}';", CHECK),
            ("http2 on;", "", "protocols"),
            ("proxy_pass http://waf_origin_shop;", "proxy_pass http://x;", "target"),
            ("if ($ambiguous) { return 400; }", "", "missing_control:path"),
            ("if ($ssl_server_name != shop.test)", "if ($x)", "missing_control:sni"),
            ("if ($host != shop.test)", "if ($x)", "missing_control:host"),
            ("if ($path_parameters) { return 400; }", "", "path_parameters"),
            ("server_name shop.test;", "real_ip_header X-Test;", "missing_server"),
            ("ssl_certificate /certs", "real_ip_header X; #", "client_identity"),
            ("set $route_id login;", "set $route_id pages;", "route"),
            ("set $upgrade_to $ws;", 'set $upgrade_to "";', "websocket"),
            ("internal;", "", "public_check"),
            ("client_max_body_size 1k;", "", "missing_control:1k_limit"),
            ("X-Generation 3f5746e1", "X-Generation 0", "generation"),
            ("listen 127.0.0.1:8090;", "listen 8090;", "missing_listener"),
            ("stub_status;", "return 200;", "health_target"),
            ("stub_status;", "proxy_pass http://x;", "health_target"),
        ):
            with self.subTest(problem=problem):
                files = dump(self.manifest)
                self.assertIn(old, files["/rendered/sites.conf"])
                files["/rendered/sites.conf"] = files["/rendered/sites.conf"].replace(
                    old, new
                )
                self.assertIn(problem, self.problems(files))
                findings = compare(join(files), self.manifest)["findings"]
                self.assertIn("digest", {f["problem"] for f in findings})

    def test_listeners_are_the_same_on_ipv6(self):
        files = dump(self.manifest)
        default = {
            "/rendered/ipv6_default.inc": "listen [::]:8443 ssl default_server;",
            "/rendered/ipv6_http_default.inc": "listen [::]:8080 default_server;",
        }
        site = {
            "/rendered/ipv6_site.inc": "listen [::]:8443 ssl;",
            "/rendered/ipv6_http.inc": "listen [::]:8080;",
        }
        self.assertEqual(self.problems(files | default | site), set())
        self.assertEqual(self.problems(files | default), {"listener"})
        self.assertEqual(self.problems(files | site), {"extra_listener"})

    def test_site_settings_are_compared(self):
        """Own limits, path settings and an origin on another host."""
        shop = self.manifest["sites"][0]
        shop["client_limits"] = {
            "requests_per_second": 9,
            "burst": 7,
            "connections": 5,
        }
        shop["paths"] = {"ignore_case": True, "aliases": {"/index.php": "/"}}
        shop["origin"] = {
            "service": "app.example.com",
            "port": 443,
            "tls": True,
            "resolve": True,
            "tls_name": "www.example.com",
            "ca": "app.pem",
        }
        files = dump(self.manifest)
        other, own = files["/rendered/sites.conf"].split("upstream waf_origin_"), []
        for part in other:
            if part.startswith("shop "):
                for old, new in (
                    ("zone=visitor burst=80", "zone=visitor_shop burst=7"),
                    ("connections 80;", "connections 5;"),
                    (SYSTEM_CA, "/certs/app.pem"),
                    (
                        "location = /_waf_check {",
                        "location = /_waf_check { proxy_set_header X-Waf-Paths '"
                        + json.dumps(shop["paths"])
                        + "';",
                    ),
                ):
                    self.assertIn(old, part)
                    part = part.replace(old, new)
            own.append(part)
        zone = '"$server_name:$client_network" zone=visitor_shop:10m rate=9r/s;'
        text = f"limit_req_zone {zone}\n" + "upstream waf_origin_".join(own)
        self.assertEqual(self.problems({**files, "/rendered/sites.conf": text}), set())
        for old, new, problem in (
            ("rate=9r/s", "rate=90r/s", "limit_req_zone"),
            ("zone=visitor_shop burst", "zone=visitor burst", "missing_control:burst"),
            ("connections 5;", "connections 80;", "limit:connections"),
            ("/certs/app.pem", SYSTEM_CA, "origin_certificate"),
            ("www.example.com", "app.example.com", "origin_certificate"),
            ("app.example.com:443 resolve", "app.example.com:443", "origin"),
            ('"ignore_case": true', '"ignore_case": false', "check_request"),
        ):
            with self.subTest(problem=problem):
                self.assertIn(old, text)
                changed = {**files, "/rendered/sites.conf": text.replace(old, new)}
                self.assertEqual(self.problems(changed), {problem})

    def test_signed_exceptions_are_listed_and_nothing_else_passes(self):
        """The example is the output that the unit test in inspection.rs expects."""
        source = (DEMO.parent / "agent/src/inspection.rs").read_text()
        example = source.split('"json.text")]).settings(),')[1].split("\n        );")[0]
        example = json.loads(re.sub(r"\\\n *", "", example.strip()))
        files = dump(self.manifest)
        name = "/tmp/mirsox-rules/active/shop.conf"
        result = compare(join({**files, name: example}), self.manifest)
        self.assertEqual(self.problems({**files, name: example}), set())
        self.assertEqual(
            result["exceptions"],
            [
                {
                    "site": "shop",
                    "rule": 942100,
                    "path": "/api/v1.2",
                    "argument": "json.text",
                    "until": 1800000000,
                }
            ],
        )
        for old, new in (
            ("942100", "949110"),
            ("942100", "900110"),
            ("942100", "910000"),
            ("942100", "945000"),
            ("ruleRemoveTargetById", "ruleRemoveById"),
            (";ARGS:json.text", ""),
            ("ARGS:json.text", "ARGS"),
            ("ARGS:json.text", "/ARGS/"),
            ("ctl:", "ctl:ruleEngine=Off,ctl:"),
            ("(?:/|\\z)", ""),
            ("/api/v1[.]2", "/....."),
            ("/api/v1[.]2", "/[a-z]"),
            ("\\A/api", "^/api"),
            (",chain", ""),
            ("pass", "allow"),
            ("REQUEST_FILENAME", "REQUEST_URI"),
            ("\n';\n", "\nSecRuleEngine Off\n';\n"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, example)
                changed = {**files, name: example.replace(old, new)}
                self.assertEqual(self.problems(changed), {"undeclared_rules"})

    def test_port_80_never_reaches_an_application(self):
        files = dump(self.manifest)
        name = "/rendered/sites.conf"
        redirect = "location / { return 308 https://shop.test$request_uri; }"
        for old, new, problem in (
            (redirect, "location / { proxy_pass http://x; }", "forwarding_listener"),
            ("https://shop.test$", "https://$host$", "redirect"),
            ("return 308 https://shop.test", "return 308 http://shop.test", "redirect"),
            (redirect, redirect + " location /x { root /; }", "undeclared_location"),
            (redirect, "", "missing_location"),
            ("root /acme;", "root /;", "challenge_files"),
            ("disable_symlinks on;", "", "challenge_files"),
            ("root /acme;", "root /acme; autoindex on;", "challenge_files"),
            ("listen 8080;", "listen 8080; listen 8081;", "listener"),
            ("listen 8080;", "listen 8080; return 200;", "server_answer"),
        ):
            with self.subTest(new=new):
                self.assertIn(old, files[name])
                changed = {**files, name: files[name].replace(old, new)}
                self.assertIn(problem, self.problems(changed))

    def test_engine_without_rules_is_found(self):
        files = dump(self.manifest)
        files["/etc/nginx/conf.d/modsecurity.conf"] = "modsecurity on;\n"
        self.assertIn("missing_control:crs", self.problems(files))

    def test_trusted_proxy_binding(self):
        proxy = (
            "real_ip_header X-Forwarded-For;\nset_real_ip_from 192.0.2.1/32;\n"
            "if ($waf_unresolved_0) { return 400; }\n"
        )
        shop = self.manifest["sites"][0]
        for identity, lines, problems in (
            ("trusted_proxy", proxy, set()),
            ("trusted_proxy", proxy.split("if")[0], {"client_identity"}),
            ("trusted_proxy", "", {"client_identity"}),
            ("peer", proxy, {"client_identity", "undeclared_condition"}),
        ):
            shop["client_identity"] = identity
            files = dump(self.manifest)
            files["/rendered/sites.conf"] = files["/rendered/sites.conf"].replace(
                "server_name shop.test;", "server_name shop.test;" + lines, 1
            )
            self.assertEqual(self.problems(files), problems)

    def test_unverified_origin_certificate_is_found(self):
        manifest = inventory("fixtures/restricted.json")
        files = dump(manifest, **{"proxy_ssl_verify on;": "proxy_ssl_verify off;"})
        self.assertIn("origin_certificate", self.problems(files, manifest))

    def test_other_generation_is_reported(self):
        other = dict(self.manifest, generation="f" * 64)
        result = compare(join(dump(other)), self.manifest)
        self.assertEqual(result["generation"], "f" * 64)
        self.assertIn("generation", {f["problem"] for f in result["findings"]})

    def test_unreadable_configuration_is_an_error(self):
        files = dump(self.manifest)
        for name in ("/etc/waf/forward.inc", "/rendered/sites.conf"):
            partial = {k: v for k, v in files.items() if k != name}
            with self.assertRaises((ValueError, KeyError)):
                compare(join(partial), self.manifest)
        for text in ("", "nginx: test failed", join(files)[:-30]):
            with self.assertRaises((ValueError, KeyError)):
                compare(text, self.manifest)

    def test_quotes_and_comments_follow_nginx(self):
        text = """a "x; } # \\"y\\"" ${z}b; # c {
        if ($h ~ ^/[.]+(;|$)) { return 1 'a b'; }"""
        found = parse(tokens(text.replace("(;|$)", "$")))
        self.assertEqual(found[0].args, ['x; } # "y"', "${z}b"])
        self.assertEqual(found[1].block[0].args, ["1", "a b"])
        for bad in ("a", "a {", "a; }", "a 'b;", "{ a; }"):
            with self.assertRaises(ValueError):
                parse(tokens(bad))


class Evidence:
    """Records of a run in which every declared case went as planned."""

    def __init__(self, manifest, cases):
        self.manifest, self.cases = manifest, cases
        self.sites = {site["site"]: site for site in manifest["sites"]}
        self.records = {}
        self.observed = {}
        for key, case in cases.items():
            statuses = Counter()
            for index in range(case["count"]):
                kind = case["by"][index % len(case["by"])]
                status = case["status"]
                if isinstance(status, list):
                    status = status[case["by"].index(kind)]
                statuses[str(status)] += 1
                recorded = case["class"] == "verification" and kind == "crs"
                if case["logged"] or recorded:
                    self.add(f"{len(self.records):032x}", case, kind, status)
            self.observed[key] = dict(statuses)

    def add(self, key, case, kind, status):
        found = self.records[key] = {}
        if kind not in ("gateway", "limits"):
            found["headers"] = {}
            if (case["body"] or case["upload"]) and case["body_marker"]:
                found["body"] = {}
        if kind == "verification":
            found["verification"] = {}
            return
        site = self.sites.get(case["site"], {"host": "", "locations": []})
        place = locate(site["locations"], case["path"]) or {}
        if case["class"] == "verification":
            found["verification"], place = {}, {"route": ""}
        else:
            found["case"] = {"case": case["id"]}
        found["gateway"] = {"site": site["host"], "status": status}
        found["edge"] = {
            "host": site["host"],
            "status": status,
            "route": "" if kind == "gateway" else place["route"],
            "check": {"origin": "204", "agent": "403", "unavailable": "502"}.get(
                kind, ""
            ),
            "upstream": str(status) if kind == "origin" else "",
            "rules": case["rules"] if kind == "crs" else [],
        }
        if kind == "origin":
            service = site["origin"]["service"]
            found["origin"] = {"service": service, "body": "body" in found}

    def lines(self):
        for key, sources in self.records.items():
            for source, fields in sources.items():
                if source == "gateway":
                    # The gateway log starts with the site, as in production.
                    yield json.dumps({"site": fields["site"], "id": key, **fields})
                else:
                    yield PREFIX + json.dumps({"id": key, "source": source, **fields})

    def of(self, case):
        """The first record set of a case."""
        return next(
            sources
            for sources in self.records.values()
            if sources.get("case", {}).get("case") == case
        )

    def report(self, **changes):
        options = {
            "config": {"generation": self.manifest["generation"], "findings": []},
            "images": IMAGES,
            "cases": self.cases,
            "observed": self.observed,
        }
        return report(self.lines(), self.manifest, **{**options, **changes})


class Report(unittest.TestCase):
    def setUp(self):
        manifest = inventory("fixtures/acceptance.json")
        self.run_ = Evidence(manifest, load_cases(DEMO / "fixtures/cases.toml"))

    def fails(self, *expected, **changes):
        result = self.run_.report(**changes)
        self.assertFalse(result["passed"])
        for text in expected:
            self.assertIn(text, result["failures"])
        return result

    def test_complete_run_passes(self):
        result = self.run_.report()
        self.assertEqual(result["failures"], [])
        self.assertTrue(result["passed"])
        self.assertEqual(result["generation"], self.run_.manifest["generation"])
        self.assertEqual(result["images"]["agent"]["digest"], "sha256:" + "0" * 64)
        # The run uses IPv4, so the report must not claim anything about IPv6.
        idle = [line["match"] for line in result["matrix"] if not line["requests"]]
        self.assertEqual(idle, ["[::]:8443", "[::]:8080"])

    def test_empty_input_fails(self):
        self.run_.records = {}
        self.fails("no requests", "no delivery on route shop/login")
        self.fails("no requests", cases=None)

    def test_refused_requests_do_not_cover_a_route(self):
        manifest = self.run_.manifest
        cases = {k: c for k, c in self.run_.cases.items() if c["by"] == ["crs"]}
        self.run_ = Evidence(manifest, cases)
        result = self.fails("no delivery on route shop/pages", cases=None)
        self.assertEqual(result["issues"], {})
        self.assertEqual(len(result["unseen_routes"]), 5)

    def test_each_evidence_gap_has_a_label(self):
        def change(case, source, **fields):
            return lambda run: run.of(case)[source].update(fields)

        def drop(case, *sources):
            return lambda run: [run.of(case).pop(source) for source in sources]

        for label, edit in {
            "missing_header_marker": drop("json", "headers"),
            "missing_body_marker": drop("json", "body"),
            "missing_origin": drop("json", "origin"),
            "missing_edge": drop("json", "edge"),
            "missing_gateway": drop("json", "gateway"),
            "missing_gateway_and_edge": drop("bot-shop", "gateway", "edge"),
            "origin_without_gateway": drop("json", "gateway", "edge"),
            "unconfirmed_forward": change("json", "edge", check="403"),
            "unexpected_origin": change("json", "origin", service="forum"),
            "gateway_disagreement": change("json", "gateway", status=500),
            "unknown_binding": change("json", "edge", host="other.test"),
        }.items():
            with self.subTest(label=label):
                self.setUp()
                edit(self.run_)
                result = self.fails("1 x " + label)
                self.assertEqual(result["issues"][label], 1)

    def test_unknown_body_or_comparison_fails(self):
        """An older origin image does not say if it received a body."""
        del self.run_.of("page-shop")["origin"]["body"]
        self.fails("1 x missing_body_marker")
        config = {"generation": self.run_.manifest["generation"]}
        with self.assertRaises(KeyError):
            self.run_.report(config=config)

    def test_default_listener_never_forwards(self):
        self.run_.of("unknown-host")["edge"]["check"] = "204"
        self.fails("1 x unknown_binding")

    def test_origin_receipt_without_an_id_is_counted(self):
        stray = PREFIX + json.dumps(
            {"id": "invalid", "source": "origin", "service": "catalog"}
        )
        result = report([*self.run_.lines(), stray], self.run_.manifest)
        self.assertIn("1 x origin_without_gateway", result["failures"])
        self.assertIsNone(result["records"][-1]["id"])

    def test_duplicate_and_malformed_records(self):
        lines = list(self.run_.lines())
        result = report([*lines, lines[-1]], self.run_.manifest)
        self.assertIn("1 x duplicate_record", result["failures"])
        for bad in (
            PREFIX + "{",
            PREFIX + '{"id":"x","source":"edge"}',
            PREFIX + json.dumps({"id": "0" * 32, "source": "other"}),
        ):
            with self.assertRaises(ValueError):
                report([bad], self.run_.manifest)

    def test_run_must_be_identified(self):
        self.fails("unknown generation", config=None)
        self.fails("unknown images", images=None)
        config = {"generation": "f" * 64, "findings": []}
        result = self.fails("the gateway runs another generation", config=config)
        self.assertEqual(result["generation"], "f" * 64)
        finding = {"site": "shop", "match": "/", "problem": "missing_control:crs"}
        config = {"generation": self.run_.manifest["generation"], "findings": [finding]}
        self.fails("nginx: shop / missing_control:crs", config=config)

    def test_lost_request_fails(self):
        key = next(k for k, s in self.run_.records.items() if s is self.run_.of("json"))
        del self.run_.records[key]
        self.fails("case json: 0 records", "case json: 0 deliveries instead of 1")

    def test_extra_delivery_fails(self):
        case = self.run_.cases["json"]
        self.run_.add("f" * 32, case, "origin", 200)
        self.fails("case json: 2 records", "case json: 2 deliveries instead of 1")

    def test_delivery_of_a_refused_request_fails(self):
        self.run_.of("bot-shop")["origin"] = {"service": "catalog"}
        self.fails(
            "case bot-shop: 1 deliveries of a refused request",
            "1 x unconfirmed_forward",
        )

    def test_wrong_component_fails(self):
        self.run_.of("injection-json")["edge"].update(check="403", rules=[])
        self.fails(
            "case injection-json: answered by agent",
            "case injection-json: CRS rules none",
        )

    def test_wrong_route_fails(self):
        self.run_.of("login-prefix")["edge"]["route"] = "pages"
        self.fails("case login-prefix: wrong route")
        self.run_.of("page-shop")["edge"]["host"] = "community.test"
        self.fails("case page-shop: wrong site")

    def test_uninspected_body_of_a_refused_request_fails(self):
        del self.run_.of("bot-json")["body"]
        self.fails("case bot-json: body inspection differs")

    def test_undeclared_requests_fail(self):
        del self.run_.of("page-shop")["case"]
        self.fails("case page-shop: 0 records", "1 undeclared requests")
        self.setUp()
        self.run_.records["e" * 32] = {"headers": {}, "verification": {}}
        self.fails("4 verification records answered by verification")

    def test_client_result_must_match(self):
        self.run_.observed["page-shop"] = {"500": 1}
        self.fails(
            "case page-shop: client saw 500",
            "case page-shop: client and gateway statuses differ",
        )
        del self.run_.observed["health-ready"]
        self.fails("case health-ready: client results missing")

    def test_unseen_class_fails(self):
        cases = {k: c for k, c in self.run_.cases.items() if k != "local-404"}
        self.run_ = Evidence(self.run_.manifest, cases)
        result = self.fails("unseen class: docs /")
        self.assertEqual(len(result["failures"]), 1)

    def test_verification_records_only_what_crs_refused(self):
        def attack():
            self.setUp()
            groups = self.run_.records.values()
            return next(g for g in groups if "verification" in g and "edge" in g)

        for source, label in (
            ("gateway", "missing_gateway"),
            ("edge", "unexpected_verification_records"),
            ("headers", "unexpected_verification_records"),
        ):
            del attack()[source]
            self.fails("1 x " + label)
        attack()["edge"]["rules"] = [942100]
        self.fails("verification record with other CRS rules")
        # The agent refused this ticket, so it must leave no record.
        attack()["edge"].update(check="403", rules=[])
        self.fails("1 x unexpected_verification_records")

    def test_known_false_block_must_stay_the_same(self):
        result = self.run_.report()
        known = result["known_false_blocks"]
        self.assertEqual(len(known), 3)
        self.assertTrue(all(k["rules"] == [942100] and k["unchanged"] for k in known))
        self.run_.of("arabic-short-json")["edge"]["rules"] = [942100, 941100]
        result = self.fails("case arabic-short-json: CRS rules 941100+942100")
        self.assertFalse(result["known_false_blocks"][0]["unchanged"])
        self.setUp()
        case = {**self.run_.cases["arabic-short-json"], "rules": []}
        key = next(
            k
            for k, s in self.run_.records.items()
            if s is self.run_.of("arabic-short-json")
        )
        self.run_.add(key, case, "origin", 200)
        self.run_.observed["arabic-short-json"] = {"200": 1}
        self.fails(
            "known false block arabic-short-json changed. Review its declaration",
            "case arabic-short-json: answered by origin",
            "case arabic-short-json: client saw 200",
        )

    def test_invalid_declarations_are_refused(self):
        good = '[[case]]\nid = "a"\nclass = "page"\n'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cases.toml"
            path.write_text(good)
            self.assertEqual(load_cases(path)["a"]["by"], ["origin"])
            for bad in (
                good + "expected = 200\n",
                good + good,
                good + 'by = "nobody"\n',
                good + "count = 0\n",
                good + 'text = "x"\n',
                good + 'by = "crs"\nfalse_block = true\n',
                good.replace('"a"', '"A b"'),
            ):
                path.write_text(bad)
                with self.assertRaises(ValueError):
                    load_cases(path)

    def test_image_digests_are_required(self):
        line = "gateway example:1 sha256:" + "a" * 64
        self.assertEqual(read_images(line)["gateway"]["image"], "example:1")
        for bad in ("gateway example:1 latest", "gateway sha256:" + "a" * 64):
            with self.assertRaises(ValueError):
                read_images(bad)

    def test_command_exit_status(self):
        with tempfile.TemporaryDirectory() as folder:
            files = {
                "--config": {
                    "generation": self.run_.manifest["generation"],
                    "findings": [],
                },
                "--observed": self.run_.observed,
            }
            command = [sys.executable, DEMO / "ingress_report.py", "--images"]
            images = Path(folder) / "images"
            images.write_text(
                "".join(f"{k} {v['image']} {v['digest']}\n" for k, v in IMAGES.items())
            )
            command += [images, "--cases", DEMO / "fixtures/cases.toml"]
            command += ["--inventory", DEMO / "fixtures/acceptance.json"]
            for option, value in files.items():
                path = Path(folder) / option
                path.write_text(json.dumps(value))
                command += [option, path]

            def run(lines, *args):
                text = "\n".join(lines)
                return subprocess.run(
                    args or command,
                    check=False,
                    input=text,
                    capture_output=True,
                    text=True,
                )

            passed = run(self.run_.lines())
            self.assertEqual((passed.returncode, passed.stderr), (0, ""))
            self.assertTrue(json.loads(passed.stdout)["passed"])
            failed = run([])
            self.assertEqual(failed.returncode, 1)
            self.assertIn("FAIL no requests", failed.stderr)
            self.assertEqual(run([PREFIX + "{"]).returncode, 1)
            files = dump(self.run_.manifest)
            rendered = files["/rendered/sites.conf"].encode()
            digest = hashlib.sha256(rendered).hexdigest()
            manifest = dict(self.run_.manifest, sites_conf_sha256=digest)
            path = Path(folder) / "routes.json"
            path.write_text(json.dumps(manifest))
            config = [sys.executable, DEMO / "ingress_config.py", path]
            self.assertEqual(run([join(files)], *config).returncode, 0)
            del files["/etc/nginx/conf.d/modsecurity.conf"]
            self.assertEqual(run([join(files)], *config).returncode, 1)
            self.assertEqual(run([""], *config).returncode, 1)


if __name__ == "__main__":
    unittest.main()
