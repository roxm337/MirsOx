"""Compare an ingress inventory with `nginx -T` output from the running gateway."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path
from typing import NamedTuple

MARKER = re.compile(r"^# configuration file (/.+):$", re.MULTILINE)
ESCAPES = {"t": "\t", "r": "\r", "n": "\n"}
AGENT = "http://unix:/run/waf/agent.sock:"
SETUP = ["/etc/modsecurity.d/setup.conf"]
SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
CLIENT = "$server_name:$client_network"
# The only rules that a signed policy can add. They stop one CRS detection rule from checking
# named fields below one path, until a date.
EXCEPTION = re.compile(
    r"""\s*SecRule REQUEST_FILENAME "@rx \\A((?:[A-Za-z0-9/_~-]|\[\.\])*)\(\?:/\|\\z\)" """
    r""""id:10[23][0-9]{2},phase:1,pass,nolog,t:none,chain"\s*"""
    r"""SecRule TIME_EPOCH "@lt ([0-9]{1,12})" "t:none,((?:ctl:ruleRemoveTargetById="""
    r"""9(?:1[1-9]|[23][0-9]|4[0-4])[0-9]{3};ARGS:[A-Za-z0-9_.\[\]-]+,?)+)"\s*"""
)
# What a site gets if its inventory entry has no client_limits.
LIMITS = {"requests_per_second": 40, "burst": 80, "connections": 80}
RULES = ("modsecurity_rules", "modsecurity_rules_file", "modsecurity_rules_remote")
# These can answer a request without the approved origin.
LOCAL = "rewrite|try_files|root|alias|index|perl|js_content"
# Any of these inside a nested block could skip a control or reach another server.
SENSITIVE = re.compile(
    "(modsecurity.*|auth_request|limit_(req|conn).*|satisfy|allow|deny|internal"
    f"|error_page|.*_pass|location|{LOCAL})"
)


class Directive(NamedTuple):
    name: str
    args: list
    block: list | None


def tokens(text):
    """Split the text the way nginx does. Quoted words never act as punctuation."""
    i, end = 0, len(text)
    while i < end:
        char = text[i]
        if char.isspace():
            i += 1
        elif char == "#":
            i = text.find("\n", i) if "\n" in text[i:] else end
        elif char in ";{}":
            yield char, True
            i += 1
        else:
            quote = char if char in "\"'" else ""
            i += len(quote)
            word = []
            while i < end:
                char = text[i]
                if char == "\\" and i + 1 < end:
                    after = text[i + 1]
                    keep = "" if after in "\"'\\" or after in ESCAPES else "\\"
                    word.append(keep + ESCAPES.get(after, after))
                    i += 2
                    continue
                if char == quote if quote else char.isspace() or char == ";":
                    break
                if not quote and char == "{" and word[-1:] != ["$"]:
                    break
                word.append(char)
                i += 1
            else:
                raise ValueError("unfinished word")
            i += len(quote)
            yield "".join(word), False


def parse(stream, nested=False):
    found, words = [], []
    for word, mark in stream:
        if not mark:
            words.append(word)
        elif word == "}":
            if words or not nested:
                raise ValueError("unexpected closing brace")
            return found
        elif not words:
            raise ValueError("missing directive name")
        else:
            block = parse(stream, True) if word == "{" else None
            found.append(Directive(words[0], words[1:], block))
            words = []
    if words or nested:
        raise ValueError("unfinished block")
    return found


def split(dump):
    """Return each dumped file exactly as nginx read it."""
    parts = MARKER.split(dump)
    files = {}
    for name, text in zip(parts[1::2], parts[2::2]):
        if name in files or not text.startswith("\n") or not text.endswith("\n"):
            raise ValueError("incomplete dump")
        files[name] = text[1:-1]
    if not files:
        raise ValueError("no configuration files")
    return files


def expand(files, directives):
    result = []
    for item in directives:
        if item.name != "include":
            block = None if item.block is None else expand(files, item.block)
            result.append(item._replace(block=block))
            continue
        pattern = str(Path("/etc/nginx") / item.args[0])
        names = sorted(
            name
            for name in files
            if fnmatchcase(name, pattern) and name.count("/") == pattern.count("/")
        )
        if not names and not re.search(r"[*?\[]", pattern):
            raise ValueError("missing include")
        for name in names:
            result.extend(expand(files, parse(tokens(files[name]))))
    return result


def every(block, name):
    return [item for item in block if item.name == name]


def last(name, *levels):
    """Arguments of the innermost setting, as nginx inherits them."""
    for level in levels:
        if found := every(level, name):
            return found[-1].args
    return None


def returns(block, *condition):
    """The status an `if` with exactly this condition returns."""
    for item in every(block, "if"):
        if " ".join(item.args) == "(" + " ".join(condition) + ")":
            return last("return", item.block)
    return None


def nested(block):
    for item in block:
        if item.block is not None:
            yield from item.block
            yield from nested(item.block)


def server_line(origin):
    """The upstream server that nginx must use for an origin."""
    name, port = origin["service"], origin["port"]
    if ":" in name:
        return [f"[{name}]:{port}"]
    follow = ["resolve", "max_fails=0"] if origin["resolve"] else []
    return [f"{name}:{port}", *follow]


def controls(place, server, http, zone="visitor"):
    levels = (place, server, http)
    found = set()
    for check, name, first in (
        ("burst", "limit_req", "zone=" + zone),
        ("connections", "limit_conn", "connections"),
    ):
        dry = last(name + "_dry_run", *levels) == ["on"]
        if (last(name, *levels) or [""])[0] == first and not dry:
            found.add(check)
    loaded = last("modsecurity_rules_file", *levels) == SETUP
    if last("modsecurity", *levels) == ["on"] and loaded:
        found.add("crs")
    if last("auth_request", *levels) == ["/_waf_check"]:
        found.add("agent")
    if returns(place, "$request_method", "!=", "POST") == ["405"]:
        found.add("post")
    if last("client_max_body_size", place) == ["1k"]:
        found.add("1k_limit")
    return found


class Comparison:
    def __init__(self, files, manifest):
        self.manifest = manifest
        self.findings = []
        self.exceptions = []
        config = expand(files, parse(tokens(files["/etc/nginx/nginx.conf"])))
        blocks = [item.block for item in every(config, "http")]
        if len(blocks) != 1 or every(config, "stream") or every(config, "mail"):
            raise ValueError("expected one http block")
        self.http = blocks[0]
        self.upstreams = {
            item.args[0]: [s.args for s in every(item.block, "server")]
            for item in every(self.http, "upstream")
        }
        self.locations = 0
        rendered = hashlib.sha256(files["/rendered/sites.conf"].encode()).hexdigest()
        same = rendered == manifest["sites_conf_sha256"]
        self.check("gateway", "sites.conf", "digest", same)

    def check(self, site, match, problem, passed):
        if not passed:
            self.findings.append({"site": site, "match": match, "problem": problem})

    def run(self):
        zones = [i.args for i in every(self.http, "limit_conn_zone")]
        shared = zones == [[CLIENT, "zone=connections:10m"]]
        self.check("gateway", "http", "limit_conn_zone", shared)
        # Sites with their own rate have their own zone.
        rates = {"visitor": LIMITS["requests_per_second"]}
        for site in self.manifest["sites"]:
            limits = self.limits(site)
            rates[limits["zone"]] = limits["requests_per_second"]
        zones = [i.args for i in every(self.http, "limit_req_zone")]
        expected = [[CLIENT, f"zone={z}:10m", f"rate={r}r/s"] for z, r in rates.items()]
        shared = sorted(zones) == sorted(expected)
        self.check("gateway", "http", "limit_req_zone", shared)
        agent = self.upstreams.get("waf_checks") == [["unix:/run/waf/agent.sock"]]
        self.check("gateway", "http", "agent_upstream", agent)
        self.rules("gateway", "http", self.http)
        remaining = list(every(self.http, "server"))
        used = {p.args[0] for s in remaining for p in every(s.block, "listen")}
        listeners = self.manifest["listeners"]
        # A host without IPv6 has no such listener. Once one server has it, all must.
        extra = {e["bind"] for e in listeners if "requires" in e} & used
        self.public = {
            port: [port, *(bind for bind in extra if bind == "[::]:" + port)]
            for port in ("8443", "8080")
        }
        for listener in sorted({e["bind"] for e in listeners if "requires" not in e}):
            default = listener in self.public
            found = [
                s
                for s in remaining
                if any(
                    p.args[0] == listener and ("default_server" in p.args) == default
                    for p in every(s.block, "listen")
                )
            ]
            self.check("gateway", listener, "missing_listener", len(found) == 1)
            for server in found:
                remaining.remove(server)
                self.listener(listener, server.block)
        for site in self.manifest["sites"]:
            name = site["host"]
            found = [s for s in remaining if last("server_name", s.block) == [name]]
            for port, compare_with in (("8443", self.site), ("8080", self.plain)):
                same = [
                    server
                    for server in found
                    if any(i.args[0] == port for i in every(server.block, "listen"))
                ]
                label = "server" if port == "8443" else "port 80"
                self.check(site["site"], label, "missing_server", len(same) == 1)
                for server in same:
                    remaining.remove(server)
                    compare_with(site, server.block)
        for _ in remaining:
            self.check("gateway", "server", "undeclared_server", False)
        return self.findings

    def places(self, site, server, declared):
        """Pair every declared location with the effective one."""
        found = {" ".join(i.args): i.block for i in every(server, "location")}
        self.locations += len(found)
        for match in sorted(found.keys() - declared.keys()):
            self.check(site, match, "undeclared_location", False)
        for match, entry in declared.items():
            self.check(site, match, "missing_location", match in found)
            if match in found:
                yield match, entry, found[match]

    @staticmethod
    def match(entry):
        """A pattern as nginx reads it. The inventory keeps the quotes."""
        return " ".join(word for word, _ in tokens(entry["match"] + " "))

    def rules(self, site, match, block, declared=()):
        """Any rule that is not declared could weaken inspection."""
        setup = ("modsecurity_rules_file", SETUP)
        found = [i[:2] for i in block if i.name in RULES and i[:2] != setup]
        expected = [("modsecurity_rules", [rule]) for rule in declared]
        self.check(site, match, "undeclared_rules", found == expected)

    def signed(self, site, server):
        """Set aside the exceptions of the signed policy, and list them for the reader."""
        rest = []
        for item in server:
            match = None
            if item.name == "modsecurity_rules" and len(item.args) == 1:
                match = EXCEPTION.fullmatch(item.args[0])
            if not match:
                rest.append(item)
                continue
            path, until, removals = match.groups()
            for rule, field in re.findall(r"=([0-9]+);ARGS:([^,]+)", removals):
                self.exceptions.append(
                    {
                        "site": site,
                        "rule": int(rule),
                        "path": path.replace("[.]", ".") or "/",
                        "argument": field,
                        "until": int(until),
                    }
                )
        return rest

    def listener(self, bind, server):
        declared = {
            e["match"]: e
            for e in self.manifest["listeners"]
            if e["bind"] == bind and "match" in e
        }
        options = {"8443": ["ssl", "default_server"], "8080": ["default_server"]}
        expected = [[b, *options.get(bind, [])] for b in self.public.get(bind, [bind])]
        listens = [item.args for item in every(server, "listen")]
        self.check("gateway", bind, "extra_listener", listens == expected)
        if bind == "8080":
            answers = self.local(server, "return|error_page|if")
            self.check("gateway", bind, "server_answer", not answers)
        elif not declared:
            self.protocols("gateway", bind, server)
            rejects = last("ssl_reject_handshake", server) == ["on"]
            self.check("gateway", bind, "handshake_accepted", rejects)
            answer = last("return", server) == ["421"] and not every(server, "if")
            self.check("gateway", bind, "default_answer", answer)
        for match, entry, place in self.places("gateway", server, declared):
            if entry["class"] == "certificate_challenge":
                self.challenge("gateway", bind + " " + match, place)
            elif entry["action"] == "request_counter":
                counts = every(place, "stub_status") and not self.passes(place)
                served = bool(counts) and not self.local(place)
                self.check("gateway", match, "health_target", served)
            elif entry["class"] == "health":
                target = last("proxy_pass", place) == [AGENT + "/ready"]
                self.check("gateway", match, "health_target", target)
                self.generation("gateway", match, place)
            else:
                self.answer("gateway", match, entry, place)
        self.check("gateway", bind, "forwarding_listener", not self.passes(server))

    def protocols(self, site, match, server):
        enabled = last("http2", server, self.http) == ["on"]
        declared = "h2" in self.manifest["protocols"]
        self.check(site, match, "protocols", enabled == declared)

    @staticmethod
    def limits(site):
        limits = LIMITS | site.get("client_limits", {})
        own = limits["requests_per_second"] != LIMITS["requests_per_second"]
        return {**limits, "zone": "visitor" + ("_" + site["site"] if own else "")}

    def answer(self, site, match, entry, place):
        status = last("return", place) == [entry["action"]]
        self.check(site, match, "local_answer", status and not self.passes(place))

    @staticmethod
    def passes(block):
        return any(item.name.endswith("_pass") for item in block)

    @staticmethod
    def local(block, more="return"):
        return any(re.fullmatch(f"{LOCAL}|{more}", item.name) for item in block)

    def handler(self, site, match, place):
        """An error handler may only refuse, whatever condition applies."""
        codes = [i.args[0] for i in (*place, *nested(place)) if i.name == "return"]
        refuses = all(re.fullmatch("[45][0-9]{2}", code) for code in codes)
        refuses = refuses and bool(every(place, "return"))
        self.check(site, match, "accepting_handler", refuses)
        self.check(site, match, "forwarding_handler", not self.passes(place))

    def generation(self, site, match, place):
        sent = [
            item.args[1:]
            for item in every(place, "proxy_set_header")
            if item.args[0] == "X-Generation"
        ]
        self.check(site, match, "generation", sent == [[self.manifest["generation"]]])

    def site(self, site, server):
        name = site["site"]
        listens = [item.args for item in every(server, "listen")]
        expected = [[bind, "ssl"] for bind in self.public["8443"]]
        self.check(name, "server", "listener", listens == expected)
        self.protocols(name, "server", server)
        self.check(name, "server", "server_target", not self.passes(server))
        answers = self.local(server, "return|error_page")
        self.check(name, "server", "server_answer", not answers)
        self.rules(name, "server", self.signed(name, server))
        self.guard(site, server)
        shared = {self.match(e): e for e in self.manifest["per_site"]}
        routes = {self.match(e): e for e in site["locations"]}
        self.check(name, "server", "overlapping_match", not shared.keys() & routes)
        for match, entry, place in self.places(name, server, shared | routes):
            # The inspection limits must equal the size that the gateway accepts.
            size = entry.get("body_limit")
            limits = ("SecRequestBodyLimit", "SecRequestBodyNoFilesLimit")
            lines = [f"{limit} {size}" for limit in limits if size]
            self.rules(name, match, place, lines)
            strict = entry["action"] in ("forward", "policy_decision")
            inner = [i for i in nested(place) if strict or SENSITIVE.fullmatch(i.name)]
            self.check(name, match, "nested_control", not inner)
            satisfy = last("satisfy", place, server, self.http)
            self.check(name, match, "satisfy_any", satisfy in (None, ["all"]))
            if entry["action"] == "forward":
                self.forward(site, match, entry, place, server)
            elif entry["class"] == "internal":
                self.check(name, match, "public_check", bool(every(place, "internal")))
                target = last("proxy_pass", place)
                expected = ["http://waf_checks/internal/v1/check"]
                self.check(name, match, "check_target", target == expected)
                sent = {i.args[0]: i.args[1] for i in every(place, "proxy_set_header")}
                about = {
                    "X-Site": name,
                    "X-Route": "$route_id",
                    "X-Client": "$remote_addr",
                }
                cached = last("proxy_cache", place, server, self.http) or ["off"]
                fresh = about.items() <= sent.items() and cached == ["off"]
                # Without these, the agent and nginx could choose different routes.
                paths = json.loads(sent.get("X-Waf-Paths", "null"))
                fresh = fresh and paths == site.get("paths")
                self.check(name, match, "check_request", fresh)
                self.generation(name, match, place)
            elif entry["class"] == "verification":
                target = last("proxy_pass", place) == [AGENT + "/internal/v1/verify"]
                self.check(name, match, "verification_target", target)
                pages = [" ".join(i.args) for i in every(place, "error_page")]
                refused = pages == ["403 = @unverified"]
                self.check(name, match, "error_handler", refused)
                self.generation(name, match, place)
                self.declared(name, match, entry, controls(place, server, self.http))
            elif entry["class"] == "error":
                self.handler(name, match, place)
            else:
                self.answer(name, match, entry, place)

    def plain(self, site, server):
        """Port 80 may only redirect to HTTPS or serve certificate challenges."""
        name, label = site["site"], "port 80"
        listens = [item.args for item in every(server, "listen")]
        self.check(
            name, label, "listener", listens == [[b] for b in self.public["8080"]]
        )
        inner = [item.name for item in nested(server)]
        quiet = not self.passes(server) and not self.passes(nested(server))
        self.check(name, label, "forwarding_listener", quiet)
        answers = self.local(server, "return|error_page|if")
        self.check(name, label, "server_answer", not answers and "if" not in inner)
        for match, entry, place in self.places(
            name, server, {e["match"]: e for e in self.manifest["http"]}
        ):
            if entry["class"] == "redirect":
                target = ["308", f"https://{site['host']}$request_uri"]
                same = [i.args for i in place] == [target] and place[0].name == "return"
                self.check(name, label + " " + match, "redirect", same)
            else:
                self.challenge(name, label + " " + match, place)

    def challenge(self, site, match, place):
        """Files of a certificate tool, from one folder and without following links."""
        same = {item.name: item.args for item in place} == {
            "root": ["/acme"],
            "disable_symlinks": ["on"],
            "default_type": ["text/plain"],
        }
        self.check(site, match, "challenge_files", same)

    def guard(self, site, server):
        name, host = site["site"], site["host"]
        found = set()
        if returns(server, "$ssl_server_name", "!=", host) == ["421"]:
            found.add("sni")
        pattern = f"^{host.replace('.', '[.]')}(:[0-9]+)?$"
        if returns(server, "$host", "!=", host) == ["421"] and (
            returns(server, "$http_host", "!~*", pattern) == ["421"]
        ):
            found.add("host")
        if returns(server, "$ambiguous") == ["400"]:
            found.add("path")
        self.declared(name, "server", site, found)
        refused = returns(server, "$path_parameters") == ["400"]
        self.check(
            name, "server", "path_parameters", refused != site["path_parameters"]
        )
        trusted = [
            last("real_ip_header", server, self.http) is not None,
            last("set_real_ip_from", server, self.http) is not None,
            any(
                item.args[0].startswith("($waf_unresolved_")
                and last("return", item.block) == ["400"]
                for item in every(server, "if")
            ),
        ]
        proxied = site["client_identity"] == "trusted_proxy"
        self.check(name, "server", "client_identity", trusted == [proxied] * 3)
        # One for the TLS name, two for the Host header and one for the path.
        conditions = 4 + (not site["path_parameters"]) + proxied
        declared = len(every(server, "if")) <= conditions
        self.check(name, "server", "undeclared_condition", declared)

    def declared(self, site, match, entry, found):
        names = set(entry["checks"])
        for check in sorted(names - found):
            self.check(site, match, "missing_control:" + check, False)
        for check in sorted(found - names):
            self.check(site, match, "undeclared_control:" + check, False)

    def forward(self, site, match, entry, place, server):
        name, origin = site["site"], site["origin"]
        limits = self.limits(site)
        found = controls(place, server, self.http, limits["zone"])
        self.declared(name, match, entry, found)
        # An absent control already has its own label.
        burst = [f"zone={limits['zone']}", f"burst={limits['burst']}", "nodelay"]
        if "burst" in found:
            same = last("limit_req", place, server, self.http) == burst
            self.check(name, match, "limit:burst", same)
        if "connections" in found:
            held = ["connections", str(limits["connections"])]
            same = last("limit_conn", place, server, self.http) == held
            self.check(name, match, "limit:connections", same)
        body = last("client_max_body_size", place) == [str(entry["body_limit"])]
        self.check(name, match, "limit:body", body)
        scheme = "https" if origin["tls"] else "http"
        upstream = "waf_origin_" + name
        target = [i.args for i in place if i.name.endswith("_pass")]
        self.check(name, match, "target", target == [[f"{scheme}://{upstream}"]])
        servers = [server_line(origin)]
        self.check(name, match, "origin", self.upstreams.get(upstream) == servers)
        if origin["tls"]:
            verified = last("proxy_ssl_verify", place, server, self.http) == ["on"]
            named = last("proxy_ssl_name", place) == [origin["tls_name"]]
            system = origin["ca"] == "system"
            bundle = SYSTEM_CA if system else "/certs/" + origin["ca"]
            signed = last("proxy_ssl_trusted_certificate", place) == [bundle]
            trusted = verified and named and signed
            self.check(name, match, "origin_certificate", trusted)
        values = {i.args[0]: i.args[1] for i in every(place, "set")}
        self.check(name, match, "route", values.get("$route_id") == entry["route"])
        upgrade = "$ws" if entry["websocket_handshake"] else ""
        self.check(name, match, "websocket", values.get("$upgrade_to") == upgrade)
        self.check(name, match, "local_content", not self.local(place))
        pages = [" ".join(i.args) for i in every(place, "error_page")]
        handled = sorted(pages) == ["403 = @refused", "500 = @unavailable"]
        self.check(name, match, "error_handler", handled)


def compare(dump, manifest):
    comparison = Comparison(split(dump), manifest)
    findings = comparison.run()
    sent = {
        item.args[1]
        for item in nested(comparison.http)
        if item.name == "proxy_set_header" and item.args[0] == "X-Generation"
    } - {""}
    return {
        # What this gateway sends, even if it is not the reviewed generation.
        "generation": sent.pop() if len(sent) == 1 else None,
        "sha256": hashlib.sha256(dump.encode()).hexdigest(),
        "locations": comparison.locations,
        "exceptions": comparison.exceptions,
        "findings": findings,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: nginx -T | python3 demo/ingress_config.py <inventory.json>")
    try:
        result = compare(sys.stdin.read(), json.loads(Path(sys.argv[1]).read_text()))
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        sys.exit("Could not read the inventory or the nginx configuration.")
    print(json.dumps(result, indent=2))
    sys.exit(1 if result["findings"] else 0)
