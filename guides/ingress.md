# Ingress contract

Use this inventory to review where a request can go. It describes intended routing and checks. It cannot establish which processing phases ran for a particular request. A local rejection can end processing early.

## Assets and trust boundaries

```mermaid
flowchart LR
    visitor[Untrusted visitor] -->|TLS| gateway[Gateway]
    proxy[Explicitly trusted proxy] -->|TLS and client identity| gateway
    gateway -->|Unix socket, request metadata| agent[Policy agent]
    gateway -->|Allowed application traffic| origin[Private site origin]
    operator[Deployment operator] -->|Site bindings| bootstrap[Bootstrap]
    bootstrap -->|Rendered routes| gateway
    control[Console] -->|Signed policies| agent
    gateway -->|Redacted events| collector[Collector]
```

The operator owns the hostname, TLS keys, trusted client identity sources, route IDs and approved origins. Restrict origin access to the gateway. The console controls policies within those bindings. Keep credentials, policy signing keys, rendered configuration and visitor data inside the deployment boundary. Event collection is separate from the forwarding decision.

## Decision table

The gateway checks site identity and path constraints before forwarding. The longest matching application path wins. The checks below describe responsibilities, without prescribing nginx phase order.

| Class | Responsible component and intended behavior | Application origin |
| --- | --- | --- |
| Default listener | Gateway rejects unknown TLS names, on IPv4 and, if the host supports it, IPv6. A known TLS name with an unknown Host header gets 421. | Never |
| Port 80 | Gateway serves the challenge files of a certificate tool and redirects configured names to HTTPS. Other names get 421. | Never |
| Site guard | Gateway rejects mismatched identities or invalid paths with 421 or 400 | Never on rejection |
| Exact, prefix and pattern | Gateway applies connection and burst limits, CRS and an agent decision to the segment and its descendants | Selected site only on allow |
| Fallback | Explicit root route uses the same application controls | Selected site only on allow |
| WebSocket option | Gateway enables upgrade on a configured application route. Checks cover the HTTP handshake. Frame contents are out of scope. | Upgraded connection on acceptance |
| Local reject | Gateway returns 404 for an unmatched path without a root route | Never |
| Internal check | Gateway issues an internal subrequest to the policy agent with selected metadata and no request body | Never |
| Verification | Gateway restricts the browser endpoint to POST with a burst limit, 1 KiB limit and CRS. Agent refuses banned clients and validates the ticket. | Never |
| Error handlers | Gateway handles refusal, challenge, quota or unavailability locally | Never from the handler |
| Private health | Loopback readiness checks the agent generation. A loopback status page returns nginx's request counter. Other paths return 404. | Never |

## Protocol support

| Traffic | Behavior in this build |
| --- | --- |
| HTTP/1.1 and HTTP/2 over TLS 1.2 and 1.3 | Supported with the same checks, on IPv4 and, if the host supports it, IPv6 |
| HTTP on port 80 | Redirected to HTTPS with 308 |
| HTTP/3 | Not offered |
| WebSocket | Uses HTTP/1.1. The handshake is checked. Frames are not inspected. |
| Request bodies up to the [`body_limit`](sites.md#body-limits) of the route, 1 MiB by default | Fields are inspected. The contents of uploaded files are not. Larger bodies get 413. |
| Forms or JSON with 1,000 or more values, or JSON nested deeper than 32 levels | Refused with 400 |
| Compressed request bodies (`Content-Encoding`) | Refused with 403, or 400 if CRS cannot parse the content |
| gRPC, other content types outside the CRS list, and bodies without a content type | Refused with 403 |

**Known false block:** CRS rule 942100 reads some short, ordinary Arabic text as SQL injection. For example, the comment "مرحبا هذا المنتج رائع" gets 403 in a JSON field, a form field or a query. [Add an exception](policies.md#correct-a-false-block) for the fields of your site that need it.

A site with [path settings](sites.md#origins-that-serve-one-page-under-several-paths) lists extra locations. `alias` marks the paths of an alias. A pattern location ignores letter case.

## Review before deployment

Run from the repository root with Rust installed. Replace the demo path with the candidate configuration. Keep the output private because it includes hostnames, paths and origin bindings. Use the separate [certificate preflight](sites.md#site-configuration) as well.

```sh
umask 077
mkdir -p .runtime
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- inventory demo/sites.toml > .runtime/candidate.json
```

Schema 1 lists global listeners, shared per-site handlers and each site's locations. The owner names the responsible runtime component. The generation hashes the complete TOML file, including whitespace. The second digest covers the exact rendered sites.conf bytes. Neither digest authenticates a deployment or covers external nginx includes, the IPv6 listener files, certificates, live policy revisions or the CRS engine.

After startup, use Bash and jq to compare the candidate with the gateway's mounted files. Stop rollout on a mismatch and check the build and configuration generation before resuming.

```bash
(
  set -euo pipefail
  umask 077
  docker compose exec -T gateway cat /rendered/routes.json | jq -S . > .runtime/mounted.json
  jq -S . .runtime/candidate.json > .runtime/expected.json
  diff -q .runtime/expected.json .runtime/mounted.json
  expected=$(jq -er .sites_conf_sha256 .runtime/candidate.json)
  actual=$(docker compose exec -T gateway sha256sum /rendered/sites.conf)
  test "${actual%% *}" = "$expected"
)
```

Then compare the candidate with the configuration that nginx reads, including the files in `gateway/`.

```bash
docker compose exec -T gateway nginx -T 2>/dev/null | python3 demo/ingress_config.py .runtime/candidate.json
```

The command checks every listener, server name and location. It also checks that each application location really uses inspection, the agent decision, both limits and the approved origin, and that nothing else can answer a request or change the rules. It prints only the generation, a digest and the names of any problems, and exits with 1 if it finds one. It also compares the burst, connection and body limits with the inventory, but not the contents of nginx maps. [CRS exceptions](policies.md#correct-a-false-block) come from the signed policy and not from the site file, so the command lists them under `exceptions` for you to review. Any other rule is a problem. A `missing_control` problem means a declared check is absent. An `undeclared` problem means nginx has something that the inventory does not list.

`nginx -T` reads the files on disk. If they changed after the gateway started, recreate the gateway first. The CRS rule files are not part of this output, so collect per-request evidence as well. Avoid sharing raw configuration dumps in CI logs or public issues.

## Review scope

CI compares the [two-site demo](../demo/routes.json), the [restricted fixture](../demo/fixtures/restricted.json) and the [acceptance fixture](../demo/fixtures/acceptance.json) with output from the compiler. Review changes to each binding, location, check and digest before updating these fixtures. Commit only synthetic examples. Unit tests compare the declared checks with the files in `gateway/`. The acceptance check then compares the acceptance fixture with the running gateway.

Independent review should cover all fixtures, trusted-proxy identity, early rejection, CRS header and body inspection, agent failures, origin isolation and the WebSocket boundary. Record the reviewer, build, effective configuration and redacted decision and origin evidence privately. Independent sign-off is pending. Follow the [security policy](../SECURITY.md) for discrepancies.

## Acceptance check

CI sends a fixed set of requests through a disposable stack and explains every one of them. Run the same check after building the image.

```sh
docker compose build
uv run --frozen python demo/verify_ingress.py
```

It takes about a minute, needs `curl` with HTTP/2, and removes its stack afterwards. The check fails if anything is missing, unexpected or unknown.

| Part | File |
| --- | --- |
| Three sites, including one without a root route | [acceptance.toml](../demo/fixtures/acceptance.toml) |
| Every request, and which component must answer it | [cases.toml](../demo/fixtures/cases.toml) |
| Comparison with the nginx configuration | [ingress_config.py](../demo/ingress_config.py) |
| Reconciliation of the records | [ingress_report.py](../demo/ingress_report.py) |

The cases cover JSON, forms, empty bodies, Arabic, French, Chinese and Russian text, uploads at and just over 1 MiB, static files, redirects, framework paths, a slow response, connection reuse, HTTP/2 and WebSocket. They also cover each kind of refusal: bots, injection, quota, ban, burst and connection limits, wrong names or paths, a local 404 and an agent that is down.

The report goes to `.runtime/ingress-report.json`, or to the path in `WAF_INGRESS_REPORT`. CI keeps it as the `ingress-report` artifact for 30 days. It contains the generation that ran, the image digests, a count for each class in the inventory, the result of each case and one record per request ID. It has no addresses, requested paths, headers or request content.

**To add a request,** add a case to `cases.toml` with the expected status and component. A case with `false_block = true` records a known problem. The check passes while the outcome stays the same, prints `KNOWN FALSE BLOCK` each time, and fails when the outcome or the matching rules change. If you change `acceptance.toml`, create its inventory again:

```sh
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- inventory demo/fixtures/acceptance.toml > demo/fixtures/acceptance.json
```

These are finite tests of a synthetic setup. They do not prove that every request to your sites is protected.

## Private demo receipts

You can also reconcile your own requests to the two demo sites. Use the evidence overlay only with disposable sites and synthetic traffic. It enables additional logging and changes the rules loaded by ModSecurity. Keep audit logging off. The normal stack has no marker rules and receipt output is off by default.

Run from a fresh demo checkout with the demo certificates initialized and the project image built. Choose free loopback ports. Use the same shell for the full session.

```bash
umask 077
export COMPOSE_PROJECT_NAME="mirsox-receipts-$$"
export COMPOSE_FILE=compose.yaml:demo/compose.evidence.yaml
export WAF_FEEDS=0 WAF_DBIP_UPDATES=0 WAF_TLS_PORT=0 WAF_ADMIN_PORT=0
docker compose up --no-build --wait
docker compose port gateway 8443
docker compose exec -T gateway nginx -T 2>/dev/null \
  | python3 demo/ingress_config.py demo/routes.json > .runtime/config.json
docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.Config.Image}} {{.Image}}' \
  $(docker compose ps -aq) > .runtime/images.txt
```

Send requests through the assigned TLS port. The phase 1 marker observes the Host header. The phase 2 marker appears when the rule engine received a request body. A separate marker identifies the exact verification URI, which leaves a decision log line and an event only when CRS refuses the request, and never logs the ticket. These markers do not change the anomaly score.

After requests finish and WebSockets close, capture a snapshot before stopping the disposable stack.

```bash
docker compose logs --no-color --no-log-prefix gateway collector catalog forum \
  | python3 demo/ingress_report.py --config .runtime/config.json --images .runtime/images.txt \
  > .runtime/ingress-report.json
jq 'del(.records)' .runtime/ingress-report.json
docker compose down --volumes
```

The report joins gateway decisions, private telemetry, marker IDs and independent origin arrivals by request ID. The agent status is observed by nginx. An application 404 can still have an origin receipt. A local refusal should have none. The verification marker does not establish the ticket outcome.

The command exits with 1 and prints the reasons unless all of these are true:

- There is at least one request, and each application route delivered at least one. A refused request does not count.
- Each request has matching gateway and telemetry records.
- Each delivery has a header marker, an agent 204 and a receipt from the configured service. If the origin received a body, it also has a body marker.
- The generation and the images are known, and the generation matches the inventory.

| Label | Meaning |
| --- | --- |
| `origin_without_gateway` | The origin received a request that the gateway has no record of. Check for direct access to the origin. |
| `missing_edge`, `missing_gateway`, `missing_gateway_and_edge` | A record was lost, or the request was still running |
| `missing_header_marker`, `missing_body_marker` | The rule engine did not see that part of a delivered request |
| `unconfirmed_forward` | The origin received a request without an agent approval |
| `missing_origin`, `unexpected_origin` | The gateway forwarded a request, but the right origin did not report it |
| `gateway_disagreement`, `unknown_binding`, `duplicate_record`, `unexpected_verification_records` | The records contradict each other or the inventory |

Lost telemetry, rotated logs and in-flight requests also cause these labels. Without `--cases`, a request missing from every source is invisible, so compare the request count with what you sent. The report accepts up to 10,000 IDs.
