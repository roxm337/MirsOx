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
| Default listener | Gateway rejects unknown TLS names or returns 421, on IPv4 and, if the host supports it, IPv6 | Never |
| Site guard | Gateway rejects mismatched identities or invalid paths with 421 or 400 | Never on rejection |
| Exact, prefix and pattern | Gateway applies connection and burst limits, CRS and an agent decision to the segment and its descendants | Selected site only on allow |
| Fallback | Explicit root route uses the same application controls | Selected site only on allow |
| WebSocket option | Gateway enables upgrade on a configured application route. Checks cover the HTTP handshake. Frame contents are out of scope. | Upgraded connection on acceptance |
| Local reject | Gateway returns 404 for an unmatched path without a root route | Never |
| Internal check | Gateway issues an internal subrequest to the policy agent with selected metadata and no request body | Never |
| Verification | Gateway restricts the browser endpoint to POST with a burst limit and 1 KiB limit. CRS inspects the request. Agent refuses banned clients and validates the ticket. | Never |
| Error handlers | Gateway handles refusal, challenge, quota or unavailability locally | Never from the handler |
| Private health | Loopback readiness checks the agent generation. Other paths return 404. | Never |

The gateway speaks HTTP/1.1 and HTTP/2 over TLS 1.2 and 1.3. WebSockets use HTTP/1.1. HTTP/3 is off.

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

Matching files establish consistency on disk. Review the effective nginx configuration and collect independent per-request evidence before claiming runtime coverage. Avoid sharing raw configuration dumps in CI logs or public issues.

## Review scope

CI compares the [two-site demo](../demo/routes.json) and the [restricted fixture](../demo/fixtures/restricted.json) with output from the compiler. Review changes to each binding, location, check and digest before updating these fixtures. Commit only synthetic examples. A fixture comparison cannot detect an unchanged declaration paired with a changed external include.

Independent review should cover both fixtures, trusted-proxy identity, early rejection, CRS header and body inspection, agent failures, origin isolation and the WebSocket boundary. Record the reviewer, build, effective configuration and redacted decision and origin evidence privately. Independent sign-off is pending. Follow the [security policy](../SECURITY.md) for discrepancies.

## Private demo receipts

Use the evidence overlay only with disposable sites and synthetic traffic. It enables additional logging and changes the rules loaded by ModSecurity. Keep audit logging off. The normal stack has no marker rules and receipt output is off by default.

Run from a fresh demo checkout with the demo certificates initialized and the project image built. Choose free loopback ports. Use the same shell for the full session.

```bash
export COMPOSE_PROJECT_NAME="mirsox-receipts-$$"
export COMPOSE_FILE=compose.yaml:demo/compose.evidence.yaml
export WAF_FEEDS=0 WAF_DBIP_UPDATES=0 WAF_TLS_PORT=0 WAF_ADMIN_PORT=0
docker compose up --no-build --wait
docker compose port gateway 8443
```

Confirm the mounted inventory matches the demo fixture. Exercise the demo through its assigned TLS port. The phase 1 marker observes the Host header. The phase 2 marker observes only the synthetic JSON field `{"input":"ordinary text"}` with content type `application/json`. A separate marker identifies the exact verification URI. That endpoint logs only requests that CRS refuses, and never the ticket. These markers do not change the anomaly score.

After requests finish and WebSockets close, capture a snapshot before stopping the disposable stack.

```bash
umask 077
set -o pipefail
docker compose logs --no-color --no-log-prefix gateway collector catalog forum \
  | python3 demo/ingress_report.py > .runtime/ingress-report.json
jq 'del(.records)' .runtime/ingress-report.json
docker compose down --volumes
```

The report joins gateway decisions, private telemetry, marker IDs and independent origin arrivals by request ID. The agent status is observed by nginx. A forwarded application request should have a header marker, an agent 204 and a receipt from the configured service. An application 404 can still have an origin receipt. A local refusal should have none. The verification marker does not establish the ticket outcome.

Check request counts against the traffic you sent. Review missing records, duplicate IDs, unexpected origins, unseen route IDs and the expected body marker count. Lost telemetry, rotated logs and in-flight requests can produce incomplete evidence. A request missing from every source is invisible. The report limits snapshots to 10,000 IDs and uses the checked-in demo inventory as its reference. It cannot distinguish exact and prefix locations sharing a route ID. An empty issue list alone cannot establish release coverage. CI validates the overlay configuration. Live reconciliation remains an operator step.
