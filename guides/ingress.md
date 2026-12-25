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
| Default listener | Gateway rejects unknown TLS names or returns 421 | Never |
| Site guard | Gateway rejects mismatched identities or invalid paths with 421 or 400 | Never on rejection |
| Exact and prefix | Gateway applies connection and burst limits, CRS and an agent decision to the segment and its descendants | Selected site only on allow |
| Fallback | Explicit root route uses the same application controls | Selected site only on allow |
| WebSocket option | Gateway enables upgrade on a configured application route. Checks cover the HTTP handshake. Frame contents are out of scope. | Upgraded connection on acceptance |
| Local reject | Gateway returns 404 for an unmatched path without a root route | Never |
| Internal check | Gateway issues an internal subrequest to the policy agent with selected metadata and no request body | Never |
| Verification | Gateway restricts the browser endpoint to POST with a burst limit and 1 KiB limit. Agent validates the ticket. | Never |
| Error handlers | Gateway handles refusal, challenge, quota or unavailability locally | Never from the handler |
| Private health | Loopback readiness checks the agent generation. Other paths return 404. | Never |

## Review before deployment

Run from the repository root with Rust installed. Replace the demo path with the candidate configuration. Keep the output private because it includes hostnames, paths and origin bindings. Use the separate [certificate preflight](sites.md#site-configuration) as well.

```sh
umask 077
mkdir -p .runtime
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- inventory demo/sites.toml > .runtime/candidate.json
```

Schema 1 lists global listeners, shared per-site handlers and each site's locations. The owner names the responsible runtime component. The generation hashes the complete TOML file, including whitespace. The second digest covers the exact rendered sites.conf bytes. Neither digest authenticates a deployment or covers external nginx includes, certificates, live policy revisions or the CRS engine.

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
