# MirsOx integration roadmap

**Status — Proposed.** The first milestone is a working Coolify pilot on one VPS. All eight phases below are planned. The checkboxes track acceptance tests, not release dates.

**Goal —** An operator can protect one existing website without changing application code, moving the application, or disrupting unrelated domains. They can see what will change, verify that requests pass through MirsOx, and restore the previous route.

## Where we are today

The [production profile](deploy/production.yaml) publishes gateway ports 80 and 443 by default. The [CLI and local setup wizard](guides/production.md) support site configuration, certificates, deployment checks and startup. Operators can already join an application network, change listener bindings and [configure trusted proxies](guides/sites.md#client-ip-behind-a-proxy).

The missing piece is coordinating those settings with the existing host. A successful MirsOx startup alone cannot establish which route a hosting platform serves, whether visitors can reach the application directly, or whether a redeploy will undo the change.

## Deployment choices

| Operator situation | Request path | Public HTTPS owner |
| --- | --- | --- |
| Existing proxy on a VPS or hosting platform | Visitor → existing proxy → private MirsOx gateway → application | Existing proxy |
| Standalone VPS | Visitor → MirsOx gateway → application | MirsOx operator |
| Dedicated WAF server | Visitor → MirsOx gateway → remote origin over verified TLS | MirsOx operator |

Start with the existing proxy path. Keep the standalone workflow available throughout. A host must allow control of routing and origin access. If either is unavailable, explain the limitation before proposing activation.

## Delivery order

| Phase | Deliverable | Priority | Depends on |
| --- | --- | --- | --- |
| 1 | Private gateway behind an existing proxy | Critical | Current production profile |
| 2 | Integration plan shared by CLI and wizard | Critical | 1 |
| 3 | Coolify with Traefik pilot | Critical | 1–2 |
| 4 | Optional Docker discovery | High | 2 |
| 5 | Reusable Traefik, Nginx and Caddy configuration | High | 1–3 |
| 6 | Verified activation and recovery across integrations | High | 3–5 |
| 7 | Dokploy and additional platform adapters | Medium | 4–6 |
| 8 | Dedicated WAF for remote origins | Medium | 1, 2, 6 |

**Pilot milestone — Phases 1–3.** Use a disposable Coolify installation, one selected hostname and one untouched control hostname. Manual service selection is sufficient. Require a tested recovery procedure before changing any route.

**Production milestone — Phases 4–6.** Qualify each integration separately. Publish the tested platform versions, known limitations and recovery results. Automatic discovery remains optional.

**Expansion milestone — Phases 7–8.** Extend the same checks to additional platforms and remote servers.

## Phase 1 — Private gateway behind an existing proxy

Add a separate deployment option to the [CLI](mirsox) and Compose profile. A host proxy connects to a loopback listener. A container proxy uses a dedicated Docker network with no public gateway port. Keep management services private.

- [ ] Start alongside a proxy already using ports 80 and 443. Verify the effective Compose bindings and check that standalone defaults still work.
- [ ] Preserve the public Host and TLS server name. Verify the gateway certificate against a configured trust anchor and exercise renewal. Reject an invalid certificate.
- [ ] Accept visitor identity only from configured proxy addresses. Verify two distinct clients receive independent rate limits and untrusted headers cannot select a client identity.
- [ ] Confirm the application has no alternate public route. Exercise the [ingress contract](guides/ingress.md), including the WebSocket handshake and agent failure response.

## Phase 2 — One integration plan for CLI and wizard

Build a common planner. The [local wizard](deploy/wizard/) and terminal workflow should display the same proposed changes and validation results. Keep the browser session local and short-lived.

1. **Environment** — Choose an existing proxy, standalone gateway or supported platform.
2. **Application** — Enter the hostname, internal service, port and network. Offer discovery when available.
3. **Review** — Show the current and proposed request paths, certificate ownership, trusted peers, affected files and recovery steps.
4. **Verify** — Check connectivity, name resolution, TLS, route conflicts and origin exposure before cutover.
5. **Activate** — Require explicit approval, run end-to-end checks and report the actual protection state.

- [ ] A preview changes no files, routes, containers or DNS records and exposes no secrets.
- [ ] A change to the selected resource or configuration invalidates approval. Repeating a successful plan produces no duplicate routes.
- [ ] Keep installation adoption separate from connecting a website. Connecting a site never implicitly adopts a database or changes shared tokens.
- [ ] Provide a manual path when discovery is unavailable. Show actionable errors for ambiguous networks, port conflicts and missing trust settings.

## Phase 3 — Coolify with Traefik pilot

Deliver a versioned service template, a guided route change and a removal guide. Follow Coolify’s [Traefik configuration model](https://coolify.io/docs/core/networking/proxy/traefik/overview) and [dynamic configuration guide](https://coolify.io/docs/core/networking/proxy/traefik/dynamic-config). Record the tested versions and which settings Coolify regenerates.

- [ ] Deploy MirsOx privately and select an application by stable service identity. Keep public certificate issuance and renewal with Coolify.
- [ ] Identify the existing generated route. Prove the selected hostname has one public path through MirsOx without a competing direct router or a forwarding loop.
- [ ] Exercise an allowed request and a harmless test policy denial. Confirm the denied request never reaches the application and the control hostname behaves as before.
- [ ] Redeploy the application, restart the proxy and renew the certificate. Repeat the routing and client identity checks.
- [ ] Rehearse restoring the previous route and removing only MirsOx-owned resources. Document any interval when the original site is outside WAF protection.

## Phase 4 — Optional Docker discovery

- [ ] Run read-only discovery on demand in the operator CLI. Keep the Docker socket out of the gateway, console and wizard containers.
- [ ] Return only the service identifiers, ports, hostnames and network names needed for selection. Exclude environment variables, credentials and unrelated labels.
- [ ] Test duplicate service names, multiple networks, stale containers and denied access. Require confirmation of the selected service before generating changes.

## Phase 5 — Proxy configuration generators

- [ ] Extract the reusable Traefik settings from the pilot. Add Nginx and Caddy generators using the same plan.
- [ ] Generate isolated, removable configuration files with clear ownership. Preserve unrelated routes and operator edits.
- [ ] Validate each configuration using the target proxy's tooling before reload. Test redirects, uploads, WebSocket upgrades, TLS verification and visitor identity for each supported version.

## Phase 6 — Verified activation and recovery

- [ ] Record the previous route, ownership and configuration revision privately before applying changes. Stop if the live state differs from the approved plan.
- [ ] Test failed reloads, interrupted activation and an unhealthy gateway. Restore the approved previous route on failed cutover only when the operator authorized that recovery path. Report whether protection is active afterward.
- [ ] Once active, a gateway or policy-agent outage must never silently send traffic directly to the application. Provide a separate, explicit emergency recovery procedure.
- [ ] Offer observation for tunable policies before enforcement. Keep mandatory inspection and safety checks enabled. Verify the policy transition with representative application traffic.
- [ ] Publish a test matrix and recovery guide for each supported integration. Include redacted evidence from clean install, upgrade, redeploy, rollback and removal.

## Phase 7 — Dokploy and additional platforms

- [ ] Qualify Dokploy first. Document how it manages routes, networks, certificates and redeployments.
- [ ] Reuse the planner and proxy generators. Keep platform-specific code limited to discovery, routing ownership and lifecycle operations.
- [ ] Complete the phase 6 matrix on each platform before listing it as supported. Offer manual integration where automated changes cannot be preserved safely.

## Phase 8 — Dedicated WAF for remote origins

- [ ] Support a distinct origin address and verified TLS name so public DNS changes cannot route the gateway back to itself.
- [ ] Verify origin access restrictions for IPv4 and IPv6, including alternate public ports. Document the required firewall or private network configuration.
- [ ] Rehearse certificate issuance, DNS cutover, cache expiry and recovery on a test domain. Check both old and new paths during propagation.
- [ ] Test multiple origins, certificate rotation and an unavailable origin. Confirm site isolation and record latency and availability against the pre-cutover baseline.

## First implementation task

Build a disposable Compose fixture with a proxy occupying ports 80 and 443, two hostnames and a private application. Route one hostname through MirsOx and leave the other unchanged. Use this fixture for phase 1 acceptance and as the regression suite for later adapters.

Track each phase in a separate issue. Link the implementation, tested versions and verification results before marking its checklist complete. Keep released setup instructions in the [operator guides](guides/).
