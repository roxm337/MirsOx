# Configure sites

Add your own applications, certificates and routes, and pass on the right client address.

## The demo sites

[demo/sites.toml](../demo/sites.toml) defines both demo sites. The shop blocks bots, including the default curl client, and limits `/login` to three requests in 30 seconds. The community site only observes bots and accepts WebSocket connections at `/chat`. Run `docker compose logs --tail=30 gateway` to see recent decisions.

## Site configuration

Run this read-only preflight from the repository root before applying a staged site configuration. It needs Rust and OpenSSL on the host. Substitute the paths to your candidate configuration and certificate directory.

```sh
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- check demo/sites.toml .runtime/certs
```

It lists domain, origin, transport, route count, certificate expiry and configuration generation. It validates the site contract and initial policies, checks hostnames and public key matches, and requires at least one day of certificate life. The check treats the leaf certificate as locally trusted. Verify the public trust chain, origin connectivity and existing stored policies separately.

Use [demo/sites.toml](../demo/sites.toml) as the deployment contract. Add a private origin service reachable only by the gateway, a separate internal network and an approved origin ID. Add the site with stable IDs, a unique lowercase hostname, one quota per route and matching `.runtime/certs/<id>.crt` and `.key`. Only the operator can edit these bindings. The example uses HTTP on isolated demo networks. For upstream HTTPS, set `tls = true` and provide a trusted certificate valid for the configured service name. Supply the relevant CA bundle to nginx if required. Keep direct public access to origins disabled.

Routes match the path and its children on a segment boundary across all methods. The longest match wins. A root route is an explicit fallback. Without it, unmatched requests return 404. All sites share the same CRS settings and 1 MiB body limit in this build. Recreate the stack after changing origins, certificates or routes. The bootstrap job seeds only new sites. Existing site policies come from PostgreSQL. Changing the route ID set of an existing site needs a policy migration. Never recycle a site ID for a different customer.

Review the [ingress inventory](ingress.md) before rollout and compare it with the rendered files after startup. Keep deployment-specific inventories private.

## Site profile

**System health → Edit site profile** lets an operator set a display name and responsible team for the selected site. Both are visible to viewers. Saving checks the profile revision and records an audit entry. Deployment bindings remain under host control.

## Client IP behind a proxy

Each site uses the direct peer by default. To opt in, add a `client_ip` field inside that site's `[[sites]]` entry, before any nested tables. Replace the example addresses with the actual proxy egress addresses as seen by nginx.

```toml
client_ip = { header = "X-Forwarded-For", trusted_proxies = ["192.0.2.10/32", "2001:db8::10/128"] }
```

Use dedicated proxy ranges only. The bootstrap job accepts 1 to 1,024 distinct IPv4 or IPv6 network CIDRs and rejects default routes, host bits and unsupported headers. For a single proxy, prefer an exact /32 or /128. Never trust a shared Docker or NAT address that also carries direct visitor traffic.

- With `X-Forwarded-For`, [nginx](https://nginx.org/en/docs/http/ngx_http_realip_module.html) walks the chain from the right through trusted hops. Configure the edge proxy to overwrite untrusted input or append the actual caller address.
- With `CF-Connecting-IP` or `X-Real-IP`, use a trusted proxy that overwrites the header with one verified address. Maintain the trusted ranges in TOML. This setting does not restrict direct connections to the gateway.
- Untrusted peers keep their socket address. A request that still resolves to a trusted proxy address receives HTTP 400. This includes missing and unusable headers from a trusted peer.
- The resolved address feeds nginx limits, agent checks, bans, traffic records and upstream `X-Forwarded-For` and `X-Real-IP`. The gateway clears incoming `CF-Connecting-IP` and `True-Client-IP` before forwarding.

Recreate the stack after editing TOML. Check **System health → Site configuration** for the selected header and trust count. Verify separate addresses from two clients in Traffic explorer before relying on per-client bans. Docker Desktop may present all visitors as one shared address.
