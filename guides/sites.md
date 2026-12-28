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

Use [demo/sites.toml](../demo/sites.toml) as the deployment contract. Add an approved [origin](#origins). Then add the site with stable IDs, a unique lowercase hostname, one quota per route and matching `.runtime/certs/<id>.crt` and `.key`. Only the operator can edit these bindings.

Routes match the path and its children on a segment boundary across all methods. The longest match wins. A root route is an explicit fallback. Without it, unmatched requests return 404. All sites share the same CRS settings and 1 MiB body limit in this build. Recreate the stack after changing origins, certificates or routes. The bootstrap job seeds only new sites. Existing site policies come from PostgreSQL. Changing the route ID set of an existing site needs a policy migration. Never recycle a site ID for a different customer.

Review the [ingress inventory](ingress.md) before rollout and compare it with the rendered files after startup. Keep deployment-specific inventories private.

## Origins

An origin is the server that runs the application. It can be a container on a private network of the gateway or a server on another host. Keep direct public access to it disabled.

```toml
[origins.shop]                      # A container. The demo uses plain HTTP on isolated networks.
service = "shop-app"
port = 8000
tls = false

[origins.blog]                      # A server with a certificate from a public authority.
address = "blog.internal.example.com"
port = 443

[origins.wiki]                      # A server with a certificate from your own authority.
address = "10.0.0.5"
port = 8443
tls_name = "wiki.example.com"
ca = "wiki-ca.pem"
```

| Setting | Meaning |
| --- | --- |
| `service` or `address` | A Compose service name, a lowercase DNS name or an IPv4 or IPv6 address. Both spellings of the setting mean the same. |
| `port` | 1 to 65535 |
| `tls` | HTTPS to the origin, on by default. Use plain HTTP only on a private network of one host. |
| `tls_name` | The name the certificate must carry, also sent as SNI. It defaults to the service or DNS name. An origin with an IP address needs it. |
| `ca` | A `.pem` file in `.runtime/certs` with the authorities to trust for this origin. It replaces the public CA bundle. Include the root. Never put a private key in it. |
| `resolve` | On by default. The gateway asks DNS again every few seconds, so a redeployed container or a changed DNS record needs no restart. |

The gateway refuses loopback, link-local, multicast and unspecified addresses, including cloud metadata addresses. It cannot check where a DNS name leads, so use names whose records you control.

The gateway checks the certificate of every HTTPS origin and answers 502 if the check fails, without sending the request. To see the reason, make the same connection from the gateway container.

```sh
docker compose exec gateway curl -sv -o /dev/null --cacert /certs/wiki-ca.pem \
  --connect-to wiki.example.com:8443:10.0.0.5:8443 https://wiki.example.com:8443/
```

A name that you added with `extra_hosts` is not in DNS. Use the address itself instead, or set `resolve = false` to look the name up once at start. With `resolve = false`, an unknown name stops the gateway for every site.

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
