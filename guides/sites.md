# Configure sites

With the [production profile](production.md), edit `config/sites.toml` where this guide says `demo/sites.toml`, and apply changes with `./mirsox check` and `./mirsox up`.

Add your own applications, certificates and routes, and pass on the right client address.

## The demo sites

[demo/sites.toml](../demo/sites.toml) defines both demo sites. The shop blocks bots, including the default curl client, and limits `/login` to three requests in 30 seconds. The community site only observes bots and accepts WebSocket connections at `/chat`. Run `docker compose logs --tail=30 gateway` to see recent decisions.

## Site configuration

Run this read-only preflight from the repository root before applying a staged site configuration. It needs Rust and OpenSSL on the host. Substitute the paths to your candidate configuration and certificate directory.

```sh
cargo run --locked --manifest-path agent/Cargo.toml --bin bootstrap -- check demo/sites.toml .runtime/certs
```

It lists domain, origin, transport, route count, certificate expiry and configuration generation. It validates the site contract and initial policies, checks hostnames and public key matches, and requires at least one day of certificate life. It also reads the authority file of an origin that has one. The check treats the leaf certificate as locally trusted. Verify the public trust chain, origin connectivity and existing stored policies separately.

Use [demo/sites.toml](../demo/sites.toml) as the deployment contract. Add an approved [origin](#origins). Then add the site with stable IDs, a unique lowercase hostname, one quota per route and matching `.runtime/certs/<id>.crt` and `.key`. Only the operator can edit these bindings.

Recreate the stack after changing origins, certificates or routes. The bootstrap job seeds only new sites. Existing site policies come from PostgreSQL. Never recycle a site ID for a different customer.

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
| `resolve` | Ask DNS again every few seconds, so a changed address needs no restart. On by default for a name with a dot, off for a service name. |

The gateway looks up a service name once, when it starts. After you redeploy that container, recreate the gateway, or set `resolve = true` to follow the container. With plain HTTP, do that only if you trust the DNS server of the host. While the container is down, Docker asks that server for the name, and the gateway sends visitor requests to any address in the answer. With HTTPS, the certificate check stops them.

If a name has several addresses, the gateway uses them in turn. With `resolve` on, an address that accepts connections and never answers keeps its share of the requests until DNS drops it.

The gateway refuses loopback, link-local, multicast and unspecified addresses, including cloud metadata addresses. It cannot check where a DNS name leads, so use names whose records you control.

The gateway checks the certificate of every HTTPS origin and answers 502 if the check fails, without sending the request. To see the reason, make the same connection from the gateway container.

```sh
docker compose exec gateway curl -sv -o /dev/null --cacert /certs/wiki-ca.pem \
  --connect-to wiki.example.com:8443:10.0.0.5:8443 https://wiki.example.com:8443/
```

A name that you added with `extra_hosts` is not in DNS, so it needs `resolve` off. Set `resolve = false` if the name has a dot, or use the address itself. With `resolve` off, an unknown name stops the gateway for every site.

## Routes

A route matches its path and everything below it on a segment boundary, for all methods. The longest match wins. A root route is an explicit fallback. Without it, unmatched requests return 404.

Paths can hold letters, digits, `_`, `-`, `.` and `~`, such as `/wp-login.php`, `/api/v1.2` or `/.well-known`. A segment made of dots only is refused.

```toml
routes = [
  { id = "login", path = "/wp-login.php" },
  { id = "upload", path = "/wp-admin/async-upload.php", body_limit = "5MiB" },
  { id = "chat", path = "/chat", websocket = true },
  { id = "pages", path = "/" },
]
```

## API inventory

Open **Monitor → API inventory** to see which routes received traffic in the selected window. Every route registers its own path. Add optional child templates and a team name to a route in `demo/sites.toml` and recreate the stack.

```toml
routes = [
  { id = "orders", path = "/orders", owner = "Commerce", endpoints = ["/orders/{id}", "/orders/{id}/items"] },
  { id = "pages", path = "/" },
]
```

Use up to 16 non-overlapping templates per route. A parameter like `{id}` matches one nonempty segment. Use absolute paths with no trailing slash. Put each template on the most specific route that serves it. A more specific gateway route takes precedence. The optional owner applies to the whole route and is visible to viewers.

For example, a GET to `/orders/42/items` counts toward `/orders/{id}/items`. A request to `/orders/42/history` appears under the unknown group `/orders/{segment}/{segment}`. All unknown paths of the same depth under a route share a row, with five or more extra segments grouped together. These rows count requests and cannot tell you how many distinct endpoints exist. Compare them with your application's route definitions before adding a template.

The inventory records a numeric category for each classified traffic event. It adds no raw paths, parameter values, query strings or bodies. It uses retained events for the current site configuration generation. Editing the sites file can start a new generation across all sites. **Unseen** means no classified requests in this window. Requests refused before the agent runs can lack a classification. Registration is observational and does not change routing, validate schemas or block traffic.

## Change routes on a live site

You can change a route's path, or add, rename and remove routes, without losing policies or their history. Limits, browser protection and rules that name a route belong to its ID, not to its path. Edit `demo/sites.toml` like this.

- **Add:** list the route and give it a limit under `[sites.initial.quotas]`. That limit is used when the route first appears. The route takes its paths from the one that had them, so rules and browser protection of that route no longer cover them. The check below names these. Publish a block rule with a path condition first if the paths must stay closed, then set up the new route in the console.
- **Rename:** change the ID, change it under `[sites.initial.quotas]` too, and add `renamed_from`, such as `{ id = "signin", path = "/login", renamed_from = "login" }`. The limit, rules and browser protection move to the new ID. You can remove `renamed_from` later.
- **Remove:** first publish a policy in the console without rules or browser protection for that route. Then delete the route and its limit. Its paths move to the next matching route.

With the database running, check what the change does to the stored policies. This command changes nothing.

```sh
docker compose run --rm --no-deps bootstrap bootstrap plan
```

```text
shop   revision 8   login renamed to signin, search added with 30 requests per 60 s
Validated 2 sites. 1 stored policies would change. Nothing was written
```

If the command reports an error, fix it before you continue. The next command stops the gateway first, so a refused change would take the sites offline until you correct the file or put the previous one back.

```sh
docker compose up -d --no-build --force-recreate --wait
```

The bootstrap job saves each change as a new policy revision with an audit record. **Revision history** shows older revisions fitted to the current routes. A revision with rules for a route that no longer exists stays readable and cannot be restored. Counters of a renamed route start again, and earlier traffic records keep the old route ID.

## Origins that serve one page under several paths

Routes, limits, path rules and browser checks compare paths exactly. If the origin also answers `/Login` or `/index.php/login` with its login page, a visitor can use that spelling to get around the controls on `/login`. Tell MirsOx how the origin reads paths. Both settings are off by default.

| Your application | Setting |
| --- | --- |
| Express, ASP.NET Core, IIS, or files on Windows or macOS | `ignore_case = true` |
| WordPress, Laravel, Symfony, Drupal, Magento and other PHP applications with a front controller | `aliases = { "/index.php" = "/" }` |
| A PHP application in a subdirectory | `aliases = { "/shop/index.php" = "/shop" }` |
| nginx, Django, Rails, Go and most other servers that care about letter case | None |

To check, open `/Login` and `/index.php/login` on the origin. If you see the login page, add the setting inside the `[[sites]]` entry, before nested tables.

```toml
paths = { ignore_case = true, aliases = { "/index.php" = "/" } }
```

An alias means that everything below the first path is the same page as below the second. Up to eight aliases are possible. Write routes and rules for the plain path, such as `/login`. `paths` cannot be combined with `path_parameters`. The origin still receives the path as the visitor sent it.

With these settings, the gateway answers 400 if it cannot tell which page the origin would serve. That covers a path with an alias inside an alias, and, with `ignore_case`, paths that are not valid UTF-8, segments that end with a dot or a space, short Windows names such as `WP-LOG~1.PHP`, and the few letters that some servers fold to ASCII, such as `ſ`.

MirsOx compares paths only. It cannot see a page chosen by a query parameter, such as `/index.php?route=login`. If the application works that way, give `/index.php` its own route and limit instead of an alias.

## Body limits

The gateway accepts request bodies up to 1 MiB. Set `body_limit` on a site or on single routes, from `1KiB` to `16MiB`. A route setting wins over the site setting. The same number limits what the rule engine inspects, so no body reaches an origin without inspection. A larger body receives 413.

Raise the limit only on routes that need it. A worker process inspects one body at a time, and other visitors of the same worker wait until it is done. In a local test, 1 MiB of JSON took 0.3 to 0.8 seconds and 16 MiB took 5 seconds, while a file in a multipart form took 0.03 seconds per MiB. Each body used about seven times its size in memory during inspection. Send files as multipart forms instead of text inside JSON. CRS checks the fields and file names of a multipart form, and not the contents of its files, so scan uploads in your application if you need that. For larger files, let the browser send them directly to object storage.

A JSON document or form with 1,000 or more values receives 400. Set `WAF_ARGUMENTS_LIMIT` in `.env` to change that number for all sites. More values take longer to inspect.

CRS refuses a request with an `Expect` header, which curl and some client libraries add to large uploads. Turn it off in the client, such as with `curl -H "Expect:"`.

## Limits per client

Every site has a limit per client address on top of the quotas in the console. It applies before inspection, so it protects the CPU of the gateway. An IPv6 /64 network counts as one client. Above the limit, the visitor receives 429 and Traffic explorer shows the reason `burst`.

```toml
client_limits = { requests_per_second = 40, burst = 80, connections = 80 }
```

These are the defaults. Each number can be from 1 to 10,000, and you can leave out the ones that you do not change. Raise them if many people share one address, such as an office, or if a page loads more than 80 files at once. With HTTP/2, `connections` counts requests that are open at the same time.

## Slow answers and WebSockets

The gateway closes a request or WebSocket when the origin sends nothing for 75 seconds. Set `idle_seconds` on a route to change that, from 1 to 3,600. For a WebSocket, a ping from the application every minute also keeps it open. Every open WebSocket counts toward `connections` of its client.

```toml
{ id = "socket", path = "/socket.io", websocket = true, idle_seconds = 300 }
```

MirsOx checks the request that opens a WebSocket and not the messages inside it. Give WebSockets their own route, because a WebSocket route cannot use browser protection.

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
