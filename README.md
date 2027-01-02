<div align="center">

<h1><img src="brand/mirsox-banner.svg" width="420" alt="MirsOx"></h1>

**A self-hosted web application firewall with a Rust policy engine and a live operations console.**

[![CI](https://github.com/roxm337/MirsOx/actions/workflows/ci.yml/badge.svg)](https://github.com/roxm337/MirsOx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/roxm337/MirsOx)](https://github.com/roxm337/MirsOx/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Rust 1.91+](https://img.shields.io/badge/rust-1.91%2B-orange?logo=rust)](agent/Cargo.toml)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Guides](#guides) · [Before production](#before-production) · [Contributing](CONTRIBUTING.md)

</div>

![The MirsOx console showing requests, blocks and rate limits for the demo shop](.github/assets/overview.png)

Put MirsOx in front of one or more web applications. Each request is inspected and then checked against the policy of its site. You can investigate every block in the console. The [route inventory](guides/ingress.md) shows which paths can reach an application. The [API inventory](guides/sites.md#api-inventory) shows which endpoint templates receive traffic and where requests fall outside them. Your applications need no code changes.

## Features

- **Attack inspection:** ModSecurity and the OWASP Core Rule Set check requests for common attacks.
- **Rules for each site:** match on path, method, IP range, country, network, user agent or media type.
- **Bot and abuse control:** 29 crawler, proxy and reputation lists, rate limits, browser checks and timed bans.
- **Your existing servers:** protect applications in containers or on other hosts, with checked origin certificates.
- **Observe first:** see what a filter or rule would match before it blocks anyone.
- **Narrow exceptions:** correct a false block for one rule, field and path, until a date you choose.
- **Clear investigations:** follow a request from the live view to the rule and evidence behind the decision.
- **Safe changes:** policies are versioned and signed. Altered or outdated ones are rejected.
- **Team access:** named accounts with an authenticator, a role for each site and an audit log.
- **Monitoring:** Prometheus metrics, scheduled reports, and alerts to an HTTPS webhook.

## Quick start

For a production site, follow [Install on a server](guides/production.md) and run `./mirsox setup` with Python 3.11 or newer. The [browser wizard](guides/production.md#browser-setup) walks through connection settings, certificates, checks and deployment. Run it again to manage existing sites.

### Local demo

You need Docker Compose v2, Python 3.9 or newer, and OpenSSL with Ed25519 support.

```sh
git clone https://github.com/roxm337/MirsOx.git
cd MirsOx
./demo/init.sh
docker compose build
docker compose up -d --no-build --wait
```

This starts two demo sites, a shop and a community site. Only the gateway and the console are reachable, and only from your computer. The generated secrets are in `.runtime/`, so keep that folder private.

**Open the console** at <http://127.0.0.1:18090/>. Choose **Access token** and paste the contents of `.runtime/admin_token`.

**Send the same bot to both sites:**

```sh
for site in shop community; do
  curl --cacert .runtime/demo-ca.pem --resolve $site.test:18443:127.0.0.1 \
    -s -o /dev/null -w "$site %{http_code}\n" -A 'ExampleBot/1.0' https://$site.test:18443/
done
```

The shop blocks it with **403**. The community site only observes bots, so it answers **200**. Open **Traffic explorer** to compare the two decisions.

Stop the demo with `docker compose down`. Your data stays in its Docker volumes.

**Ready for your own application?** [Install on a server](guides/production.md) sets up the first site with its certificate, without the demo applications.

## How it works

```mermaid
flowchart LR
    visitor([Visitor]) -->|HTTPS| gateway["Gateway<br/>nginx, ModSecurity, CRS"]
    gateway -->|allowed requests| origins["Your applications"]
    gateway <-->|allow, block or challenge| agent["Policy agent<br/>Rust"]
    agent <--> redis[("Redis<br/>bans and quotas")]
    gateway -->|events| collector["Collector<br/>Rust"]
    collector --> postgres[("PostgreSQL")]
    operator([Operator]) --> control["Console and API<br/>Rust"]
    control <--> postgres
    control -->|bans| redis
    control -->|signed policies| agent
```

1. The **gateway** handles TLS and can reject traffic locally. Application routes are configured for CRS inspection and an agent decision. WebSocket coverage ends at the handshake.
2. The **policy agent** checks rules, IP lists, bans and rate limits. If it cannot decide, the gateway answers 503 and does not let the request through.
3. The **collector** stores a redacted event. If the database is down, it keeps events on disk and adds them later. It also reports requests that were never recorded.
4. The **console** publishes signed policies, which the agent loads without a restart.

MirsOx never sends a visitor's IP address to a list provider. Request bodies, queries, cookies and authorization headers are never stored. When a CRS rule matches a form or JSON field, only the name of that field is kept, for operators.

## Guides

| Guide | Read it to |
| --- | --- |
| [Install on a server](guides/production.md) | Protect your first application, renew certificates, update and roll back |
| [Configure sites](guides/sites.md) | Add your applications, certificates and routes, or run behind another proxy |
| [Write security policies](guides/policies.md) | Set up rules, exceptions, browser checks and automatic bans |
| [IP intelligence](guides/ip-intelligence.md) | See the list sources and how they are checked |
| [Use the console](guides/console.md) | Investigate traffic, handle incidents and schedule reports |
| [Accounts and access](guides/accounts.md) | Enroll the first owner, add users, turn off shared tokens and reach the console privately |
| [Run and monitor](guides/operations.md) | Upgrade, see what each failure does, watch warnings and metrics, and back up or restore |
| [Management API](guides/api.md) | Automate the console's features |
| [How MirsOx works](guides/how-it-works.md) | Understand each service, signed policies and event storage |

## Before production

> [!IMPORTANT]
> MirsOx is in early development and has not had an independent security audit. The quick start is a local demo. Use the [production profile](guides/production.md) on a server.

- **Access:** [enroll the first owner](guides/accounts.md#enroll-the-first-owner), give each person a named account, and check that the [shared tokens are off](guides/accounts.md#turn-off-shared-tokens). They open every site without a second factor. The production profile never creates them.
- **Network:** keep your applications and the console private. Check that MirsOx [sees real client addresses](guides/sites.md#client-ip-behind-a-proxy).
- **Recovery:** protect the signing keys and secrets, and [practise a restore](guides/operations.md#backup-and-disaster-recovery).
- **Data:** review list licenses, how long events are kept, and who can read the telemetry volume. Container logs hold no visitor addresses or URLs.
- **Languages:** the rule set blocks some short, ordinary Arabic text as SQL injection. Test real comments and forms from your site first, and [correct false blocks](guides/policies.md#correct-a-false-block).
- **Your application:** keep its own sign-in, permission and account limits. MirsOx checks how a WebSocket opens, not the messages that follow, and does not yet use failed sign-ins from your application.

## Contributing

Bug reports, fixes and ideas are welcome. Start with the [contributing guide](CONTRIBUTING.md), or ask in [Discussions](https://github.com/roxm337/MirsOx/discussions). Report vulnerabilities privately through the [security policy](SECURITY.md).

## License

[Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for map data and third-party components. IP lists and GeoIP databases have their own terms.

<sub>The name joins **Mirsad** (مرصاد), for watchful protection, and **Ox**, for oxidation and Rust.</sub>
