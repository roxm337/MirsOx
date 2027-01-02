# Changelog

All notable changes to MirsOx are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version can contain breaking changes.

## [Unreleased]

### Added

- `./mirsox setup` launches a temporary [browser wizard](guides/production.md#browser-setup) for site configuration, certificates and deployment. It requires Python 3.11 or newer.

## [0.2.1] - 2027-01-02

**Updating from 0.1.2:** version 0.2.0 was prepared and never published, so its changes below are new to you too. Follow the update steps there and use 0.2.1 as the version.

### Security

- Downloaded updates require signature verification. Production checks reject replacement service images and changes to private store networks, credentials and data mounts.
- Rotate the [Prometheus credential](guides/operations.md) with `./mirsox metrics stage`, then `finish` or `cancel`. Production Redis containers no longer mount the monitoring password.
- Production services limit process counts and disable core dumps. PostgreSQL closes idle service transactions after 60 seconds.
- Backups support optional GnuPG encryption with `--key-file`. Run `./mirsox verify-backup` to check files and installation identity offline.
- PostgreSQL protects recent audit and access records from collector deletion. Prometheus reports failed sign-ins in the current hour.
- Production setup checks private file permissions and rejects unsafe service overrides before startup. The agent, collector and control service drop all Linux capabilities.
- Production setup also rejects overrides that restore Linux capabilities, remove or unconfine security options, join host namespaces, add devices, mount the Docker socket or system folders, or publish the networks of the database and Redis through another container.
- CRS evidence outlives other events. A flood of requests could push the record of an attack out of the traffic table.
- Automatic bans keep up with more than 256 CRS blocks in two seconds.
- The bootstrap steps for route changes drop root privileges before they read stored policies.
- Extra IP ranges written as IPv4 addresses in IPv6 notation now match. A new policy cannot contain a range for every address.
- Console responses include browser protections on authentication failures too. The management API rejects duplicate authorization headers and browser requests marked as coming from another origin.

### Added

- [API inventory](guides/sites.md#api-inventory) shows traffic by endpoint template, method, media type and response class. Unknown paths are grouped by depth.

- [Stage new block rules](guides/policies.md#roll-out-a-block-rule-gradually) on a stable client cohort. Health failures pause canary enforcement. Operators review the rules before promotion.

- [Observe new block rules live](guides/policies.md#observe-new-block-rules-live) on a site for 15 minutes and review aggregate matches without changing enforcement.

- [Observe CRS on a route](guides/policies.md#observe-crs-on-a-route) for up to seven days. The gateway records what CRS would block, and ModSecurity itself ends the observation.

- [Create a CRS exception](guides/policies.md#correct-a-false-block) from a blocked request, with the matched field filled in. **CRS matches** shows each rule by route and field. MirsOx now stores simple field names, visible to operators only, and still no values.

- [Judge IP lists](guides/ip-intelligence.md#judge-a-list) by publisher, coverage, overlap, matches and reported mistakes. A site can require up to three independent publishers before the malicious IP filter blocks. Copies of a list do not count.

- [Abnormal IP list changes](guides/ip-intelligence.md#review-an-abnormal-change) wait for an operator. Former versions can be restored, and a list can be suspended on every site.

- Operators can [preview firewall rules](guides/policies.md#preview-changes-before-publishing) against recent site traffic before publishing or restoring a policy. The preview shows changes in custom blocks by route and reports missing evidence.

- A [warning](guides/operations.md#warnings) when an IP list expires without a new version.

### Changed

- **System health** stays open during a database outage for people who are signed in with access to every site.

- The console keeps unpublished policy changes when a session ends, and continues with them after the same person signs in again.

- `./mirsox rollback` works while an application is down and reports it. An application that stops during `./mirsox up` no longer undoes the change.

### Fixed

- The console and reports list the time without a collector as unverified instead of showing it as quiet.
- One damaged file in the event buffer no longer holds up the events behind it or keeps the collector from starting.
- A readiness check that is stopped halfway no longer leads to falsely reported missing events.
- A report that cannot be created for one site no longer holds up the reports of other sites.

## [0.2.0] - 2026-12-29

**Updating from 0.1.2:** move to a release archive with `./mirsox init --from`, which keeps your accounts, policies, bans and events. Follow [Move from the demo profile](guides/production.md#move-from-the-demo-profile). If you stay with a copy from git and the demo profile, read the [upgrade steps](guides/operations.md#upgrade-or-redeploy) and run `./demo/init.sh` once to create the metrics credential.

### Added

**Signed releases**

- Releases are signed archives. Anyone can check that GitHub built one from this repository, without a GitHub account. See [Install on a server](guides/production.md).
- `./mirsox update` checks the signature of a new release, installs it and returns to the former version if it does not work. `./mirsox rollback --release` goes back later.
- Ready-made images for Intel/AMD and ARM servers, with a list of their parts.
- `./mirsox init --from` brings an installation over from another folder.

**Production profile**

- `./mirsox` installs MirsOx on a server without the demo applications and without shared tokens. It checks the configuration, certificates and applications before anything changes, and returns to the former configuration if a new one does not work. See [Install on a server](guides/production.md).
- `./mirsox init --adopt` moves an installation from the demo profile and keeps its accounts, policies, bans and events.
- Port 80 redirects to HTTPS and serves the challenge files of a certificate tool. `./mirsox certificate` loads a renewed certificate without interrupting visitors and works as a certbot deploy hook.
- A warning 14 days before a certificate ends, based on what visitors really get.

**Origins and routes**

- Origins can be an IP address or a DNS name on another host, with a checked certificate name (`tls_name`) and an optional private CA file (`ca`).
- The gateway follows DNS changes of origins whose name has a dot. Set `resolve = true` to follow a container.
- Route and rule paths can contain `.` and `~`, such as `/wp-login.php`, `/api/v1.2` and `/.well-known`.
- Routes of a live site can be added, renamed and removed without losing policy history. `bootstrap plan` shows the effect first.
- Request body limits per site and route up to 16 MiB. The inspection limit always matches.
- Limits per client for each site (`client_limits`) and idle time for each route (`idle_seconds`).
- An IPv6 listener on hosts that support IPv6. HTTP/2 is now declared explicitly.
- `WAF_WORKER_CONNECTIONS` and `WAF_ARGUMENTS_LIMIT` set the gateway capacity.

**CRS exceptions**

- Stop one CRS rule from checking one field below one path of a site, until a date. This [corrects false blocks](guides/policies.md#correct-a-false-block), such as rule 942100 on short Arabic comments, and leaves every other check on. Exceptions are part of the signed policy, end within 90 days and appear in the audit log.
- The gateway tests each change before it loads it, and keeps the former rules if nginx refuses it. The console shows a revision as applied only when nginx confirms it.

**Access**

- A metrics-only credential in `.runtime/metrics/token`. Prometheus can scrape without console access, and scraping continues when shared tokens are off.
- `control account enroll` creates the first owner from the server, without a shared token. It works only while no account exists.
- An account activity log with sign-ins, failed sign-ins, sign-outs and account changes. Operators on every site can read it in the console and at `GET /v1/access`.
- `WAF_CONSOLE_HOSTS` lists extra hostnames for the console, so it can run behind a private HTTPS name.

**Monitoring**

- Every event records the policy revision, configuration and gateway engine versions behind the decision. The request drawer shows them. Older events show as unknown.
- Event coverage in System health compares stored records with nginx's own request counter. Periods with missing events appear on the traffic pages and in reports.
- Warnings for a database outage, a filling event buffer, lost events and Redis problems. They appear in the console, logs, metrics and alert webhook, and do not need PostgreSQL.
- Separate monitoring of the ban and quota Redis servers, including memory, evictions, restarts and response time.
- Metrics for gateway readiness, buffer age and time left, discarded records, and histograms for stage times.
- Health checks for the control service and collector. The agent check now needs an answer from the running process.

**Ingress evidence**

- `bootstrap inventory` lists every listener, route and check of a site file. `demo/ingress_config.py` compares that list with the configuration nginx reads.
- `demo/verify_ingress.py` sends a declared set of requests through a disposable stack and fails unless each one is explained by gateway, agent, CRS and origin records.

### Changed

- Every third-party image is pinned to its exact content, so a build changes only when we change it.
- The MirsOx image has no shell and no package manager. `docker compose exec agent sh` no longer works.
- The gateway allows 4,096 connections per worker, up from 1,024.
- The gateway waits longer for a policy agent that hangs, 3 seconds with the default body limit instead of 0.5.
- `localhost` is no longer accepted as an origin.
- The body limit now comes only from the site file. If you raised it by editing `compose.yaml` or the gateway template, set `body_limit` instead.
- The alert webhook also receives `waf.system` events. Receivers that expect only `waf.incident` should check the `event` field.
- Container logs are limited to 30 MB per service and 100 MB for the gateway.
- The shared token files can be empty when `WAF_SHARED_TOKENS=0`.

### Fixed

- A mistake in the site file is reported with its line, instead of a dump of the whole file.
- Responses stopped by CRS are recorded as blocked with their rule, instead of as allowed traffic or application errors.
- Large bodies that take more than half a second to inspect no longer fail with 503.
- The gateway accepts requests again within a few seconds after a Redis outage. It could keep refusing them for a minute or more.
- Slow traffic queries no longer block sign-ins, sign-outs, bans or policy changes from named accounts.
- Two people editing the same incident in the console no longer overwrite each other's notes. API clients can send `expected_revision` to get the same check.
- Requests with a very long method no longer disappear from traffic totals.
- The collector stores the events it has received when it is stopped normally.

### Security

- Sites can map letter case variants and front controller paths such as `/index.php/login` to the right route, so limits, rules and browser checks cannot be avoided that way. Off by default. [Check whether your application needs it](guides/sites.md#origins-that-serve-one-page-under-several-paths). Short Windows names are refused on sites that ignore case.
- The gateway clears many more identity and client address headers before forwarding, such as `X-Forwarded-Email`, `X-Auth-Request-User` and `X-WEBAUTH-USER`.
- Burst and connection limits count an IPv6 /64 network as one client, like quotas and bans.
- The browser verification endpoint applies bans and records requests that CRS blocks.
- Gateway logs no longer contain client addresses or full URLs when nginx reports a request error.
- Verification requests, unusual bytes, headers that imitate log fields and slow clients no longer hide CRS evidence from automatic bans.
- A banned client that keeps attacking can no longer fill the audit log.

## [0.1.2] - 2026-12-28

### Changed

- New MirsOx logo in the console and README, with source files in `brand/`.
- Services now restart after a crash or a host reboot.
- Upload parsing is stricter. Clients that send an unquoted `=` in the multipart boundary, such as some older Java libraries, now get a 400.

### Security

- The gateway image now uses ModSecurity 3.0.19 and CRS 4.25.3. ModSecurity 3.0.19 fixes [53 advisories](https://github.com/owasp-modsecurity/ModSecurity/releases/tag/v3.0.19), including ways to hide part of an upload from inspection.

## [0.1.1] - 2026-12-25

### Changed

- The gateway image now uses nginx 1.30.9.
- The Rust services are now built with Rust 1.100.

### Security

- Updated `maxminddb` to 0.27 for [GHSA-mj73-j457-8x9q](https://github.com/advisories/GHSA-mj73-j457-8x9q). MirsOx never used the affected function.

## [0.1.0] - 2026-12-25

First public release.

### Added

- **Gateway:** nginx with TLS, ModSecurity and the OWASP Core Rule Set in front of several sites, each on its own private network.
- **Policy agent:** a Rust service that applies firewall rules, IP and crawler lists, rate limits, bans and browser checks to every request.
- **Signed policies:** Ed25519 signatures and a separate checkpoint stop altered or outdated policies from loading.
- **Operations console:** live traffic, investigation, bot analytics, attack map, incidents, policy history, bans, reports and an audit log.
- **Accounts:** named users with TOTP and per-site operator or viewer roles.
- **IP intelligence:** scheduled downloads of reputation and crawler lists, checked before use.
- **CRS bans:** optional escalating bans for repeated CRS blocks. An IPv6 client is treated as its whole /64 network.
- **Reliability:** an on-disk event buffer for database outages, limits on concurrent work, Prometheus metrics, and backup and restore.
- **Checks:** unit tests and six integration suites that run on disposable stacks.

[Unreleased]: https://github.com/roxm337/MirsOx/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/roxm337/MirsOx/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/roxm337/MirsOx/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/roxm337/MirsOx/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/roxm337/MirsOx/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/roxm337/MirsOx/releases/tag/v0.1.0
