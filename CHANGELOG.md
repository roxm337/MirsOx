# Changelog

All notable changes to MirsOx are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version can contain breaking changes.

## [Unreleased]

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

[Unreleased]: https://github.com/roxm337/MirsOx/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/roxm337/MirsOx/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/roxm337/MirsOx/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/roxm337/MirsOx/releases/tag/v0.1.0
