# Contributing to MirsOx

Bug reports, fixes, documentation and ideas are all welcome. By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md).

- **Found a vulnerability?** Follow the [security policy](SECURITY.md). Do not open an issue.
- **Have a question or an early idea?** Start a [discussion](https://github.com/roxm337/MirsOx/discussions).
- **Planning a large change?** Open an issue first, so we can agree on the approach before you write the code.

## Set up

You need Docker with Compose v2, OpenSSL, Rust 1.91 or newer, and Python 3.12 to 3.14 with [uv](https://docs.astral.sh/uv/).

```sh
git clone https://github.com/roxm337/MirsOx.git
cd MirsOx
./demo/init.sh
docker compose build
docker compose up -d --no-build --wait
```

The [README](README.md#quick-start) explains how to open the console and send test requests.

## Find your way around

| Path | Contents |
| --- | --- |
| `agent/src/` | Policy agent: request decisions, rules, quotas and browser checks |
| `agent/src/bin/bootstrap/` | Startup job: validates sites, renders nginx configuration, prepares the database |
| `agent/src/bin/collector/` | Event collection, CRS evidence and the on-disk buffer |
| `agent/src/bin/control/` | Console API, accounts, policies, bans, feeds and reports |
| `gateway/` | nginx and ModSecurity configuration |
| `control/static/` | Operations console, in plain JavaScript with no build step |
| `demo/` | Demo sites, integration checks, benchmarks and recovery tool |
| `guides/` | User documentation |

## Check your change

Run the fast checks before every commit.

```sh
(cd agent && cargo fmt --check)
(cd agent && cargo clippy --locked --all-targets -- -D warnings)
(cd agent && cargo test --locked)
uvx ruff check demo deploy mirsox
python3 -m unittest discover -s demo -p 'test_*.py'
```

Then rebuild the image and run the integration checks that cover your change. Each one starts its own disposable stack with webhooks and list downloads turned off, and removes it afterwards.

```sh
docker compose build
uv run --frozen python demo/verify.py
```

| Check | Covers |
| --- | --- |
| `verify.py` | Filtering, rules, quotas, CRS, the console API and outages |
| `verify_proxy.py` | Client addresses behind a proxy, CRS bans and IPv6 |
| `verify_routes.py` | Origins on other hosts, path matching, body and client limits, route changes |
| `verify_accounts.py` | Accounts, roles, MFA and sessions |
| `verify_access.py` | Owner enrollment, metrics credential, account activity, console hostnames and recovery |
| `verify_buffer.py` | Event buffering while the database is down |
| `verify_exceptions.py` | CRS exceptions and observed routes: scope, conflicting hosts, refused input, reloads and end dates |
| `verify_canary.py` | Trial block rules: observation, a share of the clients, pauses and promotion |
| `verify_feeds.py` | IP lists: independent publishers, held changes, decisions, former versions and reported mistakes |
| `verify_rules.py` | Refused or damaged CRS rules, and exceptions after each restart |
| `verify_loader.py` | Faults while exceptions load: no disk space, a stopped loader, a refused reload |
| `verify_telemetry.py` | Lost events, warnings, Redis monitoring, health checks and private data in logs and backups |
| `verify_privileges.py` | Database and Redis permissions, signed policies |
| `verify_recovery.py` | Backup and restore |
| `verify_production.py` | A clean production install, certificates and port 80 |
| `verify_rollback.py` | Changes that fail, rollback across renamed routes and a restore |
| `verify_adoption.py` | Moving an installation from the demo profile |
| `verify_update.py` | Release archives: install, update, a broken release and the way back |
| `verify_upgrade.py` | Moving a real v0.1.2 installation to a release archive, and back |
| `verify_ingress.py` | The [acceptance matrix](guides/ingress.md#acceptance-check): every route class, protocol and refusal, reconciled by request |

GitHub runs all of them on every pull request.

## Open a pull request

1. Fork the repository and create a branch from `main`.
2. Keep each pull request to one topic.
3. Add a check that fails without your change. Changes that affect blocking, access or stored data always need one.
4. Update the README or the matching guide when behavior or settings change, and add a line under **Unreleased** in the [changelog](CHANGELOG.md).
5. Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org/), for example `fix(agent): reject empty route paths`.

Never commit `.runtime/`, `.env`, GeoIP databases, tokens or real client addresses. Use the documentation ranges in examples: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `2001:db8::/32`.

## Make a release

For maintainers. A tag starts everything, and no release is public until step 4.

1. Set the version in `agent/Cargo.toml`, run `cargo check` to update `Cargo.lock`, and turn **Unreleased** in the changelog into the version and date. Merge that.
2. Wait until the checks of `main` pass. Tag that commit as a release candidate, such as `v0.2.0-rc.1`, and push the tag. The [release workflow](.github/workflows/release.yml) builds one image, runs every suite on it for both processor types, scans it and prepares a signed draft.
3. Start the workflow [Test a draft](.github/workflows/draft.yml) with the version. It checks the signature of the real archive and moves a v0.1.2 installation to it. Then test the draft on a server. Only maintainers can download a draft, so fetch its files with `gh release download v0.2.0-rc.1`. Install one server from them with [the guide](guides/production.md), and update another one from the former release with `./mirsox update 0.2.0-rc.1 --archive FILE --signature FILE.sigstore.json`.
4. Tag the version, such as `v0.2.0`, and push the tag. Edit the notes of the new draft and publish it.

The images in `ghcr.io/roxm337/mirsox` are public as soon as the workflow uploads them, also for a candidate whose release is still a draft.

Never move a tag. If a candidate is wrong, delete its draft and tag the next one. The workflow stops if a tag moved while it ran or already has a release.

## License

Your contributions are licensed under the [Apache License 2.0](LICENSE), like the rest of the project.
