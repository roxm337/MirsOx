# Security policy

## Supported versions

MirsOx is in early development. Security fixes go into `main` and the latest release.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Report a vulnerability

**Do not open a public issue.** Use the [private report form](https://github.com/roxm337/MirsOx/security/advisories/new) instead. Only you and the maintainer can see the report.

Please include:

- the version or commit you tested
- the site configuration and policy involved, with secrets removed
- the exact request or steps, and what you expected to happen
- the effect, such as a rule that can be bypassed or data that becomes visible

Report discrepancies between the [ingress contract](guides/ingress.md) and observed routing, inspection, site isolation or identity handling privately. Include the route class, build and expected decision. Omit live manifests, upstream names, client addresses, certificates and credentials.

Test only systems you own or have permission to test. The local demo is enough to reproduce most problems.

## What happens next

The maintainer confirms the problem, prepares a fix with a regression check and publishes an advisory. You are credited unless you prefer not to be. MirsOx is maintained by one person, so response times vary.

## Scope

Reports in these areas are especially useful:

- requests that reach an origin despite a rule, ban, quota or CRS block that should stop them
- one site's operator or viewer reading or changing another site
- sign-in, session, role or audit log flaws in the console and API
- forged, replayed or rolled-back policies that the agent accepts
- secrets or full client addresses that appear in logs, events or exports

These are documented limits, not vulnerabilities:

- shared operator and viewer tokens work across all sites until you disable them
- the demo uses short-lived self-signed certificates and serves the console over HTTP on loopback
- MirsOx inspects the WebSocket handshake, not the messages that follow
- CRS does not inspect the contents of uploaded files
- CRS rule 942100 refuses some short, ordinary Arabic text until you add an exception
- a CRS exception lets through attacks that only the excepted rule recognizes, in that field
- account activity does not record source addresses or the use of shared tokens
- anyone who controls the Docker host controls MirsOx

A web application firewall reduces risk. It does not replace fixing the application behind it. MirsOx has not had an independent security audit.
