# Management API

Every console feature is also available over HTTP on the management listener.

## Credentials

Send `Authorization: Bearer <token>` with every request except `/v1/login`. Four kinds of token exist.

| Token | Access |
| --- | --- |
| Named session from `/v1/login` | The account's role on each granted site. Expires after one hour. |
| Shared operator token | Every route on every site, while [shared tokens](accounts.md#turn-off-shared-tokens) are on |
| Shared viewer token | Viewer routes on every site, while shared tokens are on |
| [Metrics credential](operations.md#prometheus) | GET /metrics and nothing else |

A missing, unknown or expired token gets a 401. Every route except /metrics treats the metrics credential as unknown. A valid token without the required role gets a 403. The listener answers 400 for any hostname not listed in [`WAF_CONSOLE_HOSTS`](accounts.md#reach-the-console-from-another-computer).

## Installation routes

| Method and path | Who | Purpose |
| --- | --- | --- |
| GET /v1/login | Anyone | Whether shared tokens are on |
| POST /v1/login | Anyone | Exchange `name`, `password` and `code` for a session `token` |
| GET /v1/session | Any role | The current role, or the account name and its grants |
| DELETE /v1/session | Any role | Sign out a named session |
| GET /v1/sites | Any role | Hosts and routes of the sites you can access |
| GET /v1/feeds | Any role | Inspect source URLs, publishers, refresh schedules, range counts, quality, expiry and agent confirmation. `waiting` names lists with an unreviewed change. |
| POST /v1/feeds/{source} | Operator on every site | [Decide about a list](ip-intelligence.md#review-an-abnormal-change) with a `note` and an `action`: `accept`, `reject` or `restore` with the `version` from `review`, or `suspend` or `resume`. A version that changed meanwhile returns 409. |
| GET /v1/databases | Any role on every site | Agent database availability, DB-IP source flags, build timestamps and update setting |
| GET /v1/resources | Any role on every site | Installation-wide resource snapshot and dependency probes. `cache` and `limits` describe the two Redis servers, `buffer` the event buffer, `collection` the event coverage with its gaps, and `warnings` the active warnings. |
| GET /metrics | Any role on every site, or the metrics credential | Prometheus text exposition with fixed service labels |
| GET /v1/access | Operator on every site | [Account activity](accounts.md#account-activity), newest first. Use `before` with a `seq` value for older entries. |

## Site routes

The first two rows give the whole path. Every other path starts with `/v1/sites/{id}`. Operators can use every route on their sites.

| Method and path | Who | Purpose |
| --- | --- | --- |
| GET /v1/sites/{id} | Viewer | Read current policy, desired revision, configuration generation and agent heartbeat. `exceptions.state` is `applied` when nginx runs the CRS exceptions of the policy, or `pending`, `failed` or `unknown`. `exceptions.unknown_rules` lists rules that the installed CRS version does not have. `certificate_ends` is the Unix time in seconds at which the certificate that visitors get ends. |
| PUT /v1/sites/{id} | Operator | Submit `expected_revision` and the full `policy` from GET. Conflicting edits return 409. Optional `policy.networks` maps `bots`, `vpn`, `proxy`, `malicious` or `tor` to arrays of CIDRs, `policy.crs` holds [CRS exceptions](policies.md#correct-a-false-block) and [observed routes](policies.md#observe-crs-on-a-route), and `policy.confirmations` is the number of [independent publishers](ip-intelligence.md#judge-a-list) from 1 to 3. |
| GET /trial | Viewer | The [active trial](policies.md#observe-new-block-rules-live), or null. A null report means no fresh heartbeat for this trial. |
| POST /trial | Operator | Start with `{"action":"start","draft":{"expected_revision":1,"policy":…}}` using the full draft. Stop with `{"action":"stop","token":"…"}` using the trial identifier. Concurrent edits return 409. |
| POST /trial/canary | Operator | Begin a [5% canary](policies.md#roll-out-a-block-rule-gradually) with the current shadow identifier and approval reason, e.g. `{"token":"745","note":"Reviewed the login route"}`. Fetch the new identifier with GET /trial. |
| POST /trial/promote | Operator | Supply the current canary identifier and a reason in the same format. Creates a policy revision with the approved additions. Either approval returns 409 on stale or insufficient evidence. |
| POST /preview | Operator | Send the same full draft and expected revision as PUT. Returns the sample size, evaluation time, custom block differences by route, and per-rule matches and missing evidence for both revisions. See [Preview changes](policies.md#preview-changes-before-publishing). A stale revision returns 409, invalid policy 422 and busy preview slots 503. |
| GET /revisions | Viewer | List the last 50 revision numbers and publication times |
| GET /revisions/{revision} | Viewer | Read a previous policy for comparison or restoration, fitted to the current routes. `route_changes` lists the differences. If `restorable` is false, it gives the reason and `policy` is the stored text. |
| PUT /profile | Operator | Set the display `name` and `team`. Send the current profile `revision`. Conflicting edits return 409. |
| GET /overview | Viewer | Traffic aggregates for `window=15m`, `1h`, `24h` or `7d`. Use `compact=true` for status only. `gaps` lists periods with missing events as Unix seconds with a cause. |
| GET /live | Viewer | Server-sent events with rolling ten-second totals and latest alert timestamps |
| GET /live-snapshot | Viewer | One sample in the same format as a live update |
| GET /geography | Viewer | Denials by country for the selected overview window |
| GET /schedule | Viewer | Read the report schedule and archive list |
| PUT /schedule | Operator | Send `{"cadence":"daily","deliver":false}` with cadence `off`, `daily` or `weekly` |
| GET /archive/{seq} | Viewer | Saved aggregate report for the selected site |
| GET /report | Viewer | Aggregate snapshot for `window=24h` or `window=7d` |
| GET /endpoints | Viewer | [API inventory](sites.md#api-inventory) for the current generation. Use `window=15m`, `1h` (default), `24h` or `7d`. `unknown` is a subset of `classified`. `unavailable` counts events without a usable classification. Each entry includes the route, template, optional owner, registration status, request counts by method, media and HTTP status class, and last seen in Unix milliseconds. `contract` is reserved and currently null. |
| GET /bots | Viewer | Crawler counts for the selected overview window |
| GET /clients/{reference} | Viewer | Seven-day activity for a 20-character client reference. Recent IP details require operator access. |
| POST /lookup | Operator | Submit `{"address":"192.0.2.1"}` for current local intelligence and a recent client reference when available |
| GET /events | Viewer | Filter denied requests by `country` (two uppercase letters or `unknown`). Other filters include `crawler` (source ID, `all`, `listed` or `unlisted`), `window`, `action`, `route`, `reason`, `q`, `min_ms`, `bucket_end`, `limit` and `before`. Use `action=denied` for blocked and rate-limited traffic. Set `bucket_end` to an inclusive Unix timestamp in milliseconds to retrieve one interval of length `window / 60` ending at that time. Each event includes `revision`, `generation` and `engine`. They are null when unknown, and `revision` is also null when the request was refused before the policy check. Exact client addresses require operator access. |
| GET /inspection | Viewer | CRS matches by rule, route and field for the selected overview window, up to 50 rows. Requests can appear in several rows. Field names require operator access. |
| GET /feeds | Viewer | Matches of each IP list on this site since the agent started, and reported mistakes |
| POST /feeds/reports | Operator | Report a wrong match with `source`, `address` and `note`. Returns 409 if the list does not contain the address now, or if the client was already reported. MirsOx recognizes a client only while this site has recent traffic from it. Reports about other addresses are counted each time. |
| GET /feeds/{source}/preview | Viewer | Compare recent clients of this site with the held version, or with the one in `version` |
| GET /incidents | Viewer | List active investigations or use `resolved=true` |
| PUT /incidents/{request_id} | Operator | Set `state` to `open`, `reviewing` or `resolved` and supply `note` and `expected_revision` |
| GET /thresholds | Viewer | Inspect the `denied` and `errors` thresholds |
| PUT /thresholds | Operator | Update the thresholds |
| GET /audit | Operator | Read actions on this site, newest first |
| GET /bans | Operator | List active bans and expiry times |
| POST /bans | Operator | Supply `address` and `seconds` from 1 to 2,592,000 |
| DELETE /bans/{address} | Operator | Lift any active ban on that address, manual or automatic. Independent network policy still applies. |

## Edit an incident safely

Incidents and events include `incident_revision`. Send that value back as `expected_revision`, or 0 to open a new incident. If someone else saved the incident first, the API returns 409 and keeps their version. Read the incident again before you retry.

The field is optional so that clients written for v0.1.2 keep working. Without it, the last write replaces the earlier note.
