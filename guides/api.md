# Management API

Every console feature is also available over HTTP on the management listener.

## Routes

The API requires `Authorization: Bearer <operator token>`. Use the following routes on the management listener.

| Method and path | Purpose |
| --- | --- |
| GET /v1/databases | Agent database availability, DB-IP source flags, build timestamps and update setting |
| GET /v1/resources | Installation-wide resource snapshot and dependency probes for either authenticated role. `cache` and `limits` describe the two Redis servers, `buffer` the event buffer, `collection` the event coverage with its gaps, and `warnings` the active warnings. |
| GET /metrics | Authenticated Prometheus text exposition with fixed service labels |
| GET /v1/session | Check the authenticated role |
| GET /v1/sites/{id}/overview | Traffic aggregates for `window=15m`, `1h`, `24h` or `7d`. Use `compact=true` for status only. `gaps` lists periods with missing events as Unix seconds with a cause. |
| GET /v1/sites/{id}/live | Authenticated server-sent events with rolling ten-second totals and latest alert timestamps |
| GET /v1/sites/{id}/geography | Denials by country for the selected overview window |
| GET or PUT /v1/sites/{id}/schedule | Read schedule and archive list. Operators can send `{"cadence":"daily","deliver":false}` with cadence `off`, `daily` or `weekly`. |
| GET /v1/sites/{id}/archive/{seq} | Saved aggregate report for the selected site |
| GET /v1/sites/{id}/report | Aggregate snapshot for `window=24h` or `window=7d` |
| GET /v1/sites/{id}/bots | Crawler counts for the selected overview window |
| GET /v1/sites/{id}/clients/{reference} | Seven-day activity for a 20-character client reference. Recent IP details require operator access. |
| POST /v1/sites/{id}/lookup | Operator only. Submit `{"address":"192.0.2.1"}` for current local intelligence and a recent client reference when available. |
| GET /v1/sites/{id}/events | Filter denied requests by `country` (two uppercase letters or `unknown`). Other filters include `crawler` (source ID, `all`, `listed` or `unlisted`), `window`, `action`, `route`, `reason`, `q`, `min_ms`, `bucket_end`, `limit` and `before`. Use `action=denied` for blocked and rate-limited traffic. Set `bucket_end` to an inclusive Unix timestamp in milliseconds to retrieve one interval of length `window / 60` ending at that time. Each event includes `revision`, `generation` and `engine`. They are null when unknown, and `revision` is also null when the request was refused before the policy check. |
| GET /v1/sites/{id}/incidents | List active investigations or use `resolved=true` |
| PUT /v1/sites/{id}/incidents/{request_id} | Set `state` to `open`, `reviewing` or `resolved` and supply `note` |
| GET or PUT /v1/sites/{id}/thresholds | Inspect or update the `denied` and `errors` thresholds |
| GET /v1/sites/{id}/audit | Read actions, newest first |
| GET /v1/sites/{id}/bans | List active bans and expiry times |
| GET /v1/sites/{id}/revisions/{revision} | Read a previous policy for comparison or restoration |
| GET /v1/sites | List enrolled hosts and routes |
| GET /v1/feeds | Inspect source URLs, refresh schedules, range counts, expiry and agent confirmation |
| GET /v1/sites/{id} | Read current policy, desired revision, configuration generation and agent heartbeat |
| PUT /v1/sites/{id} | Submit `expected_revision` and the full `policy` from GET. Conflicting edits return 409. Optional `policy.networks` maps `bots`, `vpn`, `proxy`, `malicious` or `tor` to arrays of CIDRs. |
| GET /v1/sites/{id}/revisions | List the last 50 revision numbers and publication times |
| POST /v1/sites/{id}/bans | Supply `address` and `seconds` from 1 to 2,592,000 |
| DELETE /v1/sites/{id}/bans/{address} | Remove that manual ban. Independent network policy still applies. |
