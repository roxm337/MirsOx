# Write security policies

![Security policies page with network filters and route limits](../.github/assets/policies.png)

Firewall rules, exceptions, browser checks and automatic bans. Start every new control in **Observe**, review the matches, then enforce it.

## Preview changes before publishing

In **Security policies**, edit a firewall rule, review your changes and select **Preview firewall rules**. Operators can also preview a revision before restoring it. The preview compares the latest saved rules and the draft against the same set of up to 2,000 recorded events from this site. Both use the current time for expiry. Previewing leaves the policy, bans, challenge tickets and quotas alone.

- **New** counts requests matching a draft block and no saved block.
- **Removed** counts requests matching a saved block and no draft block.
- **Unchanged** means the custom block result stays the same. A different rule may match.
- **Unknown** means the available evidence cannot establish both results. Expand the rule details to see which fields are missing.

For example, a POST rule on the login route can be evaluated using route and method. Adding a user agent condition makes matching login POSTs uncertain. Other routes can still be ruled out. A known block takes precedence over uncertain matches. Individual rule counts can overlap and include matches that another rule would supersede.

Events without a policy revision, a matching configuration generation or a current route count as unknown. Country is available only on some denied traffic. The preview does not reconstruct client addresses, paths, headers, crawler memberships or ASNs. Collection gaps can skew the sample. Other protections such as CRS, quotas, bans and built-in filters can change the final decision. Review uncertain changes in Observe mode before enforcement.

## Observe new block rules live

Append one to eight **Block** rules to the end of the current list. Keep the rest of the policy unchanged. In **Review changes**, select **Observe live for 15 minutes**. The draft becomes a signed trial on this site. The current policy and its revision stay in effect. Starting or stopping requires operator access and is audited. Publishing a revision, changing the deployment generation or reaching the deadline ends the trial.

The agent checks only requests its normal controls would allow. It evaluates the additions in order and counts the first matching rule and route. This includes transient metadata such as the path and headers that historical preview cannot use. No request content is copied into the report. These counts describe policy checks, not confirmed origin arrivals. No extra quota, ban, ticket or webhook operation runs for a sample.

Reports refresh through the agent heartbeat and expire after ten seconds without an update. Counts restart with the agent. Saturation, incomplete inputs and counter contention can skip samples. The skipped count excludes traffic rejected before evaluation. A missing report is not evidence of zero impact. Use **Stop trial** to end observation early. The agent reloads signed changes asynchronously.

## Roll out a block rule gradually

1. Start a live shadow and review the sample size, matches and skipped requests. A sample can contain no matches. Check that the traffic represents the clients you want to protect.
2. Choose **Review 5% canary**. Confirm the site and exact additions, enter a reason and choose **Start 5% canary**. The agent selects approximately one in twenty clients with a keyed hash specific to this trial and site. A client is an IPv4 address or an IPv6 /64 network. Clients sharing one share a cohort. The actual share of requests may differ considerably from 5%.
3. Monitor the separate canary counters and **Canary block** events. The agent evaluates the trial after normal enforcement. A selected match receives 403, and the original quota check still counts once. A paused trial continues collecting shadow statistics when possible. **Stop trial** removes the additions without editing the saved revision.
4. To publish the additions to every client, choose **Review promotion**, check the rules again, supply a reason and select **Publish for all clients**. Confirm the new applied revision. After promotion use revision history to restore an earlier policy. There is no automatic promotion.

The canary lasts at most 15 minutes. Both approvals require an operator, a sample from the current stage and fresh agent and collector heartbeats after the approval request. A review can take several seconds. Recheck the status before retrying. A different policy revision invalidates the trial. Normal policy publication remains available independently.

### When a canary pauses

The control service checks deployment health about every two seconds. It renews an eight-second authorization only while the gateway is ready, both Redis services and PostgreSQL respond, and agent and collector telemetry is fresh. A change in the missing records, dropped inspection evidence, agent timeouts, queue failures or Redis errors stops renewal. Malformed requests and broken TLS handshakes do not, because any visitor can cause them. Check `waf_gateway_severe_errors_total` yourself before promotion. These counters cover the deployment, so another site's incident can pause the canary. Agent saturation during sampling and an agent restart also pause enforcement.

Detection is asynchronous. A heartbeat can remain fresh for up to ten seconds and the readiness probe for up to twenty seconds. The agent checks the authorization deadline locally even if control is unreachable. A pause affects only the additional blocks. A paused canary cannot be promoted or automatically resumed. Stop it and start a new shadow after recovery. This mechanism does not measure business outcomes or false positives.

## Firewall rules and scoped exceptions

Open **Security policies → Firewall rules → Add rule**. Enter a unique lowercase ID, choose conditions and start in **Observe**. Review the change, publish with a note and check the applied revision. Use **Move up** or **Move down** to change priority. Review matches by rule ID in **Traffic explorer** before switching to **Block**.

Each site supports up to 64 ordered rules. All conditions on a rule must match. The first matching block wins even if an earlier rule observes or exempts traffic. Otherwise only the first matching rule applies. Built-in filters, bans, rate limits and CRS still run. A rule match may therefore accompany a different final decision. Expiration uses UTC and takes effect without republishing.

| Condition | Behavior |
| --- | --- |
| Route and method | Exact configured route ID and original HTTP method |
| Path prefix | Decoded once, matching the path and its children on a segment boundary. For example, `/admin` matches `/admin/logs` and excludes `/administrator`. A path can name a file, such as `/xmlrpc.php`. Letter case counts, and `/index.php/admin` is a different path, unless the site [says otherwise](sites.md#origins-that-serve-one-page-under-several-paths). Check that first if a block rule protects something. The agent receives the escaped path without the query over its private socket. |
| Client IP | IPv4 or IPv6 CIDR checked against the resolved client address. The console converts a single address to a host prefix. |
| User-Agent | Case-sensitive substring, up to 128 printable ASCII characters. This header alone cannot authorize an exception. |
| Content-Type | An explicit media type such as `application/json`, ignoring case and parameters. |
| Accept | Matches an explicit comma-separated media type, ignoring case and parameters including quality weights. Wildcards do not expand. |
| Crawler IP list | Requires membership in the selected unexpired publisher list. A claimed crawler name alone is insufficient. IP membership identifies an address range and does not authenticate the process sending the request. |
| Country and ASN | Optional [local databases](../geoip/README.md). Missing data disables the corresponding controls. |

**Identify monitor** records a named monitoring service. Use the rule ID as the service name, enter a canonical address range controlled by the provider and a case-sensitive User-Agent substring, then optionally restrict the route, method or media type. A match records the rule ID and labels an otherwise allowed decision as Monitoring service. Normal blocks and quotas still apply. Review the provider ranges regularly. This is operator-defined attribution and provides no authentication. The gateway forwards media headers only for matching and excludes them from traffic records.

**Exempt one filter** requires a route, one filter, an owner, an expiry and a client CIDR. For the Bots filter only, a specific published crawler list can supply the address scope. A missing or expired list stops matching. Other filters and custom blocks remain active. For example, this entry under the policy's `rules` array exempts published Google crawler addresses from the bot filter for GET requests on the pages route until the specified Unix timestamp.

```json
{
  "id": "search-crawler",
  "action": "except",
  "route": "pages",
  "method": "GET",
  "bot_source": "google",
  "except": "bots",
  "owner": "site-operations",
  "expires": 1798761600
}
```

Use `observe`, `monitor`, `block` or `except` in the API. The media fields are `content_type` and `accept`. Omit unused conditions. Review all existing rules when replacing a policy through the API. Traffic records include the matched custom rule ID and, when attributed, the crawler list ID. Search either ID in Traffic explorer. Rules and exceptions follow normal revision history and rollback.

## Browser protection

Open **Security policies → Browser protection**. Select dedicated browser routes, choose **Observe**, review the change and publish. Inspect the score and signals in **Traffic explorer** before enabling **Challenge**. Protection defaults to Off on every site. WebSocket routes are excluded. Keep APIs, callbacks and non-browser clients on separate routes.

An example policy field for the demo shop is `"defense": {"mode":"observe","threshold":60,"routes":["pages"],"attack_until":0}`. Thresholds range from 1 to 100. Existing filter and firewall blocks still take priority.

| Signal | Points |
| --- | --- |
| Observed malicious IP, VPN/proxy/Tor, bot, or missing user agent | 60, 35, 25 or 15 respectively, one signal per request |
| At least half or three quarters of the rolling quota already consumed | 25 or 45 respectively |
| Quota refusal on the route within two minutes while scoring | 25 |
| Recent confirmed CRS block for the IP on this site | 40 for five minutes after detection |

Scores stop at 100. CRS history depends on event collection and asynchronous processing. A missing signal can reflect processing delay or an outage. Inspect **Browser challenge** and **Verification required** events to see how the threshold affects visitors.

At or above the threshold in Challenge mode, an HTML GET receives a 403 page that exchanges a single-use, 60-second ticket at the reserved `POST /_waf_verify` endpoint and reloads the page. Other requests requiring verification receive a plain 403. The gateway never replays a submitted body. The check requires JavaScript and cookies. Automated clients can complete it too.

The five-minute `__Host-waf_clearance` cookie is Secure, HttpOnly and SameSite=Lax. It applies across selected routes on one site and is bound to the policy revision, IP and user agent. Bans, quotas and request inspection still apply. The signing key is local to one agent process. Restarting the agent invalidates passes, and multiple independent replicas cannot share them.

**Under Attack** sets the score to 100, requires verification and halves selected route quotas, rounding up. This overrides Off and Observe. Choose 15 minutes, one hour or four hours in the console. The timer starts at review. The API accepts an absolute Unix expiry in seconds up to 24 hours ahead. The agent returns to the configured mode automatically at expiry. Publish with the timer set to Off to end it early.

## Correct a false block

CRS sometimes reads ordinary text as an attack. Rule 942100, for example, takes some short Arabic comments for SQL injection. Add an exception to stop **one rule** from checking **one field** below **one path** of a site. Everything else stays on: other rules still check that field, and the same rule still checks every other field, path and site.

> [!WARNING]
> An exception reduces protection. An attack that only this rule recognizes passes in that field. Fix the smallest case that you can confirm, and remove the exception when you no longer need it.

1. In **Traffic explorer**, open the blocked request. Under the CRS evidence, note the matched rule and not the blocking rule 949110, which only adds up the score.
2. Check that the text is harmless, and open **Correct a false block** and choose **Create exception** for its field. This opens **Security policies** with the rule, the field and the path of the route filled in. If no field is shown, choose **Add exception** there and enter it yourself.
3. Narrow the path, add an owner and a reason, then review the change and publish it.
4. Wait for **Revision applied**. The gateway loads the change within about 20 seconds, and nginx itself confirms it.

| Field | Meaning |
| --- | --- |
| CRS rule | A detection rule from 911000 to 944999. Scoring and setup rules cannot have an exception. A rule that checks only headers, cookies or the path has no field, so an exception for it does nothing. |
| Path and below | `/api/comment` also covers `/api/comment/7`, but not `/api/comments`. Letter case matters, even with [`ignore_case`](sites.md#origins-that-serve-one-page-under-several-paths), and an alias needs its own exception. |
| Field | `comment` or `comment[body]` for a form or query, `json.text` for JSON, `json.items[].note` for the items of a JSON list. Letter case does not matter. A query parameter with the same name, such as `?json.text=`, is covered too. |
| Ends | At most 90 days ahead. ModSecurity checks the date on every request, so an exception ends on time even if the console is off. Publish a later date to renew it. |
| Owner and reason | Shown to everyone who can open the site, and written to the audit log |

Each site can have 20 exceptions. An exception for a JSON list covers its first 50 items. Later items are still checked, and an exception can cover one list level.

**If a change cannot be loaded,** the former exceptions keep working, including one that you just removed. The console shows a notice and sends a [warning](operations.md#warnings). MirsOx keeps trying, and the gateway or agent log has the reason. Without any usable exceptions, CRS blocks as usual. After a CRS upgrade, the console also names exceptions whose rule no longer exists.

**Loading a change** starts new nginx workers. Open requests and WebSockets continue on the old ones, which stay in memory until those connections close. The gateway therefore loads at most one change every 10 seconds.

**Field names** come from the request, so a visitor can choose them. MirsOx keeps up to eight simple names per request and shows them only to operators. It never stores values.

**Security policies → CRS matches** lists the last seven days by rule, route and field, with blocked requests, observed requests and clients. Many clients on one harmless field suggest a false block. One client on many fields suggests an attack.

In the API, exceptions are the `crs` part of a policy. `until` is a Unix time in seconds.

```json
"crs": {
  "exceptions": [
    { "rule": 942100, "path": "/api/comment", "field": "json.text",
      "until": 1801128470, "owner": "sam", "reason": "Arabic comments, case 41" }
  ]
}
```

## Observe CRS on a route

Use this before you put a new application or form behind CRS. The gateway records what CRS would block on the route and lets the request reach your application.

> [!WARNING]
> Real attacks reach the application while CRS only observes. This includes requests with a malformed body, which CRS otherwise refuses. Observe one route rather than the whole site, for as short a time as you can.

1. Go to **Security policies → CRS observation → Observe a route**. Choose the route, an end date, an owner and a reason, then publish.
2. Wait for **Revision applied**. The console shows a notice as long as CRS observes.
3. Under **CRS matches**, choose **Would have blocked**. These requests have the decision **Observed** and the reason **WAF inspection** or **Response inspection**.
4. [Create exceptions](#correct-a-false-block) for harmless requests, then remove the observation.

| Topic | Behavior |
| --- | --- |
| End | At most 7 days ahead. ModSecurity checks the date on every request, so CRS blocks again on time even if the console is off. |
| Still enforced | Bans, quotas, firewall rules, network filters, browser checks and body size limits |
| Automatic bans | Observed requests never count as strikes |
| Browser verification | CRS always blocks on this endpoint, even if the whole site is observed |
| Removed route | The observation goes with the route |

If a change cannot be loaded, the former state stays, as with exceptions. In the API, `route` is optional and means the whole site when it is missing.

```json
"crs": {
  "observe": [
    { "route": "checkout", "until": 1799064000, "owner": "sam", "reason": "New checkout form" }
  ]
}
```

## CRS evidence and automatic bans

In **Traffic explorer**, search for a six-digit rule ID or select **WAF inspection** and open a request. Confirmed inbound CRS blocks show the blocking rule, inbound anomaly score and up to 32 distinct matched rules with categories and severities. A generic inspection response without a matching block record has no strike. Historical events are not backfilled.

The collector matches the site hostname and gateway request ID. It requires an inbound threshold denial (949110 or 949111) and a local inspection 403. It retains at most 4,096 pending requests for up to ten minutes, because a slow client delays the record of its request. When more are waiting, the site with the most pending requests loses its oldest one, so a flood on one site leaves the evidence of others intact. Connector format changes, truncated messages and packet loss can leave evidence incomplete. **System health** counts blocks stored without a rule. Verify attribution with the integration suite after gateway upgrades.

CRS also checks responses for leaked data, such as directory listings or database errors, in text, HTML and XML pages. When it stops one (959100 or 959101), the event is **Blocked** with the reason **Response inspection**, the outbound score and the rules that matched. The event shows status 403, which is what CRS decided. The application had already answered, so the visitor can see another status and receive part of the page, or all of it over HTTP/2. These events do not count as strikes, because the page can be at fault and not the visitor.

Each confirmed request counts once per site and client in a rolling 15-minute window. The event detail shows that count at the time of the request. Bot, reputation, manual ban, rate limit and upstream responses do not add strikes. Automatic bans are **off by default**. Before opting in, verify client attribution and review observed blocks for false positives and shared client addresses.

To enable a site, add this example field inside its `[[sites]]` entry before nested tables, then recreate the stack.

```toml
crs_bans = { threshold = 5, seconds = 60, max_seconds = 900 }
```

The first five strikes in this example trigger a 60-second ban of the IPv4 address or IPv6 /64. Strikes from all addresses in one /64 count together. For each additional five strikes in the window, the duration of a new ban doubles up to 900 seconds. The threshold accepts 2–10,000 and durations accept 1–86,400 seconds with the maximum at least as long as the initial duration. Active bans keep their existing expiry. Check **System health** for the site setting, **IP bans** to review or lift bans and **Audit log** for requested and completed actions. Further attacks during a ban appear in Traffic explorer and add nothing to the audit log.

The control service checks new confirmed blocks every two seconds when any site opts in. It skips historical events at startup and ignores triggers older than 30 seconds. After restart, new blocks can still count earlier strikes inside the 15-minute window. Removing the field stops new automatic bans after redeployment. Existing bans expire normally and lifting one leaves the strike history intact.
