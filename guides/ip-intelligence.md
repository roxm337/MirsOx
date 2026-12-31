# IP intelligence

Where the IP lists come from, how they are checked and how to turn them off.

## Sources

The [source registry](../agent/sources.json) defines 29 HTTPS exports, their IDs, formats, minimum sizes and polling intervals. These are local polling targets. Actual freshness depends on the publisher and network. Sources can overlap, and each site's policy decides how to handle a match.

| Category | Sources | Checks |
| --- | --- | --- |
| Malicious IP reputation | [GreenSnow](https://greensnow.co/), [FireHOL 24h abuse](https://github.com/firehol/blocklist-ipsets), [Blocklist.de](https://www.blocklist.de/en/export.html), [CINS Army](https://cinsscore.com/), [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt), [IPsum level 3](https://github.com/stamparm/ipsum) | 1 min, 5 min, 30 min, 1 h, 12 h and 24 h respectively |
| Public proxies | [Proxifly endpoints](https://github.com/proxifly/free-proxy-list), [Monosans exit IPs](https://github.com/monosans/proxy-list), FireHOL SOCKS and web proxy history | 5 min, 1 h and 10 min respectively |
| Bots and scripted clients | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests), Bing, [Apple](https://support.apple.com/en-us/119829), [DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot), [Common Crawl](https://commoncrawl.org/ccbot), [Amazon](https://developer.amazon.com/amazonbot), [OpenAI](https://developers.openai.com/api/docs/bots), [Anthropic](https://support.claude.com/en/articles/8896518-does-anthropic-crawl-data-from-the-web-and-how-can-site-owners-block-the-crawler) and [Perplexity](https://docs.perplexity.ai/guides/bots) | 6 h |
| Tor and VPN | Tor Project exits and X4BNet IPv4/IPv6 | 30 min and 6 h respectively |

**Malicious IP reputation** defaults to **Observe**, including on existing sites. Review matches in Traffic explorer before choosing **Block** in Security policies. A block applies on a match from any enabled list in that category. Existing bot and proxy modes also apply to the new lists. Bot ranges include legitimate search crawlers and user-requested page fetches. Shared addresses and reused IPs can cause false positives. An endpoint may differ from its proxy's exit address. An observed event records one reason even if several categories match.

Use **IP intelligence** to filter by group, check the source date when available and see when the agent last confirmed a verified snapshot. A cached source continues to apply until expiration. Unconfirmed means the control service is waiting for a matching heartbeat. Management polls every five seconds. The agent checks for new snapshots every 500 ms and reports its loaded versions every two seconds.

The downloader uses conditional HTTP requests where supported, checks response sizes and address ranges, and rejects redirects. It also rejects a list that covers too much of the Internet in total: 40 million IPv4 addresses for a VPN list, 4 million for a crawler list and 1 million for the others, with matching IPv6 limits. A failed download preserves the last valid data and retries with increasing delays. All sources expire after 48 hours without verification. Proxy, malicious and Tor feeds also expire based on the reported source time or last observed change, allowing 72 hours for the daily list. Counts sum distinct entries within each feed and can overlap between feeds.

## Judge a list

Open **IP intelligence → Details** to see what a list adds.

| Figure | Meaning |
| --- | --- |
| Coverage | IPv4 addresses and IPv6 /64 networks, each counted once |
| On no other list | Entries that no other list of the same group touches |
| Confirmed by another publisher | Entries that an independent publisher lists too. IPsum republishes Blocklist.de, CINS Army, Emerging Threats and GreenSnow, so an address on IPsum and one of those has one publisher. |
| Requests matched on this site | Since the agent started. Checks stop at the first filter that blocks, so later filters can match more. |
| Mistakes reported on this site | See below |

The overlap shows entries and not a reason. Lists can agree because one copies the other without saying so. MirsOx only knows the copies that the registry names in `includes`. The license is what the publisher states next to the data. Where none is stated, check the terms of the publisher.

**Require a second opinion.** Under **Security policies → Malicious IP confirmations**, choose how many independent publishers must list an address before the malicious IP filter blocks it. With fewer, the match is only observed. The default is one. Your own ranges always block. The setting belongs to one site and applies only to the malicious group.

**Report a wrong match.** When **IP lookup** shows a list that names a legitimate client, choose **Report a wrong match**. The report counts for that list and site, appears in the audit log and is kept for 90 days without the address. It changes no traffic. To let the client through, add a [filter exception](policies.md#firewall-rules-and-scoped-exceptions).

## Review an abnormal change

MirsOx compares every download with the version that applies. It holds the new version back in these cases:

| Reason | Bots and VPN | Malicious, proxy and Tor |
| --- | --- | --- |
| Growth | Over 3 times the entries, and at least 200 (bots) or 1,000 (VPN) more | Over 3 times the entries, and at least 1,000 more |
| Coverage | Over 4 times the addresses, and at least 65,536 IPv4 addresses or an IPv6 /32 more | Over 4 times the addresses, and at least 5,000 IPv4 addresses or 1,000 IPv6 networks more |
| Shrinkage | Under a quarter of the entries | The same |
| Replacement | Less than half of the former entries are left | Less than a tenth are left. Not checked for proxies, which change within hours. |

Replacement is only checked when the last download was recent, because every list changes over days. The first download of a list has nothing to be compared with.

While a version is held, the former one applies until it expires. A held version never applies by waiting, except a smaller list after the former one has expired. A normal download ends the review by itself. The console, the audit log of every site and the [`ip_lists` warning](operations.md#warnings) report a held version.

Operators on **every site** can decide, because the lists are shared. Each decision needs a reason and appears in the audit log of every site.

1. Open **Details** and read what changed.
2. Choose **Check recent clients**. It counts how many clients of the last hour the new version would match on the selected site. A list can still name clients who did not visit in that hour.
3. Choose **Accept new version** or **Keep former list**. After you keep the former list, similar downloads raise no new question.

**Restore a former version** if an accepted list turns out to be wrong. MirsOx keeps up to five versions of each list for a week: the last one, and older ones at least six hours apart. A restored version applies for a day before downloads start again. If the publisher still sends the wrong list then, it applies again unless the change is abnormal.

**Suspend a list** to stop using it on every site until you resume it. This survives a restart of the control service. It is kept in the `state` volume and not in a [backup](operations.md#backup-and-disaster-recovery), so use `WAF_DISABLED_FEEDS` to turn a list off for good.

## How the agent loads lists

On each snapshot change, the agent reads the full JSON file in a background task and hashes each source’s range list. It shares unchanged IPv4 and IPv6 indexes across snapshots and rebuilds only new or modified lists. Group assignments and expiry times come from the new snapshot. Removed sources disappear on swap. If validation fails, the previous snapshot stays in use and its expiry times still apply.

Set `WAF_DISABLED_FEEDS=proxifly,amznuser` to exclude selected IDs or `WAF_FEEDS=0` to clear all downloaded feeds. Recreate the control service after changing its environment. These settings apply across sites. Operator CIDRs and signatures remain active. Review source terms before commercial use. Run one control process per state volume.

The source registry is compiled into the Rust image. Run `docker compose build agent` after changes to Rust code or the registry. The bootstrap job, control service, collector, agent and demo origins share this image and run in separate containers. The console assets are mounted from `control/static`.
