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

The downloader uses conditional HTTP requests where supported, checks response sizes and address ranges, and rejects redirects and unexpected shrinkage. It also rejects a list that covers too much of the Internet in total: 40 million IPv4 addresses for a VPN list, 4 million for a crawler list and 1 million for the others, with matching IPv6 limits. A failed download preserves the last valid data and retries with increasing delays. All sources expire after 48 hours without verification. Proxy, malicious and Tor feeds also expire based on the reported source time or last observed change, allowing 72 hours for the daily list. Counts sum distinct entries within each feed and can overlap between feeds.

On each snapshot change, the agent reads the full JSON file in a background task and hashes each source’s range list. It shares unchanged IPv4 and IPv6 indexes across snapshots and rebuilds only new or modified lists. Group assignments and expiry times come from the new snapshot. Removed sources disappear on swap. If validation fails, the previous snapshot stays in use and its expiry times still apply.

Set `WAF_DISABLED_FEEDS=proxifly,amznuser` to exclude selected IDs or `WAF_FEEDS=0` to clear all downloaded feeds. Recreate the control service after changing its environment. These settings apply across sites. Operator CIDRs and signatures remain active. Review source terms before commercial use. Run one control process per state volume.

The source registry is compiled into the Rust image. Run `docker compose build agent` after changes to Rust code or the registry. The bootstrap job, control service, collector, agent and demo origins share this image and run in separate containers. The console assets are mounted from `control/static`.
