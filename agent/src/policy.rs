use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Arc, LazyLock},
};

use mirsox_agent::{
    Budget, Group, Mode,
    inspection::Inspection,
    rules::{Action, Rule},
};

// Decode straight into numeric intervals. IPv4 entries use eight bytes each.
// Merge overlaps in place, leaving one binary search per relevant list.
#[derive(Default)]
struct Ranges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, prev| {
        if prev.1 < next.0 {
            return false;
        }
        prev.1 = prev.1.max(next.1);
        true
    });
}

impl<'de> Deserialize<'de> for Ranges {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Intervals;
        impl<'de> serde::de::Visitor<'de> for Intervals {
            type Value = Ranges;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list of IP networks")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Ranges, A::Error> {
                let mut ranges = Ranges::default();
                while let Some(net) = seq.next_element::<IpNet>()? {
                    // Clients with an IPv4 address never appear in the IPv6 notation for it.
                    let net = match net {
                        IpNet::V6(n) if n.prefix_len() >= 96 => n
                            .network()
                            .to_ipv4_mapped()
                            .and_then(|v4| ipnet::Ipv4Net::new(v4, n.prefix_len() - 96).ok())
                            .map_or(net, IpNet::V4),
                        other => other,
                    };
                    match net {
                        IpNet::V4(n) => ranges.v4.push((n.network().into(), n.broadcast().into())),
                        IpNet::V6(n) => ranges.v6.push((n.network().into(), n.broadcast().into())),
                    }
                }
                merge(&mut ranges.v4);
                merge(&mut ranges.v6);
                Ok(ranges)
            }
        }
        deserializer.deserialize_seq(Intervals)
    }
}

impl Ranges {
    fn contains(&self, ip: IpAddr) -> bool {
        fn matches<T: Ord>(ranges: &[(T, T)], ip: T) -> bool {
            let after = ranges.partition_point(|r| r.0 <= ip);
            after > 0 && ranges[after - 1].1 >= ip
        }
        match ip {
            IpAddr::V4(v) => matches(&self.v4, v.into()),
            IpAddr::V6(v) => matches(&self.v6, v.into()),
        }
    }
}

#[derive(Deserialize)]
struct FeedInput<'a> {
    group: Group,
    #[serde(borrow)]
    ranges: &'a serde_json::value::RawValue,
    updated: u64,
    expires: Option<u64>,
}

struct Feed {
    name: String,
    digest: [u8; 32],
    ranges: Arc<Ranges>,
    updated: u64,
    expires: Option<u64>,
}

pub struct Feeds {
    by_group: HashMap<Group, Vec<Feed>>,
    pub versions: String,
}

impl Feeds {
    pub fn empty() -> Self {
        Self {
            by_group: HashMap::new(),
            versions: "{}".into(),
        }
    }

    pub fn refresh(&self, json: &str) -> serde_json::Result<Self> {
        let feeds: HashMap<String, FeedInput<'_>> = serde_json::from_str(json)?;
        let previous: HashMap<_, _> = self
            .by_group
            .values()
            .flatten()
            .map(|feed| (feed.name.as_str(), feed))
            .collect();
        let mut by_group = HashMap::<_, Vec<_>>::new();
        let mut versions = HashMap::new();
        for (name, input) in feeds {
            // A publisher can change ranges without changing its timestamp.
            // Only reuse the parsed intervals, never freshness or group metadata.
            let raw = input.ranges.get();
            let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
            let ranges = match previous.get(name.as_str()) {
                Some(old) if old.digest == digest => Arc::clone(&old.ranges),
                _ => Arc::new(serde_json::from_str(raw)?),
            };
            versions.insert(name.clone(), input.updated);
            by_group.entry(input.group).or_default().push(Feed {
                name,
                digest,
                ranges,
                updated: input.updated,
                expires: input.expires,
            });
        }
        if let Some(bots) = by_group.get_mut(&Group::Bots) {
            bots.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(Self {
            by_group,
            versions: serde_json::to_string(&versions)?,
        })
    }
}

#[derive(Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub defense: mirsox_agent::Defense,
    #[serde(default)]
    pub rules: Vec<Rule>,
    pub revision: u64,
    pub quotas: HashMap<String, Budget>,
    filters: HashMap<Group, Mode>,
    networks: HashMap<Group, Ranges>,
    #[serde(default)]
    pub crs: Inspection,
    #[serde(default = "mirsox_agent::one")]
    confirmations: u8,
}

#[derive(Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub inventory: HashMap<String, HashMap<String, mirsox_agent::Route>>,
    #[serde(default)]
    pub trials: HashMap<String, crate::trial::Trial>,
    pub generation: String,
    pub sites: HashMap<String, Policy>,
}

impl Snapshot {
    /// The CRS settings for nginx: `shop` with the exceptions of a site, and `shop.api` for
    /// a route that is only observed.
    pub fn exceptions(&self) -> BTreeMap<String, String> {
        let mut settings = BTreeMap::new();
        for (site, policy) in &self.sites {
            settings.insert(site.clone(), policy.crs.settings());
            for route in policy.quotas.keys() {
                settings.insert(format!("{site}.{route}"), policy.crs.observation(route));
            }
        }
        settings.retain(|_, text| !text.is_empty());
        settings
    }
}

static BOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
    r"(?i-u)\b(?:[a-z0-9_]*(?:bot|crawler|spider|scraper)|googleother|facebookexternalhit|",
    r"chatgpt-user|censysinspect|headlesschrome|phantomjs|scrapy|selenium|playwright|puppeteer)\b|",
    r"^\s*(?:curl|wget|python-requests|python-urllib|python-httpx|aiohttp|go-http-client|",
    r"libwww-perl|httpclient|node-fetch|axios|undici|postmanruntime)(?:[/\s]|$)"
)).unwrap()
});

pub enum Match {
    Deny(Group),
    Allow(&'static str),
}

pub struct Verdict<'a> {
    pub result: Match,
    /// The published crawler list, even if another filter decides.
    pub crawler: Option<&'a str>,
    /// The other lists that matched, one entry per filter up to the one that blocks.
    pub listed: Vec<Vec<&'a str>>,
}

impl Feed {
    fn fresh(&self, now: u64) -> bool {
        now.checked_sub(self.updated)
            .is_some_and(|age| age < 48 * 3600)
            && self.expires.is_none_or(|until| now < until)
    }
    fn matches(&self, ip: IpAddr, now: u64) -> bool {
        self.fresh(now) && self.ranges.contains(ip)
    }
}

impl Feeds {
    pub fn active_count(&self, now: u64) -> usize {
        self.by_group
            .values()
            .flatten()
            .filter(|f| f.fresh(now))
            .count()
    }
    pub fn lookup(&self, ip: IpAddr, now: u64) -> Vec<&str> {
        let mut names: Vec<_> = self
            .by_group
            .values()
            .flatten()
            .filter(|feed| feed.matches(ip, now))
            .map(|feed| feed.name.as_str())
            .collect();
        names.sort_unstable();
        names
    }

    pub fn crawler(&self, ip: IpAddr, now: u64) -> Option<&str> {
        self.by_group
            .get(&Group::Bots)?
            .iter()
            .find(|f| f.matches(ip, now))
            .map(|f| f.name.as_str())
    }
}

pub struct Request<'a> {
    pub geo: &'a mirsox_agent::geo::Geo,
    pub route: &'a str,
    pub method: &'a str,
    pub paths: &'a mirsox_agent::paths::Paths,
    /// The path as sent, decoded once.
    pub path: &'a [u8],
    /// The path that the origin serves for it.
    pub normal: &'a [u8],
    pub content_type: &'a str,
    pub accept: &'a str,
    pub agent: &'a str,
    pub ip: IpAddr,
    pub now: u64,
}

impl Policy {
    #[cfg(test)]
    pub fn matching_rule(&self, req: &Request, feeds: &Feeds) -> Option<&Rule> {
        Self::select(&self.rules, req, feeds)
    }

    pub fn select<'a>(rules: &'a [Rule], req: &Request, feeds: &Feeds) -> Option<&'a Rule> {
        let media = |value: &str, target: &str| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case(target)
        };
        let country = std::cell::OnceCell::new();
        let asn = std::cell::OnceCell::new();
        let mut first = None;
        for r in rules {
            if !r.applies_to(req.route, req.method, req.now)
                || r.network.is_some_and(|net| !net.contains(&req.ip))
                || r.path.as_ref().is_some_and(|p| {
                    !req.paths.covers(p, req.path) && !req.paths.covers(p, req.normal)
                })
                || r.content_type
                    .as_ref()
                    .is_some_and(|v| !media(req.content_type, v))
                || r.accept
                    .as_ref()
                    .is_some_and(|v| !req.accept.split(',').any(|item| media(item, v)))
                || r.user_agent
                    .as_ref()
                    .is_some_and(|v| !req.agent.contains(v))
                || r.country.as_deref().is_some_and(|code| {
                    *country.get_or_init(|| req.geo.country(req.ip)) != Some(code)
                })
                || r.asn
                    .is_some_and(|n| *asn.get_or_init(|| req.geo.asn(req.ip)) != Some(n))
                || r.bot_source.as_ref().is_some_and(|name| {
                    !feeds
                        .by_group
                        .get(&Group::Bots)
                        .into_iter()
                        .flatten()
                        .any(|f| &f.name == name && f.matches(req.ip, req.now))
                })
            {
                continue;
            }
            if r.action == Action::Block {
                return Some(r);
            }
            first.get_or_insert(r);
        }
        first
    }

    pub fn classify<'a>(
        &self,
        ip: IpAddr,
        agent: &str,
        feeds: &'a Feeds,
        now: u64,
        skip: Option<Group>,
    ) -> Verdict<'a> {
        let mut source = None;
        let mut listed = Vec::new();
        let mut reason = "allow";
        for group in [
            Group::Bots,
            Group::Vpn,
            Group::Proxy,
            Group::Tor,
            Group::Malicious,
        ] {
            let Some(mode) = self.filters.get(&group) else {
                continue;
            };
            if Some(group) == skip || matches!(mode, Mode::Off) {
                continue;
            }
            // Preserve the crawler attribution if another filter wins the decision.
            let local = self
                .networks
                .get(&group)
                .is_some_and(|net| net.contains(ip));
            let mut confirmed = true;
            let matches = if group == Group::Bots {
                source = feeds.crawler(ip, now);
                local || source.is_some() || BOT.is_match(agent)
            } else {
                let mut names: Vec<_> = feeds
                    .by_group
                    .get(&group)
                    .into_iter()
                    .flatten()
                    .filter(|f| f.matches(ip, now))
                    .map(|f| f.name.as_str())
                    .collect();
                names.sort_unstable();
                // The operator's own ranges need no second opinion.
                if group == Group::Malicious && !local {
                    let publishers = mirsox_agent::sources::publishers(&names);
                    confirmed = publishers >= usize::from(self.confirmations);
                }
                let found = !names.is_empty();
                if found {
                    listed.push(names);
                }
                local || found
            };
            if matches {
                if matches!(mode, Mode::Block) && confirmed {
                    return Verdict {
                        result: Match::Deny(group),
                        crawler: source,
                        listed,
                    };
                }
                reason = match group {
                    Group::Bots => "observe-bots",
                    Group::Vpn => "observe-vpn",
                    Group::Proxy => "observe-proxy",
                    Group::Tor => "observe-tor",
                    Group::Malicious => "observe-malicious",
                };
            }
        }
        Verdict {
            result: Match::Allow(reason),
            crawler: source,
            listed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_boundaries_and_nested_prefixes() {
        let ranges: Ranges =
            serde_json::from_str(r#"["192.0.2.0/24","192.0.2.64/28","2001:db8::/64","::1/128"]"#)
                .unwrap();
        for address in ["192.0.2.0", "192.0.2.255", "2001:db8::1", "::1"] {
            assert!(ranges.contains(address.parse().unwrap()));
        }
        for address in ["192.0.1.255", "192.0.3.0", "2001:db8:0:1::", "::2"] {
            assert!(!ranges.contains(address.parse().unwrap()));
        }
    }

    #[test]
    fn refresh_reuses_only_unchanged_intervals() {
        let old = Feeds::empty()
            .refresh(
                r#"{
            "a":{"group":"bots","updated":100,"ranges":["192.0.2.0/24"]},
            "b":{"group":"vpn","updated":100,"ranges":["2001:db8::1/128"]},
            "removed":{"group":"proxy","updated":100,"ranges":["192.0.2.0/24"]}
        }"#,
            )
            .unwrap();
        let next = old
            .refresh(
                r#"{
            "a":{"group":"proxy","updated":110,"expires":120,"ranges":["192.0.2.0/24"]},
            "b":{"group":"vpn","updated":100,"ranges":["2001:db8::2/128"]}
        }"#,
            )
            .unwrap();
        assert!(Arc::ptr_eq(
            &old.by_group[&Group::Bots][0].ranges,
            &next.by_group[&Group::Proxy][0].ranges
        ));
        assert!(!Arc::ptr_eq(
            &old.by_group[&Group::Vpn][0].ranges,
            &next.by_group[&Group::Vpn][0].ranges
        ));
        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(old.crawler(ip, 115), Some("a"));
        assert_eq!(next.crawler(ip, 115), None);
        assert_eq!(next.lookup(ip, 119), ["a"]);
        assert!(next.lookup(ip, 120).is_empty());
        assert!(next.lookup("2001:db8::1".parse().unwrap(), 115).is_empty());
        assert_eq!(next.lookup("2001:db8::2".parse().unwrap(), 115), ["b"]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&next.versions).unwrap(),
            serde_json::json!({"a":110,"b":100})
        );
    }

    #[test]
    fn invalid_replacement_keeps_prior_index_usable() {
        let old = Feeds::empty()
            .refresh(r#"{"a":{"group":"bots","updated":100,"ranges":["192.0.2.0/24"]}}"#)
            .unwrap();
        assert!(
            old.refresh(r#"{"a":{"group":"bots","updated":101,"ranges":["invalid"]}}"#)
                .is_err()
        );
        assert_eq!(old.lookup("192.0.2.1".parse().unwrap(), 101), ["a"]);
        assert_eq!(old.refresh("{}").unwrap().active_count(101), 0);
    }

    #[test]
    fn ranges_in_ipv6_notation_match_ipv4_clients() {
        let ranges: Ranges = serde_json::from_str(
            r#"["::ffff:192.0.2.0/120","::ffff:198.51.100.7/128","2001:db8::/32"]"#,
        )
        .unwrap();
        for (ip, found) in [
            ("192.0.2.9", true),
            ("192.0.3.9", false),
            ("198.51.100.7", true),
            ("198.51.100.8", false),
            ("2001:db8::1", true),
        ] {
            assert_eq!(ranges.contains(ip.parse().unwrap()), found, "{ip}");
        }
    }

    #[test]
    fn malicious_ranges_expire_even_if_the_file_is_not_replaced() {
        let mut policy: Policy = serde_json::from_str(
            r#"{
          "revision":2,"quotas":{},"networks":{},"filters":{"malicious":"block"}
        }"#,
        )
        .unwrap();
        let feeds = Feeds::empty()
            .refresh(
                r#"{
          "sample":{"group":"malicious","updated":100,"expires":120,"ranges":["2001:db8::1/128"]}
        }"#,
            )
            .unwrap();
        let ip = "2001:db8::1".parse().unwrap();
        assert!(matches!(
            policy.classify(ip, "", &feeds, 119, None).result,
            Match::Deny(Group::Malicious)
        ));
        for t in [99, 120] {
            assert!(matches!(
                policy.classify(ip, "", &feeds, t, None).result,
                Match::Allow("allow")
            ));
        }
        policy.filters.insert(Group::Malicious, Mode::Off);
        assert!(matches!(
            policy.classify(ip, "", &feeds, 110, None).result,
            Match::Allow("allow")
        ));
    }

    #[test]
    fn overlapping_signals_and_feed_expiry() {
        let policy: Policy = serde_json::from_str(
            r#"{
            "revision":1,"quotas":{},"networks":{"proxy":["192.0.2.0/24"]},
            "filters":{"bots":"observe","vpn":"block","proxy":"off","tor":"off"}
        }"#,
        )
        .unwrap();
        let feeds = Feeds::empty()
            .refresh(
                r#"{
            "google":{"group":"bots","updated":100,"ranges":["192.0.2.5/32"]},
            "vpn4":{"group":"vpn","updated":100,"ranges":["192.0.2.5/32"]}
        }"#,
            )
            .unwrap();
        let ip = "192.0.2.5".parse().unwrap();
        let verdict = policy.classify(ip, "ExampleBot", &feeds, 101, None);
        assert!(matches!(verdict.result, Match::Deny(Group::Vpn)));
        assert_eq!(verdict.crawler, Some("google"));
        assert_eq!(verdict.listed, [["vpn4"]]);
        assert!(matches!(
            policy
                .classify(ip, "ExampleBot", &feeds, 100 + 48 * 3600, None)
                .result,
            Match::Allow("observe-bots")
        ));
        assert!(matches!(
            policy.classify(ip, "Mozilla/5.0", &feeds, 90, None).result,
            Match::Allow("allow")
        ));
    }

    #[test]
    fn a_block_can_require_independent_publishers() {
        let feeds = Feeds::empty()
            .refresh(
                r#"{
            "blocklist":{"group":"malicious","updated":100,"ranges":["192.0.2.0/30","192.0.2.9/32"]},
            "ipsum":{"group":"malicious","updated":100,"ranges":["192.0.2.1/32"]},
            "cins":{"group":"malicious","updated":100,"expires":150,"ranges":["192.0.2.2/32"]}
        }"#,
            )
            .unwrap();
        let outcome = |confirmations: &str, ip: &str, now| {
            let policy: Policy = serde_json::from_str(&format!(
                r#"{{"revision":1,"quotas":{{}},"networks":{{"malicious":["192.0.2.9/32"]}},
                "filters":{{"malicious":"block"}}{confirmations}}}"#
            ))
            .unwrap();
            let verdict = policy.classify(ip.parse().unwrap(), "", &feeds, now, None);
            match verdict.result {
                Match::Deny(_) => "deny",
                Match::Allow(reason) => reason,
            }
        };
        let two = r#","confirmations":2"#;
        assert_eq!(outcome("", "192.0.2.1", 101), "deny");
        // IPsum republishes Blocklist.de, so both together are one opinion.
        assert_eq!(outcome(two, "192.0.2.1", 101), "observe-malicious");
        assert_eq!(outcome(two, "192.0.2.2", 101), "deny");
        assert_eq!(outcome(two, "192.0.2.2", 150), "observe-malicious");
        // The range that the operator entered.
        assert_eq!(outcome(two, "192.0.2.9", 101), "deny");
        assert_eq!(outcome(two, "192.0.2.10", 101), "allow");
    }

    #[test]
    fn path_rules_follow_the_paths_of_the_origin() {
        let policy: Policy = serde_json::from_str(
            r#"{"revision":1,"quotas":{},"networks":{},"filters":{},
            "rules":[{"id":"deny","action":"block","path":"/Admin"}]}"#,
        )
        .unwrap();
        let geo = mirsox_agent::geo::Geo::open().unwrap();
        let blocked = |paths: &str, path: &str| {
            let paths: mirsox_agent::paths::Paths = serde_json::from_str(paths).unwrap();
            let request = Request {
                geo: &geo,
                route: "pages",
                method: "GET",
                paths: &paths,
                path: path.as_bytes(),
                normal: &paths.normalize(path.as_bytes()).unwrap(),
                content_type: "",
                accept: "",
                agent: "",
                ip: "192.0.2.1".parse().unwrap(),
                now: 1,
            };
            policy.matching_rule(&request, &Feeds::empty()).is_some()
        };
        assert!(blocked("{}", "/Admin/users"));
        for path in ["/admin", "/index.php/Admin", "/Administrator"] {
            assert!(!blocked("{}", path), "{path}");
        }
        let origin = r#"{"ignore_case":true,"aliases":{"/index.php":"/"}}"#;
        for path in ["/admin", "/ADMIN/users", "/Index.php/admin/users"] {
            assert!(blocked(origin, path), "{path}");
        }
        assert!(!blocked(origin, "/index.php/administrator"));
    }
}
