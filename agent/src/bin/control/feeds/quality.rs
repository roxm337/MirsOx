//! What each list adds. An entry that other lists repeat is not a second opinion, and a
//! list that covers many addresses is not a better one.
use super::*;
use mirsox_agent::sources::publishers;

/// The merged address ranges of one list, by family.
pub struct Index([Vec<(u128, u128)>; 2]);

fn interval(net: &IpNet) -> (usize, u128, u128) {
    match net {
        IpNet::V4(n) => (
            0,
            u32::from(n.network()).into(),
            u32::from(n.broadcast()).into(),
        ),
        IpNet::V6(n) => (1, n.network().into(), n.broadcast().into()),
    }
}

fn merge(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let overlaps = next.0 <= last.1;
        if overlaps {
            last.1 = last.1.max(next.1);
        }
        overlaps
    });
    ranges
}

fn size(ranges: &[(u128, u128)]) -> u128 {
    let sizes = ranges.iter().map(|(first, last)| last - first + 1);
    sizes.fold(0, u128::saturating_add)
}

impl Index {
    pub fn new(ranges: &[IpNet]) -> Self {
        let mut families = [Vec::new(), Vec::new()];
        for net in ranges {
            let (family, first, last) = interval(net);
            families[family].push((first, last));
        }
        Self(families.map(merge))
    }

    pub fn touches(&self, net: &IpNet) -> bool {
        let (family, first, last) = interval(net);
        let ranges = &self.0[family];
        let after = ranges.partition_point(|r| r.0 <= last);
        after > 0 && ranges[after - 1].1 >= first
    }

    pub fn v4_addresses(&self) -> u64 {
        size(&self.0[0]) as u64
    }

    /// One IPv6 client usually has a whole /64, so count those.
    pub fn v6_networks(&self) -> u64 {
        let networks = self.0[1].iter().map(|(a, b)| (a >> 64, b >> 64)).collect();
        size(&merge(networks)).try_into().unwrap_or(u64::MAX)
    }
}

#[derive(Clone, Serialize)]
pub struct Quality {
    v4_addresses: u64,
    v6_networks: u64,
    /// Entries by prefix length.
    prefixes: BTreeMap<String, usize>,
    /// Entries that no other list of the same group touches.
    unique: usize,
    /// Entries that an independent publisher lists as well.
    confirmed: usize,
    /// Entries that each other list of the group touches.
    overlap: BTreeMap<String, usize>,
}

pub fn measure(cache: &Cache, t: u64) -> BTreeMap<String, Quality> {
    let lists: Vec<_> = cache
        .iter()
        .filter(|(_, feed)| feed.expires > t)
        .map(|(name, feed)| (name.as_str(), feed, Index::new(&feed.ranges)))
        .collect();
    let mut result = BTreeMap::new();
    for (name, feed, index) in &lists {
        let others: Vec<_> = lists
            .iter()
            .filter(|(other, f, _)| other != name && f.group == feed.group)
            .collect();
        let mut quality = Quality {
            v4_addresses: index.v4_addresses(),
            v6_networks: index.v6_networks(),
            prefixes: BTreeMap::new(),
            unique: 0,
            confirmed: 0,
            overlap: BTreeMap::new(),
        };
        for net in feed.ranges.iter() {
            let family = if net.addr().is_ipv4() { "IPv4" } else { "IPv6" };
            let prefix = format!("{family} /{}", net.prefix_len());
            *quality.prefixes.entry(prefix).or_default() += 1;
            let mut names = vec![*name];
            for (other, _, index) in &others {
                if index.touches(net) {
                    names.push(other);
                    *quality.overlap.entry((*other).into()).or_default() += 1;
                }
            }
            if names.len() == 1 {
                quality.unique += 1;
            } else if publishers(&names) > 1 {
                quality.confirmed += 1;
            }
        }
        result.insert((*name).into(), quality);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(ranges: &[&str]) -> Vec<IpNet> {
        ranges.iter().map(|r| r.parse().unwrap()).collect()
    }

    #[test]
    fn coverage_counts_each_address_once() {
        let index = Index::new(&nets(&[
            "8.8.8.0/24",
            "8.8.8.128/25",
            "8.8.9.1/32",
            "2600::/64",
            "2600::1/128",
            "2600:0:0:4::/62",
        ]));
        assert_eq!((index.v4_addresses(), index.v6_networks()), (257, 5));
        for (net, touches) in [
            ("8.8.8.200/32", true),
            ("8.8.0.0/16", true),
            ("8.8.9.0/32", false),
            ("2600::ffff/128", true),
            ("2600:0:0:8::/64", false),
        ] {
            assert_eq!(index.touches(&net.parse().unwrap()), touches, "{net}");
        }
        assert_eq!(Index::new(&[]).v4_addresses(), 0);
    }

    #[test]
    fn a_copy_overlaps_without_confirming() {
        let list = |group, ranges: &[&str], expires| {
            Arc::new(Feed {
                group,
                ranges: nets(ranges).into(),
                updated: 1,
                changed: 1,
                published: None,
                expires,
                etag: None,
                modified: None,
            })
        };
        let bad = Group::Malicious;
        let cache: Cache = [
            ("blocklist", list(bad, &["8.8.8.1/32", "8.8.8.2/32"], 9)),
            ("ipsum", list(bad, &["8.8.8.1/32", "8.8.8.3/32"], 9)),
            ("abusers", list(bad, &["8.8.8.0/31"], 9)),
            ("cins", list(bad, &["8.8.8.3/32"], 5)),
            ("tor", list(Group::Tor, &["8.8.8.2/32"], 9)),
        ]
        .map(|(name, feed)| (name.to_owned(), feed))
        .into();
        let quality = measure(&cache, 5);
        assert!(
            !quality.contains_key("cins"),
            "An expired list still counts"
        );
        let of = |name: &str| {
            let q = &quality[name];
            (q.unique, q.confirmed, q.overlap.values().sum::<usize>())
        };
        // 8.8.8.1 is on IPsum, which copies it, and on FireHOL, which does not.
        assert_eq!(of("blocklist"), (1, 1, 2));
        assert_eq!(of("ipsum"), (1, 1, 2));
        assert_eq!(of("abusers"), (0, 1, 2));
        assert_eq!(of("tor"), (1, 0, 0));
        assert_eq!(quality["abusers"].prefixes["IPv4 /31"], 1);
        let mut copies = cache.clone();
        copies.remove("abusers");
        assert_eq!(measure(&copies, 5)["blocklist"].confirmed, 0);
    }
}
