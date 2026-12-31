//! Hold back a list that changed abnormally, and keep former versions to return to.
//! Everything here is plain state. The caller stores it and publishes the result.
use super::quality::Index;
use super::*;
use sha2::{Digest, Sha256};

const DAY: u64 = 86400;
/// How long a restored version stays before the source is checked again. It ends a day
/// before the version expires, so the next download still has something to be compared with.
const PIN: u64 = DAY;
const VERSIONS: usize = 5;
/// Some lists change every minute. Spread the older versions over a longer time.
const SPACING: u64 = 6 * 3600;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Growth,
    Coverage,
    Shrinkage,
    Replacement,
}

impl Reason {
    pub fn name(self) -> &'static str {
        match self {
            Self::Growth => "growth",
            Self::Coverage => "coverage",
            Self::Shrinkage => "shrinkage",
            Self::Replacement => "replacement",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct Change {
    before: usize,
    after: usize,
    /// Former entries that the new list still covers, at least in part.
    kept: usize,
    /// New entries outside the former list.
    added: usize,
    v4_before: u64,
    v4_after: u64,
    v6_before: u64,
    v6_after: u64,
}

fn compare(old: &[IpNet], new: &[IpNet]) -> Change {
    let (a, b) = (Index::new(old), Index::new(new));
    Change {
        before: old.len(),
        after: new.len(),
        kept: old.iter().filter(|net| b.touches(net)).count(),
        added: new.iter().filter(|net| !a.touches(net)).count(),
        v4_before: a.v4_addresses(),
        v4_after: b.v4_addresses(),
        v6_before: a.v6_networks(),
        v6_after: b.v6_networks(),
    }
}

impl Change {
    /// Published ranges and VPN networks hardly move. Lists of single addresses turn over
    /// all the time, so they need a larger jump. `turnover` is only meaningful between two
    /// downloads that are close together, and never for proxies: one of those lists kept 40%
    /// of its entries over half an hour in December 2026.
    fn abnormal(&self, group: Group, turnover: bool) -> Vec<Reason> {
        let stable = matches!(group, Group::Bots | Group::Vpn);
        let entries = if group == Group::Bots { 200 } else { 1000 };
        let (v4, v6) = if stable {
            (65_536, 1 << 32)
        } else {
            (5000, 1000)
        };
        let jump = |before: u64, after: u64, times: u64, least: u64| {
            after > before.saturating_mul(times) && after - before >= least
        };
        let kept = if stable { 2 } else { 10 };
        let checks = [
            (
                Reason::Growth,
                jump(self.before as u64, self.after as u64, 3, entries),
            ),
            (
                Reason::Coverage,
                jump(self.v4_before, self.v4_after, 4, v4)
                    || jump(self.v6_before, self.v6_after, 4, v6),
            ),
            (Reason::Shrinkage, self.after * 4 < self.before),
            (
                Reason::Replacement,
                // A list that only got shorter still keeps what it has.
                turnover
                    && group != Group::Proxy
                    && self.before >= 20
                    && self.kept * kept < self.before.min(self.after),
            ),
        ];
        let found = checks.into_iter().filter(|(_, abnormal)| *abnormal);
        found.map(|(reason, _)| reason).collect()
    }
}

fn digest(ranges: &[IpNet]) -> String {
    let mut hash = Sha256::new();
    for net in ranges {
        hash.update(format!("{net}\n"));
    }
    format!("{:x}", hash.finalize())[..16].into()
}

/// A download that waits for an operator. It stays as it was found, so that nobody accepts
/// something else than they reviewed.
#[derive(Clone, Deserialize, Serialize)]
pub struct Held {
    id: String,
    pub feed: Arc<Feed>,
    baseline: Arc<Feed>,
    since: u64,
    reasons: Vec<Reason>,
    change: Change,
    /// An operator keeps the former list. Similar downloads raise no new question.
    rejected: bool,
}

#[derive(Clone, Deserialize, Serialize)]
struct Version {
    id: String,
    feed: Arc<Feed>,
    retired: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Suspension {
    since: u64,
    feed: Option<Arc<Feed>>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Record {
    pub held: Option<Held>,
    history: Vec<Version>,
    /// The end of a restored version's protection against new downloads.
    pinned: Option<u64>,
    suspended: Option<Suspension>,
}

impl Record {
    fn retire(&mut self, feed: Arc<Feed>, t: u64) {
        let id = digest(&feed.ranges);
        self.history
            .retain(|v| v.id != id && t.saturating_sub(v.retired) < 7 * DAY);
        // Always keep the version before this one, and older ones some hours apart.
        if let [newest, older, ..] = &self.history[..]
            && newest.retired.saturating_sub(older.retired) < SPACING
        {
            self.history.remove(0);
        }
        self.history.insert(
            0,
            Version {
                id,
                feed,
                retired: t,
            },
        );
        self.history.truncate(VERSIONS);
    }

    pub fn suspended(&self) -> bool {
        self.suspended.is_some()
    }

    pub fn pinned(&self, t: u64) -> Option<u64> {
        self.pinned.filter(|end| *end > t)
    }

    pub fn describe(&self, t: u64) -> Value {
        let held = self.held.as_ref().map(|h| {
            json!({"id":h.id,"since":h.since,"reasons":h.reasons,"change":h.change,
                "rejected":h.rejected,"expires":h.feed.expires})
        });
        let versions: Vec<_> = self
            .history
            .iter()
            .map(|v| {
                json!({"id":v.id,"ranges":v.feed.ranges.len(),"changed":v.feed.changed,"retired":v.retired})
            })
            .collect();
        json!({"held":held,"versions":versions,"pinned":self.pinned(t),
            "suspended":self.suspended.as_ref().map(|s| s.since)})
    }
}

#[derive(Clone, Deserialize)]
#[serde(tag = "action", rename_all = "lowercase")]
pub enum Action {
    Accept { version: String },
    Reject { version: String },
    Restore { version: String },
    Suspend,
    Resume,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Held(Vec<Reason>),
    Released,
}

#[derive(Clone, Default)]
pub struct Book {
    pub cache: Cache,
    pub records: BTreeMap<String, Record>,
}

const CHANGED: &str = "The list changed. Refresh before deciding";

impl Book {
    pub fn record(&self, name: &str) -> Record {
        self.records.get(name).cloned().unwrap_or_default()
    }

    /// Lists whose change nobody has looked at yet.
    pub fn waiting(&self) -> Vec<String> {
        let held = |r: &Record| r.held.as_ref().is_some_and(|h| !h.rejected);
        let names = self.records.iter().filter(|(_, r)| held(r));
        names.map(|(name, _)| name.clone()).collect()
    }

    /// The versions whose HTTP validators and ranges a download can reuse, newest first.
    pub fn known(&self, name: &str) -> Vec<Arc<Feed>> {
        let held = self.records.get(name).and_then(|r| r.held.as_ref());
        let held = held.map(|h| h.feed.clone());
        held.into_iter()
            .chain(self.cache.get(name).cloned())
            .collect()
    }

    pub fn receive(&mut self, name: &str, new: Arc<Feed>, t: u64) -> Option<Event> {
        let source = &SOURCES[name];
        let record = self.records.entry(name.into()).or_default();
        record.pinned = None;
        let current = self.cache.get(name).filter(|f| f.expires > t).cloned();
        let baseline = record.held.as_ref().map(|h| h.baseline.clone()).or(current);
        // The first download has nothing to be compared with. Neither has one after the
        // former list expired, unless a question about it is still open.
        if let Some(old) = baseline {
            let close = (4 * source.interval).max(3600);
            let turnover = record.held.is_some() || t.saturating_sub(old.updated) < close;
            let change = compare(&old.ranges, &new.ranges);
            let reasons = change.abnormal(source.group, turnover);
            // An expired list no longer applies, so it cannot veto a smaller replacement.
            let veto = old.expires > t || reasons.iter().any(|r| *r != Reason::Shrinkage);
            if !reasons.is_empty() && veto {
                return record.hold(new, old, reasons, change, source.group, t);
            }
        }
        let released = record.held.take().is_some();
        if let Some(old) = self.cache.insert(name.into(), new.clone())
            && old.ranges != new.ranges
        {
            record.retire(old, t);
        }
        released.then_some(Event::Released)
    }

    pub fn act(&mut self, name: &str, action: &Action, t: u64) -> Result<String, &'static str> {
        let record = self.records.entry(name.into()).or_default();
        match action {
            Action::Accept { version } => {
                let held = record.held.as_ref().filter(|h| &h.id == version);
                let feed = held.ok_or(CHANGED)?.feed.clone();
                if feed.expires <= t {
                    return Err("This download has expired. Wait for the next one");
                }
                record.held = None;
                let detail = format!("Version {version} with {} entries", feed.ranges.len());
                if let Some(old) = self.cache.insert(name.into(), feed) {
                    record.retire(old, t);
                }
                Ok(detail)
            }
            Action::Reject { version } => {
                let held = record.held.as_mut().filter(|h| &h.id == version);
                held.ok_or(CHANGED)?.rejected = true;
                Ok(format!("Version {version}"))
            }
            Action::Restore { version } => {
                let found = record.history.iter().position(|v| &v.id == version);
                let former = record.history.remove(found.ok_or(CHANGED)?).feed;
                if let Some(old) = self.cache.remove(name) {
                    record.retire(old, t);
                }
                let detail = format!("Version {version} with {} entries", former.ranges.len());
                // Without validators, the next check downloads the whole list.
                let feed = Feed {
                    updated: t,
                    expires: t + TTL,
                    published: None,
                    etag: None,
                    modified: None,
                    ..(*former).clone()
                };
                self.cache.insert(name.into(), Arc::new(feed));
                record.held = None;
                record.suspended = None;
                record.pinned = Some(t + PIN);
                Ok(detail)
            }
            Action::Suspend => {
                if record.suspended() {
                    return Err("This list is already suspended");
                }
                record.held = None;
                record.pinned = None;
                record.suspended = Some(Suspension {
                    since: t,
                    feed: self.cache.remove(name),
                });
                Ok("Not applied on any site".into())
            }
            Action::Resume => {
                let pinned = record.pinned.take().is_some();
                match record.suspended.take() {
                    Some(Suspension { feed, .. }) => {
                        if let Some(feed) = feed.filter(|f| f.expires > t) {
                            self.cache.insert(name.into(), feed);
                        }
                    }
                    None if !pinned => return Err("This list is neither suspended nor restored"),
                    None => {}
                }
                Ok("Checked again from now on".into())
            }
        }
    }

    /// The ranges that apply now, and those of a held or former version.
    pub fn versions(&self, name: &str, version: Option<&str>) -> Option<(Ranges, Ranges)> {
        let record = self.records.get(name)?;
        let held = record.held.iter().map(|h| (&h.id, &h.feed));
        let mut all = held.chain(record.history.iter().map(|v| (&v.id, &v.feed)));
        let (_, feed) = all.find(|(id, _)| version.is_none_or(|v| v == *id))?;
        let current = self.cache.get(name).map(|f| f.ranges.clone());
        Some((
            current.unwrap_or_else(|| Vec::new().into()),
            feed.ranges.clone(),
        ))
    }
}

impl Record {
    fn hold(
        &mut self,
        new: Arc<Feed>,
        baseline: Arc<Feed>,
        reasons: Vec<Reason>,
        change: Change,
        group: Group,
        t: u64,
    ) -> Option<Event> {
        let fresh = |since, rejected| Held {
            id: digest(&new.ranges),
            feed: new.clone(),
            baseline,
            since,
            reasons: reasons.clone(),
            change,
            rejected,
        };
        if let Some(held) = &mut self.held {
            if held.feed.ranges == new.ranges {
                held.feed = new;
                return None;
            }
            // Many lists change with every download. That is not a new question.
            if compare(&held.feed.ranges, &new.ranges)
                .abnormal(group, true)
                .is_empty()
            {
                if held.feed.expires <= t {
                    *held = fresh(held.since, held.rejected);
                }
                return None;
            }
        }
        self.held = Some(fresh(t, false));
        Some(Event::Held(reasons))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 10_000_000;

    /// `n` single addresses, starting at a number of their own.
    fn feed(first: u32, n: u32, t: u64) -> Arc<Feed> {
        let ranges = (first..first + n).map(|i| {
            let ip = std::net::Ipv4Addr::from(0x0808_0000 + i);
            IpNet::from(IpAddr::from(ip))
        });
        Arc::new(Feed {
            group: Group::Malicious,
            ranges: ranges.collect(),
            updated: t,
            changed: t,
            published: None,
            expires: t + TTL,
            etag: Some("tag".into()),
            modified: None,
        })
    }

    fn entries(book: &Book) -> usize {
        book.cache.get("cins").map_or(0, |f| f.ranges.len())
    }

    fn held(book: &Book) -> Held {
        book.records["cins"].held.clone().unwrap()
    }

    #[test]
    fn ordinary_changes_pass_and_abnormal_ones_wait() {
        let start = || {
            let mut book = Book::default();
            assert_eq!(book.receive("cins", feed(0, 2000, T), T), None);
            book
        };
        let later = T + 60;
        for (first, n) in [(0, 2100), (900, 2000), (0, 5000), (0, 500)] {
            let mut book = start();
            assert_eq!(book.receive("cins", feed(first, n, later), later), None);
            assert_eq!(entries(&book), n as usize);
        }
        for (first, n, reason) in [
            (0, 6001, Reason::Growth),
            (0, 499, Reason::Shrinkage),
            (1801, 2000, Reason::Replacement),
        ] {
            let mut book = start();
            let event = book.receive("cins", feed(first, n, later), later);
            assert_eq!(event, Some(Event::Held(vec![reason])), "{n}");
            assert_eq!(entries(&book), 2000);
            assert_eq!(book.waiting(), ["cins"]);
        }
        // After a long pause, a different list says nothing.
        let mut book = start();
        let later = T + 20 * 3600;
        assert_eq!(book.receive("cins", feed(5000, 2000, later), later), None);
    }

    #[test]
    fn wide_networks_count_more_than_entries() {
        let change = |group, old: &[&str], new: &[&str]| {
            let nets = |all: &[&str]| all.iter().map(|n| n.parse().unwrap()).collect::<Vec<_>>();
            compare(&nets(old), &nets(new)).abnormal(group, true)
        };
        let old = ["8.8.8.0/24"];
        let coverage = [Reason::Coverage];
        assert_eq!(
            change(Group::Bots, &old, &["8.8.8.0/24", "8.9.0.0/16"]),
            coverage
        );
        assert!(change(Group::Bots, &old, &["8.8.8.0/24", "8.9.0.0/20"]).is_empty());
        let old = ["2600:1::/48"];
        assert_eq!(
            change(Group::Vpn, &old, &["2600:1::/48", "2600:2::/31"]),
            coverage
        );
        // Working proxies come and go within hours.
        let list = |first: u32| (first..first + 50).map(|i| format!("8.8.8.{i}/32"));
        let (old, new): (Vec<_>, Vec<_>) = (list(0).collect(), list(100).collect());
        let old: Vec<_> = old.iter().map(String::as_str).collect();
        let new: Vec<_> = new.iter().map(String::as_str).collect();
        assert!(change(Group::Proxy, &old, &new).is_empty());
        assert_eq!(change(Group::Tor, &old, &new), [Reason::Replacement]);
        // The same networks in larger pieces are no replacement.
        let split: Vec<_> = (0..32).map(|i| format!("8.8.{i}.0/24")).collect();
        let split: Vec<_> = split.iter().map(String::as_str).collect();
        assert!(change(Group::Vpn, &split, &["8.8.0.0/19"]).contains(&Reason::Shrinkage));
        assert!(!change(Group::Vpn, &split, &["8.8.0.0/19"]).contains(&Reason::Replacement));
    }

    #[test]
    fn waiting_does_not_let_a_held_list_through() {
        let mut book = Book::default();
        book.receive("cins", feed(0, 2000, T), T);
        let bad = |t| feed(5000, 9000, t);
        assert!(book.receive("cins", bad(T + 60), T + 60).is_some());
        let first = held(&book);
        // Small differences between downloads keep the reviewed version.
        let t = T + 120;
        assert_eq!(book.receive("cins", feed(5001, 9000, t), t), None);
        assert_eq!(held(&book).id, first.id);
        // The accepted list has expired by now. The question stays open.
        let t = T + TTL + 3600;
        assert!(book.cache["cins"].expires <= t);
        assert_eq!(book.receive("cins", feed(5002, 9000, t), t), None);
        assert_eq!(entries(&book), 2000);
        assert_ne!(held(&book).id, first.id, "An expired candidate stayed");
        assert_eq!(held(&book).since, first.since);
        // The publisher repairs the list.
        assert_eq!(
            book.receive("cins", feed(0, 2010, t + 60), t + 60),
            Some(Event::Released)
        );
        assert_eq!(entries(&book), 2010);
        assert!(book.waiting().is_empty());
    }

    #[test]
    fn a_smaller_list_replaces_an_expired_one() {
        let mut book = Book::default();
        book.receive("cins", feed(0, 2000, T), T);
        assert!(book.receive("cins", feed(0, 100, T + 60), T + 60).is_some());
        let t = T + TTL;
        assert_eq!(
            book.receive("cins", feed(0, 100, t), t),
            Some(Event::Released)
        );
        assert_eq!(entries(&book), 100);
    }

    #[test]
    fn an_operator_decides_about_the_version_they_saw() {
        let mut book = Book::default();
        book.receive("cins", feed(0, 2000, T), T);
        book.receive("cins", feed(0, 9000, T + 60), T + 60);
        let version = held(&book).id;
        let accept = |version: &str| Action::Accept {
            version: version.into(),
        };
        assert_eq!(book.act("cins", &accept("other"), T + 70), Err(CHANGED));
        let mut late = book.clone();
        assert!(late.act("cins", &accept(&version), T + 60 + TTL).is_err());
        // A rejected change stays quiet until the publisher sends something else.
        let mut rejected = book.clone();
        let reject = Action::Reject {
            version: version.clone(),
        };
        rejected.act("cins", &reject, T + 70).unwrap();
        assert!(rejected.waiting().is_empty());
        let t = T + 120;
        assert_eq!(rejected.receive("cins", feed(0, 9001, t), t), None);
        assert_eq!(entries(&rejected), 2000);
        assert!(rejected.receive("cins", feed(0, 60000, t), t).is_some());
        assert_eq!(rejected.waiting(), ["cins"]);

        book.act("cins", &accept(&version), T + 70).unwrap();
        assert_eq!(entries(&book), 9000);
        assert_eq!(book.receive("cins", feed(0, 9001, t), t), None);
        assert_eq!(entries(&book), 9001);
    }

    #[test]
    fn a_former_version_returns_and_stays_for_a_day() {
        let mut book = Book::default();
        book.receive("cins", feed(0, 2000, T), T);
        book.receive("cins", feed(0, 2100, T + 60), T + 60);
        let version = book.records["cins"].history[0].id.clone();
        let restore = Action::Restore { version };
        book.act("cins", &restore, T + 100).unwrap();
        let live = &book.cache["cins"];
        assert_eq!((live.ranges.len(), live.updated), (2000, T + 100));
        assert!(live.etag.is_none());
        let record = book.record("cins");
        let end = T + 100 + PIN;
        assert_eq!(
            (record.pinned(end - 1), record.pinned(end)),
            (Some(end), None)
        );
        assert!(end < live.expires);
        // The replaced version can return as well, and the restored one is no longer listed.
        assert_eq!(record.history.len(), 1);
        assert_eq!(record.history[0].feed.ranges.len(), 2100);
        assert_eq!(book.act("cins", &restore, T + 101), Err(CHANGED));
        book.receive("cins", feed(0, 2200, end), end);
        assert_eq!(book.record("cins").pinned, None);
    }

    #[test]
    fn a_suspended_list_applies_nowhere_until_it_is_resumed() {
        let mut book = Book::default();
        book.receive("cins", feed(0, 2000, T), T);
        book.act("cins", &Action::Suspend, T + 10).unwrap();
        assert!(book.record("cins").suspended() && !book.cache.contains_key("cins"));
        assert!(book.act("cins", &Action::Suspend, T + 11).is_err());
        let mut late = book.clone();
        late.act("cins", &Action::Resume, T + TTL).unwrap();
        assert!(!late.cache.contains_key("cins"), "An expired list returned");
        book.act("cins", &Action::Resume, T + 20).unwrap();
        assert_eq!(entries(&book), 2000);
        assert!(book.act("cins", &Action::Resume, T + 21).is_err());
    }

    #[test]
    fn history_keeps_the_last_version_and_older_ones_hours_apart() {
        let mut record = Record::default();
        // A list that changes every ten minutes for two days.
        for i in 0..288 {
            record.retire(feed(0, 100 + i, T), T + u64::from(i) * 600);
        }
        let ages: Vec<_> = record
            .history
            .iter()
            .map(|v| (T + 287 * 600 - v.retired) / 600)
            .collect();
        assert_eq!(ages.len(), VERSIONS);
        assert_eq!(ages[0], 0);
        assert!(ages[1..].windows(2).all(|w| w[1] - w[0] >= 36), "{ages:?}");
        let week = T + 287 * 600 + 7 * DAY;
        record.retire(feed(0, 50, T), week);
        assert_eq!(record.history.len(), 1);
    }
}
