//! Hand the CRS exceptions and observed routes of the signed policy to the gateway, and learn what it runs.
//! A written file proves nothing. Only nginx itself can tell which version it has loaded.
use mirsox_agent::atomic_write;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

pub const FOLDER: &str = "/run/waf/crs";

/// The nginx settings by file name, `shop` for a site and `shop.api` for one of its routes.
pub type Sites = BTreeMap<String, String>;

fn of<'a>(sites: &'a Sites, id: &str) -> Vec<(&'a String, &'a String)> {
    let own = |name: &str| {
        let rest = name.strip_prefix(id);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    sites.iter().filter(|(name, _)| own(name)).collect()
}

// The gateway reports every five seconds.
const SILENCE: Duration = Duration::from_secs(20);
/// Longer than any normal reload.
const LATE: Duration = Duration::from_secs(90);

struct Loaded {
    version: String,
    sites: Sites,
}

#[derive(Default)]
struct State {
    wanted: String,
    loaded: Option<Loaded>,
    heard: Option<Instant>,
    failed: Option<String>,
    unknown: Vec<u32>,
    behind: Option<Instant>,
}

pub struct Exceptions {
    folder: PathBuf,
    state: Mutex<State>,
}

/// How far the gateway is, for the console and the warnings.
pub struct Report {
    pub summary: Value,
    /// A site has waited too long, or its last change was refused.
    pub behind: bool,
}

fn version(sites: &Sites) -> String {
    let mut digest = Sha256::new();
    for (site, settings) in sites {
        digest.update(format!("{site} {}\n{settings}", settings.len()));
    }
    format!("{:x}", digest.finalize())[..32].into()
}

// The version becomes part of a path.
fn valid(version: &str) -> bool {
    version.len() == 32
        && version
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    let path = path.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    atomic_write(path, |out| out.write_all(text.as_bytes()))
}

fn read(folder: &Path) -> io::Result<Sites> {
    let mut sites = Sites::new();
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if let (Some("conf"), Some(site)) = (
            path.extension().and_then(|e| e.to_str()),
            path.file_stem().and_then(|s| s.to_str()),
        ) {
            sites.insert(site.into(), fs::read_to_string(&path)?);
        }
    }
    Ok(sites)
}

impl Exceptions {
    pub fn new(folder: &str) -> Self {
        Self {
            folder: folder.into(),
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Write a complete folder first, then name it. rules.sh in the gateway loads it.
    /// Files that are already right stay untouched, so a full disk stops only a change.
    pub fn publish(&self, sites: &Sites) -> io::Result<()> {
        let version = version(sites);
        {
            let mut state = self.state();
            if state.wanted != version {
                state.wanted.clone_from(&version);
                state.failed = None;
            }
        }
        let written = self.write(&version, sites);
        let mut state = self.state();
        match &written {
            Err(_) => state.failed = Some(version),
            Ok(()) => {
                // Only a failed write. The gateway reports what it refuses again.
                state.failed = None;
                if let Some(loaded) = &state.loaded {
                    self.prune(&[&loaded.version, &version]);
                }
            }
        }
        written
    }

    fn write(&self, version: &str, sites: &Sites) -> io::Result<()> {
        fs::create_dir_all(&self.folder)?;
        let target = self.folder.join(version);
        let map = format!("map \"\" $waf_rules {{\n    default {version};\n}}\n");
        let complete = read(&target).is_ok_and(|found| &found == sites)
            && fs::read_to_string(target.join("version.inc")).is_ok_and(|found| found == map);
        if !complete {
            let draft = tempfile::tempdir_in(&self.folder)?;
            fs::set_permissions(draft.path(), fs::Permissions::from_mode(0o755))?;
            for (site, settings) in sites {
                write(&draft.path().join(format!("{site}.conf")), settings)?;
            }
            write(&draft.path().join("version.inc"), &map)?;
            match fs::remove_dir_all(&target) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => fs::rename(draft.keep(), &target)?,
            }
        }
        let current = self.folder.join("current");
        let name = format!("{version}\n");
        if fs::read_to_string(&current).is_ok_and(|found| found == name) {
            return Ok(());
        }
        write(&current, &name)
    }

    // The gateway keeps its own copy, so an old folder is only needed for comparison.
    fn prune(&self, keep: &[&String]) {
        for entry in fs::read_dir(&self.folder).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.path().is_dir() && !keep.contains(&&name) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    /// What nginx says about itself in each readiness check.
    pub fn loaded(&self, version: &str, unknown: &str, now: Instant) {
        let mut state = self.state();
        state.heard = Some(now);
        state.unknown = unknown
            .split(' ')
            .filter_map(|id| id.parse().ok())
            .collect();
        if state.loaded.as_ref().is_some_and(|l| l.version == version) {
            return;
        }
        state.loaded = None;
        if valid(version)
            && let Ok(sites) = read(&self.folder.join(version))
        {
            state.loaded = Some(Loaded {
                version: version.into(),
                sites,
            });
        }
    }

    /// rules.sh reports a version that nginx refused. The former rules still run.
    pub fn refused(&self, version: &str) {
        self.state().failed = Some(version.into());
    }

    /// Whether nginx runs the exceptions of each site in the policy that is enforced now.
    /// `sites` must come from that policy. What was written last can be older.
    pub fn report<'a>(
        &self,
        ids: impl Iterator<Item = &'a String>,
        sites: &Sites,
        now: Instant,
    ) -> Report {
        let mut state = self.state();
        let recent = |at: Instant| now.saturating_duration_since(at) < SILENCE;
        let heard = state.heard.is_some_and(recent);
        let failed = state.failed.as_ref() == Some(&version(sites));
        let status = |id: &String| match &state.loaded {
            _ if !heard => "unknown",
            Some(loaded) if of(&loaded.sites, id) == of(sites, id) => "applied",
            _ if failed => "failed",
            _ => "pending",
        };
        let states: BTreeMap<_, _> = ids.map(|id| (id, status(id))).collect();
        let failing = states.values().any(|state| *state == "failed");
        let late = if states.values().all(|state| *state == "applied") {
            state.behind = None;
            false
        } else {
            let since = *state.behind.get_or_insert(now);
            now.saturating_duration_since(since) >= LATE
        };
        let summary = json!({"sites":states, "unknown_rules":state.unknown});
        Report {
            summary,
            behind: failing || late,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sites(shop: &str) -> Sites {
        let entry = |id: &str, text: &str| (id.to_owned(), text.to_owned());
        BTreeMap::from([entry("shop", shop), entry("blog", "same")])
    }

    struct Gateway {
        folder: tempfile::TempDir,
        exceptions: Exceptions,
        start: Instant,
    }

    impl Gateway {
        fn new() -> Self {
            let folder = tempfile::tempdir().unwrap();
            let exceptions = Exceptions::new(folder.path().to_str().unwrap());
            let start = Instant::now();
            Self {
                folder,
                exceptions,
                start,
            }
        }
        fn at(&self, seconds: u64) -> Instant {
            self.start + Duration::from_secs(seconds)
        }
        fn current(&self) -> String {
            let name = fs::read_to_string(self.folder.path().join("current")).unwrap();
            name.trim().into()
        }
        /// The states of shop, blog and docs, and whether that deserves a warning.
        fn states(&self, policy: &Sites, seconds: u64) -> (Vec<String>, bool) {
            let ids = ["shop", "blog", "docs"].map(String::from);
            let now = self.at(seconds);
            let report = self.exceptions.report(ids.iter(), policy, now);
            let state = |id| report.summary["sites"][id].as_str().unwrap().to_owned();
            (ids.iter().map(state).collect(), report.behind)
        }
    }

    #[test]
    fn only_nginx_can_confirm_a_version() {
        let gateway = Gateway::new();
        let (one, two) = (sites("one"), sites("two"));
        let states = |policy: &Sites| gateway.states(policy, 0).0;
        assert_eq!(states(&one), ["unknown"; 3]);
        gateway.exceptions.publish(&one).unwrap();
        assert_eq!(states(&one), ["unknown"; 3]);
        let first = gateway.current();
        gateway.exceptions.loaded(&first, "", gateway.at(0));
        assert_eq!(states(&one), ["applied"; 3]);
        // The agent enforces the next policy before its files are written.
        assert_eq!(states(&two), ["pending", "applied", "applied"]);
        gateway.exceptions.publish(&two).unwrap();
        let second = gateway.current();
        gateway.exceptions.refused(&first);
        assert_eq!(states(&two), ["pending", "applied", "applied"]);
        gateway.exceptions.refused(&second);
        assert_eq!(states(&two), ["failed", "applied", "applied"]);
        assert!(gateway.states(&two, 0).1);
        // An earlier refusal says nothing about a new attempt.
        gateway.exceptions.publish(&one).unwrap();
        gateway.exceptions.publish(&two).unwrap();
        assert_eq!(states(&two), ["pending", "applied", "applied"]);
        gateway
            .exceptions
            .loaded(&second, "942999 942998", gateway.at(0));
        assert_eq!(states(&two), ["applied"; 3]);
        let report = gateway.exceptions.report([].iter(), &two, gateway.at(0));
        assert_eq!(report.summary["unknown_rules"], json!([942999, 942998]));
        // A gateway that says nothing, or names a path, confirms nothing.
        for version in ["", "../../etc", &"f".repeat(32)] {
            gateway.exceptions.loaded(version, "", gateway.at(0));
            assert_eq!(states(&two), ["pending"; 3], "{version}");
        }
    }

    #[test]
    fn a_route_belongs_to_its_own_site() {
        let gateway = Gateway::new();
        let mut policy = sites("one");
        gateway.exceptions.publish(&policy).unwrap();
        gateway
            .exceptions
            .loaded(&gateway.current(), "", gateway.at(0));
        policy.insert("blog.api".into(), "observe".into());
        policy.insert("docs-old.api".into(), "observe".into());
        let (states, _) = gateway.states(&policy, 0);
        assert_eq!(states, ["applied", "pending", "applied"]);
        gateway.exceptions.publish(&policy).unwrap();
        gateway
            .exceptions
            .loaded(&gateway.current(), "", gateway.at(0));
        assert_eq!(gateway.states(&policy, 0).0, ["applied"; 3]);
        // The end of an observation is a change as well.
        policy.remove("blog.api");
        assert_eq!(gateway.states(&policy, 0).0[1], "pending");
    }

    #[test]
    fn a_change_that_cannot_be_written_is_never_applied() {
        let gateway = Gateway::new();
        gateway.exceptions.publish(&sites("one")).unwrap();
        gateway
            .exceptions
            .loaded(&gateway.current(), "", gateway.at(0));
        let limit = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(gateway.folder.path(), mode).unwrap();
        };
        limit(0o555);
        // Nothing changed, so nothing is written. An agent can start on a full disk.
        let restarted = Exceptions::new(gateway.folder.path().to_str().unwrap());
        assert!(restarted.publish(&sites("one")).is_ok());
        let removed = BTreeMap::from([("blog".to_owned(), "same".to_owned())]);
        let result = gateway.exceptions.publish(&removed);
        limit(0o755);
        // Root can write anywhere.
        if result.is_err() {
            let (states, behind) = gateway.states(&removed, 0);
            assert_eq!(states, ["failed", "applied", "applied"]);
            assert!(behind);
        }
        gateway.exceptions.publish(&removed).unwrap();
        assert_eq!(gateway.states(&removed, 0).0[0], "pending");
    }

    #[test]
    fn silence_and_delay_are_noticed() {
        let gateway = Gateway::new();
        let (one, two) = (sites("one"), sites("two"));
        gateway.exceptions.publish(&one).unwrap();
        let first = gateway.current();
        gateway.exceptions.loaded(&first, "", gateway.at(0));
        assert_eq!(gateway.states(&one, 19).0, ["applied"; 3]);
        assert_eq!(gateway.states(&one, 20).0, ["unknown"; 3]);
        // The loader stopped, and nginx keeps the former version.
        gateway.exceptions.publish(&two).unwrap();
        for (seconds, late) in [(30, false), (109, false), (110, true), (300, true)] {
            gateway.exceptions.loaded(&first, "", gateway.at(seconds));
            assert_eq!(gateway.states(&two, seconds).1, late, "{seconds}");
        }
        gateway
            .exceptions
            .loaded(&gateway.current(), "", gateway.at(301));
        assert_eq!(
            gateway.states(&two, 301),
            (vec!["applied".into(); 3], false)
        );
    }

    #[test]
    fn folders_are_complete_and_old_ones_go() {
        let gateway = Gateway::new();
        let root = gateway.folder.path();
        let mut last = String::new();
        for text in ["one", "two", "three"] {
            gateway.exceptions.publish(&sites(text)).unwrap();
            last = gateway.current();
            gateway.exceptions.loaded(&last, "", gateway.at(0));
        }
        let entries = fs::read_dir(root).unwrap().flatten();
        assert_eq!(entries.filter(|e| e.path().is_dir()).count(), 2);
        // A crash can leave a damaged folder. The next start repairs it.
        let map = fs::read_to_string(root.join(&last).join("version.inc")).unwrap();
        assert!(map.contains(&format!("default {last};")));
        let restarted = Exceptions::new(root.to_str().unwrap());
        for file in ["shop.conf", "version.inc"] {
            fs::write(root.join(&last).join(file), "").unwrap();
            restarted.publish(&sites("three")).unwrap();
            assert_eq!(read(&root.join(&last)).unwrap(), sites("three"));
            let found = fs::read_to_string(root.join(&last).join("version.inc"));
            assert_eq!(found.unwrap(), map);
        }
        // After an agent restart, the gateway can still run an older version.
        restarted.publish(&sites("four")).unwrap();
        restarted.loaded(&last, "", gateway.at(0));
        let ids = ["shop", "blog"].map(String::from);
        let report = restarted.report(ids.iter(), &sites("four"), gateway.at(0));
        let states = json!({"shop":"pending","blog":"applied"});
        assert_eq!(report.summary["sites"], states);
        assert_ne!(version(&sites("a")), version(&sites("b")));
    }
}
