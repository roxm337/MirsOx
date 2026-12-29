//! Hand the CRS exceptions of the signed policy to the gateway, and learn what it runs.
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
};

pub const FOLDER: &str = "/run/waf/crs";

/// The nginx settings of each site that has exceptions.
type Sites = BTreeMap<String, String>;

#[derive(Default)]
struct State {
    wanted: Option<(String, Sites)>,
    loaded: Option<(String, Sites)>,
    failed: Option<String>,
    unknown: Vec<u32>,
}

pub struct Exceptions {
    folder: PathBuf,
    state: Mutex<State>,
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
    pub fn publish(&self, sites: Sites) -> io::Result<()> {
        let version = version(&sites);
        fs::create_dir_all(&self.folder)?;
        let target = self.folder.join(&version);
        if read(&target).ok().as_ref() != Some(&sites) {
            let draft = tempfile::tempdir_in(&self.folder)?;
            fs::set_permissions(draft.path(), fs::Permissions::from_mode(0o755))?;
            for (site, settings) in &sites {
                write(&draft.path().join(format!("{site}.conf")), settings)?;
            }
            let map = format!("map \"\" $waf_rules {{\n    default {version};\n}}\n");
            write(&draft.path().join("version.inc"), &map)?;
            match fs::remove_dir_all(&target) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => fs::rename(draft.keep(), &target)?,
            }
        }
        write(&self.folder.join("current"), &format!("{version}\n"))?;
        let mut state = self.state();
        state.wanted = Some((version, sites));
        if let Some((loaded, _)) = &state.loaded {
            self.prune(&[loaded, &state.wanted.as_ref().unwrap().0]);
        }
        Ok(())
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
    pub fn loaded(&self, version: &str, unknown: &str) {
        let mut state = self.state();
        state.unknown = unknown
            .split(' ')
            .filter_map(|id| id.parse().ok())
            .collect();
        if state.loaded.as_ref().is_some_and(|(v, _)| v == version) {
            return;
        }
        state.loaded = match &state.wanted {
            _ if !valid(version) => None,
            Some((wanted, sites)) if wanted == version => Some((version.into(), sites.clone())),
            _ => read(&self.folder.join(version))
                .ok()
                .map(|sites| (version.into(), sites)),
        };
    }

    /// rules.sh reports a version that nginx refused. The former rules still run.
    pub fn failed(&self, version: &str) {
        self.state().failed = Some(version.into());
    }

    /// Whether nginx runs the exceptions of each site as its policy has them.
    pub fn report<'a>(&self, sites: impl Iterator<Item = &'a String>) -> Value {
        let state = self.state();
        let wanted = state.wanted.as_ref();
        let status = |site: &String| {
            let (Some((version, wanted)), loaded) = (wanted, &state.loaded) else {
                return "pending";
            };
            match loaded {
                Some((_, loaded)) if loaded.get(site) == wanted.get(site) => "applied",
                _ if state.failed.as_ref() == Some(version) => "failed",
                _ => "pending",
            }
        };
        let states: BTreeMap<_, _> = sites.map(|site| (site, status(site))).collect();
        json!({"sites":states, "unknown_rules":state.unknown})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sites(shop: &str) -> Sites {
        let entry = |id: &str, text: &str| (id.to_owned(), text.to_owned());
        BTreeMap::from([entry("shop", shop), entry("blog", "same")])
    }

    #[test]
    fn only_nginx_can_confirm_a_version() {
        let folder = tempfile::tempdir().unwrap();
        let exceptions = Exceptions::new(folder.path().to_str().unwrap());
        let ids = ["shop", "blog", "docs"].map(String::from);
        let states = || {
            let report = exceptions.report(ids.iter());
            ids.each_ref()
                .map(|id| report["sites"][id].as_str().unwrap().to_owned())
        };
        assert_eq!(states(), ["pending"; 3]);
        exceptions.publish(sites("one")).unwrap();
        assert_eq!(states(), ["pending"; 3]);
        let current = || fs::read_to_string(folder.path().join("current")).unwrap();
        let first = current().trim().to_owned();
        exceptions.loaded(&first, "");
        assert_eq!(states(), ["applied"; 3]);
        // The next version differs for one site only.
        exceptions.publish(sites("two")).unwrap();
        let second = current().trim().to_owned();
        assert_eq!(states(), ["pending", "applied", "applied"]);
        exceptions.failed(&first);
        assert_eq!(states(), ["pending", "applied", "applied"]);
        exceptions.failed(&second);
        assert_eq!(states(), ["failed", "applied", "applied"]);
        exceptions.loaded(&second, "942999 942998");
        assert_eq!(states(), ["applied"; 3]);
        let report = exceptions.report(ids.iter());
        assert_eq!(report["unknown_rules"], json!([942999, 942998]));
        // A gateway that says nothing, or names a path, confirms nothing.
        for version in ["", "../../etc", &"f".repeat(32)] {
            exceptions.loaded(version, "");
            assert_ne!(states()[2], "applied", "{version}");
        }
    }

    #[test]
    fn folders_are_complete_and_old_ones_go() {
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path();
        let folders = || {
            let entries = fs::read_dir(root).unwrap().flatten();
            entries.filter(|e| e.path().is_dir()).count()
        };
        let exceptions = Exceptions::new(root.to_str().unwrap());
        let mut last = String::new();
        for text in ["one", "two", "three"] {
            exceptions.publish(sites(text)).unwrap();
            last = version(&sites(text));
            exceptions.loaded(&last, "");
        }
        assert_eq!(folders(), 2);
        assert_eq!(read(&root.join(&last)).unwrap(), sites("three"));
        // A crash can leave a damaged folder. The next start repairs it.
        fs::write(root.join(&last).join("shop.conf"), "").unwrap();
        let restarted = Exceptions::new(root.to_str().unwrap());
        restarted.publish(sites("three")).unwrap();
        assert_eq!(read(&root.join(&last)).unwrap(), sites("three"));
        // After an agent restart, the gateway can still run an older version.
        restarted.publish(sites("four")).unwrap();
        restarted.loaded(&last, "");
        let ids = ["shop", "blog"].map(String::from);
        let report = restarted.report(ids.iter());
        assert_eq!(report["sites"], json!({"shop":"pending","blog":"applied"}));
        assert_ne!(version(&sites("a")), version(&sites("b")));
    }
}
