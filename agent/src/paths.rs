//! Path syntax for routes and rules, and how an origin reads equivalent paths.
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap};

/// Accept `/`, `/login`, `/wp-login.php` or `/.well-known/`. A segment of dots only is
/// a relative path. Other characters could change the meaning of the nginx file.
pub fn valid(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    path == "/"
        || path.len() <= 200
            && rest.split('/').all(|segment| {
                segment.bytes().any(|b| b != b'.')
                    && segment
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.~".contains(&b))
            })
}

/// For origins that serve one page under several paths.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct Paths {
    /// The origin treats `/Login` as `/login`.
    pub ignore_case: bool,
    /// `"/index.php" = "/"` means that the origin serves `/index.php/login` as `/login`.
    pub aliases: BTreeMap<String, String>,
}

impl Paths {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Refuse a site where one path could belong to two routes.
    pub fn check<'a>(&self, routes: impl Iterator<Item = &'a str>) -> Result<(), &'static str> {
        if self.aliases.len() > 8 {
            return Err("Use up to 8 path aliases");
        }
        let routes: Vec<_> = routes.map(|path| path.trim_end_matches('/')).collect();
        for (alias, base) in &self.aliases {
            if !valid(alias) || alias.ends_with('/') || !valid(base) {
                return Err("Use paths like \"/index.php\" = \"/\" for aliases");
            }
            if self
                .aliases
                .keys()
                .any(|other| other != alias && self.covers(other, alias.as_bytes()))
                || self.alias(base.as_bytes()).is_some()
            {
                return Err("An alias cannot lead to or contain another alias");
            }
            if routes
                .iter()
                .any(|path| self.covers(alias, path.as_bytes()))
            {
                return Err("A route path is below an alias. Use the path that it stands for");
            }
        }
        for (i, path) in routes.iter().enumerate() {
            if self.ignore_case
                && (!unambiguous(path.as_bytes())
                    || routes[..i].iter().any(|p| p.eq_ignore_ascii_case(path)))
            {
                return Err(
                    "Two routes differ only in letter case, or one is unclear like /a. or /a~1",
                );
            }
        }
        Ok(())
    }

    /// What follows `prefix` if `path` is that path or below it.
    pub fn below<'a>(&self, prefix: &str, path: &'a [u8]) -> Option<&'a [u8]> {
        let (head, rest) = path.split_at_checked(prefix.len())?;
        let same = if self.ignore_case {
            head.eq_ignore_ascii_case(prefix.as_bytes())
        } else {
            head == prefix.as_bytes()
        };
        (same && (rest.is_empty() || rest.starts_with(b"/"))).then_some(rest)
    }

    pub fn covers(&self, prefix: &str, path: &[u8]) -> bool {
        self.below(prefix, path).is_some()
    }

    fn alias<'a>(&self, path: &'a [u8]) -> Option<(&str, &'a [u8])> {
        self.aliases
            .iter()
            .find_map(|(alias, base)| Some((base.trim_end_matches('/'), self.below(alias, path)?)))
    }

    /// The path that routes and rules apply to. None means that the origin could read
    /// the path in more than one way.
    pub fn normalize<'a>(&self, path: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        if self.ignore_case && !unambiguous(path) {
            return None;
        }
        let Some((base, rest)) = self.alias(path) else {
            return Some(path.into());
        };
        let path = match (base, rest) {
            ("", b"") => Cow::Borrowed(&b"/"[..]),
            ("", rest) => rest.into(),
            (base, rest) => [base.as_bytes(), rest].concat().into(),
        };
        self.alias(&path).is_none().then_some(path)
    }
}

// Unicode folds a few letters to ASCII, such as the Kelvin sign to `k`. Servers that
// ignore case disagree about them, and about dots and spaces that end a segment.
// Windows can open `wp-login.php` under a short name such as `WP-LOG~1.PHP`.
fn unambiguous(path: &[u8]) -> bool {
    let folds_to_ascii = |c: char| {
        let mut folded = c.to_lowercase().flat_map(char::to_uppercase);
        !c.is_ascii() && (folded.any(|c| c.is_ascii()) || c.to_lowercase().any(|c| c.is_ascii()))
    };
    let short_name = |pair: &[u8]| pair[0] == b'~' && pair[1].is_ascii_digit();
    std::str::from_utf8(path).is_ok_and(|text| {
        !text.split('/').any(|segment| segment.ends_with(['.', ' ']))
            && !path.windows(2).any(short_name)
            && !text.chars().any(folds_to_ascii)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_syntax() {
        for path in [
            "/",
            "/login",
            "/cart/",
            "/wp-login.php",
            "/.well-known",
            "/.well-known/openid-configuration",
            "/api/v1.2",
            "/~user",
            "/a..b",
        ] {
            assert!(valid(path), "{path}");
        }
        let long = format!("/{}", "a".repeat(200));
        for path in [
            "", "login", "//", "/a//b", "/.", "/..", "/a/../b", "/a/./b", "/a/..", "/...", "/a;b",
            "/a b", "/a{", "/a}", "/a\"", "/a'", "/a\\", "/a$b", "/a#", "/a%2e", "/a\n", "/é",
            "/a?b", "/a*", "/a(", &long,
        ] {
            assert!(!valid(path), "{path}");
        }
    }

    fn paths(ignore_case: bool, aliases: &[(&str, &str)]) -> Paths {
        Paths {
            ignore_case,
            aliases: aliases
                .iter()
                .map(|(from, to)| (from.to_string(), to.to_string()))
                .collect(),
        }
    }

    #[test]
    fn default_keeps_every_path() {
        let plain = Paths::default();
        for path in ["/Login", "/index.php/login", "/a.", "/lo\u{17f}in"] {
            assert_eq!(plain.normalize(path.as_bytes()).unwrap(), path.as_bytes());
        }
        assert!(plain.normalize(b"/\xff").is_some());
        assert!(plain.covers("/login", b"/login/next"));
        for path in ["/Login", "/loginx", "/log", "/login\n"] {
            assert!(!plain.covers("/login", path.as_bytes()));
        }
    }

    #[test]
    fn letter_case_is_ignored_unless_folding_is_ambiguous() {
        let p = paths(true, &[]);
        assert!(p.covers("/Login", b"/lOGIN/x"));
        for path in [
            "/Caf\u{e9}",
            "/\u{645}\u{631}\u{62d}\u{628}\u{627}",
            "/a.b/c",
            "/~user",
        ] {
            assert_eq!(p.normalize(path.as_bytes()).unwrap(), path.as_bytes());
        }
        for path in [
            "/lo\u{17f}in",
            "/\u{212a}ey",
            "/log\u{131}n",
            "/LOG\u{130}N",
            "/\u{fb01}le",
            "/stra\u{df}e",
            "/stra\u{1e9e}e",
            "/login.",
            "/login /x",
            "/WP-LOG~1.PHP",
        ] {
            assert_eq!(p.normalize(path.as_bytes()), None, "{path}");
        }
        assert_eq!(p.normalize(b"/\xff"), None);
    }

    #[test]
    fn aliases_are_replaced_once() {
        let p = paths(false, &[("/index.php", "/"), ("/shop/app.php", "/shop/")]);
        for (from, to) in [
            ("/index.php/login", "/login"),
            ("/index.php", "/"),
            ("/index.php/", "/"),
            ("/shop/app.php/a/b", "/shop/a/b"),
            ("/shop/app.php", "/shop"),
            ("/index.phpx/login", "/index.phpx/login"),
            ("/Index.php/login", "/Index.php/login"),
            ("/login", "/login"),
        ] {
            assert_eq!(
                p.normalize(from.as_bytes()).unwrap(),
                to.as_bytes(),
                "{from}"
            );
        }
        for path in ["/index.php/index.php/login", "/index.php/shop/app.php"] {
            assert_eq!(p.normalize(path.as_bytes()), None, "{path}");
        }
        let both = paths(true, &[("/index.php", "/")]);
        assert_eq!(both.normalize(b"/INDEX.PHP/Login").unwrap(), &b"/Login"[..]);
    }

    #[test]
    fn unclear_sites_are_refused() {
        let check = |p: &Paths, routes: &[&str]| p.check(routes.iter().copied());
        let index = paths(false, &[("/index.php", "/")]);
        assert!(check(&index, &["/", "/login", "/index"]).is_ok());
        assert!(check(&index, &["/index.php/login"]).is_err());
        assert!(check(&index, &["/index.php"]).is_err());
        assert!(check(&Paths::default(), &["/login", "/Login", "/a."]).is_ok());
        assert!(check(&paths(true, &[]), &["/login", "/Login/"]).is_err());
        assert!(check(&paths(true, &[]), &["/login."]).is_err());
        assert!(check(&paths(true, &[]), &["/a~1"]).is_err());
        for aliases in [
            &[("/", "/a")][..],
            &[("/a/", "/")],
            &[("/a", "/b;")],
            &[("/a", "/a/b")],
            &[("/a", "/b"), ("/b", "/c")],
            &[("/a", "/"), ("/a/b", "/")],
        ] {
            assert!(
                check(&paths(false, aliases), &["/"]).is_err(),
                "{aliases:?}"
            );
        }
        assert!(check(&paths(true, &[("/a", "/"), ("/A", "/b")]), &["/"]).is_err());
    }
}
