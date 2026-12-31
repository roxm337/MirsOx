//! The only per-request inventory value crossing the agent boundary is a small
//! numeric code. Its meaning is scoped to a site, route and deployment generation.
use crate::{Route, paths::Paths};

pub const MAX: usize = 16;
const DEPTH: usize = 5;
pub const LAST_SHAPE: usize = MAX + DEPTH;
pub const CODE_LIMIT: i16 = ((LAST_SHAPE + 1) * MEDIA.len()) as i16;
pub const MEDIA: [&str; 8] = [
    "absent",
    "json",
    "form",
    "multipart",
    "xml",
    "text",
    "binary",
    "other",
];

fn media_type(raw: &str) -> usize {
    let kind = raw.split(';').next().unwrap_or_default().trim();
    if kind.is_empty() {
        return 0;
    }
    if kind.len() > 128 {
        return 7;
    }
    let suffix = |ext: &str| {
        kind.get(kind.len().saturating_sub(ext.len())..)
            .is_some_and(|s| s.eq_ignore_ascii_case(ext))
    };
    if kind.eq_ignore_ascii_case("application/json") || suffix("+json") {
        1
    } else if kind.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        2
    } else if kind.eq_ignore_ascii_case("multipart/form-data") {
        3
    } else if kind.eq_ignore_ascii_case("application/xml")
        || kind.eq_ignore_ascii_case("text/xml")
        || suffix("+xml")
    {
        4
    } else if kind
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("text/"))
    {
        5
    } else if kind.eq_ignore_ascii_case("application/octet-stream") {
        6
    } else {
        7
    }
}

fn parameter(segment: &str) -> bool {
    segment
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 32
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn overlaps(a: &str, b: &str, fold: bool) -> bool {
    a.split('/').count() == b.split('/').count()
        && a.split('/').zip(b.split('/')).all(|(x, y)| {
            parameter(x) || parameter(y) || x == y || fold && x.eq_ignore_ascii_case(y)
        })
}

impl Route {
    pub fn validate_endpoints(&self, paths: &Paths) -> Result<(), &'static str> {
        if self
            .owner
            .as_ref()
            .is_some_and(|o| o.trim().is_empty() || o.len() > 80 || o.chars().any(char::is_control))
        {
            return Err("Use a team name of at most 80 bytes");
        }
        if self.endpoints.len() > MAX {
            return Err("At most 16 endpoint templates per route");
        }
        for (i, t) in self.endpoints.iter().enumerate() {
            let prefix = self.path.trim_end_matches('/');
            if t.len() > 200
                || t.ends_with('/')
                || t.len() <= prefix.len()
                || !paths.covers(prefix, t.as_bytes())
                || !t.starts_with('/')
                || !t[1..].split('/').all(|s| {
                    parameter(s) || (!s.is_empty() && crate::paths::valid(&format!("/{s}")))
                })
            {
                return Err("Use a child path template like /orders/{id} under the route");
            }
            if self.endpoints[..i]
                .iter()
                .any(|old| overlaps(old, t, paths.ignore_case))
            {
                return Err("Overlapping endpoint templates on one route");
            }
        }
        Ok(())
    }

    pub fn endpoint_code(&self, paths: &Paths, path: &[u8], media: &str) -> Option<i16> {
        if !path.starts_with(b"/") {
            return None;
        }
        let path = path.strip_suffix(b"/").unwrap_or(path);
        let rest = paths.below(self.path.trim_end_matches('/'), path)?;
        let shape = if rest.is_empty() {
            0
        } else if let Some(i) = self.endpoints.iter().position(|template| {
            let mut values = path.split(|&b| b == b'/');
            template.split('/').all(|part| {
                values.next().is_some_and(|v| {
                    if parameter(part) {
                        !v.is_empty()
                    } else if paths.ignore_case {
                        v.eq_ignore_ascii_case(part.as_bytes())
                    } else {
                        v == part.as_bytes()
                    }
                })
            }) && values.next().is_none()
        }) {
            i + 1
        } else {
            MAX + rest.iter().filter(|&&b| b == b'/').take(DEPTH).count()
        };
        Some((shape * MEDIA.len() + media_type(media)) as i16)
    }

    pub fn endpoint_label(&self, shape: usize) -> Option<(String, bool)> {
        match shape {
            0 => Some((self.path.clone(), true)),
            1..=MAX => self.endpoints.get(shape - 1).map(|v| (v.clone(), true)),
            n if n <= LAST_SHAPE => Some((
                format!(
                    "{}{}{}",
                    self.path.trim_end_matches('/'),
                    "/{segment}".repeat(n - MAX),
                    if n == LAST_SHAPE { "/…" } else { "" }
                ),
                false,
            )),
            _ => None,
        }
    }
}
