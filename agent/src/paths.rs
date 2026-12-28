//! Path syntax for routes and rules.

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
}
