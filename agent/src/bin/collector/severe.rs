//! nginx adds the client address and the full request to every request error. Print a fixed
//! description instead, so container logs hold neither and serious errors stay visible.
use regex::Regex;
use std::{
    collections::HashMap,
    sync::LazyLock,
    time::{Duration, Instant},
};

static LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9/]+ [0-9:]+ \[(crit|alert|emerg)\] [0-9]+#[0-9]+: (?:\*[0-9]+ )?(.*)$")
        .unwrap()
});
static ERRNO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"failed \(([0-9]{1,3}): ").unwrap());
static CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{1,30}\(\)").unwrap());
const REPEAT: Duration = Duration::from_secs(60);

// Match only nginx's own words, never text that a visitor can choose.
const KNOWN: [(&str, &str); 10] = [
    (
        "worker_connections are not enough",
        "connection limit reached, new connections are refused",
    ),
    (
        "header already sent",
        "a response was cut off after it started",
    ),
    ("SSL_", "TLS error"),
    ("connect() ", "cannot connect to an upstream"),
    ("open() ", "cannot open a file"),
    ("pwrite() ", "cannot write to disk"),
    ("accept4() ", "cannot accept a connection"),
    ("socket() ", "cannot open a socket"),
    ("alloc", "out of memory"),
    ("memalign", "out of memory"),
];

fn describe(line: &str) -> Option<(&'static str, String)> {
    let found = LINE.captures(line)?;
    let level = match &found[1] {
        "crit" => "critical",
        "alert" => "alert",
        _ => "emergency",
    };
    // Quoted text and everything from the client field on can hold visitor data.
    let message = found.get(2)?.as_str().split(", client: ").next()?;
    let own = message.split('"').next()?;
    let mut text = match KNOWN.iter().find(|(words, _)| own.contains(words)) {
        Some((_, text)) => (*text).to_owned(),
        None => match CALL.find(own) {
            Some(call) => format!("unrecognized error in {}", call.as_str()),
            None => "unrecognized error".to_owned(),
        },
    };
    if let Some(code) = ERRNO.captures(message) {
        text.push_str(&format!(" (system error {})", &code[1]));
    }
    Some((level, text))
}

#[derive(Default)]
pub struct Severe {
    // Text comes from the short fixed list and three-digit codes, so this stays small.
    printed: HashMap<String, (Instant, u64)>,
}

impl Severe {
    /// Returns whether the line was a serious nginx error.
    pub fn record(&mut self, line: &str) -> bool {
        let Some((level, text)) = describe(line) else {
            return false;
        };
        if let Some(message) = self.message(format!("Gateway {level}: {text}"), Instant::now()) {
            eprintln!("{message}");
        }
        true
    }

    // Visitors can cause some of these at will. Print each kind at most once a minute.
    fn message(&mut self, text: String, now: Instant) -> Option<String> {
        match self.printed.get_mut(&text) {
            Some((last, repeats)) if now < *last + REPEAT => {
                *repeats += 1;
                None
            }
            Some(seen) => {
                let (_, repeats) = std::mem::replace(seen, (now, 0));
                Some(if repeats > 0 {
                    format!("{text}. Repeated {repeats} more times since the last message")
                } else {
                    text
                })
            }
            None => {
                self.printed.insert(text.clone(), (now, 0));
                Some(text)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visitor_data_never_reaches_the_description() {
        let request = r#", client: 198.51.100.77, server: shop.test, request: "GET /private?token=SECRET HTTP/1.1", upstream: "http://10.0.0.1:8000/private?token=SECRET", host: "shop.test""#;
        for (level, message, expected) in [
            (
                "alert",
                "*3 header already sent while sending to client",
                "a response was cut off after it started",
            ),
            (
                "alert",
                "1024 worker_connections are not enough while connecting to upstream",
                "connection limit reached, new connections are refused",
            ),
            (
                "crit",
                r#"*4 open() "/data/private/198.51.100.77" failed (13: Permission denied)"#,
                "cannot open a file (system error 13)",
            ),
            (
                "emerg",
                r#"*4 mystery() "/data/private" failed (5: Input/output error)"#,
                "unrecognized error in mystery() (system error 5)",
            ),
            (
                "crit",
                "*5 connect() to 10.0.0.1:8000 failed (99: Cannot assign requested address) while connecting to upstream",
                "cannot connect to an upstream (system error 99)",
            ),
            (
                "crit",
                "*6 something new about 198.51.100.77",
                "unrecognized error",
            ),
        ] {
            let line = format!("2026/12/28 14:45:25 [{level}] 611#611: {message}{request}");
            let (_, text) = describe(&line).unwrap();
            assert_eq!(text, expected);
        }
        // A visitor cannot pick the description by placing the words in a request.
        let line = format!(
            r#"2026/12/28 14:45:25 [crit] 1#1: *7 new problem{}"#,
            request.replace("/private", "/header already sent")
        );
        assert_eq!(describe(&line).unwrap().1, "unrecognized error");
        assert!(describe(&line.replace("[crit]", "[error]")).is_none());
    }

    #[test]
    fn repeated_errors_are_summarized() {
        let mut severe = Severe::default();
        let start = Instant::now();
        let mut at = |seconds| severe.message("x".into(), start + Duration::from_secs(seconds));
        assert_eq!(at(0).unwrap(), "x");
        assert_eq!(at(1), None);
        assert_eq!(at(59), None);
        assert!(at(60).unwrap().contains("2 more times"));
        assert_eq!(at(121).unwrap(), "x");
    }
}
