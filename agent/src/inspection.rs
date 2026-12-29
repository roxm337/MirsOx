//! CRS exceptions: one rule stops checking one field below one path of a site, until a
//! date. Every other rule, field, path and site keeps blocking. Operators never write
//! rules. They are built here from checked values, because one wrong rule stops nginx.
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, sync::LazyLock};

/// How far ahead an exception may end, in seconds.
pub const LONGEST: u64 = 90 * 86400;
const PER_SITE: usize = 20;
/// ModSecurity numbers the items of a JSON list. Items beyond these stay blocked.
const ITEMS: usize = 50;
/// nginx reads at most 4096 bytes per setting, so a list takes several rules.
const FIELDS_PER_RULE: usize = 10;
const FIRST_ID: usize = 10200;

static JSON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^json(?:\[\])?(?:\.[A-Za-z0-9_-]+(?:\[\])?)*$").unwrap());
static FORM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_-]*\])*$").unwrap());

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inspection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub rule: u32,
    /// Covers this path and everything below it.
    pub path: String,
    /// `comment` for a form or query field, `json.text` or `json.items[].note` for JSON.
    pub field: String,
    /// ModSecurity compares this with its own clock, so an end needs no other service.
    pub until: u64,
    pub owner: String,
    pub reason: String,
}

impl Exception {
    fn check(&self) -> Result<(), &'static str> {
        // Scoring and setup rules have other numbers. Without them, nothing would block.
        if !(911_000..945_000).contains(&self.rule) {
            return Err("Use the number of a CRS detection rule, from 911000 to 944999");
        }
        if !crate::paths::valid(&self.path) || (self.path.len() > 1 && self.path.ends_with('/')) {
            return Err(
                "Use an exception path like /api/comment without a query or trailing slash",
            );
        }
        let json = JSON.is_match(&self.field) && self.field != "json";
        if self.field.len() > 100
            || !(json || FORM.is_match(&self.field) && self.field != "json")
            || (json && self.field.matches("[]").count() > 1)
        {
            return Err("Use a field like comment, json.text or json.items[].note");
        }
        if !(1..=253_402_300_799).contains(&self.until) {
            return Err("Set an end date for the exception");
        }
        let text = |s: &str, longest| {
            !s.trim().is_empty() && s.chars().count() <= longest && !s.chars().any(char::is_control)
        };
        if !text(&self.owner, 80) || !text(&self.reason, 240) {
            return Err("Name an owner and a reason for the exception");
        }
        Ok(())
    }

    /// The names under which ModSecurity stores the values of the field.
    fn arguments(&self) -> Vec<String> {
        match self.field.split_once("[]") {
            Some((list, rest)) if JSON.is_match(&self.field) => (0..ITEMS)
                .map(|item| format!("{list}.array_{item}{rest}"))
                .collect(),
            _ => vec![self.field.clone()],
        }
    }

    /// For the audit log.
    pub fn describe(&self) -> String {
        let end = chrono::DateTime::from_timestamp(self.until as i64, 0).unwrap_or_default();
        format!(
            "{} in {} on {} until {}. {}. Owner {}",
            self.rule,
            self.field,
            self.path,
            end.format("%Y-%m-%d %H:%M UTC"),
            self.reason.trim_end_matches('.'),
            self.owner
        )
    }
}

impl Inspection {
    /// Policies without exceptions must serialize as before. Their digests are signed.
    pub fn is_default(&self) -> bool {
        self.exceptions.is_empty()
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.exceptions.len() > PER_SITE {
            return Err("Maximum 20 CRS exceptions per site");
        }
        let mut seen = HashSet::new();
        for exception in &self.exceptions {
            exception.check()?;
            if !seen.insert((exception.rule, &exception.path, &exception.field)) {
                return Err("This rule, path and field already have an exception");
            }
        }
        Ok(())
    }

    /// Stored policies stay valid after an end date, so only a new one is compared with it.
    pub fn ends_in_time(&self, now: u64) -> Result<(), &'static str> {
        match self.exceptions.iter().any(|e| e.until > now + LONGEST) {
            true => Err("A CRS exception must end within 90 days"),
            false => Ok(()),
        }
    }

    /// nginx settings for the server block of the site. Anything doubtful is left out,
    /// which means that it stays blocked.
    pub fn settings(&self) -> String {
        let mut rules = Vec::new();
        let valid = self.exceptions.iter().filter(|e| e.check().is_ok());
        for exception in valid.take(PER_SITE) {
            let path = exception.path.trim_end_matches('/').replace('.', "[.]");
            for arguments in exception.arguments().chunks(FIELDS_PER_RULE) {
                let removals: Vec<_> = arguments
                    .iter()
                    .map(|name| format!("ctl:ruleRemoveTargetById={};ARGS:{name}", exception.rule))
                    .collect();
                // ModSecurity lets ^ and $ match at line breaks inside a path.
                rules.push(format!(
                    "modsecurity_rules '\n\
                     SecRule REQUEST_FILENAME \"@rx \\A{path}(?:/|\\z)\" \
                     \"id:{},phase:1,pass,nolog,t:none,chain\"\n\
                     SecRule TIME_EPOCH \"@lt {}\" \"t:none,{}\"\n';\n",
                    FIRST_ID + rules.len(),
                    exception.until,
                    removals.join(",")
                ));
            }
        }
        rules.concat()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exception(rule: u32, path: &str, field: &str) -> Exception {
        Exception {
            rule,
            path: path.into(),
            field: field.into(),
            until: 1_800_000_000,
            owner: "sam".into(),
            reason: "Arabic comments".into(),
        }
    }

    fn with(exceptions: Vec<Exception>) -> Inspection {
        Inspection { exceptions }
    }

    #[test]
    fn one_rule_for_one_field_and_path() {
        assert_eq!(
            with(vec![exception(942100, "/api/v1.2", "json.text")]).settings(),
            "modsecurity_rules '\n\
             SecRule REQUEST_FILENAME \"@rx \\A/api/v1[.]2(?:/|\\z)\" \
             \"id:10200,phase:1,pass,nolog,t:none,chain\"\n\
             SecRule TIME_EPOCH \"@lt 1800000000\" \
             \"t:none,ctl:ruleRemoveTargetById=942100;ARGS:json.text\"\n';\n"
        );
        let whole = with(vec![exception(942100, "/", "comment[body]")]).settings();
        assert!(whole.contains("\"@rx \\A(?:/|\\z)\""));
        assert!(whole.contains(";ARGS:comment[body]\""));
        assert_eq!(Inspection::default().settings(), "");
    }

    #[test]
    fn lists_name_each_item_within_the_nginx_limit() {
        let field = format!("json.{}[].note", "a".repeat(88));
        let most = (0..20)
            .map(|i| exception(942100 + i, "/x", &field))
            .collect();
        let settings = with(most).settings();
        let rules: Vec<_> = settings.split("modsecurity_rules ").skip(1).collect();
        assert_eq!(rules.len(), 100);
        assert!(rules.iter().all(|rule| rule.len() < 4000));
        assert_eq!(settings.matches(".array_49.note").count(), 20);
        assert!(!settings.contains("array_50") && !settings.contains("[]"));
        for id in [10200, 10299] {
            assert_eq!(settings.matches(&format!("id:{id},")).count(), 1);
        }
        let top = with(vec![exception(942100, "/x", "json[].note")]).settings();
        assert!(top.contains("ARGS:json.array_0.note,"));
        // In a form, brackets are part of the name.
        let form = with(vec![exception(942100, "/x", "tags[]")]).settings();
        assert!(form.contains(";ARGS:tags[]\""));
    }

    #[test]
    fn unsafe_values_never_reach_nginx() {
        let mut wrong = vec![];
        for rule in [0, 900110, 910999, 945000, 949110, 980170] {
            wrong.push(exception(rule, "/x", "text"));
        }
        for path in [
            "", "x", "/x/", "/x y", "/x'", "/x$", "/x|/", "/a/../b", "/x%2f",
        ] {
            wrong.push(exception(942100, path, "text"));
        }
        for field in [
            "",
            "json",
            "a b",
            "a,b",
            "a;b",
            "a'b",
            "a\"b",
            "a\nb",
            "/a/",
            "a[",
            "a]b",
            "[a]",
            "json.a[].b[].c",
            "نص",
            &"a".repeat(101),
        ] {
            wrong.push(exception(942100, "/x", field));
        }
        wrong.push(Exception {
            until: 0,
            ..exception(942100, "/x", "text")
        });
        for (owner, reason) in [("", "why"), ("sam", " "), ("s\n", "why")] {
            wrong.push(Exception {
                owner: owner.into(),
                reason: reason.into(),
                ..exception(942100, "/x", "text")
            });
        }
        for exception in wrong {
            let name = json!(exception).to_string();
            let inspection = with(vec![exception]);
            assert!(inspection.validate().is_err(), "{name}");
            assert_eq!(inspection.settings(), "", "{name}");
        }
    }

    #[test]
    fn count_duplicates_and_end_date() {
        let numbered = |n| with((0..n).map(|i| exception(942100 + i, "/x", "a")).collect());
        assert!(numbered(20).validate().is_ok());
        assert!(numbered(21).validate().is_err());
        assert!(
            with(vec![exception(942100, "/x", "a"); 2])
                .validate()
                .is_err()
        );
        let one = numbered(1);
        assert!(one.ends_in_time(1_800_000_000 - LONGEST).is_ok());
        assert!(one.ends_in_time(1_800_000_000 - LONGEST - 1).is_err());
        assert!(one.ends_in_time(1_900_000_000).is_ok());
        assert_eq!(
            one.exceptions[0].describe(),
            "942100 in a on /x until 2027-01-15 08:00 UTC. Arabic comments. Owner sam"
        );
    }
}
