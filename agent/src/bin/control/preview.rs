//! Compare custom rule predicates on a bounded, read-only traffic snapshot.
use super::*;
use mirsox_agent::rules::{Action, Rule};
use std::collections::BTreeMap;

static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
const LIMIT: i64 = 2000;

#[derive(Deserialize)]
struct Sample {
    route: String,
    method: String,
    country: Option<String>,
    eligible: bool,
    n: usize,
}

#[derive(Default, Serialize)]
struct Counts {
    matched: usize,
    unmatched: usize,
    unknown: usize,
    missing: BTreeMap<&'static str, usize>,
}

#[derive(Default, Serialize)]
struct Impact {
    added: usize,
    removed: usize,
    unchanged: usize,
    unknown: usize,
}

impl Impact {
    fn record(&mut self, old: Option<bool>, new: Option<bool>, n: usize) {
        match (old, new) {
            (Some(false), Some(true)) => self.added += n,
            (Some(true), Some(false)) => self.removed += n,
            (Some(_), Some(_)) => self.unchanged += n,
            _ => self.unknown += n,
        }
    }
}

fn classify(r: &Rule, s: &Sample, at: u64, counts: &mut Counts) -> Option<bool> {
    if !s.eligible {
        *counts.missing.entry("policy_context").or_default() += s.n;
    } else if !r.applies_to(&s.route, &s.method, at)
        || matches!((&r.country, &s.country), (Some(a), Some(b)) if a != b)
    {
        counts.unmatched += s.n;
        return Some(false);
    } else {
        let mut complete = true;
        for (missing, key) in [
            (r.country.is_some() && s.country.is_none(), "country"),
            (r.network.is_some(), "network"),
            (r.path.is_some(), "path"),
            (r.content_type.is_some(), "content_type"),
            (r.accept.is_some(), "accept"),
            (r.user_agent.is_some(), "user_agent"),
            (r.asn.is_some(), "asn"),
            (r.bot_source.is_some(), "bot_source"),
        ] {
            if missing {
                complete = false;
                *counts.missing.entry(key).or_default() += s.n;
            }
        }
        if complete {
            counts.matched += s.n;
            return Some(true);
        }
    }
    counts.unknown += s.n;
    None
}

// As in live evaluation, any matching block overrides non-block actions.
fn blocked(rules: &[Rule], stats: &mut [Counts], s: &Sample, at: u64) -> Option<bool> {
    let mut result = s.eligible.then_some(false);
    for (rule, counts) in rules.iter().zip(stats) {
        let matched = classify(rule, s, at, counts);
        if rule.action == Action::Block && result != Some(true) && matched != Some(false) {
            result = matched;
        }
    }
    result
}

fn summary(rules: &[Rule], stats: Vec<Counts>) -> Vec<Value> {
    rules
        .iter()
        .zip(stats)
        .map(|(rule, counts)| json!({"id":rule.id, "action":rule.action, "counts":counts}))
        .collect()
}

pub async fn evaluate(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(data): Json<policies::Update>,
) -> Api {
    let _slot = SLOTS.try_acquire().map_err(|_| BUSY)?;
    let site = app.site(&id)?;
    let (expected, candidate, _) = policies::candidate(data, site)?;
    let generation = app.0.config.generation.get(..16).ok_or(STORAGE)?;
    // One PostgreSQL statement gives both sides the same snapshot. Limit before
    // grouping so rare routes cannot cause a scan of all retained history.
    let row = app
        .db()
        .await?
        .query_one(
            "SELECT revision, policy->'rules', (
            SELECT jsonb_agg(to_jsonb(g)) FROM (
                SELECT route,method,country,eligible,count(*) n FROM (
                    SELECT route,method,country,
                        (revision IS NOT NULL AND generation IS NOT DISTINCT FROM $2) eligible
                    FROM traffic WHERE site=$1 ORDER BY seq DESC LIMIT $3
                ) recent GROUP BY route,method,country,eligible
            ) g
        ) FROM revisions WHERE site=$1 ORDER BY revision DESC LIMIT 1",
            &[&id, &generation, &LIMIT],
        )
        .await?;
    let revision: i64 = row.get(0);
    if revision != expected {
        return Err(Error(
            StatusCode::CONFLICT,
            "Policy changed, fetch latest revision",
        ));
    }
    let current: Vec<Rule> =
        serde_json::from_value(row.get::<_, Option<Value>>(1).unwrap_or_else(|| json!([])))
            .map_err(|_| STORAGE)?;
    let draft: Vec<Rule> =
        serde_json::from_value(candidate["rules"].clone()).map_err(|_| STORAGE)?;
    let samples: Vec<Sample> =
        serde_json::from_value(row.get::<_, Option<Value>>(2).unwrap_or_else(|| json!([])))
            .map_err(|_| STORAGE)?;
    let at = now();
    let mut before: Vec<_> = current.iter().map(|_| Counts::default()).collect();
    let mut after: Vec<_> = draft.iter().map(|_| Counts::default()).collect();
    let mut total = 0;
    let mut impact = Impact::default();
    let mut routes = BTreeMap::<String, Impact>::new();
    for mut sample in samples {
        let route = site.routes.iter().find(|route| route.id == sample.route);
        sample.eligible &= route.is_some();
        let old = blocked(&current, &mut before, &sample, at);
        let new = blocked(&draft, &mut after, &sample, at);
        total += sample.n;
        impact.record(old, new, sample.n);
        let name = route.map_or("(unassigned)", |r| r.id.as_str());
        routes
            .entry(name.into())
            .or_default()
            .record(old, new, sample.n);
    }
    Ok(Json(
        json!({"revision":revision,"evaluated_at":at,"sample":total,"limit":LIMIT,
        "blocks":impact,"routes":routes,"current":summary(&current,before),"candidate":summary(&draft,after)}),
    ))
}
