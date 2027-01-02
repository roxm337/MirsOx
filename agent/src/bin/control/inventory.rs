//! Only trusted deployment metadata supplies labels. Stored observations never
//! carry a URL, content type string, parameter value or request identifier here.
use super::*;
use mirsox_agent::endpoints::{LAST_SHAPE, MAX, MEDIA};
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
struct Observations {
    requests: i64,
    last_seen: Option<i64>,
    methods: BTreeMap<String, i64>,
    media: BTreeMap<&'static str, i64>,
    statuses: BTreeMap<String, i64>,
}

pub async fn list(
    State(app): State<App>,
    Path(id): Path<String>,
    Query(filters): Query<operations::Filters>,
) -> Api {
    let site = app.site(&id)?;
    let seconds = filters.seconds()?;
    let generation = app.0.config.generation.get(..16).ok_or(STORAGE)?;
    let rows=app.db().await?.query(
        "SELECT route,method,endpoint,status/100,count(*), (extract(epoch FROM max(at))*1000)::bigint
         FROM traffic WHERE site=$1 AND generation=$2
           AND at >= now()-$3::bigint * interval '1 second'
           AND at>coalesce((SELECT discarded_through FROM traffic_cutoffs WHERE site=$1),'-infinity')
         GROUP BY route,method,endpoint,status/100",
        &[&id,&generation,&seconds]).await?;
    let mut observed = BTreeMap::new();
    let mut unknown = 0;
    let mut unavailable = 0;
    let mut classified = 0;
    for route in &site.routes {
        for shape in 0..=route.endpoints.len() {
            observed.insert((route.id.as_str(), shape), Observations::default());
        }
    }
    for row in rows {
        let count: i64 = row.get(4);
        let name: &str = row.get(0);
        let Some(code) = row
            .get::<_, Option<i16>>(2)
            .and_then(|v| usize::try_from(v).ok())
        else {
            unavailable += count;
            continue;
        };
        let shape = code / MEDIA.len();
        let Some(route) = site.routes.iter().find(|r| r.id == name) else {
            unavailable += count;
            continue;
        };
        if shape > LAST_SHAPE || (shape > route.endpoints.len() && shape <= MAX) {
            unavailable += count;
            continue;
        }
        if shape > MAX {
            unknown += count;
        }
        let record = observed.entry((route.id.as_str(), shape)).or_default();
        classified += count;
        record.requests += count;
        record.last_seen = record.last_seen.max(row.get(5));
        *record.methods.entry(row.get(1)).or_default() += count;
        *record.media.entry(MEDIA[code % MEDIA.len()]).or_default() += count;
        *record
            .statuses
            .entry(format!("{}xx", row.get::<_, i32>(3)))
            .or_default() += count;
    }
    let mut entries = Vec::new();
    for route in &site.routes {
        for shape in 0..=LAST_SHAPE {
            if let Some(stats) = observed.remove(&(route.id.as_str(), shape))
                && let Some((template, registered)) = route.endpoint_label(shape)
            {
                entries.push(
                    json!({"route":route.id,"template":template,"owner":route.owner,
                    "registered":registered,"contract":null,"stats":stats}),
                );
            }
        }
    }
    Ok(Json(
        json!({"generation":generation,"classified":classified,"unknown":unknown,
        "unavailable":unavailable,"entries":entries,"gaps":resources::gaps(&id,seconds).await}),
    ))
}
