//! Refresh only operator-installed DB-IP Lite databases over fixed HTTPS endpoints.
use super::*;
use chrono::DateTime;
use mirsox_agent::{
    ServiceError,
    geo::{ASN, Availability, COUNTRY},
};
use sha1::{Digest, Sha1};
use std::{
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
};

pub fn enabled() -> bool {
    ["WAF_DBIP_UPDATES", "WAF_FEEDS"]
        .iter()
        .all(|k| std::env::var(k).as_deref() == Ok("1"))
}

pub async fn status(State(app): State<App>) -> Api {
    let response = app
        .0
        .intel
        .get("http://localhost/databases")
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| STORAGE)?;
    let current: Availability =
        serde_json::from_slice(&response.bytes().await.map_err(|_| STORAGE)?)
            .map_err(|_| STORAGE)?;
    Ok(Json(json!({"loaded":current,"updates":enabled()})))
}

fn month(epoch: u64) -> Result<String, ServiceError> {
    Ok(DateTime::from_timestamp(epoch.try_into()?, 0)
        .ok_or("invalid timestamp")?
        .format("%Y-%m")
        .to_string())
}

async fn download(
    client: &reqwest::Client,
    url: &str,
    max: usize,
) -> Result<Vec<u8>, ServiceError> {
    let mut response = client.get(url).send().await?;
    if !response.status().is_success() {
        return Err("download failed".into());
    }
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > max - data.len() {
            return Err("oversized download".into());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn checksum<'a>(html: &'a str, url: &str) -> Option<&'a str> {
    let (before, _) = html.split_once(url)?;
    let before = before
        .strip_suffix("href='")
        .or_else(|| before.strip_suffix("href=\""))?;
    let (_, section) = before.rsplit_once("SHA1SUM")?;
    if section.len() > 512 || section.contains("href=") {
        return None;
    }
    section
        .split(['>', '<'])
        .map(str::trim)
        .find(|s| s.len() == 40 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn install(
    name: &str,
    kind: &str,
    previous: u64,
    archive: Vec<u8>,
    expected: String,
) -> Result<u64, ServiceError> {
    const MAX: u64 = 64 * 1024 * 1024;
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(&archive[..])
        .take(MAX + 1)
        .read_to_end(&mut data)?;
    // Match the publisher's checksum of the decompressed MMDB.
    if data.len() as u64 > MAX
        || !format!("{:x}", Sha1::digest(&data)).eq_ignore_ascii_case(&expected)
    {
        return Err("invalid database checksum or size".into());
    }
    let db = maxminddb::Reader::from_source(data.as_slice())?;
    let epoch = db.metadata.build_epoch;
    if db.metadata.database_type != kind
        || epoch <= previous
        || epoch > now() + 3600
        || db.metadata.node_count < 100_000
    {
        return Err("invalid database release".into());
    }
    let probe = "8.8.8.8".parse()?;
    let valid = match kind {
        COUNTRY => db
            .lookup(probe)?
            .decode::<maxminddb::geoip2::Country>()?
            .and_then(|c| c.country.iso_code)
            .is_some(),
        ASN => db
            .lookup(probe)?
            .decode::<maxminddb::geoip2::Asn>()?
            .and_then(|a| a.autonomous_system_number)
            .is_some(),
        _ => false,
    };
    if !valid {
        return Err("invalid database records".into());
    }
    let mut tmp = tempfile::NamedTempFile::new_in("/geo-cache")?;
    tmp.write_all(&data)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    tmp.as_file().sync_all()?;
    tmp.persist(format!("/geo-cache/{name}.mmdb"))?;
    Ok(epoch)
}

async fn refresh(
    client: &reqwest::Client,
    name: &'static str,
    kind: &'static str,
    previous: u64,
) -> Result<u64, ServiceError> {
    let release = month(now())?;
    if month(previous)? >= release {
        return Ok(previous);
    }
    let url = format!("https://download.db-ip.com/free/dbip-{name}-lite-{release}.mmdb.gz");
    let page = download(
        client,
        &format!("https://db-ip.com/db/download/ip-to-{name}-lite"),
        512 * 1024,
    )
    .await?;
    let expected = checksum(std::str::from_utf8(&page)?, &url)
        .ok_or("missing release checksum")?
        .to_owned();
    let archive = download(client, &url, 32 * 1024 * 1024).await?;
    tokio::task::spawn_blocking(move || install(name, kind, previous, archive, expected)).await?
}

pub fn start(initial: Availability) -> Result<(), Box<dyn std::error::Error>> {
    if !enabled() || !(initial.dbip_country || initial.dbip_asn) {
        return Ok(());
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .build()?;
    tokio::spawn(async move {
        let mut databases = [
            (
                "country",
                COUNTRY,
                initial.dbip_country,
                initial.country_epoch,
            ),
            ("asn", ASN, initial.dbip_asn, initial.asn_epoch),
        ];
        loop {
            for (name, kind, active, epoch) in &mut databases {
                if !*active {
                    continue;
                }
                match refresh(&client, name, kind, *epoch).await {
                    Ok(updated) => *epoch = updated,
                    Err(err) => eprintln!("DB-IP {name} refresh deferred: {err}"),
                }
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checksum_must_belong_to_requested_release() {
        let digest = "a".repeat(40);
        let page = format!("SHA1SUM</dt><dd>{digest}</dd><a href='csv'>CSV</a><a href='mmdb'>");
        assert_eq!(checksum(&page, "mmdb"), None);
        let page = format!("SHA1SUM</dt><dd>{digest}</dd><a href='mmdb'>");
        assert_eq!(checksum(&page, "mmdb"), Some(digest.as_str()));
        assert_eq!(checksum(&page, "missing"), None);
    }
}
