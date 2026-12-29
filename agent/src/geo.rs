//! Optional offline databases. The operator's files remain read-only.
use maxminddb::{Reader, geoip2};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::Arc, time::Duration};
use tokio::sync::watch;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Availability {
    pub country: bool,
    pub dbip_country: bool,
    pub asn: bool,
    pub dbip_asn: bool,
    pub country_epoch: u64,
    pub asn_epoch: u64,
}

type Database = Reader<Vec<u8>>;
#[derive(Default)]
pub struct Geo {
    country: Option<Database>,
    asn: Option<Database>,
}

pub const COUNTRY: &str = "DBIP-Country-Lite";
pub const ASN: &str = "DBIP-ASN-Lite (compat=GeoLite2-ASN)";

fn database(name: &str, suffix: &str, kind: &str) -> Result<Option<Database>, crate::ServiceError> {
    let path = format!("/geoip/{name}.mmdb");
    if !Path::new(&path).try_exists()? {
        return Ok(None);
    }
    let db = Reader::open_readfile(&path)?;
    if db.metadata.database_type == kind {
        let cache = format!("/geo-cache/{name}.mmdb");
        if Path::new(&cache).exists() {
            match Reader::open_readfile(&cache) {
                Ok(new) if new.metadata.database_type == kind => {
                    if new.metadata.build_epoch > db.metadata.build_epoch {
                        return Ok(Some(new));
                    }
                }
                _ => eprintln!("Ignoring invalid cached {name} database"),
            }
        }
    } else if !db.metadata.database_type.ends_with(suffix) {
        return Err(format!("Expected {suffix} database at {path}").into());
    }
    Ok(Some(db))
}

impl Geo {
    pub fn open() -> Result<Self, crate::ServiceError> {
        Ok(Self {
            country: database("country", "-Country", COUNTRY)?,
            asn: database("asn", "-ASN", ASN)?,
        })
    }
    pub fn country_only() -> Result<Self, crate::ServiceError> {
        Ok(Self {
            country: database("country", "-Country", COUNTRY)?,
            asn: None,
        })
    }
    pub fn availability(&self) -> Availability {
        Availability {
            country: self.country.is_some(),
            dbip_country: self
                .country
                .as_ref()
                .is_some_and(|db| db.metadata.database_type == COUNTRY),
            asn: self.asn.is_some(),
            dbip_asn: self
                .asn
                .as_ref()
                .is_some_and(|db| db.metadata.database_type == ASN),
            country_epoch: self
                .country
                .as_ref()
                .map_or(0, |db| db.metadata.build_epoch),
            asn_epoch: self.asn.as_ref().map_or(0, |db| db.metadata.build_epoch),
        }
    }

    // Only check the private updater volume. A replacement is built off the
    // request path, then swapped in without invalidating in-flight requests.
    pub fn watch(country_only: bool) -> Result<watch::Receiver<Arc<Self>>, crate::ServiceError> {
        let load = if country_only {
            Self::country_only
        } else {
            Self::open
        };
        let stamp = || {
            ["country", "asn"].map(|name| {
                std::fs::metadata(format!("/geo-cache/{name}.mmdb"))
                    .and_then(|m| m.modified())
                    .ok()
            })
        };
        let mut last = stamp();
        let initial = load()?;
        let mut current = initial.availability();
        let (tx, rx) = watch::channel(Arc::new(initial));
        if current.dbip_country || current.dbip_asn {
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let next = stamp();
                    if next[0] == last[0] && (country_only || next[1] == last[1]) {
                        continue;
                    }
                    if let Ok(Ok(candidate)) = tokio::task::spawn_blocking(load).await {
                        let v = candidate.availability();
                        if v.country_epoch >= current.country_epoch
                            && v.asn_epoch >= current.asn_epoch
                            && v.dbip_country == current.dbip_country
                            && v.dbip_asn == current.dbip_asn
                        {
                            last = next;
                            current = v;
                            if tx.send(Arc::new(candidate)).is_err() {
                                break;
                            }
                            continue;
                        }
                    }
                    eprintln!("Keeping previous GeoIP databases after refresh failure");
                }
            });
        }
        Ok(rx)
    }

    pub fn country(&self, ip: IpAddr) -> Option<&str> {
        self.country
            .as_ref()?
            .lookup(ip)
            .ok()?
            .decode::<geoip2::Country>()
            .ok()??
            .country
            .iso_code
    }
    pub fn network(&self, ip: IpAddr) -> Option<geoip2::Asn<'_>> {
        self.asn.as_ref()?.lookup(ip).ok()?.decode().ok()?
    }
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        self.network(ip)?.autonomous_system_number
    }
}
