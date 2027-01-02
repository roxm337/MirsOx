//! Shared deployment contract for the management service and collector.
pub mod endpoints;
pub mod geo;
pub mod inspection;
pub mod limits;
pub mod paths;
pub mod resources;
pub mod routes;
pub mod rules;
pub mod signed_policy;
pub mod sources;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::HashMap, net::IpAddr};
use std::{fs, io, time::Duration};

#[derive(Deserialize, Serialize)]
pub struct Deployment {
    pub generation: String,
    pub sites: Vec<Site>,
}

#[derive(Deserialize, Serialize)]
pub struct Site {
    pub id: String,
    pub host: String,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub client_ip: Option<ClientIp>,
    #[serde(default)]
    pub crs_bans: Option<CrsBans>,
    #[serde(default)]
    pub geo: geo::Availability,
    #[serde(default, skip_serializing_if = "paths::Paths::is_default")]
    pub paths: paths::Paths,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_limit: Option<limits::Size>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_limits: Option<limits::ClientLimits>,
}
impl Site {
    pub fn body_limit(&self, route: &Route) -> limits::Size {
        route.body_limit.or(self.body_limit).unwrap_or_default()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CrsBans {
    pub threshold: u32,
    pub seconds: u32,
    pub max_seconds: u32,
}
impl CrsBans {
    pub fn valid(&self) -> bool {
        (2..=10000).contains(&self.threshold)
            && (1..=86400).contains(&self.seconds)
            && (self.seconds..=86400).contains(&self.max_seconds)
    }
    pub fn duration(&self, hits: u64) -> Option<u32> {
        if !self.valid() || hits < u64::from(self.threshold) {
            return None;
        }
        let level = (hits / u64::from(self.threshold) - 1).min(17);
        Some((u64::from(self.seconds) << level).min(u64::from(self.max_seconds)) as u32)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientIp {
    pub header: ClientHeader,
    pub trusted_proxies: Vec<IpNet>,
}

#[derive(Deserialize, Serialize)]
pub enum ClientHeader {
    #[serde(rename = "X-Forwarded-For")]
    ForwardedFor,
    #[serde(rename = "CF-Connecting-IP")]
    Cloudflare,
    #[serde(rename = "X-Real-IP")]
    RealIp,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub websocket: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_limit: Option<limits::Size>,
    /// How long the origin may stay silent, 75 seconds by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_seconds: Option<u32>,
    /// The ID that stored policies used for this route before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renamed_from: Option<String>,
}

pub fn deployment() -> io::Result<Deployment> {
    Ok(serde_json::from_slice(&fs::read("/rendered/sites.json")?)?)
}

// Bans, risk signals, challenge tickets and heartbeats.
pub fn cache(service: &str) -> redis::RedisResult<redis::Client> {
    store("cache", service, service)
}

// Per-visitor quota records. Visitors decide how much is stored here, so it is a
// separate server that they cannot use to crowd out bans.
pub fn limits() -> redis::RedisResult<redis::Client> {
    store("limits", "agent", "limits")
}

/// Try again about once a second. By default the client waits up to a minute after the
/// first failures, and the gateway refuses every request until it is connected.
pub fn reconnecting() -> redis::aio::ConnectionManagerConfig {
    redis::aio::ConnectionManagerConfig::new()
        .set_max_delay(500)
        .set_connection_timeout(Duration::from_secs(1))
}

/// Read-only statistics of the same server, for the control service.
pub fn limits_metrics() -> redis::RedisResult<redis::Client> {
    store("limits", "metrics", "metrics")
}

fn store(host: &str, user: &str, secret: &str) -> redis::RedisResult<redis::Client> {
    let password = fs::read_to_string(format!("/run/secrets/redis_{secret}"))?;
    let mut config =
        redis::IntoConnectionInfo::into_connection_info(format!("redis://{host}:6379/"))?;
    config.redis.username = Some(user.to_owned());
    config.redis.password = Some(password.trim().to_owned());
    redis::Client::open(config)
}

pub fn database(role: &str) -> io::Result<tokio_postgres::Config> {
    let secret = match role {
        "waf" => "db_password",
        "waf_control" => "db_control",
        "waf_collector" => "db_collector",
        _ => return Err(io::Error::other("Unknown database role")),
    };
    let mut config = tokio_postgres::Config::new();
    config
        .host("db")
        .dbname("waf")
        .user(role)
        .password(fs::read_to_string(format!("/run/secrets/{secret}"))?.trim())
        .connect_timeout(Duration::from_secs(3));
    Ok(config)
}

/// The address that quotas, strikes and bans apply to. An IPv6 customer usually
/// controls a whole /64 and can change address at will, so the /64 is one client.
pub fn client_subject(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & (u128::MAX << 64)).into()),
        v4 => v4,
    }
}

/// How people see a subject: an IPv4 address or an IPv6 /64 network.
pub fn subject_label(subject: IpAddr) -> String {
    match subject {
        IpAddr::V6(v6) => format!("{v6}/64"),
        v4 => v4.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_range_for_every_visitor_is_noticed() {
        let policy = |range: &str| {
            serde_json::from_value::<Policy>(json!({"filters":{},"quotas":{},
                "networks":{"proxy":["192.0.2.0/24",range]}}))
            .unwrap()
        };
        for range in ["0.0.0.0/0", "::/0", "::ffff:0:0/96"] {
            assert!(policy(range).covers_everyone(), "{range}");
        }
        for range in [
            "10.0.0.0/8",
            "2000::/3",
            "192.0.2.0",
            "::ffff:192.0.2.0/120",
        ] {
            assert!(!policy(range).covers_everyone(), "{range}");
        }
    }

    #[test]
    fn one_subject_per_ipv4_address_and_ipv6_network() {
        let subject = |ip: &str| client_subject(ip.parse().unwrap());
        assert_eq!(subject("2001:db8:1:2::1"), subject("2001:db8:1:2:ffff::9"));
        assert_ne!(subject("2001:db8:1:2::1"), subject("2001:db8:1:3::1"));
        assert_eq!(subject("::ffff:192.0.2.1"), subject("192.0.2.1"));
        assert_ne!(subject("192.0.2.1"), subject("192.0.2.2"));
        assert_eq!(
            subject_label(subject("2001:db8:1:2::1")),
            "2001:db8:1:2::/64"
        );
        assert_eq!(subject_label(subject("192.0.2.1")), "192.0.2.1");
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Bots,
    Vpn,
    Proxy,
    Tor,
    Malicious,
}

impl Group {
    pub fn name(self) -> &'static str {
        match self {
            Self::Bots => "bots",
            Self::Vpn => "vpn",
            Self::Proxy => "proxy",
            Self::Tor => "tor",
            Self::Malicious => "malicious",
        }
    }
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Block,
    Observe,
    Off,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub requests: u32,
    pub seconds: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub defense: Defense,
    #[serde(default)]
    rules: Vec<rules::Rule>,
    filters: HashMap<Group, Mode>,
    pub quotas: HashMap<String, Budget>,
    #[serde(default)]
    networks: HashMap<Group, Vec<String>>,
    #[serde(default, skip_serializing_if = "inspection::Inspection::is_default")]
    pub crs: inspection::Inspection,
    /// How many independent publishers must list an address before the malicious filter
    /// blocks it. Below that, a match is only observed. One keeps older policies as signed.
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub confirmations: u8,
}

impl Policy {
    /// Whether an extra IP range covers every IPv4 or every IPv6 address.
    pub fn covers_everyone(&self) -> bool {
        self.networks.values().flatten().any(|raw| {
            raw.parse::<IpNet>()
                .is_ok_and(|net| net.prefix_len() == 0 || net.to_string() == "::ffff:0.0.0.0/96")
        })
    }
}

pub fn one() -> u8 {
    1
}

fn is_one(n: &u8) -> bool {
    *n == 1
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DefenseMode {
    #[default]
    Off,
    Observe,
    Challenge,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Defense {
    pub mode: DefenseMode,
    pub threshold: u8,
    pub routes: Vec<String>,
    pub attack_until: u64,
}
impl Default for Defense {
    fn default() -> Self {
        Self {
            mode: DefenseMode::Off,
            threshold: 60,
            routes: Vec::new(),
            attack_until: 0,
        }
    }
}

pub fn validate(mut policy: Policy, site: &Site) -> Result<Value, &'static str> {
    rules::validate(&policy.rules, site)?;
    policy.crs.validate(site)?;
    if !(1..=3).contains(&policy.confirmations) {
        return Err("Require one to three independent publishers");
    }
    let d = &policy.defense;
    let mut selected = std::collections::HashSet::new();
    if !(1..=100).contains(&d.threshold)
        || d.attack_until > 253402300799
        || ((d.mode != DefenseMode::Off || d.attack_until > 0) && d.routes.is_empty())
        || d.routes.iter().any(|id| {
            !selected.insert(id) || !site.routes.iter().any(|r| r.id == *id && !r.websocket)
        })
    {
        return Err("Choose valid non-WebSocket routes and a risk threshold from 1 to 100");
    }
    for group in [
        Group::Bots,
        Group::Proxy,
        Group::Vpn,
        Group::Tor,
        Group::Malicious,
    ] {
        policy.filters.entry(group).or_insert(Mode::Observe);
    }
    if policy.quotas.len() != site.routes.len()
        || site
            .routes
            .iter()
            .any(|r| !policy.quotas.contains_key(&r.id))
    {
        return Err("Provide a budget for every route and no other routes");
    }
    if policy
        .quotas
        .values()
        .any(|b| !(1..=10000).contains(&b.requests) || !(1..=3600).contains(&b.seconds))
    {
        return Err("Budget or network count out of range");
    }
    for ranges in policy.networks.values_mut() {
        if ranges.len() > 4096 {
            return Err("Budget or network count out of range");
        }
        for raw in ranges {
            let net = raw
                .parse::<IpNet>()
                .or_else(|_| raw.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| "Invalid IP address or CIDR")?;
            if net.addr() != net.network() {
                return Err("Use the network address for a CIDR");
            }
            *raw = net.to_string();
        }
    }
    Ok(json!(policy))
}

pub type ServiceError = Box<dyn std::error::Error + Send + Sync>;

pub async fn snapshot(
    db: &tokio_postgres::Client,
    config: &Deployment,
) -> Result<Value, ServiceError> {
    let ids: Vec<_> = config.sites.iter().map(|s| &s.id).collect();
    let mut sites = json!({});
    for row in db
        .query(
            "SELECT DISTINCT ON(site) site,revision,policy FROM revisions
        WHERE site=ANY($1::text[]) ORDER BY site,revision DESC",
            &[&ids],
        )
        .await?
    {
        let id: &str = row.get(0);
        let site = config
            .sites
            .iter()
            .find(|s| s.id == id)
            .ok_or("Unknown site")?;
        let mut policy = validate(serde_json::from_value(row.get(2))?, site)?;
        policy["revision"] = json!(row.get::<_, i64>(1));
        sites[id] = policy;
    }
    if sites.as_object().unwrap().len() != ids.len() {
        return Err("Site missing policy".into());
    }
    // Trials are signed with the envelope, outside the immutable revision.
    let mut trials = json!({});
    for row in db.query(
        "SELECT site,base,token,ends,rules,canary FROM rule_trials WHERE generation=$1 AND ends>extract(epoch from now())",
        &[&config.generation],
    ).await? {
        let id: &str = row.get(0);
        if sites[id]["revision"] == row.get::<_,i64>(1) {
            trials[id] = json!({"token":row.get::<_,String>(2), "ends":row.get::<_,i64>(3), "rules":row.get::<_,Value>(4),"canary":row.get::<_,bool>(5)});
        }
    }
    let routes: HashMap<_, _> = config
        .sites
        .iter()
        .map(|site| {
            let routes: HashMap<_, _> = site.routes.iter().map(|r| (&r.id, r)).collect();
            (&site.id, routes)
        })
        .collect();
    Ok(json!({"generation":config.generation,"sites":sites,"trials":trials,"inventory":routes}))
}

pub fn publish(path: &str, value: &impl Serialize) -> io::Result<()> {
    atomic_write(path, |writer| Ok(serde_json::to_writer(writer, value)?))
}

pub fn atomic_write(
    path: &str,
    write: impl FnOnce(&mut dyn io::Write) -> io::Result<()>,
) -> io::Result<()> {
    use std::io::{BufWriter, Write};
    use std::os::unix::fs::PermissionsExt;
    let mut tmp = tempfile::NamedTempFile::new_in(
        std::path::Path::new(path)
            .parent()
            .expect("output directory"),
    )?;
    {
        let mut buf = BufWriter::new(&mut tmp);
        write(&mut buf)?;
        buf.flush()?;
    }
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}
