//! One-shot startup. Only the volume ownership step needs root.
mod checkpoint;
mod inventory;
mod locations;
mod migration;
mod origin;
mod preflight;
use mirsox_agent::{
    ClientHeader, ClientIp, Deployment, Policy, Route, ServiceError, Site, atomic_write, database,
    limits::{ClientLimits, Size},
    paths::Paths,
    publish, snapshot, validate,
};
use origin::Origin;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::{
        fs::{MetadataExt, chown},
        process::CommandExt,
    },
    process::Command,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    origins: HashMap<String, Origin>,
    sites: Vec<Registration>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: String,
    host: String,
    origin: String,
    routes: Vec<Route>,
    initial: Policy,
    client_ip: Option<ClientIp>,
    crs_bans: Option<mirsox_agent::CrsBans>,
    /// Accept `;` in paths. Some servers ignore the text after it, which would let
    /// `/admin;x` reach `/admin` without matching its rules or route limits.
    #[serde(default)]
    path_parameters: bool,
    #[serde(default)]
    paths: Paths,
    body_limit: Option<Size>,
    client_limits: Option<ClientLimits>,
}

struct Plan {
    deployment: Deployment,
    initial: Vec<Value>,
    nginx: String,
    manifest: Value,
}

#[cfg(test)]
fn compile(raw: &str) -> Result<Plan, ServiceError> {
    compile_with(raw, Default::default())
}
fn compile_with(raw: &str, geo: mirsox_agent::geo::Availability) -> Result<Plan, ServiceError> {
    // The message names the line. The error itself would repeat the whole file.
    let config: Config = toml::from_str(raw).map_err(|error| error.to_string())?;
    let id = Regex::new(r"^[a-z][a-z0-9-]{0,31}$")?;
    let host = Regex::new(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")?;
    if !(1..=100).contains(&config.sites.len()) {
        return Err("Expected 1 to 100 sites".into());
    }
    for (key, origin) in &config.origins {
        if !id.is_match(key) {
            return Err("Invalid origin ID".into());
        }
        origin
            .validate()
            .map_err(|error| format!("Origin {key}: {error}"))?;
    }
    let generation = format!("{:x}", Sha256::digest(raw.as_bytes()));
    let mut nginx = format!(include_str!("health.conf"), generation = generation);
    let mut sites = Vec::new();
    let mut initial = Vec::new();
    let mut bindings = Vec::new();
    for entry in config.sites {
        let origin = config
            .origins
            .get(&entry.origin)
            .ok_or("Missing approved origin")?;
        let site = Site {
            id: entry.id,
            host: entry.host,
            routes: entry.routes,
            client_ip: entry.client_ip,
            crs_bans: entry.crs_bans,
            geo,
            paths: entry.paths,
            body_limit: entry.body_limit,
            client_limits: entry.client_limits,
        };
        if site.crs_bans.as_ref().is_some_and(|b| !b.valid()) {
            return Err("Invalid CRS ban threshold or duration".into());
        }
        if site.client_limits.is_some_and(|limits| !limits.valid()) {
            return Err("Client limits must be between 1 and 10000".into());
        }
        let silent = site.routes.iter().filter_map(|route| route.idle_seconds);
        if silent.into_iter().any(|s| !(1..=3600).contains(&s)) {
            return Err("idle_seconds must be between 1 and 3600".into());
        }
        if !id.is_match(&site.id)
            || site.host.len() > 253
            || !host.is_match(&site.host)
            || sites
                .iter()
                .any(|s: &Site| s.id == site.id || s.host == site.host)
            || !(1..=64).contains(&site.routes.len())
        {
            return Err("Invalid or duplicate site, hostname or route count".into());
        }
        let mut routes = HashSet::new();
        let mut paths = HashSet::new();
        for route in &site.routes {
            route.validate_endpoints(&site.paths)?;
            if !id.is_match(&route.id)
                || !routes.insert(&route.id)
                || !mirsox_agent::paths::valid(&route.path)
                || matches!(
                    route.path.trim_end_matches('/'),
                    "/_waf_check" | "/_waf_verify"
                )
                || !paths.insert(route.path.trim_end_matches('/'))
            {
                return Err("Invalid or duplicate route ID or path".into());
            }
        }
        let former: Vec<_> = site
            .routes
            .iter()
            .filter_map(|r| r.renamed_from.as_ref())
            .collect();
        if former
            .iter()
            .any(|old| !id.is_match(old) || routes.contains(old))
            || former.iter().collect::<HashSet<_>>().len() != former.len()
        {
            return Err(format!(
                "Site {}: renamed_from must name a route ID that no route uses now",
                site.id
            )
            .into());
        }
        site.paths
            .check(site.routes.iter().map(|route| route.path.as_str()))
            .map_err(|error| format!("Site {}: {error}", site.id))?;
        if entry.path_parameters && !site.paths.is_default() {
            return Err(format!(
                "Site {}: paths and path_parameters cannot be combined, because `;` would \
                 hide the path that a route or rule needs to see",
                site.id
            )
            .into());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        if entry.initial.defense.attack_until > now + 86400 {
            return Err("Under Attack mode must expire within 24 hours".into());
        }
        entry.initial.crs.ends_in_time(now)?;
        initial.push(validate(entry.initial, &site)?);
        let (geo, identity) = identity_rules(&site, sites.len())?;
        nginx.push_str(&geo);
        let (config, binding) =
            server(&site, origin, &generation, &identity, entry.path_parameters);
        nginx.push_str(&config);
        bindings.push(binding);
        sites.push(site);
    }
    Ok(Plan {
        manifest: inventory::manifest(&generation, &nginx, bindings),
        deployment: Deployment { generation, sites },
        initial,
        nginx,
    })
}

// Give each server a separate geo variable. A resolved address still inside
// the proxy pool means no distinct client was established. Reject it before
// it can consume a shared quota or become the target of an operator ban.
fn identity_rules(site: &Site, index: usize) -> Result<(String, String), ServiceError> {
    let Some(config) = &site.client_ip else {
        return Ok(Default::default());
    };
    let (header, recursive) = match config.header {
        ClientHeader::ForwardedFor => ("X-Forwarded-For", "on"),
        ClientHeader::Cloudflare => ("CF-Connecting-IP", "off"),
        ClientHeader::RealIp => ("X-Real-IP", "off"),
    };
    if !(1..=1024).contains(&config.trusted_proxies.len()) {
        return Err("Specify 1 to 1024 trusted proxy CIDRs".into());
    }
    let variable = format!("$waf_unresolved_{index}");
    let mut geo = format!("geo $remote_addr {variable} {{\n    default 0;\n");
    let mut directives = format!("real_ip_header {header};\n    real_ip_recursive {recursive};\n");
    let mut seen = HashSet::new();
    for net in &config.trusted_proxies {
        if net.prefix_len() == 0
            || net.addr() != net.network()
            || !seen.insert(net)
            || net.addr() != net.addr().to_canonical()
        {
            return Err(format!("Invalid or duplicate trusted proxy CIDR for {}", site.id).into());
        }
        geo.push_str(&format!("    {net} 1;\n"));
        directives.push_str(&format!("    set_real_ip_from {net};\n"));
    }
    geo.push_str("}\n");
    directives.push_str(&format!("    if ({variable}) {{ return 400; }}"));
    Ok((geo, directives))
}

// All interpolated fields are validated above. Neither API text nor policy
// values are allowed to contribute nginx directives.
fn server(
    site: &Site,
    origin: &Origin,
    generation: &str,
    identity: &str,
    path_parameters: bool,
) -> (String, Value) {
    let mut records = Vec::new();
    let mut locations = String::new();
    let limits = site.client_limits.unwrap_or_default();
    let rate = limits.requests_per_second;
    // Sites with the default rate share one zone. Its keys start with the hostname.
    let (zone, limiter) = if rate == ClientLimits::default().requests_per_second {
        Default::default()
    } else {
        let zone = format!("_{}", site.id);
        let line = format!(
            "limit_req_zone \"$server_name:$client_network\" zone=visitor{zone}:10m rate={rate}r/s;\n"
        );
        (zone, line)
    };
    for location in locations::locations(site) {
        records.push(location.describe(site));
        let Some(route) = location.route else {
            locations.push_str(&format!(
                "    location {} {{ return 404; }}\n",
                location.pattern
            ));
            continue;
        };
        locations.push_str(&format!(
            include_str!("route.conf"),
            pattern = location.pattern,
            route = route.id,
            upgrade = if route.websocket { "$ws" } else { "\"\"" },
            scheme = if origin.tls { "https" } else { "http" },
            name = origin.tls_name(),
            ca = origin.bundle(),
            body = site.body_limit(route).bytes(),
            zone = zone,
            burst = limits.burst,
            connections = limits.connections,
            idle = route.idle_seconds.unwrap_or(75),
            id = site.id
        ));
    }
    let largest = site.routes.iter().map(|r| site.body_limit(r).bytes()).max();
    let patience = 1 + 2 * largest.unwrap_or_default().div_ceil(1 << 20);
    // Paths hold no quotes, dollar signs or backslashes.
    let paths = if site.paths.is_default() {
        String::new()
    } else {
        format!(
            "proxy_set_header X-Waf-Paths '{}';",
            serde_json::json!(site.paths)
        )
    };
    let config = format!(
        include_str!("site.conf"),
        server = origin.server(),
        host = site.host,
        host_pattern = site.host.replace('.', "[.]"),
        id = site.id,
        generation = generation,
        identity = identity,
        parameters = if path_parameters {
            ""
        } else {
            "if ($path_parameters) { return 400; }"
        },
        paths = paths,
        patience = patience,
        locations = locations
    );
    let http = format!(include_str!("http.conf"), host = site.host);
    (
        limiter + &config + &http,
        inventory::binding(site, origin, path_parameters, records),
    )
}

fn mounted() -> Result<Plan, ServiceError> {
    let geo = mirsox_agent::geo::Geo::open()?.availability();
    compile_with(&fs::read_to_string("/config/sites.toml")?, geo)
}

#[tokio::main(flavor = "current_thread")]
async fn initialize() -> Result<(), ServiceError> {
    let plan = mounted()?;
    let (mut db, conn) = database("waf")?.connect(tokio_postgres::NoTls).await?;
    tokio::spawn(conn);
    let tx = db.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(29240)", &[])
        .await?;
    tx.batch_execute(include_str!("schema.sql")).await?;
    let control = fs::read_to_string("/run/secrets/db_control")?;
    let collector = fs::read_to_string("/run/secrets/db_collector")?;
    tx.query_one(
        "SELECT set_config('waf.waf_control',$1,true),set_config('waf.waf_collector',$2,true)",
        &[&control.trim(), &collector.trim()],
    )
    .await?;
    tx.batch_execute(include_str!("roles.sql")).await?;
    let seed = tx
        .prepare(
            "INSERT INTO revisions(site,revision,policy) VALUES($1,1,$2) ON CONFLICT DO NOTHING",
        )
        .await?;
    for (site, policy) in plan.deployment.sites.iter().zip(&plan.initial) {
        tx.execute(&seed, &[&site.id, policy]).await?;
    }
    for change in migration::changes(&tx, &plan).await? {
        change.save(&tx).await?;
        println!("{change}");
    }
    let policies = snapshot(tx.client(), &plan.deployment).await?;
    tx.commit().await?;
    mirsox_agent::signed_policy::initialize(&policies)?;
    listen_on_ipv6()?;
    publish("/rendered/routes.json", &plan.manifest)?;
    publish("/rendered/sites.json", &plan.deployment)?;
    atomic_write("/rendered/sites.conf", |writer| {
        writer.write_all(plan.nginx.as_bytes())
    })?;
    Ok(())
}

// nginx refuses to start with an IPv6 listener on a kernel without IPv6. Bootstrap runs
// on the same kernel. Keep this out of sites.conf, which only depends on the site file.
fn listen_on_ipv6() -> Result<(), ServiceError> {
    let supported = std::net::UdpSocket::bind("[::]:0").is_ok();
    for (file, options) in [
        ("ipv6_default.inc", "8443 ssl default_server"),
        ("ipv6_site.inc", "8443 ssl"),
        ("ipv6_http_default.inc", "8080 default_server"),
        ("ipv6_http.inc", "8080"),
    ] {
        atomic_write(&format!("/rendered/{file}"), |out| match supported {
            true => writeln!(out, "listen [::]:{options};"),
            false => writeln!(out, "# No IPv6 on this host"),
        })?;
    }
    Ok(())
}

const USER: u32 = 10001;

/// Give the volumes to the services, then run this command as an ordinary user.
fn without_root(command: &[String]) -> Result<(), ServiceError> {
    for (dir, id) in [
        ("/state", USER),
        ("/policy-trust", USER),
        ("/geo-cache", USER),
        ("/rendered", USER),
        ("/telemetry", USER),
        ("/buffer", USER),
        ("/run/waf", 101),
        ("/run/intel", 101),
    ] {
        chown(dir, Some(id), Some(id))?;
    }
    Err(Command::new(std::env::current_exe()?)
        .args(command)
        .gid(USER)
        .uid(USER)
        .exec()
        .into())
}

fn main() -> Result<(), ServiceError> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    // These read stored policies and the signing key. Only the ownership above needs root.
    let steps = ["plan", "revert", "checkpoint", "restore-checkpoint"];
    if matches!(&args[..], [step] if steps.contains(&step.as_str()))
        && fs::metadata("/proc/self")?.uid() == 0
    {
        return without_root(&args);
    }
    match args.as_slice() {
        [cmd, file, dir] if cmd == "check" => return preflight::check(file, dir),
        [cmd, file] if cmd == "inventory" => {
            let plan = preflight::candidate(&fs::read_to_string(file)?)?;
            println!("{}", serde_json::to_string_pretty(&plan.manifest)?);
            return Ok(());
        }
        [cmd] if cmd == "plan" => return migration::plan(),
        [cmd] if cmd == "revert" => return migration::revert(),
        [cmd] if cmd == "checkpoint" => return checkpoint::show(),
        [cmd] if cmd == "restore-checkpoint" => return checkpoint::restore(),
        [cmd] if cmd == "initialize" => return initialize(),
        [] => {}
        _ => return Err(
            "Usage: bootstrap check <sites.toml> <certificate directory> | inventory <sites.toml> | plan | revert | checkpoint | restore-checkpoint"
                .into(),
        ),
    }
    without_root(&["initialize".into()])
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = r#"
[origins.app]
service="origin"
port=8443
[[sites]]
id="shop"
host="shop.test"
origin="app"
routes=[{id="shop",path="/cart/"}]
[sites.initial.filters]
bots="block"
[sites.initial.quotas]
shop={requests=1,seconds=10}
"#;
    #[test]
    fn proxy_trust_is_explicit_and_scoped() {
        assert!(!compile(FIXTURE).unwrap().nginx.contains("set_real_ip_from"));
        let config = |header: &str, nets: &str| {
            format!("{FIXTURE}\n[sites.client_ip]\nheader='{header}'\ntrusted_proxies=[{nets}]")
        };
        for nets in [
            "",
            "'0.0.0.0/0'",
            "'::/0'",
            "'192.0.2.1/24'",
            "'192.0.2.1/32','192.0.2.1/32'",
            "'any'",
        ] {
            assert!(compile(&config("X-Forwarded-For", nets)).is_err());
        }
        let nets = "'192.0.2.1/32','2001:db8::/48'";
        assert!(compile(&config("Host", nets)).is_err());
        for h in ["X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"] {
            let output = compile(&config(h, nets)).unwrap().nginx;
            assert!(output.contains("set_real_ip_from 2001:db8::/48;"));
            assert_eq!(
                output.contains("real_ip_recursive on;"),
                h == "X-Forwarded-For"
            );
        }
    }

    #[test]
    fn segment_boundaries_and_defaults() {
        let plan = compile(FIXTURE).unwrap();
        assert!(plan.nginx.contains("location = /cart {"));
        assert!(plan.nginx.contains("location ^~ /cart/ {"));
        assert!(plan.nginx.contains("location / { return 404; }"));
        assert!(plan.nginx.contains("upstream waf_origin_shop {"));
        assert!(plan.nginx.contains("server origin:8443;"));
        assert!(plan.nginx.contains("keepalive 32;"));
        assert!(plan.nginx.contains("proxy_ssl_name origin;"));
        assert!(plan.nginx.contains("proxy_pass https://waf_origin_shop;"));
        let bundle = "proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;";
        assert_eq!(plan.nginx.matches(bundle).count(), 2);
        assert_eq!(plan.initial[0]["filters"]["malicious"], "observe");
    }
    #[test]
    fn port_80_only_redirects_or_serves_challenges() {
        let nginx = compile(FIXTURE).unwrap().nginx;
        let http = &nginx[nginx.find("# Port 80 never").unwrap()..];
        assert_eq!(http.matches("listen 8080;").count(), 1);
        assert!(http.contains("return 308 https://shop.test$request_uri;"));
        assert_eq!(http.matches("location ").count(), 2);
        assert!(!http.contains("_pass") && !http.contains("$host"));
    }
    #[test]
    fn routes_can_name_files_and_versions() {
        let plan = compile(&FIXTURE.replace("/cart/", "/wp-login.php")).unwrap();
        assert!(plan.nginx.contains("location = /wp-login.php {"));
        for path in ["/api/v1.2", "/.well-known", "/~user"] {
            assert!(compile(&FIXTURE.replace("/cart/", path)).is_ok(), "{path}");
        }
        for path in ["/../cart", "/./cart", "/cart/..", "/cart.{", "/cart%2e"] {
            assert!(compile(&FIXTURE.replace("/cart/", path)).is_err(), "{path}");
        }
    }
    #[test]
    fn equivalent_paths_share_a_route() {
        let site = |paths: &str, routes: &str| {
            let raw = FIXTURE
                .replace("host=", &format!("paths={paths}\nhost="))
                .replace(r#"[{id="shop",path="/cart/"}]"#, routes);
            compile(&raw.replace("shop={", "cart={requests=1,seconds=10}\nshop={"))
        };
        let routes = r#"[{id="shop",path="/"},{id="cart",path="/cart"}]"#;
        let plan = site(r#"{aliases={"/index.php"="/"}}"#, routes).unwrap();
        for location in [
            "location = /cart {",
            "location ^~ /index.php/cart/ {\n        set $route_id cart;",
            "location ^~ /index.php/ {\n        set $route_id shop;",
            r#"X-Waf-Paths '{"aliases":{"/index.php":"/"},"ignore_case":false}';"#,
        ] {
            assert!(plan.nginx.contains(location), "{location}\n{}", plan.nginx);
        }
        let plan = site(r#"{ignore_case=true,aliases={"/index.php"="/"}}"#, routes).unwrap();
        let order = [
            r#"~* "^/index[.]php/cart(?:/|\z)" {"#,
            r#"~* "^/index[.]php(?:/|\z)" {"#,
            r#"~* "^/cart(?:/|\z)" {"#,
            "location / {\n        set",
        ]
        .map(|pattern| plan.nginx.find(pattern).expect(pattern));
        assert!(order.is_sorted());
        // Without a root route, an alias of the root serves nothing by itself.
        let routes = r#"[{id="shop",path="/shop"},{id="cart",path="/cart"}]"#;
        let plan = site(r#"{aliases={"/shop/index.php"="/"}}"#, routes).unwrap();
        assert!(
            plan.nginx
                .contains("location ^~ /shop/index.php/ { return 404; }")
        );
        assert!(plan.nginx.contains("location ^~ /shop/index.php/shop/ {"));
        let routes = r#"[{id="shop",path="/cart"},{id="cart",path="/Cart"}]"#;
        assert!(site("{ignore_case=false}", routes).is_ok());
        assert!(site("{ignore_case=true}", routes).is_err());
        assert!(
            site(
                "{ignore_case=true}\npath_parameters=true",
                "[{id=\"shop\",path=\"/\"},{id=\"cart\",path=\"/cart\"}]"
            )
            .is_err()
        );
        assert!(!compile(FIXTURE).unwrap().nginx.contains("X-Waf-Paths"));
    }
    #[test]
    fn gateway_and_inspection_share_each_body_limit() {
        let limits = |raw: &str| -> Vec<[u32; 3]> {
            // The verification endpoint forwards no body.
            let nginx = compile(raw).unwrap().nginx.replace("body_size 1k;", "");
            let values = |before: &str, after: &str| -> Vec<u32> {
                let found = nginx.split(before).skip(1);
                found
                    .map(|text| text.split_once(after).unwrap().0.parse().unwrap())
                    .collect()
            };
            values("    client_max_body_size ", ";")
                .into_iter()
                .zip(values("SecRequestBodyLimit ", "'"))
                .zip(values("SecRequestBodyNoFilesLimit ", "'"))
                .map(|((a, b), c)| [a, b, c])
                .collect()
        };
        let site = FIXTURE.replace("host=", "body_limit='2MiB'\nhost=");
        assert_eq!(limits(FIXTURE), [[1048576; 3]; 2]);
        assert_eq!(limits(&site), [[2097152; 3]; 2]);
        let route = site.replace("path=\"/cart/\"", "path=\"/cart/\",body_limit='5MiB'");
        assert_eq!(limits(&route), [[5242880; 3]; 2]);
        for (raw, wait) in [(FIXTURE, "3s"), (&site, "5s"), (&route, "11s")] {
            let nginx = compile(raw).unwrap().nginx;
            assert!(nginx.contains(&format!("proxy_read_timeout {wait};")));
        }
        assert!(compile(&site.replace("2MiB", "17MiB")).is_err());
    }
    #[test]
    fn a_renamed_route_names_an_unused_id() {
        let site = |route: &str| compile(&FIXTURE.replace("{id=\"shop\",", route));
        assert!(site("{id=\"shop\",renamed_from=\"cart\",").is_ok());
        for old in ["shop", "", "Cart", "a b"] {
            let route = format!("{{id=\"shop\",renamed_from=\"{old}\",");
            assert!(site(&route).is_err(), "{old}");
        }
    }
    #[test]
    fn client_limits_and_silence_are_bounded() {
        let nginx = compile(FIXTURE).unwrap().nginx;
        // Two locations of the route, and port 80 for the limits.
        for (line, count) in [
            ("limit_req zone=visitor burst=80 nodelay;", 3),
            ("limit_conn connections 80;", 3),
            ("proxy_read_timeout 75s;", 2),
        ] {
            assert_eq!(nginx.matches(line).count(), count, "{line}");
        }
        assert!(!nginx.contains("limit_req_zone"));
        let site = |limits: &str, route: &str| {
            let raw = FIXTURE.replace("host=", &format!("client_limits={{{limits}}}\nhost="));
            compile(&raw.replace("path=\"/cart/\"", &format!("path=\"/cart/\"{route}")))
        };
        let nginx = site("requests_per_second=5,burst=9", ",idle_seconds=600");
        let nginx = nginx.unwrap().nginx;
        for line in [
            "zone=visitor_shop:10m rate=5r/s;",
            "limit_req zone=visitor_shop burst=9 nodelay;",
            "limit_conn connections 80;",
            "proxy_read_timeout 600s;",
        ] {
            assert!(nginx.contains(line), "{line}");
        }
        assert!(site("connections=200", "").is_ok());
        for limits in [
            "burst=0",
            "connections=10001",
            "requests_per_second=-1",
            "rate=5",
        ] {
            assert!(site(limits, "").is_err(), "{limits}");
        }
        for idle in [0, 3601] {
            assert!(site("", &format!(",idle_seconds={idle}")).is_err());
        }
    }
    #[test]
    fn path_parameters_are_refused_unless_enabled() {
        let check = "if ($path_parameters) { return 400; }";
        assert!(compile(FIXTURE).unwrap().nginx.contains(check));
        let allowed = FIXTURE.replace("host=", "path_parameters=true\nhost=");
        assert!(!compile(&allowed).unwrap().nginx.contains(check));
    }
    #[test]
    fn reject_invalid_config_before_rendering() {
        for (from, to) in [
            ("shop.test", "bad;host.test"),
            ("service=\"origin\"", "service=\"127.0.0.1\""),
            ("/cart/", "/cart;"),
            ("requests=1", "requests=0"),
            ("seconds=10", "seconds=10,extra=1"),
            ("port=8443", "port=0"),
            ("origin=\"app\"", "origin=\"missing\""),
            (
                "path=\"/cart/\"}",
                "path=\"/cart/\"},{id=\"other\",path=\"/cart\"}",
            ),
        ] {
            assert!(compile(&FIXTURE.replace(from, to)).is_err(), "{to}");
        }
    }
}
