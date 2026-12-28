//! Where the gateway may send a site's traffic, and how it proves who answers.
use mirsox_agent::ServiceError;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const SYSTEM_CA: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// A Compose service name, a DNS name or an IP address.
    #[serde(alias = "address")]
    pub service: String,
    pub port: u16,
    #[serde(default = "enabled")]
    pub tls: bool,
    /// The name the certificate must carry. An IP address has no default.
    tls_name: Option<String>,
    /// A PEM file in the certificate directory. It replaces the public CA bundle.
    pub ca: Option<String>,
    /// Ask DNS again while running. By default only for a name with a dot. Docker forwards
    /// the name of a stopped container to public DNS, and `extra_hosts` is not in DNS.
    resolve: Option<bool>,
}
fn enabled() -> bool {
    true
}

// The gateway itself, its network link, cloud metadata services and addresses that
// cannot name one server.
fn forbidden(ip: IpAddr) -> bool {
    const METADATA: [IpAddr; 4] = [
        IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
        IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
        IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
    ];
    ip != ip.to_canonical()
        || ip.is_loopback()
        || ip.is_multicast()
        || METADATA.contains(&ip)
        || match ip {
            IpAddr::V4(v4) => v4.is_link_local() || matches!(v4.octets()[0], 0 | 240..),
            IpAddr::V6(v6) => v6.is_unspecified() || v6.is_unicast_link_local(),
        }
}

impl Origin {
    fn address(&self) -> Option<IpAddr> {
        self.service.parse().ok()
    }

    fn follows_dns(&self) -> bool {
        self.address().is_none() && self.resolve.unwrap_or(self.service.contains('.'))
    }

    pub fn tls_name(&self) -> &str {
        self.tls_name.as_deref().unwrap_or(&self.service)
    }

    pub fn validate(&self) -> Result<(), ServiceError> {
        // The last label starts with a letter, so no spelling of an address passes as a name.
        let name = Regex::new(r"^(?:[a-z0-9][a-z0-9_-]{0,62}\.)*[a-z][a-z0-9_-]{0,62}$")?;
        let valid = |s: &str| {
            s.len() <= 253 && name.is_match(s) && s != "localhost" && !s.ends_with(".localhost")
        };
        match self.address() {
            Some(ip) if forbidden(ip) => {
                return Err(format!("Address {ip} cannot be an origin").into());
            }
            Some(_) if self.tls && self.tls_name.is_none() => {
                return Err(
                    "Set tls_name to the certificate name for an origin with an IP address".into(),
                );
            }
            None if !valid(&self.service) => {
                return Err("Use a service name, a lowercase DNS name or an IP address".into());
            }
            _ => {}
        }
        if self.port == 0 {
            return Err("Use an origin port from 1 to 65535".into());
        }
        if !self.tls && (self.tls_name.is_some() || self.ca.is_some()) {
            return Err("tls_name and ca need tls = true".into());
        }
        if self.tls_name.as_deref().is_some_and(|s| !valid(s)) {
            return Err("Use a lowercase DNS name for tls_name".into());
        }
        let file = Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}\.pem$")?;
        if self.ca.as_deref().is_some_and(|s| !file.is_match(s)) {
            return Err("Use a .pem file name in the certificate directory for ca".into());
        }
        Ok(())
    }

    /// The `server` line of the nginx upstream.
    pub fn server(&self) -> String {
        match self.address() {
            Some(IpAddr::V6(ip)) => format!("[{ip}]:{}", self.port),
            Some(ip) => format!("{ip}:{}", self.port),
            // Otherwise one slow answer would take the whole site offline for ten seconds.
            // nginx makes that exception for a lone server only without `resolve`.
            None if self.follows_dns() => {
                format!("{}:{} resolve max_fails=0", self.service, self.port)
            }
            None => format!("{}:{}", self.service, self.port),
        }
    }

    pub fn bundle(&self) -> String {
        match &self.ca {
            Some(file) => format!("/certs/{file}"),
            None => SYSTEM_CA.into(),
        }
    }

    pub fn describe(&self) -> Value {
        let mut value = json!({
            "service":self.service, "port":self.port, "tls":self.tls,
            "resolve":self.follows_dns(),
        });
        if self.tls {
            value["tls_name"] = json!(self.tls_name());
            value["ca"] = json!(self.ca.as_deref().unwrap_or("system"));
        }
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(raw: &str) -> Result<Origin, ServiceError> {
        let origin: Origin = toml::from_str(raw)?;
        origin.validate()?;
        Ok(origin)
    }

    #[test]
    fn names_and_addresses() {
        for (address, server) in [
            ("wordpress", "wordpress:443"),
            ("my_app", "my_app:443"),
            ("app-", "app-:443"),
            (
                "wp.internal.example.com",
                "wp.internal.example.com:443 resolve max_fails=0",
            ),
            (
                "host.docker.internal",
                "host.docker.internal:443 resolve max_fails=0",
            ),
            ("10.0.0.5", "10.0.0.5:443"),
            ("2001:db8::5", "[2001:db8::5]:443"),
        ] {
            let raw = format!("address='{address}'\nport=443\ntls_name='wp.example.com'");
            assert_eq!(origin(&raw).unwrap().server(), server);
        }
        for address in [
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0x7f000001",
            "0x7f.1",
            "0177.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "[::1]",
            "localhost",
            "app.localhost",
            "WordPress",
            "a..b",
            "wp.example.com.",
            "a b",
            "a;b",
            "a{b",
            "a:80",
            "-a",
            "",
        ] {
            let raw = format!("address='{address}'\nport=443\ntls_name='wp.example.com'");
            assert!(origin(&raw).is_err(), "{address}");
        }
    }

    #[test]
    fn certificate_name_and_authority() {
        let named = origin("service='app'\nport=443").unwrap();
        assert_eq!(
            (named.tls_name(), named.bundle().as_str()),
            ("app", SYSTEM_CA)
        );
        let private = "address='10.0.0.5'\nport=443\ntls_name='wp.example.com'\nca='wp-ca.pem'";
        let private = origin(private).unwrap();
        assert_eq!(private.tls_name(), "wp.example.com");
        assert_eq!(private.bundle(), "/certs/wp-ca.pem");
        for raw in [
            "address='10.0.0.5'\nport=443",
            "service='app'\nport=0",
            "service='app'\nport=443\ntls_name='10.0.0.5'",
            "service='app'\nport=443\ntls_name='*.example.com'",
            "service='app'\nport=443\nca='../ca.pem'",
            "service='app'\nport=443\nca='/etc/ca.pem'",
            "service='app'\nport=443\nca='shop.key'",
            "service='app'\nport=80\ntls=false\ntls_name='app.test'",
            "service='app'\nport=80\ntls=false\nca='ca.pem'",
            "service='app'\naddress='app'\nport=443",
        ] {
            assert!(origin(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn only_names_with_a_dot_follow_dns_by_default() {
        let follows = |raw: &str| {
            let origin = origin(&format!("{raw}\nport=443\ntls_name='a.test'")).unwrap();
            assert_eq!(
                origin.server().ends_with(" resolve max_fails=0"),
                origin.follows_dns()
            );
            origin.describe()["resolve"] == true
        };
        assert!(!follows("service='app'"));
        assert!(follows("service='app'\nresolve=true"));
        assert!(follows("address='app.example.com'"));
        assert!(!follows("address='app.example.com'\nresolve=false"));
        assert!(!follows("address='10.0.0.5'\nresolve=true"));
    }
}
