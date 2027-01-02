//! Signed, short-lived browser tickets. The process key rotates on restart.
use super::*;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Signer = Hmac<Sha256>;

pub struct Key(Signer);
impl Key {
    pub fn new() -> io::Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|_| io::Error::other("Cannot initialize challenge key"))?;
        Ok(Self(Signer::new_from_slice(&key).expect("valid HMAC key")))
    }

    // Separate purpose and a stable client group for the lifetime of one trial. An IPv6
    // client can use any address of its network, so the whole network shares a group.
    pub fn in_canary(&self, site: &str, trial: &str, ip: IpAddr) -> bool {
        let ip = mirsox_agent::client_subject(ip);
        let mut mac = self.0.clone();
        mac.update(format!("mirsox-canary-v1:{site}:{trial}:{ip}").as_bytes());
        let bytes = mac.finalize().into_bytes();
        u16::from_be_bytes([bytes[0], bytes[1]]) < 3277
    }

    pub fn bind(&self, site: &str, revision: u64, ip: IpAddr, ua: &[u8]) -> Binding {
        let mut mac = self.0.clone();
        mac.update(format!("waf-v1:{site}:{revision}:{ip}:").as_bytes());
        mac.update(&(ua.len() as u64).to_be_bytes());
        mac.update(ua);
        Binding(mac)
    }
}

pub struct Binding(Signer);
impl Binding {
    fn sign(&self, purpose: &str, data: &str) -> Signer {
        let mut mac = self.0.clone();
        mac.update(purpose.as_bytes());
        mac.update(data.as_bytes());
        mac
    }
    pub fn issue(&self, purpose: &str, expires: u64) -> Option<String> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).ok()?;
        let data = format!("{expires}.{:032x}", u128::from_be_bytes(random));
        let signature = self.sign(purpose, &data).finalize().into_bytes();
        Some(format!("{data}.{signature:x}"))
    }
    pub fn valid(&self, purpose: &str, token: &str, now: u64) -> bool {
        let Some((data, signature)) = token.rsplit_once('.') else {
            return false;
        };
        if data.len() > 53
            || signature.len() != 64
            || !signature.is_ascii()
            || data
                .split_once('.')
                .and_then(|(expiry, _)| expiry.parse::<u64>().ok())
                .is_none_or(|expiry| expiry <= now)
        {
            return false;
        }
        let mut bytes = [0; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            let Ok(byte) = u8::from_str_radix(&signature[i * 2..i * 2 + 2], 16) else {
                return false;
            };
            *b = byte;
        }
        self.sign(purpose, data).verify_slice(&bytes).is_ok()
    }
}

async fn exchange(app: App, headers: HeaderMap) -> Option<Response> {
    let site = header(&headers, "x-site")?;
    let ip = header(&headers, "x-client")?
        .parse::<IpAddr>()
        .ok()?
        .to_canonical();
    let snapshot = app.policy.borrow().clone();
    if header(&headers, "x-generation")? != snapshot.generation {
        return None;
    }
    let policy = snapshot.sites.get(site)?;
    let mut db = app.db;
    let subject = mirsox_agent::client_subject(ip);
    let ban: (Option<redis::Value>,) = redis::cmd("MGET")
        .arg(format!("waf:v1:{site}:ban:{subject}"))
        .query_async(&mut db)
        .await
        .ok()?;
    if ban.0.is_some() {
        return None;
    }
    let ua = headers.get("user-agent").map_or(&[][..], |v| v.as_bytes());
    let binding = app.key.bind(site, policy.revision, ip, ua);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let ticket = header(&headers, "x-waf-ticket")?;
    if !binding.valid("ticket", ticket, now) {
        return None;
    }
    let nonce = ticket.split('.').nth(1)?;
    let used: Option<String> = redis::cmd("SET")
        .arg(format!("waf:v1:{site}:used:{nonce}"))
        .arg(1)
        .arg("EX")
        .arg(60)
        .arg("NX")
        .query_async(&mut db)
        .await
        .ok()?;
    used?;
    let pass = binding.issue("clearance", now + 300)?;
    Some((StatusCode::NO_CONTENT,[("set-cookie",format!("__Host-waf_clearance={pass}; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Lax"))]).into_response())
}

pub async fn verify(State(app): State<App>, headers: HeaderMap) -> Response {
    timeout(Duration::from_millis(300), exchange(app, headers))
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| StatusCode::FORBIDDEN.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_network_has_one_canary_group() {
        let key = Key::new().unwrap();
        let chosen = |ip: String| key.in_canary("shop", "1", ip.parse().unwrap());
        for n in 0..200 {
            let first = chosen(format!("2001:db8:0:{n:x}::1"));
            for host in ["::2", ":ffff::9", ":1:2:3:4"] {
                assert_eq!(chosen(format!("2001:db8:0:{n:x}{host}")), first);
            }
            assert_eq!(
                chosen(format!("::ffff:192.0.2.{n}")),
                chosen(format!("192.0.2.{n}"))
            );
        }
        let share = (0..10_000u32)
            .filter(|n| key.in_canary("shop", "1", std::net::Ipv4Addr::from(*n).into()))
            .count();
        assert!((300..700).contains(&share), "{share}");
    }

    #[test]
    fn purpose_expiry_and_binding() {
        let key = Key::new().unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        let client = key.bind("shop", 1, ip, b"test");
        let ticket = client.issue("ticket", 100).unwrap();
        assert!(client.valid("ticket", &ticket, 99));
        assert!(!client.valid("ticket", &ticket, 100));
        assert!(!client.valid("clearance", &ticket, 99));
        for other in [
            key.bind("forum", 1, ip, b"test"),
            key.bind("shop", 2, ip, b"test"),
            key.bind("shop", 1, ip, b"other"),
            key.bind("shop", 1, "192.0.2.2".parse().unwrap(), b"test"),
        ] {
            assert!(!other.valid("ticket", &ticket, 99));
        }
    }
}
