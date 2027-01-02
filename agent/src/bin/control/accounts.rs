use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, io::IsTerminal};
use totp_rs::{Algorithm, TOTP};

const DENIED: Error = Error(
    StatusCode::UNAUTHORIZED,
    "Invalid credentials or expired session",
);
static HASHES: Semaphore = Semaphore::const_new(2);
tokio::task_local! {pub static ACTOR: Option<String>;}
pub fn actor() -> Option<String> {
    ACTOR.try_with(Clone::clone).ok().flatten()
}

fn valid_name(name: &str) -> bool {
    name.len() <= 48
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}
fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("Random source unavailable"))?;
    Ok(bytes)
}
fn totp(secret: Vec<u8>) -> Result<TOTP, &'static str> {
    TOTP::new(Algorithm::SHA1, 6, 0, 30, secret).map_err(|_| "Invalid authenticator key")
}
fn hash(password: &str) -> Result<String, &'static str> {
    let salt = SaltString::encode_b64(&random::<16>().map_err(|_| "Random source unavailable")?)
        .map_err(|_| "Invalid salt")?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|v| v.to_string())
        .map_err(|_| "Password hashing failed")
}

async fn record(
    tx: &tokio_postgres::Transaction<'_>,
    operation: &str,
    name: &str,
    detail: &str,
) -> Result<(), tokio_postgres::Error> {
    tx.execute(
        "INSERT INTO access_log(operation,account,detail) VALUES($1,$2,$3)",
        &[&operation, &name, &detail],
    )
    .await?;
    Ok(())
}
fn describe(grants: &Value) -> String {
    let sites = grants.as_object().into_iter().flatten();
    let list: Vec<_> = sites
        .map(|(id, role)| format!("{id}:{}", role.as_str().unwrap_or("?")))
        .collect();
    list.join(" ")
}

const ENROLLED: &str = "An account already exists. Use account create instead";

pub async fn cli() -> Result<(), Box<dyn std::error::Error>> {
    let usage = "control account list | enroll NAME | remove NAME | create NAME SITE:ROLE ... | access NAME SITE:ROLE ...";
    let mut args = std::env::args().skip(2);
    let command = args.next().ok_or(usage)?;
    let (mut db, conn) = database("waf_control")?.connect(NoTls).await?;
    tokio::spawn(conn);
    if command == "list" && args.len() == 0 {
        for row in db
            .query(
                "SELECT name,grants FROM console_accounts ORDER BY name",
                &[],
            )
            .await?
        {
            println!("{} {}", row.get::<_, String>(0), row.get::<_, Value>(1));
        }
        return Ok(());
    }
    let name = args.next().filter(|s| valid_name(s)).ok_or(usage)?;
    if command == "remove" && args.len() == 0 {
        let tx = db.transaction().await?;
        let row = tx
            .query_opt(
                "DELETE FROM console_accounts WHERE name=$1 RETURNING grants",
                &[&name],
            )
            .await?
            .ok_or("Unknown account")?;
        record(&tx, "Account removed", &name, &describe(&row.get(0))).await?;
        tx.commit().await?;
        return Ok(());
    }
    let enroll = command == "enroll";
    if !matches!(command.as_str(), "access" | "create" | "enroll") || enroll != (args.len() == 0) {
        return Err(usage.into());
    }
    let config = deployment()?;
    let mut grants = json!({});
    if enroll {
        let any = "SELECT 1 FROM console_accounts LIMIT 1";
        if db.query_opt(any, &[]).await?.is_some() {
            return Err(ENROLLED.into());
        }
        for site in &config.sites {
            grants[&site.id] = json!("operator");
        }
    }
    for arg in args {
        let (id, role) = arg.split_once(':').ok_or(usage)?;
        if !config.sites.iter().any(|s| s.id == id)
            || grants.get(id).is_some()
            || !matches!(role, "operator" | "viewer")
        {
            return Err("Expected one operator or viewer role per assigned site".into());
        }
        grants[id] = json!(role);
    }
    if command == "access" {
        let tx = db.transaction().await?;
        let before: Value = tx
            .query_opt(
                "SELECT grants FROM console_accounts WHERE name=$1 FOR UPDATE",
                &[&name],
            )
            .await?
            .ok_or("Unknown account")?
            .get(0);
        tx.execute(
            "UPDATE console_accounts SET grants=$2 WHERE name=$1",
            &[&name, &grants],
        )
        .await?;
        tx.execute("DELETE FROM console_sessions WHERE name=$1", &[&name])
            .await?;
        let detail = format!("{} (was {})", describe(&grants), describe(&before));
        record(&tx, "Access changed", &name, &detail).await?;
        tx.commit().await?;
        return Ok(());
    }
    let password = if io::stdin().is_terminal() {
        let p = rpassword::prompt_password("New password: ")?;
        if p != rpassword::prompt_password("Confirm password: ")? {
            return Err("Passwords differ".into());
        }
        p
    } else {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    };
    if password.chars().count() < 15 || password.len() > 256 {
        return Err("Use at least 15 characters and at most 256 bytes".into());
    }
    let secret = random::<20>()?.to_vec();
    let key = totp(secret.clone())?.get_secret_base32();
    let password = hash(&password)?;
    let tx = db.transaction().await?;
    let mut operation = "Account created";
    if enroll {
        // Two enrollments, or an enrollment and a create, cannot both see no accounts.
        tx.batch_execute("LOCK TABLE console_accounts IN SHARE ROW EXCLUSIVE MODE")
            .await?;
        let any = "SELECT 1 FROM console_accounts LIMIT 1";
        if tx.query_opt(any, &[]).await?.is_some() {
            return Err(ENROLLED.into());
        }
        operation = "First owner enrolled";
    } else if tx
        .query_opt(
            "SELECT 1 FROM access_log WHERE account=$1 AND operation='Account removed' LIMIT 1",
            &[&name],
        )
        .await?
        .is_some()
    {
        operation = "Account recreated";
    }
    tx.execute(
        "INSERT INTO console_accounts(name,grants,password_hash,secret) VALUES($1,$2,$3,$4)",
        &[&name, &grants, &password, &secret],
    )
    .await?;
    record(&tx, operation, &name, &describe(&grants)).await?;
    tx.commit().await?;
    println!("Authenticator key (SHA1, 6 digits, 30 seconds): {key}");
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    name: String,
    password: String,
    code: String,
}

// Known and unknown names run the same statement and get the same answer. Repeats share
// a row per account, reason and hour. Unknown names are not stored, because people
// sometimes type a password into the name field.
async fn refuse(app: &App, name: &str, reason: &str) -> Error {
    let recorded = async {
        app.sessions()
            .await?
            .execute(
                "INSERT INTO access_log(operation,account,detail,hour,latest)
                SELECT 'Sign-in failed',a.name,
                    CASE WHEN a.name IS NULL THEN 'Unknown account name' ELSE $2 END,
                    date_trunc('hour',now()),now()
                FROM (SELECT $1::text AS name) i LEFT JOIN console_accounts a USING(name)
                ON CONFLICT(hour,detail,coalesce(account,'')) WHERE hour IS NOT NULL
                DO UPDATE SET attempts=access_log.attempts+1,latest=now()",
                &[&name, &reason],
            )
            .await?;
        Ok(DENIED)
    };
    recorded.await.unwrap_or_else(|error| error)
}

pub async fn login(State(app): State<App>, Json(input): Json<Login>) -> Api {
    if !valid_name(&input.name)
        || input.password.len() > 256
        || input.code.len() != 6
        || !input.code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DENIED);
    }
    let permit = HASHES
        .try_acquire()
        .map_err(|_| Error(StatusCode::TOO_MANY_REQUESTS, "Try again shortly"))?;
    // Reserve an attempt before starting expensive work. Release the pool
    // connection while Argon2 runs, even if the client has disconnected.
    let row = app.sessions().await?.query_opt(
        "UPDATE console_accounts SET
           attempts=CASE WHEN window_start<=now()-interval '1 minute' THEN 1 ELSE attempts+1 END,
           window_start=CASE WHEN window_start<=now()-interval '1 minute' THEN now() ELSE window_start END
         WHERE name=$1 AND (attempts<5 OR window_start<=now()-interval '1 minute')
         RETURNING password_hash,secret",
        &[&input.name],
    ).await?;
    let checked = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(row) = row else {
            let _ = hash(&input.password);
            return Ok::<_, Error>(Err("Attempt limit reached"));
        };
        let stored: String = row.get(0);
        let parsed = PasswordHash::new(&stored).map_err(|_| STORAGE)?;
        let valid = Argon2::default()
            .verify_password(input.password.as_bytes(), &parsed)
            .is_ok();
        let time = now();
        let code = totp(row.get(1))
            .map_err(|_| STORAGE)?
            .check(&input.code, time);
        Ok(match (valid, code) {
            (true, true) => Ok((stored, (time / 30) as i64)),
            (true, false) => Err("Correct password, wrong code"),
            _ => Err("Wrong password"),
        })
    })
    .await
    .map_err(|_| STORAGE)??;
    let (stored, step) = match checked {
        Ok(accepted) => accepted,
        Err(reason) => return Err(refuse(&app, &input.name, reason).await),
    };
    let token = format!(
        "acct-{:x}",
        Sha256::digest(random::<32>().map_err(|_| STORAGE)?)
    );
    let digest = Sha256::digest(token.as_bytes()).to_vec();
    let mut db = app.sessions().await?;
    let tx = db.transaction().await?;
    // Only one concurrent submission can consume this authenticator step.
    let updated = tx
        .execute(
            "UPDATE console_accounts SET last_step=$2, attempts=0
         WHERE name=$1 AND last_step<$2 AND password_hash=$3",
            &[&input.name, &step, &stored],
        )
        .await?;
    if updated != 1 {
        tx.rollback().await?;
        drop(db);
        return Err(refuse(&app, &input.name, "Correct password, used code").await);
    }
    tx.execute("DELETE FROM console_sessions WHERE expires<=now()", &[])
        .await?;
    tx.execute(
        "INSERT INTO console_sessions(digest,name,expires) VALUES($1,$2,now()+interval '1 hour')",
        &[&digest, &input.name],
    )
    .await?;
    record(&tx, "Signed in", &input.name, "").await?;
    tx.commit().await?;
    Ok(Json(json!({"token":token})))
}

// Installation-wide tokens. They are not read at all once shared access is off.
pub struct Shared {
    admin: String,
    viewer: String,
}
impl Shared {
    pub fn load() -> io::Result<Self> {
        let token = |name: &str| -> io::Result<String> {
            let raw = fs::read_to_string(format!("/run/secrets/{name}_token"))?;
            let value = raw.trim();
            if value.len() < 32 || !value.is_ascii() {
                return Err(io::Error::other("Invalid management token"));
            }
            Ok(value.to_owned())
        };
        let (admin, viewer) = (token("admin")?, token("viewer")?);
        if admin == viewer {
            return Err(io::Error::other("Management tokens must differ"));
        }
        Ok(Self { admin, viewer })
    }
}

const METRICS_TOKEN: &str = "/run/metrics/token";
// One token, or two while a scraper moves from the old one to the new one.
fn metrics_tokens(raw: &str) -> Option<Vec<&str>> {
    let tokens: Vec<_> = raw.split_whitespace().collect();
    let valid = tokens.len() <= 2 && tokens.iter().all(|t| t.len() >= 32 && t.is_ascii());
    valid.then_some(tokens)
}
pub fn check_metrics_token(shared: Option<&Shared>) -> io::Result<()> {
    let raw = match fs::read_to_string(METRICS_TOKEN) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        other => other.map_err(|e| io::Error::other(format!("Unreadable metrics token: {e}")))?,
    };
    let tokens = metrics_tokens(&raw).ok_or_else(|| io::Error::other("Invalid metrics token"))?;
    if shared.is_some_and(|s| tokens.iter().any(|t| *t == s.admin || *t == s.viewer)) {
        return Err(io::Error::other("Management tokens must differ"));
    }
    Ok(())
}
// Read on every scrape, so replacing or deleting the file takes effect at once.
async fn scraper(supplied: &[u8]) -> bool {
    let mut raw = tokio::fs::read_to_string(METRICS_TOKEN).await;
    // On Docker Desktop a file can be missing for a moment while it is being replaced.
    for _ in 0..5 {
        if !matches!(&raw, Err(e) if e.kind() == io::ErrorKind::NotFound) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        raw = tokio::fs::read_to_string(METRICS_TOKEN).await;
    }
    metrics_tokens(&raw.unwrap_or_default())
        .unwrap_or_default()
        .iter()
        .fold(false, |found, t| {
            found | bool::from(supplied.ct_eq(t.as_bytes()))
        })
}

#[derive(Clone, Default)]
pub struct Identity {
    pub name: Option<String>,
    grants: Value,
    digest: Option<Vec<u8>>,
}
impl Identity {
    pub async fn active(&self, app: &App) -> bool {
        let Some(key) = &self.digest else { return true };
        let Ok(db) = app.sessions().await else {
            return false;
        };
        matches!(
            db.query_opt(
                "SELECT 1 FROM console_sessions WHERE digest=$1 AND expires>now()",
                &[key]
            )
            .await,
            Ok(Some(_))
        )
    }
    pub fn all_sites(&self, app: &App) -> bool {
        app.0.config.sites.iter().all(|s| self.allowed(&s.id))
    }
    fn allowed(&self, id: &str) -> bool {
        self.name.is_none() || self.grants.get(id).is_some()
    }
    // Account activity covers the whole installation, so one site's role is not enough.
    fn sees_activity(&self, app: &App, role: Role) -> bool {
        if self.name.is_some() {
            self.operates_all(app)
        } else {
            role.operator
        }
    }
    fn operates_all(&self, app: &App) -> bool {
        let operates = |s: &mirsox_agent::Site| {
            self.grants.get(&s.id).and_then(Value::as_str) == Some("operator")
        };
        app.0.config.sites.iter().all(operates)
    }
}

/// Sessions that PostgreSQL confirmed, until each one expires. While it is down, these still
/// open the page that explains the outage, and nothing else. An account that was removed
/// shortly before can therefore read that page until its session would have ended.
#[derive(Default)]
pub struct Confirmed(std::sync::Mutex<HashMap<Vec<u8>, (Identity, u64)>>);

impl Confirmed {
    const LARGEST: usize = 1024;

    fn add(&self, digest: &[u8], user: &Identity, expires: u64) {
        let mut known = self.0.lock().unwrap();
        if known.len() >= Self::LARGEST && !known.contains_key(digest) {
            let t = now();
            known.retain(|_, (_, end)| *end > t);
            if known.len() >= Self::LARGEST {
                return;
            }
        }
        known.insert(digest.to_vec(), (user.clone(), expires));
    }

    fn remove(&self, digest: &[u8]) {
        self.0.lock().unwrap().remove(digest);
    }

    fn get(&self, digest: &[u8], t: u64) -> Option<Identity> {
        let known = self.0.lock().unwrap();
        let (user, expires) = known.get(digest)?;
        (*expires > t).then(|| user.clone())
    }
}

async fn session_of(app: &App, digest: &[u8]) -> Api<Option<(Identity, u64)>> {
    let db = app.sessions().await?;
    let lookup = db
        .prepare_cached(
            "SELECT a.name,a.grants,extract(epoch FROM s.expires)::bigint
         FROM console_sessions s JOIN console_accounts a USING(name)
         WHERE s.digest=$1 AND s.expires>now()",
        )
        .await?;
    let row = db.query_opt(&lookup, &[&digest]).await?;
    Ok(row.map(|row| {
        let user = Identity {
            name: Some(row.get(0)),
            grants: row.get(1),
            digest: Some(digest.to_vec()),
        };
        (user, row.get::<_, i64>(2).unsigned_abs())
    }))
}

pub async fn authorize(
    app: &App,
    supplied: &[u8],
    path: &str,
    signing_out: bool,
) -> Api<(Identity, bool)> {
    let supplied = supplied.strip_prefix(b"Bearer ").ok_or(DENIED)?;
    if let Some(shared) = &app.0.shared {
        let admin = supplied.ct_eq(shared.admin.as_bytes());
        let viewer = supplied.ct_eq(shared.viewer.as_bytes());
        if bool::from(admin | viewer) {
            return Ok((Identity::default(), bool::from(admin)));
        }
    }
    // This credential has no site, session or console access.
    if path == "/metrics" && !supplied.starts_with(b"acct-") && scraper(supplied).await {
        let user = Identity {
            name: Some("metrics".into()),
            ..Default::default()
        };
        return Ok((user, false));
    }
    let token = Some(supplied)
        .filter(|t| t.len() == 69 && t.starts_with(b"acct-"))
        .ok_or(DENIED)?;
    let digest = Sha256::digest(token).to_vec();
    let confirmed = &app.0.confirmed;
    // A failed database lookup prevents the logout handler from running.
    if signing_out {
        confirmed.remove(&digest);
    }
    let user = match session_of(app, &digest).await {
        Ok(Some((user, expires))) => {
            if !signing_out {
                confirmed.add(&digest, &user, expires);
            }
            user
        }
        Ok(None) => {
            confirmed.remove(&digest);
            return Err(DENIED);
        }
        // The health page reads no stored traffic and is needed most during an outage.
        Err(error) if path == "/v1/resources" => confirmed.get(&digest, now()).ok_or(error)?,
        Err(error) => return Err(error),
    };
    let operator = if let Some(rest) = path.strip_prefix("/v1/sites/") {
        let id = rest.split('/').next().ok_or(FORBIDDEN)?;
        match user.grants.get(id).and_then(Value::as_str) {
            Some("operator") => true,
            Some("viewer") => false,
            _ => return Err(FORBIDDEN),
        }
    } else {
        match path {
            "/v1/sites" | "/v1/session" | "/v1/feeds" | "/v1/access" => (),
            "/v1/databases" | "/v1/resources" | "/metrics" if user.all_sites(app) => {}
            // The IP lists apply to every site, and so does a decision about one.
            _ if path.starts_with("/v1/feeds/") && user.operates_all(app) => {
                return Ok((user, true));
            }
            _ => return Err(FORBIDDEN),
        }
        false
    };
    Ok((user, operator))
}
pub async fn session(
    State(app): State<App>,
    Extension(user): Extension<Identity>,
    Extension(role): Extension<Role>,
) -> Json<Value> {
    let activity = user.sees_activity(&app, role);
    if user.name.is_some() {
        return Json(
            json!({"name":user.name,"grants":user.grants,"all_sites":user.all_sites(&app),"activity":activity}),
        );
    }
    Json(json!({"role":if role.operator{"operator"}else{"viewer"},"activity":activity}))
}
pub async fn activity(
    State(app): State<App>,
    Extension(user): Extension<Identity>,
    Extension(role): Extension<Role>,
    Query(f): Query<operations::Filters>,
) -> Api {
    if !user.sees_activity(&app, role) {
        return Err(FORBIDDEN);
    }
    app.list(
        "SELECT row_to_json(a) FROM (SELECT seq,at,operation,account,detail,attempts,latest
        FROM access_log WHERE seq<$1 ORDER BY seq DESC LIMIT 51) a",
        &[&f.cursor()?],
    )
    .await
}
pub async fn sites(State(app): State<App>, Extension(user): Extension<Identity>) -> Json<Value> {
    Json(json!(
        app.0
            .config
            .sites
            .iter()
            .filter(|s| user.allowed(&s.id))
            .collect::<Vec<_>>()
    ))
}
pub async fn logout(
    State(app): State<App>,
    Extension(user): Extension<Identity>,
) -> Api<StatusCode> {
    if let Some(key) = user.digest {
        app.0.confirmed.remove(&key);
        app.sessions()
            .await?
            .execute(
                "WITH ended AS (DELETE FROM console_sessions WHERE digest=$1 RETURNING name)
                INSERT INTO access_log(operation,account) SELECT 'Signed out',name FROM ended",
                &[&key],
            )
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confirmed_sessions_end_on_time_and_stay_few() {
        let known = Confirmed::default();
        let user = Identity {
            name: Some("ada".into()),
            ..Default::default()
        };
        let t = now();
        known.add(b"one", &user, t + 10);
        assert_eq!(known.get(b"one", t + 9).unwrap().name.unwrap(), "ada");
        assert!(known.get(b"one", t + 10).is_none());
        assert!(known.get(b"two", t).is_none());
        known.remove(b"one");
        assert!(known.get(b"one", t).is_none());
        for n in 0..Confirmed::LARGEST {
            known.add(&n.to_be_bytes(), &user, t.saturating_sub(1));
        }
        // Expired sessions make room, and current ones are never pushed out.
        known.add(b"new", &user, t + 100);
        assert_eq!(known.0.lock().unwrap().len(), 1);
        for n in 0..2 * Confirmed::LARGEST {
            known.add(&n.to_be_bytes(), &user, t + 100);
        }
        assert_eq!(known.0.lock().unwrap().len(), Confirmed::LARGEST);
        assert!(known.get(b"new", t).is_some());
    }

    #[test]
    fn metrics_file_holds_at_most_two_long_tokens() {
        let (old, new) = ("a".repeat(32), "b".repeat(64));
        assert_eq!(metrics_tokens(&format!("{old}\n")).unwrap(), [&old]);
        assert_eq!(
            metrics_tokens(&format!("{old}\n{new}\n")).unwrap(),
            [&old, &new]
        );
        assert!(metrics_tokens("").unwrap().is_empty());
        for bad in [
            "short".to_owned(),
            format!("{old} short"),
            format!("{old} {new} {old}"),
            "é".repeat(32),
        ] {
            assert!(metrics_tokens(&bad).is_none(), "{bad}");
        }
    }
}
