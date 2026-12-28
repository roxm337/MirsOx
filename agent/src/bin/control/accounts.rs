use super::*;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use sha2::{Digest, Sha256};
use std::io::IsTerminal;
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

pub async fn cli() -> Result<(), Box<dyn std::error::Error>> {
    let usage = "control account list | remove NAME | create NAME SITE:ROLE ... | access NAME SITE:ROLE ...";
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
        if db
            .execute("DELETE FROM console_accounts WHERE name=$1", &[&name])
            .await?
            == 0
        {
            return Err("Unknown account".into());
        }
        return Ok(());
    }
    if !matches!(command.as_str(), "access" | "create") || args.len() == 0 {
        return Err(usage.into());
    }
    let config = deployment()?;
    let mut grants = json!({});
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
        if tx
            .execute(
                "UPDATE console_accounts SET grants=$2 WHERE name=$1",
                &[&name, &grants],
            )
            .await?
            == 0
        {
            return Err("Unknown account".into());
        }
        tx.execute("DELETE FROM console_sessions WHERE name=$1", &[&name])
            .await?;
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
    db.execute(
        "INSERT INTO console_accounts(name,grants,password_hash,secret) VALUES($1,$2,$3,$4)",
        &[&name, &grants, &hash(&password)?, &secret],
    )
    .await?;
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
    let row = app.db().await?.query_opt(
        "UPDATE console_accounts SET
           attempts=CASE WHEN window_start<=now()-interval '1 minute' THEN 1 ELSE attempts+1 END,
           window_start=CASE WHEN window_start<=now()-interval '1 minute' THEN now() ELSE window_start END
         WHERE name=$1 AND (attempts<5 OR window_start<=now()-interval '1 minute')
         RETURNING password_hash,secret",
        &[&input.name],
    ).await?;
    let (stored, step) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let Some(row) = row else {
            let _ = hash(&input.password);
            return Err(DENIED);
        };
        let stored: String = row.get(0);
        let parsed = PasswordHash::new(&stored).map_err(|_| STORAGE)?;
        let valid = Argon2::default()
            .verify_password(input.password.as_bytes(), &parsed)
            .is_ok();
        let time = now();
        if !totp(row.get(1))
            .map_err(|_| STORAGE)?
            .check(&input.code, time)
            || !valid
        {
            return Err(DENIED);
        }
        Ok((stored, (time / 30) as i64))
    })
    .await
    .map_err(|_| STORAGE)??;
    let token = format!(
        "acct-{:x}",
        Sha256::digest(random::<32>().map_err(|_| STORAGE)?)
    );
    let digest = Sha256::digest(token.as_bytes()).to_vec();
    let mut db = app.db().await?;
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
        return Err(DENIED);
    }
    tx.execute("DELETE FROM console_sessions WHERE expires<=now()", &[])
        .await?;
    tx.execute(
        "INSERT INTO console_sessions(digest,name,expires) VALUES($1,$2,now()+interval '1 hour')",
        &[&digest, &input.name],
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"token":token})))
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
        let Ok(db) = app.db().await else { return false };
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
}

pub async fn authorize(app: &App, supplied: &[u8], path: &str) -> Api<(Identity, bool)> {
    let admin = supplied.ct_eq(app.0.admin.as_bytes());
    let viewer = supplied.ct_eq(app.0.viewer.as_bytes());
    if app.0.shared && bool::from(admin | viewer) {
        return Ok((Identity::default(), bool::from(admin)));
    }
    let token = supplied
        .strip_prefix(b"Bearer ")
        .filter(|t| t.len() == 69 && t.starts_with(b"acct-"))
        .ok_or(DENIED)?;
    let digest = Sha256::digest(token).to_vec();
    let db = app.db().await?;
    let lookup = db
        .prepare_cached(
            "SELECT a.name,a.grants FROM console_sessions s JOIN console_accounts a USING(name)
         WHERE s.digest=$1 AND s.expires>now()",
        )
        .await?;
    let row = db.query_opt(&lookup, &[&digest]).await?.ok_or(DENIED)?;
    let user = Identity {
        name: Some(row.get(0)),
        grants: row.get(1),
        digest: Some(digest),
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
            "/v1/sites" | "/v1/session" | "/v1/feeds" => (),
            "/v1/databases" | "/v1/resources" | "/metrics" if user.all_sites(app) => {}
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
    if user.name.is_some() {
        return Json(
            json!({"name":user.name,"grants":user.grants,"all_sites":user.all_sites(&app)}),
        );
    }
    Json(json!({"role":if role.operator{"operator"}else{"viewer"}}))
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
        app.db()
            .await?
            .execute("DELETE FROM console_sessions WHERE digest=$1", &[&key])
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
