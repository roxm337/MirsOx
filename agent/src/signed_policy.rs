//! Publish a single atomic envelope. Verify the exact JSON bytes before decoding rules.
use crate::publish;
use ring::signature::{ED25519, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io};

const TRUST: &str = "/policy-trust";
const CHECKPOINT: &str = "/policy-trust/current.json";

#[derive(Serialize, Deserialize, Default)]
struct Checkpoint {
    generation: String,
    digest: String,
    // Retain the last revision even while a site is absent from the deployment.
    sites: BTreeMap<String, (u64, String)>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn checkpoint() -> io::Result<Checkpoint> {
    Ok(serde_json::from_slice(&fs::read(CHECKPOINT)?)?)
}

pub fn initialize(policy: &Value) -> io::Result<()> {
    commit(policy, true)
}

pub fn write(policy: &Value) -> io::Result<()> {
    commit(policy, false)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    #[serde(borrow)]
    policy: &'a RawValue,
    signature: Vec<u8>,
}

fn commit(policy: &Value, bootstrap: bool) -> io::Result<()> {
    // Serialize bootstrap and control even if a former publisher is still running.
    let directory = fs::File::open(TRUST)?;
    directory.lock()?;
    let mut pin = match checkpoint() {
        Err(e) if bootstrap && e.kind() == io::ErrorKind::NotFound => Checkpoint::default(),
        other => other?,
    };
    let generation = policy["generation"]
        .as_str()
        .ok_or_else(|| io::Error::other("Missing generation"))?;
    if !bootstrap && generation != pin.generation {
        return Err(io::Error::other("Stale deployment generation"));
    }
    for (id, site) in policy["sites"]
        .as_object()
        .ok_or_else(|| io::Error::other("Missing sites"))?
    {
        let revision = site["revision"]
            .as_u64()
            .ok_or_else(|| io::Error::other("Missing revision"))?;
        let hash = digest(&serde_json::to_vec(site)?);
        if let Some((old, previous)) = pin.sites.get(id)
            && (revision < *old || (revision == *old && hash != *previous))
        {
            return Err(io::Error::other(
                "Policy revision rollback or conflicting contents",
            ));
        }
        pin.sites.insert(id.clone(), (revision, hash));
    }
    let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&fs::read("/run/secrets/policy_signing")?)
        .map_err(|_| io::Error::other("Invalid policy signing key"))?;
    let bytes = serde_json::value::to_raw_value(policy)?;
    let signature = key.sign(bytes.get().as_bytes()).as_ref().to_vec();
    // Commit the trusted digest first. A crash in between fails closed until
    // the publisher regenerates the matching envelope from PostgreSQL.
    pin.generation = generation.to_owned();
    pin.digest = digest(bytes.get().as_bytes());
    publish(CHECKPOINT, &pin)?;
    directory.sync_all()?;
    publish(
        "/state/policy.json",
        &Envelope {
            policy: &bytes,
            signature,
        },
    )?;
    fs::File::open("/state")?.sync_all()
}

pub fn read<T: serde::de::DeserializeOwned>(file: fs::File) -> io::Result<T> {
    use io::Read;
    let mut data = Vec::new();
    file.take(64 * 1024 * 1024).read_to_end(&mut data)?;
    let envelope: Envelope<'_> = serde_json::from_slice(&data)?;
    let payload = envelope.policy.get().as_bytes();
    UnparsedPublicKey::new(&ED25519, fs::read("/run/secrets/policy_verify")?)
        .verify(payload, &envelope.signature)
        .map_err(|_| io::Error::other("Invalid policy signature"))?;
    if checkpoint()?.digest != digest(payload) {
        return Err(io::Error::other("Policy does not match current checkpoint"));
    }
    Ok(serde_json::from_slice(payload)?)
}
