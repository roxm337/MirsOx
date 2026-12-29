//! Copy the trusted policy checkpoint for backups. The image has no shell to do that.
use super::ServiceError;
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
};

const FILE: &str = "/policy-trust/current.json";
const LARGEST: u64 = 64 * 1024 * 1024;

pub fn show() -> Result<(), ServiceError> {
    io::copy(&mut fs::File::open(FILE)?, &mut io::stdout().lock())?;
    Ok(())
}

pub fn restore() -> Result<(), ServiceError> {
    let mut data = Vec::new();
    io::stdin().lock().take(LARGEST).read_to_end(&mut data)?;
    place(Path::new(FILE), &data)
}

/// Never overwrite a trusted checkpoint, including on a repeated restore.
fn place(file: &Path, data: &[u8]) -> Result<(), ServiceError> {
    let checkpoint: serde_json::Value = serde_json::from_slice(data)?;
    if !checkpoint["digest"].is_string() {
        return Err("This is not a policy checkpoint".into());
    }
    let folder = file.parent().ok_or("Missing folder")?;
    let mut draft = tempfile::NamedTempFile::new_in(folder)?;
    draft.write_all(data)?;
    draft
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    draft.as_file().sync_all()?;
    if let Err(failure) = draft.persist_noclobber(file) {
        if failure.error.kind() != io::ErrorKind::AlreadyExists {
            return Err(failure.error.into());
        }
        if fs::read(file)? != data {
            return Err("Existing checkpoint differs".into());
        }
    }
    fs::File::open(folder)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trusted_checkpoint_is_never_replaced() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("current.json");
        let first = br#"{"generation":"a","digest":"b","sites":{}}"#;
        for wrong in [&b""[..], b"{}", b"text"] {
            assert!(place(&file, wrong).is_err());
        }
        assert!(!file.exists());
        place(&file, first).unwrap();
        place(&file, first).unwrap();
        let other = br#"{"generation":"a","digest":"c","sites":{}}"#;
        let error = place(&file, other).unwrap_err();
        assert_eq!(error.to_string(), "Existing checkpoint differs");
        assert_eq!(fs::read(&file).unwrap(), first);
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }
}
