//! Finds the key that this host shows to the bunker.
//!
//! Under systemd the key arrives as a credential, which systemd decrypts
//! with the TPM or the host key. Elsewhere it is a file in the state
//! directory. On a Mac that file can be sealed by the Secure Enclave, so
//! that a copy of the disk is of no use on another machine.

use std::env;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::{self, FromStr as _};

use anyhow::{Context as _, Result, anyhow, ensure};
use iroh::SecretKey;
use secret_bunker_iroh::keys::load_endpoint_key;
use zeroize::Zeroizing;

/// Names a program that seals and unseals with the machine. It is called
/// with `seal` or `unseal` and passes the key through stdin and stdout.
pub const SEAL_PROGRAM: &str = "BUNKER_CREDS_SEAL";

pub fn load(state: &Path) -> Result<SecretKey> {
    if let Some(creds) = env::var_os("CREDENTIALS_DIRECTORY") {
        return load_endpoint_key(&Path::new(&creds).join("identity.key"));
    }
    load_from(state, env::var_os(SEAL_PROGRAM).as_deref())
}

fn load_from(state: &Path, seal_program: Option<&OsStr>) -> Result<SecretKey> {
    let plain = state.join("identity.key");
    let sealed = state.join("identity.sealed");
    let Some(program) = seal_program else {
        return load_endpoint_key(&plain);
    };
    // A plain key that someone placed replaces the sealed one, so that a
    // host can be given a new identity.
    if !plain.exists() {
        let blob = fs::read(&sealed)
            .with_context(|| format!("this host has no key, place one at {}", plain.display()))?;
        let key = Zeroizing::new(run(program, "unseal", &blob)?);
        let key = str::from_utf8(&key).context("the unsealed key is not text")?;
        return SecretKey::from_str(key.trim()).map_err(|err| anyhow!("unsealed key: {err}"));
    }
    let key = load_endpoint_key(&plain)?;
    let text = Zeroizing::new(fs::read(&plain)?);
    match run(program, "seal", &text).and_then(|blob| write(&sealed, &blob)) {
        Ok(()) => fs::remove_file(&plain)?,
        // A Mac without the enclave, or a session that may not use it.
        Err(err) => tracing::warn!(
            err = format!("{err:#}"),
            "the key of this host stays unsealed"
        ),
    }
    Ok(key)
}

fn write(path: &Path, content: &[u8]) -> Result<()> {
    let dir = path.parent().context("the path has no directory")?;
    let mut tmp = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(dir)?;
    tmp.write_all(content)?;
    tmp.persist(path)?;
    Ok(())
}

fn run(program: &OsStr, action: &str, input: &[u8]) -> Result<Vec<u8>> {
    let mut child = Command::new(program)
        .arg(action)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", program.display()))?;
    child.stdin.take().context("stdin")?.write_all(input)?;
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "{action}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use secret_bunker_iroh::keys::{encode_endpoint_key, generate_endpoint_key};

    use super::*;

    /// Stands in for the enclave. What it seals is not the key itself.
    fn fake_seal(dir: &Path, works: bool) -> std::ffi::OsString {
        let path = dir.join("seal");
        let script = if works {
            "#!/bin/sh\ncase $1 in seal) tr 0-9a-f g-v ;; unseal) tr g-v 0-9a-f ;; esac\n"
        } else {
            "#!/bin/sh\nexit 1\n"
        };
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        path.into()
    }

    #[test]
    fn seals_a_placed_key_and_reads_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("identity.key");
        let key = generate_endpoint_key(&plain).unwrap();
        let seal = fake_seal(dir.path(), true);

        let first = load_from(dir.path(), Some(&seal)).unwrap();
        assert_eq!(first.public(), key.public());
        assert!(!plain.exists(), "the plain key is removed");
        let sealed = fs::read_to_string(dir.path().join("identity.sealed")).unwrap();
        assert!(!sealed.contains(&encode_endpoint_key(&key)));

        let again = load_from(dir.path(), Some(&seal)).unwrap();
        assert_eq!(again.public(), key.public());
    }

    #[test]
    fn keeps_the_plain_key_when_sealing_fails() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("identity.key");
        let key = generate_endpoint_key(&plain).unwrap();
        let seal = fake_seal(dir.path(), false);

        let loaded = load_from(dir.path(), Some(&seal)).unwrap();
        assert_eq!(loaded.public(), key.public());
        assert!(plain.exists());
    }

    #[test]
    fn says_where_to_place_a_key_when_there_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let seal = fake_seal(dir.path(), true);
        let err = load_from(dir.path(), Some(&seal)).unwrap_err();
        assert!(format!("{err:#}").contains("identity.key"), "{err:#}");
    }
}
