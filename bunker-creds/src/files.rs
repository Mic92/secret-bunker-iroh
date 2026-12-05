//! Keeps files equal to secrets in the mirror, for programs that cannot
//! load a credential from systemd. On macOS this is the only way to hand
//! out a secret, because launchd has nothing like `LoadCredential=`.
//!
//! A file is looked up like a credential of the unit
//! `bunker-file-<name>.service`, which is what the NixOS module uses for
//! its files. A secret is therefore stored the same way for both.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt as _, chown};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use secret_bunker_iroh::replica::{Replica, ReplicaEvent};
use serde::Deserialize;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::convention::{self, Peer};
use crate::lookup::{self, Mirror};

/// How long to collect changes before writing. A rotation often writes
/// several secrets, and a command should run once for all of them.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// A mirror whose secrets can be read. Tests replace the [`Replica`]
/// with a fake.
pub trait Values: Mirror {
    fn get(&self, group: &str, name: &str) -> Result<Zeroizing<Vec<u8>>>;
}

impl Values for Replica {
    fn get(&self, group: &str, name: &str) -> Result<Zeroizing<Vec<u8>>> {
        Replica::get(self, group, name)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct File {
    pub path: PathBuf,
    /// The credential that the file unit would load, `<name>@<group>`
    /// for a secret of another group.
    pub credential: String,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(deserialize_with = "octal")]
    pub mode: u32,
    /// A shell command to run after the file was written with new content.
    #[serde(default)]
    pub on_change: Option<String>,
}

fn octal<'de, D: serde::Deserializer<'de>>(de: D) -> Result<u32, D::Error> {
    let text = String::deserialize(de)?;
    u32::from_str_radix(&text, 8)
        .map_err(|_| serde::de::Error::custom(format!("'{text}' is not an octal file mode")))
}

/// Reads the list of files, a JSON object from name to [`File`].
pub fn load(path: &Path) -> Result<BTreeMap<String, File>> {
    let text = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&text).with_context(|| format!("parsing {}", path.display()))
}

pub struct Writer<M> {
    pub mirror: Arc<M>,
    pub host: String,
    pub files: BTreeMap<String, File>,
}

impl<M: Values> Writer<M> {
    /// Writes every file whose secret differs from what is on disk, and
    /// returns their names. A secret that the mirror does not have leaves
    /// its file as it is.
    pub fn sync(&self) -> Vec<String> {
        let mut changed = Vec::new();
        for (name, file) in &self.files {
            match self.sync_one(name, file) {
                Ok(true) => {
                    tracing::info!(file = name, path = %file.path.display(), "wrote file");
                    changed.push(name.clone());
                }
                Ok(false) => {}
                Err(err) => tracing::error!(file = name, err = format!("{err:#}"), "writing file"),
            }
        }
        changed
    }

    fn sync_one(&self, name: &str, file: &File) -> Result<bool> {
        let unit = format!("bunker-file-{name}.service");
        let peer = Peer::new(&unit, &file.credential)
            .with_context(|| format!("'{}' is not a credential name", file.credential))?;
        let candidates = convention::candidates(&self.host, &peer);
        let Some((secret, _)) = lookup::locate(&*self.mirror, &candidates)? else {
            return Ok(false);
        };
        let value = self.mirror.get(&secret.group, &secret.name)?;
        let same = fs::read(&file.path).is_ok_and(|current| current == *value);
        if !same {
            replace(&file.path, &value)?;
        }
        // Also for a file that did not change, so that a new owner or
        // mode in the configuration takes effect.
        fs::set_permissions(&file.path, Permissions::from_mode(file.mode))?;
        let (uid, gid) = (
            ids(file.owner.as_deref(), User)?,
            ids(file.group.as_deref(), Group)?,
        );
        chown(&file.path, uid, gid)?;
        Ok(!same)
    }

    /// Writes the files now and after every change in the mirror, until
    /// the mirror goes away.
    pub async fn run(self, mut events: broadcast::Receiver<ReplicaEvent>) {
        loop {
            for name in self.sync() {
                if let Some(command) = &self.files[&name].on_change {
                    run_command(&name, command);
                }
            }
            if matches!(events.recv().await, Err(RecvError::Closed)) {
                return;
            }
            sleep(DEBOUNCE).await;
            // What arrived in the meantime is covered by the next sync.
            events = events.resubscribe();
        }
    }
}

/// Puts the content in place with a rename, so that a reader never sees
/// half of a secret.
fn replace(path: &Path, value: &[u8]) -> Result<()> {
    let dir = path.parent().context("the path has no directory")?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".bunker-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(dir)?;
    tmp.write_all(value)?;
    tmp.persist(path)?;
    Ok(())
}

use Account::{Group, User};

enum Account {
    User,
    Group,
}

fn ids(name: Option<&str>, kind: Account) -> Result<Option<u32>> {
    let Some(name) = name else { return Ok(None) };
    let id = match kind {
        User => uzers::get_user_by_name(name).map(|user| user.uid()),
        Group => uzers::get_group_by_name(name).map(|group| group.gid()),
    };
    match id {
        Some(id) => Ok(Some(id)),
        None => bail!("no user or group named '{name}'"),
    }
}

fn run_command(file: &str, command: &str) {
    match Command::new("/bin/sh").args(["-c", command]).status() {
        Ok(status) if status.success() => {}
        Ok(status) => tracing::error!(file, command, %status, "command after a change failed"),
        Err(err) => tracing::error!(file, command, %err, "running the command after a change"),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct FakeMirror(Mutex<BTreeMap<(String, String), Vec<u8>>>);

    impl FakeMirror {
        fn set(&self, group: &str, name: &str, value: &str) {
            let mut secrets = self.0.lock().unwrap();
            secrets.insert((group.into(), name.into()), value.into());
        }
    }

    impl Mirror for FakeMirror {
        fn groups(&self) -> Result<Vec<String>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .keys()
                .map(|(g, _)| g.clone())
                .collect())
        }
        fn list(&self, group: &str) -> Result<Vec<(String, u64)>> {
            let secrets = self.0.lock().unwrap();
            let names = secrets.keys().filter(|(g, _)| g == group);
            Ok(names.map(|(_, n)| (n.clone(), 1)).collect())
        }
    }

    impl Values for FakeMirror {
        fn get(&self, group: &str, name: &str) -> Result<Zeroizing<Vec<u8>>> {
            let secrets = self.0.lock().unwrap();
            let value = secrets
                .get(&(group.into(), name.into()))
                .context("no such secret")?;
            Ok(Zeroizing::new(value.clone()))
        }
    }

    fn writer(mirror: &Arc<FakeMirror>, dir: &Path, mode: &str) -> Writer<FakeMirror> {
        let path = dir.join("keys/builder");
        let config = format!(
            r#"{{"builder": {{"path": {path:?}, "credential": "value", "mode": "{mode}"}}}}"#
        );
        Writer {
            mirror: mirror.clone(),
            host: "evo".into(),
            files: serde_json::from_str(&config).unwrap(),
        }
    }

    #[test]
    fn writes_a_file_once_and_again_when_the_secret_changes() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = Arc::<FakeMirror>::default();
        let w = writer(&mirror, dir.path(), "0440");
        let path = &w.files["builder"].path;

        assert!(w.sync().is_empty(), "nothing to write without the secret");
        assert!(!path.exists());

        mirror.set("host-evo", "bunker-file-builder.service/value", "one");
        assert_eq!(w.sync(), ["builder"]);
        assert_eq!(fs::read(path).unwrap(), b"one");
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o440
        );
        assert!(w.sync().is_empty(), "the same content is not a change");

        mirror.set("host-evo", "bunker-file-builder.service/value", "two");
        assert_eq!(w.sync(), ["builder"]);
        assert_eq!(fs::read(path).unwrap(), b"two");
        let leftovers = fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1, "no temporary file is left behind");
    }

    #[test]
    fn falls_back_to_the_group_of_the_file_and_fixes_the_mode() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = Arc::<FakeMirror>::default();
        mirror.set("bunker-file-builder", "value", "shared");
        assert_eq!(writer(&mirror, dir.path(), "0400").sync(), ["builder"]);

        let w = writer(&mirror, dir.path(), "0444");
        assert!(w.sync().is_empty());
        let mode = fs::metadata(&w.files["builder"].path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o444);
    }

    #[test]
    fn reads_a_secret_of_another_group_when_the_credential_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let mirror = Arc::<FakeMirror>::default();
        mirror.set("remote-builder", "ssh-key", "shared");
        let mut w = writer(&mirror, dir.path(), "0400");
        w.files.get_mut("builder").unwrap().credential = "ssh-key@remote-builder".into();
        assert_eq!(w.sync(), ["builder"]);
    }

    #[test]
    fn rejects_a_mode_that_is_not_octal_and_unknown_fields() {
        let bad_mode = r#"{"a": {"path": "/x", "credential": "value", "mode": "rw"}}"#;
        assert!(serde_json::from_str::<BTreeMap<String, File>>(bad_mode).is_err());
        let typo =
            r#"{"a": {"path": "/x", "credential": "value", "mode": "0400", "onchange": "true"}}"#;
        assert!(serde_json::from_str::<BTreeMap<String, File>>(typo).is_err());
    }
}
