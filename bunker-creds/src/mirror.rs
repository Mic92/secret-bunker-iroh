//! Cleanup of a mirror database that we can no longer use.
//!
//! `Replica` refuses to open a mirror that was created for a different
//! bunker or with a different key. The mirror is only a cache, so we
//! delete it and sync again.

use std::fs::remove_file;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context as _, Result};
use iroh::EndpointId;
use secret_bunker_iroh::store::Store;

/// Deletes the mirror at `path` if it was not created by `own` as a
/// replica of `authoritative`. Returns true if it was deleted.
pub fn discard_if_foreign(
    path: &Path,
    authoritative: &EndpointId,
    own: &EndpointId,
) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    match is_ours(path, authoritative, own) {
        Ok(true) => return Ok(false),
        Ok(false) => {}
        Err(err) => tracing::warn!(err = format!("{err:#}"), "the mirror cannot be read"),
    }
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        match remove_file(&file) {
            Err(err) if err.kind() != ErrorKind::NotFound => {
                return Err(err).with_context(|| format!("removing {}", file.display()));
            }
            _ => {}
        }
    }
    Ok(true)
}

fn is_ours(path: &Path, authoritative: &EndpointId, own: &EndpointId) -> Result<bool> {
    let store = Store::open(path)?;
    let stamp = |key| store.meta_get(key);
    Ok(match stamp("role")?.as_deref() {
        // A new database has no role yet. `Replica` sets it.
        None => true,
        Some("replica") => {
            stamp("authoritative")? == Some(authoritative.to_string())
                && stamp("replica_endpoint_id")? == Some(own.to_string())
        }
        Some(_) => false,
    })
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;

    use super::*;

    fn id() -> EndpointId {
        SecretKey::generate().public()
    }

    #[test]
    fn keeps_own_mirror_and_discards_foreign_ones() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mirror.sqlite");
        let (bunker, own) = (id(), id());
        assert!(!discard_if_foreign(&path, &bunker, &own).unwrap());

        let mut store = Store::open(&path).unwrap();
        store
            .meta_set_many(&[
                ("role", "replica"),
                ("authoritative", &bunker.to_string()),
                ("replica_endpoint_id", &own.to_string()),
            ])
            .unwrap();
        drop(store);

        assert!(!discard_if_foreign(&path, &bunker, &own).unwrap());
        assert!(path.exists());
        assert!(discard_if_foreign(&path, &bunker, &id()).unwrap());
        assert!(!path.exists());
    }

    #[test]
    fn discards_a_mirror_of_another_bunker() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mirror.sqlite");
        let own = id();
        let mut store = Store::open(&path).unwrap();
        store
            .meta_set_many(&[
                ("role", "replica"),
                ("authoritative", &id().to_string()),
                ("replica_endpoint_id", &own.to_string()),
            ])
            .unwrap();
        drop(store);
        assert!(discard_if_foreign(&path, &id(), &own).unwrap());
    }
}
