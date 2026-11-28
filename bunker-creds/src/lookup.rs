//! Finds the secret for a request in the local mirror.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use anyhow::Result;
use secret_bunker_iroh::replica::Replica;

use crate::convention::{Peer, SecretPath};

/// The names and versions of the secrets in the mirror. Tests replace
/// the [`Replica`] with a fake.
pub trait Mirror: Send + Sync + 'static {
    fn groups(&self) -> Result<Vec<String>>;
    fn list(&self, group: &str) -> Result<Vec<(String, u64)>>;
}

impl Mirror for Replica {
    fn groups(&self) -> Result<Vec<String>> {
        Replica::groups(self)
    }
    fn list(&self, group: &str) -> Result<Vec<(String, u64)>> {
        Replica::list(self, group)
    }
}

/// Tells which group a unit reads its credentials from. Tests replace
/// systemd with a fake.
pub trait UnitGroups: Send + Sync + 'static {
    /// The group that the unit names with [`GROUP_MARKER`], if it does.
    ///
    /// [`GROUP_MARKER`]: crate::convention::GROUP_MARKER
    fn group(&self, unit: &str) -> impl Future<Output = Result<Option<String>>> + Send;
}

/// Remembers which secret version each unit got last. Without it, a unit
/// that starts right after a sync would be restarted for the change it
/// has just picked up.
#[derive(Default)]
pub struct Delivered(Mutex<HashMap<Peer, (SecretPath, u64)>>);

impl Delivered {
    fn lock(&self) -> MutexGuard<'_, HashMap<Peer, (SecretPath, u64)>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn record(&self, peer: Peer, candidate: SecretPath, version: u64) {
        self.lock().insert(peer, (candidate, version));
    }

    pub fn has(&self, peer: &Peer, candidate: &SecretPath, version: u64) -> bool {
        self.lock()
            .get(peer)
            .is_some_and(|(c, v)| c == candidate && *v == version)
    }
}

/// Returns the first candidate that exists in the mirror, and its version.
pub fn locate(
    mirror: &impl Mirror,
    candidates: &[SecretPath],
) -> Result<Option<(SecretPath, u64)>> {
    let groups = mirror.groups()?;
    for candidate in candidates {
        if !groups.contains(&candidate.group) {
            continue;
        }
        let secrets = mirror.list(&candidate.group)?;
        if let Some((_, version)) = secrets.iter().find(|(name, _)| *name == candidate.name) {
            return Ok(Some((candidate.clone(), *version)));
        }
    }
    Ok(None)
}
