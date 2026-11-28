//! Restarts units when one of their credentials changes in the mirror.
//! systemd reads a credential only when a unit starts, so a running unit
//! keeps the old value until it is restarted. A unit with
//! `RefreshOnReload=credentials` is reloaded instead. A unit that failed
//! is started again, because it may have timed out while it waited for
//! the secret.

use std::collections::{BTreeSet, HashMap};
use std::future::{Future, pending};
use std::mem::take;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use secret_bunker_iroh::replica::ReplicaEvent;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::{Instant, sleep_until};

use crate::convention::{self, Peer, SecretPath};
use crate::lookup::{self, Delivered, Mirror, UnitGroups};

/// How long to collect changes before restarting. A rotation often writes
/// several secrets, and each unit should be restarted only once.
const DEBOUNCE: Duration = Duration::from_millis(500);

/// The systemd operations the bridge uses. Tests replace it with a fake.
pub trait UnitManager: UnitGroups {
    /// Returns the names of the services.
    fn services(&self, which: Units) -> impl Future<Output = Result<Vec<String>>> + Send;
    fn load_credentials(
        &self,
        unit: &str,
    ) -> impl Future<Output = Result<Vec<LoadCredential>>> + Send;
    /// Restarts the unit, or reloads it if a reload brings it the new
    /// credentials.
    fn refresh(&self, unit: &str) -> impl Future<Output = Result<Refresh>> + Send;
}

pub enum Units {
    Loaded,
    /// Leaves out units that are stopped. A failed unit counts, because
    /// it may have given up waiting for a secret.
    RunningOrFailed,
}

pub enum Refresh {
    Reloaded,
    Restarted,
}

/// One entry of a unit's `LoadCredential=` setting.
pub struct LoadCredential {
    pub name: String,
    pub path: String,
}

pub struct Bridge<M, U> {
    mirror: Arc<M>,
    units: U,
    host: String,
    /// Path of our socket, written the same way as in the units'
    /// `LoadCredential=` settings.
    socket: String,
    delivered: Arc<Delivered>,
    seen: HashMap<SecretPath, u64>,
    pending: BTreeSet<SecretPath>,
}

impl<M: Mirror, U: UnitManager> Bridge<M, U> {
    /// Records the versions that are in the mirror right now. After a
    /// reboot the replica syncs again, and only secrets whose version
    /// differs from this record cause a restart.
    pub fn new(
        mirror: Arc<M>,
        units: U,
        host: String,
        socket: String,
        delivered: Arc<Delivered>,
    ) -> Result<Self> {
        let seen = snapshot(&*mirror)?;
        Ok(Self {
            mirror,
            units,
            host,
            socket,
            delivered,
            seen,
            pending: BTreeSet::new(),
        })
    }

    pub async fn run(mut self, mut events: broadcast::Receiver<ReplicaEvent>) {
        let mut flush_at: Option<Instant> = None;
        loop {
            let debounced = async {
                match flush_at {
                    Some(at) => sleep_until(at).await,
                    None => pending().await,
                }
            };
            let event = tokio::select! {
                event = events.recv() => event,
                () = debounced => {
                    flush_at = None;
                    self.flush().await;
                    continue;
                }
            };
            match event {
                Ok(event) => self.observe(event),
                Err(RecvError::Lagged(_)) => {
                    if let Err(err) = self.resync() {
                        tracing::error!(err = format!("{err:#}"), "resyncing after lag");
                    }
                }
                Err(RecvError::Closed) => return,
            }
            if !self.pending.is_empty() && flush_at.is_none() {
                flush_at = Some(Instant::now() + DEBOUNCE);
            }
        }
    }

    fn observe(&mut self, event: ReplicaEvent) {
        match event {
            ReplicaEvent::SecretChanged {
                group,
                name,
                version,
            } => {
                let secret = SecretPath { group, name };
                if self.seen.insert(secret.clone(), version) != Some(version) {
                    self.pending.insert(secret);
                }
            }
            // Drop the version so that the secret counts as changed if it
            // is created again.
            ReplicaEvent::SecretDeleted { group, name } => {
                self.seen.remove(&SecretPath { group, name });
            }
            ReplicaEvent::GroupRemoved { group } => {
                self.seen.retain(|secret, _| secret.group != group);
            }
            ReplicaEvent::GroupAdded { .. }
            | ReplicaEvent::Connected
            | ReplicaEvent::Disconnected => {}
        }
    }

    fn resync(&mut self) -> Result<()> {
        let now = snapshot(&*self.mirror)?;
        for (key, version) in &now {
            if self.seen.get(key) != Some(version) {
                self.pending.insert(key.clone());
            }
        }
        self.seen = now;
        Ok(())
    }

    async fn flush(&mut self) {
        let changed = take(&mut self.pending);
        let loads = match self.loads().await {
            Ok(loads) => loads,
            Err(err) => {
                tracing::error!(err = format!("{err:#}"), "finding units to restart");
                return;
            }
        };
        let mut restart = BTreeSet::new();
        for peer in &loads {
            for secret in &changed {
                match self.outdated(peer, secret) {
                    Ok(true) => {
                        restart.insert(peer.unit().to_owned());
                    }
                    Ok(false) => {}
                    Err(err) => tracing::error!(
                        bunker_group = secret.group,
                        bunker_secret = secret.name,
                        err = format!("{err:#}"),
                        "finding units to restart"
                    ),
                }
            }
        }
        for unit in restart {
            match self.units.refresh(&unit).await {
                Ok(Refresh::Reloaded) => tracing::info!(unit, "reloaded: credential changed"),
                Ok(Refresh::Restarted) => tracing::info!(unit, "restarted: credential changed"),
                Err(err) => tracing::error!(unit, err = format!("{err:#}"), "restart failed"),
            }
        }
    }

    /// Whether `peer` gets its credential from `changed` and has not been
    /// given the current version. A unit can resolve the credential to a
    /// different secret, for example to an override in the host group.
    fn outdated(&self, peer: &Peer, changed: &SecretPath) -> Result<bool> {
        let candidates = convention::candidates(&self.host, peer);
        let located = lookup::locate(&*self.mirror, &candidates)?;
        Ok(located.is_some_and(|(located, version)| {
            located == *changed && !self.delivered.has(peer, &located, version)
        }))
    }

    /// Returns the credentials that running or failed units load from
    /// our socket. A failed unit may have given up waiting for a secret.
    ///
    /// Every service is asked, because the name of a unit does not say
    /// which groups it reads.
    async fn loads(&self) -> Result<Vec<Peer>> {
        let mut out = Vec::new();
        for unit in self.units.services(Units::RunningOrFailed).await? {
            // A unit can go away while we ask about it.
            match self.loads_of(&unit).await {
                Ok(peers) => out.extend(peers),
                Err(err) => tracing::warn!(unit, err = format!("{err:#}"), "reading credentials"),
            }
        }
        Ok(out)
    }

    async fn loads_of(&self, unit: &str) -> Result<Vec<Peer>> {
        let loads = self.units.load_credentials(unit).await?;
        let ours: Vec<Peer> = loads
            .iter()
            .filter(|load| load.path == self.socket)
            .filter_map(|load| Peer::new(unit, &load.name))
            .collect();
        if ours.is_empty() {
            return Ok(ours);
        }
        let group = self.units.group(unit).await?;
        Ok(ours
            .into_iter()
            .map(|peer| peer.in_group(group.clone()))
            .collect())
    }
}

fn snapshot(mirror: &impl Mirror) -> Result<HashMap<SecretPath, u64>> {
    let mut out = HashMap::new();
    for group in mirror.groups()? {
        for (name, version) in mirror.list(&group)? {
            let group = group.clone();
            out.insert(SecretPath { group, name }, version);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use tokio::time::sleep;

    use super::*;
    use crate::convention::GROUP_MARKER;

    const SOCKET: &str = "/run/bunker-creds.sock";

    #[derive(Default)]
    struct FakeMirror(Mutex<BTreeMap<(String, String), u64>>);

    impl FakeMirror {
        fn set(&self, group: &str, name: &str, version: u64) -> ReplicaEvent {
            self.0
                .lock()
                .unwrap()
                .insert((group.into(), name.into()), version);
            ReplicaEvent::SecretChanged {
                group: group.into(),
                name: name.into(),
                version,
            }
        }
    }

    impl Mirror for FakeMirror {
        fn groups(&self) -> Result<Vec<String>> {
            let secrets = self.0.lock().unwrap();
            Ok(secrets.keys().map(|(g, _)| g.clone()).collect())
        }
        fn list(&self, group: &str) -> Result<Vec<(String, u64)>> {
            let secrets = self.0.lock().unwrap();
            Ok(secrets
                .iter()
                .filter(|((g, _), _)| g == group)
                .map(|((_, n), v)| (n.clone(), *v))
                .collect())
        }
    }

    /// A fake systemd with a fixed set of active units. It records which
    /// units were restarted.
    #[derive(Clone, Default)]
    struct Recorder {
        active: Arc<BTreeMap<String, Vec<(String, String)>>>,
        restarted: Arc<Mutex<Vec<String>>>,
    }

    impl Recorder {
        fn new(units: &[(&str, &[(&str, &str)])]) -> Self {
            let active = units
                .iter()
                .map(|(unit, creds)| {
                    let creds = creds.iter().map(|(c, p)| (c.to_string(), p.to_string()));
                    (unit.to_string(), creds.collect())
                })
                .collect();
            Self {
                active: Arc::new(active),
                restarted: Arc::default(),
            }
        }
    }

    impl UnitGroups for Recorder {
        async fn group(&self, unit: &str) -> Result<Option<String>> {
            let marker = self.active[unit]
                .iter()
                .find(|(name, _)| name == GROUP_MARKER);
            Ok(marker.map(|(_, group)| group.clone()))
        }
    }

    impl UnitManager for Recorder {
        async fn services(&self, which: Units) -> Result<Vec<String>> {
            assert!(matches!(which, Units::RunningOrFailed));
            Ok(self.active.keys().cloned().collect())
        }
        async fn load_credentials(&self, unit: &str) -> Result<Vec<LoadCredential>> {
            let loads = self.active[unit].iter().cloned();
            Ok(loads
                .map(|(name, path)| LoadCredential { name, path })
                .collect())
        }
        async fn refresh(&self, unit: &str) -> Result<Refresh> {
            self.restarted.lock().unwrap().push(unit.into());
            Ok(Refresh::Restarted)
        }
    }

    struct Harness {
        mirror: Arc<FakeMirror>,
        units: Recorder,
        delivered: Arc<Delivered>,
        events: broadcast::Sender<ReplicaEvent>,
    }

    impl Harness {
        fn start(mirror: FakeMirror, units: Recorder, capacity: usize) -> Self {
            let mirror = Arc::new(mirror);
            let (events, rx) = broadcast::channel(capacity);
            let delivered = Arc::<Delivered>::default();
            let bridge = Bridge::new(
                mirror.clone(),
                units.clone(),
                "web1".into(),
                SOCKET.into(),
                delivered.clone(),
            )
            .unwrap();
            tokio::spawn(bridge.run(rx));
            Self {
                mirror,
                units,
                delivered,
                events,
            }
        }

        fn change(&self, group: &str, name: &str, version: u64) {
            let event = self.mirror.set(group, name, version);
            self.events.send(event).unwrap();
        }

        /// Waits until the debounce time is over and returns the restarted
        /// units. Time is paused in these tests, so this does not sleep.
        async fn restarted(&self) -> Vec<String> {
            sleep(DEBOUNCE * 3).await;
            take(&mut *self.units.restarted.lock().unwrap())
        }
    }

    fn sample_units() -> Recorder {
        Recorder::new(&[
            ("foo.service", &[("pw", SOCKET), ("local", "/etc/local")]),
            ("foo@a.service", &[("pw", SOCKET)]),
            ("foo@b.service", &[("pw", "/run/other.sock")]),
            ("bar.service", &[("pw", SOCKET)]),
            (r"my\x2dapp.service", &[("pw", SOCKET)]),
        ])
    }

    #[tokio::test(start_paused = true)]
    async fn app_change_restarts_every_consuming_instance_once() {
        let h = Harness::start(FakeMirror::default(), sample_units(), 16);
        h.change("foo", "pw", 1);
        h.change("foo", "pw", 2);
        h.change("foo", "unused", 1);
        h.change("foo", "local", 1);
        assert_eq!(h.restarted().await, ["foo.service", "foo@a.service"]);
    }

    /// A unit that starts between the sync and the end of the debounce
    /// time already has the new value.
    #[tokio::test(start_paused = true)]
    async fn units_that_already_got_the_change_are_left_alone() {
        let h = Harness::start(FakeMirror::default(), sample_units(), 16);
        let peer = |unit: &str| Peer::new(unit, "pw").unwrap();
        let secret = SecretPath {
            group: "foo".into(),
            name: "pw".into(),
        };
        h.change("foo", "pw", 2);
        h.delivered.record(peer("foo.service"), secret.clone(), 2);
        h.delivered.record(peer("foo@a.service"), secret, 1);
        assert_eq!(h.restarted().await, ["foo@a.service"]);
    }

    #[tokio::test(start_paused = true)]
    async fn change_restarts_units_that_name_the_group() {
        let units = Recorder::new(&[
            ("foo.service", &[("pw", SOCKET)]),
            ("bar.service", &[("pw@foo", SOCKET), ("pw", SOCKET)]),
            ("baz.service", &[("pw@foo", "/run/other.sock")]),
            ("qux.service", &[("other@foo", SOCKET)]),
        ]);
        let h = Harness::start(FakeMirror::default(), units, 16);
        h.change("foo", "pw", 1);
        assert_eq!(h.restarted().await, ["bar.service", "foo.service"]);
    }

    /// The fake keeps the marker among the loads of a unit.
    #[tokio::test(start_paused = true)]
    async fn change_restarts_units_that_read_the_group_of_another_unit() {
        let units = Recorder::new(&[
            ("foo.service", &[("pw", SOCKET)]),
            (
                "foo-setup.service",
                &[("pw", SOCKET), (GROUP_MARKER, "foo")],
            ),
            ("other.service", &[("pw", SOCKET), (GROUP_MARKER, "bar")]),
        ]);
        let h = Harness::start(FakeMirror::default(), units, 16);
        h.change("foo", "pw", 1);
        assert_eq!(h.restarted().await, ["foo-setup.service", "foo.service"]);
        h.change("foo-setup", "pw", 1);
        assert!(h.restarted().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn host_change_restarts_only_the_named_unit() {
        let h = Harness::start(FakeMirror::default(), sample_units(), 16);
        h.change("host-web1", "foo@a.service/pw", 1);
        assert_eq!(h.restarted().await, ["foo@a.service"]);
        h.change("host-web1", "gone.service/pw", 1);
        h.change("host-web1", "malformed", 1);
        assert!(h.restarted().await.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn app_change_skips_units_with_a_host_override() {
        let mirror = FakeMirror::default();
        mirror.set("host-web1", "foo.service/pw", 1);
        let h = Harness::start(mirror, sample_units(), 16);
        h.change("foo", "pw", 1);
        assert_eq!(h.restarted().await, ["foo@a.service"]);
    }

    #[tokio::test(start_paused = true)]
    async fn escaped_unit_names_are_matched_literally() {
        let h = Harness::start(FakeMirror::default(), sample_units(), 16);
        h.change(r"my\x2dapp", "pw", 1);
        assert_eq!(h.restarted().await, [r"my\x2dapp.service"]);
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_versions_and_removals_restart_nothing() {
        let mirror = FakeMirror::default();
        mirror.set("foo", "pw", 3);
        let h = Harness::start(mirror, sample_units(), 16);
        // After a reboot the replica reports secrets again even if
        // their version did not change.
        h.change("foo", "pw", 3);
        h.events
            .send(ReplicaEvent::SecretDeleted {
                group: "bar".into(),
                name: "pw".into(),
            })
            .unwrap();
        h.events
            .send(ReplicaEvent::GroupRemoved {
                group: "bar".into(),
            })
            .unwrap();
        assert!(h.restarted().await.is_empty());
        h.change("foo", "pw", 4);
        assert_eq!(h.restarted().await, ["foo.service", "foo@a.service"]);
    }

    #[tokio::test(start_paused = true)]
    async fn regranted_group_restarts_its_consumers() {
        let mirror = FakeMirror::default();
        mirror.set("bar", "pw", 1);
        let h = Harness::start(mirror, sample_units(), 16);
        h.events
            .send(ReplicaEvent::GroupRemoved {
                group: "bar".into(),
            })
            .unwrap();
        h.change("bar", "pw", 1);
        assert_eq!(h.restarted().await, ["bar.service"]);
    }

    #[tokio::test(start_paused = true)]
    async fn lag_falls_back_to_diffing_the_mirror() {
        let h = Harness::start(FakeMirror::default(), sample_units(), 1);
        // The channel holds one event, so the bridge sees `Lagged`.
        h.change("bar", "pw", 1);
        h.change("foo", "unused", 1);
        h.change("foo", "unused", 2);
        assert_eq!(h.restarted().await, ["bar.service"]);
    }
}
