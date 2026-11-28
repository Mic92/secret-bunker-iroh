//! [`UnitManager`] implemented with systemd's D-Bus API.

use anyhow::{Context as _, Result};
use zbus::zvariant::OwnedObjectPath;
use zbus::{Connection, Proxy, fdo};

use crate::convention::GROUP_MARKER;
use crate::lookup::UnitGroups;
use crate::restart::{LoadCredential, Refresh, UnitManager, Units};

const DESTINATION: &str = "org.freedesktop.systemd1";
const RESTARTABLE_STATES: [&str; 4] = ["active", "activating", "reloading", "failed"];

/// One entry returned by `ListUnitsByPatterns`. We only use the first
/// field, the unit name.
type UnitRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    OwnedObjectPath,
    u32,
    String,
    OwnedObjectPath,
);

#[derive(Clone)]
pub struct Systemd(Connection);

impl Systemd {
    pub async fn connect() -> Result<Self> {
        let conn = Connection::system()
            .await
            .context("connecting to the system bus")?;
        Ok(Self(conn))
    }

    async fn manager(&self) -> Result<Proxy<'_>> {
        let path = "/org/freedesktop/systemd1";
        let interface = "org.freedesktop.systemd1.Manager";
        Ok(Proxy::new(&self.0, DESTINATION, path, interface).await?)
    }

    async fn service(&self, unit: &str) -> Result<Proxy<'_>> {
        let path: OwnedObjectPath = self.manager().await?.call("LoadUnit", &(unit,)).await?;
        let interface = "org.freedesktop.systemd1.Service";
        Ok(Proxy::new(&self.0, DESTINATION, path, interface).await?)
    }
}

impl UnitGroups for Systemd {
    async fn group(&self, unit: &str) -> Result<Option<String>> {
        let service = self.service(unit).await?;
        let set: Vec<(String, Vec<u8>)> = service.get_property("SetCredential").await?;
        set.into_iter()
            .find(|(name, _)| name == GROUP_MARKER)
            .map(|(_, group)| String::from_utf8(group).context("the group name is not UTF-8"))
            .transpose()
    }
}

impl UnitManager for Systemd {
    async fn services(&self, which: Units) -> Result<Vec<String>> {
        let states: &[&str] = match which {
            Units::RunningOrFailed => &RESTARTABLE_STATES,
            Units::Loaded => &[],
        };
        let rows: Vec<UnitRow> = self
            .manager()
            .await?
            .call("ListUnitsByPatterns", &(states, vec!["*.service"]))
            .await?;
        Ok(rows.into_iter().map(|row| row.0).collect())
    }

    async fn load_credentials(&self, unit: &str) -> Result<Vec<LoadCredential>> {
        let service = self.service(unit).await?;
        let loads: Vec<(String, String)> = service.get_property("LoadCredential").await?;
        Ok(loads
            .into_iter()
            .map(|(name, path)| LoadCredential { name, path })
            .collect())
    }

    async fn refresh(&self, unit: &str) -> Result<Refresh> {
        // With RefreshOnReload=credentials systemd loads the credentials
        // again on a reload. systemd before version 260 does not have
        // the property, and there every unit is restarted.
        let service = self.service(unit).await?;
        let refreshed: Vec<String> = match service.get_property("RefreshOnReload").await {
            Ok(refreshed) => refreshed,
            Err(zbus::Error::FDO(err)) if matches!(*err, fdo::Error::UnknownProperty(_)) => {
                Vec::new()
            }
            Err(err) => return Err(err).context("reading RefreshOnReload"),
        };
        let (method, done) = if refreshed.iter().any(|resource| resource == "credentials") {
            ("ReloadOrRestartUnit", Refresh::Reloaded)
        } else {
            ("RestartUnit", Refresh::Restarted)
        };
        let _job: OwnedObjectPath = self
            .manager()
            .await?
            .call(method, &(unit, "replace"))
            .await?;
        Ok(done)
    }
}
