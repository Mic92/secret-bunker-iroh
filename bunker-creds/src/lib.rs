//! Per-host daemon serving a secret-bunker replica mirror to systemd
//! units through the `LoadCredential=` socket protocol.

pub mod convention;
pub mod lookup;
pub mod restart;
pub mod server;
pub mod systemd;
