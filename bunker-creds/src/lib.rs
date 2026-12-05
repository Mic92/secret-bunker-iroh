//! A daemon that gives systemd units access to bunker secrets through
//! `LoadCredential=`. It runs on each host and answers from a local
//! replica of the bunker.

pub mod convention;
pub mod files;
pub mod identity;
pub mod lookup;
pub mod mirror;
pub mod restart;
pub mod server;
pub mod systemd;
