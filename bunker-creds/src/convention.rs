//! Maps a credential request to the bunker secrets that can answer it.
//!
//! The mapping is fixed and has no configuration. Access is controlled by
//! the bunker: a host only mirrors the groups it was granted.

use std::str;

/// The bunker rejects group and secret names longer than this.
const MAX_NAME: usize = 255;

/// A credential that a unit asks for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Peer {
    unit: String,
    cred: String,
    app: String,
    /// Where the unit's credentials are looked up.
    group: String,
    /// Set for a credential named `<name>@<group>`.
    elsewhere: Option<SecretPath>,
}

impl Peer {
    /// Returns `None` if `unit` is not a unit name such as `foo.service`,
    /// or if `cred` is empty or has an empty side around its last `@`.
    pub fn new(unit: &str, cred: &str) -> Option<Self> {
        let elsewhere = match cred.rsplit_once('@') {
            Some((name, group)) if !name.is_empty() && !group.is_empty() => Some(SecretPath {
                group: group.into(),
                name: name.into(),
            }),
            Some(_) => return None,
            None if cred.is_empty() => return None,
            None => None,
        };
        let app = app_of_unit(unit)?;
        Some(Self {
            unit: unit.into(),
            cred: cred.into(),
            app: app.into(),
            group: app.into(),
            elsewhere,
        })
    }

    /// A unit can name another group than its own with [`GROUP_MARKER`].
    #[must_use]
    pub fn in_group(mut self, group: Option<String>) -> Self {
        if let Some(group) = group {
            self.group = group;
        }
        self
    }

    pub fn unit(&self) -> &str {
        &self.unit
    }

    pub fn cred(&self) -> &str {
        &self.cred
    }

    /// The unit name without its type suffix and instance.
    pub fn app(&self) -> &str {
        &self.app
    }

    /// Whether the credential names the group it is stored in.
    pub fn names_group(&self) -> bool {
        self.elsewhere.is_some()
    }
}

/// A unit that sets a credential of this name reads its credentials from
/// the group that the value names, instead of the group named after the
/// unit. This is for units that share their secrets with another unit.
pub const GROUP_MARKER: &str = "bunker-group";

/// Where a secret is stored in the bunker.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretPath {
    pub group: String,
    pub name: String,
}

/// Parses the abstract socket name that systemd connects from. It has the
/// form `<random>/unit/<unit>/<cred>`. `name` is given without the leading
/// NUL byte.
pub fn parse_peer(name: &[u8]) -> Option<Peer> {
    let name = str::from_utf8(name).ok()?;
    let mut parts = name.split('/');
    let (random, marker, unit, cred) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || random.is_empty() || marker != "unit" {
        return None;
    }
    Peer::new(unit, cred)
}

/// Returns the unit name without its type suffix and instance, for
/// example `foo` for `foo@bar.service`.
///
/// Escape sequences such as `\x2d` are not decoded. Otherwise two units
/// with different names could map to the same group.
fn app_of_unit(unit: &str) -> Option<&str> {
    let (stem, suffix) = unit.rsplit_once('.')?;
    let app = stem.split_once('@').map_or(stem, |(prefix, _)| prefix);
    (!app.is_empty() && !suffix.is_empty()).then_some(app)
}

pub fn host_group(host: &str) -> String {
    format!("host-{host}")
}

/// Returns the secrets to try for a request, in order. The first one that
/// exists in the mirror is served.
///
/// A credential named `<name>@<group>` is only looked up in that group.
/// This lets several units load the same secret.
pub fn candidates(host: &str, peer: &Peer) -> Vec<SecretPath> {
    if let Some(path) = &peer.elsewhere {
        return vec![path.clone()];
    }
    let mut out = Vec::with_capacity(2);
    let host_name = format!("{}/{}", peer.unit, peer.cred);
    if host_name.len() <= MAX_NAME {
        out.push(SecretPath {
            group: host_group(host),
            name: host_name,
        });
    }
    out.push(SecretPath {
        group: peer.group.clone(),
        name: peer.cred.clone(),
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(unit: &str, cred: &str) -> Peer {
        Peer::new(unit, cred).unwrap()
    }

    #[test]
    fn parses_systemd_peer_names() {
        assert_eq!(
            parse_peer(b"1a2b3c4d5e6f7081/unit/foo.service/db-password"),
            Some(peer("foo.service", "db-password"))
        );
        assert_eq!(
            parse_peer(b"0/unit/foo@bar.service/x"),
            Some(peer("foo@bar.service", "x"))
        );
        for bad in [
            &b""[..],
            b"abc",
            b"abc/unit/foo.service",
            b"abc/unit/foo.service/",
            b"abc/unit//cred",
            b"abc/unit/foo/cred",
            b"abc/system/foo.service/cred",
            b"/unit/foo.service/cred",
            b"abc/unit/foo.service/cred/extra",
            b"abc/unit/foo.service/\xff",
        ] {
            assert_eq!(parse_peer(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn derives_app_from_unit() {
        assert_eq!(app_of_unit("foo.service"), Some("foo"));
        assert_eq!(app_of_unit("foo@bar.service"), Some("foo"));
        assert_eq!(app_of_unit("foo@.service"), Some("foo"));
        assert_eq!(app_of_unit("foo@a@b.service"), Some("foo"));
        assert_eq!(app_of_unit("foo.bar.socket"), Some("foo.bar"));
        assert_eq!(app_of_unit(r"foo\x2dbar.service"), Some(r"foo\x2dbar"));
        assert_eq!(app_of_unit("@bar.service"), None);
        assert_eq!(app_of_unit("foo"), None);
        assert_eq!(app_of_unit(".service"), None);
    }

    #[test]
    fn a_credential_can_name_its_group() {
        let path = |group: &str, name: &str| SecretPath {
            group: group.into(),
            name: name.into(),
        };
        assert_eq!(
            candidates("web1", &peer("foo.service", "pw@db")),
            [path("db", "pw")]
        );
        assert_eq!(
            candidates("web1", &peer("foo.service", "me@example.org@mail")),
            [path("mail", "me@example.org")]
        );
        assert_eq!(Peer::new("foo.service", "pw@"), None);
        assert_eq!(Peer::new("foo.service", "@db"), None);
    }

    #[test]
    fn a_unit_can_read_the_group_of_another_unit() {
        let path = |group: &str, name: &str| SecretPath {
            group: group.into(),
            name: name.into(),
        };
        let shared = |cred| peer("foo-setup.service", cred).in_group(Some("foo".into()));
        assert_eq!(
            candidates("web1", &shared("pw")),
            [path("host-web1", "foo-setup.service/pw"), path("foo", "pw")]
        );
        assert_eq!(candidates("web1", &shared("pw@db")), [path("db", "pw")]);
        assert_eq!(
            peer("foo.service", "pw").in_group(None),
            peer("foo.service", "pw")
        );
    }

    #[test]
    fn overlong_host_candidate_is_skipped() {
        let cred = "c".repeat(250);
        assert_eq!(
            candidates("web1", &peer("foo.service", &cred)),
            vec![SecretPath {
                group: "foo".into(),
                name: cred
            }]
        );
    }
}
