//! The secrets file that `apply` reads.
//!
//! Everything is checked while the file is parsed, so the rest of `apply`
//! works with values that are known to be well-formed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf, absolute};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context as _, Error, Result, bail, ensure};
use iroh::EndpointId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::proto::parse_perms;
use crate::store::PERM_READ;

/// Lets serde build a type from a JSON string with its `FromStr`.
macro_rules! parsed_from_string {
    ($($name:ident),*) => {$(
        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(text: String) -> Result<Self> {
                text.parse()
            }
        }
    )*};
}
parsed_from_string!(
    GroupName, SecretPath, FileName, Age, Perms, KeyId, Consumer, Credential
);

macro_rules! shown_as_string {
    ($($name:ident),*) => {$(
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    )*};
}
shown_as_string!(GroupName, FileName);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct GroupName(String);

impl FromStr for GroupName {
    type Err = Error;
    fn from_str(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && !name.contains('/'),
            "'{name}' is not a group name (it is empty or contains '/')"
        );
        Ok(Self(name.into()))
    }
}

/// Where a secret is stored, written as `group/name`. The name can
/// contain further slashes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecretPath {
    pub group: GroupName,
    pub name: String,
}

impl SecretPath {
    pub fn new(group: GroupName, name: String) -> Result<Self> {
        ensure!(
            !name.is_empty() && !name.ends_with('/'),
            "'{group}/{name}': the name of a secret cannot be empty or end with '/'"
        );
        Ok(Self { group, name })
    }
}

impl FromStr for SecretPath {
    type Err = Error;
    fn from_str(path: &str) -> Result<Self> {
        let (group, name) = path
            .split_once('/')
            .with_context(|| format!("'{path}' is not written as group/name"))?;
        Self::new(group.parse()?, name.into())
    }
}

impl From<SecretPath> for String {
    fn from(path: SecretPath) -> Self {
        path.to_string()
    }
}

impl fmt::Display for SecretPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.group, self.name)
    }
}

/// The name of an output, input or prompt. Each becomes a file in the
/// work directory of a script. A name with a path in it could read or
/// write files elsewhere.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct FileName(String);

impl FromStr for FileName {
    type Err = Error;
    fn from_str(name: &str) -> Result<Self> {
        ensure!(
            !name.is_empty() && !name.contains('/') && name != "." && name != "..",
            "'{name}' is not a plain file name"
        );
        Ok(Self(name.into()))
    }
}

/// A maximum age such as `90d` or `12h`. Units: s, m, h, d, w, y.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Age(pub Duration);

impl FromStr for Age {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let split = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        let (number, unit) = text.split_at(split);
        let seconds = match unit {
            "s" => Some(1),
            "m" => Some(60),
            "h" => Some(3600),
            "d" => Some(86_400),
            "w" => Some(7 * 86_400),
            "y" => Some(365 * 86_400),
            _ => None,
        };
        let (Ok(number), Some(seconds)) = (number.parse::<u64>(), seconds) else {
            bail!("'{text}' is not an age (use a number followed by s, m, h, d, w or y)");
        };
        Ok(Self(Duration::from_secs(number.saturating_mul(seconds))))
    }
}

/// Permission bits, written as `r`, `rw`, `rwa` or `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Perms(pub u8);

impl FromStr for Perms {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        parse_perms(text).map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct KeyId(pub EndpointId);

impl FromStr for KeyId {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self> {
        let id = text.trim().to_ascii_lowercase().parse();
        let id = id.ok().with_context(|| {
            format!("'{text}' is not the id of a key (ids are 64 hex characters)")
        })?;
        Ok(Self(id))
    }
}

/// A unit of a host that loads credentials, written without `.service`.
/// The instances of a template unit (`myapp@a`) share the group that is
/// named after the template.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Consumer {
    pub unit: String,
    pub group: GroupName,
}

impl FromStr for Consumer {
    type Err = Error;
    fn from_str(unit: &str) -> Result<Self> {
        ensure!(
            !unit.ends_with(".service"),
            "write the consumer '{unit}' without '.service'"
        );
        let app = unit.split_once('@').map_or(unit, |(app, _)| app);
        Ok(Self {
            unit: unit.into(),
            group: app.parse()?,
        })
    }
}

/// A credential that a unit loads. One that is named `<name>@<group>`
/// is read from that group instead of the group of the unit.
#[derive(Debug, Deserialize)]
#[serde(try_from = "String")]
struct Credential {
    group: Option<GroupName>,
}

impl FromStr for Credential {
    type Err = Error;
    fn from_str(cred: &str) -> Result<Self> {
        let group = cred.rsplit_once('@').map(|(_, group)| group.parse());
        Ok(Self {
            group: group.transpose()?,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BunkerRef {
    pub id: KeyId,
    #[serde(default)]
    pub addr: Vec<SocketAddr>,
}

/// Where `apply` learns the id of an identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdSource {
    Known(EndpointId),
    /// A secret holds the id. This is for keys that a generator creates.
    Secret(SecretPath),
    /// The key does not exist yet. Such an identity is skipped.
    Unknown,
}

#[derive(Debug, Deserialize)]
#[serde(from = "RawIdentity")]
pub struct Identity {
    pub id: IdSource,
    pub service_admin: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawIdentity {
    id: Option<KeyId>,
    #[serde(default)]
    id_secret: Option<SecretPath>,
    #[serde(default)]
    service_admin: bool,
}

impl From<RawIdentity> for Identity {
    fn from(raw: RawIdentity) -> Self {
        let id = match (raw.id, raw.id_secret) {
            (Some(id), _) => IdSource::Known(id.0),
            (None, Some(path)) => IdSource::Secret(path),
            (None, None) => IdSource::Unknown,
        };
        Self {
            id,
            service_admin: raw.service_admin,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    #[serde(default)]
    consumers: BTreeMap<Consumer, Vec<Credential>>,
    /// Units that read the group of another unit instead of their own.
    #[serde(default)]
    units: BTreeMap<Consumer, Unit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unit {
    group: GroupName,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    #[serde(default)]
    pub grants: BTreeMap<String, Perms>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    pub name: FileName,
    #[serde(default)]
    pub description: String,
}

/// The output name that is taken by the record of a generator.
const RECORD: &str = "generated-from";

#[derive(Debug, Clone)]
pub struct Generator {
    /// Where the first output is stored.
    pub path: SecretPath,
    /// Files the script writes to `$out`. There is at least one.
    pub outputs: Vec<FileName>,
    /// Outputs that are stored a second time at another path.
    pub publish: BTreeMap<FileName, SecretPath>,
    /// Secrets the script reads from `$in/<name>`.
    pub inputs: BTreeMap<FileName, SecretPath>,
    /// Values a person types in. The script reads them from
    /// `$prompts/<name>`.
    pub prompts: Vec<Prompt>,
    pub rotate: Option<Age>,
    /// Describes what the script puts into the value besides its
    /// inputs. The secret is generated again when this changes.
    pub validation: Option<Value>,
    /// Absolute path of the executable. A file can leave it out, for
    /// example because looking the scripts up is slow. Such a file tells
    /// what a run would generate, but cannot generate it.
    pub script: Option<PathBuf>,
}

pub struct Target<'a> {
    pub output: &'a FileName,
    pub path: SecretPath,
}

impl Generator {
    /// The first output is stored at `path`, every other one at
    /// `path.<output>`, and published outputs at their own path as well.
    pub fn targets(&self) -> Vec<Target<'_>> {
        let own = self.outputs.iter().enumerate().map(|(i, output)| {
            let mut path = self.path.clone();
            if i > 0 {
                path.name = format!("{}.{output}", path.name);
            }
            Target { output, path }
        });
        let published = self.publish.iter().map(|(output, path)| Target {
            output,
            path: path.clone(),
        });
        own.chain(published).collect()
    }

    /// Where `apply` notes what the secret was generated from. Only a
    /// generator that can become outdated has such a record.
    pub fn record(&self) -> Option<SecretPath> {
        let tracked = self.validation.is_some() || !self.inputs.is_empty();
        tracked.then(|| SecretPath {
            group: self.path.group.clone(),
            name: format!("{}.{RECORD}", self.path.name),
        })
    }

    /// Every path that the generator stores a value at.
    pub fn writes(&self) -> impl Iterator<Item = SecretPath> {
        self.targets().into_iter().map(|target| target.path)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    group: GroupName,
    name: String,
    outputs: Option<Vec<FileName>>,
    #[serde(default)]
    publish: BTreeMap<FileName, SecretPath>,
    #[serde(default)]
    inputs: BTreeMap<FileName, SecretPath>,
    #[serde(default)]
    prompts: Vec<Prompt>,
    rotate: Option<Age>,
    validation: Option<Value>,
    script: Option<PathBuf>,
}

enum Entry {
    Generated(Generator),
    /// A secret that gets into the bunker by other means. It is not
    /// generated, and `--prune` does not delete it.
    External(SecretPath),
}

impl TryFrom<RawEntry> for Entry {
    type Error = Error;
    fn try_from(raw: RawEntry) -> Result<Self> {
        let path = SecretPath::new(raw.group, raw.name)?;
        let only_names_a_secret = raw.script.is_none()
            && raw.outputs.is_none()
            && raw.publish.is_empty()
            && raw.inputs.is_empty()
            && raw.prompts.is_empty()
            && raw.rotate.is_none()
            && raw.validation.is_none();
        if only_names_a_secret {
            return Ok(Self::External(path));
        }
        let outputs = match raw.outputs {
            Some(outputs) => outputs,
            None => vec!["value".parse()?],
        };
        ensure!(!outputs.is_empty(), "{path} has no outputs");
        ensure!(
            outputs.iter().all(|output| output.as_str() != RECORD),
            "{path} has an output named '{RECORD}', which apply uses itself"
        );
        for output in raw.publish.keys() {
            ensure!(
                outputs.contains(output),
                "{path} publishes '{output}', which is not one of its outputs"
            );
        }
        Ok(Self::Generated(Generator {
            path,
            outputs,
            publish: raw.publish,
            inputs: raw.inputs,
            prompts: raw.prompts,
            rotate: raw.rotate,
            validation: raw.validation,
            script: raw.script,
        }))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    bunker: BunkerRef,
    #[serde(default)]
    identities: BTreeMap<String, Identity>,
    #[serde(default)]
    hosts: BTreeMap<String, RawHost>,
    #[serde(default)]
    groups: BTreeMap<GroupName, Group>,
    #[serde(default)]
    secrets: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "RawFile")]
pub struct SecretsFile {
    pub bunker: BunkerRef,
    pub identities: BTreeMap<String, Identity>,
    /// The groups that each host reads. These are the places where
    /// bunker-creds looks: the group of each unit, `host-<name>`, and the
    /// groups that credentials name.
    pub hosts: BTreeMap<String, BTreeSet<GroupName>>,
    pub groups: BTreeMap<GroupName, Group>,
    /// Ordered so that each generator comes after the ones whose
    /// outputs it reads.
    pub generators: Vec<Generator>,
    pub external: BTreeSet<SecretPath>,
}

/// Permission bits per identity, per group.
pub type Grants = BTreeMap<GroupName, BTreeMap<String, u8>>;

impl TryFrom<RawFile> for SecretsFile {
    type Error = Error;
    fn try_from(raw: RawFile) -> Result<Self> {
        for (group, spec) in &raw.groups {
            for identity in spec.grants.keys() {
                ensure!(
                    raw.identities.contains_key(identity),
                    "group '{group}' has a grant for '{identity}', which is not under identities"
                );
            }
        }
        let mut hosts = BTreeMap::new();
        for (host, spec) in raw.hosts {
            ensure!(
                raw.identities.contains_key(&host),
                "host '{host}' has no identity of the same name"
            );
            let mut groups = BTreeSet::new();
            if !spec.consumers.is_empty() {
                groups.insert(format!("host-{host}").parse()?);
            }
            for (consumer, creds) in spec.consumers {
                if !spec.units.contains_key(&consumer) {
                    groups.insert(consumer.group);
                }
                groups.extend(creds.into_iter().filter_map(|cred| cred.group));
            }
            groups.extend(spec.units.into_values().map(|unit| unit.group));
            hosts.insert(host, groups);
        }

        let mut generators = Vec::new();
        let mut external = BTreeSet::new();
        let mut writers = BTreeMap::new();
        for entry in raw.secrets {
            let (owner, written) = match entry.try_into()? {
                Entry::External(path) => {
                    external.insert(path.clone());
                    (path.clone(), vec![path])
                }
                Entry::Generated(generator) => {
                    let written = generator.writes().chain(generator.record()).collect();
                    let owner = generator.path.clone();
                    generators.push(generator);
                    (owner, written)
                }
            };
            for path in written {
                if let Some(other) = writers.insert(path.clone(), owner.clone()) {
                    bail!("{other} and {owner} both account for {path}");
                }
            }
        }
        Ok(Self {
            bunker: raw.bunker,
            identities: raw.identities,
            hosts,
            groups: raw.groups,
            generators: inputs_first(generators)?,
            external,
        })
    }
}

/// Orders generators so that each one comes after the generators whose
/// outputs it reads.
fn inputs_first(mut rest: Vec<Generator>) -> Result<Vec<Generator>> {
    let mut sorted = Vec::new();
    while !rest.is_empty() {
        let unfinished: BTreeSet<_> = rest.iter().flat_map(Generator::writes).collect();
        let waits = |g: &Generator| g.inputs.values().any(|path| unfinished.contains(path));
        let (blocked, ready): (Vec<_>, Vec<_>) = rest.into_iter().partition(waits);
        if ready.is_empty() {
            let cycle: Vec<_> = blocked.iter().map(|g| g.path.to_string()).collect();
            bail!("inputs form a cycle: {}", cycle.join(", "));
        }
        sorted.extend(ready);
        rest = blocked;
    }
    Ok(sorted)
}

impl SecretsFile {
    pub fn load(file: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
        let base = file.parent().unwrap_or(Path::new("."));
        Self::parse(&text, base).with_context(|| format!("parsing {}", file.display()))
    }

    /// `base` is the directory that relative script paths refer to.
    pub fn parse(json: &str, base: &Path) -> Result<Self> {
        let mut file: Self = serde_json::from_str(json)?;
        for generator in &mut file.generators {
            // Scripts run in their own work directory, where a relative
            // path would not be found.
            if let Some(script) = &mut generator.script {
                *script = absolute(base.join(&*script))?;
            }
        }
        Ok(file)
    }

    pub fn generator(&self, path: &SecretPath) -> Result<&Generator> {
        ensure!(!self.external.contains(path), "{path} has no script");
        let generator = self.generators.iter().find(|g| g.path == *path);
        generator.with_context(|| format!("the file has no secret {path}"))
    }

    /// Every secret that the file accounts for: what scripts write, what
    /// they read, and what is declared without a script.
    pub fn accounted(&self) -> BTreeSet<SecretPath> {
        let written = self.generators.iter().flat_map(Generator::writes);
        let records = self.generators.iter().filter_map(Generator::record);
        let written = written.chain(records);
        let read = self.generators.iter().flat_map(|g| g.inputs.values());
        written.chain(read.chain(&self.external).cloned()).collect()
    }

    /// The grants for every group that the file mentions. For these
    /// groups the file is the complete list. `ids` names the identities
    /// whose id is known. The others get no grants.
    pub fn grants(&self, ids: &BTreeMap<&str, EndpointId>) -> Grants {
        let mut out = Grants::new();
        for (group, spec) in &self.groups {
            let acl = out.entry(group.clone()).or_default();
            for (identity, perms) in &spec.grants {
                if ids.contains_key(identity.as_str()) && perms.0 != 0 {
                    acl.insert(identity.clone(), perms.0);
                }
            }
        }
        for (host, groups) in &self.hosts {
            for group in groups {
                let acl = out.entry(group.clone()).or_default();
                if ids.contains_key(host.as_str()) {
                    *acl.entry(host.clone()).or_default() |= PERM_READ;
                }
            }
        }
        // The groups that secrets are stored in have to exist.
        let stored = self.generators.iter().flat_map(Generator::writes);
        for path in stored.chain(self.external.iter().cloned()) {
            out.entry(path.group).or_default();
        }
        out
    }

    /// The groups whose grants and secrets the file describes completely.
    pub fn mentioned_groups(&self) -> BTreeSet<GroupName> {
        self.grants(&BTreeMap::new()).into_keys().collect()
    }
}

#[cfg(test)]
mod tests {
    use iroh::SecretKey;
    use serde_json::{Value, json};

    use super::*;

    fn id() -> String {
        SecretKey::generate().public().to_string()
    }

    fn parse(mut value: Value) -> Result<SecretsFile> {
        value["bunker"] = json!({ "id": id() });
        SecretsFile::parse(&value.to_string(), Path::new("/base"))
    }

    fn entry(change: Value) -> Result<SecretsFile> {
        let mut entry = json!({ "group": "app", "name": "x", "script": "x.sh" });
        for (key, value) in change.as_object().unwrap() {
            entry[key] = value.clone();
        }
        parse(json!({ "secrets": [entry] }))
    }

    #[test]
    fn parses_ages() {
        let age = |text: &str| text.parse::<Age>().map(|age| age.0.as_secs());
        assert_eq!(age("90d").unwrap(), 90 * 86_400);
        assert_eq!(age("5y").unwrap(), 5 * 365 * 86_400);
        assert_eq!(age("0s").unwrap(), 0);
        for bad in ["", "d", "90", "90 d", "-1d", "1.5h", "1mo"] {
            assert!(age(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ids_are_read_in_either_case() {
        assert!(id().to_uppercase().parse::<KeyId>().is_ok());
        let err = "zz".parse::<KeyId>().unwrap_err().to_string();
        assert!(err.contains("'zz' is not the id of a key"), "{err}");
    }

    #[test]
    fn rejects_entries_that_cannot_work() {
        for change in [
            // File names are used below the work directory.
            json!({ "outputs": ["/etc/hostname"] }),
            json!({ "outputs": ["value", ".."] }),
            json!({ "outputs": [] }),
            json!({ "outputs": ["value", "generated-from"] }),
            json!({ "inputs": { "../escaped": "app/y" } }),
            json!({ "inputs": { "y": "no-slash" } }),
            json!({ "prompts": [{ "name": "a/b" }] }),
            json!({ "publish": { "other": "app/z" } }),
            json!({ "rotate": "3 months" }),
            json!({ "name": "" }),
            json!({ "name": "a/" }),
            json!({ "group": "a/b" }),
            json!({ "scirpt": "typo" }),
        ] {
            assert!(entry(change.clone()).is_err(), "{change}");
        }
        assert!(entry(json!({})).is_ok());
    }

    #[test]
    fn an_entry_without_a_script_only_names_a_secret() {
        let external = |change: Value| {
            let mut entry = json!({ "group": "app", "name": "x" });
            for (key, value) in change.as_object().unwrap() {
                entry[key] = value.clone();
            }
            parse(json!({ "secrets": [entry] }))
        };
        let file = external(json!({})).unwrap();
        assert_eq!(file.external.len(), 1);
        assert!(file.generators.is_empty());
        let regenerate = |path: &str| file.generator(&path.parse().unwrap()).unwrap_err();
        assert_eq!(regenerate("app/x").to_string(), "app/x has no script");
        assert_eq!(
            regenerate("app/y").to_string(),
            "the file has no secret app/y"
        );
        // With anything else, the entry is a secret that a script makes.
        // The file just does not say which one.
        for change in [
            json!({ "rotate": "1d" }),
            json!({ "outputs": ["value"] }),
            json!({ "inputs": { "k": "g/y" } }),
            json!({ "prompts": [{ "name": "k" }] }),
        ] {
            let file = external(change.clone()).unwrap();
            assert!(file.external.is_empty(), "{change}");
            assert_eq!(file.generators[0].script, None, "{change}");
        }
    }

    #[test]
    fn generators_come_after_the_ones_they_read() {
        let file = parse(json!({ "secrets": [
            { "group": "g", "name": "cert", "script": "s",
              "inputs": { "ca": "g/ca", "key": "g/ca.public" } },
            { "group": "g", "name": "bundle", "script": "s",
              "inputs": { "cert": "g/cert", "external": "other/x" } },
            { "group": "g", "name": "ca", "outputs": ["value", "public"], "script": "s" },
        ] }))
        .unwrap();
        let order: Vec<_> = file.generators.iter().map(|g| g.path.to_string()).collect();
        assert_eq!(order, ["g/ca", "g/cert", "g/bundle"]);
        assert_eq!(
            file.generators[0].script.as_deref(),
            Some(Path::new("/base/s"))
        );
    }

    #[test]
    fn rejects_cycles_and_secrets_with_two_writers() {
        let secret = |name: &str, change: Value| {
            let mut entry = json!({ "group": "g", "name": name, "script": "s" });
            for (key, value) in change.as_object().unwrap() {
                entry[key] = value.clone();
            }
            entry
        };
        let error = |secrets: Value| {
            let result = parse(json!({ "secrets": secrets }));
            format!("{:#}", result.unwrap_err())
        };
        let cycle = error(json!([
            secret("a", json!({ "inputs": { "b": "g/b" } })),
            secret("b", json!({ "inputs": { "a": "g/a" } })),
        ]));
        assert!(cycle.contains("cycle"), "{cycle}");
        let own_input = error(json!([secret("a", json!({ "inputs": { "a": "g/a" } }))]));
        assert!(own_input.contains("cycle"), "{own_input}");

        let published = json!({ "publish": { "value": "g/b" } });
        let clash = error(json!([secret("a", published), secret("b", json!({}))]));
        assert!(clash.contains("both account for g/b"), "{clash}");
        let twice = error(json!([secret("a", json!({})), { "group": "g", "name": "a" }]));
        assert!(twice.contains("both account for g/a"), "{twice}");
    }

    #[test]
    fn rejects_references_to_things_the_file_does_not_declare() {
        let id = id();
        for bad in [
            json!({ "groups": { "g": { "grants": { "ghost": "r" } } } }),
            json!({ "hosts": { "web1": { "consumers": { "a": ["b"] } } } }),
            json!({ "identities": { "a": { "id": id } },
                    "groups": { "g": { "grants": { "a": "x" } } } }),
            json!({ "groups": { "a/b": {} } }),
            // bunker-creds would look in the group `a`, not `a.service`.
            json!({ "identities": { "web1": { "id": id } },
                    "hosts": { "web1": { "consumers": { "a.service": ["b"] } } } }),
        ] {
            assert!(parse(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn template_instances_share_the_group_of_the_template() {
        let file = parse(json!({
            "identities": { "web1": { "id": null } },
            "hosts": { "web1": { "consumers": { "myapp@a": ["pw"], "myapp@b": ["pw"] } } },
        }))
        .unwrap();
        let groups: Vec<_> = file.hosts["web1"].iter().map(GroupName::as_str).collect();
        assert_eq!(groups, ["host-web1", "myapp"]);
    }

    #[test]
    fn a_unit_that_reads_another_group_grants_that_group() {
        let file = parse(json!({
            "identities": { "web1": { "id": null } },
            "hosts": { "web1": {
                "consumers": { "myapp": ["pw"], "myapp-setup": ["pw"] },
                "units": { "myapp-setup": { "group": "myapp" }, "other": { "group": "db" } },
            } },
        }))
        .unwrap();
        let groups: Vec<_> = file.hosts["web1"].iter().map(GroupName::as_str).collect();
        assert_eq!(groups, ["db", "host-web1", "myapp"]);
    }

    #[test]
    fn a_credential_that_names_a_group_grants_that_group() {
        let file = parse(json!({
            "identities": { "web1": { "id": null } },
            "hosts": { "web1": { "consumers": { "sidecar": ["pw@myapp", "own"] } } },
        }))
        .unwrap();
        let groups: Vec<_> = file.hosts["web1"].iter().map(GroupName::as_str).collect();
        assert_eq!(groups, ["host-web1", "myapp", "sidecar"]);
    }
}
