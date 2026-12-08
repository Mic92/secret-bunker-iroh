//! The secret values: which ones the bunker has, running the scripts
//! that create them, and storing what the scripts write.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use rpassword::prompt_password;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::task::block_in_place;
use zeroize::{Zeroize as _, Zeroizing};

use super::{Options, ask, ask_all, unexpected};
use crate::client::Client;
use crate::proto::{Request, Response, SecretMeta};
use crate::secrets_file::{FileName, Generator, GroupName, SecretPath, SecretsFile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    Requested,
    Missing,
    Due,
    InputChanged,
    ValidationChanged,
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Requested => "requested",
            Self::Missing => "missing",
            Self::Due => "due for rotation",
            Self::InputChanged => "an input changed",
            Self::ValidationChanged => "its validation changed",
        })
    }
}

type Secrets = BTreeMap<String, SecretMeta>;

/// What the bunker has, per group. Groups are listed on first use.
pub struct Listing<'a> {
    client: &'a Client,
    /// `None` for a group that does not exist or that this key cannot
    /// read. The bunker gives the same answer in both cases.
    groups: BTreeMap<GroupName, Option<Secrets>>,
}

impl<'a> Listing<'a> {
    pub fn new(client: &'a Client) -> Self {
        Self {
            client,
            groups: BTreeMap::new(),
        }
    }

    /// Lists the groups that are not listed yet.
    async fn list(&mut self, groups: impl IntoIterator<Item = GroupName>) -> Result<()> {
        let mut groups = groups.into_iter().collect::<BTreeSet<_>>();
        groups.retain(|group| !self.groups.contains_key(group));
        let requests = groups.iter().map(|group| Request::ListMeta {
            group: group.to_string(),
        });
        let requests = requests.collect::<Vec<_>>();
        let responses = ask_all(self.client, &requests).await?;
        for ((group, request), response) in groups.into_iter().zip(&requests).zip(responses) {
            let secrets = match response {
                Response::Meta(secrets) => {
                    Some(secrets.into_iter().map(|s| (s.name.clone(), s)).collect())
                }
                Response::Denied => None,
                _ => return Err(unexpected(request)),
            };
            self.groups.insert(group, secrets);
        }
        Ok(())
    }

    pub async fn group(&mut self, group: &GroupName) -> Result<Option<&Secrets>> {
        if !self.groups.contains_key(group) {
            self.list([group.clone()]).await?;
        }
        Ok(self.groups.get(group).and_then(Option::as_ref))
    }

    async fn readable(&mut self, group: &GroupName) -> Result<&Secrets> {
        self.group(group).await?.with_context(|| {
            format!(
                "cannot list group '{group}': it does not exist or this key cannot read it \
                 (or the bunker is too old to generate secrets)"
            )
        })
    }

    fn record(&mut self, path: SecretPath, version: u64) {
        let meta = SecretMeta {
            name: path.name.clone(),
            version,
            updated_at: now(),
        };
        if let Some(Some(secrets)) = self.groups.get_mut(&path.group) {
            secrets.insert(path.name, meta);
        }
    }
}

fn now() -> i64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH);
    elapsed.map_or(0, |d| d.as_secs() as i64)
}

/// What a secret was generated from. It is stored next to the secret,
/// so that a later run sees when the secret is outdated.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct GeneratedFrom {
    validation: Option<Value>,
    /// The version of each input. An input that does not exist is left out.
    inputs: BTreeMap<String, u64>,
}

impl GeneratedFrom {
    async fn now(listing: &mut Listing<'_>, generator: &Generator) -> Result<Self> {
        let mut inputs = BTreeMap::new();
        for (name, path) in &generator.inputs {
            let secrets = listing.group(&path.group).await?;
            if let Some(meta) = secrets.and_then(|secrets| secrets.get(&path.name)) {
                inputs.insert(name.to_string(), meta.version);
            }
        }
        Ok(Self {
            validation: generator.validation.clone(),
            inputs,
        })
    }
}

enum State {
    Current,
    /// The secret exists but has no record of what it was generated
    /// from, because it was stored by hand. It is kept, and the record
    /// is written so that later changes are noticed.
    Unrecorded,
    Outdated(Why),
}

async fn state(
    listing: &mut Listing<'_>,
    generator: &Generator,
    options: &Options,
    records: &mut Values,
) -> Result<State> {
    if options.regenerate.contains(&generator.path) {
        return Ok(State::Outdated(Why::Requested));
    }
    let mut written = None;
    for target in generator.targets() {
        // A group that cannot be listed is reported when the script is
        // about to run. In a dry run it may not have been created yet.
        let secrets = listing.group(&target.path.group).await?;
        let Some(meta) = secrets.and_then(|secrets| secrets.get(&target.path.name)) else {
            return Ok(State::Outdated(Why::Missing));
        };
        if target.path == generator.path {
            written = Some(meta.updated_at);
        }
    }
    if options.rotate_due
        && let (Some(age), Some(written)) = (generator.rotate, written)
        && written.saturating_add_unsigned(age.0.as_secs()) <= now()
    {
        return Ok(State::Outdated(Why::Due));
    }
    let Some(record) = generator.record() else {
        return Ok(State::Current);
    };
    let Some(recorded) = records.remove(&record).flatten() else {
        return Ok(State::Unrecorded);
    };
    let recorded: GeneratedFrom =
        serde_json::from_slice(&recorded).with_context(|| format!("reading {record}"))?;
    let now = GeneratedFrom::now(listing, generator).await?;
    Ok(if recorded.validation != now.validation {
        State::Outdated(Why::ValidationChanged)
    } else if recorded != now {
        State::Outdated(Why::InputChanged)
    } else {
        State::Current
    })
}

/// The generators that have to run, in the order of the file.
pub struct Due<'f> {
    pub run: Vec<(&'f Generator, Why)>,
    pub unrecorded: Vec<&'f Generator>,
}

/// A generator also runs when one that it reads from does.
pub async fn due<'f>(
    listing: &mut Listing<'_>,
    file: &'f SecretsFile,
    options: &Options,
) -> Result<Due<'f>> {
    let mut changing = BTreeSet::new();
    let mut run = Vec::new();
    let mut unrecorded = Vec::new();
    let groups = file.accounted().into_iter().map(|path| path.group);
    let records = file.generators.iter().filter_map(Generator::record);
    let records = records.collect::<Vec<_>>();
    let (mut records, ()) =
        tokio::try_join!(get_all(listing.client, &records), listing.list(groups))?;
    for generator in &file.generators {
        let reads_a_change = generator
            .inputs
            .values()
            .any(|path| changing.contains(path));
        // The generator's own reason says more than "an input changed".
        let why = match state(listing, generator, options, &mut records).await? {
            State::Outdated(why) => why,
            _ if reads_a_change => Why::InputChanged,
            State::Current => continue,
            State::Unrecorded => {
                unrecorded.push(generator);
                continue;
            }
        };
        changing.extend(generator.writes());
        run.push((generator, why));
    }
    Ok(Due { run, unrecorded })
}

fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).create(path)?;
    Ok(())
}

fn write_private(path: &Path, value: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(value)?;
    Ok(())
}

/// Builds the command that runs `script` in a bubblewrap sandbox. The
/// script sees the system's program directories and its own directory
/// read-only, the work directory read-write, and has no network.
fn sandboxed(script: &Path, work: &Path) -> Result<Command> {
    // Some tools, ssh-keygen among them, refuse to run for a user that
    // is not in /etc/passwd.
    let owner = fs::metadata(work)?;
    let passwd = work.join("passwd");
    let entry = format!(
        "apply:x:{}:{}::{}:/bin/sh\n",
        owner.uid(),
        owner.gid(),
        work.display()
    );
    fs::write(&passwd, entry)?;
    let mut cmd = Command::new("bwrap");
    cmd.args(["--unshare-all", "--die-with-parent", "--tmpfs", "/"]);
    cmd.args(["--dev", "/dev", "--proc", "/proc"]);
    let system = ["/nix/store", "/usr", "/bin", "/sbin", "/lib", "/lib64"];
    let script_dir = script.parent().unwrap_or(Path::new("/"));
    for dir in system.map(Path::new).into_iter().chain([script_dir]) {
        cmd.arg("--ro-bind-try").arg(dir).arg(dir);
    }
    cmd.arg("--ro-bind").arg(passwd).arg("/etc/passwd");
    cmd.arg("--bind").arg(work).arg(work);
    cmd.arg("--").arg(script);
    Ok(cmd)
}

/// Returns `None` if the secret does not exist or this key cannot read
/// it. The bunker gives the same answer in both cases.
pub async fn get(client: &Client, path: &SecretPath) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let request = Request::Get {
        group: path.group.to_string(),
        name: path.name.clone(),
    };
    match ask(client, &request).await? {
        Response::Secret { value, .. } => Ok(Some(Zeroizing::new(value))),
        Response::Denied => Ok(None),
        _ => Err(unexpected(&request)),
    }
}

/// The values of secrets. `None` as in [`get`].
pub type Values = BTreeMap<SecretPath, Option<Zeroizing<Vec<u8>>>>;

pub async fn get_all<'p>(
    client: &Client,
    paths: impl IntoIterator<Item = &'p SecretPath>,
) -> Result<Values> {
    let paths = paths.into_iter().collect::<Vec<_>>();
    let requests = paths.iter().map(|path| Request::Get {
        group: path.group.to_string(),
        name: path.name.clone(),
    });
    let requests = requests.collect::<Vec<_>>();
    let responses = ask_all(client, &requests).await?;
    let mut values = Values::new();
    for ((path, request), response) in paths.into_iter().zip(&requests).zip(responses) {
        let value = match response {
            Response::Secret { value, .. } => Some(Zeroizing::new(value)),
            Response::Denied => None,
            _ => return Err(unexpected(request)),
        };
        values.insert(path.clone(), value);
    }
    Ok(values)
}

type Outputs<'g> = BTreeMap<&'g FileName, Zeroizing<Vec<u8>>>;

async fn execute<'g>(
    client: &Client,
    generator: &'g Generator,
    options: &Options,
) -> Result<Outputs<'g>> {
    ensure!(
        generator.prompts.is_empty() || !options.no_prompt,
        "needs a value typed in by a person, which --no-prompt forbids"
    );
    // Prefer the per-user tmpfs so that secrets do not reach a disk.
    let tmp_root = env::var_os("XDG_RUNTIME_DIR").map_or_else(env::temp_dir, PathBuf::from);
    let work = tempfile::Builder::new()
        .prefix("bunker-apply.")
        .tempdir_in(tmp_root)?;
    let dirs = ["in", "out", "prompts"].map(|dir| work.path().join(dir));
    for dir in &dirs {
        private_dir(dir)?;
    }
    let [dir_in, dir_out, dir_prompts] = &dirs;

    for (name, path) in &generator.inputs {
        let value = get(client, path).await?.with_context(|| {
            format!(
                "cannot read input '{name}' from {path}: it does not exist or this key \
                 cannot read it"
            )
        })?;
        write_private(&dir_in.join(name.as_str()), &value)?;
    }
    for prompt in &generator.prompts {
        let text = match prompt.description.as_str() {
            "" => prompt.name.as_str(),
            description => description,
        };
        let question = format!("{text} ({}): ", generator.path);
        let value = block_in_place(|| prompt_password(question))
            .context("cannot ask for a value without a terminal")?;
        let value = Zeroizing::new(value);
        write_private(&dir_prompts.join(prompt.name.as_str()), value.as_bytes())?;
    }

    let script = generator
        .script
        .as_ref()
        .context("the secrets file does not name its script, so it only serves a dry run")?;
    let (mut command, program) = if options.no_sandbox {
        (Command::new(script), script.display().to_string())
    } else {
        let hint = "bwrap (install bubblewrap or pass --no-sandbox)";
        (sandboxed(script, work.path())?, hint.to_owned())
    };
    // The environment of the person who runs `apply` is not passed
    // on. It may hold tokens, and the result should not depend on it.
    command
        .current_dir(work.path())
        .env_clear()
        .envs(env::var_os("PATH").map(|path| ("PATH", path)))
        .env("HOME", work.path())
        .env("in", dir_in)
        .env("out", dir_out)
        .env("prompts", dir_prompts)
        // stdout belongs to the report of `apply`.
        .stdout(io::stderr());
    // The script can run for a long time. `block_in_place` lets the other
    // runtime threads keep the bunker connection alive meanwhile.
    let status =
        block_in_place(|| command.status()).with_context(|| format!("running {program}"))?;
    ensure!(status.success(), "{} failed: {status}", script.display());

    let mut values = Outputs::new();
    for output in &generator.outputs {
        let value = fs::read(dir_out.join(output.as_str()))
            .with_context(|| format!("the script did not write the output '{output}'"))?;
        let value = Zeroizing::new(value);
        // An empty credential means "no value" to bunker-creds and its
        // units, so an empty output is a broken generator.
        ensure!(!value.is_empty(), "the script wrote an empty '{output}'");
        values.insert(output, value);
    }
    Ok(values)
}

/// Stores a value. The write names the version it replaces, so a
/// concurrent change by someone else makes it fail instead of being lost.
async fn put(listing: &mut Listing<'_>, path: SecretPath, value: &[u8]) -> Result<()> {
    let secrets = listing.readable(&path.group).await?;
    let expected_version = secrets.get(&path.name).map_or(0, |meta| meta.version);
    let mut request = Request::Put {
        group: path.group.to_string(),
        name: path.name.clone(),
        value: value.to_vec(),
        expected_version,
    };
    let response = ask(listing.client, &request).await;
    if let Request::Put { value, .. } = &mut request {
        value.zeroize();
    }
    match response? {
        Response::Version { version } => listing.record(path, version),
        Response::VersionConflict { current } => bail!(
            "{path} was changed by someone else (expected version {expected_version}, \
             found {current})"
        ),
        Response::Denied => bail!("no write permission on group '{}'", path.group),
        _ => return Err(unexpected(&request)),
    }
    Ok(())
}

/// Notes what the secret of `generator` was generated from, if a later
/// run needs to know.
pub async fn record(listing: &mut Listing<'_>, generator: &Generator) -> Result<()> {
    let Some(path) = generator.record() else {
        return Ok(());
    };
    let from = GeneratedFrom::now(listing, generator).await?;
    put(listing, path, &serde_json::to_vec(&from)?).await
}

pub async fn generate(
    listing: &mut Listing<'_>,
    generator: &Generator,
    options: &Options,
) -> Result<()> {
    // Find out that a group cannot be used before the script runs and
    // before some of the outputs are stored.
    for target in generator.targets() {
        listing.readable(&target.path.group).await?;
    }
    let values = execute(listing.client, generator, options).await?;
    for target in generator.targets() {
        put(listing, target.path, &values[target.output]).await?;
    }
    record(listing, generator).await
}

/// Returns the secrets without a script that nobody has stored yet.
pub async fn missing(listing: &mut Listing<'_>, file: &SecretsFile) -> Result<Vec<SecretPath>> {
    let mut out = Vec::new();
    for path in &file.external {
        let secrets = listing.group(&path.group).await?;
        if !secrets.is_some_and(|secrets| secrets.contains_key(&path.name)) {
            out.push(path.clone());
        }
    }
    Ok(out)
}

/// Returns the secrets that the file does not account for, in the
/// groups that it mentions, with their versions. A group that cannot be listed is skipped in a
/// dry run, because it may not have been created yet.
pub async fn unaccounted(
    listing: &mut Listing<'_>,
    file: &SecretsFile,
    options: &Options,
) -> Result<Vec<(SecretPath, u64)>> {
    let accounted = file.accounted();
    let mut out = Vec::new();
    listing.list(file.mentioned_groups()).await?;
    for group in &file.mentioned_groups() {
        let secrets = if options.dry_run {
            let Some(secrets) = listing.group(group).await? else {
                continue;
            };
            secrets
        } else {
            listing.readable(group).await?
        };
        for (name, meta) in secrets {
            let path = SecretPath::new(group.clone(), name.clone())?;
            if !accounted.contains(&path) {
                out.push((path, meta.version));
            }
        }
    }
    Ok(out)
}

pub async fn delete(client: &Client, path: &SecretPath, version: u64) -> Result<()> {
    let request = Request::Delete {
        group: path.group.to_string(),
        name: path.name.clone(),
        expected_version: version,
    };
    match ask(client, &request).await? {
        Response::Ok => Ok(()),
        Response::Denied => bail!("no write permission on group '{}'", path.group),
        Response::VersionConflict { .. } => bail!("{path} was changed by someone else"),
        _ => Err(unexpected(&request)),
    }
}
