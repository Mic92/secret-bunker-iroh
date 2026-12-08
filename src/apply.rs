//! `apply`: brings a bunker in line with a secrets file. It sets up
//! identities, groups and grants, and then generates the secret values
//! that are missing or due.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str;

use anyhow::{Context as _, Error, Result, anyhow, bail, ensure};
use iroh::EndpointId;
use serde::Serialize;

use crate::client::Client;
use crate::proto::{Request, Response, perms_str};
use crate::secrets_file::{GroupName, IdSource, KeyId, SecretPath, SecretsFile};
use crate::store::{PERM_ADMIN, PERM_READ, PERM_WRITE};
use secrets::Listing;
pub use secrets::Why;

mod secrets;

#[derive(Debug, Default)]
pub struct Options {
    pub dry_run: bool,
    /// Covers identities and secrets.
    pub prune: bool,
    pub rotate_due: bool,
    pub regenerate: Vec<SecretPath>,
    pub no_prompt: bool,
    pub no_sandbox: bool,
    /// The caller prints a report on stdout, so the lines for people go
    /// to stderr.
    pub json: bool,
}

impl Options {
    pub fn say(&self, line: impl fmt::Display) {
        if self.json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    }
}

async fn ask(client: &Client, request: &Request) -> Result<Response> {
    match client.request(request).await? {
        Response::Failed { reason } => bail!("{}: {reason}", request.op()),
        response => Ok(response),
    }
}

/// Asks many things in one round trip, so that the time does not grow
/// with the number of secrets and groups.
async fn ask_all(client: &Client, requests: &[Request]) -> Result<Vec<Response>> {
    let responses = client.batch(requests).await?;
    for (request, response) in requests.iter().zip(&responses) {
        if let Response::Failed { reason } = response {
            bail!("{}: {reason}", request.op());
        }
    }
    Ok(responses)
}

fn unexpected(request: &Request) -> Error {
    anyhow!("{}: unexpected reply from the bunker", request.op())
}

async fn ask_as_admin(client: &Client, request: &Request) -> Result<Response> {
    match ask(client, request).await? {
        Response::Denied => bail!("{}: denied (apply needs a service-admin key)", request.op()),
        response => Ok(response),
    }
}

/// One change to identities, groups or grants.
#[derive(Debug)]
pub struct Action {
    request: Request,
    /// Why the change is needed, if it is not obvious.
    note: String,
}

impl Action {
    fn new(request: Request, note: impl Into<String>) -> Self {
        Self {
            request,
            note: note.into(),
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.request {
            Request::AddIdentity {
                name,
                endpoint_id,
                service_admin,
            } => {
                let admin = if *service_admin {
                    " (service admin)"
                } else {
                    ""
                };
                write!(f, "+ identity {name} {endpoint_id}{admin}")?;
            }
            Request::RemoveIdentity { name } => write!(f, "- identity {name}")?,
            Request::SetServiceAdmin {
                name,
                service_admin,
            } => write!(f, "~ identity {name} service-admin={service_admin}")?,
            Request::CreateGroup { name } => write!(f, "+ group {name}")?,
            Request::Grant {
                group,
                identity,
                perms,
            } => write!(f, "~ grant {group} {identity} {}", perms_str(*perms))?,
            other => f.write_str(other.op())?,
        }
        if !self.note.is_empty() {
            write!(f, " ({})", self.note)?;
        }
        Ok(())
    }
}

/// An identity that cannot be registered yet, because the secret that
/// holds its id does not exist.
struct Awaited<'f> {
    identity: &'f str,
    id_secret: &'f SecretPath,
}

/// The ids of the identities in a secrets file, as far as they are known.
struct Ids<'f> {
    known: BTreeMap<&'f str, EndpointId>,
    awaited: Vec<Awaited<'f>>,
}

async fn resolve_ids<'f>(client: &Client, file: &'f SecretsFile) -> Result<Ids<'f>> {
    let mut known = BTreeMap::new();
    let mut awaited = Vec::new();
    let id_secrets = file
        .identities
        .values()
        .filter_map(|identity| match &identity.id {
            IdSource::Secret(id_secret) => Some(id_secret),
            _ => None,
        });
    let mut stored = secrets::get_all(client, id_secrets).await?;
    for (name, identity) in &file.identities {
        let id = match &identity.id {
            IdSource::Known(id) => *id,
            IdSource::Unknown => continue,
            IdSource::Secret(id_secret) => {
                let Some(value) = stored.remove(id_secret).flatten() else {
                    awaited.push(Awaited {
                        identity: name,
                        id_secret,
                    });
                    continue;
                };
                let id = str::from_utf8(&value).map_err(Error::from);
                let id = id.and_then(str::parse::<KeyId>);
                id.with_context(|| format!("reading the id of '{name}' from {id_secret}"))?
                    .0
            }
        };
        known.insert(name.as_str(), id);
    }
    let mut names = BTreeMap::new();
    for (name, id) in &known {
        if let Some(other) = names.insert(id, name) {
            bail!("identities '{other}' and '{name}' have the same id");
        }
    }
    Ok(Ids { known, awaited })
}

/// The identities that the bunker has.
struct Registered {
    /// The id of each identity, and whether it is a service admin.
    by_name: BTreeMap<String, (EndpointId, bool)>,
    /// The name of the key that runs `apply`.
    caller: String,
}

async fn registered(client: &Client, own: &EndpointId) -> Result<Registered> {
    let request = Request::ListIdentities;
    let Response::Identities(listed) = ask_as_admin(client, &request).await? else {
        return Err(unexpected(&request));
    };
    let mut by_name = BTreeMap::new();
    for identity in listed {
        let id = identity.endpoint_id.parse::<KeyId>()?.0;
        by_name.insert(identity.name, (id, identity.service_admin));
    }
    let caller = by_name.iter().find(|(_, (id, _))| id == own);
    let (caller, _) = caller.context("the bunker does not know this key")?;
    Ok(Registered {
        caller: caller.clone(),
        by_name,
    })
}

struct IdentityChanges {
    actions: Vec<Action>,
    removed: BTreeSet<String>,
}

/// With `options.prune`, identities that the file does not mention are
/// removed. The caller's own identity is never removed.
fn identity_changes(
    file: &SecretsFile,
    known: &BTreeMap<&str, EndpointId>,
    registered: &Registered,
    options: &Options,
) -> Result<IdentityChanges> {
    let Registered { by_name, caller } = registered;
    let remove = |name: &str, note: String| {
        let request = Request::RemoveIdentity { name: name.into() };
        Action::new(request, note)
    };
    // Removals come first, because the bunker does not accept an id or a
    // name twice. A removed identity loses its grants.
    let mut removals = Vec::new();
    let mut removed = BTreeSet::new();
    let mut additions = Vec::new();
    for (&name, &id) in known {
        let service_admin = file.identities[name].service_admin;
        let same_id = by_name.iter().find(|(_, (other, _))| *other == id);
        if let Some((other, _)) = same_id
            && other != name
            && !file.identities.contains_key(other)
        {
            ensure!(
                options.prune && other != caller,
                "identity '{name}' has the id that the bunker knows as '{other}'; \
                 remove '{other}' first, or use --prune to rename it"
            );
            removals.push(remove(other, format!("renamed to {name}")));
            removed.insert(other.clone());
        }
        let name = name.to_owned();
        let add = Request::AddIdentity {
            name: name.clone(),
            endpoint_id: id.to_string(),
            service_admin,
        };
        match by_name.get(&name) {
            None => additions.push(Action::new(add, "")),
            Some((existing, _)) if *existing != id => {
                ensure!(
                    name != *caller,
                    "refusing to replace the key of '{name}', which is the key in use"
                );
                removals.push(remove(&name, "key changed".into()));
                additions.push(Action::new(add, ""));
                removed.insert(name);
            }
            Some((_, is_admin)) if *is_admin != service_admin => {
                ensure!(
                    name != *caller || service_admin,
                    "refusing to take service admin away from '{name}', which is the key in use"
                );
                let change = Request::SetServiceAdmin {
                    name,
                    service_admin,
                };
                additions.push(Action::new(change, ""));
            }
            Some(_) => {}
        }
    }
    if options.prune {
        for name in by_name.keys() {
            if !file.identities.contains_key(name) && name != caller && removed.insert(name.clone())
            {
                removals.push(remove(name, "not in the file".into()));
            }
        }
    }
    removals.append(&mut additions);
    Ok(IdentityChanges {
        actions: removals,
        removed,
    })
}

type Acls = BTreeMap<GroupName, Vec<(String, u8)>>;

/// The grants that the bunker has on the groups of the file. A group
/// that does not exist yet is left out.
async fn existing_acls(client: &Client, file: &SecretsFile) -> Result<Acls> {
    let request = Request::ListGroups;
    let Response::Groups { groups, .. } = ask_as_admin(client, &request).await? else {
        return Err(unexpected(&request));
    };
    let existing: BTreeSet<_> = groups.into_iter().map(|group| group.name).collect();
    let mut groups = file.mentioned_groups();
    groups.retain(|group| existing.contains(group.as_str()));
    let requests = groups.iter().map(|group| Request::GroupAcl {
        group: group.to_string(),
    });
    let requests = requests.collect::<Vec<_>>();
    let responses = ask_all(client, &requests).await?;
    let mut acls = Acls::new();
    for ((group, request), response) in groups.into_iter().zip(&requests).zip(responses) {
        match response {
            Response::Acl(entries) => acls.insert(group, entries),
            Response::Denied => bail!("{}: denied (apply needs a service-admin key)", request.op()),
            _ => return Err(unexpected(request)),
        };
    }
    Ok(acls)
}

/// Groups that the file does not mention are left alone. The caller
/// keeps its own grant unless the file sets one.
fn group_changes(
    file: &SecretsFile,
    known: &BTreeMap<&str, EndpointId>,
    caller: &String,
    removed: &BTreeSet<String>,
    mut acls: Acls,
) -> Result<Vec<Action>> {
    let mut actions = Vec::new();
    for (group, wanted) in file.grants(known) {
        let mut acl = BTreeMap::new();
        if let Some(entries) = acls.remove(&group) {
            acl.extend(entries);
        } else {
            let create = Request::CreateGroup {
                name: group.to_string(),
            };
            actions.push(Action::new(create, ""));
            // The bunker gives the creator all permissions on a new group.
            acl.insert(caller.clone(), PERM_READ | PERM_WRITE | PERM_ADMIN);
        }
        // The id of some identities in the file is not known here. If
        // the bunker has such an identity anyway, its grants stay as
        // they are.
        let id_unknown = |identity: &str| {
            file.identities.contains_key(identity) && !known.contains_key(identity)
        };
        let mut has_admin = false;
        acl.retain(|identity, perms| {
            has_admin |= id_unknown(identity) && *perms & PERM_ADMIN != 0;
            !removed.contains(identity) && !id_unknown(identity)
        });

        let identities: BTreeSet<_> = acl.keys().chain(wanted.keys()).collect();
        let mut grants = Vec::new();
        for identity in identities {
            let had = acl.get(identity).copied().unwrap_or(0);
            let mut want = wanted.get(identity).copied().unwrap_or(0);
            // A group needs an admin, and often the caller is the only one.
            if identity == caller && want == 0 {
                want = had;
            }
            has_admin |= want & PERM_ADMIN != 0;
            if had != want {
                let grant = Request::Grant {
                    group: group.to_string(),
                    identity: identity.clone(),
                    perms: want,
                };
                grants.push(Action::new(grant, format!("was {}", perms_str(had))));
            }
        }
        // The bunker would refuse this, but only after other changes
        // have been made.
        ensure!(
            has_admin,
            "group '{group}' would be left without an admin; give an identity 'a' on it"
        );
        actions.append(&mut grants);
    }
    Ok(actions)
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub actions: Vec<Action>,
    pub generated: Vec<SecretPath>,
    /// Secrets that could not be generated, and secrets that were
    /// skipped because one of their inputs failed.
    pub failed: Vec<(SecretPath, Error)>,
    pub deleted: Vec<SecretPath>,
    /// Secrets without a script that nobody has stored yet.
    pub missing: Vec<SecretPath>,
    /// Secrets that are generated once the missing ones are stored.
    pub waiting: Vec<Waiting>,
}

#[derive(Debug, Serialize)]
pub struct Waiting {
    pub secret: SecretPath,
    /// The missing secrets that it is made from, directly or through
    /// other secrets.
    pub needs: BTreeSet<SecretPath>,
}

/// What `apply --json` prints. In a dry run `generated` and `deleted` are
/// what a run would generate and delete.
#[derive(Serialize)]
pub struct Report<'o> {
    generated: &'o [SecretPath],
    waiting: &'o [Waiting],
    missing: &'o [SecretPath],
    failed: Vec<&'o SecretPath>,
    deleted: &'o [SecretPath],
}

impl Outcome {
    pub fn report(&self) -> Report<'_> {
        Report {
            generated: &self.generated,
            waiting: &self.waiting,
            missing: &self.missing,
            failed: self.failed.iter().map(|(path, _)| path).collect(),
            deleted: &self.deleted,
        }
    }

    pub fn changed(&self) -> bool {
        !(self.actions.is_empty() && self.generated.is_empty() && self.deleted.is_empty())
    }
}

/// Makes identities, groups and grants match the file. Returns the
/// identities that have to wait for their id.
async fn reconcile<'f>(
    client: &Client,
    own: &EndpointId,
    file: &'f SecretsFile,
    options: &Options,
    outcome: &mut Outcome,
) -> Result<Vec<Awaited<'f>>> {
    let (Ids { known, awaited }, registered, acls) = tokio::try_join!(
        resolve_ids(client, file),
        registered(client, own),
        existing_acls(client, file)
    )?;
    let IdentityChanges {
        mut actions,
        removed,
    } = identity_changes(file, &known, &registered, options)?;
    actions.extend(group_changes(
        file,
        &known,
        &registered.caller,
        &removed,
        acls,
    )?);
    for action in actions {
        options.say(&action);
        if !options.dry_run {
            match ask_as_admin(client, &action.request).await? {
                Response::Ok => {}
                _ => return Err(unexpected(&action.request)),
            }
        }
        outcome.actions.push(action);
    }
    Ok(awaited)
}

/// Applies a secrets file and prints what it changes. Changes go to
/// stdout, problems to stderr.
pub async fn run(
    client: &Client,
    own: &EndpointId,
    file: &SecretsFile,
    options: &Options,
) -> Result<Outcome> {
    for path in &options.regenerate {
        file.generator(path)
            .with_context(|| format!("--regenerate {path}"))?;
    }
    let mut outcome = Outcome::default();
    let mut awaited = reconcile(client, own, file, options, &mut outcome).await?;

    let mut listing = Listing::new(client);
    let mut broken = BTreeSet::new();
    let mut written = BTreeSet::new();
    let due = secrets::due(&mut listing, file, options).await?;
    if !options.dry_run {
        for generator in due.unrecorded {
            secrets::record(&mut listing, generator).await?;
        }
    }
    outcome.missing = secrets::missing(&mut listing, file).await?;
    let mut stalled: BTreeMap<SecretPath, BTreeSet<SecretPath>> = BTreeMap::new();
    for (generator, why) in due.run {
        let path = generator.path.clone();
        let targets = generator.writes();
        let mut needs = BTreeSet::new();
        for input in generator.inputs.values() {
            if outcome.missing.contains(input) {
                needs.insert(input.clone());
            } else if let Some(theirs) = stalled.get(input) {
                needs.extend(theirs.iter().cloned());
            }
        }
        if !needs.is_empty() {
            let list = needs.iter().map(ToString::to_string).collect::<Vec<_>>();
            eprintln!("waiting {path}: needs {}", list.join(", "));
            stalled.extend(targets.into_iter().map(|target| (target, needs.clone())));
            outcome.waiting.push(Waiting {
                secret: path,
                needs,
            });
            continue;
        }
        let result = if generator.inputs.values().any(|p| broken.contains(p)) {
            Err(anyhow!("skipped because an input failed"))
        } else if options.dry_run {
            Ok(())
        } else {
            secrets::generate(&mut listing, generator, options).await
        };
        match result {
            Ok(()) => {
                let verb = if options.dry_run {
                    "would generate"
                } else {
                    "generated"
                };
                options.say(format_args!("{verb} {path} ({why})"));
                written.extend(targets);
                outcome.generated.push(path);
            }
            Err(err) => {
                eprintln!("failed {path}: {err:#}");
                broken.extend(targets);
                outcome.failed.push((path, err));
            }
        }
    }

    // A generator may have created the key of a host. Its id is known
    // only now, so the host is registered in a second pass.
    if !options.dry_run && !awaited.is_empty() {
        awaited = reconcile(client, own, file, options, &mut outcome).await?;
    }
    for Awaited {
        identity,
        id_secret,
    } in awaited
    {
        if written.contains(id_secret) {
            options.say(format_args!(
                "would register identity {identity} with the id from {id_secret}"
            ));
        } else {
            eprintln!(
                "identity {identity} is pending: {id_secret} does not exist or this key cannot \
                 read it"
            );
        }
    }

    for path in &outcome.missing {
        eprintln!(
            "missing {path}: store it with `secret-bunker-iroh client put --group {} --name {}`",
            path.group, path.name
        );
    }

    if options.prune && !outcome.failed.is_empty() {
        eprintln!("not pruning secrets, because not all secrets could be generated");
    } else if options.prune {
        let stale = secrets::unaccounted(&mut listing, file, options).await?;
        for (path, version) in stale {
            options.say(format_args!("- secret {path}"));
            if !options.dry_run {
                secrets::delete(client, &path, version).await?;
            }
            outcome.deleted.push(path);
        }
    }
    Ok(outcome)
}
