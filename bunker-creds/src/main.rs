use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use bunker_creds::convention::{self, Peer};
use bunker_creds::files::{self, Writer};
use bunker_creds::identity;
use bunker_creds::lookup::{Delivered, UnitGroups as _};
use bunker_creds::mirror::discard_if_foreign;
use bunker_creds::restart::{Bridge, UnitManager, Units};
use bunker_creds::server::{REQUEST_FD_NAME, Server, Stats};
use bunker_creds::systemd::Systemd;
use clap::{Parser, Subcommand};
use iroh::{EndpointId, SecretKey};
use rustix::system::uname;
use sd_notify::NotifyState;
use secret_bunker_iroh::keys::{encode_endpoint_key, load_endpoint_key};
use secret_bunker_iroh::replica::Replica;
use secret_bunker_iroh::store::Store;
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::Notify;
use tokio::time::sleep;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, fmt};
use zeroize::Zeroizing;

const DEFAULT_SOCKET: &str = "/run/bunker-creds.sock";
const STATUS_INTERVAL: Duration = Duration::from_secs(5);
/// How often to check for the first sync while units wait for the socket.
/// The replica has no event for a finished sync or a refused key.
const STARTUP_POLL: Duration = Duration::from_millis(500);

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve credentials on the socket passed by systemd.
    Serve {
        /// EndpointId of the bunker to mirror.
        #[arg(long, env = "BUNKER_ID")]
        bunker: EndpointId,
        /// Direct addresses of the bunker (`ip:port`, comma separated),
        /// instead of discovery.
        #[arg(long, env = "BUNKER_ADDR", value_delimiter = ',')]
        addr: Vec<String>,
        /// Also keep the files listed in this JSON file equal to their
        /// secrets. Without a socket from systemd this is all it does.
        #[arg(long)]
        files: Option<PathBuf>,
        /// The name secrets of this host are stored under, instead of
        /// the hostname.
        #[arg(long, env = "BUNKER_HOST")]
        host: Option<String>,
    },
    /// Create this host's identity, sealed with systemd-creds. A key
    /// found as identity.key in the state directory is used instead.
    Keygen,
    /// Show where a unit's credential is looked up.
    Resolve { unit: String, cred: String },
    /// Print the entry for `hosts.<host>` in a secrets file, made from
    /// the units that are loaded.
    PrintGrants {
        /// Socket path as spelled in the units' LoadCredential=.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: String,
    },
}

fn state_dir() -> Result<PathBuf> {
    let dir = env::var_os("STATE_DIRECTORY").unwrap_or_else(|| "/var/lib/bunker-creds".into());
    Ok(PathBuf::from(dir))
}

fn hostname() -> Result<String> {
    let name = uname().nodename().to_str()?.to_owned();
    ensure!(!name.is_empty(), "the host has no hostname");
    Ok(name)
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    // Log to the journal when running as a service, so that fields such
    // as UNIT and BUNKER_GROUP are stored as journal fields.
    let journal = env::var_os("JOURNAL_STREAM")
        .and_then(|_| tracing_journald::layer().ok())
        .map(|layer| layer.with_field_prefix(None));
    let stderr = journal
        .is_none()
        .then(|| fmt::layer().with_writer(io::stderr));
    tracing_subscriber::registry()
        .with(filter)
        .with(journal)
        .with(stderr)
        .init();
}

fn notify(state: &[NotifyState]) {
    if let Err(err) = sd_notify::notify(state) {
        tracing::warn!(%err, "sd_notify");
    }
}

/// Takes over the listening socket from systemd socket activation, and
/// the requests that were waiting when the daemon last stopped. Returns
/// `None` when systemd passed nothing.
fn adopt_sockets() -> Result<Option<(UnixListener, Vec<UnixStream>)>> {
    let mut listener = None;
    let mut requests = Vec::new();
    for (fd, name) in sd_notify::listen_fds_with_names().context("reading LISTEN_FDS")? {
        // SAFETY: the fd was passed to this process by systemd and nothing
        // else in the process uses it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        if name == REQUEST_FD_NAME {
            let request = StdUnixStream::from(fd);
            request.set_nonblocking(true)?;
            requests.push(UnixStream::from_std(request)?);
        } else {
            let socket = StdUnixListener::from(fd);
            socket.set_nonblocking(true)?;
            ensure!(
                listener.replace(UnixListener::from_std(socket)?).is_none(),
                "expected exactly one listening socket from systemd"
            );
        }
    }
    Ok(listener.map(|listener| (listener, requests)))
}

fn write_endpoint_id(dir: &Path, id: &EndpointId) -> Result<()> {
    let path = dir.join("endpoint-id");
    fs::write(&path, format!("{id}\n")).with_context(|| format!("writing {}", path.display()))
}

fn status_line(replica: &Replica, stats: &Stats, own: &EndpointId) -> String {
    let status = replica.status();
    if status.denied {
        let waiting = stats.waiting.load(Ordering::Relaxed);
        return format!("identity {own} not registered, {waiting} waiting");
    }
    format!(
        "{}, {} groups, {} served, {} waiting",
        if status.connected {
            "connected"
        } else {
            "disconnected"
        },
        status.groups.len(),
        stats.served.load(Ordering::Relaxed),
        stats.waiting.load(Ordering::Relaxed),
    )
}

/// An environment file may set BUNKER_ADDR to nothing.
fn parse_addrs(addrs: &[String]) -> Result<Vec<SocketAddr>> {
    let given = addrs.iter().filter(|addr| !addr.is_empty());
    given
        .map(|addr| {
            addr.parse()
                .with_context(|| format!("bunker address '{addr}'"))
        })
        .collect()
}

async fn start_replica(
    state: &Path,
    secret: SecretKey,
    bunker: EndpointId,
    addrs: Vec<SocketAddr>,
) -> Result<Replica> {
    let mirror_path = state.join("mirror.sqlite");
    if discard_if_foreign(&mirror_path, &bunker, &secret.public())? {
        tracing::warn!("mirror belonged to another bunker or identity; starting from scratch");
    }
    let mut builder = Replica::builder()
        .store_path(&mirror_path)
        .secret_key(secret)
        .authoritative(bunker);
    if !addrs.is_empty() {
        builder = builder.authoritative_addrs(addrs);
    }
    builder.spawn().await
}

async fn serve(
    bunker: EndpointId,
    addrs: Vec<String>,
    files: Option<PathBuf>,
    host: Option<String>,
) -> Result<()> {
    let addrs = parse_addrs(&addrs)?;
    let sockets = adopt_sockets()?;
    let files = files.as_deref().map(files::load).transpose()?;
    ensure!(
        sockets.is_some() || files.is_some(),
        "nothing to serve: no socket from systemd (start via bunker-creds.socket) and no --files"
    );
    let state = state_dir()?;
    let secret = identity::load(&state)?;
    let own = secret.public();
    write_endpoint_id(&state, &own)?;
    let host = host.map_or_else(hostname, Ok)?;

    let replica = Arc::new(start_replica(&state, secret, bunker, addrs).await?);
    tracing::info!(%own, %bunker, host, "mirroring");

    let writer = files.map(|files| {
        let writer = Writer {
            mirror: replica.clone(),
            host: host.clone(),
            files,
        };
        tokio::spawn(writer.run(replica.subscribe()))
    });

    let stats = Arc::new(Stats::default());
    let mut bridge = None;
    let mut server = None;
    if let Some((listener, requests)) = sockets {
        let socket = listener
            .local_addr()?
            .as_pathname()
            .context("the credential socket must be a filesystem socket")?
            .to_str()
            .context("socket path is not UTF-8")?
            .to_owned();
        let delivered = Arc::<Delivered>::default();
        let systemd = Systemd::connect()
            .await
            .inspect_err(|err| {
                tracing::error!(
                    err = format!("{err:#}"),
                    "units will not be restarted on change"
                );
            })
            .ok();
        // Start the bridge before serving requests. Otherwise a change
        // could arrive after a unit got its credential but before we
        // listen for changes.
        if let Some(systemd) = systemd.clone() {
            let changes = Bridge::new(
                replica.clone(),
                systemd,
                host.clone(),
                socket,
                delivered.clone(),
            )?;
            bridge = Some(tokio::spawn(changes.run(replica.subscribe())));
        }
        server = Some((
            listener,
            requests,
            Server {
                mirror: replica.clone(),
                units: systemd,
                host,
                trust_uid: 0,
                stats: stats.clone(),
                delivered,
            },
        ));
    }
    // If the mirror already has data we can serve it without waiting for
    // the bunker. An empty mirror has to wait for the first sync, or for
    // the bunker to say that it does not know this host. On such a host
    // every request waits until the host is registered.
    let warm = !replica.groups()?.is_empty();

    // Ready does not wait for the first sync. With a bunker that cannot be
    // reached, the start job would otherwise never finish, and the boot
    // would never be reported as complete.
    notify(&[NotifyState::Ready]);

    let stop = Arc::new(Notify::new());
    let mut serving = None;
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    loop {
        let status = replica.status();
        if (warm || status.last_synced.is_some() || status.denied)
            && let Some((listener, requests, server)) = server.take()
        {
            let stop = stop.clone();
            serving = Some(tokio::spawn(async move {
                if let Err(err) = server.serve(listener, requests, stop.notified()).await {
                    tracing::error!(%err, "accepting credential requests");
                }
            }));
        }
        let status = match server {
            Some(_) => "waiting for the first sync with the bunker".into(),
            None => status_line(&replica, &stats, &own),
        };
        notify(&[NotifyState::Status(&status), NotifyState::Watchdog]);

        let wait = match server {
            Some(_) => STARTUP_POLL,
            None => STATUS_INTERVAL,
        };
        tokio::select! {
            _ = sleep(wait) => {}
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }

    notify(&[NotifyState::Stopping]);
    // The replica can only be shut down once nothing else uses it. A
    // task is done with it when its handle resolves.
    drop(server);
    stop.notify_one();
    if let Some(serving) = serving {
        serving.await?;
    }
    for task in [bridge, writer].into_iter().flatten() {
        task.abort();
        // The error only says that the task was aborted.
        drop(task.await);
    }
    let replica = Arc::into_inner(replica).context("the replica is still in use")?;
    replica.shutdown().await;
    Ok(())
}

/// Stores the host key encrypted with `systemd-creds`, which uses the TPM
/// if there is one and the host key otherwise.
///
/// An installer can put a ready-made key into the state directory as
/// `identity.key`. That key is used and the unencrypted file is removed.
/// It also replaces a key that is already there.
/// Otherwise a new key is generated, which never touches the disk
/// unencrypted.
fn keygen() -> Result<()> {
    let state = state_dir()?;
    let cred = state.join("identity.cred");
    let provided = state.join("identity.key");
    ensure!(
        !cred.exists() || provided.exists(),
        "{} already exists",
        cred.display()
    );
    let secret = if provided.exists() {
        load_endpoint_key(&provided)?
    } else {
        SecretKey::generate()
    };
    let encoded = Zeroizing::new(format!("{}\n", encode_endpoint_key(&secret)));

    let mut child = Command::new("systemd-creds")
        .args([
            "encrypt",
            "--name=identity.key",
            "--with-key=auto",
            "-",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("running systemd-creds")?;
    child
        .stdin
        .take()
        .context("systemd-creds stdin")?
        .write_all(encoded.as_bytes())?;
    let output = child.wait_with_output()?;
    ensure!(output.status.success(), "systemd-creds encrypt failed");

    // Write the id before the key. If we crash in between, the next run
    // starts over instead of leaving a key whose id nobody can look up.
    write_endpoint_id(&state, &secret.public())?;
    let tmp = state.join("identity.cred.tmp");
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?
        .write_all(&output.stdout)?;
    fs::rename(&tmp, &cred)?;
    if provided.exists() {
        fs::remove_file(&provided)?;
    }
    println!("{}", secret.public());
    Ok(())
}

async fn resolve(unit: String, cred: String) -> Result<()> {
    let peer = Peer::new(&unit, &cred)
        .with_context(|| format!("'{unit}' is not a unit name (expected e.g. foo.service)"))?;
    // Without systemd the answer is the one for a unit that reads its own group.
    let group = match Systemd::connect().await {
        Ok(systemd) => systemd.group(&unit).await.ok().flatten(),
        Err(_) => None,
    };
    let peer = peer.in_group(group);
    let path = state_dir()?.join("mirror.sqlite");
    fs::metadata(&path).with_context(|| format!("cannot read the mirror {}", path.display()))?;
    let store = Store::open(&path)?;
    let mut winner = false;
    for candidate in convention::candidates(&hostname()?, &peer) {
        let version = match store.group_id(&candidate.group)? {
            Some(group) => store
                .list_secrets(group)?
                .into_iter()
                .find(|(name, _)| *name == candidate.name)
                .map(|(_, version)| version),
            None => None,
        };
        let state = match version {
            Some(v) if !winner => format!("v{v}, served"),
            Some(v) => format!("v{v}, shadowed"),
            None => "not in mirror".into(),
        };
        winner |= version.is_some();
        println!("{}/{}\t{state}", candidate.group, candidate.name);
    }
    Ok(())
}

async fn print_grants(socket: String) -> Result<()> {
    let systemd = Systemd::connect().await?;
    let mut consumers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for unit in systemd.services(Units::Loaded).await? {
        for load in systemd.load_credentials(&unit).await? {
            if load.path == socket
                && let Some(peer) = Peer::new(&unit, &load.name)
            {
                consumers
                    .entry(peer.app().to_owned())
                    .or_default()
                    .insert(load.name);
            }
        }
    }
    let entry = serde_json::json!({ "consumers": consumers });
    println!("{}", serde_json::to_string_pretty(&entry)?);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    match Cli::parse().cmd {
        Cmd::Serve {
            bunker,
            addr,
            files,
            host,
        } => serve(bunker, addr, files, host).await,
        Cmd::Keygen => keygen(),
        Cmd::Resolve { unit, cred } => resolve(unit, cred).await,
        Cmd::PrintGrants { socket } => print_grants(socket).await,
    }
}
