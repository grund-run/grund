//! The agent's apps loop (grund-docs design/apps.md §7.2, §8.1, §9.1): every
//! second, and at once on a new document, make this machine's containers
//! match the replicas its document lists, through a [`ContainerRuntime`].
//!
//! Each pass observes what runs, plans from that, and acts; every step is
//! idempotent and a failed step ends nothing but itself, so the next pass
//! plans again from what is really there. The agent is not the parent of
//! any container: it can restart or update while apps keep running, and
//! adopts what it finds.
//!
//! - **Missing**: pull its image by digest (in the background, so one slow
//!   pull holds up nothing else), fetch its secrets, create, start.
//! - **A different spec** under the same id: remove, then create again.
//!   A running container keeps its last applied resolver in the comparison
//!   while the private network is unavailable, so losing network configuration
//!   cannot turn an unchanged container into a different spec.
//! - **Created, with no process**: start one. A reboot leaves containerd the
//!   container and nothing else; if its process cannot start (the files it
//!   was created with are gone, or the entrypoint is), the container is
//!   removed and created again from the document, on the exits' back-off,
//!   reported starting after the first failure and failed from the second.
//! - **Unknown process state**: report uncertainty and leave it alone until
//!   the runtime can observe its process again.
//! - **Exited**: restart at once, then after 10 s, 20 s, 40 s, … capped at
//!   5 minutes, and forget the back-off after 10 minutes of running
//!   ([`backoff`], the kubelet's schedule except for the first restart),
//!   unless the replica's restart policy keeps it exited ([`stays_exited`]).
//! - **Not in the document**: stopped with the stop settings its container
//!   carries, each stop on its own, never holding up a start (§7.3).
//! - **Refused** by the machine's policy: not run, and reported with why.
//!
//! Readiness is checked from the machine: ready after one pass of its
//! check, not ready after three failures in a row, and at once on an exit. A
//! replica with no check is ready while its process runs; the instance
//! applies `min_ready` itself.
//!
//! **Its network** (network.md §6.1, §6.2): on a machine on a private
//! network, each replica gets its own device inside its container's network
//! namespace before the container starts ([`ContainerRuntime::network_namespace`],
//! grund-net `Tun::create_in`), with its address
//! (`grund_net::membership::replica_address`), and the mesh carries its
//! packets, through its filter and to the internet through its egress. Its
//! `/etc/resolv.conf` names the machine's stub resolver. Its check then runs
//! against that address from the machine, the path its peers take, so ready
//! means reachable. A replica that answers only on IPv4 inside its namespace
//! gets its ports forwarded from its address ([`crate::forward`]) and is
//! then checked again. Where the network is not up, a replica runs
//! with loopback only and is checked inside its namespace. What it reaches
//! and what reaches it is published for the gate ([`Shared::endpoints`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use std::net::{IpAddr, Ipv6Addr};

use grund_net::{
    membership::{MembershipList, replica_address},
    mesh::Mesh,
    tun::Tun,
};
use grund_proto::grund::agent::v1::{
    DesiredState, GetPullCredentialRequest, GetPullCredentialResponse, GetReplicaSecretsRequest,
    GetReplicaSecretsResponse, Replica, ReplicaObserved, ReplicaObservedState, ReplicaState,
    RestartMode, VolumeDeleted, replica_check,
};
use sha2::{Digest, Sha256};
use tokio::{sync::Notify, task::JoinHandle};

use crate::{
    agent::Link,
    policy::Policy,
    runtime::{
        APP_ID_LABEL, ContainerRuntime, ContainerSpec, ContainerStatus, ImageRef, Probe, TaskState,
        VolumeBind,
    },
    secrets, volume,
};

/// How often a pass runs when nothing wakes it.
pub const PASS_EVERY: Duration = Duration::from_secs(1);

/// How long a running replica's declared port that is neither forwarded
/// nor served on IPv6 by the replica itself waits before it is tried
/// again: a service may open its ports one by one, and its probe may pass
/// on a port it serves on IPv6 while another listens on IPv4 only.
pub const FORWARD_RETRY: Duration = Duration::from_secs(5);

/// Failures in a row of a replica's check before it is not ready.
pub const FAILURES_BEFORE_UNREADY: u32 = 3;

/// Running this long without an exit forgets a replica's back-off.
pub const BACKOFF_RESET: Duration = Duration::from_secs(600);

/// The longest a restart waits.
pub const BACKOFF_CAP: Duration = Duration::from_secs(300);

/// How long a failed pull or create waits before it is tried again.
pub const RETRY_FAILED: Duration = Duration::from_secs(10);

/// The wait before the restart that follows the `exits`-th exit since the
/// last reset: at once for the first, then 10 s, doubling, at most 5 min.
pub fn backoff(exits: u32) -> Duration {
    if exits <= 1 {
        return Duration::ZERO;
    }
    let seconds = 10u64.saturating_mul(1u64 << (exits - 2).min(16));
    Duration::from_secs(seconds).min(BACKOFF_CAP)
}

/// How many failed checks in a row make `replica` not ready: its check's
/// `retries`, or [`FAILURES_BEFORE_UNREADY`].
pub fn failures_before_unready(replica: &Replica) -> u32 {
    replica
        .check
        .as_option()
        .map(|check| check.retries)
        .filter(|retries| *retries > 0)
        .unwrap_or(FAILURES_BEFORE_UNREADY)
}

/// Whether `replica`'s restart policy keeps it exited after exiting with
/// `code`, having restarted `restarts` times. With no policy it never does.
pub fn stays_exited(replica: &Replica, code: i32, restarts: u32) -> bool {
    let Some(policy) = replica.restart.as_option() else {
        return false;
    };
    match policy.mode.as_known() {
        Some(RestartMode::RESTART_MODE_NEVER) => true,
        Some(RestartMode::RESTART_MODE_ON_FAILURE) => {
            code == 0 || (policy.max_retries > 0 && restarts >= policy.max_retries)
        }
        _ => false,
    }
}

/// The name of a replica's device inside its namespace.
pub const REPLICA_TUN: &str = "grund0";

/// One of this machine's replicas, as the gate reaches it (grund-docs
/// design/traffic.md): an ordinary TCP connect from the machine to
/// `[address]:port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaEndpoint {
    pub replica_id: String,
    pub app: String,
    /// Its address on the private network; where the machine is on none,
    /// the runtime's own address for it (the simulated runtime's loopback
    /// address).
    pub address: IpAddr,
    /// The ports its release declares.
    pub ports: Vec<EndpointPort>,
    /// The agent's check passes (apps.md §8.1).
    pub ready: bool,
    /// Its document marks it draining: no new requests.
    pub draining: bool,
}

/// One declared port of a [`ReplicaEndpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointPort {
    pub name: String,
    pub port: u16,
    /// `http`, `h2c` or `tcp`.
    pub protocol: String,
}

/// The replicas that have an address, as of the apps loop's last pass.
#[derive(Debug)]
pub struct Endpoints(tokio::sync::watch::Sender<Vec<ReplicaEndpoint>>);

impl Default for Endpoints {
    fn default() -> Self {
        Self(tokio::sync::watch::Sender::new(Vec::new()))
    }
}

/// What the apps loop needs of the private network to give its replicas
/// addresses: the list in force, the mesh once it runs, and this machine's
/// key.
#[derive(Clone)]
pub struct NetworkAccess {
    pub lists: tokio::sync::watch::Receiver<Option<MembershipList>>,
    pub mesh: Arc<std::sync::OnceLock<Mesh>>,
    /// This machine's endpoint id, to find its own entry in the list.
    pub own: String,
}

#[derive(Clone)]
struct Net {
    mesh: Mesh,
    prefix: Ipv6Addr,
    slot: u16,
    resolver: Ipv6Addr,
}

/// What the apps loop and the agent's main loop share.
#[derive(Default)]
pub struct Shared {
    /// The replicas with an address, for the gate.
    pub endpoints: Endpoints,
    /// The document applied last.
    pub desired: Mutex<Option<DesiredState>>,
    /// The replicas as last observed, for the next status report.
    pub reports: Mutex<Vec<ReplicaObserved>>,
    /// Single-attempt task observations, never service readiness or gate endpoints.
    pub run_reports: Mutex<Vec<grund_proto::grund::agent::v1::RunObserved>>,
    pub(crate) run_telemetry: Mutex<std::collections::BTreeSet<String>>,
    /// Why the machine refused a replica, for the next status report.
    pub refusals: Mutex<Vec<String>>,
    /// Whether the apps loop successfully observed the runtimes its desired work requires.
    pub runtime_ready: AtomicBool,
    /// The main loop applied a new document.
    pub document: Notify,
    /// Something a report carries changed: report now.
    pub changed: Notify,
    /// Why the agent refused a document, for the next status report.
    pub document_refusals: Mutex<Vec<String>>,
    /// Successfully erased managed volumes; repeated until the signed
    /// tombstone disappears, so report retries cannot lose the receipt.
    pub volume_deletions: Mutex<Vec<VolumeDeleted>>,
    /// Gate-confirmed idle draining replicas, refreshed by the status loop.
    pub drain_idle: Mutex<Vec<String>>,
    /// Known secret values used only for local telemetry redaction.
    pub telemetry_secrets: parking_lot::Mutex<BTreeMap<String, Arc<Vec<secrets::Cached>>>>,
    pub(crate) telemetry: Arc<crate::telemetry_final::State>,
}

#[derive(Debug, Clone, Default)]
struct Readiness {
    ready: bool,
    since: Option<Instant>,
    failures: u32,
    last_probe: Option<Instant>,
    reason: String,
}

#[derive(Debug, Default)]
struct Tracked {
    restarts: u32,
    exits_since_reset: u32,
    start_failures: u32,
    draining_since: Option<Instant>,
    recreate_at: Option<Instant>,
    start_failure: String,
    started: Option<Instant>,
    restart_at: Option<Instant>,
    last_exit_code: i32,
    failed: Option<(String, Instant)>,
    readiness: Readiness,
    stays_exited: bool,
}

impl Shared {
    /// The replicas with an address, as of the last pass, and every change.
    pub fn endpoints(&self) -> tokio::sync::watch::Receiver<Vec<ReplicaEndpoint>> {
        self.endpoints.0.subscribe()
    }
}

fn start_failed(replica: &Replica, tracked: &Tracked) -> ReplicaObserved {
    let state = if tracked.start_failures >= 2 || tracked.failed.is_some() {
        ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED
    } else {
        ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING
    };
    report(replica, state, &tracked.start_failure)
}

fn container_hash(replica: &Replica, resolver: Option<Ipv6Addr>) -> String {
    let base = spec_hash(replica);
    match resolver {
        None => base,
        Some(resolver) => {
            let mut h = Sha256::new();
            h.update(base.as_bytes());
            h.update(b"\nnetwork-v1 ");
            h.update(resolver.to_string().as_bytes());
            if !replica.stack_search.is_empty() {
                h.update(b"\nsearch ");
                h.update(replica.stack_search.as_bytes());
            }
            hex::encode(h.finalize())
        }
    }
}

/// The hash of everything that makes a container this container, secret
/// values left out (their names and versions are in).
pub fn spec_hash(replica: &Replica) -> String {
    let mut hasher = Sha256::new();
    let mut part = |label: &str, value: &[u8]| {
        hasher.update(label.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    };
    let image = replica.image.as_option();
    part(
        "digest",
        image.map(|i| i.digest.as_bytes()).unwrap_or_default(),
    );
    for arg in &replica.command {
        part("arg", arg.as_bytes());
    }
    for env in &replica.env {
        part("env", env.name.as_bytes());
        part("value", env.value.as_bytes());
    }
    for secret in &replica.secrets {
        part("secret", secret.name.as_bytes());
        part("version", &secret.version.to_le_bytes());
    }
    for env in &replica.secret_env {
        part("secret-env", env.env.as_bytes());
        part("secret-of", env.secret.as_bytes());
    }
    part("memory", &replica.memory_mib.to_le_bytes());
    part("cpu", &replica.cpu_millis.to_le_bytes());
    let stop = replica.stop.as_option();
    part(
        "signal",
        stop.map(|s| s.signal.as_bytes()).unwrap_or_default(),
    );
    part("grace", &stop.map_or(30, |s| s.grace_seconds).to_le_bytes());
    for volume in &replica.volumes {
        part("volume-id", volume.volume_id.as_bytes());
        part("volume-name", volume.name.as_bytes());
        part("volume-path", volume.path.as_bytes());
        part("volume-source", volume.source.as_bytes());
        if volume.block_device {
            part("volume-block-device", &[1]);
        }
    }
    if let Some(entrypoint) = replica.entrypoint.as_option() {
        part("entrypoint", &(entrypoint.args.len() as u64).to_le_bytes());
        for arg in &entrypoint.args {
            part("entrypoint-arg", arg.as_bytes());
        }
    }
    if let Some(cmd) = replica.cmd.as_option() {
        part("cmd", &(cmd.args.len() as u64).to_le_bytes());
        for arg in &cmd.args {
            part("cmd-arg", arg.as_bytes());
        }
    }
    if let Some(dir) = &replica.working_dir {
        part("working-dir", dir.as_bytes());
    }
    if let Some(user) = &replica.user {
        part("user", user.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// The probe a replica's check makes, if it has one.
pub fn probe_of(replica: &Replica) -> Option<(Probe, Duration, Duration)> {
    let check = replica.check.as_option()?;
    let port = u16::try_from(check.port).ok().filter(|p| *p > 0);
    let probe = match &check.kind {
        Some(replica_check::Kind::HttpPath(path)) => Probe::Http {
            port: port?,
            path: path.clone(),
        },
        Some(replica_check::Kind::Tcp(_)) => Probe::Tcp { port: port? },
        Some(replica_check::Kind::Exec(argv)) if !argv.args.is_empty() => Probe::Exec {
            args: argv.args.clone(),
        },
        _ => return None,
    };
    let interval = Duration::from_millis(u64::from(check.interval_ms.max(500)));
    let timeout = Duration::from_millis(u64::from(check.timeout_ms.clamp(100, 30_000)));
    Some((probe, interval, timeout))
}

fn spec(
    replica: &Replica,
    secret_values: &[secrets::Cached],
    net: Option<&Net>,
    volumes: Vec<VolumeBind>,
    roots: &[PathBuf],
) -> Result<ContainerSpec, String> {
    if !replica.stack_search.is_empty()
        && !replica
            .stack_search
            .strip_suffix(".grund.internal")
            .is_some_and(|name| grund_config::app::spec::AppName::parse(name).is_ok())
    {
        return Err("invalid stack DNS search suffix".into());
    }
    let image = replica.image.as_option().ok_or("no image")?;
    let reference = grund_config::app::spec::ImageReference::parse(&image.reference)
        .map_err(|e| e.to_string())?;
    let mut env: Vec<(String, String)> = replica
        .env
        .iter()
        .map(|e| (e.name.clone(), e.value.clone()))
        .collect();
    for secret_env in &replica.secret_env {
        let value = secret_values
            .iter()
            .find(|v| v.name == secret_env.secret)
            .ok_or_else(|| format!("the value of secret {} is not here", secret_env.secret))?;
        env.push((
            secret_env.env.clone(),
            String::from_utf8_lossy(&value.value).into_owned(),
        ));
    }
    let stop = replica.stop.as_option();
    let mut labels = BTreeMap::new();
    labels.insert("grund.app".to_string(), replica.app.clone());
    labels.insert(APP_ID_LABEL.to_string(), replica.app_id.clone());
    labels.insert("grund.release".to_string(), replica.release.to_string());
    labels.insert("grund.slot".to_string(), replica.slot.to_string());
    let volume_roots = if volumes.is_empty() {
        Vec::new()
    } else {
        roots.to_vec()
    };
    let entrypoint = replica.entrypoint.as_option().map(|a| a.args.clone());
    let cmd = replica.cmd.as_option().map(|a| a.args.clone());
    if !replica.command.is_empty() && (entrypoint.is_some() || cmd.is_some()) {
        return Err("it sets command together with entrypoint or cmd".into());
    }
    if let Some(dir) = &replica.working_dir
        && !dir.starts_with('/')
    {
        return Err(format!("its working directory {dir:?} is not absolute"));
    }
    Ok(ContainerSpec {
        id: replica.replica_id.clone(),
        image: ImageRef {
            reference: reference.pinned(&image.digest),
            digest: image.digest.clone(),
        },
        command: replica.command.clone(),
        env,
        memory_mib: replica.memory_mib,
        cpu_millis: replica.cpu_millis,
        stop_signal: stop
            .map(|s| s.signal.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "SIGTERM".into()),
        stop_grace: Duration::from_secs(u64::from(
            stop.map(|s| s.grace_seconds)
                .filter(|g| *g > 0)
                .unwrap_or(30),
        )),
        labels,
        spec_hash: container_hash(replica, net.map(|n| n.resolver)),
        resolv_conf: net.map(|n| {
            if replica.stack_search.is_empty() {
                format!("nameserver {}\n", n.resolver)
            } else {
                format!(
                    "nameserver {}\nsearch {}\n",
                    n.resolver, replica.stack_search
                )
            }
        }),
        volumes,
        volume_roots,
        entrypoint,
        cmd,
        working_dir: replica.working_dir.clone(),
        user: replica.user.clone(),
    })
}

struct StoppingNetwork {
    mesh: Option<Mesh>,
    address: Option<Ipv6Addr>,
    _forwards: Vec<crate::forward::Forward>,
}

impl Drop for StoppingNetwork {
    fn drop(&mut self) {
        if let (Some(mesh), Some(address)) = (&self.mesh, self.address) {
            mesh.detach_replica(address);
        }
    }
}

struct PendingStop {
    app_id: String,
    task: JoinHandle<()>,
    network: Arc<Mutex<Option<StoppingNetwork>>>,
}

/// The apps loop's state between passes.
pub struct Apps<C> {
    runtime: Arc<C>,
    link: Option<Link>,
    shared: Arc<Shared>,
    policy: Policy,
    data_dir: PathBuf,
    volume_data_dir: PathBuf,
    cache_key: ring::aead::LessSafeKey,
    tracked: HashMap<String, Tracked>,
    pulls: HashMap<String, JoinHandle<Result<(), String>>>,
    pull_failed: HashMap<String, (String, Instant)>,
    stops: HashMap<String, PendingStop>,
    secrets: secrets::Values,
    last_reports: Vec<ReplicaObserved>,
    network: Option<NetworkAccess>,
    attached: HashMap<String, Ipv6Addr>,
    netns_of: HashMap<String, PathBuf>,
    forwards: HashMap<String, Vec<crate::forward::Forward>>,
    forward_settled: HashMap<String, Vec<u16>>,
    forward_retry: HashMap<String, Instant>,
}

impl<C: ContainerRuntime + 'static> Apps<C> {
    pub(crate) fn new(
        runtime: Arc<C>,
        link: Option<Link>,
        shared: Arc<Shared>,
        policy: Policy,
        data_dir: PathBuf,
        machine_seed: &[u8; 32],
    ) -> Self {
        let cache_key = secrets::key(machine_seed);
        let secrets = secrets::load(&data_dir, &cache_key);
        shared.telemetry_secrets.lock().extend(
            secrets
                .iter()
                .map(|(id, values)| (id.clone(), Arc::new(values.clone()))),
        );
        let volume_data_dir = runtime.volume_data_dir();
        Self {
            runtime,
            link,
            shared,
            policy,
            data_dir,
            volume_data_dir,
            cache_key,
            tracked: HashMap::new(),
            pulls: HashMap::new(),
            pull_failed: HashMap::new(),
            stops: HashMap::new(),
            secrets,
            last_reports: Vec::new(),
            network: None,
            attached: HashMap::new(),
            netns_of: HashMap::new(),
            forwards: HashMap::new(),
            forward_settled: HashMap::new(),
            forward_retry: HashMap::new(),
        }
    }

    /// Gives replicas addresses on the private network once it is up.
    pub fn with_network(mut self, access: NetworkAccess) -> Self {
        self.network = Some(access);
        self
    }

    fn net(&self) -> Option<Net> {
        let access = self.network.as_ref()?;
        let mesh = access.mesh.get()?.clone();
        mesh.ifindex()?;
        let list = access.lists.borrow();
        let list = list.as_ref()?;
        let own = list.members.iter().find(|m| m.endpoint_id == access.own)?;
        Some(Net {
            mesh,
            prefix: list.prefix,
            slot: own.slot,
            resolver: grund_net::dns::resolver_address(list, own.slot),
        })
    }

    async fn attach(&mut self, id: &str, net: &Net) -> Result<Option<Ipv6Addr>, String> {
        if let Some(address) = self.attached.get(id) {
            return Ok(Some(*address));
        }
        let Some(netns) = self
            .runtime
            .network_namespace(id)
            .await
            .map_err(|e| format!("could not make its network namespace: {e:#}"))?
        else {
            return Ok(None);
        };
        let address = replica_address(net.prefix, net.slot, id);
        self.netns_of.insert(id.to_string(), netns.clone());
        let tun =
            tokio::task::spawn_blocking(move || Tun::create_in(&netns, REPLICA_TUN, address, 48))
                .await
                .map_err(|e| format!("could not give it a network: {e}"))?
                .map_err(|e| format!("could not give it a network: {e:#}"))?;
        net.mesh.attach_replica(address, tun, |tun| {
            Box::new(grund_net::egress::Userspace::start(tun))
        });
        tracing::info!(replica = %id, %address, "gave a replica its address");
        self.attached.insert(id.to_string(), address);
        Ok(Some(address))
    }

    async fn forward_ipv4(&mut self, replica: &Replica) {
        let id = replica.replica_id.clone();
        let (Some(&address), Some(netns)) =
            (self.attached.get(&id), self.netns_of.get(&id).cloned())
        else {
            return;
        };
        let mut ports: Vec<u16> = replica
            .ports
            .iter()
            .filter_map(|p| u16::try_from(p.port).ok())
            .collect();
        if let Some((Probe::Http { port, .. } | Probe::Tcp { port }, _, _)) = probe_of(replica) {
            ports.push(port);
        }
        ports.sort();
        ports.dedup();
        let mut have: Vec<u16> = self
            .forwards
            .get(&id)
            .map(|f| f.iter().map(|f| f.port).collect())
            .unwrap_or_default();
        have.extend(self.forward_settled.get(&id).into_iter().flatten());
        let missing: Vec<u16> = ports.into_iter().filter(|p| !have.contains(p)).collect();
        if missing.is_empty() {
            self.forward_retry.remove(&id);
            return;
        }
        let now = Instant::now();
        if self.forward_retry.get(&id).is_some_and(|at| now < *at) {
            return;
        }
        let mut waiting = false;
        for port in missing {
            if crate::probe::run_at(
                IpAddr::V6(address),
                Probe::Tcp { port },
                Duration::from_secs(1),
            )
            .await
            .is_ok()
            {
                self.forward_settled
                    .entry(id.clone())
                    .or_default()
                    .push(port);
                continue;
            }
            let answers = crate::probe::connect(netns.clone(), port, Duration::from_secs(1))
                .await
                .is_ok();
            if !answers {
                waiting = true;
                continue;
            }
            match crate::forward::start(netns.clone(), address, port).await {
                Ok(forward) => {
                    tracing::info!(replica = %id, %address, port, "the replica listens on IPv4 only; forwarding its address to 127.0.0.1 inside its namespace");
                    self.forwards.entry(id.clone()).or_default().push(forward);
                }
                Err(crate::forward::NotForwarded::Taken) => {
                    self.forward_settled
                        .entry(id.clone())
                        .or_default()
                        .push(port);
                }
                Err(crate::forward::NotForwarded::Failed(error)) => {
                    waiting = true;
                    tracing::warn!(replica = %id, port, %error, "could not forward an IPv4-only replica's port");
                }
            }
        }
        if waiting {
            self.forward_retry.insert(id, now + FORWARD_RETRY);
        } else {
            self.forward_retry.remove(&id);
        }
    }

    fn detach(&mut self, id: &str) {
        if let Some(stop) = self.stops.get(id) {
            stop.network.lock().expect("stop network lock").take();
        }
        self.forwards.remove(id);
        self.forward_settled.remove(id);
        self.forward_retry.remove(id);
        self.netns_of.remove(id);
        if let Some(address) = self.attached.remove(id)
            && let Some(mesh) = self.network.as_ref().and_then(|access| access.mesh.get())
        {
            mesh.detach_replica(address);
        }
    }

    /// Runs passes forever: every [`PASS_EVERY`], and at once on a new
    /// document.
    pub async fn run(mut self) {
        loop {
            if let Err(error) = self.pass().await {
                if self.shared.runtime_ready.swap(false, Ordering::Relaxed) {
                    self.shared.changed.notify_one();
                }
                tracing::warn!(error = %format!("{error:#}"), "apps pass failed; trying again");
            }
            tokio::select! {
                _ = tokio::time::sleep(PASS_EVERY) => {}
                _ = self.shared.document.notified() => {}
            }
        }
    }

    async fn secret_values(&mut self, replica: &Replica) -> Result<Vec<secrets::Cached>, String> {
        if replica.secrets.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: Vec<(String, u32)> = replica
            .secrets
            .iter()
            .map(|s| (s.name.clone(), s.version))
            .collect();
        if let Some(cached) = self.secrets.get(&replica.replica_id)
            && wanted
                .iter()
                .all(|(n, v)| cached.iter().any(|c| c.name == *n && c.version == *v))
        {
            return Ok(cached.clone());
        }
        let link = self
            .link
            .as_ref()
            .ok_or("its secrets are not cached and the instance is not reachable")?;
        let answer: GetReplicaSecretsResponse = link
            .call(
                "GetReplicaSecrets",
                &GetReplicaSecretsRequest {
                    replica_id: replica.replica_id.clone(),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("could not fetch its secrets: {e:#}"))?;
        let values: Vec<secrets::Cached> = answer
            .secrets
            .into_iter()
            .map(|s| secrets::Cached {
                name: s.name,
                version: s.version,
                value: s.value,
            })
            .collect();
        self.secrets
            .insert(replica.replica_id.clone(), values.clone());
        {
            let mut known = self.shared.telemetry_secrets.lock();
            let redactions = known.entry(replica.replica_id.clone()).or_default();
            let redactions = Arc::make_mut(redactions);
            for value in &values {
                if !redactions.iter().any(|known| {
                    known.name == value.name
                        && known.version == value.version
                        && known.value == value.value
                }) {
                    redactions.push(value.clone());
                }
            }
        }
        if let Err(error) = secrets::store(&self.data_dir, &self.cache_key, &self.secrets) {
            tracing::warn!(error = %format!("{error:#}"), "could not keep the secrets cache");
        }
        Ok(values)
    }

    async fn pull_credential(
        &self,
        replica: &Replica,
    ) -> Option<crate::registry_login::Credential> {
        let link = self.link.as_ref()?;
        let answer: Result<GetPullCredentialResponse, _> = link
            .call(
                "GetPullCredential",
                &GetPullCredentialRequest {
                    replica_id: replica.replica_id.clone(),
                    ..Default::default()
                },
            )
            .await;
        match answer {
            Ok(answer) => {
                answer
                    .credential
                    .into_option()
                    .map(|c| crate::registry_login::Credential {
                        host: c.host,
                        username: c.username,
                        password: c.password,
                    })
            }
            Err(error) => {
                tracing::warn!(
                    replica = %replica.replica_id,
                    error = %format!("{error:#}"),
                    "could not ask for a registry credential; pulling without one"
                );
                None
            }
        }
    }

    fn stop(&mut self, status: &ContainerStatus) {
        if self.stopping(&status.id) {
            return;
        }
        let runtime = self.runtime.clone();
        let (id, signal, grace) = (
            status.id.clone(),
            status.stop_signal.clone(),
            status.stop_grace,
        );
        let network = Arc::new(Mutex::new(Some(StoppingNetwork {
            mesh: self
                .network
                .as_ref()
                .and_then(|access| access.mesh.get())
                .cloned(),
            address: self.attached.get(&id).copied(),
            _forwards: self.forwards.remove(&id).unwrap_or_default(),
        })));
        if !matches!(status.state, TaskState::Running { .. } | TaskState::Unknown) {
            network.lock().expect("stop network lock").take();
            self.detach(&id);
        }
        let held_network = network.clone();
        let shared = self.shared.clone();
        let deadline = tokio::time::Instant::now() + grace;
        tracing::info!(replica = %id, %signal, grace_s = grace.as_secs(), "stopping a replica");
        self.stops.insert(
            status.id.clone(),
            PendingStop {
                app_id: status.app_id.clone(),
                network,
                task: tokio::spawn(async move {
                    let remove = runtime.remove(&id, &signal, grace);
                    tokio::pin!(remove);
                    let result = tokio::select! {
                        result = &mut remove => Some(result),
                        () = tokio::time::sleep_until(deadline) => None,
                    };
                    if let Some(Err(error)) = &result {
                        tracing::warn!(replica = %id, error = %format!("{error:#}"), "could not stop a replica");
                        tokio::time::sleep_until(deadline).await;
                    }
                    held_network.lock().expect("stop network lock").take();
                    shared.document.notify_one();
                    if result.is_none()
                        && let Err(error) = remove.await
                    {
                        tracing::warn!(replica = %id, error = %format!("{error:#}"), "could not stop a replica");
                    }
                    shared.document.notify_one();
                }),
            },
        );
    }

    fn stopping(&self, id: &str) -> bool {
        self.stops
            .get(id)
            .is_some_and(|stop| !stop.task.is_finished())
    }

    fn clean_stops(&mut self, containers: Option<&[ContainerStatus]>) {
        let detached: Vec<_> = self
            .stops
            .iter()
            .filter(|(id, stop)| {
                stop.task.is_finished()
                    || stop.network.lock().expect("stop network lock").is_none()
                    || containers.is_some_and(|containers| {
                        !containers.iter().any(|container| {
                            container.id == **id
                                && matches!(
                                    container.state,
                                    TaskState::Running { .. } | TaskState::Unknown
                                )
                        })
                    })
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in detached {
            self.detach(&id);
        }
        self.stops.retain(|_, stop| !stop.task.is_finished());
    }

    fn erase_deleted(&self, desired: Option<&DesiredState>, mounted: &[(String, VolumeBind)]) {
        volume::retain_deletions(desired);
        let Some(desired) = desired else {
            *self.shared.volume_deletions.lock().expect("shared lock") = Vec::new();
            return;
        };
        let mut erased = Vec::new();
        for tombstone in &desired.volume_deletions {
            if mounted
                .iter()
                .any(|(_, bind)| bind.volume_id == tombstone.volume_id)
                || desired
                    .replicas
                    .iter()
                    .any(|r| r.volumes.iter().any(|v| v.volume_id == tombstone.volume_id))
                || !self.stops.is_empty()
            {
                continue;
            }
            match volume::begin_delete(&tombstone.volume_id) {
                Ok(true) => {}
                Ok(false) => continue,
                Err(error) => {
                    tracing::warn!(volume_id = %tombstone.volume_id, error = %format!("{error:#}"), "could not fence volume workers");
                    continue;
                }
            }
            match volume::delete_managed(
                &self.volume_data_dir,
                &tombstone.app_id,
                &tombstone.volume_id,
            ) {
                Ok(true) => erased.push(VolumeDeleted {
                    app_id: tombstone.app_id.clone(),
                    volume_id: tombstone.volume_id.clone(),
                    ..Default::default()
                }),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(volume_id = %tombstone.volume_id, error = %format!("{error:#}"), "could not erase managed volume")
                }
            }
        }
        let mut current = self.shared.volume_deletions.lock().expect("shared lock");
        if *current != erased {
            *current = erased;
            self.shared.changed.notify_one();
        }
    }

    fn release_unused_blocks(
        &self,
        desired: Option<&DesiredState>,
        mounted: &[(String, VolumeBind)],
    ) {
        if self.stops.is_empty()
            && volume::has_block_owners(&self.volume_data_dir)
            && let Err(error) = volume::release_unused(&self.volume_data_dir, desired, mounted)
        {
            tracing::warn!(error = %format!("{error:#}"), "could not release unused block mounts");
        }
    }

    fn keep_redaction_secrets(&mut self, wanted: &[Replica]) {
        let mut changed = false;
        {
            let known = self.shared.telemetry_secrets.lock();
            for replica in wanted {
                if replica.secrets.is_empty()
                    || self.secrets.get(&replica.replica_id).is_some_and(|values| {
                        replica.secrets.iter().all(|wanted| {
                            values
                                .iter()
                                .any(|v| v.name == wanted.name && v.version == wanted.version)
                        })
                    })
                {
                    continue;
                }
                let Some(values) = known.get(&replica.replica_id) else {
                    continue;
                };
                let values: Option<Vec<_>> = replica
                    .secrets
                    .iter()
                    .map(|wanted| {
                        values
                            .iter()
                            .find(|v| v.name == wanted.name && v.version == wanted.version)
                            .cloned()
                    })
                    .collect();
                if let Some(values) = values {
                    self.secrets.insert(replica.replica_id.clone(), values);
                    changed = true;
                }
            }
        }
        if changed && secrets::store(&self.data_dir, &self.cache_key, &self.secrets).is_err() {
            tracing::warn!("could not keep app redaction secrets in the encrypted cache");
        }
    }

    fn prune_telemetry(&mut self, wanted: &[Replica], containers: &[ContainerStatus]) {
        let keep: std::collections::BTreeSet<_> = wanted
            .iter()
            .map(|r| r.replica_id.clone())
            .chain(containers.iter().map(|c| c.id.clone()))
            .collect();
        crate::telemetry_final::prune(&self.shared, &keep);
        let before = self.secrets.len();
        self.secrets.retain(|id, _| keep.contains(id));
        if before != self.secrets.len()
            && secrets::store(&self.data_dir, &self.cache_key, &self.secrets).is_err()
        {
            tracing::warn!("could not persist retired app secret cleanup");
        }
    }

    /// One pass: observe, plan, act, check, report.
    pub async fn pass(&mut self) -> anyhow::Result<()> {
        self.pass_with_network(self.net(), Instant::now()).await
    }

    async fn pass_with_network(&mut self, net: Option<Net>, now: Instant) -> anyhow::Result<()> {
        self.clean_stops(None);
        let desired = self.shared.desired.lock().expect("shared lock").clone();
        crate::telemetry_final::remember(&self.shared, desired.as_ref());
        let wanted: Vec<Replica> = desired
            .as_ref()
            .map(|d| d.replicas.clone())
            .unwrap_or_default();
        self.keep_redaction_secrets(&wanted);
        let mut reports: BTreeMap<String, ReplicaObserved> = BTreeMap::new();
        let mut refusals = Vec::new();
        if wanted.is_empty()
            && self.tracked.is_empty()
            && desired
                .as_ref()
                .is_none_or(|d| d.volume_deletions.is_empty())
            && self.attached.is_empty()
            && self.stops.is_empty()
        {
            let containers = match self.runtime.list().await {
                Ok(containers) => containers,
                Err(_) => {
                    self.publish(Vec::new(), Vec::new(), true);
                    return Ok(());
                }
            };
            self.prune_telemetry(&wanted, &containers);
            self.clean_stops(Some(&containers));
            for container in &containers {
                self.stop(container);
            }
            if containers.is_empty()
                && self.stops.is_empty()
                && volume::has_block_owners(&self.volume_data_dir)
            {
                match self.runtime.mounted_volumes().await {
                    Ok(mounted) => self.release_unused_blocks(desired.as_ref(), &mounted),
                    Err(error) => {
                        tracing::warn!(error = %format!("{error:#}"), "could not inspect block volume holders")
                    }
                }
            }
            self.erase_deleted(desired.as_ref(), &[]);
            self.publish(Vec::new(), Vec::new(), true);
            self.shared.endpoints.0.send_replace(Vec::new());
            return Ok(());
        }
        if let Err(error) = self.runtime.prepare().await {
            let reason = format!("the container runtime is not ready: {error:#}");
            for replica in &wanted {
                reports.insert(
                    replica.replica_id.clone(),
                    report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                        &reason,
                    ),
                );
            }
            self.publish(reports.into_values().collect(), refusals, false);
            return Ok(());
        }
        let containers = self.runtime.list().await?;
        self.clean_stops(Some(&containers));
        self.prune_telemetry(&wanted, &containers);
        let mounted = if wanted.iter().any(|r| !r.volumes.is_empty())
            || desired
                .as_ref()
                .is_some_and(|d| !d.volume_deletions.is_empty())
            || volume::has_block_owners(&self.volume_data_dir)
        {
            self.runtime.mounted_volumes().await?
        } else {
            Vec::new()
        };
        let wanted_ids: HashSet<&str> = wanted.iter().map(|r| r.replica_id.as_str()).collect();
        for container in &containers {
            if !wanted_ids.contains(container.id.as_str()) {
                self.stop(container);
                reports.insert(
                    container.id.clone(),
                    ReplicaObserved {
                        replica_id: container.id.clone(),
                        state: ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING.into(),
                        ..Default::default()
                    },
                );
            }
        }
        self.tracked
            .retain(|id, _| wanted_ids.contains(id.as_str()));
        let before = self.secrets.len();
        self.secrets
            .retain(|id, _| wanted_ids.contains(id.as_str()));
        if self.secrets.len() != before
            && let Err(error) = secrets::store(&self.data_dir, &self.cache_key, &self.secrets)
        {
            tracing::warn!(error = %format!("{error:#}"), "could not keep the secrets cache");
        }
        let mut runtime_ready = true;
        let mut probes = Vec::new();
        let mut forward = Vec::new();
        for replica in &wanted {
            let id = replica.replica_id.clone();
            if (!replica.volumes.is_empty() || replica.exclusive || replica.stopping)
                && (replica.stopping
                    || replica.state.as_known() == Some(ReplicaState::REPLICA_STATE_DRAINING))
            {
                let since = *self
                    .tracked
                    .entry(id.clone())
                    .or_default()
                    .draining_since
                    .get_or_insert(now);
                let idle = self
                    .shared
                    .drain_idle
                    .lock()
                    .expect("shared lock")
                    .contains(&id);
                if let Some(container) = containers.iter().find(|c| c.id == id) {
                    if idle
                        || now.duration_since(since)
                            >= Duration::from_secs(u64::from(replica.drain_seconds.unwrap_or(30)))
                    {
                        self.stop(container);
                        reports.insert(
                            id,
                            report(
                                replica,
                                ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING,
                                "",
                            ),
                        );
                    } else {
                        reports.insert(
                            id,
                            report(
                                replica,
                                ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING,
                                "finishing in-flight requests before stopping",
                            ),
                        );
                    }
                } else if self.stopping(&id) {
                    reports.insert(
                        id,
                        report(
                            replica,
                            ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING,
                            "",
                        ),
                    );
                } else {
                    reports.insert(
                        id,
                        report(
                            replica,
                            ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED,
                            "",
                        ),
                    );
                }
                continue;
            }
            self.tracked.entry(id.clone()).or_default().draining_since = None;
            if replica.exclusive
                && (wanted
                    .iter()
                    .any(|other| other.replica_id != id && other.app_id == replica.app_id)
                    || containers.iter().any(|container| {
                        container.app_id == replica.app_id
                            && !wanted_ids.contains(container.id.as_str())
                    })
                    || self.stops.iter().any(|(other, stop)| {
                        other != &id && stop.app_id == replica.app_id && !stop.task.is_finished()
                    }))
            {
                let current = containers.iter().find(|c| c.id == id);
                if let Some(container) = current {
                    self.stop(container);
                }
                let state = if current.is_some() || self.stopping(&id) {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING
                } else {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING
                };
                reports.insert(
                    id,
                    report(
                        replica,
                        state,
                        "waiting for the previous exclusive copy to stop",
                    ),
                );
                continue;
            }
            if let Some(reason) = self.policy.refuses(replica) {
                refusals.push(format!("replica {id} of {}: {reason}", replica.app));
                let current = containers.iter().find(|c| c.id == id);
                if let Some(container) = current {
                    self.stop(container);
                }
                let state = if (!replica.volumes.is_empty() || replica.exclusive)
                    && (current.is_some() || self.stopping(&id))
                {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING
                } else {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED
                };
                reports.insert(id, report(replica, state, &reason));
                continue;
            }
            let binds = match volume::prepare(
                &self.volume_data_dir,
                &self.policy.volume_roots,
                &replica.app_id,
                &replica.volumes,
            ) {
                Ok(binds) => binds,
                Err(error) => {
                    let reason = format!("volume access refused: {error:#}");
                    refusals.push(format!("replica {id} of {}: {reason}", replica.app));
                    let current = containers.iter().find(|c| c.id == id);
                    if let Some(container) = current {
                        self.stop(container);
                    }
                    let state = if current.is_some() || self.stopping(&id) {
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING
                    } else {
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED
                    };
                    reports.insert(id, report(replica, state, &reason));
                    continue;
                }
            };
            let shared_writer = binds.iter().any(|bind| {
                wanted.iter().any(|other| {
                    other.replica_id != id
                        && other.volumes.iter().any(|v| {
                            v.volume_id == bind.volume_id
                                || (!v.source.is_empty()
                                    && volume::overlaps(
                                        std::path::Path::new(&v.source),
                                        std::path::Path::new(&bind.source),
                                    ))
                        })
                })
            });
            if shared_writer {
                let reason = "another desired replica holds this writable volume";
                let current = containers.iter().find(|c| c.id == id);
                if let Some(container) = current {
                    self.stop(container);
                }
                let state = if current.is_some() || self.stopping(&id) {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING
                } else {
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED
                };
                reports.insert(id, report(replica, state, reason));
                continue;
            }
            if binds.iter().any(|bind| {
                mounted.iter().any(|(owner, held)| {
                    owner != &id
                        && (bind.volume_id == held.volume_id
                            || volume::overlaps(
                                std::path::Path::new(&bind.source),
                                std::path::Path::new(&held.source),
                            ))
                })
            }) {
                reports.insert(
                    id.clone(),
                    report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                        "waiting for the previous volume writer to stop",
                    ),
                );
                continue;
            }
            let existing = containers.iter().find(|c| c.id == id);
            if self.stopping(&id) {
                reports.insert(
                    id.clone(),
                    report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_STOPPING,
                        "",
                    ),
                );
                continue;
            }
            if existing.is_some_and(|c| c.state == TaskState::Unknown) {
                runtime_ready = false;
                self.tracked.entry(id.clone()).or_default().readiness = Readiness::default();
                reports.insert(
                    id.clone(),
                    report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                        "runtime task state unavailable; waiting to observe its process",
                    ),
                );
                continue;
            }
            let resolver = net.as_ref().map(|n| n.resolver).or_else(|| {
                existing
                    .filter(|c| matches!(c.state, TaskState::Running { .. }))
                    .and_then(|c| c.network_resolver)
            });
            let hash = container_hash(replica, resolver);
            if let Some(container) = existing
                && container.spec_hash != hash
            {
                self.stop(container);
                reports.insert(
                    id.clone(),
                    report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                        "",
                    ),
                );
                continue;
            }
            if existing.is_some()
                && let Some(net) = &net
                && let Err(reason) = self.attach(&id, net).await
            {
                tracing::warn!(replica = %id, %reason, "could not give a running replica its address again");
            }
            match existing.map(|c| &c.state) {
                Some(TaskState::Unknown) => {
                    unreachable!("unknown task state is handled before spec reconciliation")
                }
                None => {
                    let waiting = self
                        .tracked
                        .get(&id)
                        .filter(|t| t.recreate_at.is_some_and(|at| now < at))
                        .map(|t| start_failed(replica, t));
                    let state = match waiting {
                        Some(state) => state,
                        None => self.start(replica, binds.clone(), now, net.as_ref()).await,
                    };
                    reports.insert(id.clone(), state);
                }
                Some(TaskState::Created) => {
                    let tracked = self.tracked.entry(id.clone()).or_default();
                    if tracked.recreate_at.is_some_and(|at| now < at) {
                        reports.insert(id.clone(), start_failed(replica, tracked));
                        continue;
                    }
                    tracked.started = Some(now);
                    let state = match self
                        .runtime
                        .restart_with_volumes(&id, &binds, &self.policy.volume_roots)
                        .await
                    {
                        Ok(()) => report(
                            replica,
                            ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                            "",
                        ),
                        Err(error) => match self.runtime.remove_stopped(&id).await {
                            Ok(true) => {
                                self.detach(&id);
                                let tracked = self.tracked.entry(id.clone()).or_default();
                                tracked.start_failures += 1;
                                let wait = backoff(tracked.start_failures);
                                tracked.recreate_at = Some(now + wait);
                                tracked.start_failure =
                                    format!("its process could not start: {error:#}");
                                tracing::warn!(
                                    replica = %id,
                                    error = %format!("{error:#}"),
                                    failures = tracked.start_failures,
                                    wait_s = wait.as_secs(),
                                    "could not start a replica's process in its container; creating the container again after its back-off"
                                );
                                start_failed(replica, tracked)
                            }
                            outcome => {
                                runtime_ready = false;
                                tracing::warn!(
                                    replica = %id,
                                    error = %format!("{error:#}"),
                                    cleanup = ?outcome,
                                    "could not confirm process recovery; retaining its container"
                                );
                                report(
                                    replica,
                                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                                    "runtime process recovery is uncertain; waiting to observe it",
                                )
                            }
                        },
                    };
                    reports.insert(id.clone(), state);
                }
                Some(TaskState::Running { .. }) => {
                    let tracked = self.tracked.entry(id.clone()).or_default();
                    let started = *tracked.started.get_or_insert(now);
                    tracked.restart_at = None;
                    tracked.stays_exited = false;
                    if now.duration_since(started) >= BACKOFF_RESET {
                        tracked.exits_since_reset = 0;
                        tracked.start_failures = 0;
                    }
                    match probe_of(replica) {
                        None => {
                            forward.push(id.clone());
                            if !tracked.readiness.ready {
                                tracked.readiness = Readiness {
                                    ready: true,
                                    since: Some(now),
                                    ..Readiness::default()
                                };
                            }
                        }
                        Some((probe, interval, timeout)) => {
                            if matches!(probe, Probe::Exec { .. }) {
                                forward.push(id.clone());
                            }
                            let due = tracked
                                .readiness
                                .last_probe
                                .is_none_or(|at| now.duration_since(at) >= interval);
                            if due {
                                tracked.readiness.last_probe = Some(now);
                                let address = self.attached.get(&id).copied();
                                probes.push((id.clone(), probe, timeout, address));
                            }
                        }
                    }
                    reports.insert(id.clone(), ReplicaObserved::default());
                }
                Some(TaskState::Exited { code, .. }) => {
                    let code = *code;
                    let tracked = self.tracked.entry(id.clone()).or_default();
                    if tracked.restart_at.is_none() && !tracked.stays_exited {
                        tracked.exits_since_reset += 1;
                        tracked.last_exit_code = code;
                        tracked.readiness = Readiness {
                            reason: format!("its process exited with code {code}"),
                            ..Readiness::default()
                        };
                        if stays_exited(replica, code, tracked.restarts) {
                            tracked.stays_exited = true;
                            tracing::info!(replica = %id, code, "a replica exited; its restart policy keeps it exited");
                        } else {
                            let wait = backoff(tracked.exits_since_reset);
                            tracked.restart_at = Some(now + wait);
                            tracing::info!(replica = %id, code, wait_s = wait.as_secs(), "a replica exited; restarting after its back-off");
                        }
                    }
                    if tracked.restart_at.is_some_and(|at| now >= at) {
                        match self
                            .runtime
                            .restart_with_volumes(&id, &binds, &self.policy.volume_roots)
                            .await
                        {
                            Ok(()) => {
                                let tracked = self.tracked.entry(id.clone()).or_default();
                                tracked.restarts += 1;
                                tracked.restart_at = None;
                                tracked.started = Some(now);
                            }
                            Err(error) => {
                                tracing::warn!(replica = %id, error = %format!("{error:#}"), "could not restart a replica");
                            }
                        }
                    }
                    reports.insert(
                        id.clone(),
                        report(
                            replica,
                            ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED,
                            "",
                        ),
                    );
                }
            }
        }
        let results = futures_join(
            probes
                .into_iter()
                .map(|(id, probe, timeout, address)| {
                    let runtime = self.runtime.clone();
                    async move {
                        let mut ipv4_only = false;
                        let result = match address {
                            None => runtime.probe(&id, &probe, timeout).await,
                            Some(_) if matches!(probe, Probe::Exec { .. }) => {
                                runtime.probe(&id, &probe, timeout).await
                            }
                            Some(address) => {
                                let result = crate::probe::run_at(
                                    IpAddr::V6(address),
                                    probe.clone(),
                                    timeout,
                                )
                                .await;
                                match result {
                                    Err(reason)
                                        if runtime.probe(&id, &probe, timeout).await.is_ok() =>
                                    {
                                        ipv4_only = true;
                                        Err(format!(
                                            "it answers only on IPv4 inside its container ({reason} on its address {address}); forwarding its address to it"
                                        ))
                                    }
                                    other => other,
                                }
                            }
                        };
                        (id, result, ipv4_only)
                    }
                })
                .collect(),
        )
        .await;
        for (id, result, ipv4_only) in results {
            if ipv4_only {
                forward.push(id.clone());
            }
            let threshold = wanted
                .iter()
                .find(|r| r.replica_id == id)
                .map_or(FAILURES_BEFORE_UNREADY, failures_before_unready);
            let tracked = self.tracked.entry(id).or_default();
            let readiness = &mut tracked.readiness;
            match result {
                Ok(()) => {
                    readiness.failures = 0;
                    readiness.reason.clear();
                    if !readiness.ready {
                        readiness.ready = true;
                        readiness.since = Some(Instant::now());
                    }
                }
                Err(reason) => {
                    readiness.failures += 1;
                    readiness.reason = reason;
                    if readiness.failures >= threshold || !readiness.ready {
                        readiness.ready = false;
                        readiness.since = None;
                    }
                }
            }
        }
        for replica in &wanted {
            let Some(observed) = reports.get_mut(&replica.replica_id) else {
                continue;
            };
            let tracked = self.tracked.get(&replica.replica_id);
            if observed.replica_id.is_empty() {
                *observed = report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING,
                    "",
                );
                if let Some(tracked) = tracked {
                    observed.ready = tracked.readiness.ready;
                    observed.ready_for_ms = tracked
                        .readiness
                        .since
                        .map_or(0, |since| since.elapsed().as_millis() as u64);
                    observed.reason = tracked.readiness.reason.clone();
                }
            }
            observed.applied_generation = desired.as_ref().map_or(0, |d| d.generation);
            observed.operation_id = replica.operation_id.clone();
            if let Some(tracked) = tracked {
                observed.restarts = tracked.restarts;
                observed.last_exit_code = tracked.last_exit_code;
                if observed.state.as_known()
                    == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED)
                    && observed.reason.is_empty()
                {
                    observed.reason = tracked.readiness.reason.clone();
                }
            }
        }
        let running: Vec<String> = wanted
            .iter()
            .map(|replica| replica.replica_id.clone())
            .filter(|id| {
                !forward.contains(id)
                    && self.attached.contains_key(id)
                    && !self.stopping(id)
                    && containers.iter().any(|container| {
                        container.id == *id && matches!(container.state, TaskState::Running { .. })
                    })
            })
            .collect();
        forward.extend(running);
        for id in forward {
            if let Some(replica) = wanted.iter().find(|r| r.replica_id == id) {
                self.forward_ipv4(replica).await;
            }
        }
        let known: Vec<String> = self.attached.keys().cloned().collect();
        for id in known {
            if !wanted_ids.contains(id.as_str())
                && !containers.iter().any(|c| c.id == id)
                && !self.stopping(&id)
            {
                self.detach(&id);
            }
        }
        let mut endpoints: Vec<ReplicaEndpoint> = Vec::new();
        for replica in &wanted {
            if self
                .stops
                .get(&replica.replica_id)
                .is_some_and(|stop| stop.network.lock().expect("stop network lock").is_none())
            {
                continue;
            }
            let address = match self.attached.get(&replica.replica_id) {
                Some(address) => Some(IpAddr::V6(*address)),
                None => self.runtime.address(&replica.replica_id).await,
            };
            let Some(address) = address else {
                continue;
            };
            endpoints.push(ReplicaEndpoint {
                replica_id: replica.replica_id.clone(),
                app: replica.app.clone(),
                address,
                ports: replica
                    .ports
                    .iter()
                    .filter_map(|p| {
                        Some(EndpointPort {
                            name: p.name.clone(),
                            port: u16::try_from(p.port).ok()?,
                            protocol: p.protocol.clone(),
                        })
                    })
                    .collect(),
                ready: !self.stopping(&replica.replica_id)
                    && !replica.stopping
                    && replica.state.as_known() != Some(ReplicaState::REPLICA_STATE_DRAINING)
                    && self
                        .tracked
                        .get(&replica.replica_id)
                        .is_some_and(|t| t.readiness.ready),
                draining: self.stopping(&replica.replica_id)
                    || replica.stopping
                    || replica.state.as_known() == Some(ReplicaState::REPLICA_STATE_DRAINING),
            });
        }
        for mut endpoint in self.shared.endpoints.0.borrow().iter().cloned() {
            if !wanted_ids.contains(endpoint.replica_id.as_str())
                && self.attached.contains_key(&endpoint.replica_id)
                && self.stopping(&endpoint.replica_id)
            {
                endpoint.ready = false;
                endpoint.draining = true;
                endpoints.push(endpoint);
            }
        }
        self.shared.endpoints.0.send_if_modified(|current| {
            let changed = *current != endpoints;
            if changed {
                *current = endpoints;
            }
            changed
        });
        self.release_unused_blocks(desired.as_ref(), &mounted);
        self.publish(reports.into_values().collect(), refusals, runtime_ready);
        self.erase_deleted(desired.as_ref(), &mounted);
        Ok(())
    }

    async fn start(
        &mut self,
        replica: &Replica,
        volumes: Vec<VolumeBind>,
        now: Instant,
        net: Option<&Net>,
    ) -> ReplicaObserved {
        let id = replica.replica_id.clone();
        let Some(image) = replica.image.as_option() else {
            return report(
                replica,
                ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                "no image",
            );
        };
        if let Some((reason, at)) = self.tracked.get(&id).and_then(|t| t.failed.clone())
            && now.duration_since(at) < RETRY_FAILED
        {
            return report(
                replica,
                ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                &reason,
            );
        }
        let values = match self.secret_values(replica).await {
            Ok(values) => values,
            Err(reason) => {
                self.tracked.entry(id).or_default().failed = Some((reason.clone(), now));
                return report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                    &reason,
                );
            }
        };
        let spec = match spec(replica, &values, net, volumes, &self.policy.volume_roots) {
            Ok(spec) => spec,
            Err(reason) => {
                return report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED,
                    &reason,
                );
            }
        };
        let digest = image.digest.clone();
        if let Some(handle) = self.pulls.get(&digest) {
            if !handle.is_finished() {
                return report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_PULLING,
                    "",
                );
            }
            let handle = self.pulls.remove(&digest).expect("the pull just looked at");
            match handle.await {
                Ok(Ok(())) => {}
                Ok(Err(reason)) => {
                    self.pull_failed.insert(digest.clone(), (reason, now));
                }
                Err(error) => {
                    self.pull_failed
                        .insert(digest.clone(), (format!("the pull stopped: {error}"), now));
                }
            }
        }
        if let Some((reason, at)) = self.pull_failed.get(&digest).cloned() {
            if now.duration_since(at) < RETRY_FAILED {
                return report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_PULLING,
                    &format!("could not fetch its image: {reason}"),
                );
            }
            self.pull_failed.remove(&digest);
        }
        match self.runtime.has_image(&spec.image).await {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                let runtime = self.runtime.clone();
                let image = spec.image.clone();
                let credential = self.pull_credential(replica).await;
                tracing::info!(
                    image = %image.reference,
                    with_login = credential.is_some(),
                    "pulling an image"
                );
                self.pulls.insert(
                    digest,
                    tokio::spawn(async move {
                        let authorization = match &credential {
                            Some(credential) => {
                                let http =
                                    crate::join::http_client().map_err(|e| format!("{e:#}"))?;
                                crate::registry_login::authorization(
                                    &http,
                                    credential,
                                    &image.reference,
                                    &image.digest,
                                )
                                .await
                                .map_err(|e| {
                                    format!("could not log in to {}: {e:#}", credential.host)
                                })?
                            }
                            None => None,
                        };
                        runtime
                            .pull(&image, authorization.as_deref())
                            .await
                            .map_err(|e| format!("{e:#}"))
                    }),
                );
                return report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_PULLING,
                    "",
                );
            }
        }
        let mut spec = spec;
        if let Some(net) = net {
            match self.attach(&id, net).await {
                Ok(Some(_)) => {}
                Ok(None) => spec.resolv_conf = None,
                Err(reason) => {
                    self.tracked.entry(id).or_default().failed = Some((reason.clone(), now));
                    return report(
                        replica,
                        ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                        &reason,
                    );
                }
            }
        }
        match self.runtime.create(&spec).await {
            Ok(()) => {
                tracing::info!(replica = %id, app = %replica.app, release = replica.release, "started a replica");
                let tracked = self.tracked.entry(id).or_default();
                tracked.started = Some(now);
                tracked.failed = None;
                report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING,
                    "",
                )
            }
            Err(error) => {
                let reason = format!("could not start it: {error:#}");
                tracing::warn!(replica = %id, %reason, "could not create a replica");
                self.tracked.entry(id).or_default().failed = Some((reason.clone(), now));
                report(
                    replica,
                    ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED,
                    &reason,
                )
            }
        }
    }

    fn publish(
        &mut self,
        reports: Vec<ReplicaObserved>,
        refusals: Vec<String>,
        runtime_ready: bool,
    ) {
        let changed = reports.len() != self.last_reports.len()
            || reports.iter().zip(&self.last_reports).any(|(a, b)| {
                a.replica_id != b.replica_id
                    || a.state != b.state
                    || a.ready != b.ready
                    || a.restarts != b.restarts
            });
        *self.shared.reports.lock().expect("shared lock") = reports.clone();
        *self.shared.refusals.lock().expect("shared lock") = refusals;
        self.last_reports = reports;
        let runtime_changed = self
            .shared
            .runtime_ready
            .swap(runtime_ready, Ordering::Relaxed)
            != runtime_ready;
        if changed || runtime_changed {
            self.shared.changed.notify_one();
        }
    }
}

async fn futures_join<F: std::future::Future + Send + 'static>(futures: Vec<F>) -> Vec<F::Output>
where
    F::Output: Send + 'static,
{
    let handles: Vec<JoinHandle<F::Output>> = futures.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(output) = handle.await {
            out.push(output);
        }
    }
    out
}

fn report(replica: &Replica, state: ReplicaObservedState, reason: &str) -> ReplicaObserved {
    ReplicaObserved {
        replica_id: replica.replica_id.clone(),
        state: state.into(),
        reason: reason.chars().take(500).collect(),
        ..Default::default()
    }
}

/// Stops every container in parallel, each with its own grace: what the
/// agent does when the system shuts down, so `systemd-shutdown` never waits
/// on apps that ignore `SIGTERM` as PID 1 (apps.md §7.3 rule 3).
pub async fn stop_all<C: ContainerRuntime + 'static>(runtime: Arc<C>) -> anyhow::Result<usize> {
    let containers = runtime.list().await?;
    let count = containers.len();
    let stops: Vec<_> = containers
        .into_iter()
        .map(|c| {
            let runtime = runtime.clone();
            async move { runtime.remove(&c.id, &c.stop_signal, c.stop_grace).await }
        })
        .collect();
    for result in futures_join(stops).await {
        if let Err(error) = result {
            tracing::warn!(error = %format!("{error:#}"), "could not stop a replica at shutdown");
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use grund_proto::grund::agent::v1::{Image, ReplicaCheck, SecretRef};

    use super::*;
    use crate::simulated::SimulatedContainers;

    #[derive(Default)]
    struct RecoveryRuntime(tokio::sync::Mutex<RecoveryState>, Notify, Notify);

    #[derive(Default)]
    struct RecoveryState {
        container: Option<ContainerStatus>,
        next_pid: u32,
        creates: u32,
        restarts: u32,
        removes: u32,
        recovery_error_after_created_list: bool,
        hold_removal: bool,
        removal_error: bool,
    }

    impl ContainerRuntime for RecoveryRuntime {
        async fn capabilities(&self) -> crate::runtime::AppsCapabilities {
            crate::runtime::AppsCapabilities {
                apps: true,
                ..Default::default()
            }
        }

        async fn prepare(&self) -> anyhow::Result<()> {
            Ok(())
        }

        async fn has_image(&self, _: &ImageRef) -> anyhow::Result<bool> {
            Ok(true)
        }

        async fn pull(&self, _: &ImageRef, _: Option<&str>) -> anyhow::Result<()> {
            Ok(())
        }

        async fn create(&self, spec: &ContainerSpec) -> anyhow::Result<()> {
            let mut state = self.0.lock().await;
            anyhow::ensure!(state.container.is_none(), "the container already exists");
            state.next_pid += 1;
            state.creates += 1;
            state.container = Some(ContainerStatus {
                id: spec.id.clone(),
                spec_hash: spec.spec_hash.clone(),
                app_id: spec.labels.get(APP_ID_LABEL).cloned().unwrap_or_default(),
                network_resolver: spec.resolv_conf.as_deref().and_then(|conf| {
                    conf.lines()
                        .find_map(|line| line.strip_prefix("nameserver ")?.trim().parse().ok())
                }),
                state: TaskState::Running {
                    pid: state.next_pid,
                },
                stop_signal: spec.stop_signal.clone(),
                stop_grace: spec.stop_grace,
            });
            Ok(())
        }

        async fn restart(&self, id: &str) -> anyhow::Result<()> {
            let mut state = self.0.lock().await;
            anyhow::ensure!(
                state.container.as_ref().is_some_and(|c| c.id == id),
                "the container does not exist"
            );
            if state.recovery_error_after_created_list {
                state.recovery_error_after_created_list = false;
                anyhow::bail!("runtime task inspection unavailable");
            }
            state.next_pid += 1;
            state.restarts += 1;
            let pid = state.next_pid;
            state.container.as_mut().unwrap().state = TaskState::Running { pid };
            Ok(())
        }

        async fn remove(&self, id: &str, _: &str, _: Duration) -> anyhow::Result<()> {
            let hold = {
                let mut state = self.0.lock().await;
                if state
                    .container
                    .as_ref()
                    .is_some_and(|container| container.id == id)
                {
                    state.removes += 1;
                }
                state.hold_removal
            };
            self.1.notify_one();
            if hold {
                self.2.notified().await;
            }
            let mut state = self.0.lock().await;
            if state.removal_error {
                self.1.notify_one();
                anyhow::bail!("runtime removal failed while the process is still running");
            }
            if state.container.as_ref().is_some_and(|c| c.id == id) {
                state.container = None;
            }
            Ok(())
        }

        async fn remove_stopped(&self, id: &str) -> anyhow::Result<bool> {
            let mut state = self.0.lock().await;
            if state.container.as_ref().is_some_and(|container| {
                container.id == id
                    && matches!(
                        container.state,
                        TaskState::Running { .. } | TaskState::Unknown
                    )
            }) {
                return Ok(false);
            }
            if state
                .container
                .as_ref()
                .is_some_and(|container| container.id == id)
            {
                state.removes += 1;
                state.container = None;
            }
            Ok(true)
        }

        async fn list(&self) -> anyhow::Result<Vec<ContainerStatus>> {
            let state = self.0.lock().await;
            let mut containers: Vec<_> = state.container.iter().cloned().collect();
            if state.recovery_error_after_created_list
                && let Some(container) = containers.first_mut()
            {
                container.state = TaskState::Created;
            }
            Ok(containers)
        }

        async fn probe(&self, _: &str, _: &Probe, _: Duration) -> Result<(), String> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn recovery_errors_never_remove_a_task_that_started_after_observation() {
        let (mut apps, shared, dir) = recovery_harness("recovery-error").await;
        let before = apps.runtime.list().await.unwrap().remove(0);
        apps.runtime
            .0
            .lock()
            .await
            .recovery_error_after_created_list = true;
        let began = Instant::now();
        apps.pass_with_network(Some(network()), began)
            .await
            .unwrap();
        for (_, stop) in apps.stops.drain() {
            stop.task.await.unwrap();
        }
        assert_eq!(
            apps.runtime.list().await.unwrap().as_slice(),
            std::slice::from_ref(&before)
        );
        assert_eq!(
            state_of(&shared, "r1").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING)
        );
        apps.pass_with_network(Some(network()), began + Duration::from_secs(1))
            .await
            .unwrap();
        let after = apps.runtime.list().await.unwrap().remove(0);
        assert_eq!(pid(&after), pid(&before));
        assert!(state_of(&shared, "r1").1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn network() -> Net {
        Net {
            mesh: Mesh::new(
                iroh::SecretKey::from_bytes(&[7; 32]).public(),
                grund_net::mesh::MeshConfig {
                    tun_name: "grund-test".into(),
                    relays: Vec::new(),
                    local_project: false,
                },
            ),
            prefix: "fd12:3456:789a::".parse().unwrap(),
            slot: 1,
            resolver: "fd12:3456:789a:1::53".parse().unwrap(),
        }
    }

    async fn recovery_harness(name: &str) -> (Apps<RecoveryRuntime>, Arc<Shared>, PathBuf) {
        let (_, shared, dir) = harness(name);
        let runtime = Arc::new(RecoveryRuntime::default());
        let replica = replica("r1", &[]);
        runtime
            .create(&spec(&replica, &[], Some(&network()), Vec::new(), &[]).unwrap())
            .await
            .unwrap();
        set(&shared, vec![replica]);
        let apps = Apps::new(
            runtime,
            None,
            shared.clone(),
            Policy::default(),
            dir.clone(),
            &[9; 32],
        );
        (apps, shared, dir)
    }

    async fn stopping_harness(
        name: &str,
        wanted: bool,
        grace: Duration,
    ) -> (Apps<RecoveryRuntime>, Arc<Shared>, PathBuf) {
        let (mut apps, shared, dir) = recovery_harness(name).await;
        {
            let mut state = apps.runtime.0.lock().await;
            state.hold_removal = true;
            state.container.as_mut().unwrap().stop_grace = grace;
        }
        let address = replica_address(network().prefix, 1, "r1");
        apps.attached.insert("r1".into(), address);
        apps.netns_of
            .insert("r1".into(), "/proc/self/ns/net".into());
        shared.endpoints.0.send_replace(vec![ReplicaEndpoint {
            replica_id: "r1".into(),
            app: "web".into(),
            address: IpAddr::V6(address),
            ports: Vec::new(),
            ready: true,
            draining: false,
        }]);
        if wanted {
            let mut copy = replica("r1", &[]);
            copy.state = ReplicaState::REPLICA_STATE_DRAINING.into();
            copy.stopping = true;
            copy.drain_seconds = Some(0);
            set(&shared, vec![copy]);
        } else {
            set(&shared, Vec::new());
        }
        apps.pass().await.unwrap();
        apps.runtime.1.notified().await;
        (apps, shared, dir)
    }

    #[tokio::test]
    async fn stopping_copies_keep_their_network_until_runtime_removal_finishes() {
        for wanted in [false, true] {
            let (mut apps, shared, dir) = stopping_harness(
                if wanted {
                    "wanted-stop-network"
                } else {
                    "unwanted-stop-network"
                },
                wanted,
                Duration::from_secs(30),
            )
            .await;
            for _ in 0..3 {
                apps.pass().await.unwrap();
                assert!(apps.attached.contains_key("r1"));
                assert!(apps.netns_of.contains_key("r1"));
                let stop = &apps.stops["r1"];
                assert!(stop.network.lock().unwrap().is_some());
                assert!(!stop.task.is_finished());
                let endpoints = shared.endpoints.0.borrow();
                assert_eq!(endpoints.len(), 1);
                assert!(endpoints[0].draining);
                assert!(!endpoints[0].ready);
            }
            assert_eq!(apps.runtime.0.lock().await.removes, 1);
            apps.runtime.2.notify_one();
            (&mut apps.stops.get_mut("r1").unwrap().task).await.unwrap();
            apps.pass().await.unwrap();
            assert!(!apps.attached.contains_key("r1"));
            assert!(!apps.netns_of.contains_key("r1"));
            assert!(apps.stops.is_empty());
            assert!(shared.endpoints.0.borrow().is_empty());
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn an_exited_stopping_process_releases_its_network_before_runtime_cleanup() {
        let (mut apps, shared, dir) =
            stopping_harness("exited-stop-network", true, Duration::from_secs(30)).await;
        apps.runtime
            .0
            .lock()
            .await
            .container
            .as_mut()
            .unwrap()
            .state = TaskState::Exited {
            code: 0,
            exited_at_unix_ms: 0,
        };
        apps.pass().await.unwrap();
        assert!(!apps.attached.contains_key("r1"));
        assert!(!apps.netns_of.contains_key("r1"));
        assert!(apps.stops["r1"].network.lock().unwrap().is_none());
        assert!(!apps.stops["r1"].task.is_finished());
        assert!(shared.endpoints.0.borrow().is_empty());
        apps.runtime.2.notify_one();
        (&mut apps.stops.get_mut("r1").unwrap().task).await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stop_grace_bounds_network_retention_even_if_the_apps_loop_shuts_down() {
        for shutdown in [false, true] {
            let (mut apps, shared, dir) = stopping_harness(
                if shutdown {
                    "shutdown-stop-network"
                } else {
                    "grace-stop-network"
                },
                true,
                Duration::from_millis(50),
            )
            .await;
            let held_network = Arc::downgrade(&apps.stops["r1"].network);
            let runtime = apps.runtime.clone();
            if shutdown {
                drop(apps);
            } else {
                tokio::time::timeout(Duration::from_secs(5), shared.document.notified())
                    .await
                    .unwrap();
                assert!(apps.stops["r1"].network.lock().unwrap().is_none());
                apps.pass().await.unwrap();
                assert!(!apps.attached.contains_key("r1"));
                assert!(!apps.netns_of.contains_key("r1"));
                assert!(!apps.stops["r1"].task.is_finished());
                assert!(shared.endpoints.0.borrow().is_empty());
                runtime.2.notify_one();
                (&mut apps.stops.get_mut("r1").unwrap().task).await.unwrap();
            }
            if shutdown {
                assert!(held_network.upgrade().unwrap().lock().unwrap().is_some());
                tokio::time::timeout(Duration::from_secs(5), shared.document.notified())
                    .await
                    .unwrap();
                assert!(held_network.upgrade().unwrap().lock().unwrap().is_none());
                runtime.2.notify_one();
                tokio::time::timeout(Duration::from_secs(5), shared.document.notified())
                    .await
                    .unwrap();
                assert!(held_network.upgrade().is_none());
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn a_failed_stop_preserves_network_until_exit_or_the_original_grace() {
        for outcome in ["exit", "grace", "shutdown"] {
            let (mut apps, shared, dir) = stopping_harness(
                &format!("failed-stop-network-{outcome}"),
                true,
                Duration::from_millis(100),
            )
            .await;
            let runtime = apps.runtime.clone();
            runtime.0.lock().await.removal_error = true;
            runtime.2.notify_one();
            runtime.1.notified().await;
            assert!(!apps.stops["r1"].task.is_finished());
            assert!(apps.stops["r1"].network.lock().unwrap().is_some());
            apps.pass().await.unwrap();
            assert!(apps.attached.contains_key("r1"));
            assert!(apps.netns_of.contains_key("r1"));
            assert_eq!(runtime.0.lock().await.removes, 1);
            if outcome == "exit" {
                runtime.0.lock().await.container = None;
                apps.pass().await.unwrap();
                assert!(!apps.attached.contains_key("r1"));
                assert!(!apps.netns_of.contains_key("r1"));
                assert!(apps.stops["r1"].network.lock().unwrap().is_none());
                assert!(shared.endpoints.0.borrow().is_empty());
            }
            let network = Arc::downgrade(&apps.stops["r1"].network);
            if outcome == "shutdown" {
                drop(apps);
                assert!(network.upgrade().unwrap().lock().unwrap().is_some());
                tokio::time::timeout(Duration::from_secs(5), shared.document.notified())
                    .await
                    .unwrap();
                assert!(network.upgrade().is_none());
            } else {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    &mut apps.stops.get_mut("r1").unwrap().task,
                )
                .await
                .unwrap()
                .unwrap();
                assert!(network.upgrade().unwrap().lock().unwrap().is_none());
                apps.clean_stops(None);
                assert!(!apps.attached.contains_key("r1"));
                assert!(!apps.netns_of.contains_key("r1"));
                assert!(network.upgrade().is_none());
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    fn pid(status: &ContainerStatus) -> u32 {
        match status.state {
            TaskState::Running { pid } => pid,
            ref state => panic!("expected a running process, got {state:?}"),
        }
    }

    #[tokio::test]
    async fn an_unavailable_required_runtime_never_reports_update_readiness() {
        let (_, shared, dir) = harness("update-runtime-health");
        let mut apps = Apps::new(
            Arc::new(crate::runtime::NoContainers),
            None,
            shared.clone(),
            Policy::default(),
            dir.clone(),
            &[9; 32],
        );
        set(&shared, vec![replica("required", &[])]);
        apps.pass().await.unwrap();
        assert!(!shared.runtime_ready.load(Ordering::Relaxed));
        assert_eq!(
            state_of(&shared, "required").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED)
        );
        set(&shared, Vec::new());
        apps.pass().await.unwrap();
        assert!(shared.runtime_ready.load(Ordering::Relaxed));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_back_off_is_the_kubelets_but_the_first_restart_is_at_once() {
        let schedule: Vec<u64> = (1..=9).map(|n| backoff(n).as_secs()).collect();
        assert_eq!(schedule, vec![0, 10, 20, 40, 80, 160, 300, 300, 300]);
        assert_eq!(backoff(64), BACKOFF_CAP);
    }

    fn replica(id: &str, env: &[(&str, &str)]) -> Replica {
        Replica {
            replica_id: id.into(),
            app: "web".into(),
            release: 1,
            image: buffa::MessageField::from(Image {
                reference: "traefik/whoami:v1.10".into(),
                digest: format!("sha256:{}", "e".repeat(64)),
                ..Default::default()
            }),
            env: env
                .iter()
                .map(|(n, v)| grund_proto::grund::agent::v1::EnvVar {
                    name: n.to_string(),
                    value: v.to_string(),
                    ..Default::default()
                })
                .collect(),
            memory_mib: 64,
            cpu_millis: 100,
            check: buffa::MessageField::from(ReplicaCheck {
                kind: Some(replica_check::Kind::HttpPath("/".into())),
                port: 80,
                interval_ms: 500,
                timeout_ms: 100,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn forwarded(apps: &Apps<SimulatedContainers>) -> Vec<u16> {
        let mut ports: Vec<u16> = apps
            .forwards
            .get("r1")
            .into_iter()
            .flatten()
            .map(|forward| forward.port)
            .collect();
        ports.sort();
        ports
    }

    #[tokio::test]
    async fn a_declared_port_that_starts_listening_after_the_probed_one_is_forwarded_later() {
        let (mut apps, shared, dir) = harness("late-ipv4-port");
        let probed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let probed_port = probed.local_addr().unwrap().port();
        let late_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut both = [probed_port, late_port];
        both.sort();
        let mut copy = replica("r1", &[]);
        copy.ports = [probed_port, late_port]
            .into_iter()
            .map(|port| grund_proto::grund::agent::v1::Port {
                port: port.into(),
                protocol: "tcp".into(),
                ..Default::default()
            })
            .collect();
        copy.check = buffa::MessageField::from(ReplicaCheck {
            kind: Some(replica_check::Kind::Tcp(true)),
            port: probed_port.into(),
            interval_ms: 500,
            timeout_ms: 100,
            ..Default::default()
        });
        set(&shared, vec![copy.clone()]);
        apps.pass().await.unwrap();
        apps.attached.insert("r1".into(), Ipv6Addr::LOCALHOST);
        apps.netns_of
            .insert("r1".into(), "/proc/self/ns/net".into());
        apps.forward_ipv4(&copy).await;
        assert_eq!(forwarded(&apps), [probed_port]);
        assert!(apps.forward_retry.contains_key("r1"));

        let late = tokio::net::TcpListener::bind(("127.0.0.1", late_port))
            .await
            .unwrap();
        apps.pass().await.unwrap();
        assert_eq!(
            forwarded(&apps),
            [probed_port],
            "retries wait FORWARD_RETRY"
        );
        apps.forward_retry
            .insert("r1".into(), Instant::now() - Duration::from_millis(1));
        apps.pass().await.unwrap();
        assert_eq!(forwarded(&apps), both);
        assert!(!apps.forward_retry.contains_key("r1"));
        let _client = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, late_port))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), late.accept())
            .await
            .unwrap()
            .unwrap();

        let open = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        let before = open();
        for _ in 0..50 {
            apps.forward_ipv4(&copy).await;
        }
        assert_eq!(forwarded(&apps), both);
        assert!(
            open() <= before + 8,
            "{before} open before, {} after",
            open()
        );
        drop(probed);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_ipv4_only_port_is_forwarded_even_when_the_probe_passes_on_ipv6() {
        let (mut apps, shared, dir) = harness("ipv4-port-probe-passes");
        let served = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let served_port = served.local_addr().unwrap().port();
        let client = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let client_port = client.local_addr().unwrap().port();
        let mut copy = replica("r1", &[]);
        copy.ports = [client_port, served_port]
            .into_iter()
            .map(|port| grund_proto::grund::agent::v1::Port {
                port: port.into(),
                protocol: "tcp".into(),
                ..Default::default()
            })
            .collect();
        copy.check = buffa::MessageField::from(ReplicaCheck {
            kind: Some(replica_check::Kind::Tcp(true)),
            port: served_port.into(),
            interval_ms: 500,
            timeout_ms: 100,
            ..Default::default()
        });
        set(&shared, vec![copy]);
        apps.pass().await.unwrap();
        apps.attached.insert("r1".into(), Ipv6Addr::LOCALHOST);
        apps.netns_of
            .insert("r1".into(), "/proc/self/ns/net".into());
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(600)).await;
            apps.pass().await.unwrap();
        }
        assert!(
            apps.tracked["r1"].readiness.ready,
            "the probe passes on IPv6: {:?}",
            apps.tracked["r1"].readiness.reason
        );
        assert_eq!(forwarded(&apps), [client_port]);
        assert_eq!(apps.forward_settled["r1"], [served_port]);
        assert!(!apps.forward_retry.contains_key("r1"));
        let _connection = tokio::net::TcpStream::connect((Ipv6Addr::LOCALHOST, client_port))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), client.accept())
            .await
            .unwrap()
            .unwrap();
        drop(served);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn harness(name: &str) -> (Apps<SimulatedContainers>, Arc<Shared>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("grund-apps-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let shared = Arc::new(Shared::default());
        let apps = Apps::new(
            Arc::new(SimulatedContainers::new(dir.join("runtime"))),
            None,
            shared.clone(),
            Policy::default(),
            dir.clone(),
            &[9; 32],
        );
        (apps, shared, dir)
    }

    fn set(shared: &Shared, replicas: Vec<Replica>) {
        *shared.desired.lock().unwrap() = Some(DesiredState {
            replicas,
            ..Default::default()
        });
    }

    fn state_of(shared: &Shared, id: &str) -> (Option<ReplicaObservedState>, bool, u32) {
        let reports = shared.reports.lock().unwrap();
        let r = reports.iter().find(|r| r.replica_id == id).unwrap();
        (r.state.as_known(), r.ready, r.restarts)
    }

    #[tokio::test]
    async fn a_replica_is_pulled_started_and_ready_and_a_second_pass_changes_nothing() {
        let (mut apps, shared, dir) = harness("start");
        set(&shared, vec![replica("r1", &[])]);
        apps.pass().await.unwrap();
        assert_eq!(
            state_of(&shared, "r1").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_PULLING)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        apps.pass().await.unwrap();
        assert_eq!(
            state_of(&shared, "r1").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING)
        );
        apps.pass().await.unwrap();
        let (state, ready, _) = state_of(&shared, "r1");
        assert_eq!(
            state,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING)
        );
        assert!(ready);
        let before = apps.runtime.list().await.unwrap();
        apps.pass().await.unwrap();
        assert_eq!(apps.runtime.list().await.unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stopping_another_app_keeps_the_exclusive_service_running() {
        let (mut apps, shared, dir) = harness("exclusive-unrelated-stop");
        let mut database = replica("database", &[]);
        database.app_id = "database-app".into();
        database.exclusive = true;
        let mut web = replica("web", &[]);
        web.app_id = "web-app".into();
        let image = web.image.as_option().unwrap();
        apps.runtime
            .pull(
                &ImageRef {
                    reference: image.reference.clone(),
                    digest: image.digest.clone(),
                },
                None,
            )
            .await
            .unwrap();
        set(&shared, vec![database.clone(), web]);
        for _ in 0..3 {
            apps.pass().await.unwrap();
        }
        let before = apps
            .runtime
            .list()
            .await
            .unwrap()
            .into_iter()
            .find(|container| container.id == "database")
            .unwrap();
        assert!(matches!(before.state, TaskState::Running { .. }));
        set(&shared, vec![database]);
        apps.pass().await.unwrap();
        for stop in apps.stops.values_mut() {
            (&mut stop.task).await.unwrap();
        }
        assert_eq!(apps.runtime.list().await.unwrap(), vec![before]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_exclusive_successor_waits_for_its_own_app_to_stop() {
        let (mut apps, shared, dir) = harness("exclusive-own-stop");
        let mut previous = replica("previous", &[]);
        previous.app_id = "writer-app".into();
        previous.exclusive = true;
        let mut successor = previous.clone();
        successor.replica_id = "successor".into();
        successor.release = 2;
        let image = previous.image.as_option().unwrap();
        apps.runtime
            .pull(
                &ImageRef {
                    reference: image.reference.clone(),
                    digest: image.digest.clone(),
                },
                None,
            )
            .await
            .unwrap();
        set(&shared, vec![previous]);
        apps.pass().await.unwrap();
        apps.pass().await.unwrap();
        apps.pass().await.unwrap();
        let before = apps.runtime.list().await.unwrap();
        assert!(matches!(before[0].state, TaskState::Running { .. }));
        set(&shared, vec![successor]);
        apps.pass().await.unwrap();
        assert_eq!(apps.runtime.list().await.unwrap(), before);
        for stop in apps.stops.values_mut() {
            (&mut stop.task).await.unwrap();
        }
        apps.pass().await.unwrap();
        apps.pass().await.unwrap();
        let running = apps.runtime.list().await.unwrap();
        let [running] = running.as_slice() else {
            panic!("the predecessor must be gone before exactly one successor runs");
        };
        assert_eq!(running.id, "successor");
        assert_eq!(running.app_id, "writer-app");
        assert!(matches!(running.state, TaskState::Running { .. }));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_killed_replica_is_restarted_at_once_and_then_after_its_back_off() {
        let (mut apps, shared, dir) = harness("kill");
        set(&shared, vec![replica("r1", &[])]);
        for _ in 0..3 {
            apps.pass().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        std::fs::write(dir.join("runtime/kill/r1"), b"").unwrap();
        apps.pass().await.unwrap();
        apps.pass().await.unwrap();
        let (state, _, restarts) = state_of(&shared, "r1");
        assert_eq!(
            state,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING)
        );
        assert_eq!(restarts, 1);
        std::fs::write(dir.join("runtime/kill/r1"), b"").unwrap();
        apps.pass().await.unwrap();
        apps.pass().await.unwrap();
        let (state, ready, restarts) = state_of(&shared, "r1");
        assert_eq!(
            state,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED)
        );
        assert!(!ready);
        assert_eq!(restarts, 1, "the second restart waits 10 s");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_replica_whose_task_is_gone_after_a_reboot_is_created_again_and_runs() {
        let (mut apps, shared, dir) = harness("lost");
        set(&shared, vec![replica("r1", &[])]);
        for _ in 0..3 {
            apps.pass().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(state_of(&shared, "r1").1, "r1 runs and is ready first");
        std::fs::create_dir_all(dir.join("runtime/lost")).unwrap();
        std::fs::write(dir.join("runtime/lost/r1"), b"").unwrap();
        let mut back = false;
        for _ in 0..20 {
            apps.pass().await.unwrap();
            let (state, ready, _) = state_of(&shared, "r1");
            if state == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING) && ready {
                back = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(back, "r1 never ran again: {:?}", state_of(&shared, "r1"));
        let record = std::fs::read_to_string(dir.join("runtime/containers/r1.json")).unwrap();
        assert!(
            record.contains("\"task_lost\":false"),
            "r1 runs in a container created again: {record}"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_networked_replica_keeps_its_pid_through_a_long_network_loss_and_restoration() {
        let (mut apps, shared, dir) = recovery_harness("netwait").await;
        let before = apps.runtime.list().await.unwrap().remove(0);
        let began = Instant::now();
        for seconds in [0, 61, 601] {
            apps.pass_with_network(None, began + Duration::from_secs(seconds))
                .await
                .unwrap();
            assert_eq!(apps.runtime.list().await.unwrap(), vec![before.clone()]);
            assert_eq!(
                state_of(&shared, "r1"),
                (
                    Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING),
                    true,
                    0,
                )
            );
            assert!(shared.runtime_ready.load(Ordering::Relaxed));
            assert!(apps.stops.is_empty());
        }
        apps.pass_with_network(Some(network()), began + Duration::from_secs(602))
            .await
            .unwrap();
        let after = apps.runtime.list().await.unwrap().remove(0);
        assert_eq!(pid(&after), pid(&before));
        assert_eq!(after, before);
        assert!(state_of(&shared, "r1").1);
        assert!(apps.stops.is_empty());
        {
            let state = apps.runtime.0.lock().await;
            assert_eq!((state.creates, state.restarts, state.removes), (1, 0, 0));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_replica_that_can_never_start_is_failed_and_recreated_only_on_its_back_off() {
        let (mut apps, shared, dir) = harness("nostart");
        set(
            &shared,
            vec![replica("r1", &[("GRUND_SIMULATE", "nostart")])],
        );
        let mut states = Vec::new();
        for _ in 0..30 {
            apps.pass().await.unwrap();
            states.push(state_of(&shared, "r1").0);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let first_failed = states
            .iter()
            .position(|s| *s == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED))
            .expect("r1 is reported failed");
        assert!(
            states[first_failed..]
                .iter()
                .all(|s| *s == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_FAILED)),
            "r1 stays failed once it is: {states:?}"
        );
        let creates = std::fs::read_to_string(dir.join("runtime/creates"))
            .unwrap_or_default()
            .lines()
            .count();
        assert!(
            creates <= 3,
            "r1 is created again only on its back-off, not every pass: {creates} creates"
        );
        let reports = shared.reports.lock().unwrap().clone();
        assert!(
            reports[0].reason.contains("could not start"),
            "{}",
            reports[0].reason
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_real_spec_change_replaces_an_offline_networked_replica_and_starts_without_network() {
        let (mut apps, shared, dir) = recovery_harness("netchange").await;
        let original_pid = pid(&apps.runtime.list().await.unwrap().remove(0));
        let began = Instant::now();
        apps.pass_with_network(None, began).await.unwrap();
        let changed = replica("r1", &[("VERSION", "2")]);
        set(&shared, vec![changed.clone()]);
        apps.pass_with_network(None, began + Duration::from_secs(1))
            .await
            .unwrap();
        apps.stops
            .remove("r1")
            .expect("the real change stops the old process")
            .task
            .await
            .unwrap();
        apps.pass_with_network(None, began + Duration::from_secs(2))
            .await
            .unwrap();
        apps.pass_with_network(None, began + Duration::from_secs(3))
            .await
            .unwrap();
        let current = apps.runtime.list().await.unwrap().remove(0);
        assert_ne!(pid(&current), original_pid);
        assert_eq!(current.network_resolver, None);
        assert_eq!(current.spec_hash, spec_hash(&changed));
        assert!(state_of(&shared, "r1").1);
        {
            let state = apps.runtime.0.lock().await;
            assert_eq!((state.creates, state.restarts, state.removes), (2, 0, 1));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_unknown_task_is_not_replaced_for_a_changed_spec_until_its_process_is_observed() {
        let (mut apps, shared, dir) = recovery_harness("unknown").await;
        let before = apps.runtime.list().await.unwrap().remove(0);
        let began = Instant::now();
        apps.pass_with_network(None, began).await.unwrap();
        assert!(state_of(&shared, "r1").1);
        apps.runtime
            .0
            .lock()
            .await
            .container
            .as_mut()
            .unwrap()
            .state = TaskState::Unknown;
        set(&shared, vec![replica("r1", &[("VERSION", "2")])]);
        for seconds in [1, 61, 601] {
            apps.pass_with_network(None, began + Duration::from_secs(seconds))
                .await
                .unwrap();
            assert_eq!(
                state_of(&shared, "r1"),
                (
                    Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING),
                    false,
                    0,
                )
            );
            assert!(!shared.runtime_ready.load(Ordering::Relaxed));
            assert!(apps.stops.is_empty());
            let state = apps.runtime.0.lock().await;
            assert_eq!((state.creates, state.restarts, state.removes), (1, 0, 0));
            assert_eq!(state.container.as_ref().unwrap().state, TaskState::Unknown);
        }
        apps.runtime
            .0
            .lock()
            .await
            .container
            .as_mut()
            .unwrap()
            .state = before.state;
        apps.pass_with_network(None, began + Duration::from_secs(602))
            .await
            .unwrap();
        apps.stops
            .remove("r1")
            .expect("the observed process can now be replaced")
            .task
            .await
            .unwrap();
        {
            let state = apps.runtime.0.lock().await;
            assert_eq!((state.creates, state.restarts, state.removes), (1, 0, 1));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_replica_whose_check_fails_is_never_ready_and_says_why() {
        let (mut apps, shared, dir) = harness("unready");
        set(
            &shared,
            vec![replica("r1", &[("GRUND_SIMULATE", "unready")])],
        );
        for _ in 0..4 {
            apps.pass().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let reports = shared.reports.lock().unwrap().clone();
        assert!(!reports[0].ready);
        assert_eq!(reports[0].reason, "status 503");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_replica_that_leaves_the_document_is_stopped_and_a_refused_one_never_runs() {
        let (mut apps, shared, dir) = harness("leave");
        set(&shared, vec![replica("r1", &[])]);
        for _ in 0..3 {
            apps.pass().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut unpinned = replica("r2", &[]);
        unpinned.image = buffa::MessageField::from(Image {
            reference: "nginx".into(),
            digest: "latest".into(),
            ..Default::default()
        });
        set(&shared, vec![unpinned]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let ids = loop {
            apps.pass().await.unwrap();
            let ids: Vec<String> = apps
                .runtime
                .list()
                .await
                .unwrap()
                .into_iter()
                .map(|c| c.id)
                .collect();
            if ids.is_empty() || Instant::now() >= deadline {
                break ids;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(ids.is_empty(), "r1 was not stopped within 5 s: {ids:?}");
        assert_eq!(
            state_of(&shared, "r2").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED)
        );
        assert_eq!(shared.refusals.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_image_that_cannot_be_pulled_is_reported_with_the_reason() {
        let (mut apps, shared, dir) = harness("pull");
        let mut r = replica("r1", &[]);
        r.image = buffa::MessageField::from(Image {
            reference: "acme/missing:1".into(),
            digest: format!("sha256:{}", "f".repeat(64)),
            ..Default::default()
        });
        set(&shared, vec![r]);
        apps.pass().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        apps.pass().await.unwrap();
        let reports = shared.reports.lock().unwrap().clone();
        assert!(
            reports[0].reason.contains("could not fetch its image"),
            "{:?}",
            reports[0]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn two_replicas_cannot_start_with_the_same_writable_volume() {
        let (mut apps, shared, dir) = harness("volume-fence");
        apps.volume_data_dir = dir.clone();
        let id = "11111111-1111-1111-1111-111111111111";
        let mut first = replica("r1", &[]);
        first.app_id = "app-a".into();
        first
            .volumes
            .push(grund_proto::grund::agent::v1::VolumeMount {
                volume_id: id.into(),
                name: "data".into(),
                path: "/data".into(),
                ..Default::default()
            });
        let mut second = replica("r2", &[]);
        second.app_id = "app-a".into();
        second.volumes = first.volumes.clone();
        set(&shared, vec![first, second]);
        apps.pass().await.unwrap();
        assert_eq!(
            state_of(&shared, "r1").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED)
        );
        assert_eq!(
            state_of(&shared, "r2").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_REFUSED)
        );
        assert!(apps.runtime.list().await.unwrap().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stateful_draining_reports_terminal_only_after_the_writer_is_removed() {
        let (mut apps, shared, dir) = harness("volume-drain");
        apps.volume_data_dir = dir.clone();
        let mut old = replica("old", &[]);
        old.app_id = "app-a".into();
        old.volumes
            .push(grund_proto::grund::agent::v1::VolumeMount {
                volume_id: "11111111-1111-1111-1111-111111111111".into(),
                name: "data".into(),
                path: "/data".into(),
                ..Default::default()
            });
        set(&shared, vec![old.clone()]);
        for _ in 0..4 {
            apps.pass().await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert_eq!(apps.runtime.list().await.unwrap().len(), 1);
        old.state = ReplicaState::REPLICA_STATE_DRAINING.into();
        set(&shared, vec![old]);
        apps.pass().await.unwrap();
        assert_eq!(
            state_of(&shared, "old").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING)
        );
        apps.tracked.get_mut("old").unwrap().draining_since =
            Some(Instant::now() - Duration::from_secs(31));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            apps.pass().await.unwrap();
            let gone = apps.runtime.list().await.unwrap().is_empty();
            let terminal = state_of(&shared, "old").0
                == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED);
            if gone && terminal {
                break;
            }
            assert!(Instant::now() < deadline, "old writer did not stop");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        apps.pass().await.unwrap();
        assert!(
            apps.runtime.list().await.unwrap().is_empty(),
            "draining writer was recreated"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn stack_copies_honor_custom_drains_and_report_exact_stop_generations_without_recreating()
    {
        for exclusive in [false, true] {
            let (mut apps, shared, dir) = harness(if exclusive {
                "exclusive-stack-drain"
            } else {
                "stopping-stack-drain"
            });
            let mut copy = replica("copy", &[]);
            copy.app_id = "stack-service".into();
            copy.exclusive = exclusive;
            set(&shared, vec![copy.clone()]);
            for _ in 0..4 {
                apps.pass().await.unwrap();
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert_eq!(apps.runtime.list().await.unwrap().len(), 1);
            copy.state = ReplicaState::REPLICA_STATE_DRAINING.into();
            copy.stopping = !exclusive;
            copy.drain_seconds = Some(90);
            copy.operation_id = "restart-operation".into();
            *shared.desired.lock().expect("shared lock") = Some(DesiredState {
                generation: 42,
                replicas: vec![copy],
                ..Default::default()
            });
            apps.pass().await.unwrap();
            apps.tracked.get_mut("copy").unwrap().draining_since =
                Some(Instant::now() - Duration::from_secs(31));
            apps.pass().await.unwrap();
            assert_eq!(apps.runtime.list().await.unwrap().len(), 1);
            assert_eq!(
                state_of(&shared, "copy").0,
                Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_RUNNING)
            );
            apps.tracked.get_mut("copy").unwrap().draining_since =
                Some(Instant::now() - Duration::from_secs(91));
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                apps.pass().await.unwrap();
                if state_of(&shared, "copy").0
                    == Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_EXITED)
                {
                    break;
                }
                assert!(Instant::now() < deadline, "stack copy did not stop");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            {
                let reports = shared.reports.lock().expect("shared lock");
                let receipt = reports.iter().find(|r| r.replica_id == "copy").unwrap();
                assert_eq!(receipt.applied_generation, 42);
                assert_eq!(receipt.operation_id, "restart-operation");
            }
            shared
                .desired
                .lock()
                .expect("shared lock")
                .as_mut()
                .unwrap()
                .generation = 43;
            apps.pass().await.unwrap();
            assert!(apps.runtime.list().await.unwrap().is_empty());
            assert_eq!(
                shared.reports.lock().expect("shared lock")[0].applied_generation,
                43
            );
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[tokio::test]
    async fn a_document_with_two_exclusive_service_copies_cannot_start_two_writers() {
        let (mut apps, shared, dir) = harness("exclusive-stack-conflict");
        let mut first = replica("first", &[]);
        first.app_id = "stack-service".into();
        first.exclusive = true;
        let mut second = first.clone();
        second.replica_id = "second".into();
        set(&shared, vec![first, second]);
        for _ in 0..3 {
            apps.pass().await.unwrap();
        }
        assert!(apps.runtime.list().await.unwrap().is_empty());
        assert_eq!(
            state_of(&shared, "first").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING)
        );
        assert_eq!(
            state_of(&shared, "second").0,
            Some(ReplicaObservedState::REPLICA_OBSERVED_STATE_STARTING)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_signed_tombstone_waits_for_the_old_writers_container_to_be_removed() {
        let (mut apps, _, dir) = harness("volume-delete");
        apps.volume_data_dir = dir.clone();
        let id = "11111111-1111-1111-1111-111111111111";
        let bind = volume::prepare(
            &dir,
            &[],
            "app-a",
            &[grund_proto::grund::agent::v1::VolumeMount {
                volume_id: id.into(),
                name: "data".into(),
                path: "/data".into(),
                ..Default::default()
            }],
        )
        .unwrap()
        .remove(0);
        let file = std::path::Path::new(&bind.source).join("important");
        std::fs::write(&file, b"durable").unwrap();
        let desired = DesiredState {
            volume_deletions: vec![grund_proto::grund::agent::v1::VolumeDeletion {
                app_id: "app-a".into(),
                volume_id: id.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        apps.erase_deleted(Some(&desired), &[("r1".into(), bind)]);
        assert_eq!(std::fs::read(&file).unwrap(), b"durable");
        apps.erase_deleted(Some(&desired), &[]);
        assert!(!file.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_secrets_version_changes_the_container_and_its_value_never_enters_the_hash() {
        let mut a = replica("r1", &[]);
        a.secrets.push(SecretRef {
            name: "db".into(),
            version: 1,
            ..Default::default()
        });
        let mut b = a.clone();
        b.secrets[0].version = 2;
        assert_ne!(spec_hash(&a), spec_hash(&b));
        assert_eq!(spec_hash(&a), spec_hash(&a.clone()));
    }

    fn argv(
        args: &[&str],
    ) -> buffa::MessageField<
        grund_proto::grund::agent::v1::Argv,
        buffa::Inline<grund_proto::grund::agent::v1::Argv>,
    > {
        buffa::MessageField::from(grund_proto::grund::agent::v1::Argv {
            args: args.iter().map(|a| a.to_string()).collect(),
            ..Default::default()
        })
    }

    #[test]
    fn a_restart_policy_keeps_a_replica_exited_as_compose_would() {
        use grund_proto::grund::agent::v1::RestartPolicy;
        let with = |mode: RestartMode, max_retries: u32| {
            let mut r = replica("r1", &[]);
            r.restart = buffa::MessageField::from(RestartPolicy {
                mode: mode.into(),
                max_retries,
                ..Default::default()
            });
            r
        };
        let none = replica("r1", &[]);
        assert!(!stays_exited(&none, 0, 0));
        assert!(!stays_exited(&none, 1, 99));
        let never = with(RestartMode::RESTART_MODE_NEVER, 0);
        assert!(stays_exited(&never, 0, 0));
        assert!(stays_exited(&never, 1, 0));
        let always = with(RestartMode::RESTART_MODE_ALWAYS, 0);
        assert!(!stays_exited(&always, 0, 5));
        let unspecified = with(RestartMode::RESTART_MODE_UNSPECIFIED, 0);
        assert!(!stays_exited(&unspecified, 0, 5));
        let on_failure = with(RestartMode::RESTART_MODE_ON_FAILURE, 0);
        assert!(stays_exited(&on_failure, 0, 0));
        assert!(!stays_exited(&on_failure, 2, 50));
        let limited = with(RestartMode::RESTART_MODE_ON_FAILURE, 3);
        assert!(!stays_exited(&limited, 2, 2));
        assert!(stays_exited(&limited, 2, 3));
    }

    #[test]
    fn an_exec_check_needs_no_port_and_sets_its_own_failure_threshold() {
        use grund_proto::grund::agent::v1::{Argv, ReplicaCheck};
        let mut r = replica("r1", &[]);
        r.check = buffa::MessageField::from(ReplicaCheck {
            kind: Some(replica_check::Kind::Exec(Box::new(Argv {
                args: vec!["pg_isready".into(), "-U".into(), "postgres".into()],
                ..Default::default()
            }))),
            interval_ms: 5_000,
            timeout_ms: 3_000,
            retries: 5,
            ..Default::default()
        });
        let (probe, interval, timeout) = probe_of(&r).unwrap();
        assert_eq!(
            probe,
            Probe::Exec {
                args: vec!["pg_isready".into(), "-U".into(), "postgres".into()]
            }
        );
        assert_eq!(
            (interval, timeout),
            (Duration::from_secs(5), Duration::from_secs(3))
        );
        assert_eq!(failures_before_unready(&r), 5);
        assert_eq!(
            failures_before_unready(&replica("r2", &[])),
            FAILURES_BEFORE_UNREADY
        );
        let mut empty = r.clone();
        empty.check = buffa::MessageField::from(ReplicaCheck {
            kind: Some(replica_check::Kind::Exec(Box::default())),
            ..Default::default()
        });
        assert!(probe_of(&empty).is_none());
    }

    #[test]
    fn a_restart_policy_leaves_the_container_hash_alone() {
        use grund_proto::grund::agent::v1::RestartPolicy;
        let plain = replica("r1", &[("X", "1")]);
        let mut never = plain.clone();
        never.restart = buffa::MessageField::from(RestartPolicy {
            mode: RestartMode::RESTART_MODE_NEVER.into(),
            ..Default::default()
        });
        assert_eq!(spec_hash(&plain), spec_hash(&never));
    }

    #[test]
    fn a_replica_without_process_overrides_keeps_the_spec_hash_it_had_before_them() {
        assert_eq!(
            spec_hash(&replica("r1", &[("X", "1")])),
            "2a9c6fa61b49b3b084ca14fc553fa556a9eb67cd16d0c4b877a67b66a3ab6b1a"
        );
    }

    #[test]
    fn an_empty_process_override_is_a_different_container_from_an_absent_one() {
        let absent = replica("r1", &[]);
        let mut cleared = absent.clone();
        cleared.entrypoint = argv(&[]);
        let mut cmd = absent.clone();
        cmd.cmd = argv(&[]);
        let mut dir = absent.clone();
        dir.working_dir = Some("/srv".into());
        let mut user = absent.clone();
        user.user = Some("1000".into());
        let hashes = [&absent, &cleared, &cmd, &dir, &user].map(spec_hash);
        for (i, a) in hashes.iter().enumerate() {
            for b in &hashes[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn process_overrides_reach_the_container_spec_unchanged() {
        let mut replica = replica("r1", &[]);
        replica.entrypoint = argv(&[]);
        replica.cmd = argv(&["serve", "--port", "8080"]);
        replica.working_dir = Some("/srv/app".into());
        replica.user = Some("app:app".into());
        let spec = spec(&replica, &[], None, Vec::new(), &[]).unwrap();
        assert_eq!(spec.entrypoint, Some(Vec::new()));
        assert_eq!(
            spec.cmd,
            Some(vec!["serve".to_string(), "--port".into(), "8080".into()])
        );
        assert_eq!(spec.working_dir.as_deref(), Some("/srv/app"));
        assert_eq!(spec.user.as_deref(), Some("app:app"));
        assert!(spec.command.is_empty());
    }

    #[test]
    fn a_replica_mixing_command_with_entrypoint_or_cmd_is_refused() {
        let mut both = replica("r1", &[]);
        both.command = vec!["serve".into()];
        both.cmd = argv(&["--port", "8080"]);
        assert!(spec(&both, &[], None, Vec::new(), &[]).is_err());
        let mut entry = replica("r1", &[]);
        entry.command = vec!["serve".into()];
        entry.entrypoint = argv(&["/bin/sh"]);
        assert!(spec(&entry, &[], None, Vec::new(), &[]).is_err());
    }

    #[test]
    fn a_relative_working_directory_is_refused() {
        let mut replica = replica("r1", &[]);
        replica.working_dir = Some("srv".into());
        assert!(spec(&replica, &[], None, Vec::new(), &[]).is_err());
    }
}
