use std::collections::HashMap;
use std::convert::Infallible;
use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::path::Path as FsPath;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use either::Either;
use libp2p::core::UpgradeInfo;
use libp2p::core::transport::TransportError;
use libp2p::core::upgrade::{InboundConnectionUpgrade, OutboundConnectionUpgrade};
use libp2p::futures::future::BoxFuture;
use libp2p::futures::{AsyncRead, AsyncWrite, FutureExt, StreamExt};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{DialError, ListenError, SwarmEvent, dummy};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder, identity, noise, tcp, tls, yamux};
use picr_libp2p::picr_core::{Action, AuditEvent, EventKind, Finding, Pin, PinPolicy};
use picr_libp2p::{
    CheckedSecurity, NegotiationError, PicrError, PicrHandle, SecurityPair, SessionEvidence,
    noise_config, tls_config,
};

type InteropSwarm = Swarm<dummy::Behaviour>;

struct Args {
    role: String,
    mode: String,
    key_file: Option<String>,
    pins_file: Option<String>,
    dial: Option<String>,
    registered_file: Option<String>,
    on_weakened: String,
    static_pin_level: u8,
    negotiation_check: bool,
    timeout_secs: u64,
}

struct SessionOutcome {
    remote: Option<PeerId>,
    security: Option<String>,
    recorded_suite: Option<u16>,
    connected: bool,
    refused: bool,
    error: Option<String>,
}

enum RunFailure {
    Error(String),
    Refused,
}

impl From<String> for RunFailure {
    fn from(error: String) -> Self {
        Self::Error(error)
    }
}

#[derive(Clone)]
struct RecordedSession {
    protocol: String,
    suite: Option<u16>,
    refused: bool,
}

#[derive(Clone)]
struct SecurityProtocols(Arc<Mutex<HashMap<PeerId, RecordedSession>>>);

impl SecurityProtocols {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(HashMap::new())))
    }

    fn insert(&self, peer: PeerId, session: RecordedSession) {
        lock(&self.0).insert(peer, session);
    }

    fn get(&self, peer: &PeerId) -> Option<RecordedSession> {
        lock(&self.0).get(peer).cloned()
    }
}

/// Security upgrade wrapper that retains the protocol id selected by
/// multistream negotiation. rust-libp2p does not expose that id on an
/// established connection, and deriving it from the configured mode would
/// only repeat local configuration. The `info` value passed to an upgrade
/// is the negotiated value, so recording it here is connection evidence.
#[derive(Clone)]
struct RecordingSecurity<S> {
    inner: S,
    protocols: SecurityProtocols,
    handle: PicrHandle,
}

impl<S> RecordingSecurity<S> {
    fn new(inner: S, protocols: SecurityProtocols, handle: PicrHandle) -> Self {
        Self {
            inner,
            protocols,
            handle,
        }
    }
}

impl<S> UpgradeInfo for RecordingSecurity<S>
where
    S: UpgradeInfo,
{
    type Info = S::Info;
    type InfoIter = S::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

impl<C, S, D, E> InboundConnectionUpgrade<C> for RecordingSecurity<S>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: InboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    S::Future: Send + 'static,
    S::Info: Send + 'static,
    D: SessionEvidence + Send + 'static,
    E: Error + Send + 'static,
{
    type Output = (PeerId, D);
    type Error = E;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        let negotiated = info.as_ref().to_owned();
        let protocols = self.protocols;
        let handle = self.handle;
        let inner = self.inner;
        async move {
            match inner.upgrade_inbound(socket, info).await {
                Ok((peer, stream)) => {
                    let suite = handle.suite_for(&negotiated, &stream).measured();
                    protocols.insert(
                        peer,
                        RecordedSession {
                            protocol: negotiated,
                            suite,
                            refused: false,
                        },
                    );
                    Ok((peer, stream))
                }
                Err(error) => {
                    record_refusal(&protocols, &error);
                    Err(error)
                }
            }
        }
        .boxed()
    }
}

impl<C, S, D, E> OutboundConnectionUpgrade<C> for RecordingSecurity<S>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: OutboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send + 'static,
    S::Future: Send + 'static,
    S::Info: Send + 'static,
    D: SessionEvidence + Send + 'static,
    E: Error + Send + 'static,
{
    type Output = (PeerId, D);
    type Error = E;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        let negotiated = info.as_ref().to_owned();
        let protocols = self.protocols;
        let handle = self.handle;
        let inner = self.inner;
        async move {
            match inner.upgrade_outbound(socket, info).await {
                Ok((peer, stream)) => {
                    let suite = handle.suite_for(&negotiated, &stream).measured();
                    protocols.insert(
                        peer,
                        RecordedSession {
                            protocol: negotiated,
                            suite,
                            refused: false,
                        },
                    );
                    Ok((peer, stream))
                }
                Err(error) => {
                    record_refusal(&protocols, &error);
                    Err(error)
                }
            }
        }
        .boxed()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    match run().await {
        Ok(()) => {}
        Err(RunFailure::Refused) => std::process::exit(2),
        Err(RunFailure::Error(error)) => {
            print_json_line(format!(
                "{{\"type\":\"error\",\"implementation\":\"rust\",\"error\":{}}}",
                quote(&error)
            ));
            std::process::exit(1);
        }
    }
}

async fn run() -> Result<(), RunFailure> {
    let args = parse_args()?;
    let keypair = load_or_create_key(args.key_file.as_deref())?;

    let on_weakened = if args.on_weakened == "log" {
        Action::Log
    } else {
        Action::Refuse
    };
    let policy = PinPolicy {
        on_weakened,
        ..PinPolicy::default()
    };
    let handle = PicrHandle::new(policy).map_err(|error| format!("new guard: {error}"))?;
    restore_pins(args.pins_file.as_deref(), &handle)?;
    if args.static_pin_level != 0 {
        let dial = args
            .dial
            .as_deref()
            .ok_or_else(|| "static pin level is supported for dialers".to_owned())?;
        let address: Multiaddr = dial
            .parse()
            .map_err(|error| format!("parse dial multiaddr for static pin: {error}"))?;
        let target = peer_from_addr(&address)
            .ok_or_else(|| "dial multiaddr does not end in a /p2p peer id".to_owned())?;
        handle
            .set_static_pin(target, args.static_pin_level)
            .map_err(|error| format!("set static pin: {error}"))?;
    }

    let security_protocols = SecurityProtocols::new();
    let build = if args.negotiation_check {
        checked_swarm
    } else {
        build_swarm
    };
    let mut swarm = build(
        &args.mode,
        keypair,
        handle.clone(),
        security_protocols.clone(),
    )?;
    let local_peer = *swarm.local_peer_id();
    let listen = listen_addr(&mut swarm, Duration::from_secs(args.timeout_secs)).await?;
    let full_addr = listen.with(Protocol::P2p(local_peer));
    print_json_line(format!(
        "{{\"type\":\"ready\",\"implementation\":\"rust\",\"role\":{},\"mode\":{},\"peer\":{},\"addr\":{}}}",
        quote(&args.role),
        quote(&args.mode),
        quote(&local_peer.to_string()),
        quote(&full_addr.to_string())
    ));

    let timeout = Duration::from_secs(args.timeout_secs);
    let outcome = if args.role == "listener" {
        let outcome = listener_outcome(&mut swarm, timeout, &security_protocols).await?;
        if outcome.connected
            && let Some(path) = args.registered_file.as_deref()
        {
            write_registered_file(path, &outcome)?;
            tokio::time::timeout(timeout, wait_for_marker(path, false))
                .await
                .map_err(|_| "listener timed out waiting for the dialer".to_owned())?;
        }
        outcome
    } else {
        let dial = args
            .dial
            .as_deref()
            .ok_or_else(|| "dialer requires --dial".to_owned())?;
        let outcome = dial_outcome(
            &mut swarm,
            timeout,
            dial,
            &security_protocols,
            args.registered_file.as_deref(),
        )
        .await?;
        if outcome.connected
            && let Some(path) = args.registered_file.as_deref()
        {
            fs::remove_file(path)
                .map_err(|error| format!("remove registration marker {path}: {error}"))?;
        }
        outcome
    };
    print_outcome(&handle, &args, &local_peer, &outcome)?;
    if outcome.refused {
        return Err(RunFailure::Refused);
    }
    Ok(())
}

fn parse_args() -> Result<Args, String> {
    let mut role = None;
    let mut mode = "tls".to_owned();
    let mut key_file = None;
    let mut pins_file = None;
    let mut dial = None;
    let mut registered_file = None;
    let mut on_weakened = "refuse".to_owned();
    let mut static_pin_level = 0_u8;
    let mut negotiation_check = false;
    let mut timeout_secs = 12_u64;

    let mut arguments = env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--role" => role = Some(next_value("--role", &mut arguments)?),
            "--mode" => mode = next_value("--mode", &mut arguments)?,
            "--key-file" => key_file = Some(next_value("--key-file", &mut arguments)?),
            "--pins-file" => pins_file = Some(next_value("--pins-file", &mut arguments)?),
            "--dial" => dial = Some(next_value("--dial", &mut arguments)?),
            "--registered-file" => {
                registered_file = Some(next_value("--registered-file", &mut arguments)?)
            }
            "--on-weakened" => on_weakened = next_value("--on-weakened", &mut arguments)?,
            "--static-pin-level" => {
                let value = next_value("--static-pin-level", &mut arguments)?;
                static_pin_level = value
                    .parse()
                    .map_err(|_| format!("--static-pin-level must be a level, got {value:?}"))?;
            }
            "--negotiation-check" => negotiation_check = true,
            "--timeout" => {
                let value = next_value("--timeout", &mut arguments)?;
                timeout_secs = value
                    .parse()
                    .map_err(|_| format!("--timeout must be seconds, got {value:?}"))?;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: interop --role listener|dialer --mode tls|noise|auto [--key-file path] [--pins-file path] [--dial multiaddr] [--on-weakened refuse|log] [--static-pin-level level] [--negotiation-check] [--timeout seconds]"
                        .to_owned(),
                );
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let role = role.ok_or_else(|| "--role is required".to_owned())?;
    if role != "listener" && role != "dialer" {
        return Err(format!("role must be listener or dialer, got {role:?}"));
    }
    if mode != "tls" && mode != "noise" && mode != "auto" && mode != "both" {
        return Err(format!(
            "mode must be tls, noise, auto, or both, got {mode:?}"
        ));
    }
    if on_weakened != "refuse" && on_weakened != "log" {
        return Err(format!(
            "on-weakened must be refuse or log, got {on_weakened:?}"
        ));
    }
    if role == "dialer" && dial.is_none() {
        return Err("dialer requires --dial".to_owned());
    }
    if static_pin_level > picr_libp2p::picr_core::MAX_PQ_LEVEL {
        return Err(format!(
            "static pin level must be at most {}, got {static_pin_level}",
            picr_libp2p::picr_core::MAX_PQ_LEVEL
        ));
    }
    if static_pin_level != 0 && role != "dialer" {
        return Err("static pin level is supported for dialers".to_owned());
    }
    if timeout_secs == 0 {
        return Err("--timeout must be above zero".to_owned());
    }
    Ok(Args {
        role,
        mode,
        key_file,
        pins_file,
        dial,
        registered_file,
        on_weakened,
        static_pin_level,
        negotiation_check,
        timeout_secs,
    })
}

fn next_value(flag: &str, arguments: &mut impl Iterator<Item = String>) -> Result<String, String> {
    arguments
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn load_or_create_key(path: Option<&str>) -> Result<identity::Keypair, String> {
    if let Some(path) = path {
        match fs::read(path) {
            Ok(bytes) => {
                return identity::Keypair::from_protobuf_encoding(&bytes)
                    .map_err(|error| format!("read private key {path}: {error}"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("read private key {path}: {error}")),
        }
    }

    let keypair = identity::Keypair::generate_ed25519();
    if let Some(path) = path {
        let bytes = keypair
            .to_protobuf_encoding()
            .map_err(|error| format!("encode private key: {error}"))?;
        write_file_atomic(path, &bytes)
            .map_err(|error| format!("write private key {path}: {error}"))?;
    }
    Ok(keypair)
}

fn write_file_atomic(path: &str, bytes: &[u8]) -> io::Result<()> {
    let target = FsPath::new(path);
    let directory = target.parent().unwrap_or_else(|| FsPath::new("."));
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".to_owned());
    for attempt in 0..100_u32 {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let temporary = directory.join(format!(
            ".{name}.tmp-{}-{stamp}-{attempt}",
            std::process::id()
        ));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = match options.open(&temporary) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(error) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                drop(file);
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        }
        if let Err(error) = file.write_all(bytes).and_then(|_| file.flush()) {
            drop(file);
            let _ = fs::remove_file(&temporary);
            return Err(error);
        }
        drop(file);
        return match fs::rename(&temporary, target) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                Err(error)
            }
        };
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temporary file",
    ))
}

fn restore_pins(path: Option<&str>, handle: &PicrHandle) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("read pins {path}: {error}")),
    };
    let mut saw_header = false;
    for (index, line) in text.lines().enumerate() {
        let line_number = index + 1;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if !saw_header {
            if line != "picr-pins-v1" {
                return Err(format!("pins {path} has unsupported header {line:?}"));
            }
            saw_header = true;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 4 {
            return Err(format!(
                "pins {path} line {line_number} has {} fields, want 4",
                fields.len()
            ));
        }
        let peer: PeerId = fields[0]
            .parse()
            .map_err(|_| format!("pins {path} line {line_number} has a bad peer id"))?;
        let level: u8 = fields[1]
            .parse()
            .map_err(|_| format!("pins {path} line {line_number} has a bad level"))?;
        let binding = match fields[2] {
            "0" => false,
            "1" => true,
            _ => {
                return Err(format!(
                    "pins {path} line {line_number} binding must be 0 or 1"
                ));
            }
        };
        let last_refreshed: u64 = fields[3]
            .parse()
            .map_err(|_| format!("pins {path} line {line_number} has a bad time"))?;
        let pin = Pin {
            level,
            binding,
            last_refreshed,
            last_suite: None,
        };
        if !handle.restore_pin(peer, pin) {
            return Err(format!(
                "pins {path} line {line_number} was refused by the pin store"
            ));
        }
    }
    if !saw_header {
        return Err(format!("pins {path} has no picr-pins-v1 header"));
    }
    Ok(())
}

fn export_pins(path: Option<&str>, handle: &PicrHandle) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let mut rows = Vec::new();
    for (peer, pin) in handle.export_pins() {
        let binding = if pin.binding { 1 } else { 0 };
        rows.push(format!(
            "{peer} {} {binding} {}",
            pin.level, pin.last_refreshed
        ));
    }
    rows.sort();
    let mut text = "picr-pins-v1\n".to_owned();
    for row in rows {
        text.push_str(&row);
        text.push('\n');
    }
    write_file_atomic(path, text.as_bytes()).map_err(|error| format!("write pins {path}: {error}"))
}

fn build_swarm(
    mode: &str,
    keypair: identity::Keypair,
    handle: PicrHandle,
    protocols: SecurityProtocols,
) -> Result<InteropSwarm, String> {
    match mode {
        "tls" => tls_swarm(keypair, handle, protocols),
        "noise" => noise_swarm(keypair, handle, protocols),
        _ => combined_swarm(keypair, handle, protocols),
    }
}

fn tls_swarm(
    keypair: identity::Keypair,
    handle: PicrHandle,
    protocols: SecurityProtocols,
) -> Result<InteropSwarm, String> {
    Ok(SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| {
                tls_config(keypair, handle.clone()).map(|security| {
                    RecordingSecurity::new(security, protocols.clone(), handle.clone())
                })
            },
            yamux::Config::default,
        )
        .map_err(|error| format!("tls security config: {error}"))?
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build())
}

fn combined_swarm(
    keypair: identity::Keypair,
    handle: PicrHandle,
    protocols: SecurityProtocols,
) -> Result<InteropSwarm, String> {
    let tls_handle = handle.clone();
    let tls_protocols = protocols.clone();
    let noise_protocols = protocols;
    Ok(SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            (
                move |keypair: &identity::Keypair| {
                    tls_config(keypair, tls_handle.clone()).map(|security| {
                        RecordingSecurity::new(security, tls_protocols.clone(), tls_handle.clone())
                    })
                },
                move |keypair: &identity::Keypair| {
                    noise_config(keypair, handle.clone()).map(|security| {
                        RecordingSecurity::new(security, noise_protocols.clone(), handle.clone())
                    })
                },
            ),
            yamux::Config::default,
        )
        .map_err(|error| format!("combined security config: {error}"))?
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build())
}

fn noise_swarm(
    keypair: identity::Keypair,
    handle: PicrHandle,
    protocols: SecurityProtocols,
) -> Result<InteropSwarm, String> {
    Ok(SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default(),
            move |keypair: &identity::Keypair| {
                noise_config(keypair, handle.clone()).map(|security| {
                    RecordingSecurity::new(security, protocols.clone(), handle.clone())
                })
            },
            yamux::Config::default,
        )
        .map_err(|error| format!("noise security config: {error}"))?
        .with_behaviour(|_| dummy::Behaviour)
        .expect("dummy behaviour")
        .build())
}

/// Like `build_swarm`, with the experimental negotiation check.
fn checked_swarm(
    mode: &str,
    keypair: identity::Keypair,
    handle: PicrHandle,
    protocols: SecurityProtocols,
) -> Result<InteropSwarm, String> {
    let tls = tls::Config::new(&keypair).map_err(|error| format!("tls config: {error}"))?;
    let noise = noise::Config::new(&keypair).map_err(|error| format!("noise config: {error}"))?;
    // Every mode has another type.
    macro_rules! swarm {
        ($security:expr) => {{
            let checked = CheckedSecurity::new($security, handle.clone())
                .map_err(|error| error.to_string())?;
            let recording = RecordingSecurity::new(checked, protocols, handle);
            let Ok(builder) = SwarmBuilder::with_existing_identity(keypair)
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    |_: &identity::Keypair| Ok::<_, Infallible>(recording),
                    yamux::Config::default,
                );
            builder
                .with_behaviour(|_| dummy::Behaviour)
                .expect("dummy behaviour")
                .build()
        }};
    }
    Ok(match mode {
        "tls" => swarm!(tls),
        "noise" => swarm!(noise),
        _ => swarm!(SecurityPair::new(tls, noise)),
    })
}

async fn listen_addr(swarm: &mut InteropSwarm, timeout: Duration) -> Result<Multiaddr, String> {
    let bind: Multiaddr = "/ip4/127.0.0.1/tcp/0"
        .parse()
        .map_err(|error| format!("parse listen multiaddr: {error}"))?;
    swarm
        .listen_on(bind)
        .map_err(|error| format!("start tcp listener: {error}"))?;
    tokio::time::timeout(timeout, async {
        loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                return address;
            }
        }
    })
    .await
    .map_err(|_| "listener did not start before the timeout".to_owned())
}

async fn listener_outcome(
    swarm: &mut InteropSwarm,
    timeout: Duration,
    protocols: &SecurityProtocols,
) -> Result<SessionOutcome, String> {
    let mut last_error = String::new();
    tokio::time::timeout(timeout, async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    let recorded = protocols.get(&peer_id);
                    return SessionOutcome {
                        remote: Some(peer_id),
                        security: recorded.as_ref().map(|session| session.protocol.clone()),
                        recorded_suite: recorded.and_then(|session| session.suite),
                        connected: true,
                        refused: false,
                        error: None,
                    };
                }
                SwarmEvent::IncomingConnectionError { error, peer_id, .. } => {
                    last_error = format!("{} {error:?}", error_text(&error));
                    let typed_refusal = picr_refusal_in_listen_error(&error);
                    let Some(peer) = peer_id.or_else(|| {
                        typed_refusal
                            .as_ref()
                            .map(|(refused_peer, _)| *refused_peer)
                    }) else {
                        continue;
                    };
                    let typed_protocol = typed_refusal
                        .as_ref()
                        .filter(|(refused_peer, _)| *refused_peer == peer)
                        .map(|(_, protocol)| protocol.clone());
                    let recorded = protocols.get(&peer);
                    let refused = typed_protocol.is_some()
                        || recorded.as_ref().is_some_and(|session| session.refused);
                    if refused {
                        return SessionOutcome {
                            remote: Some(peer),
                            security: typed_protocol.or_else(|| {
                                recorded.as_ref().map(|session| session.protocol.clone())
                            }),
                            recorded_suite: recorded.and_then(|session| session.suite),
                            connected: false,
                            refused: true,
                            error: Some(last_error.clone()),
                        };
                    }
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| {
        if last_error.is_empty() {
            "listener timed out waiting for a connection".to_owned()
        } else {
            format!(
                "listener timed out waiting for a connection; last incoming error: {last_error}"
            )
        }
    })
}

/// An error followed by its causes. A `ListenError` does not print them.
fn error_text(mut error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    while let Some(source) = error.source() {
        text.push_str(&format!(": {source}"));
        error = source;
    }
    text
}

fn write_registered_file(path: &str, outcome: &SessionOutcome) -> Result<(), String> {
    let peer = outcome
        .remote
        .map(|peer| peer.to_string())
        .unwrap_or_default();
    write_file_atomic(path, format!("{peer}\n").as_bytes())
        .map_err(|error| format!("write listener registration marker {path}: {error}"))
}

/// Wait until the registration marker exists, or until it is gone.
async fn wait_for_marker(path: &str, exists: bool) {
    while FsPath::new(path).exists() != exists {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_for_close(swarm: &mut InteropSwarm, peer: PeerId) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let SwarmEvent::ConnectionClosed { peer_id, .. } = swarm.select_next_some().await
                && peer_id == peer
            {
                return;
            }
        }
    })
    .await;
}

async fn dial_outcome(
    swarm: &mut InteropSwarm,
    timeout: Duration,
    dial: &str,
    protocols: &SecurityProtocols,
    registered_file: Option<&str>,
) -> Result<SessionOutcome, String> {
    let address: Multiaddr = dial
        .parse()
        .map_err(|error| format!("parse dial multiaddr: {error}"))?;
    let target = peer_from_addr(&address)
        .ok_or_else(|| "dial multiaddr does not end in a /p2p peer id".to_owned())?;
    swarm
        .dial(address)
        .map_err(|error| format!("dial listener: {error}"))?;

    tokio::time::timeout(timeout, async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == target => {
                    let recorded = protocols.get(&target);
                    if let Some(path) = registered_file {
                        wait_for_marker(path, true).await;
                    } else {
                        wait_for_close(swarm, target).await;
                    }
                    return SessionOutcome {
                        remote: Some(target),
                        security: recorded.as_ref().map(|session| session.protocol.clone()),
                        recorded_suite: recorded.and_then(|session| session.suite),
                        connected: true,
                        refused: false,
                        error: None,
                    };
                }
                SwarmEvent::OutgoingConnectionError { peer_id, error, .. }
                    if peer_id == Some(target) || peer_id.is_none() =>
                {
                    let text = format!("{error} {error:?}");
                    let typed_refusal = picr_refusal_in_dial_error(&error)
                        .filter(|(refused_peer, _)| *refused_peer == target);
                    let recorded = protocols.get(&target);
                    let recorded_refusal = recorded.as_ref().is_some_and(|session| session.refused);
                    let refused = typed_refusal.is_some() || recorded_refusal;
                    return SessionOutcome {
                        remote: Some(target),
                        security: typed_refusal
                            .as_ref()
                            .map(|(_, protocol)| protocol.clone())
                            .or_else(|| recorded.as_ref().map(|session| session.protocol.clone())),
                        recorded_suite: recorded.and_then(|session| session.suite),
                        connected: false,
                        refused,
                        error: Some(text),
                    };
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "dialer timed out waiting for a connection result".to_owned())
}

fn record_refusal<E>(protocols: &SecurityProtocols, error: &E)
where
    E: Error + 'static,
{
    if let Some((peer, protocol)) = find_picr_refusal(error) {
        protocols.insert(
            peer,
            RecordedSession {
                protocol,
                suite: None,
                refused: true,
            },
        );
    }
}

fn peer_from_addr(address: &Multiaddr) -> Option<PeerId> {
    address.iter().find_map(|protocol| {
        if let Protocol::P2p(peer) = protocol {
            Some(peer)
        } else {
            None
        }
    })
}

fn picr_refusal_in_listen_error(error: &ListenError) -> Option<(PeerId, String)> {
    let ListenError::Transport(TransportError::Other(error)) = error else {
        return None;
    };
    find_picr_refusal(error)
}

fn picr_refusal_in_dial_error(error: &DialError) -> Option<(PeerId, String)> {
    let DialError::Transport(errors) = error else {
        return None;
    };
    errors.iter().find_map(|(_, transport_error)| {
        if let TransportError::Other(error) = transport_error {
            find_picr_refusal(error)
        } else {
            None
        }
    })
}

fn find_picr_refusal(mut error: &(dyn Error + 'static)) -> Option<(PeerId, String)> {
    loop {
        if let Some(refusal) = picr_refusal::<noise::Error>(error) {
            return Some(refusal);
        }
        if let Some(refusal) = picr_refusal::<tls::UpgradeError>(error) {
            return Some(refusal);
        }
        if let Some(refusal) = picr_refusal::<Either<tls::UpgradeError, noise::Error>>(error) {
            return Some(refusal);
        }
        if let Some(refusal) = error.downcast_ref::<NegotiationError>() {
            return Some((refusal.peer, refusal.ran.clone()));
        }
        error = error.source()?;
    }
}

fn picr_refusal<E>(error: &(dyn Error + 'static)) -> Option<(PeerId, String)>
where
    E: Error + 'static,
{
    match error.downcast_ref::<PicrError<E>>() {
        Some(PicrError::Refused { peer, protocol, .. }) => Some((*peer, protocol.clone())),
        _ => None,
    }
}

fn print_outcome(
    handle: &PicrHandle,
    args: &Args,
    local_peer: &PeerId,
    outcome: &SessionOutcome,
) -> Result<(), String> {
    let events = handle.drain_events();
    let mut observed_suite = None;
    for event in &events {
        if Some(event.peer) == outcome.remote
            && let Some(suite) = event.suite
        {
            observed_suite = Some(suite);
        }
        print_json_line(audit_json(event));
    }
    if observed_suite.is_none() {
        observed_suite = outcome.recorded_suite;
    }
    let pin = outcome.remote.and_then(|peer| handle.pin(&peer));
    let pin_json = match pin {
        Some(pin) => format!(
            "{{\"level\":{},\"binding\":{},\"last_refreshed\":{}}}",
            pin.level, pin.binding, pin.last_refreshed
        ),
        None => "null".to_owned(),
    };
    let remote = outcome
        .remote
        .map(|peer| peer.to_string())
        .unwrap_or_default();
    let error = outcome
        .error
        .as_deref()
        .map(|text| format!(",\"error\":{}", quote(text)))
        .unwrap_or_default();
    let stats = handle.stats();
    let negotiation = format!(
        "{{\"verified\":{},\"absent\":{},\"refused\":{}}}",
        stats.negotiation_verified, stats.negotiation_absent, stats.negotiation_refused
    );
    print_json_line(format!(
        "{{\"type\":\"summary\",\"implementation\":\"rust\",\"role\":{},\"mode\":{},\"peer\":{},\"remote_peer\":{},\"connected\":{},\"refused\":{},\"security\":{},\"observed_suite\":{},\"observed_suite_hex\":{},\"pin\":{},\"negotiation\":{}{}}}",
        quote(&args.role),
        quote(&args.mode),
        quote(&local_peer.to_string()),
        quote(&remote),
        outcome.connected,
        outcome.refused,
        string_or_null(outcome.security.as_deref()),
        number_or_null_u16(observed_suite),
        hex_or_null(observed_suite),
        pin_json,
        negotiation,
        error
    ));
    export_pins(args.pins_file.as_deref(), handle)
}

fn audit_json(event: &AuditEvent<PeerId>) -> String {
    let mut fields = String::new();
    let kind = match event.kind {
        EventKind::Finding { finding, action } => {
            fields.push_str(&format!(
                ",\"finding\":{},\"action\":{}",
                quote(finding_name(finding)),
                quote(action_name(action))
            ));
            match finding {
                Finding::BelowGlobalFloor { floor, actual } => {
                    fields.push_str(&format!(",\"floor\":{floor},\"actual\":{actual}"));
                }
                Finding::BelowStaticPin { pinned, actual } => {
                    fields.push_str(&format!(",\"pinned\":{pinned},\"actual\":{actual}"));
                }
                Finding::SuiteWeakened { pinned, actual } => {
                    fields.push_str(&format!(",\"pinned\":{pinned},\"actual\":{actual}"));
                }
                Finding::PostExpiryBelowPrior { prior, actual } => {
                    fields.push_str(&format!(",\"prior\":{prior},\"actual\":{actual}"));
                }
                Finding::SuiteUnknown | Finding::BindingLost | Finding::PostExpiryBindingLost => {}
            }
            "finding"
        }
        EventKind::Raised { from, to } => {
            fields.push_str(&format!(",\"from\":{from},\"to\":{to}"));
            "raised"
        }
        EventKind::BindingPinned => "binding_pinned",
        EventKind::Expired { level, binding } => {
            fields.push_str(&format!(",\"level\":{level},\"binding\":{binding}"));
            "expired"
        }
        EventKind::Reset { level, binding } => {
            fields.push_str(&format!(",\"level\":{level},\"binding\":{binding}"));
            "reset"
        }
        EventKind::StoreFull => "store_full",
        EventKind::Unauthenticated => "unauthenticated",
        EventKind::TransportUnobserved => "transport_unobserved",
        EventKind::SuiteChanged { from } => {
            fields.push_str(&format!(",\"from\":{}", quote(&format!("0x{from:04x}"))));
            "suite_changed"
        }
    };

    format!(
        "{{\"type\":\"audit\",\"peer\":{},\"time\":{},\"suite\":{},\"suite_hex\":{},\"binding_verified\":{},\"kind\":{}{}}}",
        quote(&event.peer.to_string()),
        event.time,
        number_or_null_u16(event.suite),
        hex_or_null(event.suite),
        event.binding_verified,
        quote(kind),
        fields
    )
}

fn finding_name(finding: Finding) -> &'static str {
    match finding {
        Finding::BelowGlobalFloor { .. } => "below_global_floor",
        Finding::BelowStaticPin { .. } => "below_static_pin",
        Finding::SuiteWeakened { .. } => "suite_weakened",
        Finding::SuiteUnknown => "suite_unknown",
        Finding::BindingLost => "binding_lost",
        Finding::PostExpiryBelowPrior { .. } => "post_expiry_below_prior",
        Finding::PostExpiryBindingLost => "post_expiry_binding_lost",
    }
}

fn action_name(action: Action) -> &'static str {
    match action {
        Action::Log => "log",
        Action::Refuse => "refuse",
    }
}

fn string_or_null(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), quote)
}

fn number_or_null_u16(value: Option<u16>) -> String {
    value.map_or_else(|| "null".to_owned(), |number| number.to_string())
}

fn hex_or_null(value: Option<u16>) -> String {
    value.map_or_else(
        || "null".to_owned(),
        |number| quote(&format!("0x{number:04x}")),
    )
}

fn quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if character <= '\u{1f}' => {
                out.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

fn print_json_line(line: String) {
    println!("{line}");
    let _ = io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_dir(name: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "picr-interop-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create test directory");
        path
    }

    #[test]
    fn restore_pins_requires_header() {
        let handle = PicrHandle::new(PinPolicy::default()).expect("new handle");
        let peer = PeerId::random();
        for (index, body) in ["".to_owned(), "\n".to_owned(), format!("\n{peer} 3 0 1\n")]
            .into_iter()
            .enumerate()
        {
            let directory = test_dir(&format!("header{index}"));
            let path = directory.join("pins");
            fs::write(&path, body).expect("write pins fixture");
            let path = path.to_string_lossy().into_owned();
            assert!(
                restore_pins(Some(&path), &handle).is_err(),
                "accepted a pins file without a header: {path}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn listener_outcome_reports_picr_refusal() {
        let listener_key = identity::Keypair::generate_ed25519();
        let dialer_key = identity::Keypair::generate_ed25519();
        let dialer_peer = dialer_key.public().to_peer_id();
        let listener_handle = PicrHandle::new(PinPolicy::default()).expect("listener handle");
        listener_handle
            .set_static_pin(dialer_peer, 3)
            .expect("static pin");
        let listener_protocols = SecurityProtocols::new();
        let mut listener = noise_swarm(listener_key, listener_handle, listener_protocols.clone())
            .expect("listener swarm");
        let listen = listen_addr(&mut listener, Duration::from_secs(10))
            .await
            .expect("listen address");
        let listener_peer = *listener.local_peer_id();
        let dial = listen.with(Protocol::P2p(listener_peer)).to_string();

        let dialer_handle = PicrHandle::new(PinPolicy::default()).expect("dialer handle");
        let dialer_protocols = SecurityProtocols::new();
        let mut dialer =
            noise_swarm(dialer_key, dialer_handle, dialer_protocols.clone()).expect("dialer swarm");
        let listener_result_future =
            listener_outcome(&mut listener, Duration::from_secs(10), &listener_protocols);
        let dialer_result_future = dial_outcome(
            &mut dialer,
            Duration::from_secs(10),
            &dial,
            &dialer_protocols,
            None,
        );
        let (listener_result, dialer_result) =
            tokio::join!(listener_result_future, dialer_result_future);
        let outcome = listener_result.expect("listener outcome");
        assert!(outcome.refused, "listener outcome was not a refusal");
        assert_eq!(outcome.remote, Some(dialer_peer));
        assert!(!outcome.connected);
        assert_eq!(outcome.security.as_deref(), Some("/noise"));
        let _ = dialer_result;
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_uses_private_unique_temp() {
        use std::os::unix::fs::PermissionsExt;

        let directory = test_dir("atomic");
        let path = directory.join("marker");
        let fixed_temporary = directory.join("marker.tmp");
        fs::write(&fixed_temporary, b"leftover").expect("write fixed temporary");
        let mut permissions = fixed_temporary
            .metadata()
            .expect("temporary metadata")
            .permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&fixed_temporary, permissions).expect("loosen temporary mode");

        let path_string = path.to_string_lossy().into_owned();
        write_file_atomic(&path_string, b"sample").expect("atomic write");
        assert_eq!(
            fs::metadata(&path)
                .expect("marker metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::read(&fixed_temporary).expect("fixed temporary contents"),
            b"leftover",
            "atomic write reused the fixed temporary sibling"
        );

        let registered = directory.join("registered");
        let registered_temporary = directory.join("registered.tmp");
        fs::write(&registered_temporary, b"leftover").expect("write registration temporary");
        let mut permissions = registered_temporary
            .metadata()
            .expect("registration temporary metadata")
            .permissions();
        permissions.set_mode(0o644);
        fs::set_permissions(&registered_temporary, permissions)
            .expect("loosen registration temporary mode");
        let outcome = SessionOutcome {
            remote: Some(PeerId::random()),
            security: None,
            recorded_suite: None,
            connected: true,
            refused: false,
            error: None,
        };
        let registered_string = registered.to_string_lossy().into_owned();
        write_registered_file(&registered_string, &outcome).expect("write registration marker");
        assert_eq!(
            fs::metadata(&registered)
                .expect("registration metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::read(&registered_temporary).expect("registration temporary contents"),
            b"leftover",
            "registration write reused the fixed temporary sibling"
        );
    }
}
