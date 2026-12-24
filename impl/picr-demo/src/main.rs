//! picr-demo: a real downgrade attack on a real Noise handshake, and
//! PICR catching it. Written against the picr-core v0.2 API.
//!
//! Two in-process hosts run a plaintext suite announcement followed by
//! a Noise XX handshake. Every wire message passes through an attacker
//! function. This models the negotiation shape used by libp2p's
//! multistream-select and SSH's algorithm lists: the plaintext list is
//! covered by nothing, so an attacker can rewrite it freely.
//!
//! With PICR (binding profile BP-T, spec section 6), each side's Offer
//! rides inside a Noise handshake payload next to the static key that
//! authenticates that peer: the responder's offer in message 2, the
//! initiator's in message 3. The dialer decodes and verifies the
//! responder's bound offer right after message 2 arrives, before it
//! sends message 3 or any data; the responder does the same after
//! message 3. Completed sessions are fed to a per-peer PinStore keyed
//! by a stable peer identity. In libp2p this identity is the peer ID,
//! which the Noise handshake authenticates through the static key.

use picr_core::*;
use std::collections::HashMap;
use std::fmt;

// Demo suites. A suite id is a TLS Supported Groups codepoint naming the
// key exchange components and their sizes (threat T5); the exact
// construction, here a Noise pattern, is fixed by the transport. The demo
// hybrid has no assigned codepoint: it runs round 3 Kyber1024 from snow,
// not FIPS 203 ML-KEM, so it uses a private use codepoint.
const DEMO_HYBRID: SuiteId = group::PRIVATE_USE_START;
const SUITE_CLASSICAL: SuiteId = group::X25519;

fn suite_params(s: SuiteId) -> &'static str {
    match s {
        DEMO_HYBRID => "Noise_XXhfs_25519+Kyber1024_ChaChaPoly_BLAKE2s",
        SUITE_CLASSICAL => "Noise_XX_25519_ChaChaPoly_BLAKE2s",
        _ => unreachable!("unknown suite {s:#06x}"),
    }
}

fn suite_label(s: SuiteId) -> String {
    match s {
        DEMO_HYBRID => format!("{s:#06x} XXhfs 25519+Kyber1024 (hybrid, private use)"),
        SUITE_CLASSICAL => format!("{s:#06x} XX 25519 (classical)"),
        _ => format!("{s:#06x} (unknown)"),
    }
}

fn registry() -> SuiteRegistry {
    // The standard table already covers X25519 (classical); the demo's
    // hybrid is added as a private use entry. XXhfs adds the Kyber1024
    // KEM, a NIST category 5 algorithm.
    SuiteRegistry::standard_with(vec![(DEMO_HYBRID, SuiteInfo::hybrid(5))])
        .expect("demo registry is valid")
}

// Protocol versions for the wire announcement. v1 is the current
// deployment protocol: PICR offers ride in the handshake payloads.
// v0 is the old pre-PICR protocol: same Noise XX, no offers.
const PROTO_PICR: u8 = 1;
const PROTO_LEGACY: u8 = 0;

struct Host {
    name: &'static str,
    /// Stable peer identity the pin store is keyed under. This is
    /// deliberately separate from the Noise static key concept: in
    /// libp2p it is the peer ID, and the handshake authenticates the
    /// identity by proving the static key that identity maps to.
    peer_id: &'static str,
    key: snow::Keypair,
    proto: u8,
    suites: Vec<SuiteId>,
    /// The floor this host puts in its own offer's min_pq_level. 0
    /// means the offer itself never refuses a suite.
    min_pq_level: u8,
    /// peer identity -> the static key the handshake must prove for
    /// that identity. The demo pins this mapping out of band; in
    /// libp2p the peer ID itself commits to the key.
    known_keys: HashMap<&'static str, Vec<u8>>,
    pins: PinStore<&'static str>,
}

impl Host {
    fn new(name: &'static str, proto: u8, suites: Vec<SuiteId>, policy: PinPolicy) -> Host {
        // Spec v0.2 section 5: never offer a suite the local registry does
        // not know, or the two sides can compute different expected suites.
        if let Err(s) = registry().check_own_offer(&suites) {
            panic!("{name} would offer {s:#06x}, which its registry does not know");
        }
        // The static key is x25519 under both patterns; XXhfs adds the
        // Kyber1024 KEM as a second ephemeral only.
        let key = snow::Builder::new(suite_params(SUITE_CLASSICAL).parse().unwrap())
            .generate_keypair()
            .unwrap();
        Host {
            name,
            peer_id: name,
            key,
            proto,
            suites,
            min_pq_level: 0,
            known_keys: HashMap::new(),
            pins: PinStore::new(policy).expect("demo pin policy is valid"),
        }
    }

    /// Use an identity string different from the display name, for a
    /// peer that changed software but kept its identity and key.
    fn with_peer_id(mut self, peer_id: &'static str) -> Self {
        self.peer_id = peer_id;
        self
    }

    /// Copy another host's static keypair, for a peer that rolled back
    /// to an older build but kept its identity.
    fn reuse_key(&mut self, other: &Host) {
        self.key.private.clone_from(&other.key.private);
        self.key.public.clone_from(&other.key.public);
    }

    /// Pin the identity to key mapping for a peer.
    fn knows(&mut self, peer: &Host) {
        self.known_keys
            .insert(peer.peer_id, peer.key.public.clone());
    }

    fn offer(&self) -> Offer {
        Offer::new(self.min_pq_level, self.suites.clone())
    }
}

// Which wire message the attacker is currently looking at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wire {
    Announce,    // initiator's plaintext suite list
    Pick,        // responder's plaintext choice
    Payload(u8), // handshake payload before encryption
    Noise(u8),   // handshake ciphertext on the wire
}

fn encode_announce(proto: u8, suites: &[SuiteId]) -> Vec<u8> {
    let list = suites
        .iter()
        .map(|s| format!("{s:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("v{proto}:{list}").into_bytes()
}

fn decode_announce(buf: &[u8]) -> Option<(u8, Vec<SuiteId>)> {
    let text = std::str::from_utf8(buf).ok()?;
    let (v, list) = text.strip_prefix('v')?.split_once(':')?;
    let suites = list
        .split(',')
        .map(|h| u16::from_str_radix(h, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    Some((v.parse().ok()?, suites))
}

fn show_announce(buf: &[u8]) -> String {
    match decode_announce(buf) {
        Some((v, suites)) => format!(
            "proto=v{v} suites=[{}]",
            suites
                .iter()
                .map(|s| format!("{s:#06x}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => format!("garbage ({} bytes)", buf.len()),
    }
}

fn show_pick(buf: &[u8]) -> String {
    match decode_announce(buf) {
        Some((v, s)) if s.len() == 1 => format!("proto=v{v} pick={:#06x}", s[0]),
        _ => format!("garbage ({} bytes)", buf.len()),
    }
}

#[derive(Debug)]
enum Abort {
    Noise(snow::Error),
    NoCommonSuite,
    BadNegotiation,
    /// An offer was present but failed Offer::decode. This always
    /// aborts; it is never treated as "no offer" (R4).
    MalformedOffer {
        side: &'static str,
        err: OfferError,
    },
    /// picr_core::verify rejected the session.
    Binding {
        side: &'static str,
        err: NegoError,
    },
}

impl fmt::Display for Abort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Abort::Noise(e) => write!(f, "noise error: {e}"),
            Abort::NoCommonSuite => write!(f, "no mutually supported suite"),
            Abort::BadNegotiation => write!(f, "malformed negotiation message"),
            Abort::MalformedOffer { side, err } => {
                write!(f, "{side} aborted: offer present but malformed ({err:?})")
            }
            Abort::Binding {
                side,
                err: NegoError::Mismatch { expected, actual },
            } => write!(
                f,
                "{side} aborted: verify mismatch, expected {expected:#06x}, actual {actual:#06x}"
            ),
            Abort::Binding {
                side,
                err: NegoError::NoMutualSuite,
            } => write!(
                f,
                "{side} aborted: offers allow no mutually acceptable suite"
            ),
            Abort::Binding { side, err } => write!(f, "{side} aborted: {err:?}"),
        }
    }
}

/// What one side can honestly claim about a completed handshake.
struct Side {
    /// Noise finished and the remote static key matched the pinned key
    /// for the expected peer identity. The token exists only when that
    /// transport identity check passed.
    peer: Option<AuthenticatedPeer<&'static str>>,
    /// Both offers were present, decoded, and the recompute-and-compare
    /// check passed. None on the legacy path and on any abort.
    binding: Option<VerifiedBinding>,
}

/// What each side ended up holding after the wire exchange.
struct Done {
    /// The suite snow actually ran.
    suite: SuiteId,
    init: Side,
    resp: Side,
}

// Run the plaintext negotiation and the Noise XX handshake for the
// picked suite, threading every wire message through `attacker`.
// `init_peer` is the peer identity the dialer believes it is reaching;
// `resp_peer` is who the responder believes called.
fn run(
    init: &mut Host,
    resp: &mut Host,
    init_peer: &'static str,
    resp_peer: &'static str,
    attacker: &mut dyn FnMut(Wire, &mut Vec<u8>),
    reg: &SuiteRegistry,
) -> Result<Done, Abort> {
    // 1. The vulnerable real-world shape: a plaintext announcement of
    //    supported suites, then the responder picks the first one it
    //    also supports. Nothing authenticates these bytes.
    let mut msg = encode_announce(init.proto, &init.suites);
    println!("{} -> wire   {}", init.name, show_announce(&msg));
    attacker(Wire::Announce, &mut msg);
    println!("wire -> {}   {}", resp.name, show_announce(&msg));
    let (proto, offered) = decode_announce(&msg).ok_or(Abort::BadNegotiation)?;
    let suite = offered
        .iter()
        .copied()
        .find(|s| resp.suites.contains(s))
        .ok_or(Abort::NoCommonSuite)?;

    // 2. The responder answers with its pick under the protocol version
    //    it saw. Also plaintext. The initiator accepts a lower version:
    //    a "v0" reply is indistinguishable from a genuinely old peer.
    let mut pick = format!("v{proto}:{suite:04x}").into_bytes();
    println!("{} -> wire   {}", resp.name, show_pick(&pick));
    attacker(Wire::Pick, &mut pick);
    println!("wire -> {}   {}", init.name, show_pick(&pick));
    let (rproto, rsuite) = decode_announce(&pick)
        .and_then(|(v, s)| (s.len() == 1).then_some((v, s[0])))
        .ok_or(Abort::BadNegotiation)?;
    if !init.suites.contains(&rsuite) {
        return Err(Abort::BadNegotiation);
    }
    let (proto, suite) = (rproto, rsuite);
    println!("negotiated : proto=v{proto}, suite {}", suite_label(suite));

    // 3. Noise XX for the picked suite. Under v1 each offer rides in
    //    the handshake payload that also authenticates that peer's
    //    static key (BP-T). Under v0 there are no offers.
    let params: snow::params::NoiseParams = suite_params(suite).parse().unwrap();
    let mut ih = snow::Builder::new(params.clone())
        .local_private_key(&init.key.private)
        .map_err(Abort::Noise)?
        .build_initiator()
        .map_err(Abort::Noise)?;
    let mut rh = snow::Builder::new(params)
        .local_private_key(&resp.key.private)
        .map_err(Abort::Noise)?
        .build_responder()
        .map_err(Abort::Noise)?;

    let picr = proto == PROTO_PICR;
    let init_offer = if picr { Some(init.offer()) } else { None };
    let resp_offer = if picr { Some(resp.offer()) } else { None };
    let mut p2 = resp_offer
        .as_ref()
        .map_or_else(Vec::new, |o| o.encode().expect("demo offers are valid"));
    let mut p3 = init_offer
        .as_ref()
        .map_or_else(Vec::new, |o| o.encode().expect("demo offers are valid"));

    let mut buf = vec![0u8; 65535];
    let mut payload = vec![0u8; 65535];
    let mut exchange = |from: &str,
                        to: &str,
                        n: u8,
                        send: &mut snow::HandshakeState,
                        recv: &mut snow::HandshakeState,
                        pl: &mut Vec<u8>|
     -> Result<Vec<u8>, Abort> {
        // The payload hook models the offer being corrupted before the
        // transcript covers it, or a peer that sends an offer
        // inconsistent with its negotiation. On the wire itself the
        // AEAD would just kill the message.
        attacker(Wire::Payload(n), pl);
        let len = send.write_message(pl, &mut buf).map_err(Abort::Noise)?;
        let mut m = buf[..len].to_vec();
        attacker(Wire::Noise(n), &mut m);
        let plen = recv.read_message(&m, &mut payload).map_err(Abort::Noise)?;
        println!("{from} -> {to}   noise msg{n} ({} bytes)", m.len());
        Ok(payload[..plen].to_vec())
    };

    // XX: -> e ; <- e, ee, s, es ; -> s, se  (XXhfs adds e1 tokens).
    // Payloads: none in msg1, responder offer in msg2, initiator offer
    // in msg3, each beside the static key that binds it to a peer.
    exchange(init.name, resp.name, 1, &mut ih, &mut rh, &mut Vec::new())?;
    let rbytes = exchange(resp.name, init.name, 2, &mut rh, &mut ih, &mut p2)?;

    // The dialer's check: immediately after message 2, before message
    // 3 or any data. A present but malformed offer aborts with an
    // explicit reason; an absent offer is the distinct legacy path and
    // leaves the session unbound.
    let init_peer_offer = if rbytes.is_empty() {
        None
    } else {
        Some(Offer::decode(&rbytes).map_err(|err| Abort::MalformedOffer {
            side: init.name,
            err,
        })?)
    };
    let mut init_binding = None;
    match (&init_offer, &init_peer_offer) {
        (Some(mine), Some(theirs)) => {
            match verify_binding_as(Role::Initiator, mine, theirs, suite, reg) {
                Ok(binding) => {
                    println!(
                        "{} check   : verify ok, expected == actual == {}",
                        init.name,
                        suite_label(binding.suite())
                    );
                    init_binding = Some(binding);
                }
                Err(err) => {
                    return Err(Abort::Binding {
                        side: init.name,
                        err,
                    });
                }
            }
        }
        _ => println!(
            "{} check   : peer sent no offer (legacy path); binding stays unverified",
            init.name
        ),
    }

    let ibytes = exchange(init.name, resp.name, 3, &mut ih, &mut rh, &mut p3)?;

    // The responder's check: after message 3, same rules.
    let resp_peer_offer = if ibytes.is_empty() {
        None
    } else {
        Some(Offer::decode(&ibytes).map_err(|err| Abort::MalformedOffer {
            side: resp.name,
            err,
        })?)
    };
    let mut resp_binding = None;
    match (&resp_offer, &resp_peer_offer) {
        (Some(mine), Some(theirs)) => {
            match verify_binding_as(Role::Responder, mine, theirs, suite, reg) {
                Ok(binding) => {
                    println!(
                        "{} check   : verify ok, expected == actual == {}",
                        resp.name,
                        suite_label(binding.suite())
                    );
                    resp_binding = Some(binding);
                }
                Err(err) => {
                    return Err(Abort::Binding {
                        side: resp.name,
                        err,
                    });
                }
            }
        }
        _ => println!(
            "{} check   : peer sent no offer (legacy path); binding stays unverified",
            resp.name
        ),
    }

    // Identity evidence: the handshake completed and the remote static
    // key is the one pinned for the expected peer identity. An
    // impostor with a different key completes Noise fine but fails
    // here, exactly like a libp2p peer-ID check.
    let init_remote = ih.get_remote_static().unwrap_or_default().to_vec();
    let resp_remote = rh.get_remote_static().unwrap_or_default().to_vec();
    let init_authenticated = if ih.is_handshake_finished() {
        AuthenticatedPeer::authenticate_with(&init_peer, |expected| {
            init.known_keys
                .get(*expected)
                .is_some_and(|k| k.as_slice() == init_remote.as_slice())
        })
    } else {
        None
    };
    let resp_authenticated = if rh.is_handshake_finished() {
        AuthenticatedPeer::authenticate_with(&resp_peer, |expected| {
            resp.known_keys
                .get(*expected)
                .is_some_and(|k| k.as_slice() == resp_remote.as_slice())
        })
    } else {
        None
    };
    let init_auth = init_authenticated.is_some();
    let resp_auth = resp_authenticated.is_some();

    println!("handshake  : {} complete", suite_params(suite));
    println!(
        "{} auth    : peer={init_peer} identity {}authenticated",
        init.name,
        if init_auth { "" } else { "NOT " }
    );
    println!(
        "{} auth    : peer={resp_peer} identity {}authenticated",
        resp.name,
        if resp_auth { "" } else { "NOT " }
    );

    Ok(Done {
        suite,
        init: Side {
            peer: init_authenticated,
            binding: init_binding,
        },
        resp: Side {
            peer: resp_authenticated,
            binding: resp_binding,
        },
    })
}

// Feed one completed handshake into the host's PinStore for the peer
// and print the verdict plus every audit event. The session evidence is
// the suite snow actually ran, the identity token produced by the Noise
// identity check, and the binding token returned by verification.
fn settle(
    host: &mut Host,
    peer: &'static str,
    side: &Side,
    suite: SuiteId,
    time: Time,
    reg: &SuiteRegistry,
) -> Verdict {
    let s = side.binding.map_or_else(
        || Session::unbound(time, Some(suite)),
        |binding| Session::bound(time, binding),
    );
    let out = match &side.peer {
        Some(authenticated) => host.pins.observe(authenticated, &s, reg),
        None => host.pins.observe_unauthenticated(&peer, &s, reg),
    };
    println!(
        "{} pins    : {} -> {:?} (auth={} suite={} binding={})",
        host.name,
        peer,
        out.verdict,
        side.peer.is_some(),
        s.suite()
            .map(|x| format!("{x:#06x}"))
            .unwrap_or_else(|| "none".into()),
        s.binding_verified()
    );
    if out.events.is_empty() {
        println!("  audit    : (none)");
    }
    for ev in &out.events {
        println!("  audit    : [{}] {}", ev.peer, show_kind(&ev.kind));
    }
    out.verdict
}

// The dialer API: what the pin store expects from a peer before we
// connect to it.
fn preflight(dialer: &Host, peer: &'static str, now: Time) {
    let lvl = dialer.pins.required_pq_level(&peer, now);
    let be = dialer.pins.binding_expected(&peer, now);
    println!(
        "{} dialer  : peer={peer} required_pq_level={lvl} binding_expected={be}",
        dialer.name
    );
}

fn show_kind(k: &EventKind) -> String {
    match k {
        EventKind::Finding { finding, action } => {
            format!("finding {finding:?}, action={action:?}")
        }
        EventKind::Raised { from, to } => format!("pin raised pq_level {from} -> {to}"),
        EventKind::BindingPinned => "binding pinned".into(),
        EventKind::SuiteChanged { from } => format!("suite changed from 0x{from:04x}"),
        EventKind::Expired { level, binding } => {
            format!("pin expired, was level {level}, binding={binding}")
        }
        EventKind::Reset { level, binding } => {
            format!("pin reset, was level {level}, binding={binding}")
        }
        EventKind::StoreFull => "store full, peer not pinned".into(),
        EventKind::Unauthenticated => {
            "identity not authenticated; no per-peer state read or written".into()
        }
        EventKind::TransportUnobserved => {
            "transport cannot report the suite; peer record untouched".into()
        }
    }
}

fn section(title: &str) {
    println!("\n=== {title} ===");
}

fn honest(_: Wire, _: &mut Vec<u8>) {}

// Attacker: delete the hybrid suite from the plaintext announcement.
// Everything else passes through untouched.
fn strip_hybrid(_: Wire, msg: &mut Vec<u8>) {
    if let Some((v, mut suites)) = decode_announce(msg) {
        suites.retain(|s| *s != DEMO_HYBRID);
        if !suites.is_empty() {
            *msg = encode_announce(v, &suites);
        }
    }
}

// Attacker: rewrite the announcement to the pre-PICR version and pin
// the suite list to classical only. The responder then answers v0 and
// neither side can tell whether the other is really a legacy peer.
// This is the full strip: the bound offers that would let verify()
// recompute the negotiation are never sent.
fn force_legacy(_: Wire, msg: &mut Vec<u8>) {
    if decode_announce(msg).is_some() {
        *msg = encode_announce(PROTO_LEGACY, &[SUITE_CLASSICAL]);
    }
}

fn main() {
    let reg = registry();
    let both = vec![DEMO_HYBRID, SUITE_CLASSICAL];
    let mut clock: Time = 1_000;

    section("Scenario 1: clean hybrid run, offers bound and verified");
    let log_only = PinPolicy {
        on_weakened: Action::Log,
        ..PinPolicy::default()
    };
    let mut alice = Host::new("alice", PROTO_PICR, both.clone(), log_only.clone());
    let mut bob = Host::new("bob", PROTO_PICR, both.clone(), log_only);
    alice.knows(&bob);
    bob.knows(&alice);
    preflight(&alice, "bob", clock);
    let d = run(&mut alice, &mut bob, "bob", "alice", &mut honest, &reg).unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut alice, "bob", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut bob, "alice", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );

    section("Scenario 2: first contact, hybrid stripped and binding forced off");
    let mut carol = Host::new("carol", PROTO_PICR, both.clone(), PinPolicy::default());
    let mut dave = Host::new("dave", PROTO_PICR, both.clone(), PinPolicy::default());
    carol.knows(&dave);
    dave.knows(&carol);
    clock += 1;
    preflight(&carol, "dave", clock);
    let d = run(
        &mut carol,
        &mut dave,
        "dave",
        "carol",
        &mut force_legacy,
        &reg,
    )
    .unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut carol, "dave", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut dave, "carol", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!(
        "result     : accepted, nothing logged. With no pin and no bound\n             offer there is nothing to recompute: a first-contact strip\n             is indistinguishable from an honestly weak peer."
    );

    section("Scenario 3: pinned peer, strip attack (explicit log-only measurement posture)");
    println!("-- attacker strips the hybrid but leaves the binding alone");
    clock += 1;
    preflight(&alice, "bob", clock);
    match run(
        &mut alice,
        &mut bob,
        "bob",
        "alice",
        &mut strip_hybrid,
        &reg,
    ) {
        Ok(_) => panic!("the handshake must not complete"),
        Err(e) => {
            println!("result     : {e}");
            assert!(matches!(
                e,
                Abort::Binding {
                    err: NegoError::Mismatch { .. },
                    ..
                }
            ));
        }
    }
    println!("-- so a real attacker must also strip the binding itself");
    clock += 1;
    preflight(&alice, "bob", clock);
    let d = run(
        &mut alice,
        &mut bob,
        "bob",
        "alice",
        &mut force_legacy,
        &reg,
    )
    .unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut alice, "bob", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut bob, "alice", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!("result     : accepted; findings logged, not refused");

    section("Scenario 4: pinned peer, strip attack, default on_weakened = Refuse");
    let mut erin = Host::new("erin", PROTO_PICR, both.clone(), PinPolicy::default());
    let mut frank = Host::new("frank", PROTO_PICR, both.clone(), PinPolicy::default());
    erin.knows(&frank);
    frank.knows(&erin);
    println!("-- first a clean run to establish the pin");
    clock += 1;
    let d = run(&mut erin, &mut frank, "frank", "erin", &mut honest, &reg).unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut erin, "frank", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut frank, "erin", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!("-- then the attacker strips the hybrid and the binding");
    clock += 1;
    preflight(&erin, "frank", clock);
    let d = run(
        &mut erin,
        &mut frank,
        "frank",
        "erin",
        &mut force_legacy,
        &reg,
    )
    .unwrap();
    clock += 1;
    let v1 = settle(&mut erin, "frank", &d.init, d.suite, clock, &reg);
    let v2 = settle(&mut frank, "erin", &d.resp, d.suite, clock, &reg);
    assert_eq!(v1, Verdict::Refuse);
    assert_eq!(v2, Verdict::Refuse);
    println!("result     : both sides refuse; a refused session changes no state");
    if let Some(p) = erin.pins.pin(&"frank", clock) {
        println!("erin pins  : frank watermark still at pq_level {}", p.level);
    }

    section("Scenario 5: dialer prevention via min_pq_level");
    println!(
        "-- the peer rolled back to a classical-only build, keeping its\n   identity and key; its bound offer is truthful, so verify passes"
    );
    let mut bob_old = Host::new(
        "bob-old",
        PROTO_PICR,
        vec![SUITE_CLASSICAL],
        PinPolicy::default(),
    )
    .with_peer_id("bob");
    bob_old.reuse_key(&bob);
    bob_old.knows(&alice);
    clock += 1;
    preflight(&alice, "bob", clock);
    let d = run(&mut alice, &mut bob_old, "bob", "alice", &mut honest, &reg).unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut alice, "bob", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!(
        "result     : SuiteWeakened. Both offers were bound and verified, but\n             they cover only what they list, so the store compares the\n             session with the learned level like any other. Alice runs the\n             log-only posture of scenario 3; the default policy refuses"
    );
    println!("-- same peer, dialer puts required_pq_level into its offer floor");
    clock += 1;
    let floor = alice.pins.required_pq_level(&"bob", clock);
    alice.min_pq_level = floor;
    preflight(&alice, "bob", clock);
    match run(&mut alice, &mut bob_old, "bob", "alice", &mut honest, &reg) {
        Ok(_) => panic!("the handshake must not complete"),
        Err(e) => {
            println!("result     : {e}");
            assert!(matches!(
                e,
                Abort::Binding {
                    err: NegoError::NoMutualSuite,
                    ..
                }
            ));
        }
    }
    println!(
        "result     : aborted after message 2; the handshake itself\n             cannot settle below the learned floor, and no state changed"
    );

    section("Scenario 6: tampering with a bound offer on the wire");
    // The offer rides inside an encrypted Noise payload, so a network
    // attacker who flips a bit in it breaks the AEAD and the handshake
    // dies before verify() ever runs.
    let mut ken = Host::new("ken", PROTO_PICR, both.clone(), PinPolicy::default());
    let mut liz = Host::new("liz", PROTO_PICR, both.clone(), PinPolicy::default());
    ken.knows(&liz);
    liz.knows(&ken);
    clock += 1;
    preflight(&ken, "liz", clock);
    let mut flip = |w: Wire, msg: &mut Vec<u8>| {
        if w == Wire::Noise(2) {
            if let Some(last) = msg.last_mut() {
                *last ^= 0x01;
            }
            println!("attacker   : flipped one bit of noise msg2 on the wire");
        }
    };
    match run(&mut ken, &mut liz, "liz", "ken", &mut flip, &reg) {
        Ok(_) => panic!("the handshake must not complete"),
        Err(e) => {
            println!("result     : {e}");
            assert!(matches!(e, Abort::Noise(_)));
        }
    }
    println!(
        "result     : the transport rejects it; no network attacker can\n             change a bound offer and keep the handshake alive"
    );

    section("Scenario 7: a peer whose bound offer disagrees with what it ran");
    // Not a network attack (see scenario 6): this models a buggy or
    // compromised peer whose bound offer is inconsistent with the suite
    // its negotiation picked. The payload is changed before encryption,
    // so it decodes fine and verify() is what catches it.
    let mut grace = Host::new("grace", PROTO_PICR, both.clone(), PinPolicy::default());
    let mut heidi = Host::new("heidi", PROTO_PICR, both.clone(), PinPolicy::default());
    grace.knows(&heidi);
    heidi.knows(&grace);
    clock += 1;
    preflight(&grace, "heidi", clock);
    let mut corrupt = |w: Wire, msg: &mut Vec<u8>| {
        if w == Wire::Payload(2) {
            let [hi, lo] = DEMO_HYBRID.to_be_bytes();
            if let Some(i) = msg.windows(2).position(|w| w[0] == hi && w[1] == lo) {
                let fake: SuiteId = 0x0bad;
                [msg[i], msg[i + 1]] = fake.to_be_bytes();
                println!(
                    "faulty peer: its bound offer says {fake:#06x} where it offers {DEMO_HYBRID:#06x}"
                );
            }
        }
    };
    match run(&mut grace, &mut heidi, "heidi", "grace", &mut corrupt, &reg) {
        Ok(_) => panic!("the handshake must not complete"),
        Err(e) => {
            println!("result     : {e}");
            assert!(matches!(e, Abort::Binding { .. }));
        }
    }

    section("Scenario 8: a present but malformed offer aborts");
    let mut ivy = Host::new("ivy", PROTO_PICR, both.clone(), PinPolicy::default());
    let mut judy = Host::new("judy", PROTO_PICR, both.clone(), PinPolicy::default());
    ivy.knows(&judy);
    judy.knows(&ivy);
    clock += 1;
    preflight(&ivy, "judy", clock);
    let mut garble = |w: Wire, msg: &mut Vec<u8>| {
        if w == Wire::Payload(2) {
            msg.push(0xaa);
            println!("faulty peer: sends its bound offer with a stray trailing byte");
        }
    };
    match run(&mut ivy, &mut judy, "judy", "ivy", &mut garble, &reg) {
        Ok(_) => panic!("the handshake must not complete"),
        Err(e) => {
            println!("result     : {e}");
            assert!(matches!(e, Abort::MalformedOffer { .. }));
        }
    }
    println!(
        "result     : malformed is never treated as absent; the legacy\n             path is only for a peer that sent no offer at all"
    );

    section("Scenario 9: wrong static key touches no pin state");
    // An impostor serves bob's address with its own static key. Noise
    // XX completes (any static key authenticates as itself), the bound
    // offers even verify, but the identity check fails: the remote
    // static is not the key pinned for "bob".
    let bob_pin = alice.pins.pin(&"bob", clock);
    assert!(bob_pin.is_some());
    let mut mallory = Host::new("mallory", PROTO_PICR, both.clone(), PinPolicy::default());
    mallory.knows(&alice);
    clock += 1;
    preflight(&alice, "bob", clock);
    let d = run(&mut alice, &mut mallory, "bob", "alice", &mut honest, &reg).unwrap();
    clock += 1;
    settle(&mut alice, "bob", &d.init, d.suite, clock, &reg);
    settle(&mut mallory, "alice", &d.resp, d.suite, clock, &reg);
    assert_eq!(alice.pins.pin(&"bob", clock), bob_pin);
    if let Some(p) = alice.pins.pin(&"bob", clock) {
        println!(
            "alice pins : bob watermark unchanged at pq_level {}",
            p.level
        );
    }
    println!(
        "result     : alice closes; an unauthenticated session reads and\n             writes no per-peer state, whatever it claims to have run"
    );

    section("Scenario 10: a bound classical run still pins the binding");
    // Two peers whose only common suite is classical still bind their
    // offers: the watermark stays at level 0, but the pin records that
    // the peer binds. When the attacker then forces the legacy path so
    // no offers are sent, the session is indistinguishable from an
    // older pre-PICR peer on the wire, yet the pin remembers the
    // binding and logs BindingLost. This is the "stripped extension
    // looks like an older peer" case from py-libp2p PR #1310.
    let mut nina = Host::new(
        "nina",
        PROTO_PICR,
        vec![SUITE_CLASSICAL],
        PinPolicy::default(),
    );
    let mut omar = Host::new(
        "omar",
        PROTO_PICR,
        vec![SUITE_CLASSICAL],
        PinPolicy::default(),
    );
    nina.knows(&omar);
    omar.knows(&nina);
    clock += 1;
    preflight(&nina, "omar", clock);
    let d = run(&mut nina, &mut omar, "omar", "nina", &mut honest, &reg).unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut nina, "omar", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut omar, "nina", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!("-- then the attacker forces the legacy path: no offers are sent");
    clock += 1;
    preflight(&nina, "omar", clock);
    let d = run(
        &mut nina,
        &mut omar,
        "omar",
        "nina",
        &mut force_legacy,
        &reg,
    )
    .unwrap();
    clock += 1;
    assert_eq!(
        settle(&mut nina, "omar", &d.init, d.suite, clock, &reg),
        Verdict::Accept
    );
    assert_eq!(
        settle(&mut omar, "nina", &d.resp, d.suite, clock, &reg),
        Verdict::Accept
    );
    println!(
        "result     : accepted; BindingLost logged. On the wire this is\n             just an older peer, but the pin remembers the binding"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // The README says the demo's hybrid is a private use entry at level 5
    // and the classical suite is level 0. Pin that here so the text cannot
    // drift from the registry the scenarios actually use.
    #[test]
    fn demo_registry_levels_match_readme() {
        let reg = registry();
        assert_eq!(reg.pq_level(DEMO_HYBRID), Some(5));
        assert_eq!(reg.pq_level(SUITE_CLASSICAL), Some(0));
        assert_eq!(DEMO_HYBRID, group::PRIVATE_USE_START);
    }

    // Scenario 4 and the "Honest limits" section rely on the default
    // policy refusing a weakened pinned peer, while binding-loss and
    // unknown-suite findings stay log-only.
    #[test]
    fn default_policy_matches_readme() {
        let policy = PinPolicy::default();
        assert_eq!(policy.on_weakened, Action::Refuse);
        assert_eq!(policy.on_binding_lost, Action::Log);
        assert_eq!(policy.on_unknown_suite, Action::Log);
        assert_eq!(policy.global_min_pq_level, 0);
    }
}
