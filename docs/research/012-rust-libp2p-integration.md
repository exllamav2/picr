# rust-libp2p integration: hook points and a first PR

This is a design study of the revision below. The
[Rust guard](../../impl/picr-libp2p-rs/README.md) now observes QUIC as
unobservable by default. Its experimental Noise codec has no transport
hook in stock rust-libp2p.

Date: 2026-12-10. Based on a read of libp2p/rust-libp2p `main` at
`d27588fd08d52b1f4a3e91aa2ad7176db63409ff` (shallow clone). Pinned
dependency versions from `Cargo.lock`: snow 0.10.0, rustls 0.23.46,
futures-rustls 0.26.0, quinn 0.11.12, multistream-select 0.15.0
(vendored at `misc/multistream-select`). Status: working document.
Companion to note 010, which covers py-libp2p. This note maps the same
plan onto the Rust stack: where selection happens, where a PICR offer
could ride, where the pin store can sit, and the smallest upstream PR.

Implementation update, 2026-12-13: the prototype now exists in
`impl/picr-libp2p-rs`. The section 5 code below is the original
pre-typed sketch, not current API: the integrated Rust core uses
`verify_binding`/`verify_binding_as`, `AuthenticatedPeer`,
`Session::unbound`, and opt-in `Session::unobservable` QUIC evidence.
See `impl/picr-libp2p-rs/README.md` and
`docs/design/typed-evidence.md` before copying anything.

Update, 2026-12-14: QUIC observation is now on by default. The default
of `PicrHandle::with_observe_unguarded_transports` is `true`
(`impl/picr-libp2p-rs/src/handle.rs:96`), so QUIC sessions are observed
as `Session::unobservable` under spec 7.2 rule 8 and nonzero floors and
static pins apply. `with_observe_unguarded_transports(false)` is the
opt-out. The "opt-in" wording above describes the state on 2026-12-13.

---

## 1. Where security protocol selection happens

For TCP-style transports, security selection is
`Builder::authenticate` in `core/src/transport/upgrade.rs:97`. It wraps
the base transport in `upgrade::apply` (`core/src/upgrade/apply.rs:39`),
which runs multistream-select:

- outbound: `multistream_select::dialer_select_proto` (apply.rs:79)
- inbound: `multistream_select::listener_select_proto` (apply.rs:65)

The chosen protocol id is then passed to the security upgrade as `info`
(`upgrade_inbound` at apply.rs:140, `upgrade_outbound` at apply.rs:222).
Outside the upgrade itself the id is kept only in a `tracing::trace!`
call (apply.rs:151, :233). `Negotiated<T>`
(`misc/multistream-select/src/negotiated.rs`) has no accessor for it.
So today: **the negotiated protocol id is delivered to the upgrade and
then discarded.** Both shipped configs ignore it: `noise::Config`
offers only `"/noise"` (`transports/noise/src/lib.rs:170-176`,
`_: Self::Info` at :187 and :212) and `tls::Config` offers only
`"/tls/1.0.0"` (`transports/tls/src/upgrade.rs:83-89`).

The negotiation shape matters for the attack model. In
multistream-select the dialer proposes protocols one at a time, in its
`protocol_info()` order, and the listener answers `na` until it accepts
one (`misc/multistream-select/src/dialer_select.rs`, the
SendProtocol/AwaitProtocol loop at :125-184). `Version::V1Lazy`, used by
the TCP builder (`libp2p/src/builder/phase/tcp.rs:85`), only shortens
the single-protocol case. So the strip attack in rust-libp2p is a
forged `na` for the hybrid proposal rather than a deleted list entry;
the effect and the fix are the same. The selection semantics match
PICR `expected`: the first entry in the dialer's order that the
responder supports is what runs.

Multiple security configs are combined by `SelectSecurityUpgrade`
(`libp2p/src/builder/select_security.rs:39`), built from the security
tuple in `IntoSecurityUpgrade` (`libp2p/src/builder/phase.rs:58-78`).
Its `Info` is `Either<A::Info, B::Info>` and its `Output` is
`(PeerId, future::Either<TA, TB>)` (:83, :104), so a wrapper upgrade
sees both the selected protocol id and the authenticated peer id.
Nothing downstream sees the id: `FromSwarm::ConnectionEstablished`
carries `peer_id`, `connection_id`, `endpoint`, `failed_addresses` and
a count, nothing about security (`swarm/src/behaviour.rs:487-493`).

Two transports bypass `authenticate` entirely. QUIC is a whole
`Transport` (`transports/quic/src/transport.rs`, `Output = (PeerId,
Connection)` at :215). WebRTC opens its own Noise channel internally,
calling `noise::Config`'s upgrade methods directly with a fingerprint
prologue (`misc/webrtc-utils/src/noise.rs:33-70`), which means any
extension added inside `noise::Config` reaches WebRTC too, while any
wrapper around `authenticate` does not.

## 2. Noise

### Where the offer can ride

The handshake message payload is `proto::NoiseHandshakePayload`
(`transports/noise/src/generated/payload.proto`):

- `identity_key` = 1, `identity_sig` = 2, `extensions` = 4
- `NoiseExtensions`: `webtransport_certhashes` = 1, `stream_muxers` = 2

`stream_muxers` is declared in the proto but never filled by the
current code. The whole protobuf is serialized and passed to
`snow::HandshakeState::write_message`
(`transports/noise/src/io/framed.rs:101-120`), so every extension byte
is inside `h` and under the AEAD of that message. In XX, message 2
carries the responder's static key and message 3 carries the
initiator's; a payload in either is therefore bound to the static key
in the same message, and through `identity_sig` (verified at
`State::finish`, `io/handshake.rs:111-117`) to the peer identity. That
is exactly the carrier BP-T needs, already implemented for
`webtransport_certhashes`: `Config::with_webtransport_certhashes`
(`lib.rs:124-127`) feeds a config value into `send_identity`
(`io/handshake.rs:259-267`). A PICR offer field would follow the same
path, for example `bytes picr_offer = 3` inside `NoiseExtensions`, or
the field numbers py-libp2p #1310 uses if wire compatibility with that
effort is wanted (see OQ-R2).

### Where the check must run

Message order in `Config` (`lib.rs:187-225`):

- responder: `recv_empty` (msg1), `send_identity` (msg2),
  `recv_identity` (msg3)
- initiator: `send_empty` (msg1), `recv_identity` (msg2),
  `send_identity` (msg3)

The dialer's `verify_as` must run between `recv_identity` and
`send_identity` inside `upgrade_outbound` (lib.rs:216-217), before
message 3 carries the initiator's own identity and offer (spec R3).
The responder checks after `recv_identity` in `upgrade_inbound`.
Checking at `finish()` is too late for the dialer. One caveat: at
`recv_identity` time the remote `identity_sig` has not yet been
verified (that happens in `finish`). The pieces needed to verify it
early are all in hand at that point: `pb.identity_key`,
`pb.identity_sig` (stored on `State` at io/handshake.rs:233-237), and
the remote static key already set in the snow session after
`read_message` of message 2. Whether the offer check should be
preceded by an early signature check is a design question; the cheap
version relies on `finish` still catching a bad signature and aborting
the connection before any application data.

### What is missing today

- `recv_identity` stores the remote's extensions on
  `State.remote_extensions` (io/handshake.rs:61, :239-241), but
  `finish()` only reads them for the certhash check
  (io/handshake.rs:119-141) and drops them. `io::Output<T>`
  (io.rs:40-46) does not carry them. Surfacing remote extensions (or a
  typed remote offer, and a `binding_verified` flag) out of the
  handshake is a small additive change, and it is the piece the outer
  pin store needs.
- The protobuf would need the new field described above, in
  `transports/noise/src/generated/payload.proto`, regenerated via
  `misc/gen-proto`.
- snow: `noise_params_into_builder` uses a custom `CryptoResolver`
  (`protocol.rs:42-57`, :168-210) and the crate pins snow 0.10.0.
  Payload handling, prologue and `get_remote_static` are all exposed
  and fine. The missing part is the hybrid pattern itself: released
  snow supports `XXhfs` only behind `use-pqcrypto-kyber1024`
  (Kyber1024, which picr-demo uses; it is the wrong algorithm for the
  libp2p draft). ML-KEM-768 in snow is mcginty/snow PR #210, "Add
  ML-KEM-768 (FIPS 203) to the HFS extension", still open with active
  discussion as of 2026-12-10.

Related upstream work, confirmed via `gh` on 2026-12-10:

- rust-libp2p PR #6481 (draft, royzah, branch `feat/noise-mlkem-hfs`,
  head `9b2a9553`) implements the hybrid pattern: a `mlkem-hfs`
  feature, `protocol_info()` returning
  `["/noise-mlkem768-hfs/0.1.0", "/noise"]` in that order, the pattern
  selected from `info` (`params_for`), and `with_classical_fallback`
  for strict mode. It currently patches crates-io snow to the author's
  fork branch `feat/ml-kem-hfs` until mcginty/snow#210 lands. Only
  files under `transports/noise/` plus manifests are touched.
- libp2p/specs PR #727 is the draft spec that names
  `/noise-mlkem768-hfs/0.1.0` and documents the strip attack in its
  "Downgrade to classical /noise" section.

If #6481 lands, `info` inside the upgrade already distinguishes
classical from hybrid, so the suite for `Session` falls out of the
protocol id directly (per spec section 3: `/noise` = 0x001d,
`/noise-mlkem768-hfs/0.1.0` = 0x11ec).

## 3. TLS (libp2p-tls on rustls)

- rustls 0.23.46 is pinned, with `prefer-post-quantum` already enabled
  (`transports/tls/Cargo.toml`). `crypto_provider(require_post_quantum)`
  (`transports/tls/src/lib.rs:45-52`) restricts `kx_groups` to
  `X25519MLKEM768` when set, surfaced as `Config::require_post_quantum`
  (`transports/tls/src/upgrade.rs:72-80`). Strict mode for TLS is
  merged on `main` but not in the libp2p 0.57.1 release.
- The negotiated group is reachable today. rustls exposes
  `CommonState::negotiated_key_exchange_group() -> Option<&'static dyn
  SupportedKxGroup>` (confirmed on docs.rs for 0.23.46, and used by the
  in-crate test at lib.rs:178-181). `TlsStream::get_ref().1` is the
  `&CommonState` (upgrade.rs:107, :138, :146-153), so after the upgrade
  a caller can do
  `stream.get_ref().1.negotiated_key_exchange_group().map(|g| g.name())`
  and get `NamedGroup::X25519MLKEM768` or `NamedGroup::X25519`.
  `u16::from(named_group)` gives the IANA codepoint, which maps one to
  one onto `SuiteId` (an `as u16` cast does not compile, because
  `NamedGroup` has an `Unknown(u16)` variant). No upstream change is needed for suite
  reporting on TLS.
- Offer carrier: the self-signed libp2p certificate already carries a
  signed extension (`P2P_EXT_OID` 1.3.6.1.4.1.53594.1.1,
  `certificate.rs:34`, built by `make_libp2p_extension` at :240-274 via
  rcgen `CustomExtension::from_oid_content`), and `generate` (:88-118)
  runs once per `Config`, not per connection. A PICR offer as a second
  cert extension is technically possible and would be bound to the
  peer identity by construction, but the offer would be frozen at
  config-build time and the bigger problem is semantic: PICR's
  `expected` picks by the initiator's order, while a TLS server may
  choose a group by its own preference and key share availability.
  Spec section 5 says a BP-T profile for TLS must define its own
  `expected`; none exists. Which side's order rustls follows for kx
  group selection is unconfirmed. So TLS points to BP-C, not a cert
  field. Note also that TLS 1.3's transcript already covers
  `supported_groups`: a MITM strip of the extension fails the
  handshake outright. PICR's marginal value on `/tls` is the
  declared-vs-offered check and the pin store, not a new
  per-handshake defence.
- BP-C is implementable without touching rustls: after
  `upgrade_outbound`/`upgrade_inbound` returns
  `(PeerId, TlsStream<C>)`, the holder of the stream can run the
  role-labelled restatement inside the channel before the muxer gets
  the stream. The place to do it is the upgrade wrapper sketched in
  section 5.

## 4. QUIC (libp2p-quic on quinn plus rustls)

- quinn 0.11.12 with the `rustls-aws-lc-rs` feature. The QUIC config
  reuses `libp2p_tls::make_client_config` / `make_server_config`
  (`transports/quic/src/config.rs:80-89`), so the same crypto provider,
  the same X25519MLKEM768 preference, and the same
  `require_post_quantum` switch (config.rs:113-127) apply to QUIC.
  This is on `main`; the released libp2p 0.57.1 (libp2p-tls 0.7.0,
  libp2p-quic 0.14.0) has the X25519MLKEM768 preference but no
  `require_post_quantum`, and keeps the QUIC TLS configs private.
- Peer identity: `remote_peer_id`
  (`transports/quic/src/connection/connecting.rs:55-78`) downcasts
  `quinn::Connection::peer_identity()` to `Box<Vec<CertificateDer>>`
  and parses the libp2p cert. The dialer also checks the authenticated
  peer id against the expected one (transport.rs:348-361).
- Negotiated group: **not exposed**. quinn's crypto accessors on
  `Connection` are `peer_identity()` and `handshake_data()`; the latter
  downcasts to `quinn_proto::crypto::rustls::HandshakeData`, which in
  quinn-proto 0.11.x has only `protocol` (ALPN) and `server_name`
  fields. There is no way to read the negotiated key exchange group
  through quinn's public API today. A QUIC session therefore reported
  `suite: None` in the original legacy sketch, which the pin store treated
  as measured level 0 and a `SuiteUnknown` finding. In the integrated
  implementation this is `Session::unobservable`: `SuiteUnknown` and
  `TransportUnobserved` are emitted, but the learned record is neither
  read nor written. Fixing the evidence gap is a quinn-proto change (a new
  `HandshakeData` field or a `Session` accessor), then a few lines in
  `remote_peer_id`'s caller. Whether upstream would take that is
  unconfirmed.
- Offer carrier: no usable path through quinn's public API for custom
  transport parameters. The realistic option is BP-C inside the
  channel after connect, or keying QUIC sessions as suite-unknown and
  relying on the binding pin (see OQ-R4).

## 5. Where the PinStore lives

Three candidate homes, in increasing order of fit:

- **A `NetworkBehaviour`.** Sees `ConnectionEstablished` (peer id,
  endpoint, connection id) but nothing about the security protocol or
  binding. Insufficient on its own; it can only consume audit events
  produced elsewhere.
- **A wrapper `Transport`.** `Transport::Output` is
  `(PeerId, StreamMuxerBox)`; the protocol id is already gone. Useful
  only for transports with no security upgrade of their own, such as
  observing QUIC sessions as suite-unknown.
- **An upgrade wrapper at the `authenticate` stage.** This is the
  right place. Wrapping `SelectSecurityUpgrade` (or any security
  upgrade) gives the wrapper `info` = the exact negotiated protocol
  id, `(PeerId, D)` = the authenticated peer plus the secured stream,
  and it runs strictly before multiplex, hence before any application
  data. For the TLS arm it can also read
  `CommonState::negotiated_key_exchange_group()` off the output. The
  dialer path goes through the same code, and because the wrapper is
  `Clone` and built at `SwarmBuilder` time, a shared
  `Arc<Mutex<PinStore<PeerId>>>` handle can be handed to the
  application or a behaviour for audit draining, persistence
  (`iter`/`restore`), and pre-dial queries.

What the wrapper cannot do is run the per-handshake `verify_as`
itself: by the time the inner upgrade returns, message 3 has already
been sent. `verify` must live inside `noise::Config` (section 2). The
wrapper consumes its result via `Session.binding_verified` in this
pre-typed-evidence sketch; the current Rust API instead passes the
`VerifiedBinding` token in `Session::bound`.

Sketch, not compiled, of the minimal API:

```rust
// picr_core types used: Offer, verify_as, Role, PinStore, PinPolicy,
// Session, Outcome, Verdict, AuditEvent, Finding, SuiteId,
// SuiteRegistry, Time.

/// What a secured connection can honestly report to the pin store
/// (spec 7.6: every field is a host security assertion).
pub trait SessionEvidence {
    /// The suite that actually ran, if the transport can report it.
    fn negotiated_suite(&self) -> Option<SuiteId>;
    /// Both offers were carried in the authenticated transcript and
    /// verify() passed. False unless the inner transport says so.
    fn binding_verified(&self) -> bool;
}

impl<T> SessionEvidence for libp2p_tls::TlsStream<T> {
    fn negotiated_suite(&self) -> Option<SuiteId> {
        self.get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| u16::from(g.name()))
    }
    fn binding_verified(&self) -> bool {
        false // no BP-T or BP-C profile for TLS yet
    }
}

/// Upgrade wrapper inserted between the base transport and the
/// security upgrade, e.g.
/// `PicrSecurity::new(SelectSecurityUpgrade::new(noise, tls), handle)`.
pub struct PicrSecurity<U> {
    inner: U,
    pins: Arc<Mutex<PinStore<PeerId>>>,
    registry: SuiteRegistry,
    clock: Arc<dyn Fn() -> Time + Send + Sync>,
    audit: mpsc::Sender<AuditEvent<PeerId>>,
}

/// Handle held by the application or a behaviour.
pub struct PicrHandle {
    pins: Arc<Mutex<PinStore<PeerId>>>,
    registry: SuiteRegistry,
    clock: Arc<dyn Fn() -> Time + Send + Sync>,
}

impl PicrHandle {
    /// Dialer pre-flight (spec 7.4): put this in the offer's
    /// min_pq_level for this peer.
    pub fn floor_for(&self, peer: &PeerId) -> u8;
    /// Whether this peer is expected to bind its offers.
    pub fn binding_expected(&self, peer: &PeerId) -> bool;
    pub fn drain_events(&self) -> Vec<AuditEvent<PeerId>>;
    pub fn persist_to(&self, w: &mut dyn io::Write) -> io::Result<()>;
    pub fn restore_from(&mut self, r: &mut dyn io::Read) -> io::Result<()>;
}

impl<U: UpgradeInfo> UpgradeInfo for PicrSecurity<U> {
    type Info = U::Info; // delegated: declared == offered, by construction
    type InfoIter = U::InfoIter;
    fn protocol_info(&self) -> Self::InfoIter {
        self.inner.protocol_info()
    }
}

impl<C, U, D, E> OutboundConnectionUpgrade<C> for PicrSecurity<U>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: OutboundConnectionUpgrade<C, Output = (PeerId, D), Error = E> + Send,
    D: SessionEvidence + AsyncRead + AsyncWrite + Send + 'static,
    E: Error + Send + 'static,
{
    type Output = (PeerId, D);
    type Error = PicrError<E>;
    type Future = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        async move {
            // info = the negotiated protocol id, resolved arm included.
            let (peer, secured) =
                self.inner.upgrade_outbound(socket, info).await?;
            let session = Session {
                time: (self.clock)(),
                identity_authenticated: true, // upgrade output is post-auth
                suite: secured.negotiated_suite(),
                binding_verified: secured.binding_verified(),
            };
            let out = self
                .pins
                .lock()
                .unwrap()
                .observe(&peer, &session, &self.registry);
            for ev in out.events {
                let _ = self.audit.try_send(ev);
            }
            match out.verdict {
                Verdict::Accept => Ok((peer, secured)),
                // Dropping `secured` and erroring fails the dial
                // before the muxer, hence before any application data.
                Verdict::Refuse => Err(PicrError::Refused),
            }
        }
        .boxed()
    }
}
// InboundConnectionUpgrade mirrors this with Role::Responder.
```

Notes on the sketch:

- `PicrSecurity::protocol_info` delegates to the inner upgrade, so a
  PICR offer built from `protocol_info()` is the actually-offered list
  by construction. This is the R2 fix note 010 proposed for py-libp2p,
  free in Rust.
- `SessionEvidence` needs impls for `noise::Output<T>` (suite from the
  negotiated protocol id; `binding_verified` from a new accessor once
  libp2p-noise surfaces it), `TlsStream<T>` (group as above), and
  `future::Either<A, B>` (delegating per arm). For quinn's `Connection`
  it returns `None` today.
- `identity_authenticated` is set true because the inner upgrade only
  returns after authenticating (noise checks `identity_sig`, TLS checks
  the cert chain plus the P2P extension). For a dialer the key is the
  authenticated peer id from the output, never the dialed address.
- `observe` calls are serialized per peer by the `Mutex`; concurrent
  connections to the same peer are ordered by lock acquisition, which
  is acceptable for detection.
- BP-C for TLS slots into the same future: after the inner upgrade
  returns, exchange the role-labelled restatements on `D` before
  observing and returning. No wire negotiation needed; one extra
  round trip inside the channel.

## 6. A first PR, and open questions

Smallest useful steps, in order:

1. **libp2p-noise: keep the remote's `NoiseExtensions`.** Store
   `remote_extensions` on `io::Output<T>` (or a typed
   `remote_extensions()` accessor). A handful of lines, purely
   additive, and it unblocks both the offer read path and the
   `binding_verified` flag. Would also finally expose `stream_muxers`
   to callers.
2. **External wrapper crate.** The section 5 sketch is buildable today
   with zero upstream changes for TCP security upgrades: protocol id
   via `info`, TLS group via `CommonState`, `binding_verified` always
   false. That already yields the learned floor plus `SuiteWeakened`,
   `SuiteUnknown` and `BindingLost` findings, detection-only by
   default. QUIC can be covered with a `Transport` wrapper reporting
   `suite: None`.
3. **libp2p-noise: carry and check the offer.** Add the proto field,
   thread a local offer from `Config` into `send_identity`, run
   `verify_as` between `recv_identity` and `send_identity` on the
   dialer side and after `recv_identity` on the responder side, abort
   with a new `Error` variant on mismatch. Depends on how #6481 lands
   and on agreeing the field numbering with #1310 for interop.
4. **quinn-proto: expose the negotiated group.** A `HandshakeData`
   field or `Session` accessor, then wired through
   `remote_peer_id`'s caller. Only then does a QUIC session become
   usable evidence.

Open questions:

- OQ-R1: which preference order does rustls use for kx group
  selection (server's `kx_groups` order, or the client's
  `supported_groups` order)? It decides whether PICR `expected` can
  be reused for `/tls` or a TLS-specific profile must be defined.
  Unconfirmed from the code read; needs a rustls source check or a
  two-order test.
- OQ-R2: field numbering for the Noise extension. py-libp2p #1310
  uses `NoiseExtensions` fields 4 (`security_protocols`) and 5
  (`transcript_sig`) per note 010; whether rust-libp2p should adopt
  the same fields, or carry a single opaque `picr_offer` bytes field,
  is an interop decision, not a technical constraint.
- OQ-R3: should the pin key be `PeerId` alone or `(PeerId,
  transport)`? With QUIC unable to report a suite, a peer pinned
  over Noise and then connected over QUIC produces `SuiteUnknown`
  and, if `binding` is pinned, `BindingLost` on every QUIC session.
  Per-transport keys may be the pragmatic choice until QUIC can
  report (spec 7 allows both).
- OQ-R4: for BP-C inside a QUIC connection, the restatement would
  have to run on a stream before the muxer starts accepting streams;
  whether `connecting.rs`/`Connection::new` can own that round trip
  cleanly is undetermined.
- OQ-R5: early signature check on the dialer side. Currently
  `identity_sig` is verified at `finish()`; a PICR check that runs
  after `recv_identity` sees the offer before the peer is
  authenticated. Checking the signature at `recv_identity` time is
  possible (all inputs are in hand) but is a behaviour change inside
  libp2p-noise.
- OQ-R6: `Config` is `Clone`d per connection; where does per-peer
  `min_pq_level` get injected for the dialer's offer? Probably the
  wrapper builds the offer per upgrade call from
  `pins.required_pq_level`, which needs the expected peer id, which
  the upgrade API does not currently receive (it gets `info` and the
  socket only). The expected peer id may have to come through
  `DialOpts` or a config built per dial, unconfirmed.

## 7. Bottom line

The per-handshake half of PICR (BP-T `verify`) needs libp2p-noise
changes and lands naturally on top of #6481's `info`-selected patterns;
the carrier, the message slots and the abort points already exist. The
cross-session half (the pin store) needs no upstream change for
noise/TLS on TCP: an upgrade wrapper sees the protocol id, the peer id
and, for TLS, the negotiated group, and it runs before the muxer. QUIC
is observable but cannot report a suite until quinn exposes the
negotiated group.
