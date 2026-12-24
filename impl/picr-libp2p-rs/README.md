# picr-libp2p-rs

A small Rust crate that puts the PICR learned floor inside a rust-libp2p
security upgrade. It implements the cross-session half of PICR from
`spec/draft-v0.2.md` section 7: for each authenticated `PeerId`, remember
the highest post-quantum level that peer has actually run with us, then
log or refuse a later session below that floor.

Status: prototype. It has had no independent security review.

This crate is a standalone Cargo workspace. It depends on
`impl/picr-core` by path and on the crates.io `libp2p` crate. It is not a
member of the workspace in `impl/Cargo.toml`, so the main workspace and
its `check` job do not build libp2p. CI tests this crate separately.

## What it does

`PicrSecurity<U>` wraps a libp2p security upgrade at the authenticate
step. It delegates the advertised protocol list and the cryptographic
handshake to the inner upgrade. After that upgrade returns `(PeerId,
stream)`, and before muxer negotiation, the wrapper:

1. reads the exact negotiated security protocol id from the upgrade
   `info` value;
2. uses the authenticated `PeerId` returned by Noise or TLS, never the
   address that was dialed;
3. maps the protocol id to a PICR suite;
4. for `/tls/1.0.0`, reads the negotiated key exchange group from the
   `libp2p-tls` stream through rustls;
5. builds an `AuthenticatedPeer` from the returned `PeerId` and calls
   `PinStore::observe` with `Session::unbound` (the authenticated
   mapping is only correct because Noise and TLS prove the `PeerId`;
   do not wrap a plaintext or other non authenticating upgrade with
   `PicrSecurity`);
6. queues the audit events on the shared handle; and
7. returns a `PicrError::Refused` upgrade error on `Verdict::Refuse`,
   which closes the connection before the muxer and before application
   data.

The shared `PicrHandle` exposes:

- `before_dial(peer)`, returning `required_pq_level` and
  `binding_expected`;
- `required_pq_level(peer)` and `binding_expected(peer)` separately;
- `pin(peer)`, `set_static_pin(peer, level)` and `reset(peer)`;
- `drain_events()` for the audit trail, and `dropped_events()` for the
  number of events lost to overflow;
- `stats()` for a `GuardStats` copy of session and finding counters; and
- `create_pin_file`, `PicrHandle::open`, `flush`, `close` and
  `pin_file_status` for learned pins that survive restart. The lower-level
  `export_pins()` and `restore_pin()` remain available to hosts with their
  own storage.

The default protocol mapping is:

| libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group reported by rustls |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

The shared conformance oracle for this table is
`../../tests/vectors/guard_mapping.json`. The Rust unit tests check the
production mapping in both directions against that file: every vector row
must behave as listed, every production row must be present, and unlisted
protocols and TLS group names must remain unknown. The vector also records
whether a row is per-session observed evidence or an identifier/assertion
mapping.

## Experimental BP-T Noise codec

The public `bp_t_noise` module implements the experimental offer-carrier
byte format from `spec/bp-t-noise.md` without protobuf codegen or any new
dependency:

- `encode_offer_field` produces the exact standalone field-4 fragment
  carrying one valid offer;
- `decode_offer_carrier` parses serialized Noise handshake payload bytes,
  ignores unrelated protobuf sibling fields, returns `Ok(None)` for the
  spec's absent-carrier state, and rejects wrong wire types, duplicates,
  non-canonical varints, truncation, groups, invalid field numbers and
  invalid offers;
- `verify_offer_as` runs the role-aware draft-v0.2 section 5 check and
  returns picr-core's `VerifiedBinding` evidence token on success.

The module is byte compatibility only. It does not decrypt Noise payloads,
extract extension bytes from rust-libp2p, install a send hook, or enforce
the message-2/message-3 timing. Those steps need the upstream libp2p-noise
changes described in the specification. Until then the stock transport
integration below still observes every Noise session as unbound; callers
must not treat manual use of this codec as a completed BP-T transport.

The shared oracle is `../../tests/vectors/bp_t_noise.json`. The unit tests
run every valid, absent, malformed and verify case in that file, including
the specification's T1/T2 transcripts, maximum-size offers, unknown
sibling protobuf fields, duplicate fields, bad wire types and oversized or
non-canonical lengths.

## Use

The wrapped upgrades can be installed per security arm. The two clones
share one pin store. Use these fragments inside a Tokio runtime, in
a function returning `Result<(), Box<dyn std::error::Error>>`. Supply
your network behaviour as `my_behaviour`, or use
`let my_behaviour = libp2p::swarm::dummy::Behaviour;` to try the builder.

```rust
use libp2p::{SwarmBuilder, tcp, yamux};
use picr_libp2p::{noise_config, tls_config, PicrHandle};
use picr_libp2p::picr_core::PinPolicy;

// The default refuses a live pinned peer that weakens. Set
// policy.on_weakened to Action::Log explicitly for a measurement-only migration.
let policy = PinPolicy::default();
let handle = PicrHandle::new(policy)?;
let tls_handle = handle.clone();
let noise_handle = handle.clone();

let swarm = SwarmBuilder::with_new_identity()
    .with_tokio()
    .with_tcp(
        tcp::Config::default(),
        (
            move |key: &libp2p::identity::Keypair| tls_config(key, tls_handle.clone()),
            move |key: &libp2p::identity::Keypair| noise_config(key, noise_handle.clone()),
        ),
        yamux::Config::default,
    )?
    .with_behaviour(|_| my_behaviour)?
    .build();
```

For one security protocol, wrap it directly:

```rust
let security = picr_libp2p::PicrSecurity::new(
    libp2p::noise::Config::new(&keypair)?,
    handle.clone(),
);
```

Before dialing, query the handle:

```rust
let advice = handle.before_dial(&peer);
if advice.required_pq_level > 0 {
    // Choose a transport and offer that can satisfy this floor.
}
```

rust-libp2p 0.57.1 has no offer on the wire in which to place
`required_pq_level`. The query is still useful for local policy, address
selection and future offer support.

### Keeping pins across restarts

Without a pin file the learned floor is process-local. Create the file once,
in the same provisioning step that creates the node identity:

```rust
picr_libp2p::create_pin_file(&path)?;
```

At every start, open it before the node listens or dials and use the returned
handle in the security transports:

```rust
let handle = PicrHandle::open(&path, policy)?;
// … build the swarm …
handle.close()?;
```

Do not call `create_pin_file` at every start: it fails when anything exists,
including a dangling link, and never replaces a file. A missing, damaged or
foreign-format file makes `open` fail. Do not continue with an empty guard in
that case; every peer would become a first contact. Restore the backup or
create a new file deliberately.

The guard saves a new or stronger pin, an expiry, a reset and a restored pin
within about a second, and batches changes that only refresh a pin for at
most an hour. `flush()` saves now. `close()` saves now and ends automatic
saves; the handle still judges sessions afterwards. Saving copies the records
under the guard lock but writes, syncs and renames outside that lock, so disk
latency does not hold up handshakes. `pin_file_status()` reports the path,
counts, unsaved state, save failures and future/expired pins.

`flush()` and `close()` themselves wait for the filesystem. Do not call them
directly in a Tokio task that must stay responsive: use
`tokio::task::spawn_blocking` with a cloned handle, or close the handle after
the swarm has stopped. The default SIGTERM action ends a Rust process
immediately, without running destructors or `close()`; a service that wants a
final save has to handle SIGTERM itself and shut down outside the signal
handler.

The file is the shared PICRPINS v1 format, so Go, Rust, JavaScript and Python
can read the same records. Static pins, counters and audit events are
configuration or observability data and are not persisted. The complete rules
are in [docs/design/pin-files.md](../../docs/design/pin-files.md), including
the sticky error after another program changes the file.

A refused session or negotiation check also writes one `tracing` warning with
the peer, protocol, reason, advice and number of suppressed refusals, at most
one line per peer in 10 minutes and for at most 100 peers in that time; peers
below their static pin do not count towards the peer limit. Pin-file save
failures are errors. The bounded audit queue and `GuardStats` still carry
every refusal independently of the log throttle.

### Experimental negotiation check

rust-libp2p peers choose between TLS and Noise in plaintext. An attacker who
is present on the first connection can remove TLS, and the learned floor has
no history to compare with. The EXPERIMENTAL negotiation check of
[spec/bp-c-libp2p.md](../../spec/bp-c-libp2p.md) closes this gap between two
peers that both run it. After the security handshake, each peer sends the
protocols it was willing to use through the secured channel. If the lists
select another protocol than the one that ran, both close the connection
before the muxer starts.

`security_config` replaces the pair of `tls_config` and `noise_config` in the
example above:

```rust
use picr_libp2p::security_config;

let security_handle = handle.clone();
let swarm = SwarmBuilder::with_new_identity()
    .with_tokio()
    .with_tcp(
        tcp::Config::default(),
        // TLS and then Noise, both observed by the pin store, with the check.
        move |key: &libp2p::identity::Keypair| security_config(key, security_handle.clone()),
        yamux::Config::default,
    )?
    .with_behaviour(|_| my_behaviour)?
    .build();
```

- **A refusal is a `NegotiationError`.** It names the protocol that both peers
  support and the one that ran. libp2p wraps it several times on the way to
  `SwarmEvent::OutgoingConnectionError` and `IncomingConnectionError`. Follow
  `Error::source` from the inner error of the `io::Error` and downcast, as
  `find` in `tests/negotiation.rs` does.
- **Peers without the check still connect.** They are counted in
  `GuardStats::negotiation_absent`. An attacker cannot fake this state,
  because the answer comes through the secured channel. Against such a peer,
  first contact stays unprotected. `require_negotiation_check()` refuses these
  peers instead. Use it when every peer of the host runs the check.
- **The learned floor works as before.** The check adds no evidence to the
  pin store and lifts no pin. A peer that drops TLS on purpose passes the
  check and is still refused below its pin.
- **`CheckedSecurity` wraps the whole security upgrade.** The check needs the
  complete list of protocols. For another list or order, combine the upgrades
  with `SecurityPair` and pass them to `CheckedSecurity::new`. Put post-quantum
  protocols first, because the dialer's order decides. Streams carry an
  observation mark, so nesting `PicrSecurity` and `CheckedSecurity` with the
  same handle is idempotent and counts once. Different handles still observe
  independently; do not nest them accidentally.
- **The check costs one round trip.**
  [`tools/interop`](../../tools/interop/README.md#cost) has measurements. It ends
  with the connection timeout of the transport, like the handshake before it.
- It covers transports that take a security upgrade. QUIC and WebRTC do not
  choose their security protocol this way.

### Default unobservable QUIC observation

QUIC does not use the security-upgrade wrapper: libp2p-quic authenticates
the peer and multiplexes inside the transport itself. `quic_transport`
wraps that transport with `Transport::and_then`. The observation happens
after QUIC authentication and before the swarm can register the
connection; a refusal is a transport error and the connection object is
dropped rather than registered.

The setting is on by default, so QUIC sessions are subject to spec section
7.2 rule 8 (global floors, static pins and `on_unknown_suite`) without any
extra configuration:

```rust
use picr_libp2p::quic_transport;

let quic_handle = handle.clone();
let swarm = SwarmBuilder::with_new_identity()
    .with_tokio()
    .with_other_transport(move |key: &libp2p::identity::Keypair| {
        quic_transport(libp2p::quic::Config::new(key), quic_handle.clone())
    })?
    .with_behaviour(|_| my_behaviour)?
    .build();
```

To opt out, call `with_observe_unguarded_transports(false)` before cloning
the handle into transports. This disables rule 8 enforcement on QUIC: the
pin store is not called for QUIC sessions, so global floors and static pins
do not apply to them, and QUIC stays unguarded:

```rust
let quic_handle = handle.clone().with_observe_unguarded_transports(false);
```

The same constructor can be added with `.with_other_transport` after a
TCP builder stage when a host enables both. Wrap only the QUIC transport;
do not wrap a combined transport containing TCP, or TCP sessions would be
observed once by the security wrapper and again as unobservable transport
sessions. For another authenticated self-securing transport, use
`self_securing_transport(transport, handle, protocol_id)`; it applies the
same unobservable observation and refusal point. It fits the WebRTC
transport of rust-libp2p, with the protocol id `/webrtc-direct`. That was
checked by hand with the alpha of `libp2p-webrtc` 0.10 on 24 December 2026;
no test here covers it.

libp2p-quic 0.14 does not expose the inner quinn connection after
authentication. quinn 0.11's handshake-data type can carry the negotiated
key-exchange group only behind its private `__rustls-post-quantum-test`
feature, so there is no supported public accessor for it here. This
observer therefore never infers a suite from configuration or from the
offered group list. With the setting on it reports every QUIC session as
`Session::unobservable`, exactly once per endpoint. That is a policy
change:

- any nonzero global floor, or a static pin above level 0, refuses the
  session (`BelowGlobalFloor` or `BelowStaticPin`);
- the store emits `SuiteUnknown` plus a `TransportUnobserved` marker;
- because no key-exchange evidence was observed, the session never reads
  or writes the learned record: no `SuiteWeakened` or post-expiry finding
  is minted, no refresh happens, and lazy expiry is not triggered.

A peer reached only over observed QUIC therefore cannot keep a learned
pin alive, but it also cannot consume or downgrade that pin. The record
ages in place; a later observable session after `max_age` performs the
normal lazy-expiry checks, while reset and capacity purge remain the
other deletion paths.

QUIC packets and stream bytes can reach the local QUIC stack before this
decision. The guarantee is no normal libp2p swarm registration or
protocol-handler dispatch after refusal, not prevention of wire input.
When the opt-out is used the pin store is not called at all for QUIC and
QUIC is unguarded in the spec section 7.6 sense.

## What it cannot do yet

These are protocol and upstream API limits, not implementation choices
that can be patched around in this crate.

### No binding exists

Current rust-libp2p Noise does not carry a PICR offer in
`NoiseHandshakePayload`, does not run `verify_binding_as` inside the XX
message sequence, and does not surface a verification result or the
remote Noise extensions. TLS carries no PICR offers either, and the
negotiation check compares protocol ids, not offers. Therefore this wrapper
always uses `Session::unbound`. The
`bp_t_noise` module described above implements the experimental byte codec
and verifier, but the stock rust-libp2p API never supplies the
authenticated bytes at the required point, so the wrapper cannot use them
safely.

Consequences:

- No session observed by this wrapper can set the binding latch. Unless
  the host restores a binding pin from another integration,
  `binding_expected` remains false and `BindingLost` cannot occur.
- An attacker who would strip only the binding extension is
  indistinguishable from the current honest network.
- The learned floor cannot protect first contact. Before history exists,
  only a static pin, a nonzero global floor or the
  [negotiation check](#experimental-negotiation-check) prevents a downgrade.
- The useful protection today is the learned floor: once a peer has run
  a suite at PQ level 1 or above, a later session below that level
  produces `SuiteWeakened`, bound or not, and can be refused.

The per-handshake check needs libp2p-noise changes. In particular the
offer has to be carried inside the authenticated Noise payload and the
dialer check has to run between receiving message 2 and sending message
3. Checking after the security upgrade returns is too late for that
purpose. This crate deliberately does not pretend otherwise.

### Plain Noise cannot create a floor

`libp2p-noise` 0.47.0 offers only `/noise`, classical X25519. That is PQ
level 0. With no binding, it is not evidence, so a Noise-only deployment
never creates a learned pin. Only `/noise-mlkem768-hfs/0.1.0` receives
hybrid suite credit, because that is the id named by the spec draft. The
0.2.0 and 0.3.0 implementation draft ids are unknown until the draft and
id settle; none of these hybrid protocols is present in this release.

The real protection can be exercised today through libp2p TLS when
rustls negotiates X25519MLKEM768. That session is level 3 evidence. A
later plain Noise session to the same peer is then a cross-transport
weakening. Whether pins should be keyed by `PeerId` alone or by
`(PeerId, transport)` is a deployment choice discussed in note 012.
This crate keys by `PeerId`, choosing the stronger cross-transport
model; the spec also allows per-transport keys.

### QUIC has no positive suite evidence

QUIC is a complete libp2p transport and does not pass through the
security upgrade authenticate step. The optional `quic_transport` hook
above can observe it only as unobservable evidence. It cannot prove that
X25519MLKEM768 or any other group actually ran: quinn does not expose the
negotiated key-exchange group through a stable public API, libp2p-quic
keeps the inner connection private, and enabling quinn's test-only
post-quantum feature would also change the negotiation being measured.
This crate chooses evidence over wishful labeling.

In practice current libp2p-quic builds its TLS configuration with a
rustls provider that prefers X25519MLKEM768, and TLS 1.3 authenticates
both sides' group lists, so an on-path attacker cannot push two current
rust-libp2p peers onto classical QUIC. That is a statement about the
current implementation, not evidence available to the pin store. A
classical-only peer, a different QUIC stack, or a future implementation
change is indistinguishable here from the honest current case.

A host that needs level 3 on every session should not rely on
unobservable observation alone: with a floor or static pin it refuses
all QUIC sessions, even honest hybrid ones. With libp2p 0.57.1 the
stronger choices are to disable QUIC or use a rust-libp2p release containing
`Config::require_post_quantum`, which restricts the QUIC handshake itself
(note 012). rust-libp2p WebRTC is unguarded unless the host wraps it with
`self_securing_transport`, and then it has the same limit.

### Other limits

- Pins are process-local unless the host uses `PicrHandle::open` or persists
  values returned by `export_pins()` and later calls `restore_pin()`. Audit
  events are also held in memory until `drain_events()` is called. The queue
  holds at most
  `DEFAULT_AUDIT_CAPACITY` (1024) events unless the host sets another bound
  with `PicrHandle::with_audit_capacity`. When it is full the oldest event
  is dropped, and `dropped_events()` counts every loss since the handle was
  created, so a host that never drains cannot grow memory without bound and
  can detect the loss. Drain at least as often as your session rate
  requires. `PicrHandle::stats()` is independent of that queue: its
  `GuardStats` copy counts accepted and refused sessions plus each finding
  kind, `transport_unobserved` and `store_full`, is never dropped with
  audit events, and never changes verdicts. Finding fields count events, so
  one session can increase several fields. The copy is taken under the guard
  lock, so all
  fields describe the same observed sessions. Stats are aggregate
  observability, not a replacement for the detailed audit trail.
- The default clock clamps backward movement within this process, but no
  in-process clock can prove monotonic time across restarts. A host that
  persists pins must provide a clock meeting spec section 7.6.
- Keying by peer identity makes proof on one transport a requirement on
  all transports. That is intentional downgrade protection, and it can
  also refuse an honest peer whose transports differ because
  `on_weakened` is `Refuse` by default. The operator escape is `reset()`,
  or an explicit `Action::Log` measurement policy.
- A custom protocol mapper must report the suite evidence that actually
  ran. Reporting a stronger suite is store poisoning. Reporting
  `ProtocolSuite::Unobservable` for a transport that can measure its suite
  disables learned-pin enforcement for it. The mapper is configurable for
  private protocols and tests, not for wishful labeling.

## Tests

Run inside this directory:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Cargo uses the ignored `target/` directory by default. To put artifacts
elsewhere, set `CARGO_TARGET_DIR` to a private build directory.

Test coverage:

| Test | What is real | What is simulated |
|---|---|---|
| `handle::tests::*` | Protocol mapping, pin learning, pre-dial queries, audit queueing, overflow and dropped-event counting, and the refuse decision | No network I/O |
| `bp_t_noise::tests::*` | Shared BP-T carrier vectors, exact protobuf framing edge cases, size boundaries and role-aware verification | Payload bytes are supplied directly; no Noise handshake or upstream extension hook runs |
| `real_plain_noise_connects_but_cannot_pin` | Two real TCP localhost swarms complete Noise and yamux through the wrapper | Nothing. It also demonstrates the real limit that plain `/noise` is level 0 and cannot pin |
| `handle::pinfile::tests::*` | Real pin files, atomic replacement, restart enforcement, external-change detection, failed-save retry, concurrent flush/reset, 20 SIGKILL rounds and full-disk behaviour when `PICR_SMALL_DIR` is present | No network I/O; filesystem directories are temporary |
| `handle::tests::*refusal_log*` | Exact tracing line, reason, advice, throttling, reset and static-pin exception | Log lines are captured in process |
| `noise_pin_lifecycle_with_simulated_suite_mapping` | Two real TCP localhost swarms, real Noise handshakes, wrapper hook, shared store, pre-dial query and upgrade failure before muxer | Suite reporting only. libp2p-noise is classical in both sessions; the first mapper reports `/noise` as `0x11ec` and the second reports it as `0x001d`. No hybrid Noise cryptography runs |
| `combined_tls_noise_security_uses_wrapped_arms` | Two real swarms using the standard builder tuple with wrapped TLS and Noise arms; TLS is negotiated and its rustls group is read | Nothing |
| `real_tls_hybrid_pin_makes_later_plain_noise_refuse` | A real TLS session pins X25519MLKEM768 at level 3, then a real classical Noise session to the same peer is refused | Nothing. This is a cross-transport test, not a claim that hybrid Noise exists |
| `negotiation::tests::*` | The message code, the check, one side of the exchange and the stream that hides it, against `../../tests/vectors/bp_c_libp2p.json` | The channel is a recorded byte stream, read in pieces of 1, 7 and 4096 bytes |
| `first_contact_attack_succeeds_without_the_check`, `first_contact_attack_is_refused_by_both_peers` | Two peers that have never met, and an attacker between them on loopback TCP that removes TLS from the plaintext negotiation. Without the check they connect with Noise and exchange data over yamux. With it both refuse and give the reason | Nothing |
| `honest_peers_are_verified`, `different_honest_lists_are_verified` | Undisturbed connections with TLS or Noise, and data over yamux, with `Version::V1` and `V1Lazy` where noted in the test | Nothing |
| `stock_peers_still_connect`, `required_check_refuses_stock_peers` | A checked peer and an unmodified libp2p-tls or libp2p-noise peer, in both directions | Nothing |
| `learned_floor_still_refuses_a_peer_without_tls` | A real peer that stops offering TLS passes the check and is refused by its pin | Nothing |
| `broken_peers_are_refused_and_disconnected`, `stalled_peers_end_with_the_transport_timeout`, `a_lost_connection_is_not_a_refusal` | A real Noise handshake over loopback TCP, then a peer that sends invalid data, stops or hangs up | Nothing |
| `hosts_report_the_reason` | Two hosts from `SwarmBuilder` as in this README. Both report the refusal in their swarm events, and connect once the attacker is gone | Nothing |
| `unusable_protocol_lists_are_rejected` | Configuration errors | No network I/O |
| `default_static_pin_refuses_quic_before_registration` | Two real QUIC localhost hosts with default handles; a static pin at level 3 refuses the unobservable session before dialer swarm registration | Nothing |
| `default_global_floor_refuses_quic_before_registration` | Two real QUIC localhost hosts with default handles; a nonzero global floor refuses the unobservable session before dialer swarm registration | Nothing |
| `default_floor_zero_accepts_and_logs_unknown` | Two real QUIC localhost hosts with default handles connect with floor 0 and log exactly one `SuiteUnknown` plus `TransportUnobserved` per endpoint | Nothing |
| `opt_out_disables_rule_8_and_accepts_without_calling_the_pin_store` | Two real QUIC localhost hosts with the opt-out connect despite a static pin, and both audit queues stay empty | Rule 8 is disabled on QUIC by the explicit opt-out |
| `quic_session_is_unobservable_and_later_tcp_noise_is_not_a_downgrade` | Real QUIC followed by real TCP/Noise for the same peer identity; QUIC emits `SuiteUnknown` plus `TransportUnobserved`, creates no pin, and therefore cannot make the later Noise session a learned-pin downgrade | Nothing |
| `quic_fallback_after_hybrid_tls_pin_is_unobservable_and_preserves_pin` | Real TCP/TLS creates a level 3 pin, then real QUIC connects as unobservable evidence without reading, refreshing, weakening, or erasing that pin | Nothing |
| `tcp_noise_fallback_after_hybrid_pin_is_refused_and_preserves_pin` | Real TCP/TLS X25519MLKEM768 creates a level 3 pin, a later real TCP/Noise session is refused before registration, and the pin stays at level 3 | Nothing |
| `tcp_tls_fallback_after_hybrid_pin_is_accepted_and_preserves_pin` | Real TCP/TLS X25519MLKEM768 creates a level 3 pin and a later real TCP/TLS session meeting that floor is accepted without `SuiteWeakened` | Nothing |
| `report_only_tcp_noise_fallback_is_accepted_logged_and_preserves_pin` | Real TCP/TLS evidence followed by real TCP/Noise under `PinPolicy::report_only`; the weakened session is accepted, the finding is logged, and the pin stays at level 3 | Nothing |
| `nested_security_wrappers_count_real_tls_once` | Real loopback TLS through two nested `PicrSecurity` layers and `CheckedSecurity`, all with one handle; exactly one session and one verified negotiation are counted per side | Nothing |
| `websocket_security_upgrade_runs_the_negotiation_check` | Real loopback WebSocket transport, TLS, negotiation check and yamux | Nothing |
| `relayed_connection_is_checked_end_to_end` | Real circuit relay v2 connection; the end-to-end security upgrade runs the negotiation check | The direct client-to-relay control connection deliberately uses stock security |
| `hole_punching_client_role_runs_as_outbound`, `hole_punching_listener_role_runs_as_inbound` | Checked upgrades over real connected TCP socket pairs in both logical hole-punching roles | Not a full NAT hole-punching host |
| `concurrent_and_cancelled_dials_do_not_leak_or_corrupt_counters` | 24 concurrent real TCP/TLS upgrades, then 12 cancelled dials to peers stalled after Noise; exact counters and Linux fd settlement | No swarm or application protocol |

The Noise test with simulated mapping exists because the requested
Noise-only strong-to-weak sequence cannot be real in this release: there
is no hybrid Noise implementation for the strong first session. The TLS
test is included precisely because it exercises the same floor without
simulated evidence.

The Go guard can test the exact QUIC-learned-pin to TCP fallback sequence
because go-libp2p exposes the QUIC TLS key-exchange group. Rust cannot
reproduce that first half through supported upstream APIs: libp2p-quic 0.14
hides the inner quinn connection, and quinn 0.11 exposes the group only
behind a private test-only feature. The fallback tests therefore split the
result honestly. One test proves that Rust QUIC remains unobservable and
creates no pin; another proves that QUIC after a learned pin neither reads
nor writes that pin. The remaining tests exercise the same pin-store
fallback transitions using real TCP/TLS X25519MLKEM768 evidence. They are
real-transport analogues, not a claim that Rust observed a QUIC suite.

## Exact versions

Selected with `cargo search libp2p` on 2026-12-11. The crate pins
`libp2p = "=0.57.1"`. This is the current crates.io release that matches
the architecture read in note 012, although the note read rust-libp2p
`main` rather than the release tarball.

Important versions in the committed `Cargo.lock`:

| Crate | Version |
|---|---|
| `libp2p` | 0.57.1 |
| `libp2p-core` | 0.44.0 |
| `libp2p-noise` | 0.47.0 |
| `libp2p-tls` | 0.7.0 |
| `libp2p-swarm` | 0.48.0 |
| `libp2p-tcp` | 0.45.0 |
| `libp2p-quic` | 0.14.0 |
| `libp2p-yamux` | 0.48.0 |
| `quinn` | 0.11.12 |
| `rustls` | 0.23.48 |
| `futures-rustls` | 0.26.0 |
| `snow` | 0.10.3 |
| `multistream-select` | 0.14.0 |
| `tokio` (tests only) | 1.54.1 |

Note 012 read rustls 0.23.46 and the vendored multistream-select 0.15.0
on rust-libp2p `main`. crates.io libp2p 0.57.1 uses multistream-select
0.14.0, and semver resolution currently selects rustls 0.23.48. The
`CommonState::negotiated_key_exchange_group()` API used here is present
in the selected rustls release.
