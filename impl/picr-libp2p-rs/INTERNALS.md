# How the Rust guard works inside

For maintainers of `picr-libp2p-rs`. The [README](README.md) is for users. The guard
implements [draft v0.2](../../spec/draft-v0.2.md) section 7 for rust-libp2p. [Research note
012](../../docs/research/012-rust-libp2p-integration.md) has the first analysis of
rust-libp2p.

## Two places that judge a session

**`GuardedSecurity<U>`** wraps a libp2p security upgrade at the authenticate step. It leaves the
protocol list and the handshake to the inner upgrade. After that returns `(PeerId, stream)`,
and before the muxer is negotiated, it

1. reads the security protocol id from the `info` value of the upgrade;
2. takes the authenticated `PeerId` from Noise or TLS, never the address that was dialed;
3. maps the protocol to a suite, for `/tls/1.0.0` from the group that rustls reports for the
   `libp2p-tls` stream;
4. makes an `AuthenticatedPeer` and gives the store a `Session::unbound`;
5. puts the audit events in the queue of the guard; and
6. returns a `RefusedError` in `GuardError::Refused` on `Verdict::Refuse`. That closes the
   connection before the muxer and before application data.

**`self_securing_transport`**, and `quic_transport` on top of it, judges transports that
authenticate the peer and multiplex by themselves. It uses `Transport::and_then`: after the
transport has authenticated the peer and before the swarm can register the connection. A refusal
is a transport error, and the connection object is dropped.

**No session is judged twice.** The stream of a guarded upgrade is a `GuardedStream`. It says
which guard has judged it, so `GuardedSecurity` inside `GuardedSecurity` or `CheckedSecurity`
with the same guard counts once. Two different guards both judge; do not nest them by accident.

## What the caller sees of a refusal

A dial that fails gives a `DialError::Transport`, a list with one error for each address, and
its `source` is `None`. Below that are `TransportError`, two `io::Error` and the upgrade errors of
libp2p. The `source` of an `io::Error` is the source of the error inside, so a loop over `source`
passes the error itself. `RefusedError::find` and `NegotiationError::find` look into both.
`tests/errors.rs` and `hosts_report_the_reason` check them with the errors of real swarms. A new
version of libp2p can add another error that hides its cause, and then these tests fail.

Like the errors of libp2p, `GuardError` and `CheckedSecurityError` say only what failed on their
own level. So the text of the refusal is in the printed error of a dial once and not several times.

## Suite mapping

| libp2p security protocol id | PICR suite |
|---|---|
| `/noise` | `0x001d` (X25519, PQ level 0) |
| `/noise-mlkem768-hfs/0.1.0` | `0x11ec` (X25519 plus ML-KEM-768, PQ level 3) |
| `/noise-mlkem768-hfs/0.2.0` | unknown (unsettled draft id) |
| `/noise-mlkem768-hfs/0.3.0` | unknown (unsettled draft id) |
| `/tls/1.0.0` | the negotiated TLS group reported by rustls |
| anything else | unknown, treated as level 0 and reported as `SuiteUnknown` |

- Only `/noise-mlkem768-hfs/0.1.0` counts as hybrid, because the specification names that id.
  The ids 0.2.0 and 0.3.0 belong to implementation drafts and stay unknown until the draft
  settles. `libp2p-noise` 0.47.0 has only classical `/noise`.
- A mapper answers with a `ProtocolSuite`. `ProtocolSuite::Unobservable` is for a transport that
  can never tell. To use it for a transport that can tell turns off its learned pins.
- [`guard_mapping.json`](../../tests/vectors/guard_mapping.json) is the shared list. The unit tests
  compare it with the production mapping in both directions.

## QUIC

`libp2p-quic` 0.14 keeps the inner quinn connection private. quinn 0.11 names the group of the
handshake only behind its private feature `__rustls-post-quantum-test`, and that feature would
also change the negotiation that it measures. So there is no supported way to read the group, and
the guard never guesses it from the configuration or from the offered groups. It reports each QUIC
session as `Session::unobservable`, once at each end:

- A global floor or a static pin above 0 refuses it (`BelowGlobalFloor`, `BelowStaticPin`).
- The store emits `SuiteUnknown` and `TransportUnobserved`.
- The learned record is neither read nor written. There is no `SuiteWeakened`, no refresh, and no
  expiry. A peer that only uses QUIC does not keep its pin alive, and it cannot lower it either. A
  later session that can be observed does the normal expiry checks.

Today libp2p-quic uses a rustls provider that prefers X25519MLKEM768, and TLS 1.3 authenticates the
group lists of both sides. An attacker on the path cannot push two current rust-libp2p peers onto
classical QUIC. That says something about the current implementation. It is no evidence for the pin
store, because a peer with only classical groups looks the same here.

`with_observe_unguarded_transports(false)`, set before the guard is cloned into the transports,
turns this off. The store is then not called for QUIC, which leaves QUIC unguarded in the sense of
section 7.6 of the specification.

QUIC packets and stream bytes can reach the local QUIC stack before the decision. A refusal
prevents the registration in the swarm and the call of a protocol handler, not the input.

WebRTC of rust-libp2p was tried by hand with `self_securing_transport` and the alpha of
`libp2p-webrtc` 0.10 on 24 December 2026. No test covers it.

## No binding

rust-libp2p's Noise carries no PICR offer, does not run `verify_binding_as` between its messages, and
does not give out the extensions of the other peer. TLS carries no offer either, and the negotiation
check compares protocol ids. So every session is `Session::unbound`, `binding_expected` stays false
and `BindingLost` cannot occur, unless the host restores a pin with a binding. An attacker who removes
only a future binding extension looks like today's network.

The check of one handshake needs changes in libp2p-noise: the offer has to ride in the authenticated
payload, and the dialer has to check between message 2 and message 3. After the upgrade returns it is
too late for that.

## BP-T codec

`bp_t_noise` implements the bytes of [the profile](../../spec/bp-t-noise.md) without generated code and
without a new dependency:

- `encode_offer_field` writes the protobuf field with one valid offer.
- `decode_offer_carrier` parses a Noise handshake payload. It ignores other fields and returns
  `Ok(None)` when there is no offer. It rejects a wrong wire type, two offers, a varint with extra
  bytes, a cut-off message, groups, field numbers that do not exist, and an invalid offer.
- `verify_offer_as` runs the check of section 5 for one role and returns a `VerifiedBinding`.

It decrypts nothing, gets no bytes from rust-libp2p, and says nothing about the time of the check. Using
it by hand does not make a BP-T transport. The tests run every case of
[`bp_t_noise.json`](../../tests/vectors/bp_t_noise.json).

## One pin for all transports

The key of a pin is the `PeerId`. The specification also allows a key for each peer and transport; note
012 compares the two. With the `PeerId` alone, a peer with a pin from TLS cannot come back over Noise. It
also means that an honest peer whose transports differ can be refused.

## Audit events and counters

`drain_events()` empties a queue of at most `DEFAULT_AUDIT_CAPACITY` (1024) events. It drops the oldest
when it is full, and `dropped_events()` counts every loss since the guard was made. `stats()` is a copy
made under the lock, so its fields describe the same sessions. Finding fields count findings, and one
session can have several.

## The crate

This is a Cargo workspace of its own, so the main workspace in `impl/Cargo.toml` and its `check` job do
not build libp2p. CI tests it separately. It uses `picr-core` by path and `libp2p` from crates.io.

## Tests

| Test | What is real | What is simulated |
|---|---|---|
| `guard::tests::*` | Protocol mapping, pin learning, pre-dial queries, audit queueing, overflow and dropped-event counting, and the refuse decision | No network I/O |
| `bp_t_noise::tests::*` | Shared BP-T carrier vectors, exact protobuf framing edge cases, size boundaries and role-aware verification | Payload bytes are supplied directly; no Noise handshake or upstream extension hook runs |
| `real_plain_noise_connects_but_cannot_pin` | Two real TCP localhost swarms complete Noise and yamux through the wrapper | Nothing. It also demonstrates the real limit that plain `/noise` is level 0 and cannot pin |
| `guard::pinfile::tests::*` | Real pin files, atomic replacement, restart enforcement, external-change detection, failed-save retry, concurrent flush/reset, 20 SIGKILL rounds and full-disk behaviour when `PICR_SMALL_DIR` is present | No network I/O; filesystem directories are temporary |
| `guard::tests::*refusal_log*`, `guard::tests::weaker_session_log*` | Exact tracing line, reason, advice, throttling, reset and static-pin exception, and that both kinds of lines have limits of their own | Log lines are captured in process |
| `guard::tests::an_unseen_key_exchange_is_logged*` | The line about a key exchange that the guard cannot see: once for each protocol, for at most 16 protocols, and not for a refused session | Log lines are captured in process |
| `guard::tests::the_guard_is_unlocked_while_it_logs` | The guard holds no lock while it writes the line about a refusal, a weaker session, a full pin store or a key exchange that it cannot see | Log lines are captured in process |
| `error::tests::*` | The common text of a refusal, and `find` with every error type that hides its cause | The errors are built by hand |
| `tests/errors.rs` | Two complete hosts from `SwarmBuilder`. The dialer and then the listener refuses a session, over TCP, WebSocket, QUIC and a DNS name, and `find` gets the refusal out of the swarm event | Nothing |
| `noise_pin_lifecycle_with_simulated_suite_mapping` | Two real TCP localhost swarms, real Noise handshakes, wrapper hook, shared store, pre-dial query and upgrade failure before muxer | Suite reporting only. libp2p-noise is classical in both sessions; the first mapper reports `/noise` as `0x11ec` and the second reports it as `0x001d`. No hybrid Noise cryptography runs |
| `combined_tls_noise_security_uses_wrapped_arms` | Two real swarms using the standard builder tuple with wrapped TLS and Noise arms; TLS is negotiated and its rustls group is read | Nothing |
| `real_tls_hybrid_pin_makes_later_plain_noise_refuse` | A real TLS session pins X25519MLKEM768 at level 3, then a real classical Noise session to the same peer is refused | Nothing. This is a cross-transport test, not a claim that hybrid Noise exists |
| `negotiation::tests::*` | The message code, the check, one side of the exchange and the stream that hides it, against `../../tests/vectors/bp_c_libp2p.json` | The channel is a recorded byte stream, read in pieces of 1, 7 and 4096 bytes |
| `first_contact_attack_succeeds_without_the_check`, `first_contact_attack_is_refused_by_both_peers` | Two peers that have never met, and an attacker between them on loopback TCP that removes TLS from the plaintext negotiation. Without the check they connect with Noise and exchange data over yamux. With it both refuse and give the reason | Nothing |
| `honest_peers_are_verified`, `different_honest_lists_are_verified` | Undisturbed connections with TLS or Noise, and data over yamux, with `Version::V1` and `V1Lazy` where noted in the test | Nothing |
| `stock_peers_still_connect`, `required_check_refuses_stock_peers` | A checked peer and an unmodified libp2p-tls or libp2p-noise peer, in both directions | Nothing |
| `learned_floor_still_refuses_a_peer_without_tls` | A real peer that stops offering TLS passes the check and is refused by its pin | Nothing |
| `broken_peers_are_refused_and_disconnected`, `stalled_peers_end_with_the_transport_timeout`, `a_lost_connection_is_not_a_refusal` | A real Noise handshake over loopback TCP, then a peer that sends invalid data, stops or hangs up | Nothing |
| `hosts_report_the_reason` | Two hosts from `SwarmBuilder` as in the README. Both report the refusal in their swarm events, and connect once the attacker is gone | Nothing |
| `unusable_protocol_lists_are_rejected` | Configuration errors | No network I/O |
| `default_static_pin_refuses_quic_before_registration` | Two real QUIC localhost hosts with default guards; a static pin at level 3 refuses the unobservable session before dialer swarm registration | Nothing |
| `default_global_floor_refuses_quic_before_registration` | Two real QUIC localhost hosts with default guards; a nonzero global floor refuses the unobservable session before dialer swarm registration | Nothing |
| `default_floor_zero_accepts_and_logs_unknown` | Two real QUIC localhost hosts with default guards connect with floor 0 and log exactly one `SuiteUnknown` plus `TransportUnobserved` per endpoint | Nothing |
| `opt_out_disables_rule_8_and_accepts_without_calling_the_pin_store` | Two real QUIC localhost hosts with the opt-out connect despite a static pin, and both audit queues stay empty | Rule 8 is disabled on QUIC by the explicit opt-out |
| `quic_session_is_unobservable_and_later_tcp_noise_is_not_a_downgrade` | Real QUIC followed by real TCP/Noise for the same peer identity; QUIC emits `SuiteUnknown` plus `TransportUnobserved`, creates no pin, and therefore cannot make the later Noise session a learned-pin downgrade | Nothing |
| `quic_fallback_after_hybrid_tls_pin_is_unobservable_and_preserves_pin` | Real TCP/TLS creates a level 3 pin, then real QUIC connects as unobservable evidence without reading, refreshing, weakening, or erasing that pin | Nothing |
| `tcp_noise_fallback_after_hybrid_pin_is_refused_and_preserves_pin` | Real TCP/TLS X25519MLKEM768 creates a level 3 pin, a later real TCP/Noise session is refused before registration, and the pin stays at level 3 | Nothing |
| `tcp_tls_fallback_after_hybrid_pin_is_accepted_and_preserves_pin` | Real TCP/TLS X25519MLKEM768 creates a level 3 pin and a later real TCP/TLS session meeting that floor is accepted without `SuiteWeakened` | Nothing |
| `report_only_tcp_noise_fallback_is_accepted_logged_and_preserves_pin` | Real TCP/TLS evidence followed by real TCP/Noise under `PinPolicy::report_only`; the weakened session is accepted, the finding is logged, and the pin stays at level 3 | Nothing |
| `nested_security_wrappers_count_real_tls_once` | Real loopback TLS through two nested `GuardedSecurity` layers and `CheckedSecurity`, all with one guard; exactly one session and one verified negotiation are counted per side | Nothing |
| `websocket_security_upgrade_runs_the_negotiation_check` | Real loopback WebSocket transport, TLS, negotiation check and yamux | Nothing |
| `relayed_connection_is_checked_end_to_end` | Real circuit relay v2 connection; the end-to-end security upgrade runs the negotiation check | The direct client-to-relay control connection deliberately uses stock security |
| `hole_punching_client_role_runs_as_outbound`, `hole_punching_listener_role_runs_as_inbound` | Checked upgrades over real connected TCP socket pairs in both logical hole-punching roles | Not a full NAT hole-punching host |
| `concurrent_and_cancelled_dials_do_not_leak_or_corrupt_counters` | 24 concurrent real TCP/TLS upgrades, then 12 cancelled dials to peers stalled after Noise; exact counters and Linux fd settlement | No swarm or application protocol |

`noise_pin_lifecycle_with_simulated_suite_mapping` simulates the suite, because this release has no hybrid
Noise for a strong first session. The TLS tests exercise the same floor with real evidence.

The Go guard can test a pin from QUIC and then a fallback to TCP, because go-libp2p gives out the group of
a QUIC session. Rust cannot do the first half. Its tests therefore show the two parts: QUIC is unobservable
and makes no pin, and QUIC after a learned pin leaves that pin alone. The other fallback tests use real TLS
sessions over TCP.

## Exact versions

The crate asks for `libp2p = "0.57.1"`, so cargo can pick a newer 0.57 release. CI tests the
versions in the committed `Cargo.lock`:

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
| `tokio` (tests only) | 1.55.0 |

Note 012 read rust-libp2p `main`, with rustls 0.23.46 and multistream-select 0.15.0. The method
`CommonState::negotiated_key_exchange_group()` that the guard uses is also in rustls 0.23.48.
