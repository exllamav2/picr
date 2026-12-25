# How the Rust guard works inside

For maintainers of `picr-libp2p-rs`. The [README](README.md) is for users. The guard
implements [draft v0.2](../../spec/draft-v0.2.md) section 7 for rust-libp2p. [Research note
012](../../docs/research/012-rust-libp2p-integration.md) has the first analysis of
rust-libp2p.

## Three places that judge a session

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

**`Behaviour`** judges the connections that neither of the two has judged. libp2p asks each
behaviour about a new connection in `handle_established_inbound_connection` or
`handle_established_outbound_connection`. The muxer is negotiated by then, but the connection does
not run yet. libp2p names the peer and the addresses, but not the security protocol, and it does not
give out the stream.

- QUIC, WebRTC and WebTransport secure themselves. The behaviour gives such a session to the store as
  `Session::unobservable`, as `quic_transport` does.
- On every other transport the program has forgotten to wrap a security protocol. It can be
  plaintext, which does not prove who the peer is. So the session counts as level 0 without a binding
  against every pin of the peer that it claims, and it changes no pin (section 7.6 of the
  specification). TLS that is not wrapped counts as level 0 too, even when it was hybrid.

Only the last protocol of an address names the transport, without `/p2p` and `/certhash`. Other peers
can choose the address, and libp2p ignores some parts of it. `libp2p-tcp` 0.45 dials
`/ip4/1.1.1.1/udp/1/quic-v1/ip4/1.2.3.4/tcp/4001` over TCP, and a relay ignores what follows
`/p2p-circuit`. A guard that looked for `quic-v1` anywhere in the address would take both for QUIC,
where a learned pin does not count. What follows a `/dnsaddr` name does not count either. The behaviour
gets the address before the name is looked up, and `libp2p-dns` 0.45 compares it with the records byte by
byte. So `/dnsaddr/example.com/quic-v1` can lead to `/ip4/1.2.3.4/tcp/52483`, because the port has the
same two bytes as `/quic-v1`.

**No session is judged twice.** The stream of a guarded upgrade is a `GuardedStream`. It says
which guard has judged it, so `GuardedSecurity` inside `GuardedSecurity` or `CheckedSecurity`
with the same guard counts once. Two different guards both judge; do not nest them by accident.
The next section says how the behaviour finds out. A swarm can have the behaviour twice, for example when
a library brings it too. Then both judge a connection that no wrapper has judged, so it counts twice.

## How the behaviour knows a judged connection

libp2p gives a behaviour nothing that leads from a new connection to its stream. So a wrapper that
has judged a session leaves a mark, under the peer, in the guard. The mark belongs to the stream and is
gone when the stream is. A connection finds its own mark in two steps, in `src/marks.rs`:

1. **Candidates.** When libp2p asks about a new connection, the behaviour takes the marks of the peer
   that no connection has claimed. It leaves out those whose stream had to wait when it was polled
   last. Such a session is still being set up and waits for the other side, while the stream of a
   finished one was ready at the last poll. Without a candidate, nobody has judged the new connection.
   The behaviour judges it right there, and a refusal is a `ConnectionDenied`.
2. **The task.** With candidates the connection gets in at first. libp2p polls the handler of a
   connection and then its stream, both in the task of the connection. So a candidate that is polled in
   this task is its own. One that is polled in another task is not, and neither is one whose stream is
   gone. When no candidate is left, the handler tells the behaviour, which judges the connection and
   closes it if the guard refuses.

Step 2 is only needed when a judged session with the same peer is finished and the swarm has not taken
it yet. The candidates of a connection never become more, so nobody can keep it undecided by opening new
sessions.

A count of judged sessions for each peer would be simpler, and wrong. An old connection can end while a
new one is made, and then the count is short of one. An attacker could also keep an old connection open
and hide a new one behind it.

The task is named by the data of its waker, not by `Waker::will_wake`. That also compares the addresses
of the waker's functions, and an optimised build can have the same functions twice.

This depends on four things that libp2p does not promise. The tests with real swarms fail if one of
them changes:

- `libp2p-swarm` 0.48 polls the handler of a connection before its stream, in the same task.
- Each connection has a task of its own. That is so with every executor of `SwarmBuilder`, and also with
  `Config::without_executor`, where the swarm polls all connections itself.
- The multiplexer passes the waker of this task on to the stream. Yamux does. `libp2p-mplex` 0.44 polls
  the stream with a waker of its own, so the behaviour takes each of its connections for one that nobody
  has judged. The thread could tell in most cases, because the stream is polled right after the handler.
  But it can also name the wrong connection, for example when one is closed at that moment, so the guard
  does not guess.
- After the last message of its negotiation, `multistream-select` 0.14 does not poll the stream again
  until the connection runs, and Yamux needs no messages to start.

Two cases make a connection wait longer for its decision:

- **An upgrade of your own that waits for something else than its stream**, for example for a timer. The
  session looks finished meanwhile, so an unjudged connection of the same peer stays until it is.
- **Swarms that share a guard.** They also share the marks. A connection of one swarm can be undecided
  until the other swarm has taken its own. If the program does not poll that swarm, this has no end. The
  same is true for a judged stream that a program uses outside a swarm and does not poll. So poll every
  swarm.

## What the caller sees of a refusal

A dial that fails gives a `DialError::Transport`, a list with one error for each address, and
its `source` is `None`. Below that are `TransportError`, two `io::Error` and the upgrade errors of
libp2p. The `source` of an `io::Error` is the source of the error inside, so a loop over `source`
passes the error itself. `RefusedError::find` and `NegotiationError::find` look into both.
`tests/errors.rs` and `hosts_report_the_reason` check them with the errors of real swarms. A new
version of libp2p can add another error that hides its cause, and then these tests fail.

A refusal of the behaviour is a `DialError::Denied` or a `ListenError::Denied`, and `find` gets it out
of these too. libp2p asks the behaviours in the order of the fields and stops at the first that refuses,
so the ones after the guard are not asked. All of them hear of a dial or an incoming connection that
failed. After such a refusal the dial is over: libp2p tries no other address of the peer.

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
- rust-libp2p gives rustls the same server name for every peer, so rustls remembers one key
  exchange group for all of them. After a TLS dial to a peer without a post-quantum group, the next
  dial offers a key share only for the classical group of that session, such as X25519 or P-384,
  whoever the peer is. Before rustls 0.23.46, one forged answer was enough for that
  ([RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html)).
  A listener with Go 1.26, OpenSSL 3.5 or 4.1, or rustls then asks for X25519MLKEM768, and the
  session has level 3. That was tried by hand on 25 December 2026 with a listener in each language.
  To the guard, a listener that took the classical share would look like a downgrade.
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
turns this off, in the behaviour too. The store is then not called for QUIC, which leaves QUIC unguarded
in the sense of section 7.6 of the specification.

The behaviour judges QUIC from `with_quic()` by its address. A `/dnsaddr` address does not say which
transport it leads to, so there such a connection counts as one that nobody wraps. For the same reason
the connection of `quic_transport` is a `GuardedConnection` around that of libp2p: it has the mark that
a stream has elsewhere.

QUIC packets and stream bytes can reach the local QUIC stack before the decision. A refusal
prevents the registration in the swarm and the call of a protocol handler, not the input.

WebRTC of rust-libp2p was tried by hand with `self_securing_transport` and the alpha of
`libp2p-webrtc` 0.10 on 24 December 2026. No test covers it. For WebRTC and WebTransport the tests of the
behaviour cover only their addresses, not a connection.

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
| `guard::tests::*` | Protocol mapping, a suite table of the program, pin learning, pre-dial queries, audit queueing, overflow and dropped-event counting, and the refuse decision | No network I/O |
| `bp_t_noise::tests::*` | Shared BP-T carrier vectors, exact protobuf framing edge cases, size boundaries and role-aware verification | Payload bytes are supplied directly; no Noise handshake or upstream extension hook runs |
| `marks::tests::*` | How a connection finds its own mark, step by step, and in 4,000 random orders of 40 events with up to eight sessions of one peer. A judged connection is never refused, and an unjudged one is always found | Polls and tasks are simulated; no network I/O |
| `behaviour::tests::*` | The transport that an address names, also in crafted addresses and behind a `/dnsaddr` name, and one log line for each transport that nobody wraps | No network I/O and no DNS |
| `guard::tests::a_session_that_nobody_wraps_is_held_against_every_pin_and_changes_nothing` | Every pin and policy that can refuse such a session, with the text and the advice of the refusal | No network I/O |
| `tests/behaviour.rs` | Hosts with the behaviour and stock libp2p peers. Noise that the program has not wrapped is refused below a pin, over TCP, WebSocket and a relay, for the dialer and the listener, also beside an open or a stalled session that was judged. Of two sessions at the same moment the judged one stays. Wrapped sessions are judged once, also in 300 connections, eight at a time, where one ends while the next one begins, and also when the swarm has the behaviour twice. A multiplexer with a waker of its own shows the limit above | A small protocol without any proof stands for plaintext, and Yamux behind a waker of its own for mplex |
| `one_call_guards_tls_and_noise` | Two real TCP hosts with `tls_and_noise` choose TLS and make a pin, and the same peer with Noise alone is refused | Nothing |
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
| `security::tests::*` | The log line about a connection that the check refused | The peer is a recorded message |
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
| `a_transport_that_the_program_wraps_is_judged_once_and_keeps_its_name` | Two real QUIC localhost hosts whose transport is wrapped with `self_securing_transport` under the name `webrtc-direct`. They connect with floor 0, each guard counts one session, and with a static pin at level 3 the refusal has that name | The name. QUIC takes the place of WebRTC |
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
| `rustls` | 0.23.49 |
| `futures-rustls` | 0.26.0 |
| `snow` | 0.10.3 |
| `multistream-select` | 0.14.0 |
| `tokio` (tests only) | 1.55.0 |

Note 012 read rust-libp2p `main`, with rustls 0.23.46 and multistream-select 0.15.0. The method
`CommonState::negotiated_key_exchange_group()` that the guard uses is also in rustls 0.23.49.
