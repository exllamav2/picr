# Threat model

This page says what the code protects against today, and what not. The reasons are
in the [specification](../spec/draft-v0.2.md), mainly in sections
[8](../spec/draft-v0.2.md#8-threat-model) and
[9](../spec/draft-v0.2.md#9-security-considerations). Where the two differ, the
specification says what is intended, and this page what the code does.

## Attacker

The attacker sits between two peers and can drop, change, reorder, replay and
inject packets. So the attacker can remove a strong protocol from a plaintext
negotiation, or break connections until a peer tries a weaker way. The attacker
cannot break the cryptography and controls neither peer.

A pin has one direction. It records what this host has seen of a peer, not what
the peer has seen. Out of scope are changes to the members of a group, a host
that was taken over, traffic analysis, side channels, and faults in the
cryptographic algorithms.

If all your peers can do a post-quantum key exchange, let the transport require
it. You then need no PICR for this. In rust-libp2p, `require_post_quantum`
([libp2p/rust-libp2p#6854](https://github.com/libp2p/rust-libp2p/pull/6854))
makes TLS offer and accept only X25519MLKEM768. It is merged, but not in libp2p
0.57.1 ([research note 012](research/012-rust-libp2p-integration.md), section 3).
PICR is for the time in which some peers still need a classical fallback.

## Three mechanisms

PICR has three mechanisms. Each one answers another question, so one does not
replace another:

| Mechanism | Question | Needs | In the guards |
| --- | --- | --- | --- |
| **Pins** | Is this session weaker than an earlier one with this peer? | An earlier session | Always on |
| **Negotiation check** (experimental) | Did someone on the path change the choice between TLS and Noise? | Two peers that run it | In all four, off by default |
| **Binding** (experimental) | Did someone change the choice of the suite in this handshake? | A handshake that carries both offers | Only for Noise in Go, off by default |

**Pins.** Each host remembers what an authenticated peer has run before. A later
session below the learned post-quantum level is a finding. This shows a
regression over time. It cannot protect the first contact. Such a regression need
not cause any error. Before rustls 0.23.46, one forged answer made a client start
its later handshakes with the same server with X25519 alone
([RUSTSEC-2026-0349](https://rustsec.org/advisories/RUSTSEC-2026-0349.html)). If
the server took it, the session was classical, and nothing failed.

**Negotiation check.** Two peers that both run it send each other their lists of
security protocols inside the secured channel, directly after the handshake. If
the lists call for another protocol than the one that ran, both close the
connection. This needs no history ([specification](../spec/bp-c-libp2p.md)).

**Binding.** Both peers carry their offers inside an authenticated handshake,
work out the suite that these offers imply, and stop before application data if
another one ran. The four cores can verify this, but a transport has to carry
the offers. No stock libp2p transport does, and TLS has no binding profile. Go
has an experimental
[Noise profile](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile),
and Rust has only the codec for it.

A binding covers only the handshake that carries it. Two Go peers can verify
matching Noise offers although an attacker has removed TLS before. The offers do
not mention TLS, so they cannot show that Noise was the choice of the peers. The
store therefore compares a bound session with the learned level like any other,
and the default policy refuses it
(`TestRealTLSHybridPinMakesLaterBoundNoiseRefuse` in the Go guard). In
v0.2.0-alpha a bound session was exempt, so the profile made a host weaker than
the pins alone.

With its defaults, a guard **detects a change and trusts the first use (TOFU)**.
It does not detect a downgrade of the first contact: it cannot know whether a
weak first session is all that the peer can do, or what an attacker made of it.
Only the negotiation check can tell these two apart, for the choice between TLS
and Noise and between two peers that run it.

## How the pin store judges a session

- **Only an authenticated peer has a pin.** When the transport has not
  authenticated the peer, the session gets the checks that hold for everybody
  and an audit event. It cannot change a pin. For the pins of the peer that it
  claims, a guard counts it as level 0, whatever ran.
- **What ran counts, not what was offered.** The level of a session is the level
  of the suite that ran. A suite that the registry does not know, or that the
  transport did not report, counts as level 0 and is a `SuiteUnknown`.
- **A pin needs evidence.** Only a session of level 1 or higher makes a pin, or
  one with a verified binding. Plain Noise is level 0, so it makes none. A
  session keeps a pin alive only when it reaches the level of the pin.
- **Below the pin is weaker.** A session below the level of a pin that has not
  expired is `SuiteWeakened`, bound or not. An unbound session of a peer that has
  bound its offer before is `BindingLost`.
- **The order in an offer matters.** Two honest peers whose offers list the same
  suites in different orders can get another suite in each direction, and then
  refuse each other. Every offer should list its strongest suite first.
- **A pin ends.** One that no session has refreshed for `max_age`, 180 days by
  default, expires. A weaker session after that is only logged.
- **The store has a limit** of 100,000 pins by default. A full store removes its
  expired pins. If none has expired, it keeps them all, and a new peer gets no
  pin (`StoreFull`).

| Finding | By default | Setting |
| --- | --- | --- |
| `SuiteWeakened` | Refused | `on_weakened` |
| `BelowGlobalFloor`, `BelowStaticPin` | Always refused, because somebody has set this level | None |
| `SuiteUnknown` | Logged | `on_unknown_suite` |
| `BindingLost` | Logged | `on_binding_lost` |
| `PostExpiryBelowPrior`, `PostExpiryBindingLost` | Always logged | None |

*Logged* means that the session goes on. The guard counts the finding and adds an
audit event with the peer. For `SuiteWeakened` it also writes a warning to the log
of the program. [Refusal by
default](design/learned-pin-default-enforcement.md) has the reasons for these
settings.

## What PICR detects

| Case | Result |
| --- | --- |
| A peer with a pin of level 3 comes back with plain Noise | `SuiteWeakened`: refused, or only logged with `on_weakened = Log`. The tests of each guard show it with real connections, and [`tools/mitm`](../tools/mitm/README.md) with an attacker who removes TLS. |
| An attacker removes TLS on the first contact | Accepted. For the pin store this is a peer that has no TLS. A floor or a static pin above 0 refuses it. |
| The same, and both peers run the negotiation check | Both refuse, before the pin store sees the session. `tools/mitm` shows this too. |
| A peer does not run the negotiation check | Accepted and counted as absent, or refused with the option for it. An attacker cannot cause this, because the answer comes through the secured channel. In Rust this needs the check at every step of the builder that takes security protocols. |
| Somebody changes a bound offer | The verification fails, and the transport closes the connection. Only the Noise profile in Go and the demo carry offers. |
| The registry does not know the suite, or the transport did not report it although it can | `SuiteUnknown`, logged. The session counts as level 0, so a learned pin, a floor or a static pin above 0 refuses it. |
| The transport can never report its suite | `SuiteUnknown` and `TransportUnobserved`, logged. A floor or a static pin above 0 refuses it. The learned pin is not read and not changed. |
| A peer stops binding its offers | `BindingLost`, logged. |
| A pin has expired, and the next session is weaker | `Expired` and `PostExpiryBelowPrior`, logged. |
| A peer changes between two suites of one level | No finding. The audit event `SuiteChanged` records it. |

Others have shown before that an attacker can remove TLS or a hybrid protocol
from the multistream-select negotiation,
[between js-libp2p and py-libp2p](https://github.com/paschal533/pq-noise-artifacts/tree/main/experiments/downgrade-demo-xlang).
`tools/mitm` does it between unchanged go-libp2p and rust-libp2p nodes with real
X25519MLKEM768, and shows what a pin and the negotiation check make of it.

## What the current guards cover

A guard protects only the connections that it sees. On some of them it cannot
learn which suite ran. They are *unobservable*: floors, static pins and
`on_unknown_suite` apply, but a learned pin does not. A pinned peer can still
connect there.

| Connection | Go | Rust | JavaScript on Node 26 | Python |
| --- | --- | --- | --- | --- |
| TLS over TCP, WebSocket or a relay | Suite known | Suite known | Suite known when dialed, unobservable when accepted | Suite known from Python 3.15 with OpenSSL 3.2 on, unobservable before |
| Noise over the same | X25519, level 0 | X25519, level 0 | X25519, level 0 | X25519, level 0 |
| QUIC | Suite known, with `Protect` or `NewGater` | Unobservable, with `quic_transport` or `Behaviour` | Unobservable, with `protect` or `guardedGater` | Suite known |
| WebTransport | Suite known, with `Protect` or `NewGater` | Not in rust-libp2p outside a browser | Unobservable, with `protect` or `guardedGater` | Suite known |
| WebRTC | Unobservable, with `Protect` or `NewGater` | Unobservable, with `self_securing_transport` or `Behaviour` | Unobservable, with `protect` or `guardedGater` | Unobservable |

Where the table names a function, the guard does not see the connection without
it. No floor, pin or check then applies. The same holds for every other
transport that a host adds beside the guard: to protect TCP does not protect
QUIC.

- **Go, JavaScript and Rust:** a security protocol that the host has forgotten to
  wrap still reaches the gater, or in Rust the `Behaviour`, if the host has
  installed it. Its sessions count as
  level 0 there. So a pinned peer is refused, and so is anybody who claims over
  plaintext to be that peer.
- **Go:** the guard cannot see the group of TLS that is not wrapped, so that is
  unobservable. Nor can it see which protocol ran when it has dialed through a
  relay. If the guard wraps no TLS, every such dial without a guard is
  unobservable. A host with `Protect` has none of this, because every protocol is
  wrapped there. The same holds for `protect` in JavaScript, as long as its options
  are not replaced afterwards: it cannot notice when both the encrypters and the
  gater are.
- **Rust:** the `Behaviour` can be a moment late. If two sessions with one peer are
  finished at the same moment, one wrapped and one not, both get in. The guard
  judges the second one as soon as the first one runs, and protocol handlers can
  run until then. If swarms share a guard, the first one can belong to a swarm
  that the program does not poll, and then the second one stays. The `Behaviour`
  does not work with the multiplexer mplex, or with another one that polls the
  connection with a waker of its own: it would refuse every peer that has a pin.
  An upgrade of the host's own that waits for something else than its stream, such
  as a timer, delays the `Behaviour` too. `with_observe_unguarded_transports(false)` turns all checks off for
  the transports that secure themselves, such as QUIC.
- **JavaScript:** a global floor above 0 or `onUnknownSuite: Action.Refuse`
  refuses every accepted TLS connection on Node 26, also an honest one. A static
  pin above 0 refuses every such connection from that peer.
- **Python:** the guard reads the suite of QUIC and WebTransport from private
  parts of aioquic. Where that fails, the session is unobservable. With
  `require_group_capture=True` it counts as level 0 instead, or is refused when
  the hook is missing.

The pages of the guards say how to set this up:
[Go](../impl/picr-libp2p-go/README.md), [Rust](../impl/picr-libp2p-rs/README.md),
[JavaScript](../impl/picr-libp2p-js/README.md),
[Python](../impl/picr-libp2p-py/README.md).

## What refusal means

**Over TCP, WebSocket or a relay,** a guard refuses after the security handshake
and before the connection carries anything of a muxer or the application. The
handshake itself may already have chosen a muxer. The negotiation check refuses
at the same point. All this holds for the protocols that the guard wraps. Go and
Rust judge one that is not wrapped when its muxer is set up, but still before a
stream handler runs, apart from the case above where the `Behaviour` is late.

**Over QUIC, WebTransport and WebRTC,** the transport has its own streams. The
guard refuses before libp2p registers the connection and before a stream handler
runs. Bytes of the peer can have reached the transport by then.

**With `on_weakened = Log`** a session below the learned pin goes on, and the
guard only writes a warning. Floors and static pins still refuse.

**Audit events can get lost.** Go, Rust and JavaScript keep up to 1,024 of them
and then drop the oldest. Python hands them to the caller and to the log. The
counters never lose anything, but they do not count a handshake that failed
before the guard saw it, and an accepted session can still fail later. A host
that needs a lasting record has to store the events itself.

## What PICR does not protect

- **First contact.** An attacker who is there from the first connection on looks
  like a peer that has no strong suite. Only a static pin, a global floor or the
  negotiation check help. The check needs both peers, and it covers the choice
  between security protocols in a plaintext negotiation. It does not cover QUIC,
  WebTransport and WebRTC, nor the choice between transports.
- **Weak peers.** PICR notices when a peer gets weaker. It makes no peer
  stronger.
- **Identities.** A libp2p peer ID rests on a classical signature. PICR is about
  the key exchange, not about who the peer is.
- **Changes within a level.** Levels are coarse. A change from a hybrid suite to
  a purely post-quantum one of the same level is no finding.
- **The version of PICR.** Once there is a version 3, an attacker may push a peer
  back to version 2, and it looks like an honest old peer. Nothing remembers the
  version.
- **The stored pins.** Whoever can write them can lower or forge them, in a
  [pin file](design/pin-files.md) or through `restore`. The checksum of the file
  only finds damage, and an older copy of the file is valid too.
- **The last second before a crash.** A guard saves a new pin about a second
  after the session, after a slow save up to ten seconds later. A process that is
  killed before then, or a Go or Rust program that ends without close, loses the
  pin, and the next session with that peer is a first contact again.
- **The clock.** One that jumps ahead expires pins early, and if the store is
  full, the next new peer removes them for good. A pin with a time far in
  the future lives too long. While a clock goes back, no time passes for the
  store. After a restart with a clock that is behind, the stored pins stay as
  they are, but a pin that is learned then can expire as soon as the clock is
  right again.
- **Patience.** An attacker who prevents every strong session for 180 days lets
  the pin expire. Until then the weaker sessions are refused, after that they are
  only logged.
- **A full store.** New identities cost nothing. An attacker with many of them
  can fill the store, and new peers then get no pin. Pins that have not expired
  stay.
- **Availability.** An attacker who can block the strong suites causes a refusal
  instead of a weak session. That is the price of refusing.
- **Wrong input.** PICR believes its host. It cannot notice a transport that the
  guard does not see, an adapter that reports what was offered instead of what
  ran, or a wrapped protocol that does not authenticate the peer.

## What the host has to do

1. Let the guard see every transport, or treat the others as unprotected.
2. Use the identity that the transport has authenticated, never the one that was
   dialed.
3. Report the suite that ran, never one that was configured or offered.
4. Never wrap plaintext or another protocol that does not authenticate the peer.
5. Make only one call to a store at a time, also for reading and saving.
6. Keep the pins over a restart, let nobody else write them, and use a clock that
   does not go back.
7. Close the connection on `Refuse`.
8. Read the audit events and watch whether some were dropped.
9. Decide on purpose what is refused and what is only logged.

A libp2p guard does 2, 3, 5 and 7 by itself, and 6 with a
[pin file](design/pin-files.md). The [integration guide](integration-guide.md)
explains each point for a transport of your own.
