# PICR integration guide

For an engineer adding PICR to a transport or a libp2p implementation.
Read `spec/draft-v0.2.md` first; this guide is the practical half. It
covers where the two PICR calls sit in a handshake, how to build an
offer, how to fill a `Session`, policy choices, a conformance
checklist, and per-stack notes. The reference code is `impl/picr-core`
(Rust), with ports in `impl/picr-py` (Python), `impl/picr-go` (Go),
and `impl/picr-js` (TypeScript). If ports disagree, check the draft and shared vectors
and report the conflicting case.

All four cores use typed session evidence: a host can claim a verified
binding only with the result of the check. The spec text still uses plain
session fields, including the unobservable marker of the shared vectors.
`docs/design/typed-evidence.md` records the design and the change for
TypeScript, Go and Python hosts, and `impl/picr-core/MIGRATION.md` the
change for Rust hosts. The APIs differ, but the wire protocol is the same.

## 1. The two calls and where they go

PICR adds two calls to a transport's handshake path.

- The binding check is per handshake. When the result will become pin
  store evidence, call `verify_binding_as` in Rust and Python,
  `verifyBindingAs` in TypeScript and `VerifyBindingAs` in Go. `verify_as`,
  `verifyAs` and `VerifyAs` remain for callers that need only the suite.
  Use the local offer for this handshake and the authenticated remote
  offer. Check before the first application byte in either direction
  (spec §5). On the initiator it runs as soon as the
  responder's offer arrives, before the initiator sends anything it
  would regret (R3). On the responder it runs when the initiator's
  offer arrives. Any error aborts the session: a malformed offer, no
  mutual suite, or a mismatch between the recomputed selection and
  what the transport ran.
- `PinStore::observe` is once per completed handshake, in the same
  window before application data. It is keyed by the authenticated
  peer identity and returns a verdict plus audit events. Rust passes
  that identity in an `AuthenticatedPeer` token; when identity was not
  authenticated, `observe_unauthenticated` (TypeScript
  `observeUnauthenticated`, Go `ObserveUnauthenticated`) applies only the
  global checks and touches no per-peer state. On `Refuse` the host closes
  the connection.

**Check where the offers came from.** `verify`, `verify_as` and
`verify_binding_as` check selection. The host authenticates the remote
offer and ensures that the local input matches what the profile binds
into this handshake (spec §5 R1 and §6). An offer read from an
unauthenticated source, such as plaintext before the channel is
secured, makes the recomputed `expected` value meaningless, and a
passing check then proves nothing about the negotiated suite.

In the demo's Noise profile (binding profile BP-T, spec §6) the
responder's offer rides in message 2 and the initiator's in message 3,
each covered by the handshake transcript and that peer's static key.
The initiator verifies between message 2 and message 3; the responder
verifies after message 3.

### Run the examples

From the repository root, run `tools/check_docs.sh --examples` with Rust,
Go, Python and Node installed as in the [README](../README.md). It runs
the four programs below against the local cores. No registry install or
network peer is needed.

Each program plays the initiator in two **simulated** handshakes. The
authenticated peer is `peer-a`. Its first offer is vector E2 from §10.1.
The transport reports X25519MLKEM768, so verification succeeds and the
store learns level 3 and a binding. Next the same peer runs X25519
without an offer. Expect `SuiteWeakened` and `BindingLost`. Only the first
finding refuses by default.

The peer ID, authentication result, offer bytes, suite and times here are
fixtures. In a host, get fresh results from the transport for each
connection. Put the encoded local offer into the handshake at the point
specified by the binding profile. On a decode or verification error,
abort immediately, before observation. Process the audit events, then
close on `Refuse` before giving the connection to the application.
The examples print events and check the expected verdict instead of
opening sockets.

#### Rust, report-only rollout

The explicit `report_only` policy logs learned weakening. Both sessions
are accepted. Static pins and the global floor still apply.

```rust
use picr_core::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let reg = SuiteRegistry::standard();
    let mut pins = PinStore::new(PinPolicy::report_only())?;
    let suites = vec![group::X25519_MLKEM768, group::X25519];
    reg.check_own_offer(&suites).expect("configured suites");
    let local = Offer::new(0, suites);
    let _payload = local.encode()?;
    let remote = Offer::decode(&[0, 2, 3, 1, 0x11, 0xec])?;
    let actual = group::X25519_MLKEM768;
    let binding = verify_binding_as(Role::Initiator, &local, &remote, actual, &reg)?;

    let peer_id = "peer-a";
    for session in [
        Session::bound(1, binding),
        Session::unbound(2, Some(group::X25519)),
    ] {
        let authenticated_id = "peer-a"; // simulated transport result
        let peer = AuthenticatedPeer::authenticate_with(&peer_id, |id| *id == authenticated_id)
            .ok_or("unexpected peer")?;
        let out = pins.observe(&peer, &session, &reg);
        println!("{:?}", out.events);
        assert_eq!(out.verdict, Verdict::Accept);
        assert_eq!(pins.required_pq_level(&peer_id, 2), 3);
    }
    Ok(())
}
```

#### Python, enforcement

`PinPolicy.enforce()` uses the default actions. The second session is
refused. Verification exceptions stop the example before the store is
called. Python requires real booleans for flags and integers for suite
IDs (u16) and times (u64).

```python
import picr
from picr import Offer, PinPolicy, PinStore, Role, Session, Verdict, group

reg = picr.SuiteRegistry.standard()
pins = PinStore(PinPolicy.enforce())
suites = [group.X25519_MLKEM768, group.X25519]
if reg.check_own_offer(suites) is not None:
    raise ValueError("unknown local suite")
local = Offer.new(0, suites)
payload = local.encode()
remote = Offer.decode(bytes.fromhex("0002030111ec"))
actual = group.X25519_MLKEM768
binding = picr.verify_binding_as(Role.Initiator, local, remote, actual, reg)

for session, expected in [
    (Session.bound(1, binding), Verdict.Accept),
    (Session.unbound(2, group.X25519), Verdict.Refuse),
]:
    out = pins.observe("peer-a", session, reg)
    print(out.events)
    assert out.verdict is expected
    assert pins.required_pq_level("peer-a", 2) == 3
```

#### Go, enforcement

Use `DefaultPinPolicy()` or `EnforcePolicy()`. A zero-valued `PinPolicy`
has unset actions and fails validation. The example runs sequentially.
If goroutines share a store, protect **all** calls with one mutex,
including queries, resets, exports and saves.

```go
package main

import (
	"fmt"
	"log"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	reg := picr.StandardRegistry()
	pins, err := picr.NewPinStore[string](picr.DefaultPinPolicy())
	if err != nil {
		return err
	}
	suites := []picr.SuiteID{picr.GroupX25519MLKEM768, picr.GroupX25519}
	if err := reg.CheckOwnOffer(suites); err != nil {
		return err
	}
	local := picr.NewOffer(0, suites)
	if _, err := local.Encode(); err != nil {
		return err
	}
	remote, err := picr.DecodeOffer([]byte{0, 2, 3, 1, 0x11, 0xec})
	if err != nil {
		return err
	}
	actual := picr.GroupX25519MLKEM768
	binding, err := picr.VerifyBindingAs(picr.RoleInitiator, local, remote, actual, reg)
	if err != nil {
		return err
	}
	classical := picr.GroupX25519
	for i, session := range []picr.Session{
		picr.SessionBound(1, binding),
		picr.SessionUnbound(2, &classical),
	} {
		out := pins.Observe("peer-a", session, reg)
		for _, event := range out.Events {
			fmt.Printf("%#v\n", event.Kind)
		}
		want := []picr.Verdict{picr.VerdictAccept, picr.VerdictRefuse}
		if out.Verdict != want[i] || pins.RequiredPQLevel("peer-a", 2) != 3 {
			return fmt.Errorf("unexpected outcome on session %d", i+1)
		}
	}
	return nil
}
```

#### TypeScript, enforcement

Run from `impl/picr-js` so Node can resolve the package by its own name.
Times are `bigint` seconds. A failed `verifyBindingAs` throws before
observation.

```ts
import {
  GROUP, PinStore, Role, Session, Verdict, decodeOffer, defaultPinPolicy,
  encodeOffer, newOffer, standardRegistry, verifyBindingAs,
} from "picr-js";

const reg = standardRegistry();
const pins = new PinStore(defaultPinPolicy());
const suites = [GROUP.X25519_MLKEM768, GROUP.X25519];
reg.checkOwnOffer(suites);
const local = newOffer(0, suites);
const payload = encodeOffer(local);
const remote = decodeOffer(Uint8Array.of(0, 2, 3, 1, 0x11, 0xec));
const actual = GROUP.X25519_MLKEM768;
const binding = verifyBindingAs(Role.Initiator, local, remote, actual, reg);

for (const [session, expected] of [
  [Session.bound(1n, binding), Verdict.Accept],
  [Session.unbound(2n, GROUP.X25519), Verdict.Refuse],
] as const) {
  const out = pins.observe("peer-a", session, reg);
  console.dir(out.events, { depth: null });
  if (out.verdict !== expected || pins.requiredPqLevel("peer-a", 2n) !== 3) {
    throw new Error("unexpected pin decision");
  }
}
```

**Lockout under enforce.** With `on_weakened = Refuse`, once a peer has a
live pin, a later session below the pinned level is refused and the
host closes the connection, also when its offers were bound and verified.
Global and static floors refuse it too. A refused session changes
nothing, so it does not refresh the pin. An honest peer whose transport
moved to a weaker group therefore stays refused until its pin expires after
`max_age` (180 days by default) or an operator resets it.

**Reset steps.** Reset only after verifying the peer out of band.

1. Call the reset method on the store that holds the pin. Rust
   `PinStore::reset(&peer, now)`, Python `PinStore.reset(peer, now)`, Go
   `PinStore.Reset(peer, now)`, TypeScript `PinStore.reset(peer, now)`.
   Through the libp2p guards: Rust `PicrHandle::reset(&peer_id)`, Go
   `Guard.Reset(peerID)`, Python `guard.reset(peer_id)`, js-libp2p
   `guard.reset(peer)`. Each returns the `Reset` audit event, or reports that
   there was no record.
2. Persist that audit event like any other event.
3. Replace the persisted pin set so the reset survives a restart. A merge
   that only adds or updates records would resurrect the deleted pin.
   See [snapshot handling](ADOPTION.md#file-backed-pin-persistence). A
   libp2p guard with a [pin file](design/pin-files.md) does this by itself.

Static pins are configuration and survive a reset.

**Guard statistics.** All four libp2p guards expose a `GuardStats`
snapshot: Go `Guard.Stats()`, Rust `PicrHandle::stats()`, js-libp2p
`guard.stats()`, and py-libp2p `guard.stats()`. Accepted and refused fields
count sessions; finding fields count finding events, so one session can
increase several fields; the transport-unobserved field counts those
events. Field spelling follows the language (`TransportUnobserved` in Go,
`transportUnobserved` in TypeScript, and `transport_unobserved` in Rust and
Python). Rust and Go return copies,
TypeScript returns a fresh object, and Python returns a frozen dataclass.
Stats are aggregate observability, not audit events: they are kept when a
bounded audit queue overflows, never change verdicts, and do not carry the
peer, time, suite, or evidence detail needed for incident response.

## 2. Building offers

- Start from `SuiteRegistry::standard()`. It is the shared table every
  deployment agrees on (spec §3). Add entries only with
  `SuiteRegistry::standard_with`, and only for private use codepoints
  in `group::PRIVATE_USE_START` to `group::PRIVATE_USE_END` or for
  newly assigned public groups. Private use ids are never used between
  organisations. To stop using a suite, take it out with
  `SuiteRegistry::without`; see [Withdrawing a
  suite](ADOPTION.md#withdrawing-a-suite).
- Run `check_own_offer(&suites)` at startup against the exact list you
  will advertise. A host MUST NOT offer a suite its own registry does
  not know (spec §5): the skip rule in `expected` only works when both
  registries know every suite in the intersection, and a host that
  breaks the rule aborts honest handshakes. Ship registry updates no
  later than the transport support they describe.
- `min_pq_level` is your floor. 0 means the offer itself never refuses
  a suite. For prevention on the dialer side, set it from
  `pins.required_pq_level(&peer, now)` before dialing (spec §7.4);
  `expected` then cannot settle below that requirement. This works
  only when the offers are bound and checked. A host permitting an
  absent offer still needs the store check.
- `suites` is 1 to 64 ids, no duplicates, in preference order, most
  preferred first. The order is the preference: any permutation is a
  different offer, and the initiator's order picks among mutually
  acceptable suites. Order by descending `pq_level` where you can
  (spec §5): a session below a pin is flagged regardless of whose
  preference caused it, even when both offers are bound and verified,
  so do not make your own ordering the reason a weaker suite ran.
- The advertised offer MUST equal what was actually offered on the
  wire (R2). Build it from the same list the transport proposes, not
  from a separate config that can drift.

## 3. Filling session evidence correctly

Every session fact is a host security assertion, not a transport claim
(spec §7.6). All four cores make the two sensitive facts typed evidence.

- Peer identity authentication: in Rust, transport adapter code calls
  `AuthenticatedPeer::authenticate_with` only with the transport's own
  identity verification result, and `observe` consumes the resulting
  token. In libp2p this is the peer ID check inside the handshake,
  never "we dialed this peer". If the identity was not authenticated,
  call `observe_unauthenticated`; it reads and writes no per-peer
  state. In TypeScript the same transport result decides between
  `observe` and `observeUnauthenticated`, in Python between `observe` and
  `observe_unauthenticated`, and in Go between `Observe` and
  `ObserveUnauthenticated`.
- Offer binding: only the binding check returns `VerifiedBinding` values.
  It is `verify_binding` and `verify_binding_as` in Rust and Python,
  `verifyBinding` and `verifyBindingAs` in TypeScript, and `VerifyBinding`
  and `VerifyBindingAs` in Go. Use the token returned by this handshake in
  `Session::bound`; do not save one connection's token and present it as
  evidence for another. If an offer is present but malformed or
  verification fails, abort immediately. Use `Session::unbound` only for an
  allowed unbound handshake, such as a peer that sent no offer.
  In every implementation this means both offers rode inside the authenticated transcript
  and the recomputed selection matched what ran.
- `suite`: `Some(id)` only for the suite the transport reports
  actually negotiated. If the runtime reports a suite outcome that is
  absent, zero-valued, or outside the registry, pass `None` or that
  unknown id according to the implementation API; either way it is
  measured as level 0/unknown evidence. If the runtime or transport
  class cannot report what ran for this session, mark the session
  unobservable (`Session::unobservable` in Rust, `Session.unobservable`
  in TypeScript and Python, `SessionUnobservable` in Go). Global floors,
  static pins, and unknown-suite policy still apply, but the learned record
  is neither read nor written. Do not use unobservable for a measured
  unknown or unmapped suite, and do not report `None` as a substitute for
  an unobservable transport.
- `time`: a clock that does not go backwards, including across
  restarts.

Common mistakes, each a real failure mode:

- **Treating offer presence as verification.** Presence is not
  verification. A malformed offer aborts (R4), a mismatched one
  aborts, and an unattacked session still has to pass the binding
  check. Bound evidence comes only from the token that check returned for
  this handshake. The token of another connection records binding evidence
  that the store then trusts, and a later honest peer that never binds
  reports `BindingLost` while that pin is live.
- **Calling `verify` with own offer first on the responder.**
  `verify` takes `(initiator, responder)` on both sides, because the
  initiator's order decides the selection. Passing `(mine, theirs)` on
  both sides can give the peers different `expected` values and
  abort an honest handshake (spec §5). Use the role-aware functions in §1.
- **Reporting unauthenticated sessions as authenticated.** In Rust,
  do not construct `AuthenticatedPeer` unless the transport identity
  check passed; use `observe_unauthenticated` otherwise, also in Python.
  In TypeScript use `observeUnauthenticated`, and in Go
  `ObserveUnauthenticated`. The unauthenticated path skips all per-peer
  state (spec §7.2 rule 1).
  Reporting authenticated lets an impostor who completed a handshake
  under the wrong key write into the victim's pin, which is exactly
  the store poisoning T10 rules out.
- **Reporting the offered suite instead of the negotiated one.**
  Evidence is what ran, not what was offered. Reporting the offer
  inflates the watermark on a session that never ran the stronger
  suite, and hides the downgrade the pin exists to catch.
- **Using a wall clock that can jump.** Backwards time is treated as
  no time passing, so pins stop refreshing. A forward jump expires
  pins early, and a far future timestamp makes a pin last until the
  clock catches up; the store cannot detect either (spec §7.6, §9).
  A start with a clock that is behind does not weaken restored pins,
  because they keep their stored time. A pin that is first learned then
  can expire as soon as the clock is corrected.

### Reported suite, absent suite, or unobservable

Choose one of three descriptions for each session:

- **The transport reported a suite**, including `0`: pass it as the
  suite. An id the registry does not know is level 0 with
  `SuiteUnknown`, not unobservable. A TLS CurveID of `0` means no key
  exchange group ran (for example PSK-only resumption). The Go TLS
  mapper reports it as suite `0` (`impl/picr-libp2p-go/mapping.go`,
  `TLSGroupSuite`), and a live learned pin refuses it under the default
  `on_weakened: Refuse` (`impl/picr-libp2p-go/mapping_test.go`,
  `TestReportedZeroTLSGroupAfterPinIsRefused`).
- **The transport reported no suite for this session**, in a class
  that can report one: pass no suite (`None`, `null`, or nil). The
  store treats it as unbound and unknown, which is level 0, and a
  learned pin can refuse it with `SuiteWeakened`.
- **The transport class can never report which suite ran** (for
  example a QUIC stack that hides the negotiated group): pass the
  session as unobservable (spec §7.2 rule 8). Reporting `None` for
  such a class refuses honest pinned peers with `SuiteWeakened`, so
  do not do it.

An unobservable session keeps some checks and loses the learned-pin
checks. The rows below are from `impl/picr-core/src/pin.rs` `observe`;
the other ports follow the same order.

| Check | Reported suite or no suite | Unobservable |
| --- | --- | --- |
| `SuiteUnknown`, governed by `on_unknown_suite` (default `Log`) | Only if unknown or absent | Yes |
| `BelowGlobalFloor` (level below the floor) | Yes | Yes |
| `BelowStaticPin` | Yes | Yes |
| `SuiteWeakened`, `BindingLost`, post-expiry findings | Yes | No |
| Learned pin read, refresh, expiry, or creation | Yes | No |
| `TransportUnobserved` event | No | Yes |

The table shows which checks can run for an authenticated session.
The global floor and `SuiteUnknown` policy also apply without identity
authentication. In that case `Unauthenticated` ends the event list before
static or learned pins and before `TransportUnobserved` (§7.2 rules 1 and 8).

Per-port API:

- Rust: `Session::unobservable(time)` (`impl/picr-core/src/pin.rs`).
  A reported suite, or none, uses `Session::unbound(time, suite)` on
  the same file.
- Go: `SessionUnobservable(now)` (`impl/picr-go/session.go`). A reported
  suite, or none, uses `SessionUnbound(now, suite)`.
- Python: `Session.unobservable(time)` (`impl/picr-py/picr/pin.py`). A
  reported suite, or none, uses `Session.unbound(time, suite)`.
- TypeScript: `Session.unobservable(time)`
  (`impl/picr-js/src/session.ts`). A reported suite, or none, uses
  `Session.unbound(time, suite)`.
- js-libp2p: the default mapper returns the `UNOBSERVABLE` value
  (`impl/picr-libp2p-js/src/mapping.ts`); `guard.ts` turns it into
  `Session.unobservable`. A custom `suiteMapper` can return the same
  value.
- Python libp2p: `impl/picr-libp2p-py/picr_libp2p/guard.py` marks a
  per-session protocol unobservable by default when the group is
  unavailable. Review `require_group_capture` for stricter QUIC handling.
- Go libp2p: `impl/picr-libp2p-go/mapping.go` (`DefaultSuiteMapper`,
  `SuiteUnobservable`)
  and `guard.go` (`observeUpgraded`).
- Rust libp2p observes sessions through `quic_transport` as unobservable
  by default. `with_observe_unguarded_transports(false)` disables that
  observation. Ordinary libp2p QUIC without the hook is unguarded.

Two port details to keep in mind:

- Go measures a reported `CurveID` of `0` as suite 0 on TCP TLS, QUIC
  and WebTransport. See `TestReportedZeroQUICGroupAfterPinIsRefused`
  in `impl/picr-libp2p-go/mapping_test.go`. Missing TLS state on the
  TCP wrapper is unobservable. The default QUIC mapper needs
  `Conn.As` to expose a non-nil `*quic.Conn` to measure the group.
  Without it the [gater](../impl/picr-libp2p-go/README.md#what-it-does)
  still applies global and static floors, as it does for WebRTC.
- js-libp2p on Node 26 cannot report the server side of TLS.
  `getEphemeralKeyInfo()` returns `null` on every server socket, so
  inbound `/tls/1.0.0` is unobservable (`impl/picr-libp2p-js/README.md`,
  "An unobservable session" and the Node 26 notes). A js-libp2p
  listener does not enforce learned pins on inbound TLS; floors and
  static pins still apply. Outbound TLS is measured. Setting
  `onUnknownSuite` to `Refuse` refuses every inbound TLS session on
  Node 26, so use that only where that lockout is acceptable. A
  reported finite-field DH group or a non-ephemeral exchange is level 0,
  not unobservable (`impl/picr-libp2p-js/src/mapping.ts`,
  `tlsGroupSuite`).

## 4. Policy choices

`PinPolicy` defaults to narrow enforcement: `global_min_pq_level` 0,
`on_weakened` `Refuse`, `on_binding_lost` and `on_unknown_suite` `Log`,
`max_age` 180 days, `capacity` 100,000. `BelowGlobalFloor` and
`BelowStaticPin` always refuse. The exact decision and rationale are in
[the enforcement decision](design/learned-pin-default-enforcement.md).

- `on_weakened`: `Refuse` by default, enforcing the learned watermark.
  This also refuses a peer that honestly rolled back or whose transports
  differ before offer binding is available. Set it explicitly to `Log`
  for measurement-first migration, and pair enforcement with `reset` as
  the operator escape.
- `on_binding_lost`: `Log` by default. Setting it to `Refuse` refuses a
  peer that stops binding its offer. That locks out peers whose
  transports differ in binding support unless you key by
  `(peer, transport)`; see below.
- `on_unknown_suite`: `Log` by default. Setting it to `Refuse` refuses
  unknown-suite and unobservable sessions. On stacks where some
  transports cannot report a suite (Rust QUIC, stdlib-ssl TLS in
  py-libp2p, inbound Node TLS on v26), this refuses those paths even
  though they did not weaken a learned pin.
- `global_min_pq_level` applies to every observation. A positive value
  refuses classical, unknown and unobservable sessions.
- `set_static_pin(peer, level)` applies from first contact with an
  authenticated peer. It never expires, survives `reset` and always
  refuses a violation. This is the answer for peers that matter before any
  history exists; first contact is otherwise unprotected (spec §9). For the
  choice between TLS and Noise, the experimental negotiation check of
  [section 6](#6-per-stack-notes) is another one.
- `max_age` and `capacity`: pins expire lazily after `max_age`
  unrefreshed; a longer value protects longer and also keeps lockout
  risk longer. Identities are cheap, so an attacker can fill the
  store: capacity bounds memory, live pins are never evicted, and a
  full store just stops pinning new peers (`StoreFull`, spec §7.2
  rule 6).
- Persistence: the libp2p guards can keep their pins in a
  [pin file](design/pin-files.md). For other storage, `pins.iter()` yields
  every `(&peer, &Pin)` record and `pins.restore(peer, pin)` loads them
  back. `restore` rejects
  records the store could never produce (level above 5, level 0 with
  no binding) and new peers over the capacity. It keeps a
  `last_refreshed` that is ahead of the clock as stored. Otherwise it
  trusts the storage: anyone who can write it can lower pins (spec
  §7.5, §9). Without persistence, protection ends at restart.
- A single key per peer lets a pin learned over TLS cover a later
  observable Noise session, bound or not. It can also block a legitimate
  change of transport. A separate key per `(peer, transport)` avoids that
  lockout but stops the comparison across transports. Neither choice
  extends enforcement to a path that bypasses the guard.

## 5. Conformance checklist

Host obligations, one line each. Section numbers are spec draft v0.2.

- Reject any offer whose `picr_version` is not 2 (§4).
- Enforce the offer domain: `min_pq_level` 0 to 5, 1 to 64 suites, no
  duplicate ids (§4).
- Fail encoding on an out-of-domain offer instead of truncating or
  clamping (§4).
- Reject truncated input, trailing bytes, and invalid offers on
  decode; check `n_suites` before allocating (§4).
- Put each peer's full offer inside an authenticated message, both
  directions, before any application data (§5, R1).
- The advertised offer equals what was actually offered on the wire
  (§5, R2).
- Initiator checks before sending anything it would regret; responder
  checks when both offers are in hand (§5, R3).
- A present-but-malformed offer aborts in every policy mode; an absent
  binding is a named policy state, never silent (§5, R4).
- The negotiated suite is an input to session key derivation (§5, R5).
- Evaluate the binding check and act on it before the first
  application byte; abort on `NoMutualSuite`, malformed, or mismatch
  (§5).
- Never offer a suite your registry does not know; check with
  `check_own_offer` (§5).
- Ship registry updates no later than the transport support they
  describe (§5, §3).
- Pass offers to `verify` in (initiator, responder) order; use
  the role-aware verification function for your port (§5).
- Under BP-C: authenticate role-labeled byte strings of both the offer
  you sent and the offer you received inside the channel, and compare
  them bitwise before recomputing `expected` (§6).
- Under BP-C: document handshake metadata leakage and abort-loop
  denial of service per transport (§6).
- Never use private use codepoints between organisations (§3).
- Keep suite ids committed to their parameter sizes; never reuse an id
  for different parameters (§8, T5).
- Call `observe` once per completed handshake, before application
  data; close the connection on `Refuse`. In Rust the authenticated
  call takes an `AuthenticatedPeer`; otherwise use
  `observe_unauthenticated` (§7.2).
- Serialize all calls on one store, not only `observe` calls for one
  peer; the store is not internally synchronized. `observe` can purge
  other peers' records (the capacity purge runs inside it in all four
  ports), so per-peer locking is not enough. Use one mutex for concurrent Go callers (§7.6).
- Supply a clock that does not go backwards, including across
  restarts (§7.6).
- Persist or otherwise process the audit events before acting on the
  verdict (§7.6).
- Report what actually ran; mark the session unobservable when the
  runtime or transport class cannot say what ran. Report no suite only
  for a measurable/reporting path whose suite is absent or unknown
  (§7.6).
- Create authenticated peer and bound session evidence only from the
  transport's and binding check's own results (§7.6).
- To retain protection across restarts open the libp2p guard with a
  [pin file](design/pin-files.md), use the
  [snapshot helpers](ADOPTION.md#file-backed-pin-persistence), or export
  and restore the records (§7.6). Reapply static pins separately.

Then run the conformance vectors in `tests/vectors/`
(`tests/vectors/offer.json`, `tests/vectors/nego.json`,
`tests/vectors/pin.json`, `tests/vectors/pin_adversarial.json`,
`tests/vectors/pin_snapshot.json`, `tests/vectors/registry.json`, and
`tests/vectors/standard_registry.json`; the §10 tables are the
normative text). Run `cargo test -p picr-core` in `impl/` for the Rust
reference, and `go test ./...` in `impl/picr-go` runs the same vector
files against the Go port. Guard implementations also check
`tests/vectors/guard_mapping.json`. Go and Rust also check the experimental
BP-T codec against `tests/vectors/bp_t_noise.json`, and all four guards run
the negotiation check cases of `tests/vectors/bp_c_libp2p.json`. Run
`tools/difftest.sh` for Rust traces replayed in Python, Go and TypeScript. A
new port needs its own replayer. `docs/testing.md` summarizes the invariants
behind the adversarial, fuzz, mutation, and guard-edge coverage.

## 6. Per-stack notes

Install the wrapper for each enabled transport. Share one guard across
connections for the same peer. An unguarded path bypasses the store,
including global floors. An unobservable path reaches the store with
the limits in [section 3](#3-filling-session-evidence-correctly).

| Guard | Where to install it | What the host can observe |
|---|---|---|
| [Rust](../impl/picr-libp2p-rs/README.md) | Wrap the TCP security upgrade with `PicrSecurity`. Use `quic_transport` for QUIC. | Noise uses the protocol id. TLS uses the rustls group. QUIC is unobservable by default. Disabling that observation bypasses the checks. WebRTC is unguarded unless `self_securing_transport` wraps it. |
| [Go](../impl/picr-libp2p-go/README.md) | Wrap Noise and TLS with the guard constructors. Install `NewGater` for QUIC, WebTransport and WebRTC, composing any existing gater. | TLS uses `ConnectionState().CurveID`. The default QUIC mapper reads the group through `Conn.As`. WebRTC is unobservable. |
| [Python](../impl/picr-libp2p-py/README.md) | Call `install(host.get_network(), guard)` before starting the host. This wraps the security upgrader and `Swarm.add_conn`. | TLS reports its group from Python 3.15 on and is unobservable before. QUIC and WebTransport group capture depends on private aioquic methods. Review `require_group_capture` before relying on it. WebRTC is unobservable. |
| [JavaScript](../impl/picr-libp2p-js/README.md) | Register `guardedTls` and `guardedNoise` in `connectionEncrypters`, and `guardedGater` as the `connectionGater`. | On the tested Node 26 release, the client can read the TLS group and the server cannot. WebTransport, WebRTC and QUIC are unobservable with the gater and unguarded without it. |

Stock guards do not carry offers. The experimental Go
[BP-T Noise constructor](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile)
can verify offers within Noise. It cannot bind a choice between Noise
and TLS. A verified classical Noise session below a learned TLS level is
still refused by default, like an unbound one
([draft v0.2 §7.2](../spec/draft-v0.2.md#72-rules) rule 3).
The Rust codec alone supplies no handshake hook.

The experimental [negotiation check](../spec/bp-c-libp2p.md) covers the
choice between Noise and TLS between two peers that both run it. All four
guards have it, and the [adoption guide](ADOPTION.md#negotiation-check-experimental)
shows how to turn it on. An adapter of your own has to follow these rules:

- Run it in the secured channel, after the handshake has authenticated the
  peer and before the muxer starts. Give the session to the pin store only
  when the check has not refused it.
- Send the same list that the plaintext negotiation uses, in the same order.
  Every protocol in it has to authenticate the peer. Run the check whichever
  protocol was selected.
- Do not offer muxers inside the security handshake.
- After the exchange, let the muxer negotiation continue the same
  multistream-select negotiation, whatever the result. Hide the exchange
  from the local muxer negotiation as
  [section 6.3](../spec/bp-c-libp2p.md#63-the-muxer-negotiation-after-the-exchange)
  of the profile says.
- Count peers that do not run the check. Report them as absent, not as
  verified.

For the timing of refusal see the
[threat model](threat-model.md#what-refusal-means). The
[research notes](research/README.md) describe the upstream revisions and
alternatives considered when building the guards.

The implemented guard rows are pinned together by
`tests/vectors/guard_mapping.json`. Every guard test suite reads that
file: fixed rows, negotiated-group rows and explicit unknown rows must
match production behavior, production protocol rows must be present in
the file, and unlisted protocols or TLS group names must map to unknown.
The file records whether a row is observed per-session evidence or an
assertion from a protocol id/specification row. Noise HFS 0.2.0 and
0.3.0 are explicit unknown rows until the draft ids settle; this changes
only suite credit, not whether those transports authenticate identity.
