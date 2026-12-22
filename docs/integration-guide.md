# PICR integration guide

For an engineer adding PICR to a transport or a libp2p implementation.
Read `spec/draft-v0.2.md` first; this guide is the practical half. It
covers where the two PICR calls sit in a handshake, how to build an
offer, how to fill a `Session`, policy choices, a conformance
checklist, and per-stack notes. The reference code is `impl/picr-core`
(Rust), with ports in `impl/picr-py` (Python), `impl/picr-go` (Go),
and `impl/picr-js` (TypeScript). Where a port disagrees with the Rust
reference, Rust is correct.

The Rust core is currently ahead of the portable API in one
implementation detail: it uses typed session evidence
(`AuthenticatedPeer`, `VerifiedBinding`, and `Session::unobservable`).
The spec text and the Python/Go/TypeScript ports still use the legacy
session fields, now including the portable unobservable marker used by
shared vector entries. `docs/design/typed-evidence.md` records the
Rust-only typed design and `impl/picr-core/MIGRATION.md` documents the
exact translation. This is an implementation/API split, not a second
wire protocol.

## 1. The two calls and where they go

PICR adds two calls to a transport's handshake path.

- The binding check is per handshake. In Rust, call
  `verify_binding_as` when the result will become pin store evidence;
  `verify_as` remains for callers that need only the suite. Python calls
  `verify_as`, Go calls `VerifyAs` and TypeScript calls `verifyAs`. The check runs after both peers' offers are
  authenticated and before the first application byte in either
  direction (spec §5). On the initiator it runs as soon as the
  responder's offer arrives, before the initiator sends anything it
  would regret (R3). On the responder it runs when the initiator's
  offer arrives. Any error aborts the session: a malformed offer, no
  mutual suite, or a mismatch between the recomputed selection and
  what the transport ran.
- `PinStore::observe` is once per completed handshake, in the same
  window before application data. It is keyed by the authenticated
  peer identity and returns a verdict plus audit events. Rust passes
  that identity in an `AuthenticatedPeer` token; when identity was not
  authenticated, `observe_unauthenticated` applies only the global
  checks and touches no per-peer state. On `Refuse` the host closes
  the connection.

**Only pass authenticated offers to the binding check.** `verify`,
`verify_as` and `verify_binding_as` do not check where an offer came
from; they accept any `Offer` value. The host MUST pass only the offers
each peer sent inside the authenticated handshake transcript (spec §5,
R1, and the binding profiles in §6). An offer read from an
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
suite = picr.verify_as(Role.Initiator, local, remote, actual, reg)

for session, expected in [
    (Session(time=1, identity_authenticated=True, suite=suite,
             binding_verified=True), Verdict.Accept),
    (Session(time=2, identity_authenticated=True, suite=group.X25519,
             binding_verified=False), Verdict.Refuse),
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
	suite, err := picr.VerifyAs(picr.RoleInitiator, local, remote, actual, reg)
	if err != nil {
		return err
	}
	classical := picr.GroupX25519
	for i, session := range []picr.Session{
		{Time: 1, IdentityAuthenticated: true, Suite: &suite, BindingVerified: true},
		{Time: 2, IdentityAuthenticated: true, Suite: &classical},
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
Times are `bigint` seconds. A failed `verifyAs` throws before observation.

```ts
import {
  GROUP, PinStore, Role, Verdict, decodeOffer, defaultPinPolicy,
  encodeOffer, newOffer, standardRegistry, verifyAs,
} from "picr-js";

const reg = standardRegistry();
const pins = new PinStore(defaultPinPolicy());
const suites = [GROUP.X25519_MLKEM768, GROUP.X25519];
reg.checkOwnOffer(suites);
const local = newOffer(0, suites);
const payload = encodeOffer(local);
const remote = decodeOffer(Uint8Array.of(0, 2, 3, 1, 0x11, 0xec));
const actual = GROUP.X25519_MLKEM768;
const suite = verifyAs(Role.Initiator, local, remote, actual, reg);

for (const [session, expected] of [
  [{ time: 1n, identityAuthenticated: true, suite, bindingVerified: true }, Verdict.Accept],
  [{ time: 2n, identityAuthenticated: true, suite: GROUP.X25519,
     bindingVerified: false }, Verdict.Refuse],
] as const) {
  const out = pins.observe("peer-a", session, reg);
  console.dir(out.events, { depth: null });
  if (out.verdict !== expected || pins.requiredPqLevel("peer-a", 2n) !== 3) {
    throw new Error("unexpected pin decision");
  }
}
```

**Lockout under enforce.** With `on_weakened = Refuse`, once a peer has a
live pin, a later unbound session below the pinned level is refused and the
host closes the connection. A verified binding avoids
`SuiteWeakened`. Global and static floors can still refuse the session. A refused session changes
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
   See [snapshot handling](ADOPTION.md#file-backed-pin-persistence).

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
  organisations.
- Run `check_own_offer(&suites)` at startup against the exact list you
  will advertise. A host MUST NOT offer a suite its own registry does
  not know (spec §5): the skip rule in `expected` only works when both
  registries know every suite in the intersection, and a host that
  breaks the rule aborts honest handshakes. Ship registry updates no
  later than the transport support they describe.
- `min_pq_level` is your floor. 0 means the offer itself never refuses
  a suite. For prevention on the dialer side, set it from
  `pins.required_pq_level(&peer, now)` before dialing (spec §7.4);
  `expected` then cannot settle below what this peer has run before,
  and the handshake aborts instead of downgrading.
- `suites` is 1 to 64 ids, no duplicates, in preference order, most
  preferred first. The order is the preference: any permutation is a
  different offer, and the initiator's order picks among mutually
  acceptable suites. Order by descending `pq_level` where you can
  (spec §5): an unbound session below a pin is flagged regardless of
  whose preference caused it, so do not make your own ordering the
  reason a weaker suite ran.
- The advertised offer MUST equal what was actually offered on the
  wire (R2). Build it from the same list the transport proposes, not
  from a separate config that can drift.

## 3. Filling session evidence correctly

Every session fact is a host security assertion, not a transport claim
(spec §7.6). Rust makes the two sensitive facts typed evidence. The
Python, Go and TypeScript ports still expose them as boolean fields,
with the same meaning.

- Peer identity authentication: in Rust, transport adapter code calls
  `AuthenticatedPeer::authenticate_with` only with the transport's own
  identity verification result, and `observe` consumes the resulting
  token. In libp2p this is the peer ID check inside the handshake,
  never "we dialed this peer". If the identity was not authenticated,
  call `observe_unauthenticated`; it reads and writes no per-peer
  state. Use the same transport result for Python `identity_authenticated`,
  Go `IdentityAuthenticated` and TypeScript `identityAuthenticated`.
- Offer binding: in Rust, `verify_binding` and `verify_binding_as`
  return the only `VerifiedBinding` values. Use the token returned by
  this handshake in `Session::bound`; do not save one connection's
  token and present it as evidence for another. If an offer is present but
  malformed or verification fails,
  abort immediately. Use `Session::unbound` only for an allowed unbound
  handshake, such as a peer that sent no offer. Set Python `binding_verified`,
  Go `BindingVerified` or TypeScript `bindingVerified` only after success.
  In every implementation this means both offers rode inside the authenticated transcript
  and the recomputed selection matched what ran.
- `suite`: `Some(id)` only for the suite the transport reports
  actually negotiated. If the runtime reports a suite outcome that is
  absent, zero-valued, or outside the registry, pass `None` or that
  unknown id according to the implementation API; either way it is
  measured as level 0/unknown evidence. If the runtime or transport
  class cannot report what ran for this session, mark the session
  unobservable (`Session::unobservable` in Rust or the portable
  unobservable field/marker in Python, Go, and TypeScript). Global
  floors, static pins, and unknown-suite policy still apply, but the
  learned record is neither read nor written. Do not use unobservable
  for a measured unknown or unmapped suite, and do not report `None`
  as a substitute for an unobservable transport.
- `time`: a clock that does not go backwards, including across
  restarts.

Common mistakes, each a real failure mode:

- **Treating offer presence as verification.** Presence is not
  verification. A malformed offer aborts (R4), a mismatched one
  aborts, and an unattacked session still has to pass the binding
  check. In Rust, bound evidence comes only from the token that check
  returned for this handshake. In Python, Go and TypeScript, setting
  the binding-verified field from presence records binding evidence
  the store then trusts, and a later honest peer that never binds
  reports `BindingLost` while that pin is live.
- **Calling `verify` with own offer first on the responder.**
  `verify` takes `(initiator, responder)` on both sides, because the
  initiator's order decides the selection. Passing `(mine, theirs)` on
  both sides makes the two peers compute different `expected` values
  and abort honest handshakes (spec §5). Use the role-aware functions in §1.
- **Reporting unauthenticated sessions as authenticated.** In Rust,
  do not construct `AuthenticatedPeer` unless the transport identity
  check passed; use `observe_unauthenticated` otherwise. In Python,
  Go and TypeScript, the identity-authenticated field must be false
  in that case. The unauthenticated path skips all per-peer state
  (spec §7.2 rule 1).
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
- Go: set `Session.Unobservable` and leave `Suite` nil
  (`impl/picr-go/pin.go`). Go silently drops `Suite` and
  `BindingVerified` when `Unobservable` is set.
- Python: `Session(..., unobservable=True)` (`impl/picr-py/picr/pin.py`).
  It raises `ValueError` if `suite` or `binding_verified` is set.
- TypeScript: `Session.unobservable` (`impl/picr-js/src/pin.ts`). It
  must come with `suite: null` and `bindingVerified: false`, or
  `observe` throws `TypeError`.
- js-libp2p: the default mapper returns the `UNOBSERVABLE` value
  (`impl/picr-libp2p-js/src/mapping.ts`); `guard.ts` turns it into
  `unobservable: true` and `suite: null`. A custom `suiteMapper` can
  return the same value.
- Python libp2p: `impl/picr-libp2p-py/picr_libp2p/guard.py` marks a
  per-session protocol unobservable when no `tls_group` is reported.
- Go libp2p: `impl/picr-libp2p-go/mapping.go` (`groupUnobservable`)
  and `guard.go` (`observeQUIC`).
- Rust libp2p observes sessions through `quic_transport` as unobservable
  by default. `with_observe_unguarded_transports(false)` disables that
  observation. Ordinary libp2p QUIC without the hook is unguarded.

Two port details to keep in mind:

- Go measures a reported `CurveID` of `0` as suite 0 on TCP TLS, QUIC
  and WebTransport. See `TestReportedZeroQUICGroupAfterPinIsRefused`
  in `impl/picr-libp2p-go/mapping_test.go`. Missing TLS state on the
  TCP wrapper is unobservable. The QUIC gater first needs `Conn.As`
  to expose a non-nil `*quic.Conn`. Without it the gater skips observation.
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
- `global_min_pq_level`: a hard floor for everyone, always enforced.
  A nonzero value refuses all classical peers.
- `set_static_pin(peer, level)`: operator configuration, applies from
  first contact, never expires, survives `reset`, and a violation
  always refuses. This is the answer for peers that matter before any
  history exists; first contact is otherwise unprotected (spec §9).
- `max_age` and `capacity`: pins expire lazily after `max_age`
  unrefreshed; a longer value protects longer and also keeps lockout
  risk longer. Identities are cheap, so an attacker can fill the
  store: capacity bounds memory, live pins are never evicted, and a
  full store just stops pinning new peers (`StoreFull`, spec §7.2
  rule 6).
- Persistence: `pins.iter()` yields every `(&peer, &Pin)` record and
  `pins.restore(peer, pin, now)` loads them back. `restore` rejects
  records the store could never produce (level above 5, level 0 with
  no binding, `last_refreshed` in the future, over capacity) and
  otherwise trusts the storage: anyone who can write it can lower
  pins (spec §7.5, §9). Without persistence, protection ends at
  restart.
- Pin key: keying by peer identity alone makes a proof on one
  transport a requirement on all of them, which is the point (an
  attacker cannot escape to a weaker transport) and the risk (a peer
  whose transports differ gets findings, and under `Refuse` that is
  the cross transport lockout of spec §9). Keying by
  `(peer, transport)` is allowed; the key type `K` is your choice.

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
  transport's and binding check's own results. In Python, Go and
  TypeScript the same rule applies to the identity-authenticated and
  binding-verified session fields (§7.6).
- Persist pins through `iter` and `restore` if protection should
  survive a restart (§7.6).

Then run the conformance vectors in `tests/vectors/`
(`tests/vectors/offer.json`, `tests/vectors/nego.json`,
`tests/vectors/pin.json`, `tests/vectors/pin_adversarial.json`,
`tests/vectors/pin_snapshot.json`, `tests/vectors/registry.json`, and
`tests/vectors/standard_registry.json`; the §10 tables are the
normative text). `cargo test -p picr-core` runs them against the Rust
reference, and `go test ./...` in `impl/picr-go` runs the same vector
files against the Go port. Guard implementations also check
`tests/vectors/guard_mapping.json`. Go and Rust also check the experimental BP-T codec against
`tests/vectors/bp_t_noise.json`. Run `tools/difftest.sh` for Rust traces
replayed in Python, Go and TypeScript. A new port needs its own replayer. `docs/testing.md` summarizes
the invariants behind the adversarial, fuzz, mutation, and guard-edge
coverage.

## 6. Per-stack notes

From `docs/research/012-rust-libp2p-integration.md` (rust-libp2p),
`impl/picr-libp2p-py/README.md` (py-libp2p),
`docs/research/014-go-libp2p-integration.md` plus
`impl/picr-libp2p-go/README.md` (go-libp2p), and
`docs/research/015-js-libp2p-integration.md` (js-libp2p).

| Stack | Offer carriage (binding profile) | Suite for `Session` | Where the pin store hooks | Main gap |
|---|---|---|---|---|
| rust-libp2p Noise | New `NoiseExtensions` field in `NoiseHandshakePayload`; payload bytes are inside the transcript and AEAD, bound to the static key and through `identity_sig` to the peer ID (note 012 §2) | Negotiated protocol id: `/noise` is 0x001d, `/noise-mlkem768-hfs/0.1.0` is 0x11ec | Upgrade wrapper around `SelectSecurityUpgrade`; sees `info` and `(PeerId, stream)`, runs before the muxer | Dialer `verify_binding_as` must run between `recv_identity` and `send_identity` inside `noise::Config`, not at `finish()`; remote extensions and a verification result are not surfaced today; ML-KEM-768 in snow is still upstream work (note 012 §2) |
| rust-libp2p TLS | None defined. TLS 1.3 group selection is server-preferred and key-share-weighted, so generic `expected` does not apply; a BP-C profile for TLS needs its own selection check and a capability signal negotiated before any confirm bytes (note 012 §3, note 013 §3, spec §5) | rustls `CommonState::negotiated_key_exchange_group()`; `u16::from(g.name())` is the IANA codepoint, hence the `SuiteId` | Same upgrade wrapper; the group is readable off the output stream | No BP-T or BP-C profile for TLS yet, so sessions stay `Session::unbound`. `require_post_quantum` strict mode is on rust-libp2p main, not in 0.57.1. The TLS transcript already covers `supported_groups`; PICR's value here is the pin store |
| rust-libp2p QUIC | No transport parameter path through quinn's public API; BP-C inside the channel is the option (note 012 §4) | Always none in picr-libp2p-rs today: quinn exposes no stable negotiated group and libp2p-quic hides the inner connection, so the guard must not infer one from configuration or offers | QUIC bypasses the security upgrade. `picr_libp2p::quic_transport` uses `Transport::and_then` after QUIC authentication and before swarm registration; observation is enabled by default on this hook | With the setting off or the hook missing QUIC is unguarded and floors, static pins and learned pins do not apply. With it on, each session is observed exactly once as `Session::unobservable`: nonzero floors/static pins still refuse it, the store emits `SuiteUnknown` plus `TransportUnobserved`, and the learned record is neither read nor written (no `SuiteWeakened`, refresh, or lazy expiry). Refusal is before normal swarm registration/protocol dispatch but cannot stop QUIC wire bytes reaching the local stack. Positive evidence needs a stable quinn/rustls group accessor; `Config::require_post_quantum` on rust-libp2p main is handshake enforcement once released (note 012 §3, §4) |
| py-libp2p | None on main. PR 1310 adds `security_protocols` and `transcript_sig` to `NoiseExtensions` for the Noise family | `negotiated_security_protocol` maps `/noise` to 0x001d and only `/noise-mlkem768-hfs/0.1.0` to 0x11ec; the unsettled 0.2.0/0.3.0 draft ids are unknown. `/tls/1.0.0` is unobservable because stdlib `ssl` cannot expose the negotiated group | Wrap `TransportUpgrader.upgrade_security` (`GuardedUpgrader` in picr-libp2p-py); runs after the security upgrade, before the muxer | TLS counts as authenticated only when the peer certificate carries the libp2p extension (OID 1.3.6.1.4.1.53594.1.1), its SignedKey signature verifies and the peer ID it derives equals `get_remote_peer()`; AutoTLS sessions without it do not. QUIC, WebTransport and WebRTC skip the security upgrader entirely. The guard covers QUIC by wrapping `Swarm.add_conn` and reading the group aioquic selected through its private key exchange methods (prototype grade, aioquic 1.9.3 only; note 016). WebTransport and WebRTC are not covered |
| go-libp2p Noise | None on main. `NoiseExtensions` has no PICR field; remote extensions are already handed to the public `EarlyDataHandler.Received` inside the handshake, at exactly the `VerifyAs` point, so BP-T needs only a proto field or a zero-change proto2 unknown-field carrier (note 014 §3) | `/noise` reports 0x001d. Only `/noise-mlkem768-hfs/0.1.0` maps to 0x11ec; the unsettled 0.2.0/0.3.0 draft ids are unknown. No go-libp2p release implements them; flynn/noise v1.1.0 has no HFS pattern | A `sec.SecureTransport` wrapper sees the authenticated peer and the protocol id and runs before the muxer. The experimental [Go BP-T constructor](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile) uses `EarlyDataHandler.Received` to verify the offer and preserves early muxer negotiation. The default constructor has no binding | No hybrid Noise exists to protect: the noiseHFS request was closed pending a spec. The opt-in binding checks the Noise offer only. It cannot authenticate a TLS proposal discarded before Noise ran |
| go-libp2p TLS | None. TLS 1.3 group selection follows an internal preference order, so the initiator-ordered `expected` cannot be reused; a BP-C profile needs its own selection check and a capability signal negotiated before any confirm bytes (note 014 §2, spec §5) | `crypto/tls` `ConnectionState().CurveID` is the IANA codepoint, hence the `SuiteId`. Read it by asserting the secure conn to `interface{ ConnectionState() tls.ConnectionState }`, which `libp2ptls.conn` satisfies by embedding `*tls.Conn` | Same `SecureTransport` wrapper as Noise, installed with `libp2p.Security`; runs after `SecureInbound`/`SecureOutbound`, before the muxer setup | No BP-T or BP-C profile for TLS, so `binding_verified` stays false. The wrapper sees only the negotiated outcome, not which proposals were sent or `na`'d. `GODEBUG=tlsmlkem=0` or `tlssecpmlkem=0` disables the default hybrids and changes what a session reports (note 014 §2) |
| go-libp2p QUIC | No public API for custom QUIC transport parameters; BP-C inside the channel is the option, or report the suite and skip binding evidence (note 014 §4) | Readable with zero upstream change: quic-go `ConnectionState().TLS.CurveID` is the IANA codepoint, reached through `conn.As` to `**quic.Conn` on QUIC and WebTransport conns. The `SecureTransport` wrapper never sees the QUIC family | `ConnectionGater.InterceptUpgraded` gets the full `network.Conn`; `As` reaches the `*quic.Conn` and its `CurveID`. The gater slot is single-tenant, so the pin gater must compose with the application's own `ConnectionGater` (note 014 §4, §5) | QUIC, WebTransport and WebRTC bypass the security upgrader entirely; `ConnState().Security` is empty for QUIC conns, so the wrapper covers only TCP-style transports. picr-libp2p-go adds `NewGater`, which observes QUIC and WebTransport at `InterceptUpgraded` and composes with one application gater. Bytes can reach the listener's quic-go connection before the gater refuses, but no protocol handler sees them (note 014 §1, §4, OQ-G3). WebRTC is not covered |
| js-libp2p Noise | Remote extensions are authenticated inside the handshake and exposed as `SecuredConnection.remoteExtensions` (Noise `extensions` field 4), but the stock upgrader destructures only `connection`, `remotePeer`, `protocol` and `streamMuxer`, so extensions are invisible after the upgrade. The `NoiseExtensions` interface names only `webtransportCerthashes`, so a PICR field needs a widening or an opaque carrier, and the proto decoder drops unknown fields (note 015 §3) | The negotiated protocol id survives on `Connection.encryption`: `/noise` is 0x001d and only `/noise-mlkem768-hfs/0.1.0` is 0x11ec. The 0.2.0/0.3.0 implementation draft ids are unknown until the draft and id settle. No hybrid implementation is merged; draft PRs 3761 and 3762 use the pattern `Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256` (note 015 §1, §3) | A `ConnectionEncrypter` wrapper installed in the `connectionEncrypters` array wraps `noise()` in place, runs before muxer negotiation, and sees the authenticated remote peer plus `remoteExtensions`. The security gater hooks `denyInboundEncryptedConnection` and `denyOutboundEncryptedConnection` also run after the handshake and before the muxer but receive only the `MultiaddrConnection` (note 015 §5) | No clean BP-T timing: the simple wrapper sees remote extensions only after `secureOutbound` returns, by which point message 3 is already written to the stream; the transactional-send shim is an unverified hack. No PQ Noise on main. The wrapper never covers the browser transports (note 015 §3, §5) |
| js-libp2p TLS (Node) | None. `@libp2p/tls` builds `node:tls` socket options with TLS 1.3 pinned and no `ecdhCurve` configuration, so group selection is entirely the Node runtime default (note 015 §2) | Node v26 reports the negotiated group on the client side only via `getEphemeralKeyInfo()`, with non-uniform string names (`prime256v1` for secp256r1) and no numeric codepoint. The `TLSSocket` sits in a private `socket` field on `EncryptedMultiaddrConnection`, an unstable detail. Node v27 alpha adds `getNegotiatedGroup()` returning IANA-style names on both sides. An untested fallback tees the plaintext stream and parses the ServerHello `key_share` (note 015 §2) | Same `ConnectionEncrypter` wrapper position as Noise, wrapping `tls()`; before muxer negotiation it can read `Connection.encryption` and, via the private socket field or the v27 accessor once available, the group. A pass-through `ConnectionProtector` tee sees the plaintext TLS handshake earlier and is the untested wire-parse point (note 015 §2, §5) | Inbound TLS sessions have no group report on v26 and are unobservable; `getNegotiatedGroup()` exists only in v27 alpha. A reported finite-field, non-ephemeral, or otherwise unmappable group is measured level-0/unknown evidence, not unobservable. Group selection is server-driven with key-share and HelloRetryRequest behaviour, so the initiator-ordered `expected` cannot be reused and PICR's value is the pin store, not a strip defence for the extension itself (note 015 §2) |
| js-libp2p browser transports (WebTransport and WebRTC) | None as a negotiation. WebTransport and WebRTC Direct run Noise only as an authentication exchange over a single handshake stream, then the connection upgrades with `skipEncryption: true` and reports `cryptoProtocol` as the literal string `native`; the relay-signalled WebRTC authentication path is unconfirmed. `Connection.encryption` cannot distinguish the transports or report the real key exchange (note 015 §1, §4). That authentication Noise exchange is not the suite protecting application data | WebTransport exposes no cipher or key exchange API at all in the w3c/webtransport spec. WebRTC has only `RTCTransportStats.tlsGroup` from the IANA TLS Supported Groups registry, merged into webrtc-stats on 2026-12-10, optional (not marked `required`), absent in a live Firefox 161 probe, and never read by js-libp2p (note 015 §4) | The `ConnectionEncrypter` wrapper cannot see these transports because they bypass the encrypter interface. `connection:open` events carry the final `Connection` but only after muxer creation; the encrypted gater hooks receive a `MultiaddrConnection` whose WebRTC conn privately holds the `RTCPeerConnection`, an unstable implementation detail with no useful stat today (note 015 §4, §5) | They remain unguarded in picr-libp2p-js: no observe-as-unknown code ships because the hook/transport classification and per-path peer authentication are unproven and browser WebTransport cannot be driven in this CI. Global floors, static pins and learned pins do not apply to these sessions; relay-signalled WebRTC stays excluded. Even after evidence APIs exist, `binding_verified` cannot be set from them (note 015 §4, §6) |

The implemented guard rows are pinned together by
`tests/vectors/guard_mapping.json`. Every guard test suite reads that
file: fixed rows, negotiated-group rows and explicit unknown rows must
match production behavior, production protocol rows must be present in
the file, and unlisted protocols or TLS group names must map to unknown.
The file records whether a row is observed per-session evidence or an
assertion from a protocol id/specification row. Noise HFS 0.2.0 and
0.3.0 are explicit unknown rows until the draft ids settle; this changes
only suite credit, not whether those transports authenticate identity.
