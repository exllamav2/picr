# Learned-pin enforcement default

Date: 2026-12-14  
Status: decided v0.2 behaviour; implemented in the four core ports;
amended 2026-12-24 for bound sessions

## Decision

For a peer with a **live learned pin**, a session below that pin
is **default-block**, not merely detect-and-report. In policy terms,
`on_weakened` defaults to `Refuse` in the Rust, Go, Python, and
TypeScript cores.

This decision is intentionally narrow:

- it applies only to `SuiteWeakened`: positive prior evidence exists for
  the same authenticated peer, the pin is live, and the current session
  is observable and lower;
- it does not apply to first contact, because there is no pin yet;
- since 2026-12-24 it applies to a bound, verified session too. A binding
  covers only the suites its offers list, not the earlier choice between
  transports or security protocols: BP-T lists only Noise suites, so a
  verified BP-T exchange cannot show that classical Noise was chosen
  honestly over a hybrid TLS that the peer ran before;
- `on_unknown_suite` and `on_binding_lost` still default to `Log`;
- post-expiry findings remain best-effort audit and are always log-only;
- violations of static pins or the global floor always refuse.

## Why the default is blocking

1. **Detection-only does not stop the attack it detects.** A network
   attacker who strips a later connection achieves the downgrade even
   when `SuiteWeakened` is emitted. If the audit event is dropped,
   unread, or only written to a local log nobody monitors, the practical
   protection is close to zero.
2. **The evidence is specific.** `SuiteWeakened` requires a live positive
   pin and an observable session below it. This includes a
   missing or unknown result on a measurable path. An unobservable
   transport class skips the learned comparison. That is
   exactly the regression the cross-session half of PICR exists to catch.
3. **Silent fallback is the wrong secure default.** Once a peer has
   demonstrated a stronger key-exchange posture, the safe default is the
   HSTS-like one: do not silently continue on a weaker session. HPKP's
   lockout lesson is real, but the answer here is a narrow learned floor,
   expiry, reset, and an explicit measurement opt-out—not a default that
   lets every stripped connection succeed.
4. **The availability trade-off is explicit.** An active attacker who can
   strip every strong option can usually drop the connection as well.
   Refusal converts a silent confidentiality failure into a visible
   availability failure. That is the correct default for a security
   control, but it is not cost-free: an honest software rollback,
   configuration rollback, or heterogeneous transport rollout also looks
   like weakening. A binding would not change that: it does not exempt a
   session from the learned level.
5. **The escape must be easy and deliberate.** Measurement and migration
   deployments can opt out back to log-only behavior. Operators can also
   reset a peer after a verified honest rollback. Those escapes are
   necessary because pin state, transport coverage, or suite evidence can
   be wrong; they do not justify making the insecure posture the default.
6. **This does not solve first contact.** A peer that is weak from the
   first observed session is indistinguishable from a legitimate
   classical-only peer. Static pins, nonzero global floors, or a future
   authenticated offer/minimum-level mechanism are the pre-history tools.

## Exact implementation behavior

In all four cores, the default is now:

- `global_min_pq_level`: 0
- `on_weakened`: `Refuse`
- `on_binding_lost`: `Log`
- `on_unknown_suite`: `Log`
- `max_age`: 180 days
- `capacity`: 100,000 records

The guard behavior remains transport-specific:

| Implementation | Exact behavior for pinned weakening | Measurement opt-out |
|---|---|---|
| Rust core / rust-libp2p | `PinPolicy::default().on_weakened` is `Action::Refuse`; the core verdict is `Verdict::Refuse`. Covered TCP-style Noise/TLS wrappers refuse after transport authentication and before muxer or application use. The QUIC hook observes sessions as unobservable by default. It can enforce global/static/unknown policy, but it cannot create or refresh positive learned-pin evidence. | `PinPolicy { on_weakened: Action::Log, ..PinPolicy::default() }` |
| Go core / go-libp2p | `DefaultPinPolicy().OnWeakened` is `ActionRefuse`; the core verdict is `VerdictRefuse`. Covered TCP-style Noise/TLS returns a `RefusedError` and closes the secured connection before muxer use. The gater refuses covered QUIC v1/WebTransport sessions before normal swarm registration or stream dispatch. QUIC-family packets already on the wire cannot be undone. | `policy := picr.DefaultPinPolicy(); policy.OnWeakened = picr.ActionLog` |
| TypeScript core / js-libp2p | `defaultPinPolicy().onWeakened` is `Action.Refuse`; the core verdict is `Refuse`. The connection-encrypter wrapper aborts the secured stream and throws `PicrRefusedError` before application use. Node 26 server-side TLS cannot report the negotiated group (`getEphemeralKeyInfo()` returns `null` on every server socket), so those sessions are unobservable and neither read nor write learned pins; unknown-suite handling remains `Log` by default. | `{ ...defaultPinPolicy(), onWeakened: Action.Log }` |
| Python core / py-libp2p | `PinPolicy().on_weakened` is `Action.Refuse`; the core verdict is `Verdict.Refuse`. `GuardedUpgrader` closes the connection and raises `RefusedError` before normal application use. The `ssl` module can report the negotiated group from Python 3.15 on. In older versions TLS sessions are unobservable rather than positive evidence; the prototype QUIC path can report positive evidence when its private aioquic capture works. | `PinPolicy(on_weakened=Action.Log)` |

In every implementation, refusal does not refresh or mutate the learned
pin. A later strong evidence session can refresh it normally. `reset` is
the operator escape after a verified honest rollback or bad restored
state.

## Operational requirements

Default blocking makes the following host obligations more important, not
less:

1. persist pins if protection must survive restart and protect that
   storage as security-sensitive state;
2. use a monotone clock across restarts;
3. provide an operator reset path for verified honest rollback;
4. drain or persist audit events so refusals are explainable;
5. inventory transports honestly: unguarded paths bypass the learned
   floor entirely;
6. do not enable `on_unknown_suite = Refuse` merely because
   `on_weakened` is strict. Unknown often means the runtime cannot report
   what ran, not that a weak suite was measured;
7. use the log-only opt-out during measurement-first migrations where
   availability matters more than blocking a regression.

## Test coverage

Each core has a regression test proving both sides of the decision:
the default refuses a pinned weakening and the explicit `Log` opt-out
accepts while emitting `SuiteWeakened` with action `Log`. Existing shared
pin vectors continue to pin the exact action semantics for explicitly
configured `Log` and `Refuse` policies. Guard-protocol mapping vectors
are orthogonal to this policy change because they map negotiated protocol
evidence to suites; they are still part of the validation matrix.

### Learned pin over QUIC, then TCP fallback (Go guard)

`TestQUICPinThenTCP` in `impl/picr-libp2p-go/quic_fallback_test.go`
(cross-transport fallback) learns a hybrid pin over real QUIC
(`X25519MLKEM768`, 0x11ec, pin level 3), closes that session, and dials
the same peer identity over TCP. Each subtest learns its own pin, and the
TCP listener uses a fresh guard so that only the dialer's decision is
under test. The first two dialers use the default policy. The third opts into logging.

| Subtest | Transport | Expected | Observed |
|---|---|---|---|
| `NoiseOnlyRefused` | TCP + `/noise` (classical X25519, 0x001d), default policy (`ActionRefuse`) | refused: dial error unwraps to `ErrRefused`; `SuiteWeakened{Pinned: 3, Actual: 0}` with `Refuse` | refused as expected: `picr pin store refused session ... negotiated as /noise: picr.SuiteWeakened {Pinned:3 Actual:0} (Refuse)`; TCP wrapper recorded 0x001d; pin still level 3 |
| `TLSHybridAccepted` | TCP + `/tls/1.0.0` negotiating X25519MLKEM768 (0x11ec) | accepted; no `SuiteWeakened` finding; pin still level 3 | accepted as expected; wrapper observed 0x11ec; no `SuiteWeakened` event; pin still level 3 |
| `ReportOnlyAcceptsAndLogs` | TCP + `/noise`, dialer policy `OnWeakened = ActionLog` | accepted; `SuiteWeakened{Pinned: 3, Actual: 0}` logged with `Log`; pin still level 3 | accepted as expected; `SuiteWeakened{Pinned:3 Actual:0}` with `Log` logged; pin still level 3 |

Observation: the TLS session here repeats the same suite without a
binding change or finding, so it raises no event. Another suite at the
same level could produce `SuiteChanged`. The suite that ran is
therefore read from a recording suite mapper in the test, not from the
audit log.

## Remaining risk

This is a behavior-breaking security default, not a claim that every
deployment should never use `Log`. The main residual risk is honest
rollback or heterogeneous transport rollout appearing as weakening.
Offer binding in stock transports would not change that (draft v0.2
§7.2 rule 3). That risk is
accepted deliberately for the v0.2 prototype because the alternative is a
default that detects yet permits the attack. Revisit the decision only
with operational data from real deployments, not as a speculative
extension to unknown-suite or binding-loss refusal.
