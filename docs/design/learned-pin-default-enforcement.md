# Learned-pin enforcement default

Date: 2026-12-14  
Status: proposal only; no code or default is changed by this note

## Question

Should the default pin policy change `on_weakened` from `Log` to `Refuse`,
so a peer with a live learned pin cannot complete a lower-PQ unbound
session by default?

The short answer proposed here is: **not yet as a universal library
default**. Deployments that value confidentiality over interoperability
should explicitly choose refusal now. A future default flip is reasonable
only after offer binding exists in real transports and the operational
reset story is mature. If the project nevertheless decides to flip earlier,
flip only `on_weakened`; do not also flip unknown-suite or binding-loss
handling.

## Current behavior

The reference default in all four core ports is detection rather than
prevention: `on_weakened`, `on_binding_lost`, and `on_unknown_suite` are
`Log`; the global floor is zero; pins live for 180 days; capacity is
100,000 records. Static pins and a nonzero global floor always refuse, but
those are explicit operator configuration. See
[spec section 7.1](../../spec/draft-v0.2.md#71-policy) and the
[implementation threat model](../threat-model.md).

A learned `SuiteWeakened` finding is stronger evidence than an unknown
suite: the store previously saw the same authenticated peer run a higher
PQ level, and the current observable session is lower and unbound. With
the default policy that session still completes. The event is only useful
if the host drains, persists, or otherwise processes the audit trail. In
some adapters the queue is bounded and can drop events; in the Python
adapter the installed path only logs at INFO.

Refusal, when configured, happens after transport authentication but
before normal muxer or application use on the TCP-style wrappers.
QUIC-family hooks run before normal swarm registration or stream dispatch,
but cannot undo QUIC packets or stream bytes that already reached the
transport. Even strict mode is therefore an application-data enforcement
boundary, not a guarantee that no wire input existed.

## Why refusal by default is attractive

1. **Detection-only does not stop the attack.** A network attacker who
   strips a later connection achieves the downgrade even though a finding
   is emitted. If the audit event is dropped, unread, or only written to a
   local log nobody monitors, the practical protection is close to zero.
2. **The evidence is specific.** `SuiteWeakened` is not a measurement
   failure. It requires positive prior evidence from the same
   authenticated peer and a weaker observable session. That is exactly the
   regression PICR's cross-session half exists to catch.
3. **It matches the HSTS intuition.** Once a peer has demonstrated a
   stronger key-exchange posture, silent fallback should not be automatic.
   HSTS would be much less useful if it only logged HTTP fallback.
4. **Attack-induced denial of service is not a new capability.** An active
   network attacker who can strip every strong option can usually also
   drop the connection. Under attack, refusal mostly converts a silent
   confidentiality failure into an availability failure. For high-value
   traffic that is often the right choice.
5. **First-contact prevention is a separate mechanism.** Static pins and
   nonzero global floors are the current pre-history tools. The offer's
   minimum level is designed for that role once a real binding profile
   carries offers. Learned refusal is only about regression after
   evidence.

## Why the universal default is costly today

1. **Honest rollback is real.** A peer can lose hybrid support because of
   a software downgrade, configuration rollback, platform difference, or a
   buggy experimental implementation. Refusal then lasts until the pin
   expires or the observing host resets it. If a widely used server rolls
   back, every client with a pin needs its own reset; there is no central
   escape.
2. **Current guards cannot distinguish honest weak choice from stripping.**
   None of the stock libp2p stacks carries PICR offers yet, so every
   current session is unbound. A deliberate, mutually agreed weak session
   and an attacker-stripped weak session produce the same learned-floor
   finding. Offer binding is the mechanism intended to separate those
   cases.
3. **Peer-identity keying is intentionally broad.** A hybrid proof on one
   transport constrains every transport for that peer. That prevents
   transport escape, but it also means heterogeneous peers can lose
   connectivity. Per-transport learned pins would reduce the availability
   cost by weakening the security property, so they are not a free fix.
4. **Strictness amplifies state errors.** A forged restored pin, bad
   storage, far-future timestamp, or wrong custom suite mapper is an
   integrity problem under `Log`; under `Refuse` it is also an outage.
   The same is true when a host accidentally reports configured rather
   than negotiated suites.
5. **Coverage is incomplete.** Browser WebRTC/WebTransport paths, some
   QUIC paths, and Python TLS evidence remain outside or weaker than the
   guard model. A strict learned-floor default can create a false sense of
   comprehensive protection while unguarded paths still bypass it.
6. **First contact remains open either way.** Flipping the default does
   not solve the largest hole. Strict mode must not be mistaken for a
   complete downgrade defense.
7. **Refusal does not refresh the pin.** An attacker who can keep every
   strict connection failing until `max_age` expires can still finish the
   downgrade afterward, though the attacker has already denied service for
   that whole period. Strict mode changes the timing and visibility of the
   failure; it does not solve pin decay.

## Scope of any future flip

Only `on_weakened` is a plausible near-term default-change candidate.

- `on_unknown_suite = Refuse` should not become the universal default.
  Unknown often means the runtime or transport cannot report what ran, not
  that a weak suite was measured. Node's server-side TLS limitation and
  Rust's unobservable QUIC path are current examples.
- `on_binding_lost` should be evaluated separately after bindings actually
  exist. Current guards cannot observe a verified binding at all, and
  binding rollout itself may be incremental.
- Static pins and nonzero global floors already refuse from first contact
  and do not need a default change.
- Post-expiry findings should remain log-only. They are stale evidence,
  not a live pin.

## Proposal

Adopt a staged policy rather than flipping the current core default.

### Stage 1: explicit strict deployments now

Keep `Log` as the core default in v0.2. At the same time, document and use
an explicit strict posture for deployments that prefer confidentiality:

- set `on_weakened` to `Refuse` deliberately;
- keep `on_unknown_suite` at `Log` unless the deployment knows every
  enabled transport can report suites;
- persist pins, protect the pin file, use a monotone clock, and monitor
  audit events;
- use static pins or a nonzero global floor for peers that must be
  protected before any learned history;
- do not enable unguarded transports while assuming the learned floor
  covers them.

This is already the posture shown by several guard examples. The important
point is that it remains an operator choice in the current experimental
ecosystem.

### Stage 2: gather operational evidence

Before changing a default, run strict policy in real or realistic test
deployments and measure:

- how often `SuiteWeakened` is caused by honest rollback rather than an
  attack;
- how often cross-transport peers are locked out;
- how often operators reset pins, since frequent resets can become the
  real security policy;
- whether audit pipelines actually preserve and surface events;
- whether any suite mapper or transport evidence bug creates outages.

A default flip without this evidence would mostly be a guess.

### Stage 3: reconsider after binding and coverage mature

Reconsider making learned-level refusal the default only when:

1. at least one real libp2p binding profile carries and verifies PICR
   offers, so honest weak choices can be represented instead of every
   fallback looking unbound;
2. the enabled transport matrix is understood: every transport expected to
   be protected is observable, and unguarded transports are disabled or
   explicitly accepted as outside the protection claim;
3. pin persistence, monotone time, reset, and exception handling are
   documented operational features rather than manual implementation
   details left to each host; and
4. Stage 2 measurements show that honest weakening is rare enough that
   fail-closed behavior is an acceptable ecosystem default.

If those conditions are met, change only `on_weakened` in a new semantic
version and announce it as behavior-breaking. Keep the `Log` escape easy
to configure for measurement deployments.

## Decision

For the current prototype state, the recommendation is **keep the library
default at `Log`, but treat strict learned-pin enforcement as a supported
and preferred high-assurance configuration**. Do not claim protection from
the default. Do not flip unknown-suite or binding-loss handling. Revisit a
narrow `on_weakened` default flip after real offer binding exists and
operational data shows the lockout cost is acceptable.

