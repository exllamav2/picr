# Binding Soundness: what downgrade protection actually requires

Date: 2026-12-09. Author analysis, first principles.
Status: working document, informs spec v0.1.

This document answers the uncomfortable question raised in draft-v0 §9:
is offer-inside-handshake binding generalisable, or does every transport
need bespoke surgery, in which case PICR is a checklist, not a spec?

---

## 1. The authentication-moment taxonomy

Strip the problem to structure. A handshake has three phases:

```
P_A  messages before any key material exists
P_B  messages after key agreement but before authentication confirms them
P_C  messages after mutual authentication is established
```

Downgrade protection is a question of **where the negotiation lands**
relative to these phases, and what covers it:

- **Transcript-covering transports** (TLS 1.3, Noise): every P_A/P_B
  message is hashed into a transcript; keys derive from it; the
  authentication check compares transcripts. Any modification in P_A/P_B
  desynchronises transcripts, keys diverge, authentication fails.
  Negotiation placed here is protected *for free*, with one caveat below.
- **Pre-handshake negotiation** (libp2p multistream-select, SSH
  algorithm lists): happens in P_A but is NOT transcript-covered.
  Strippable. This is where the real-world holes live.
- **Post-handshake confirmation**: offers exchanged in P_C, inside the
  authenticated channel. Safe from stripping, but the horse has bolted:
  the suite was already chosen in P_A.

## 2. The fundamental limit: stripping is indistinguishable from honest weakness

This is the result that shapes everything else in the spec.

Suppose both peers support {PQ-hybrid, classical}. Attacker strips the
offer to {classical}. Peers negotiate classical. Compare with the honest
case: one peer genuinely supports only classical. **The transcripts are
identical.** No cryptographic mechanism can distinguish them, because
there is nothing to distinguish: the attack produces exactly the
protocol trace an honest weak peer would produce.

Consequences:

- C1. Perfect downgrade prevention is impossible whenever floors permit
  weak suites. During migration, floors MUST permit classical (else
  upgraded peers cannot talk to un-upgraded peers, which is most of the
  world). Therefore, during migration, an attacker can always force the
  weakest floor-permitted suite on first contact.
- C2. The only escapes are *out of band*: capability caching (this peer
  proved PQ support before, so its floor is elevated), signed capability
  bulletins, transparency/auditing of negotiated suites. None are
  handshake mechanisms.
- C3. Therefore PICR's real defensive contribution is not the wire
  record, it is the **migration state machine**: per-peer floor
  elevation over time. The state machine is the protocol. The record
  format is plumbing.

This reframes the spec. It also answers OQ-2 partially: regression of a
known-PQ peer to classical MUST be treated as an attack or explicit
policy event, never silent, because silent regression is exactly what
the attacker simulates.

## 3. What each binding class can actually achieve

| Class | Mechanism | Can prevent stripping? | Notes |
|---|---|---|---|
| Transcript-covered offer | negotiation inside handshake transcript (TLS-style) | YES, fully | requires transport with extensible authenticated handshake payload |
| Post-hoc confirmation (P1/P2) | selection restated + verified inside P_C before first app data | PARTIAL: detects, aborts | confidentiality preserved iff abort happens before any application data; no protection for the handshake metadata already leaked |
| Pre-positioned (P3) | signed capability bulletins, key directories | INTEGRITY yes, AVAILABILITY no | attacker cannot forge capabilities, but can WITHHOLD them; fail-closed costs availability in DTN |
| Nothing (raw fire-and-forget UDP, anonymous first contact) | none | NO | impossible without prior shared state |

The post-hoc case deserves precision. The danger window: P_B → first
application data. If confirmation happens in P_C before any application
data flows, confidentiality is never actually weakened: aborting destroys
the session before bytes leak. What is NOT protected: any traffic-analysis
value of the handshake itself, and (critically) the fact that an attacker
can force endless abort-loops as a denial of service. Downgrade protection
and availability protection are different properties; conflating them is
a design error we should avoid.

## 4. The answer to the uncomfortable question

Offer-inside-handshake (P2) does NOT generalise as a wire format: TLS
extensions, Noise payload fields, and QUIC transport parameters are all
transport-specific carriers. Any spec that mandates one encoding for all
transports is fiction.

But two things DO generalise exactly:

1. **The verification invariant.** Independent of transport: *before the
   first application byte, each peer must be able to compute, from
   authenticated material, what suite negotiation would have produced
   absent an attacker, and abort on mismatch.* This is a property, not a
   message format.
2. **The migration state machine.** Per-peer capability cache, floor
   elevation, regression policy, hysteresis. Identical logic regardless
   of transport.

So PICR is honestly a **framework spec** in the Noise sense: a record
format, a mandatory verification invariant, per-transport binding
profiles (how to carry the record in TLS-extension, Noise-payload,
QUIC-TP, pre-positioned-bulletin), and a state machine. That is not a
checklist. Noise is a framework and it is a spec. The test of whether
this framing works: can we write one binding profile for a real
transport (libp2p noiseHFS is the obvious first target) without transport
surgery beyond inserting the record?

## 5. Implications for spec v0.1

- Elevate the state machine from "a component" to "the core". The
  negotiation record exists to feed it.
- Replace "downgrade prevention" language with precise claims:
  prevention where floors allow it, detection-with-abort where they do
  not, nothing where there is no shared state. Honesty here is what
  separates this from marketing crypto-agility decks.
- Add an availability/denial-of-service section to the threat model:
  strict modes trade availability for confidentiality; the spec must say
  so instead of implying strictness is free.
- The conformance vectors must include the indistinguishability case:
  a vector where the attacker strips to floor and the correct verdict is
  "accept with audit log entry", not "reject".

## 6. Open items this analysis leaves behind

- OQ-A: hysteresis parameters. How many confirmations before floor
  elevation? One proof? N consistent observations? Time-based decay?
  Needs a decision, and the wrong answer either flaps or lags attacks.
- OQ-B: does post-hoc confirmation need to cover the *floor* itself, or
  is floor local policy (therefore never attacker-controlled)? Current
  leaning: floor is local, only the OFFER needs integrity. Verify.
- OQ-C: capability bulletins in interactive settings: worth supporting
  as an optimisation (skip discovery phase) or out of scope?

Status after spec v0.1 revision: OQ-B is resolved as leaned. Only the
offer needs integrity; learned per-peer floors are local state checked
after the shared predicate (spec §5). OQ-A moved to 008 §6.1, where
hysteresis turned out to be a fleet-heterogeneity question rather than
an attacker defence. The indistinguishability vector asked for in §5 is
V20.
