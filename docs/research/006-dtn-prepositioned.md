# 006: DTN, BPSec, and pre-positioned negotiation

Date: 2026-12-09. Sources: RFC 9171, RFC 9172, RFC 9173,
draft-burleigh-dtnwg-dtka-02, Tanchev STINT 2026 + Self-Auth-DTN repo,
Signal PQXDH spec. Written in-thread after the delegate run hit its
model usage limit; same brief.

---

## 1. The DTN constraint, precisely

Interactive negotiation requires round trips. DTN has none: contacts are
scheduled, one-way, or weeks apart. RFC 9173 §6.1 states it plainly:
key establishment protocols relying on round-trip exchange "might not
converge on a shared secret in a timely manner (or at all)", so the
default security contexts are symmetric-only and key management is
declared out of scope entirely. BPSec (RFC 9172) protects individual
bundles with whatever keys exist; it never establishes them.

Consequence for PICR: in DTN there is no handshake to downgrade. There
is no negotiation transcript because there is no negotiation. The wire
IS the choice: the sender picks a security context, the receiver either
has the keys/context or drops the bundle. Any "negotiation" in this
world is necessarily pre-positioned state, which is what binding pattern
P3 was invented for.

## 2. BPSec's agility: identifiers without semantics

BPSec abstracts cipher suites through security context identifiers:
a CBOR unsigned integer from a registry (§3.9/§11.3), with per-block
context parameters carrying algorithm-specific data. RFC 9173 allocates
exactly two: `1 = BIB-HMAC-SHA2`, `2 = BCB-AES-GCM`.

This is agility in name only. The registry gives you a namespace to add
PQ contexts, but says nothing about:

- how a receiver learns which contexts a peer supports,
- what happens when contexts must change (migration),
- how a sender chooses among several mutually supported contexts,
- rollback protection when contexts are retired.

That missing semantics layer is exactly the shape of PICR's migration
state machine. BPSec is evidence that "registry plus identifiers" is
the industry default answer to agility, and that it is insufficient.

## 3. DTKA: key administration as proactive broadcast

draft-burleigh-dtnwg-dtka fills the key-management hole by inverting the
PKI model: instead of just-in-time interactive validation, a trusted
collective of key authorities proactively multicasts signed, self-contained
bulletins to all nodes, "valid however late they arrive" (Tanchev's
summary). Mechanically:

- KAs run consensus over bulletin contents; each successful round
  increments a Bulletin Serial Number (BSN).
- A Trust Model Number (TMN) binds the bulletin to the trust parameters
  (e.g. t-of-n for registration, 2-of-n for revocation) in force.
- Bulletins carry current AND future node-key associations: rotation is
  scheduled, not reactive.

The design principle is worth stealing verbatim for PICR: **exploit
planned communication windows instead of demanding interactivity.**

## 4. Tanchev Self-Auth-DTN: the sharpest prior art

github.com/MartinTanchev/Self-Auth-DTN (v0.9.0, `no_std`, real PQ behind the optional `pq` feature using ML-DSA-65
and ML-KEM-1024; default build uses a mock,
Tamarin models, tested against uD3TN) does something more radical:
**identity without bulletins at all.**

- Node ID = hash of the inception record of a signed key event log
  (KERI-style). The key material travels with the bundle, so any receiver
  can verify offline, with no lookup and no handshake, that the bundle
  was signed by the identifier's holder. Impostors are refused on the
  spot, before any bulletin arrives.
- "Binding now, authorization later": whether the identifier *belongs*
  to a trusted collective still requires DTKA bulletins, but bundles
  accumulate under the proven identifier and are authorized retroactively
  when the bulletin lands, instead of being discarded. On a multi-week
  round trip, discarding costs a round trip, not a bundle.
- Pre-committed rotation with split keys: establishment keys (hash
  pre-committed, revealed once, destroyed) control the identifier;
  operational keys sign bundles. Rotation never changes identity.
  Duplicity in the key log is itself verifiable evidence justifying
  revocation.

The motivation is the verification window: new asset enrolled after the
last bulletin, key rotation, federation peering. PQ makes every window
wider because bulletins get heavier: one node entry is 88 B classical
(Ed25519 + X25519) vs 4184 B post-quantum (ML-DSA-87 + ML-KEM-1024),
a 48x increase, and heavier bulletins move more slowly through the same
contact graph. The migration itself degrades the very channel the
migration depends on. That observation generalizes beyond DTN and belongs
in PICR's motivation section.

## 5. The analogue in interactive-async settings: Signal prekey bundles

DTN is not the only non-interactive setting. Signal's PQXDH is the same
shape with a friendlier network: the server is a semi-trusted directory
of prekey bundles, Alice fetches Bob's bundle and computes everything
one-way. There is no negotiation either: the bundle contents determine
the suite, and version selection happens at app level, out of band.

The Bhargavan et al. verification of PQXDH (USENIX Sec 2024) is directly
relevant prior art for the pitfalls: key-encoding confusion between DH
and KEM keys, and KEM re-encapsulation attacks that compromise future
prekeys when one is exposed. Any PICR pre-positioned format that mixes
classical and PQ key material inherits both classes of bug. These are
already in our conformance vector list (V6) but now with a citation.

## 6. Can you negotiate at all without interaction?

Yes, but only in one direction, and the answer structures pattern P3:

```
P3 record (capability bulletin):
  issuer_identity     // self-authenticating or bulletin-authenticated
  serial              // monotonic, for freshness/rollback resistance
  suites_offered      // ordered preference list
  floor               // minimum acceptable suite
  keys                // per-suite key material or commitments
  valid_from/valid_to // window semantics replacing interactive liveness
  signature           // over all of the above
```

Properties this buys:

- **Integrity**: attacker cannot forge capabilities (signature).
- **Rollback resistance**: monotonic serial, receivers keep highest-seen
  and reject lower. This is the DTN analogue of floor elevation.
- **Dual-carry migration**: during migration, bulletins carry classical
  AND PQ entries; receivers pick the best mutually supported without any
  round trip.

Properties it cannot buy:

- **Availability/freshness under withholding**: attacker cannot forge but
  CAN delay or drop bulletins, forcing use of older, weaker state. This
  is the DTN-native downgrade attack, and it is not solvable
  cryptographically. Mitigations: serial-number gap detection in audit
  logs, multi-path bulletin flooding, and treating stale capability state
  as degraded in the migration state machine.

## 7. Implications for PICR

1. **P3 is viable and now has a concrete shape** (§6 record). It should
   reuse DTKA's serial/TMN concepts and Self-Auth-DTN's "binding now,
   authorization later" rather than inventing parallel mechanisms. PICR
   should cite both and position itself as generalizing their capability
   semantics beyond DTN.
2. **The withholding attack must be in the threat model.** Interactive
   protocols fear stripping; pre-positioned protocols fear withholding.
   They are the same control-flow attack wearing different clothes:
   the attacker selects WHICH version of the truth you act on. This
   strengthens the 007-binding-soundness thesis that the state machine,
   not the wire format, is the defense.
3. **Migration cost is recursive**: PQ migration makes the migration
   channel itself heavier/slower (48x bulletin entries). Any PICR
   migration plan for constrained or scheduled-link deployments must
   budget for its own distribution cost, not just handshake cost.
4. **Prekey-bundle semantics transfer.** For interactive-async settings
   (messaging, mesh), the bulletin IS a prekey bundle with capability
   metadata. One record format can serve both if designed carefully.
5. **Conformance vectors gained**: stale-serial replay (withholding
   simulation), dual-carry migration selection, KEM re-encapsulation
   (already V6, now cited), key-encoding confusion across DH/KEM material.
6. **Priority check**: Self-Auth-DTN exists, is PQ-native, has Tamarin
   models, and is a one-person research prototype at v0.9. It validates
   the niche but does not occupy the general-negotiation space: it is
   DTN-specific key administration, not a negotiation/migration layer.
   PICR does not collide with it; PICR should adopt its ideas with
   citation, and its author is exactly the kind of collaborator the
   project wants.

## 8. Open questions added

- OQ-DTN1: should the P3 bulletin format embed migration state machine
  hints (e.g. issuer's current floor, window schedule) or stay a pure
  capability statement? Embedding accelerates convergence but leaks
  policy; pure statements keep policy local.
- OQ-DTN2: serial-number freshness in interactive settings is trivial
  (nonces), but cross-setting interoperability (a peer that is sometimes
  interactive, sometimes store-and-forward) may need both. Is a hybrid
  freshness field worth the complexity?
