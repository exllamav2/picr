# Formal Models of Downgrade Resilience

Date: 2026-12-09. Status: research note, feeds spec draft-v0 §5 and §7.
Scope: what the formal literature actually defines and proves, and what that
implies for PICR. Claims are cited; analysis of our own is marked **[PICR]**.

## 0. Citation corrections

Two of the three "key papers" in the brief are misattributed:

- The S&P 2016 paper is **Bhargavan, Brzuska, Fournet, Green, Kohlweiss,
  Zanella-Béguelin**, "Downgrade Resilience in Key-Exchange Protocols"
  (eprint 2016/072). No Kohbrok or Schäge; Kohlweiss is one of six [BBF+16].
- The ESORICS 2019 paper is **Brendel, Fischlin, Günther**, "Breakdown
  Resilience of Key Exchange Protocols: NewHope, TLS 1.3, and Hybrids"
  [BFG19]. No Feltz.
- The direct predecessor is **Dowling-Stebila**, "Modelling Ciphersuite and
  Version Negotiation in the TLS Protocol" (ACISP 2015) [DS15], the first to
  put ciphersuite *and* version negotiation into an ACCE-style game.

The spec may say "Kohlweiss et al.", but the bibliography must list all six
authors and §1 should cite Def. 9, not the abstract.

## 1. Definitions and properties

### 1.1 BBF+16: downgrade resilience as a game

Model: sessions with `cfg` (static configuration: role, keys, acceptable
modes), `uid`, `mode`, `key`, `complete`. Partnering is `uid` equality with
opposite roles (Def. 1); partnering security (Def. 3) requires a completed
session under predicate `PS` to have a partner.

The core objects:

- **`Nego`**: maps two opposite-role configurations to the mode that *would*
  be negotiated absent an adversary. *Negotiation correctness* (Def. 8)
  requires a completed session's mode to equal `Nego` of its config and *some*
  peer config; FREAK is the canonical violation.
- **`DP`** (downgrade-protection predicate), on ordered `(local cfg, peer
  cfg)` pairs, deliberately not symmetric. It "depends only on the inputs to
  the negotiation, and not the negotiation itself" [BBF+16 §3].
- **Downgrade security** (Def. 9): a session is *downgraded* when it completes
  with a partnered session satisfying `DP(cfg,cfg')` but
  `mode ≠ Nego_role(cfg,cfg')`. The game also counts failure of
  pre-agreement on `X`.
- **Pre-agreement**, not agreement: a responder that completes without
  learning the initiator's configuration has not been downgraded, so the
  property is deliberately weaker than full agreement (§3.2).
- **`DP ⊆_r PS`**: protection is claimed only where partnering security
  already holds. Downgrade resilience is layered on authentication, not a
  substitute for it.

Three theorems matter for PICR:

1. **Only negotiable modes matter** (Thm. 1). If a protocol is downgrade
   secure for `DP`, then multi-mode authentication security only needs to hold
   for `N = {Nego(cfg,cfg')}`, the modes reachable without an adversary.
   Insecure legacy code may stay deployed as long as it is never *selected*
   against a strong peer. This is the formal licence for "keep old code, order
   it below the floor".
2. **Whitelisting suffices** (Thm. 3). If the protocol is negotiation-correct
   and multi-mode-authentication secure with agreement on all variables that
   determine the mode, then it is downgrade secure for
   `DP(cfg,·) = ∀cfg'. Auth(Nego_cfg.role(cfg,cfg'), cfg.role)`.
   Downgrade security reduces to authentication of the selected mode.
3. **Version downgrade is separate** (Def. 14, Thm. 11). The version number
   gets its own `Version` function, its own predicate `VDP`, and its own game.
   The reason is structural: a downgrade to an older version is executed by a
   protocol whose transcript does not contain the client's preference for the
   newer one, so the newer version's transcript binding cannot protect it. The
   fix is a signal the *old* protocol authenticates: the TLS 1.3 server nonce
   carrying the server's maximum supported version ("DOWNGRD" in RFC 8446).

[BBF+16] also show the definition can be made **set-valued**: `Nego` may return
all equally acceptable modes (e.g. the intersection of acceptable sets), and
downgrade security then means agreement on *some* member. This is a trap for
PICR: with set-valued `Nego` and no floor, stripping a strong suite down to
any mutually-supported weak suite is *not* a downgrade by definition. Ordered
preference plus a floor is what makes the property non-vacuous.

### 1.2 DS15: secure negotiation of the optimal sub-protocol

[DS15] splits a protocol into a negotiation protocol `NP` and sub-protocols
`SP_i` (one per ciphersuite or version), extends ACCE, and defines an
optimality function `ω` over the two ordered preference lists. "A negotiable
protocol has secure negotiation if the adversary cannot cause the parties to
successfully negotiate a worse sub-protocol than the best one they both
support" [DS15 §3.2]. `Adv^neg` counts sessions that accept, are not
maliciously accepted, and are non-optimal relative to the matched session.

Their negotiation-authentication theorem (Thm. 1) has exactly two
preconditions: (1) **all messages sent and received in the negotiation phase
are included in the session identifier**, and (2) negotiation is optimal in
the absence of an adversary. Then `Adv^neg = Adv^acce-auth`.

Results: TLS ciphersuite negotiation is secure; version negotiation without
fallback is secure; the browser "downgrade dance" with fallback is **not**
secure because the transcript/session identifier resets on retry; fallback
with SCSV is secure because the signal is carried in a field the old protocol
authenticates.

[DS15] is the cleanest statement of the binding requirement PICR wants to
generalise: *the negotiation phase must be inside whatever the protocol
authenticates*. [BBF+16] generalises "session identifier" to `Nego` + `DP`,
which is what lets the property survive non-transcript authenticators (signing
keys, pre-shared policy).

### 1.3 BFG19: breakdown resilience is a different property

[BFG19] extends Bellare-Rogaway with a `Break` oracle: at one chosen point the
adversary gets the capabilities implied by failure of a declared set
`F_BDR = {(primitive, security-property), ...}`: signature unforgeability,
hash collision resistance, DLP, KDF/PRF, etc. Sessions that complete *before*
the break must retain key secrecy (`BDR key secrecy`, Def. 3.2), plus
`BDR-Match` (Def. 3.1) using contributive identifiers `cid` to handle
half-completed sessions. **Strong BDR** (§6) additionally covers ongoing and
future sessions, and is meaningful only for designs with redundancy.

Their own delineation is the sentence to quote in the spec:

> "A breakdown of a primitive or hardness assumption willingly employed by both
> parties ... is conceptually different from a downgrade of a connection to an
> insecure cipher suite during the negotiation phase. ... downgrade resilience
> ... assures that weak cipher suites will never be successfully negotiated in
> case matching stronger suites are preferred by both participants."
> ([BFG19 §1.3])

Results relevant to PICR's hybrid window: Auth-NewHope (SIGMA-style
signature+MAC) is BDR for signature and MAC failure; TLS 1.3 (EC)DHE is BDR
for transcript-hash collision resistance and signature/MAC unforgeability;
TLS 1.3 **PSK-only has no breakdown resilience at all** because of key-schedule
details; adding (EC)DHE recovers it. For hybrids they prove (Thm. 6.1) that
`K = HMAC(k1,sid) ⊕ HMAC(k2,sid)` is strongly BDR if either component AKE
remains secure and `sid` is public/derived from both transcripts.

**Key point:** BDR says nothing about *which* suite is chosen. A protocol can
be perfectly breakdown-resilient and still downgradeable, and vice versa.
PICR needs both properties, proved separately.

| | BBF+16 / DS15 | BFG19 |
|---|---|---|
| Adversary action | modifies negotiation | breaks a primitive globally |
| Time model | one handshake | one breakpoint; past vs ongoing/future |
| Property | mode = `Nego(cfg,cfg')` | keys of completed (or all) sessions hidden |
| Object | negotiation transcript | key schedule / combiner |
| Migration over time | no | partial (single break event) |

## 2. Attack taxonomy

[BBF+16] does not give a single table, but its case studies yield the causes:
unauthenticated offer (SIGMA-N signs the chosen group, not the initiator's
list); unsigned ciphersuite identity (TLS ≤1.2 DHE, Logjam/cross-protocol);
version fallback (TLS, IKEv2→IKEv1); cross-family mode mixing with re-used keys
(IKEv2 signatures+EAP, ZRTP); whitelist granularity (False Start whitelists by
ciphersuite *identifier*, not key strength, turning Logjam online→offline);
negotiation-correctness bugs (FREAK: client does not offer export but accepts
export RSA); and transcript resets (TLS 1.3 Draft 10 `Retry` restarted the
handshake hash, enabling group downgrade, fixed in Draft 11).

[AR18] gives the general taxonomy, orthogonal to any one protocol:

| Axis | Values |
|---|---|
| Element | algorithm / version / layer (e.g. STARTTLS) |
| Vulnerability | implementation / design / trust-model |
| Method | modification / dropping / injection |
| Damage | broken / weakened |

Two later attacks fill gaps that matter to PICR:

- **Terrapin** (USENIX Sec 2024) deletes `SSH_MSG_EXT_INFO` by manipulating
  the channel sequence number, downgrading RFC 8308 extension negotiation
  (CVE-2023-48795; the related AsyncSSH implementation flaw is
  CVE-2023-46445). The negotiation happens *after* key activation, outside
  the KEXINIT transcript that [BBF+16] analysed. Lesson: binding must cover
  post-handshake negotiation messages, or the state machine must reject
  unexpected message types ("strict KEX").
- **KNOB** (USENIX Security 2019; extended to BLE in ACM TOPS 2020) forces Bluetooth/BLE session-key entropy to 1 byte by
  rewriting the entropy-negotiation field; the field is unauthenticated.
  Lesson: *parameters that determine strength* need binding, not just
  algorithm identifiers. A suite ID that hides weak parameters is a
  downgrade surface.

Mapping to PICR's planned vectors: V1/V2 are modification/injection on the
offer and selection; V3 is replay; V4 is dropping (`floor`); V5 is version/
layer; V6 is algorithm-level key confusion. **Missing [PICR]:** a negotiation-
correctness vector (peer accepts a suite it did not offer / below its own
floor), a parameter-strength vector, and a post-authentication negotiation
vector (Terrapin shape).

## 3. Patterns proved secure by design

[BBF+16 §1.1] identifies "three common patterns" in deployed protocols:

1. **Sign-at-transmission.** "protocol designers assume the existence of
   strong signing keys shared between the two parties, and use these keys to
   authenticate all negotiation messages, either at the time they are
   transmitted, or after the fact", exemplified by SSH. Proved for SSHv2 with
   publickey auth (Thm. 6); the §9 summary is "authenticating all network
   inputs to the negotiation using a signature scheme".
2. **Retroactive key-based authentication.** "designers transmit
   unauthenticated protocol messages, perform a key exchange, and then
   subsequently use the resulting shared secrets to retroactively authenticate
   the negotiation messages", TLS 1.2/1.3. Proved for the TLS 1.3 sub-protocol
   (Thm. 10) and for version downgrade (Thm. 11).
3. **Whitelisting.** "The final approach relies on whitelisting certain modes,
   and is best exemplified by Google's TLS False Start proposal ... codified as
   part of TLS 1.3." Formally Thm. 3: whitelisting works only together with
   negotiation correctness and agreement on every mode-determining variable.

Two qualifications from the same paper. First, the guarantee is one-sided:
`DP` is directional, and in TLS it is proved for the client only (`cfg.role =
I`), because the server never learns that the client preferred something
stronger. Second, version downgrade needs a *different* mechanism because of
the meta-level problem in §1.1: the sentinel, not transcript binding.

[BFG19] adds a fourth pattern, but for a different property: the hybrid
combiner `HMAC(k1,sid) ⊕ HMAC(k2,sid)` with `sid` covering both transcripts.
It is the only pattern in this literature that gives security for *ongoing and
future* sessions under component failure (Thm. 6.1), relevant to PICR's
hybrid window, not to suite selection.

## 4. Version vs ciphersuite vs group

The literature treats these as three different binding classes, which the
spec's single `transcript_hash` currently conflates **[PICR]**:

- **Ciphersuite / signature algorithm / extension**: same-transcript objects.
  Covered by DS15 Thm. 1 and BBF+16 Thm. 10: the selected value is bound if the
  whole negotiation exchange is in the authenticated transcript. Residual
  issue: the identifier must commit to strength, or whitelisting degrades
  (Logjam, False Start).
- **Group**: same as ciphersuite when negotiated in the first flight
  (`supported_groups` + `key_share`), but special when renegotiated
  (`HelloRetryRequest`/`Retry`): the handshake hash must continue across the
  retry, or an attacker forces a weaker group (BBF+16 §7.3, the Draft 10 bug).
  "Group" here always means Diffie-Hellman/KEM group in a two-party handshake.
  **No formal downgrade theorem exists for multi-party group membership**
  (MLS capabilities + creator-picks-best). The spec's claim in §1 that MLS
  "achieves it for groups" is true operationally but is not proved in the
  BBF+16/DS15 sense; cite RFC 9420/9750 for the mechanism, not for a theorem.
- **Version**: meta-negotiation. The selected version determines which
  transcript and which authentication rules exist, so the *new* version's
  binding cannot protect the choice of leaving it. Needs a signal
  authenticated by the *fallback* protocol (TLS server-random sentinel, SCSV)
  or out-of-band pinning. BBF+16 Def. 14/Thm. 11; DS15 §6 (fallback insecure,
  SCSV secure).
- **Layer** (whether to use crypto at all: STARTTLS, opportunistic
  encryption), [AR18]'s third element. Structurally the same as version:
  the decision is made before any protected transcript exists, so it needs
  authenticated out-of-band policy, not transcript binding.

## 5. Does any of this cover migration over time?

No, not the negotiating frameworks.

- [BBF+16]/[DS15] quantify over *static* configuration pairs, per handshake.
  `DP` explicitly depends only on the inputs to negotiation, not on history.
  There is no peer state, no epoch, no memory of "this peer supported hybrid
  last week".
- [BFG19] has a time axis, but only one global `Break` event, and it does not
  model suite choice at all. "Strong" BDR covers future *sessions of the same
  protocol*, not future *protocol versions* or peer capability changes.
- The closest formal treatment of migration is **Badertscher-Ciampi-Kiayias**,
  "Agile Cryptography: A Universally Composable Approach" (TCC 2023, eprint 2022/1367) [BCK23].
  They model updates between ideal functionalities as a DAG with fork/merge,
  an update predicate `UpPred`, state preservation `SttUp`, and "healing" from
  sub-corruption. Their motivating property is temporal: security is retained
  "provided that the update is performed prior to the deprecated
  implementation becoming exploited". But it is a framework for primitive
  replacement, not for adversary-influenced per-session negotiation, and it
  has no transcript or `Nego`.

So the literature supplies (a) a per-handshake negotiation game, (b) a
primitive-breakdown game, and (c) a primitive-update system, but nothing that
composes (a) over (c). That composition is PICR's actual research gap
**[PICR]**, and it is stronger than the "engineering" framing in
`gap-analysis.md`.

## 6. Implications for PICR

### 6.1 §5 binding patterns, graded against the theorems

| PICR pattern | Formal status | Required conditions |
|---|---|---|
| P1 post-hoc transcript claim | Insufficient as stated; this is the SIGMA-N shape (BBF+16 Fig. 2). Recommending both sides from the *exchanged* offers fails if the offers are pre-auth plaintext. | Offers, not just the selection, must be inside the authenticated transcript (DS15 Thm. 1 precondition 1). Then P1 collapses into P2. |
| P2 offer-inside-handshake | This is the provable pattern: DS15 Thm. 1 + BBF+16 Thm. 10 ("server signs all information taken into account by `nego` together with the corresponding nonces"). | Full offer + floor + selection in transcript; hash continuity across retries; no post-auth negotiation outside it (Terrapin). |
| P3 out-of-band pinning | Whitelisting, BBF+16 Thm. 3. Provable, but only if the pin is authentic and the selected mode is authenticated. | Negotiation correctness; `DP` over pinned configs; freshness (nonce/digest) to stop replay. Weaker than P2 against a compromised bulletin source. |
| P4 hybrid-commit | No support in this literature. Commitments bind the committer, but an active MITM can replace both commitments in a fresh session unless they are bound to identities, keys, or the transcript. | Either the commitment is in the authenticated transcript (then it is P2 with extra rounds), or it needs authenticated long-term state (then it is P3). Otherwise it moves the problem. Answer to the spec's `[OPEN]`: **it does not add a new class**. |

P2 is generalisable only to the extent that the transport has an extensible
authenticated payload *and* keeps hashing across retries; otherwise it is
bespoke surgery, and the spec's §9 question 1 should be answered "P2 is a
property, not a wire format: 'all negotiation inputs are covered by the
authenticator, with continuity'."

### 6.2 §4 record: three fields, three classes

- `version` is meta-negotiation (§4 above). A `transcript_hash` computed in
  the selected version cannot protect it. Either pin PICR's own version
  out-of-band (P3) or require a sentinel authenticated by the older version.
  Do not claim I1 covers `version`.
- `floor` and `policy_epoch` are *peer capability/policy state*, not
  per-session negotiation. They are only meaningful if authentic (I3), and
  even then BBF+16 Thm. 3 requires agreement on the selected mode as well:
  authenticating the floor is necessary, not sufficient.
- `suites` must be ordered and strength-committing. A set-valued `Nego`
  without a floor makes downgrade security vacuous (BBF+16 §3 generalisation).
  `offer_digest` ≠ authentication: it prevents cross-session replay (I2) but
  does nothing against in-session stripping.

### 6.3 §7 threat model: five amendments

1. **Directionality.** `DP` is a predicate on `(local, peer)` pairs and the
   guarantee is one-sided. PICR should state per direction who is protected;
   this directly answers §9 question 3 (per-direction floors are not a hack,
   they are the default in the model).
2. **Partnering is a precondition.** `DP ⊆ PS`: no partnering, no downgrade
   guarantee. For transports without transcripts, P2 is not merely hard, it is
   unprovable against an active MITM; only P3 (authenticated pre-shared state)
   fits. That is the theorem-shaped answer to OQ-1.
3. **Weakened ≠ broken.** [AR18] separates "broken security" from
   "non-preferred mode". PICR vectors should record which one a violation is;
   V1 may only be "weakened" yet still fail conformance.
4. **Post-authentication negotiation.** Terrapin shows the binding window is
   not "the handshake" but "every message that influences the mode". Add a
   vector where a negotiation message is deleted after key activation.
5. **Parameter strength.** KNOB/Logjam: bind strength, not labels. A suite
   identifier that does not commit to KEM/group parameter sizes lets a
   compliant implementation negotiate a weak configuration.

### 6.4 §6 migration: the part that is genuinely new

A per-handshake proof does **not** compose into migration security. If the
adversary always presents a classical-only peer configuration, every session
can satisfy `mode = Nego(local, observed-peer)` while the ecosystem never
leaves classical. Each handshake is "downgrade secure" relative to the
observed configuration; only cross-session state distinguishes attack from a
legitimate old device rejoining. This is the formal reason `DP`'s config-only
restriction (§5) cannot express PICR's §6.

Suggested shape **[PICR, to be proved]**: keep BBF+16's inner game, and add an
outer state `σ_p` per peer with a monotone floor and an evidence relation
`E(σ_p, observed)`. Define *migration soundness* as: for any two consecutive
epochs, if `σ_p` was established from authenticated evidence, then a session
that completes with a mode below `σ_p.floor` either aborts or the peer
produces fresh authenticated evidence that its true capability regressed.
Without the evidence clause, a regression is indistinguishable from an attack
and OQ-2 has no formal answer. With it, OQ-2 becomes: regression is a policy
event (peer's *true* config changed); attack is a mismatch between observed and
true config. [BCK23]'s `UpPred`/`SttUp` vocabulary is the right starting point
for the outer layer, but it must be extended with an adversary that chooses
which version each peer sees.

### 6.5 What to claim, and what not to

- Safe to claim: P2 is the pattern with a published theorem; P1 is its
  unauthenticated special case and is broken without offer coverage; P3 is
  whitelisting and needs an authentic pin; P4 is not a distinct pattern.
- Safe to claim: version negotiation needs a different mechanism from suite
  negotiation, with [BBF+16 Def. 14] and TLS's sentinel as evidence.
- Do **not** claim: "MLS proves group downgrade resilience" (no such theorem
  found); "hybrid KEM gives downgrade resilience" ([BFG19] explicitly
  separates breakdown from downgrade); "transcript binding alone handles
  version" (false by construction).
- The genuinely novel formal contribution is the composition of per-handshake
  downgrade security with an update system over time. That is publishable if
  stated as a game with an adversary that controls observed peer state; it is
  not publishable as "apply BBF+16 to each handshake".

## References

- [BBF+16] K. Bhargavan, C. Brzuska, C. Fournet, M. Green, M. Kohlweiss,
  S. Zanella-Béguelin. *Downgrade Resilience in Key-Exchange Protocols.*
  IEEE S&P 2016. https://eprint.iacr.org/2016/072
- [DS15] B. Dowling, D. Stebila. *Modelling Ciphersuite and Version
  Negotiation in the TLS Protocol.* ACISP 2015, LNCS 9144.
  https://doi.org/10.1007/978-3-319-19962-7_16
- [BFG19] J. Brendel, M. Fischlin, F. Günther. *Breakdown Resilience of Key
  Exchange Protocols: NewHope, TLS 1.3, and Hybrids.* ESORICS 2019.
  https://felixguenther.info/publications/ESORICS_BreFisGun19.pdf
- [AR18] E. S. Alashwali, K. Rasmussen. *What's in a Downgrade? A Taxonomy of
  Downgrade Attacks in the TLS Protocol and Application Protocols Using TLS.*
  SecureComm 2018 / arXiv:1809.05681.
- [BCK23] C. Badertscher, M. Ciampi, A. Kiayias. *Agile Cryptography: A
  Universally Composable Approach.* TCC 2023; eprint 2022/1367.
- [T24] F. Bäumer, M. Brinkmann, J. Schwenk. *Terrapin Attack: Breaking SSH
  Channel Integrity by Sequence Number Manipulation.* USENIX Security 2024.
  arXiv:2312.12422.
- [KNOB20] D. Antonioli, N. O. Tippenhauer, K. Rasmussen. *Key Negotiation
  Downgrade Attacks on Bluetooth and Bluetooth Low Energy.* ACM TOPS 2020.
- [Lee20] S.-T. Lee, Y. Shin, J. Hur. *Return of Version Downgrade Attack in
  the Era of TLS 1.3.* CoNEXT 2020.
- [BJK+24] K. Bhargavan, C. Jacomme, F. Kiefer, R. Schmidt. *Formal
  Verification of the PQXDH Post-Quantum Key Agreement Protocol.* USENIX
  Security 2024. (Version negotiation is out of band; the proof does not cover
  downgrade.)
