# 003: MLS ciphersuite negotiation and version migration

Date: 2026-12-09. Sources read in full: **RFC 9420** (July 2023, <https://www.rfc-editor.org/rfc/rfc9420.txt>), **RFC 9750** (April 2025, <https://www.rfc-editor.org/rfc/rfc9750.txt>), **draft-ietf-mls-pq-ciphersuites-08** (2026-12-07, <https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/>), plus the non-normative IETF 120 MLS "Resync Risks" slides (<https://datatracker.ietf.org/doc/slides-120-mls-resync-risks/>). RFC 9420 errata were checked; none touch §§7, 10, 11, 12.1, 12.4 or 13.

---

## 1. Three properties, not one

TLS 1.3 fuses these; MLS splits them across different messages; PICR currently blends them in I1 to I3.

| | Property | MLS mechanism |
|---|---|---|
| **A** | **Binding / no-confusion**: can two peers use different parameters than each believes? | Selection is an input to key derivation; `confirmation_tag` MACs the `GroupContext` |
| **B** | **No-substitution / optimality**: was the selected suite the best mutually supported one? | Signed capability advertisement + a `MUST` on the creator (§11); *no* verification rule |
| **C** | **No-regression**: can a peer be walked back to an older or weaker configuration over time? | Version monotonicity on `ReInit` (§12.1.5); *nothing* for cipher suites |

A and C below are protocol-enforced; B is a behavioural obligation on one party.

## 2. How capabilities actually work

### 2.1 The advertisement is a flat, unordered, self-signed set

`Capabilities` (RFC 9420 §7.2) has five vectors: `versions`, `cipher_suites`, `extensions`, `proposals`, `credentials`.

> "There are no default values for the other fields of a capabilities object. The client MUST list all values for the respective parameters that it supports." (§7.2)

and the advertisement is covered by the client's own signature: `Capabilities` sits inside `LeafNodeTBS`, and §7.3 requires "Verify that the signature on the LeafNode is valid using `signature_key`." So **no third party, including the Delivery Service, can narrow a victim's advertised set** without breaking a signature, and the same leaf is the advertisement in both KeyPackage and ratchet tree.

Two absences are load-bearing:

1. **No order.** A vector, not a preference list. Nothing in RFC 9420 or in the PQ registry expresses "hybrid preferred over pure ML-KEM". §17.1 defines a `Recommended` column (Y/N/D), and draft-ietf-mls-pq-ciphersuites-08 marks all eleven ML-KEM suites `Y` (Table 1). "Best" is therefore **undefined by the protocol** and must be supplied out of band.
2. **No floor, and no way to pin a suite.** `RequiredCapabilities` (§11.1) carries only `extension_types`, `proposal_types`, `credential_types`. There is no MLS analogue of PICR's `floor`.

### 2.2 The per-client / per-context split

The structural idea most worth stealing:

> "This information allows MLS session establishment to be safe from downgrade attacks on the parameters described (as discussed in Section 11), while still only advertising one version and one cipher suite per KeyPackage." (§10)

i.e. `KeyPackage.cipher_suite` = *the suite this key material is usable with*; `leaf_node.capabilities.cipher_suites` = *everything the client supports*. A client publishing a classical KeyPackage still advertises ML-KEM support in that KeyPackage's leaf, which is why post-hoc audit of B is mechanically possible (§3.2).

Clients publish multiple KeyPackages, one per suite ("Clients MAY generate and publish multiple KeyPackages to support multiple cipher suites", §10), each single-use (§10, §16.8). RFC 9750 §5.1: "if the request specifies the MLS version, the DS might provide one KeyPackage per supported cipher suite."

## 3. Creator-picks-best, exactly

The whole of B in RFC 9420 is one sentence:

> "If the creator intends to add other members at the time of creation, then it SHOULD fetch KeyPackages for the members to be added, and select a cipher suite and extensions according to the capabilities of the members. To protect against downgrade attacks, the creator MUST use the capabilities information in these KeyPackages to verify that the chosen version and cipher suite is the best option supported by all members." (§11)

Note the quantifier scope: *"these KeyPackages"*, the ones the creator chose to fetch, from a DS that "can selectively delay or remove them" (§16.9: "While it cannot forge messages, it can selectively delay or remove them."). And it is an obligation with **no specified verification procedure and no failure action**.

RFC 9750 states a stronger claim than RFC 9420 delivers:

> "When multiple versions of MLS are available, the negotiation protocol guarantees that the creator is able to select the best version out of those supported in common by the group." (RFC 9750 §6.11)

plus: "In MLS 1.0, the creator of the group is responsible for selecting the best cipher suite supported across clients. Each client is able to verify availability of protocol version, cipher suites, and extensions at all times once it has at least received the first group operation message." (RFC 9750 §6.11)

*Availability*, not *optimality*. "Able to select" is a capability statement about the creator, not a check performed by anyone.

### 3.1 What members actually verify

Three checks exist, none of which is about optimality:

1. **KeyPackage ↔ GroupContext**: "Verify that the cipher suite and protocol version of the KeyPackage match those in the GroupContext." (§10.1)
2. **Welcome ↔ KeyPackage**: "Verify that the cipher_suite in the GroupInfo matches the cipher_suite in the KeyPackage." (§12.4.3.1)
3. **Leaf ↔ group parameters** (§7.3): "Verify that the LeafNode is compatible with the group's parameters. If the GroupContext has a required_capabilities extension, then the required extensions, proposals, and credential types MUST be listed in the LeafNode's capabilities field."

Check 3 lists *credential* types but **not cipher suites**: §7.3 requires "the capabilities field of this LeafNode indicates support for all the credential types currently in use" and stops there. Nothing requires a member to test `GroupContext.cipher_suite ∈ caps.cipher_suites` for any leaf, let alone maximality.

### 3.2 The check MLS could specify but doesn't

Because capabilities are self-signed and present in every leaf, any member *can* compute

> `GroupContext.cipher_suite == argmax_{S ∈ ⋂_leaves caps.cipher_suites} rank(S)`

and this defeats suite substitution even against a malicious DS: a victim's own leaf lists everything it supports, so a downgraded `GroupContext` is detectable from tree contents alone, with no out-of-band knowledge. What it does **not** defeat is *member-set* manipulation: steering the creator toward an old device, or withholding a peer's KeyPackage entirely, legitimately lowers the intersection and is indistinguishable from partial deployment. In 1:1 that surface collapses (the member set is the two peers), a real argument that PICR's 1:1 case is *easier* than MLS's except for P3/no-history.

**Finding:** MLS's B-protection is sound only under the §13.4 assumption "A client that posts a KeyPackage MUST support all parameters advertised in it" plus an honest membership set, and is enforced by convention rather than validation. It is a policy obligation wearing protocol clothing. Note this also refines 007's conclusion that stripping is indistinguishable from honest weakness: the *handshake* cannot distinguish them, but a signed capability advertisement gives the verifier exactly the out-of-band knowledge 007 says is the only defence.

## 4. Downgrade invariants, with exact text

### 4.1 Property A: the selection is inside the key schedule

> "Note that once the GroupContext is updated, its inclusion in the confirmation_tag by way of the key schedule will confirm that all members of the group agree on the extensions in use." (§12.1.7)

`cipher_suite` is a `GroupContext` field (§8.1) alongside `version`, `group_id`, `epoch`, `tree_hash`, `confirmed_transcript_hash`, `extensions`; the `GroupContext` feeds `joiner_secret`/`epoch_secret` (§8) and is MACed by `confirmation_tag`. That is the invariant: **the selected suite is an input to key derivation**, so it cannot be swapped without a key mismatch.

This is why MLS has **no `DOWNGRD` sentinel** and needs none. TLS needs one precisely because the suite is re-negotiated per connection against an offer an attacker can strip; MLS fixes the suite once per group and never re-proposes it in-band. The generalisable lesson for PICR: **make the selection an input to key derivation, and the selection message non-negotiable within a context.**

### 4.2 Property C: version monotonicity, suite silence

> "A ReInit proposal is invalid if the version field is less than the version for the current group." (§12.1.5)

That is the *entire* regression protection. It is one-sided in two ways: `>=` permits same-version reinit (which is the intended PQ migration path), and there is **no equivalent rule for `cipher_suite`** in the `ReInit` struct (§12.1.5 has no validity clause for it). An authorised member (or, via §12.1.8, an external sender) can therefore propose a reinit to a *weaker* suite at the same version.

### 4.3 Property B at join time: the reinit binding

The two checks that make a reinit non-substitutable, both in §12.4.3.1:

> "For usage reinit, verify that the last Commit to the referenced group contains a ReInit proposal and that the group_id, version, cipher_suite, and group_context.extensions fields of the GroupInfo match the ReInit proposal. Additionally, verify that all the members of the old group are also members of the new group, according to the application."

plus §11.2: "The version, cipher_suite, group_id, and extensions fields of the GroupContext object in the Welcome message MUST be the same as the corresponding fields in the ReInit proposal. The epoch in the Welcome message MUST be 1."

This binds the *new group* to the *proposal that was committed in the old group*: the proposal is inside the old epoch's transcript, so the target suite is not attacker-choosable after the fact. It is the cleanest two-context binding in the document and maps directly onto PICR I1/I2.

### 4.4 What is not an invariant

- "best" selection (B) is not verified by any normative rule (§3.1).
- cipher-suite monotonicity across reinit (§4.2), or any notion of floor.
- any check that a *rejoining* client's `GroupInfo` extends its last known-good state. The IETF 120 slides show the consequence: an external resync commit lets a malicious DS "roll back a previously processed PCS update … Not prevented by any validation rules in RFC 9420 (to my knowledge)"; epoch checking is only partial because "the epoch is just an integer and says nothing about the cryptographic state".

## 5. Migration of an existing group

### 5.1 The only path is destroy-and-recreate

A group's suite is immutable for the group's lifetime. The three candidate mechanisms:

| Mechanism | Section | Effect on suite |
|---|---|---|
| `GroupContextExtensions` | §12.1.7 | Changes `extensions` only; `cipher_suite` is not an extension and is absent from the proposal struct. |
| Subgroup branching | §11.3 | Explicitly *preserves* parameters: "The version and cipher_suite values in the Welcome message are the same as those used by the old group." |
| `ReInit` + resumption PSK (`usage=reinit`) | §11.2, §12.1.5 | The only way to change suite or version: new `group_id`, epoch 1, old group frozen (§9750 §5.2.3), continuity via PSK. |

§9750 §5.2.3: "When a group is reinitialized, it is restarted with a different protocol version and/or cipher suite but identical membership. Whenever an authorized member sends and commits a ReInit proposal, this immediately freezes the existing group and triggers the creation of a new group with a new group_id."

### 5.2 How it fails to work

1. **No atomicity.** §9750 §5.2.3: "this operation is not always atomic, so it's possible for a member to go offline after committing a ReInit proposal but before creating the new group." §11.2 step 3 lets *any* member finish (hence the §4.3 binding checks), but two racers produce two new groups with different suites, both linked to the same frozen epoch.
2. **All-or-nothing membership.** §11.2 requires "all the members of the old group are also members of the new group, according to the application". There is no per-member staged rollout: every member needs KeyPackages for the new suite or is dropped. Mixed-capability groups cannot migrate by reinit; they fork.
3. **Suite history is discarded.** Epoch resets to 1, `confirmed_transcript_hash` starts empty, and only the resumption PSK links old to new, so a stateless client cannot tell a reinit from a fresh group.
4. **Suite regression is unaddressed** (§4.2). Reinit is the one message carrying a new `cipher_suite` and its only validity rule is the version comparison, so it is also the natural vehicle for an attacker-preferred downgrade.
5. **No transition-window semantics.** RFC 9420 has no hybrid window, floor, or per-peer capability state. §9750 §6.11 gestures at it: "the members of a group can also observe when it is safe to upgrade". Observation only; §9750 §7 lists "A policy on which cipher suites are acceptable" as external.
6. **The PQ draft adds nothing.** draft-ietf-mls-pq-ciphersuites-08 is registration-only: KEM/AEAD/hash/signature mappings, ML-DSA encoding, IANA. Eleven suites, all `Recommended: Y`, no migration, ordering, or downgrade text. PQ migration in MLS is therefore entirely the `ReInit` path, with all five failure modes above.

## 6. Which mechanisms transfer to 1:1

- **Self-signed per-client capability advertisement, yes.** Nothing group-specific: one signed capability object per peer.
- **Advertise-all-suites / one-key-material-per-suite split (§10), yes and necessary.** Avoids key-material reuse across suites without per-suite negotiation.
- **Selection as key-derivation input (§8.1, §12.1.7), yes.** P2's essence: derivation, not signalling, prevents confusion.
- **Creator-picks-best (§11), partially.** In 1:1 both are creator: have both sides compute the same argmax over the two offers and check the other's selection. No member-set attack.
- **Third-party argmax recomputation (§3.2), no.** Needs ≥3 mutually-visible parties.
- **Fixed suite per context, yes.** Same argument as A; makes a sentinel unnecessary.
- **`ReInit` + resumption PSK, no.** Needs membership continuity and an old epoch; the 1:1 analogue is rehandshake with pinned identity + stored record (P3).
- **`required_capabilities`, not for suites.** Cannot pin a suite or version; PICR's `floor` is genuinely new.
- **DS withholding / member-set manipulation becomes P3.** The 1:1 analogue is a stale or absent record; only pinning addresses it.

MLS transfers advertisement and binding to 1:1; none of its migration machinery, which needs membership continuity.

---

## Implications for PICR

### §4 record format: three additions MLS proves are needed

- **Ordered, policy-ranked offers.** MLS's flat `cipher_suites` vector makes "best" formally undefined, and all eleven PQ suites are `Recommended: Y`. PICR's `suites` is already "preference-ordered, strongest first", which is strictly better; make explicit that **rank is policy input, not a property of the suite**, and add a `rank_policy_id` so implementations cannot silently disagree. Incomparable pairs (hybrid vs pure-PQ: classical-assumption conservatism vs confidentiality-only) are the normal case, not an edge case.
- **Selection evidence.** MLS's gap is that the creator never says *why*. Add to `PicrSelection` a digested capability snapshot, e.g. `capability_set_hash = H(∀peer: (peer_id, capabilities))`, plus `chosen_rank`. This makes the §3.2 argmax check auditable and turns "creator-picks-best" into a checkable predicate; it also gives the §6 audit trail a concrete payload.
- **Floor is independent of capabilities.** MLS shows the temptation to fold policy into the advertisement (`required_capabilities`). A capability describes *can*; a floor describes *will*. Keep them separate, and state that `floor` MUST NOT be satisfiable by advertising alone: that is I3's Terrapin shape, and MLS cannot defend it because it has no floor.

### §5 binding patterns: MLS is evidence for P2, and clarifies P3

- **P2 is the right pattern; MLS shows its minimal form**: an authenticated capability object (signed leaf, pre-handshake) plus a selection that (a) sits in a context both sides' key schedule confirms (§12.1.7) and (b) is re-derivable from that object. Neither half alone suffices. This answers §9 open question 1: the pattern generalises at the level of *these two requirements*, not of a wire format, because (a) is transport-specific and (b) is uniform.
- **Drop P4, or restate it.** MLS achieves downgrade resistance with no pre-authentication commitment. A commitment adds nothing once the selection is a KDF input, and without a transcript it is revealed into nothing; §5's own doubt is confirmed. The real answer to OQ-1 is MLS's *asynchrony*: put the capability object in a signed pre-positioned artifact (P3) and let a later authenticated message confirm derivation from it, so freshness is bounded by the record's lifetime rather than an interactive round trip.
- **P3 needs a continuity check MLS lacks.** §4.4 shows MLS validates a joiner's `GroupInfo` against nothing. `offer_digest` (I2) is the right instinct; add that a pinned record MUST carry a monotone `policy_epoch` and that the verifier MUST compare against the *last accepted* record, not merely authenticate the current one. The critique that "the epoch is just an integer" applies verbatim to `policy_epoch`.

### §6 state machine: the `[OPEN]` questions have sharp answers

- **OQ-2 (capability regression) follows from MLS's authentication structure.** A peer's capabilities can only be narrowed by that peer's own signature (§2.1). So an observed regression is **never** a network attack; it is (i) legitimate reinstall/device replacement, (ii) the peer's software genuinely downgraded, or (iii) signing-key compromise (out of scope per §7). PICR can therefore make regression a *policy* decision on a cryptographic premise: treat it as a downgrade of the *relationship*, trigger identity-continuity re-verification, never as evidence of interception. The remaining attack is not regression but *selection*: a stale record used to justify a weak `PicrSelection` (§4, `capability_set_hash`).
- **Add a state MLS cannot have.** Its nearest analogue is "members of a group can also observe when it is safe to upgrade" (RFC 9750 §6.11): observation without decision, hysteresis, or floor. The state machine is a genuine contribution, not a re-derivation.
- **Add "member-set" to the threat model.** B-soundness depends on an honest cohort (§3.2); `DEGRADED?` should be reachable when the *set* of peers changes, not only when a suite does. A new participant with a weaker floor is the MLS-equivalent of adding an old device, and the most plausible real downgrade vector in both worlds.

### §8 conformance vectors: four MLS-derived cases

Existing V1/V2/V4 survive. Add:

- **V7 (capability forgery).** An attacker presents a `PicrOffer` not covered by the peer's identity credential, narrowing `suites`. Must fail on signature, not on policy. Mirrors §7.3.
- **V8 (selection optimality).** A `PicrSelection` for S when `S ≠ argmax(⋂ offers)` under the declared `rank_policy_id`. Must fail. MLS has no equivalent, which is why §3.1 is the load-bearing analysis here.
- **V9 (suite regression on migration).** Reinit-shaped migration to a weaker suite at the same `version`. RFC 9420 §12.1.5 blocks only *version* regression; PICR must block both or say why not.
- **V10 (rejoin without history).** A joiner accepts a pinned record older than its last accepted `policy_epoch`. Mirrors the resync-rollback class.

### §9 open question 2 (sign the record or rely on transcript?)

MLS answers this: capability records **are signed by the peer's identity key** (§7.2, `LeafNodeTBS`), while the *selection* is not signed but derived-into-keys. Copy that split: sign the *offer* (it outlives any session), bind the *selection* (it does not). No new key-management dependency arises, because the offer signature reuses the transport identity key.
