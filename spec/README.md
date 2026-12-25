# spec

| File | Status | Contents |
|---|---|---|
| [`draft-v0.2.md`](draft-v0.2.md) | **Current working draft** | The offer, how both peers compute and check the suite, the rules for carrying offers in a handshake, the pin store, and the conformance cases |
| [`bp-c-libp2p.md`](bp-c-libp2p.md) | Experimental, not normative | The negotiation check of the guards: two libp2p peers compare which security protocols they support |
| [`bp-t-noise.md`](bp-t-noise.md) | Experimental, not normative | Offers inside the libp2p Noise handshake |
| [`requirements.md`](requirements.md) | Checked by a test | Every MUST, MUST NOT, SHOULD and SHOULD NOT of the three files above, with the tests that prove it |
| [`draft-v0.1.md`](draft-v0.1.md) | Superseded | Kept for history |
| [`draft-v0.md`](draft-v0.md) | Superseded | Kept for history |

New to PICR? The [explainer](../docs/explainer.md) needs no specification. The
[threat model](../docs/threat-model.md) says what an attacker can still do. The
machine-readable conformance cases are in
[`tests/vectors/`](../tests/vectors/README.md).

## Changes between the drafts

**v0.1 to v0.2.** Draft v0.2 starts with the list. [Research note
011](../docs/research/011-v0.2-redesign.md) has the reasons.

**v0 to v0.1.** Research notes 003 to 009 in
[`docs/research/`](../docs/research/README.md) have the reasons.

- `PicrSelection` was removed. Each peer computes the selection; nobody sends it.
- The commitments of pattern P4 were dropped. They add nothing that the other
  patterns do not have.
- The one goal became three: no confusion, no substitution and no regression.
- The state machine for the migration became part of the protocol, with one
  record for each peer. The state CLASSICAL was removed, because a weak session
  says nothing about what a peer can do.
- The check also enforces the lowest level that each offer accepts, and it
  needs sorted offers.
- The threat model added withheld messages and attacks on the control flow, and
  names Terrapin and KNOB as examples.
- The conformance cases grew from 6 to 22.
