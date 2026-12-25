# PICR in five minutes

PICR stops an attacker from talking two peers out of post-quantum key
exchange. It is a draft specification with four implementations, in Rust, Go,
TypeScript and Python, and with a guard for each of the four libp2p stacks.
This page explains the problem, the three parts of PICR, and what it cannot do.

## The problem

Two libp2p peers choose their security protocol before any cryptography runs.
The dialer proposes one protocol after the other, in its order of preference.
The listener answers `na`, "not available", until it accepts one. This is
multistream-select, and it is plaintext.

Take two peers that both support TLS and Noise. TLS in Go, Rust and Node.js
runs X25519MLKEM768 by default, a classical and a post-quantum key exchange
together. Noise in libp2p has only classical X25519.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/attack-dark.svg">
    <img src="../assets/attack-light.svg" width="838" alt="The dialer proposes /tls/1.0.0. The attacker does not forward it and answers na. The dialer proposes /noise, and the attacker lets this through. The peers get a valid session over classical X25519. PICR knows that this peer ran X25519MLKEM768 before, and the dialer refuses the session before the application sees it.">
  </picture>
</p>

1. The dialer proposes `/tls/1.0.0`. An attacker between the peers does not
   forward it and answers `na`.
2. The dialer proposes `/noise`. The attacker lets it through.
3. Both peers finish a valid Noise handshake. Each knows who the other is, and
   neither gets an error, because no handshake covers the choice before it.

The attacker records the traffic and decrypts it once a quantum computer breaks
X25519. This is known as "harvest now, decrypt later".

A better Noise alone does not help. [The draft of a post-quantum
Noise](https://github.com/libp2p/specs/pull/727) has its own protocol id,
`/noise-mlkem768-hfs/0.1.0`, and the same `na` removes it. Every protocol that
chooses its cryptography in plaintext, and never checks that choice, has this
problem. TLS 1.3 does check it, but only for the choices inside TLS.

## Part one: remember the peer

The guard writes down how strong the sessions with each peer were. This record
is a **pin**. A later session that is weaker is refused. HSTS does the same for
the web: after the first visit, a browser does not go back to HTTP.

The strength of a session is a level. A classical suite has level 0. A suite
with a post-quantum part has the NIST security category of that part, so
X25519MLKEM768 has level 3.

| Session with one peer | What ran | What the guard does |
|---|---|---|
| The first | TLS with X25519MLKEM768 | Accepts it and creates a pin with level 3. |
| The second | TLS with X25519MLKEM768 | Accepts it and refreshes the pin. |
| The third, after an attacker removed TLS | Noise with X25519 | Refuses it before the application sees it. The finding is `SuiteWeakened`: level 0, pinned at 3. The pin stays. |

The other peer needs no PICR, because the guard only looks at its own end of
the connection. The rules behind the table:

- **Only what ran counts.** The transport reports the suite after it has
  authenticated the peer. What a peer offers is no evidence.
- **A pin belongs to an identity**, never to the address that was dialed.
- **A classical session creates no pin.** A peer that has only classical suites
  causes no alarm.
- **Some transports do not report their suite**, for example WebRTC. The guard
  does not compare such a session with the pin and does not change the pin.
- **A pin expires** 180 days after the last session that reached its level. A
  weaker session after that is accepted, and the guard records it.
- **A peer can become weaker for an honest reason.** Then an operator resets
  its pin.
- **A restart forgets the pins**, unless the node keeps them in a [pin
  file](design/pin-files.md).

A node can also ask for a minimum before it has seen a peer: a static pin for
one peer, or a global floor for all. And for a rollout there is a policy that
logs weaker sessions instead of refusing them.
[When a session is refused](add-picr-to-a-node.md#when-a-session-is-refused)
lists all findings and what to do about them.

## Part two: compare the security protocols

On first contact there is no pin yet. The [negotiation
check](../spec/bp-c-libp2p.md) closes this gap for two peers that both run it.
It is experimental and off by default.

As soon as the secured channel exists, each peer sends the list of security
protocols that it was willing to use. The attacker cannot change anything
there. Both peers compute which protocol had to win: the first one in the
dialer's list that the listener has too.

| | |
|---|---|
| The dialer's list | `/tls/1.0.0`, `/noise` |
| The listener's list | `/tls/1.0.0`, `/noise` |
| Had to win | `/tls/1.0.0` |
| Ran | `/noise` |

A different protocol ran, so both peers close the connection. No application
data was sent.

A peer that does not run the check answers `na`. The connection goes on, and
the guard counts it. This `na` comes through the secured channel, so an
attacker cannot send it. A host that controls all its peers can require the
check.

## Part three: check the handshake

The third part is for handshakes that can carry extra data. Each peer puts an
**offer** into the handshake: its suites in order of preference, and the lowest
level that it accepts. The handshake authenticates both offers.

Both peers then run the same function on the two offers. It returns the first
suite in the initiator's order that the responder also offered and that both
minimums allow. If a different suite ran, the handshake fails before any
application data. Nobody sends the result, so there is nothing to forge.

No libp2p stack carries offers today. The Go guard has an [experimental Noise
profile](../impl/picr-libp2p-go/README.md#experimental-bp-t-noise-profile) that
does. The pin also remembers that an offer of this peer was verified. If the
peer comes without one later, the guard records the finding `BindingLost`.

## How they fit together

A session has to pass every part that is turned on. The pins and the
negotiation check cover different cases:

| What happens | Pins | Negotiation check on both peers |
|---|---|---|
| An attacker removes TLS after an earlier post-quantum session | Refused | Refused |
| An attacker removes TLS on first contact | Accepted, unless a static pin or a global floor says no | Refused |
| A peer goes back to classical suites by itself | Refused until its pin is reset | Accepted |
| The peers use QUIC, WebTransport or WebRTC | Work where the transport reports its suite | Does not run, because these transports have no plaintext choice |

## What PICR does not do

- **It has no outside review and no full formal proof.** There is only a [small
  model](../tools/formal/README.md) of the pins and the negotiation check. The
  protocol may still change.
- **It does not protect every first contact.** Without the negotiation check on
  both peers, an attacker who is there from the start looks like a peer that
  has no post-quantum suite.
- **It does not keep a connection alive.** An attacker can always block one.
  With PICR the peers then have no connection instead of a weak one.
- **It compares levels, not suites.** A change between two suites of the same
  level is recorded and not refused.
- **It does not remember forever.** An attacker who prevents every strong
  session for 180 days lets the pin expire.
- **It does not make identities post-quantum.** A peer ID still rests on a
  classical signature. PICR protects recorded traffic from later decryption.

The [threat model](threat-model.md) has the full list, for each transport.

## Try it

```sh
cd impl && cargo run -p picr-demo
```

The demo removes the hybrid suite from a real Noise handshake, first against a
peer without protection, then against the pins and the offers.
[Its README](../impl/picr-demo/README.md) explains the ten scenarios. It needs
Rust and a C compiler.

[Add PICR to a node you already have](add-picr-to-a-node.md) has one complete
program for each language.

## Read on

- [Specification](../spec/README.md): the exact rules, with [test
  vectors](../tests/vectors/README.md) for every language.
- [Adoption guide](ADOPTION.md): the order of a rollout.
- [Verification and testing](testing.md): what is tested, and what the tests
  cannot show.
- [Research note 011](research/011-v0.2-redesign.md): why the design is as it
  is, and its open questions.
