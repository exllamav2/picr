# Security policy

## Status

PICR is research software in an early state. The specification is a draft, the
four guards are prototypes, and nobody outside the project has reviewed the
design or the code. No release of libp2p has PICR built in. Do not make it the
only protection of production traffic.

The [threat model](docs/threat-model.md) says what the code detects, what it
cannot detect, and which connections each guard sees.

## Versions

A security fix goes into the next release. Older releases do not get it. The
[changelog](CHANGELOG.md) says for each fix who is affected.

## Reporting

Please report a suspected vulnerability privately, with [GitHub's private
vulnerability reporting](https://github.com/exllamav2/picr/security/advisories/new).
If that does not work, open a short public issue that only asks for a private
contact. Leave out how the attack works, captured traffic, private keys and the
peer IDs of other people.

The maintainer is a volunteer. The aim is to confirm a complete report within 14
days, and to publish within 90 days a fix, a workaround, or the reasons why it is
no vulnerability. This is the aim of a research project and not a paid promise.
There is no bounty.

A useful report has:

- the commit or the release, and the language or the guard;
- the part: the check of the offers, the negotiation check, the pin store, a
  guard, the test vectors or a tool;
- the property that is broken;
- the smallest way to reproduce it, or a test that fails;
- what the attacker needs beyond the
  [attacker of the threat model](docs/threat-model.md#attacker), such as access to
  one of the two computers or to its files.

## In scope

For example:

- `verify` accepts a session whose suite is not the one that the authenticated
  offers call for;
- two peers that both run the negotiation check accept a connection whose
  security protocol does not follow from their two lists;
- a damaged or hostile message, offer or pin file causes a wrong result, a crash,
  the use of memory without a limit, or another result in one of the four
  languages;
- a session that does not prove who the peer is changes a pin, or is not held
  against the pins of the peer that it claims;
- the gater of the Go or the JavaScript guard, or the `Behaviour` of the Rust
  guard, lets a session past a pin because the host has not wrapped its security
  protocol, except where the
  [threat model](docs/threat-model.md#what-the-current-guards-cover) says so;
- a guard uses the address that was dialed instead of the authenticated peer;
- a guard reports a suite that was offered or configured instead of the one that
  ran;
- a refused connection still gets to the muxer or the application, where the guard
  promises to stop it;
- the pin store or a pin file loses, changes or keeps a record against its rules,
  also after a crash.

## Known limits

These are documented, so they are not vulnerabilities by themselves:

- a downgrade on the first contact, unless both peers run the negotiation check;
- a peer that never had anything stronger;
- a connection that a guard cannot see or cannot read, where the
  [threat model](docs/threat-model.md#what-the-current-guards-cover) says so;
- a change between two suites of the same level;
- peer identities that rest on classical signatures;
- a push back to an older version of PICR, once there is a newer one;
- an attacker who can write the pin file, change the clock of the host, or has
  taken over one of the peers;
- an attacker who prevents every strong session until the pin expires, or who
  fills the store with new identities, so that new peers get no pin;
- traffic analysis, and breaks of the cryptographic algorithms;
- audit events that were lost because the queue was full;
- a change of the pins that is not saved yet when the program crashes, is killed
  or ends in another way that loses it, as [when the guard
  saves](docs/design/pin-files.md#when-the-guard-saves) and the [limits of pin
  files](docs/design/pin-files.md#limits) say;
- a save that a power failure undoes or damages, in the cases that those limits
  name;
- a refusal that an attacker causes by blocking the strong suites, and an honest
  peer that is refused because it has really become weaker.

Report a fault in libp2p, TLS, QUIC or a language to its own project. Report it
here too when PICR uses that part wrongly.

## Before you rely on it

- **A refusal can hit an honest peer,** for example one that went back to an older
  version. You can [only log weaker
  sessions](docs/design/learned-pin-default-enforcement.md) at first, and reset the
  pin of a peer after you have asked its operator.
- **Keep the pins over a restart,** in a folder that nobody else can write. The
  guards [can do that by themselves](docs/design/pin-files.md). The checksum of a
  pin file shows damage. It does not show a change on purpose or an old copy.
- **Wrap every security protocol and every transport of the host.** What the guard
  does not see, it does not protect.
- **Without a guard,** with only a core, the host needs a clock that does not go
  back, and has to save the pins and read the audit events itself. The [checklist
  of the integration guide](docs/integration-guide.md#6-conformance-checklist) has
  every point.

## Known dependency disclosure

The December 2026 lockfiles contain four crates that RustSec lists as
unmaintained. The advisories name no patched versions.

- `picr-demo` enables round-3 Kyber1024 in `snow`. This brings in
  [pqcrypto-kyber 0.8.1](https://rustsec.org/advisories/RUSTSEC-2024-0381.html),
  [pqcrypto-traits 0.3.5](https://rustsec.org/advisories/RUSTSEC-2026-0162.html)
  and [pqcrypto-internals 0.2.11](https://rustsec.org/advisories/RUSTSEC-2026-0163.html).
  Only the demo enables this feature. Round-3 Kyber differs from FIPS 203 ML-KEM.
- On Linux the Rust guard pulls in
  [paste 1.0.15](https://rustsec.org/advisories/RUSTSEC-2024-0436.html)
  through `netlink-packet-core` and `if-watch` in the libp2p TCP and QUIC
  dependencies.

These advisories concern maintenance. They identify no specific exploit
in PICR.
