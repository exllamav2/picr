# Security policy

## Status

PICR is early research software, not a supported production security
product. This policy describes the December 2026 prototype state. The
specification is still a draft, the libp2p integrations are prototypes,
no independent outside security review has happened, and no upstream
libp2p stack currently carries PICR offers by default. The experimental
Go Noise constructor adds carriage between participating peers. Do not
deploy this as the only protection for production traffic.

The implementation-current security model is documented in
[docs/threat-model.md](docs/threat-model.md). That file states what the
code detects, what it cannot detect, which transports each guard covers,
and which host obligations are security-critical.

## Reporting

Report suspected vulnerabilities privately through [GitHub private
vulnerability reporting](https://github.com/exllamav2/picr/security/advisories/new).
If that private channel is not enabled, open only a minimal public issue
asking for a private contact; do not include exploit details, traffic
captures, private keys, or victim peer identifiers in that public issue.

The volunteer maintainer target is to acknowledge a complete report within
14 days and to publish a fix, mitigation, or reasoned non-vulnerability
assessment within 90 days. These are response targets for this research
project, not a paid service-level commitment. There is currently no paid
bounty program. Reports are still useful, especially for concrete
violations of the documented model.

A useful report includes:

- the commit hash and language port or guard affected;
- whether the issue is in core negotiation, pin-store behavior, a libp2p
  adapter, test vectors, or test tooling;
- the exact security property broken;
- a minimal reproduction or failing test;
- whether the issue requires endpoint compromise, local storage writes,
  or another condition outside the documented attacker model.

## In scope

Examples of issues that are security-relevant for this repository include:

- `verify` accepting a session whose negotiated suite differs from what
  the authenticated offers imply;
- two peers that both run the experimental negotiation check accepting a
  connection whose security protocol does not follow from their two lists;
- malformed offer input causing incorrect acceptance, panic, uncontrolled
  allocation, or inconsistent behavior across the Rust, Python, Go, and
  TypeScript ports;
- unauthenticated sessions writing per-peer pin state, or not being held
  against the pins of the peer that they claim;
- a guard using the dialed address rather than the authenticated peer
  identity;
- a guard reporting the configured or offered suite instead of the suite
  that actually ran;
- refusal verdicts not preventing normal muxer or application use on a
  covered transport;
- pin restore, export, reset, expiry, capacity, or aliasing behavior that
  violates the documented store semantics;
- one port accepting behavior another port rejects on the shared vectors
  or differential traces.

## Out of scope or already documented

The following are important, but they are documented limitations rather
than new vulnerabilities by themselves:

- first-contact downgrade attacks, unless both peers run the experimental
  negotiation check;
- honest peers that never supported stronger cryptography;
- the absence of PICR offer carriage in current upstream libp2p stacks;
- unguarded WebRTC/WebTransport/QUIC paths where the relevant guard
  documents them as uncovered;
- classical rather than post-quantum peer identity;
- movement between suites at the same PQ level;
- pin-storage tampering, non-monotone host clocks, endpoint compromise,
  traffic analysis, and cryptographic primitive breaks;
- documented audit delivery limits, including loss when a bounded audit
  queue is full in the Go, Rust and JavaScript guards, and reliance on
  host logging in Python;
- the documented availability trade-off of learned-pin refusal, whether
  left at the default or further tightened by an operator;
- vulnerabilities in upstream libp2p, TLS, QUIC, Node, Python, Go, or
  Rust dependencies. Those should also be reported upstream; a report
  here is appropriate when this repository integrates or interprets the
  dependency incorrectly.

## Operational warning

The default pin policy refuses an observable session below an
authenticated peer's live learned level (`on_weakened = Refuse`), also
when its offers were bound and verified. A verified binding covers only
the suites its offers list: the experimental
[Go Noise profile](spec/bp-t-noise.md) verifies classical Noise without
authenticating the earlier choice between TLS and Noise.
A static pin or global floor also refuses a session below its level.

The default action for both `SuiteUnknown` and `BindingLost` is `Log`.
For measurement, a host can also choose `on_weakened = Log`.

- An unknown suite id or a missing result on a measurable path counts
  as level 0. For an authenticated peer with a live positive learned
  pin, this also triggers `SuiteWeakened` and refusal by default.
- If the transport class cannot report a suite, an authenticated
  session emits `SuiteUnknown` and `TransportUnobserved`. Global and
  static floors still apply. The store skips the learned record, so
  this observation cannot trigger weakening, refresh or expiry.

Before relying on either posture, read the trade-offs in
`docs/threat-model.md`, `docs/design/learned-pin-default-enforcement.md`,
and the integration guide. Default blocking can deny service to a peer
that honestly rolls back or whose transports differ; the operator escape
is a deliberate log-only policy or a peer reset after verification. A
host must also persist pins, protect that storage, use a monotone clock,
drain audit events, and ensure every enabled transport is actually
observed; otherwise the effective protection is weaker than the API
shape suggests.

The snapshot CRC detects accidental damage. It provides no authenticity
or rollback protection. Use a trusted directory and one writer per path.
[Snapshot handling](docs/integration-guide.md#5-keep-the-pins-over-a-restart) covers
links, load failures and recovery.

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
