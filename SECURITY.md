# Security policy

## Status

PICR is early research software, not a supported production security
product. This policy describes the December 2026 prototype state. The
specification is still a draft, the libp2p integrations are prototypes,
no independent outside security review has happened, and no upstream
libp2p stack currently carries PICR offers. Do not deploy this as the
only protection for production traffic.

The implementation-current security model is documented in
[docs/threat-model.md](docs/threat-model.md). That file states what the
code detects, what it cannot detect, which transports each guard covers,
and which host obligations are security-critical.

## Reporting

Report suspected vulnerabilities privately through the repository's
GitHub Security tab. If no private reporting channel is available there,
open only a minimal public issue asking for a private contact; do not
include exploit details, traffic captures, private keys, or victim peer
identifiers in that public issue.

There is currently no paid bounty program and no promised response or
remediation deadline. Reports are still useful, especially for concrete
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
- malformed offer input causing incorrect acceptance, panic, uncontrolled
  allocation, or inconsistent behavior across the Rust, Python, Go, and
  TypeScript ports;
- unauthenticated sessions reading or writing per-peer pin state;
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

- first-contact downgrade attacks;
- honest peers that never supported stronger cryptography;
- the absence of PICR offer carriage in current upstream libp2p stacks;
- unguarded WebRTC/WebTransport/QUIC paths where the relevant guard
  documents them as uncovered;
- classical rather than post-quantum peer identity;
- movement between suites at the same PQ level;
- pin-storage tampering, non-monotone host clocks, endpoint compromise,
  traffic analysis, and cryptographic primitive breaks;
- documented audit delivery limits, including loss when a bounded audit
  queue is full or growth of the Rust prototype queue when a host never
  drains it;
- the documented availability trade-off of learned-pin refusal, whether
  left at the default or further tightened by an operator;
- vulnerabilities in upstream libp2p, TLS, QUIC, Node, Python, Go, or
  Rust dependencies. Those should also be reported upstream; a report
  here is appropriate when this repository integrates or interprets the
  dependency incorrectly.

## Operational warning

The default pin policy refuses a live pinned-peer suite weakening
(`on_weakened = Refuse`). Unknown-suite and binding-loss findings still
log by default, and a measurement or migration deployment can explicitly
opt back into log-only learned weakening with `on_weakened = Log`. Static
pins and nonzero global floors always refuse. Before relying on either
posture, read the trade-offs in `docs/threat-model.md`,
`docs/design/learned-pin-default-enforcement.md`, and the integration
guide. Default blocking can deny service to a peer that honestly rolls
back or whose transports differ; the operator escape is a deliberate
log-only policy or a peer reset after verification. A host must also
persist pins, protect that storage, use a monotone clock, drain audit
events, and ensure every enabled transport is actually observed;
otherwise the effective protection is weaker than the API shape suggests.
