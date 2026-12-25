# Contributing to PICR

PICR is research software. Corrections, doubts and attacks on the design are as
welcome as code. Please report a suspected vulnerability
[privately](SECURITY.md#reporting) and not in an issue.

## What helps most

1. **Attack the design.** What PICR lacks most is a review from outside. Start
   with the [threat model](docs/threat-model.md), the [rules of the pin
   store](spec/draft-v0.2.md#7-the-pin-store) and the [negotiation
   check](spec/bp-c-libp2p.md). A transcript in which a downgrade gets through
   becomes a test vector.
2. **Say what your protocol needs.** You maintain or use Noise, libp2p, QUIC,
   DTN/BPSec or an RPC of your own? Tell us what would have to change before you
   could use PICR.
3. **Formal methods.** There is a [small model](tools/formal/README.md) of the
   negotiation check and the learned pin, but no proof of the whole protocol.
   Experience with Tamarin or ProVerif is very welcome.
4. **Real networks.** All tests run on one computer, on Linux and partly on
   macOS and Windows. Reports from real networks, other systems and other
   versions of libp2p show what the tests cannot.
5. **Doubt the premise.** The [gap analysis](docs/research/gap-analysis.md) says
   why PICR exists. Tell us what it gets wrong.

## Changing something

The README of each package has the commands to build and test it.
[Testing](docs/testing.md) says which tool covers what, and the
[README](README.md#what-is-where) lists the folders.

A change to the rules or to the bytes on the wire starts in the specification.
It then goes into the shared vectors and into all four languages in the same
change. If the change is large, open an issue first.

Every week CI compares the versions in the lock files with the security notices
of the upstream projects (`tools/check_upstream_advisories.py`). If the job fails,
update the package. If the notice does not concern us, add it to
`tools/upstream_advisories.ignore` with the reason.

No "we solved X" without a demonstration. That goes for documents too.

## Test policy

New behaviour needs a test. Start a bug fix with a test that fails, if you can.
Behaviour that several languages share belongs in the shared vectors or in the
random traces. A test of an integration checks the effect, for example that the
connection is closed, and not only that nothing was thrown. Do not delete or
weaken a failing test to make a change pass.

## Ground rules

- The license is Apache-2.0. What you contribute is licensed the same way.
- Criticize ideas, not people.
