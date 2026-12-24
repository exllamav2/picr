# impl

The code of PICR: a core in four languages, a guard for each libp2p stack, and
a demo. To protect a node, start with [Add PICR to a
node](../docs/add-picr-to-a-node.md).

| Folder | What it is | Needs |
|---|---|---|
| [`picr-core`](picr-core/README.md) | The core in Rust. The other three follow it. | Rust 1.88 |
| [`picr-go`](picr-go/README.md) | The core in Go | Go 1.22 |
| [`picr-js`](picr-js/README.md) | The core in TypeScript | Node 26 |
| [`picr-py`](picr-py/README.md) | The core in Python | Python 3.11 |
| [`picr-libp2p-rs`](picr-libp2p-rs/README.md) | The guard for rust-libp2p 0.57.1 | Rust 1.88 |
| [`picr-libp2p-go`](picr-libp2p-go/README.md) | The guard for go-libp2p 0.52.0 | Go 1.26 |
| [`picr-libp2p-js`](picr-libp2p-js/README.md) | The guard for js-libp2p 3.5.6 | Node 26.5 |
| [`picr-libp2p-py`](picr-libp2p-py/README.md) | The guard for py-libp2p 0.8.3 | Python 3.11 |
| [`picr-demo`](picr-demo/README.md) | Ten scenes on a Noise handshake, with and without an attacker | Rust 1.88, a C compiler |

The cores have no dependencies outside the standard library of their language.

## What a core does

A core contains no cryptography and opens no connection. The transport runs the
handshake and asks the core two questions before the first byte of application
data:

1. **Did this handshake choose the suite that both offers call for?**
   `verify_binding` takes both offers and the suite that ran. It returns a
   `VerifiedBinding`, or an error, and then the host ends the handshake. The
   offers must come from inside the authenticated handshake. The core cannot
   check that.
2. **Is this session weaker than what the same peer ran before?**
   `PinStore::observe` takes the authenticated peer and the session. It returns
   accept or refuse, and the events for the audit log.

Before a dial, `required_pq_level` and `binding_expected` tell the host what to
insist on. The names here are those of Rust. The other languages use the same
words in their own spelling, such as `VerifyBinding` in Go and `verifyBinding`
in TypeScript.

A session says what the host knows about one handshake: `bound` with the result
of the check, `unbound` with the suite that ran, or `unobservable` when this
transport can never tell. [Typed session
evidence](../docs/design/typed-evidence.md) has the reasons. The [integration
guide](../docs/integration-guide.md) shows where the calls go in a transport.

## Modules

All four cores have the same modules:

| Module | Contents |
|---|---|
| `suite` | Suite ids, which are the IANA numbers of the TLS groups, and the registry with their post-quantum levels |
| `offer` | The offer and its encoding |
| `nego` | The negotiation check |
| `pin` | The pin store with its policy, findings and audit events |
| `persist` | Pin files |

## Four languages, one behaviour

Every core runs the shared cases in
[`tests/vectors/`](../tests/vectors/README.md). `tools/difftest.sh` also lets Go,
TypeScript and Python repeat random histories from the Rust core. If two cores
give different answers, that is a bug. Until it is fixed, Rust counts.

## Run the tests

From this folder:

```sh
cargo test                                               # picr-core and picr-demo
(cd picr-go && go test ./...)
(cd picr-js && node --test)
(cd picr-py && python3 -m unittest discover -s tests)
(cd picr-libp2p-rs && cargo test)
(cd picr-libp2p-go && go test ./...)
(cd picr-libp2p-js && npm ci --ignore-scripts && node --test)
```

The tests of the Python guard need a virtual environment; [its
README](picr-libp2p-py/README.md#running-the-tests) has the commands.
[Testing](../docs/testing.md) lists the checks that cover more than one package.
