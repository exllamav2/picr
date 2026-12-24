# PICR cross-implementation interop check

This directory contains a loopback-only interop harness for three PICR
learned-floor guards:

- `impl/picr-libp2p-go`, using go-libp2p v0.52.0
- `impl/picr-libp2p-rs`, using rust-libp2p 0.57.1
- `impl/picr-libp2p-js`, using js-libp2p 3.5.6 on Node 26

Two more scripts cover the [pin files](#pin-files) and the experimental
[negotiation check](#negotiation-check). There, `impl/picr-libp2p-py`, using
py-libp2p 0.8.3, takes part as well.

The harness uses real libp2p TCP connections, real Noise or TLS handshakes,
and real yamux setup. It does not simulate the negotiated security suite.
The JavaScript helper is `impl/picr-libp2p-js/test-support/interop.ts`, and
the Python helper is `impl/picr-libp2p-py/tests/interop.py`. They are test
harness code, not an additional public API of the prototypes.

## What it shows

`interop_runner.py` runs seventeen checks.

Six first-use TLS checks cover both directions of every cross-implementation
pair:

1. Go TLS listener, Rust TLS dialer.
2. Rust TLS listener, Go TLS dialer.
3. Go TLS listener, JavaScript TLS dialer.
4. JavaScript TLS listener, Go TLS dialer.
5. Rust TLS listener, JavaScript TLS dialer.
6. JavaScript TLS listener, Rust TLS dialer.

Each TLS dialer has a [pin file](../../docs/design/pin-files.md). Checks 7
through 12 then restart the same listener identity with Noise only and start
the same dialer identity with its pin file:

7. Go Noise listener, Rust dialer.
8. Rust Noise listener, Go dialer.
9. Go Noise listener, JavaScript dialer.
10. JavaScript Noise listener, Go dialer.
11. Rust Noise listener, JavaScript dialer.
12. JavaScript Noise listener, Rust dialer.

In each case the dialer must refuse the classical Noise downgrade. The
next three checks exercise static-pin refusal without relying on learned
history:

13. A JavaScript dialer with a static level 3 pin refuses classical Noise
    from a Go listener.
14. A Rust dialer with a static level 3 pin refuses classical Noise from a
    JavaScript listener.
15. A Go dialer with a static level 3 pin refuses classical Noise from a
    Rust listener.

The last two checks cover enforcement by the listening side:

16. A Go listener with a pin file accepts a Rust TLS dialer.
17. The Go listener restarts with that file and refuses the same Rust dialer
    when it returns with Noise only.

The static-pin scenarios are representative cross-stack enforcement checks;
they are not a full pairwise matrix because static-pin behavior is local
policy evaluated after the authenticated Noise handshake and before muxer or
application use. The remote implementation affects the measurable security
handshake, not the local pin-store decision.

## TLS evidence and the JavaScript asymmetry

For a TLS connection between Go and Rust the script asserts that both
sides:

- negotiated `/tls/1.0.0`;
- observed suite `0x11ec`, X25519MLKEM768;
- pinned the remote peer at post-quantum level 3; and
- produced audit events containing that suite.

The same assertions apply to a JavaScript TLS dialer. On the tested Node
26 runtime the client TLS socket reports X25519MLKEM768, so the JavaScript
dialer observes `0x11ec` and pins level 3 exactly like Go and Rust.

A JavaScript TLS listener is different. Node 26 does not report the
key-exchange group on the server-side TLS socket: `getNegotiatedGroup()` is
absent and `getEphemeralKeyInfo()` returns null. The JavaScript listener
therefore must not invent suite evidence. For those sides the script
asserts instead that:

- the real `/tls/1.0.0` connection was established;
- `observed_suite` is null;
- no learned pin was created;
- the audit contains `transport_unobserved`; and
- the audit contains `suite_unknown` at the configured unknown-suite action.

The helper states this limit itself: its summary carries
`inbound_suite_observable`, which is false when the runtime's TLS socket has
no `getNegotiatedGroup()`. The script excuses missing evidence only for a
listener that reports false there. Once a Node release adds the method, the
JavaScript listener has to meet the same assertions as Go and Rust.

This is a Node 26 observability limit, not evidence that the server ran a
weaker group. It also means a JavaScript listener does not enforce learned
pins on inbound TLS, although global floors and static pins still apply.
The remote Go or Rust dialer still observes and pins the same connection
normally, which is what makes every subsequent downgrade scenario valid.

## Downgrade assertions

For each learned-pin downgrade the script asserts that the dialer:

- observed the negotiated `/noise` protocol, suite `0x001d`, before refusal;
- kept the level 3 pin;
- emitted a `suite_weakened` finding with action `refuse` for suite
  `0x001d`; and
- did not establish the connection.

For each static-pin scenario the script asserts that the dialer:

- observed the negotiated `/noise` protocol, suite `0x001d`, before refusal;
- emitted a `below_static_pin` finding with pinned level 3, actual level 0,
  and action `refuse`; and
- exited with the helper's PICR refusal exit code 2.

For the listener-side scenario the script asserts the same `suite_weakened`
refusal, `/noise` protocol, intact level 3 pin and exit code 2 on the Go
listener, and that the dialer did not refuse. The dialer finishes the Noise
handshake first, so whether it briefly sees a connection is not asserted.

The reported security protocol is connection evidence, not the configured
mode. On a successful TLS connection Go reads `ConnState().Security`, and
JavaScript reads the connection encryption protocol. Rust records the
protocol identifier selected during multistream upgrade negotiation because
rust-libp2p does not expose that identifier on the established connection.
During a downgrade the security protocol has been negotiated before the pin
store refuses the session, and all three guards surface that protocol in
their refusal path. The refused summaries therefore honestly report
`/noise`. If a failure happens before the protocol and peer are observed,
the summary reports JSON null for security.

The TLS suite is read from the completed TLS session: `CurveID` in Go,
`negotiated_key_exchange_group()` in rustls, and Node's TLS reporting APIs
through the JavaScript guard's feature detection. Plain Noise has a fixed
X25519 suite in each guard mapping. The helpers record completed-session
evidence independently of audit emission so classical sessions can be
measured even though level-0 evidence creates neither a pin nor an audit
event. The summary `observed_suite` is therefore either copied from an
audit event carrying that evidence or, when no audit event exists, taken
from the same completed-session suite measurement given to the guard. It is
never invented from the configured mode. Current Go, rustls, and Node
client defaults prefer X25519MLKEM768, so the expected observable TLS group
is `0x11ec`. If an operator disables hybrid key exchange, for example with
Go's `GODEBUG=tlsmlkem=0`, the honest result will be a different group and
this strict check will fail.

This harness does not test PICR offer binding. None of these libp2p stacks
carries and verifies a PICR offer on the wire yet, so all guards honestly
report `binding_verified` as false.

When a connection succeeds, the helpers coordinate shutdown with a
registration marker file. The listener writes the marker only after its
swarm has registered the connection. The dialer keeps the connection open
until that marker appears, and then removes it. The listener prints its
summary and exits when the marker is gone. So neither side can exit while the
other one is still setting up the connection on a loaded machine. The file is
harness synchronization only; it carries no protocol evidence. When the
helpers are run manually without `--registered-file`, they fall back to the
older brief wait for connection close.

`connected` does not prove that both peers can use the connection. A dialer can
have its connection before the listener has answered the muxer proposal, as in
rust-libp2p. So the scripts start the dialer with `--ping`. It then sends a
libp2p ping over the new connection, and `pinged` in its summary says whether the
answer came back. Every accepted connection of the three scripts needs that.

## Pin files

`pin_file_runner.py` checks that a node can move to another language and keep
its [pin file](../../docs/design/pin-files.md). The guards use their public
functions for the file, and the script reads it with `impl/picr-py`.

1. Each guard creates a file and learns the same peer over a hybrid key
   exchange. The file then has exactly this pin, with level 3.
2. Each guard opens a copy of each file and dials the peer, which now offers
   only plain Noise. The guard has to refuse because of the learned pin. The
   file must not change.
3. The same guard learns another peer. The file then has both pins, and the
   first one is as it was.
4. Each guard with an empty file accepts the peer over plain Noise. So it is
   the pin that makes the difference.

These are 24 lines of output for four languages, or 15 without Python. Python
learns over QUIC, because before version 3.15 it cannot see the group of a TLS
connection over TCP. The others learn over TLS.

## Negotiation check

`negotiation_runner.py` runs the EXPERIMENTAL check of
[`spec/bp-c-libp2p.md`](../../spec/bp-c-libp2p.md) between every two of the
four implementations, in both directions. The peers have no pins. They support
TLS and then Noise, unless the table says something else.

| Case | Situation | Expected result |
| --- | --- | --- |
| `honest` | Both peers run the check. | TLS. Both peers count a verified check. |
| `noise-only-listener` | Both peers run the check. The listener supports only Noise. | Noise. Both peers count a verified check, because this is an honest choice. |
| `unchecked-listener`, `unchecked-dialer` | One peer does not run the check. | TLS. The other peer counts an absent check. |
| `attacked` | Both peers run the check. The proxy of [`tools/mitm`](../mitm/README.md) removes TLS from the plaintext negotiation. | Both peers refuse the connection and give the same reason. Neither peer makes a pin. |
| `attacked-unchecked-listener`, `attacked-unchecked-dialer` | The same attack, but one peer does not run the check. | Noise. The connection is accepted, and the other peer counts an absent check. This is the limit of the check: it needs both peers. |

For each peer, the script compares the outcome, the security protocol, the
remote peer id, the three counters of the check and the exit code. The dialer of
an accepted connection has to get its ping back, because after a verified check
the muxer negotiation continues where the check ended. For a refusal the script
also compares the reason, which has the same text in every implementation.

js-libp2p 3.5.6 rejects the TLS certificates of py-libp2p 0.8.3, with and
without PICR. It reads only the first extension of a certificate, and
py-libp2p puts the extension with the peer's key after two others. So
JavaScript and Python are combined only in the cases that end with Noise. That
leaves 78 connections, or 42 without Python.

### Cost

`round_trips.py` measures how much later a connection is ready. A proxy between
two helpers holds back all data for 0.2 seconds in each direction. These are
the extra round trips with the check, measured on 24 December 2026:

| Dialer | Dialer is ready later by | Listener is ready later by |
| --- | --- | --- |
| Go or JavaScript | 2, or 1 when the listener is Rust or Python | 1 |
| Rust | 1 | 1 |
| Python | 0 | 0 |

The exchange itself takes one round trip. Go and JavaScript can select the
muxer inside the security handshake. The check needs a later choice, which
costs them the second one. A Python dialer waits for the listener's
multistream-select header before it proposes a muxer. With the check, the
muxer negotiation continues with the header that the exchange read, so the
exchange takes the place of that wait. A connection without the check takes a
dialer between 1 and 5 round trips in the same setup.

The script is not part of `run.sh`. It needs the installed JavaScript
dependencies and the two programs. `--python-bin` adds Python. It measures
Noise, which every pair supports.

```sh
(cd impl/picr-libp2p-js && npm ci --ignore-scripts)
(cd impl/picr-libp2p-go && go build -o /tmp/picr-interop-go ./cmd/picr-interop)
(cd impl/picr-libp2p-rs && cargo build --example interop)
python3 tools/interop/round_trips.py --go-bin /tmp/picr-interop-go \
    --rust-bin impl/picr-libp2p-rs/target/debug/examples/interop
```

## Browser check

`browser/runner.mjs` runs the JavaScript guard in headless Chromium against
two Go nodes from `impl/picr-libp2p-go/cmd/picr-browser`. Four checks run:

1. A WebSocket connection with Noise passes the negotiation check, which both
   sides require.
2. A WebTransport connection is accepted under the default policy. A browser
   cannot say which key exchange ran, so the session is unobservable: it is
   counted, and it teaches no pin.
3. With a global floor of 1 the guard refuses the same connection
   (`BelowGlobalFloor`).
4. With a static pin of 3 it refuses it too (`BelowStaticPin`).

esbuild bundles `browser/app.ts`, ordinary application code, without a
replacement for any Node module. So the check also shows that the main entries
of `picr-js` and `picr-libp2p-js` load in a browser.

js-libp2p refuses to dial loopback and `ws` addresses from a browser unless the
gater of the application has a `denyDialMultiaddr`. The check needs such
addresses, so it passes one to `guardedGater`.

```sh
(cd impl/picr-js && npm ci --ignore-scripts)
(cd impl/picr-libp2p-js && npm ci --ignore-scripts)
(cd tools/interop/browser && npm ci --ignore-scripts)
CHROME_PATH=/usr/bin/google-chrome node tools/interop/browser/runner.mjs
```

`CHROME_PATH` names an installed Chrome or Chromium. Without it the script uses
the browser that `npx playwright install chromium` downloads. The browser gets
an empty profile in a new folder below `PICR_TEST_DISK` (default: the temporary
directory of the system), and the folder is deleted at the end.

## How to run

From the repository root:

```sh
./tools/interop/run.sh
```

The script can also be run from another working directory because it finds
the repository root relative to itself. It builds the Go and Rust interop
programs, installs the locked JavaScript dependencies with
`npm ci --ignore-scripts`, runs all seventeen scenarios, prints every JSON
line produced by the programs, and exits nonzero on the first failed
assertion or process error. Then it runs the checks of the pin files and the
negotiation check. These parts print one line for each check, and all output
of a check that fails.

Python takes part when `PICR_INTEROP_PYTHON` names a Python interpreter that
has py-libp2p. Otherwise the script says that Python is left out:

```sh
python3 -m venv /tmp/py-libp2p
/tmp/py-libp2p/bin/python -m pip install libp2p==0.8.3 aioquic==1.9.3
PICR_INTEROP_PYTHON=/tmp/py-libp2p/bin/python ./tools/interop/run.sh
```

Set `CARGO_TARGET_DIR` before running the script to choose where Cargo
writes build artifacts:

```sh
CARGO_TARGET_DIR=/tmp/my-picr-target ./tools/interop/run.sh
```

The default is `impl/picr-libp2p-rs/target/interop` in the repository. The script sets Cargo's dev
profile debug level to zero by default so the large Rust dependency tree
uses less temporary disk. Runtime keys and pins are written to a fresh
temporary directory that is removed when the run ends. The Go binary is
also temporary. The Rust executable path is taken from Cargo's JSON
compiler artifact report rather than assumed from the target directory
layout. The final example is rebuilt with a per-run rustc metadata value so
a stale or replaced persistent output is not reused. Dependency artifacts
remain in the selected Cargo target directory so repeated runs stay fast.

## Requirements

- a POSIX-like shell and `mktemp`
- Python 3.10 or newer
- Go 1.26 or newer
- Rust 1.88 or newer and Cargo
- Node.js 26.5 or newer and npm
- network access on the first build if the Go modules, crates, or npm
  packages are not already cached
- loopback TCP availability

The check only listens on `127.0.0.1` and only dials the loopback listener
started by the same scenario. Every helper process has an internal timeout,
and the Python harness applies its own wait limits. On failure or normal
completion the harness terminates any child processes it still owns.

## Output and files

Each program prints JSON Lines on stdout. A `ready` line contains the peer
id and a loopback multiaddr ending in `/p2p/<peer>`. Each `audit` line is
one PICR audit event. A `summary` line contains the connected or refused
outcome, the security protocol or null, the observed suite or null, the
learned pin for the remote peer, and the counters of the negotiation check
in `negotiation`. The option `--negotiation-check` turns the check on.
Startup and unexpected runtime failures are reported as an `error` JSON line
where the helper can still reach stdout.

Helper exit codes are part of the harness contract. Exit 0 means the
helper completed and printed its summary, including a non-PICR handshake
failure reported as data. Exit 2 means PICR refused the authenticated
session. Exit 1 means helper usage, startup, timeout, or unexpected
runtime failure.

All helpers use the same Ed25519 libp2p private-key protobuf encoding
for their key files, so a peer identity can move between implementations. The
checks of the pin files do that.

`--pins-file` names the [pin file](../../docs/design/pin-files.md) of the
helper's guard. The helper creates a missing file, opens the guard with it, and
closes the guard at the end. A real node must not create a missing file at
every start.
