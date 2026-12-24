# Nodes of all four languages together

This tool connects go-libp2p, rust-libp2p, js-libp2p and py-libp2p nodes with each
other. Each one has its PICR guard, and the tool checks what the guards see, learn
and refuse. The TCP connections, the TLS and Noise handshakes and the muxers are
real. Everything runs on one computer, over loopback.

| Guard | Tested with |
|---|---|
| `impl/picr-libp2p-go` | go-libp2p v0.52.0 |
| `impl/picr-libp2p-rs` | rust-libp2p 0.57.1 |
| `impl/picr-libp2p-js` | js-libp2p 3.5.6 on Node 26 |
| `impl/picr-libp2p-py` | py-libp2p 0.8.3 |

## Run it

From the root of the repository:

```sh
tools/interop/run.sh
```

This builds the helper programs, installs the locked JavaScript packages and runs
the checks for [pins](#pins), [pin files](#pin-files) and the [negotiation
check](#negotiation-check). If a check fails, the script prints the output of the
two programs and ends with an error. The [cost of the check](#cost) and the
[browser](#browser-check) have scripts of their own.

It needs Go 1.26, Rust 1.88, Node 26.5 and Python 3.11, or newer ones, a C compiler
and a POSIX shell. The first build needs the network, if the packages are not in a
cache yet.

Python nodes take part when `PICR_INTEROP_PYTHON` names a Python that has py-libp2p:

```sh
python3 -m venv /tmp/py-libp2p
/tmp/py-libp2p/bin/python -m pip install libp2p==0.8.3 aioquic==1.9.3
PICR_INTEROP_PYTHON=/tmp/py-libp2p/bin/python tools/interop/run.sh
```

Cargo builds in `impl/picr-libp2p-rs/target/interop`. `CARGO_TARGET_DIR` names
another folder. Keys and pins are in a temporary folder, which is deleted at the
end.

## Pins

Go, Rust and JavaScript take part in these 17 checks:

| Checks | What has to happen |
|---|---|
| `a`, `b`, `e` to `h` | Every pair connects for the first time, in both directions, over TLS. Each side sees X25519MLKEM768 (`0x11ec`) and learns a pin of level 3, except a JavaScript listener. |
| `c`, `d`, `i` to `l` | The listener comes back with Noise only, and the dialer with its [pin file](../../docs/design/pin-files.md). The dialer sees X25519 (`0x001d`) and refuses with `SuiteWeakened`. The pin stays as it is. |
| `m`, `n`, `o` | A dialer with a static pin of level 3 refuses a listener that has only Noise (`BelowStaticPin`): JavaScript to Go, Rust to JavaScript, and Go to Rust. |
| `p`, `q` | A Go listener learns a Rust dialer over TLS, starts again with its pin file, and refuses the dialer when it comes back with Noise only. |

- **The suite comes from the finished session**, never from the configuration:
  `CurveID` in Go, `negotiated_key_exchange_group()` in rustls and
  `getNegotiatedGroup()` in Node. So the checks fail on a machine where the hybrid
  group is turned off, for example with `GODEBUG=tlsmlkem=0`.
- **Node 26 names the group only to the client.** A JavaScript listener therefore
  has an unobservable TLS session (`transport_unobserved`) and learns no pin. The
  other side sees the group of the same connection. The JavaScript program says so
  itself, with `inbound_suite_observable: false`. If a new Node can name the group,
  it says `true`, and the script expects a pin there too.
- **An accepted connection has to carry data.** A dialer can have its connection
  before the listener has answered the muxer proposal, as in rust-libp2p. So the
  dialer sends a libp2p ping, here and in the two parts below, and the answer has to
  come back.
- **A static pin does not depend on the other side's language**, so three pairs are
  enough.
- **Nobody sends PICR offers here.** No stock libp2p transport carries them.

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
py-libp2p puts the extension with the peer's key after two others. A [fix is
merged](https://github.com/libp2p/js-libp2p/pull/3805), but 3.5.6 does not have
it. So JavaScript and Python are combined only in the cases that end with Noise.
That leaves 78 connections, or 42 without Python. With the fix put in by hand,
the cases with TLS passed as well on 24 December 2026.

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

## The helper programs

| Language | Program |
|---|---|
| Go | [`cmd/picr-interop`](../../impl/picr-libp2p-go/cmd/picr-interop) |
| Rust | [`examples/interop.rs`](../../impl/picr-libp2p-rs/examples/interop.rs) |
| JavaScript | [`test-support/interop.ts`](../../impl/picr-libp2p-js/test-support/interop.ts) |
| Python | [`tests/interop.py`](../../impl/picr-libp2p-py/tests/interop.py) |

They are for tests and no public API. All four print the same kind of output and take
the same options, except that the Python one has no static pins and no log-only mode.
They use only the address `127.0.0.1`, and a program that waits too long ends by
itself.

The output is one JSON object in each line:

| `type` | Contents |
|---|---|
| `ready` | The peer ID and the address of a listener |
| `audit` | One audit event of the guard |
| `summary` | Whether the node connected or refused, the security protocol, the suite that ran, the pin of the other peer, the counters of the negotiation check, and whether the ping came back. A value that the node did not see is `null` or missing. |
| `error` | A program that could not start or failed otherwise |

A program ends with 0 when it has reported its session, also when the handshake
failed without PICR, with 2 when PICR refused, and with 1 for any other error.

- `--pins-file` names a [pin file](../../docs/design/pin-files.md). The program
  creates it when it is missing. A real node must not do that at every start.
- `--negotiation-check` turns on the negotiation check.
- `--ping` makes a dialer send a ping over the new connection. `pinged` in its
  summary says whether the answer came back.
- `--registered-file` names a file with which the two programs wait for each other, so
  that neither ends while the other still sets up the connection.
- The key files have the same format in all languages, so a peer can move from one
  language to another.
