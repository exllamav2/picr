# PICR Go and Rust interop check

This directory contains a loopback-only interop harness for the two PICR
learned-floor guards:

- `impl/picr-libp2p-go`, using go-libp2p v0.52.0
- `impl/picr-libp2p-rs`, using rust-libp2p 0.57.1

The harness uses real libp2p TCP connections, real Noise or TLS handshakes,
and real yamux setup. It does not simulate the negotiated security suite.

## What it shows

The script runs four checks:

1. A Go TLS listener accepts a connection from a Rust TLS dialer.
2. A Rust TLS listener accepts a connection from a Go TLS dialer.
3. After the first TLS run, the Go listener restarts with the same peer
   identity but offers only Noise. The Rust dialer restores its exported
   pin and must refuse the classical Noise session.
4. The same downgrade check in the other direction: the Rust listener
   keeps its identity and switches to Noise only, and the Go dialer must
   refuse.

For each TLS direction the script asserts that both sides:

- negotiated `/tls/1.0.0`;
- observed suite `0x11ec`, X25519MLKEM768;
- pinned the remote peer at post-quantum level 3; and
- produced audit events containing that suite.

For each downgrade the script asserts that the dialer:

- negotiated or attempted plain `/noise`, suite `0x001d`;
- kept the level 3 pin;
- emitted a `suite_weakened` finding with action `refuse`; and
- did not establish the connection.

The TLS suite is read from the completed TLS session: `CurveID` in Go and
`negotiated_key_exchange_group()` in rustls. It is not copied from local
configuration. Current Go and rustls defaults both prefer X25519MLKEM768,
so the expected group is `0x11ec`. If an operator disables hybrid key
exchange, for example with Go's `GODEBUG=tlsmlkem=0`, the honest result
will be a different group and this strict check will fail.

This harness does not test PICR offer binding. Neither libp2p stack has a
PICR offer carrier or verification result yet, so both guards honestly
report `binding_verified` as false.

## How to run

From the repository root:

```sh
./tools/interop/run.sh
```

The script can also be run from another working directory because it finds
the repository root relative to itself. It builds the two small interop
programs, runs all four scenarios, prints every JSON line produced by both
programs, and exits nonzero on the first failed assertion or process error.

Set `CARGO_TARGET_DIR` before running the script to choose where Cargo
writes build artifacts:

```sh
CARGO_TARGET_DIR=/tmp/my-picr-target ./tools/interop/run.sh
```

The default is `/tmp/picr-interop-target`. The script sets Cargo's dev
profile debug level to zero by default so the large Rust dependency tree
uses less temporary disk. Runtime keys and pins are written to a fresh
temporary directory that is removed when the run ends. The Go binary is
also temporary. Rust dependency artifacts remain in the selected Cargo
target directory so repeated runs are fast.

## Requirements

- a POSIX-like shell and `mktemp`
- Python 3.10 or newer
- Go 1.26 or newer
- Rust 1.88 or newer and Cargo
- network access on the first build if the Go modules or crates are not
  already cached
- loopback TCP availability

The check only listens on `127.0.0.1` and only dials the loopback listener
started by the same scenario. Every helper process has an internal timeout,
and the Python harness applies its own wait limits. On failure or normal
completion the harness terminates any child processes it still owns.

## Output format

Each program prints JSON Lines. A `ready` line contains the peer id and a
loopback multiaddr ending in `/p2p/<peer>`. Each `audit` line is one PICR
audit event. A `summary` line contains the connected or refused outcome,
the security protocol, the observed suite, and the pin for the remote peer.

Pins are persisted in a simple text format shared by the two helper
programs. The first line is `picr-pins-v1`. Each later line is:

```text
<peer id> <level> <binding 0 or 1> <last refreshed unix time>
```

This format is only a test harness persistence mechanism. It is not a PICR
wire format or a required host storage format.
