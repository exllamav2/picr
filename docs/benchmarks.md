# What PICR costs

The times are medians or averages of at least five runs on one computer: AMD Ryzen 5 5600X
with 6 cores, Linux 7.3.6, Rust 1.100.1, Go 1.27.4, Node 26.13.1, Python 3.15.2. A normal
desktop ran beside it and left the processor about 85 % idle. Measured on 25 December 2026
at commit `5e5c5683`. Your computer has other times, but the relations should be similar.
[Run them yourself](#run-them-yourself).

## A whole connection

From the dial until the dialer can open streams, in go-libp2p 0.52.0. Both nodes run on
the same computer, so no time goes into the network.

| | go-libp2p alone | With the guard | With the negotiation check |
| --- | ---: | ---: | ---: |
| TLS over TCP | 1.00 ms | 1.05 ms | 1.30 ms |
| Noise over TCP | 1.09 ms | 1.09 ms | |
| QUIC | 1.22 ms | 1.32 ms | |

For Noise the guard costs nothing that we could measure, and for TLS about 0.05 ms. For
QUIC the runs with the guard took from 1.21 to 1.49 ms, so the 0.10 ms in the table are not
certain. The negotiation check adds another 0.25 ms to TLS.

## One session in the pin store

How long the store takes to judge a session, in microseconds, when it has 100,000 pins:

| | Rust | Go | JavaScript | Python |
| --- | ---: | ---: | ---: | ---: |
| A known peer, accepted | 0.07 | 0.07 | 0.33 | 2.6 |
| A known peer, weaker, refused | 0.05 | 0.18 | 0.13 | 2.1 |
| A new peer, gets a pin | 0.11 | 0.32 | 0.46 | 5.2 |

With 100,000 pins the store takes at most about twice as long as with 1,000. The largest
difference is a known peer in JavaScript, 0.33 instead of 0.16 microseconds. The longest
time in the table, 5.2 microseconds, is 0.5 % of a connection of one millisecond.

A full store does not search for a free place each time. It knows when the next pin can
expire, and until then a new peer costs less than a microsecond in Rust and in Go. When
pins have expired, the next new peer removes them all at once. That takes 3.3 ms in Rust
and 19 ms in Go if all 100,000 have expired.

## The pin file

| | Rust | Go | JavaScript | Python |
| --- | ---: | ---: | ---: | ---: |
| Save 1,000 pins | 6.0 ms | 6.1 ms | 7.5 ms | 6.6 ms |
| Save 100,000 pins | 200 ms | 240 ms | 160 ms | 276 ms |
| Open with 1,000 pins | 2.1 ms | 2.5 ms | 18 ms | 15 ms |
| Open with 100,000 pins | 231 ms | 273 ms | 1,659 ms | 1,616 ms |
| Memory for a pin, of 100,000 | 127 bytes | 114 bytes | 117 bytes | 300 bytes |

The file was on a SATA SSD, on btrfs on an encrypted disk. A save waits until the disk has
the new file, so with few pins that wait takes most of the time. It runs in the background,
and no connection waits for the disk. A guard with very many pins stands still for a moment
while it copies them, [18 ms in Go](design/pin-files.md#locks) with 100,000 pins. An open
runs once, before the node listens. With many pins it takes longer than a save, because it
checks that every key is a peer ID in base58. [Pin files](design/pin-files.md) says when a
guard saves.

## Offers

Only a transport that binds offers needs these, such as the [experimental Noise
profile](../spec/bp-t-noise.md). In nanoseconds:

| | Rust | Go |
| --- | ---: | ---: |
| Offer with 4 suites: write | 20 | 22 |
| Offer with 4 suites: read | 22 | 24 |
| Offer with 16 suites: write | 69 | 81 |
| Offer with 16 suites: read | 67 | 107 |
| Check the selected suite against both offers | 17 | 18 |

## Run them yourself

Close other programs first. A busy computer can show times that are several times too long.
Over TCP, one connection can also take a second longer than the others, with a guard or
without: the benchmark connects the same two ports again at once, and then the first packet
can get lost. This was so in 3 of our 25 runs, so compare medians.

| What | Folder | Command |
| --- | --- | --- |
| A whole connection | `impl/picr-libp2p-go` | `go test -run '^$' -bench Connect -benchtime 500x -count 5` |
| Pin store and offers, Rust | `impl` | `cargo run --release -p picr-core --example bench` |
| Pin store and offers, Go | `impl/picr-go` | `go test -run '^$' -bench . -benchmem -count 5` |
| Pin store, JavaScript | `impl/picr-js` | `node bin/bench.ts` |
| Pin store, Python | `impl/picr-py` | `python3 -m tests.bench` |
| Pin file, Rust | `impl/picr-libp2p-rs` | `cargo run --release --example bench` |
| Pin file, Go | `impl/picr-libp2p-go` | `go test -run '^$' -bench PinFile` |
| Pin file, JavaScript | `impl/picr-libp2p-js` | `node --expose-gc test-support/bench.ts` |
| Pin file, Python | `impl/picr-libp2p-py` | `python3 tests/bench.py` |

The pin file is in the temporary folder of the system. `TMPDIR` chooses another disk.

## What the numbers do not say

- **Nothing here crossed a network.** The check needs up to two more round trips. How many
  depends on the two implementations, see [the cost of the
  check](../tools/interop/README.md#cost).
- **Only Go has numbers for a whole connection.** The other guards do the same work for each
  session: ask the transport for its suite, ask the pin store, and close the connection or not.
- **They come from one computer and one night.** A change of a few percent means nothing.

