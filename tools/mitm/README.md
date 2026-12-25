# A downgrade attack between real nodes

This tool puts an attacker between a go-libp2p node and a rust-libp2p node. Both
support TLS with X25519MLKEM768. The attacker removes TLS from the plaintext
negotiation, and the two end up with classical Noise. The tool then checks what
the PICR guard makes of it: with a pin from an earlier session, on first contact,
and with the [negotiation check](../../spec/bp-c-libp2p.md).

The nodes, their handshakes and the negotiation are real. Everything runs on one
computer, over loopback.

## Run it

From the root of the repository, with Go 1.26, Rust 1.88, Python 3.11 and a C
compiler:

```sh
tools/mitm/run.sh
```

This builds the two helper programs of [`tools/interop`](../interop/README.md) and
runs 70 cases. It ends with:

```text
cases passed: 70/70
all mitm checks passed
```

CI runs the same command. `reproduce.sh` calls it too and takes no arguments.

| Variable | Use |
|---|---|
| `PICR_MITM_RUNS` | How often the two control cases run. The default is 20. Use a smaller number only to try something out. |
| `PICR_MITM_OUT_DIR` | The folder for the results, instead of `tools/mitm/out` |
| `CARGO_TARGET_DIR` | The build folder of Cargo |

## The attack

Two libp2p nodes choose their security protocol in plaintext, with
multistream-select. `multistream_strip.py` sits between them and plays the other
node to each:

1. To the dialer it answers `na` for `/tls/1.0.0` and accepts `/noise`.
2. To the listener it proposes `/noise`.
3. From then on it passes on every byte as it is.

The Noise handshake runs between the two real nodes. The attacker has no key of
either one and cannot read or change the session. It only chose the protocol, and
anybody on the path can do that.

The proxy is made for this test only. It listens on a loopback address, connects
to a loopback address, handles one connection and ends. It refuses to start with
any other address.

## The cases

| Case | Runs | What has to happen |
|---|---|---|
| `control` | 20 in each direction | No attacker. The nodes use TLS with X25519MLKEM768 (`0x11ec`). The dialer accepts, has no finding and learns a pin of level 3. |
| `strip` | 1 in each direction | The dialer has the pin of the first control run, and the attacker removes TLS. The session is Noise with X25519 (`0x001d`). The guard finds `SuiteWeakened{pinned:3,actual:0}` and closes the connection before the muxer starts. |
| `strip-guard-off` | 1 in each direction | The same attack and the same pin, with `on_weakened = Log`. The guard has the same finding, but the session is accepted and the muxer starts. The pin stays at level 3. |
| `first-contact-under-mitm` | 1 in each direction | The attacker removes TLS, and the dialer has no pin. The session is accepted without a finding, and it makes no pin. |
| `first-contact-checked` | 1 in each direction | The same, but both nodes run the negotiation check. Both refuse, because both support TLS. The pin store never sees the session. |
| `tls-tamper` | 1 in each direction | The attacker lets TLS through and removes the post-quantum groups from the ClientHello. The handshake fails, because TLS 1.3 authenticates its messages. There is no session, so the guard has nothing to judge. |
| `classical-only-control` | 20, Rust dials Go | No attacker. The Go node has no post-quantum TLS (`GODEBUG=tlsmlkem=0`). The session runs P-384 (`0x0018`), the first classical group of rustls. The dialer accepts, has no finding and learns no pin. |

## What this shows, and what not

- **With a pin, the guard notices the attack and stops it.** `strip` and
  `strip-guard-off` differ only in the policy, so the policy makes the difference.
- **Without a pin, it does not.** To the pin store, an attacked first contact looks
  like a peer that has no TLS.
- **The negotiation check closes this gap** for the choice between TLS and Noise,
  if both peers run it. If only one does, the attack still succeeds.
  [`tools/interop`](../interop/README.md#negotiation-check) shows both between all
  four languages.
- **An honest classical peer causes no alarm.**
- **It is no attack on TLS or Noise.** Both keep what they promise. The gap is the
  choice before them. `tls-tamper` is not a downgrade either: the attacker can only
  break the connection.

## Results

`out/results.json` has an entry for each case, with the suite, the level, the
findings, their actions, the verdict, the exit code of the dialer, what was
expected and whether it matched. `guard_contrast` compares `strip` with
`strip-guard-off`. `out/cases/` has the output of every program, and the one of
the proxy has every byte that went through it. CI keeps the folder as
`picr-mitm-results`. Git ignores it.

A helper program ends with 0 when it has reported its session, also when the
handshake failed without PICR, with 2 when PICR refused, and with 1 for any other
error. Where no connection comes up, the listener keeps waiting. The tool gives it
one more second, in case it reports a connection after all, and then stops it. Its
exit code can be negative for that reason.

The nodes get their identity keys from a fixed text, so a peer has the same peer
ID in every run. Use these keys for nothing else. The keys of the TLS and Noise
handshakes are new for each connection.

## The parsers

The proxy reads multistream-select frames and ClientHellos. If it does not
understand one, it ends the connection instead of guessing. Its tests run 54
ClientHellos and 13 frames from [`tests/vectors`](../../tests/vectors/README.md),
every shortened form of a valid message, and 12,000 random changes, the same ones
in every run:

```sh
python3 -m unittest tools/mitm/test_decode_robustness.py -v
```

The parser checks the length and the encoding of a public key, but not whether it
is a good key. The TLS stack of the node does that.

## Related work

- The first attack of this kind that we know of is an [experiment between js-libp2p
  and py-libp2p](https://github.com/paschal533/pq-noise-artifacts/tree/main/experiments/downgrade-demo-xlang).
  It removes a hybrid Noise protocol, and the nodes notice it through the
  transcript of the handshake. This tool removes TLS between unchanged go-libp2p
  and rust-libp2p nodes, and a pin or the negotiation check notices it. It also
  shows a first contact and an honest classical peer.
- If all your peers support X25519MLKEM768, let the transport require it. In
  rust-libp2p, `require_post_quantum`
  ([libp2p/rust-libp2p#6854](https://github.com/libp2p/rust-libp2p/pull/6854)) does
  that. It is merged, but not in libp2p 0.57.1. PICR is for the time in which some
  peers still need a classical fallback.
