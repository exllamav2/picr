# picr-libp2p-py

The PICR guard for py-libp2p, as the package `picr-libp2p`. It remembers how strong the
connections of each peer were and refuses a later one that is weaker. The other peer needs
no PICR, and nothing changes on the wire.

**Status:** research prototype. No outside expert has reviewed it.

## Use

Python 3.11 or newer, for py-libp2p 0.8.3 ([tested versions](../../docs/add-picr-to-a-node.md#tested-libp2p-versions)):

```sh
pip install \
  "picr @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-py" \
  "picr-libp2p[libp2p] @ git+https://github.com/exllamav2/picr@v0.3.0-alpha#subdirectory=impl/picr-libp2p-py"
```

`[libp2p]` also installs py-libp2p 0.8.3 and a tested aioquic. Leave it out if your
program has its own versions of them.

`install` puts every connection of the host in front of one guard:

```python
host = new_host(
    key_pair=key_pair,
    # TLS first, and no plaintext.
    sec_opt={
        TLS: TLSTransport(key_pair),
        NOISE: NoiseTransport(key_pair, noise_privkey=noise_key),
    },
)
guard = Guard()
install(host.get_network(), guard)
```

[Add PICR to a node](../../docs/add-picr-to-a-node.md#python) has the complete program with
its imports, and CI runs it.

- **Set the security list yourself, with TLS first.** Only TLS can have a post-quantum key
  exchange. The default list of `new_host()` starts with Noise, so two hosts with that list
  never use TLS over TCP, and the guard learns nothing there. It also ends with
  `/plaintext/2.0.0`, which proves nothing: whoever answers can claim to be any peer.
  `install` writes a warning about such a list.
- **For TLS, use Python 3.15 or newer, with OpenSSL 3.2 or newer.** Older versions cannot
  tell which group a TLS session ran.
  On Windows, 3.13 is the newest version that needs no C compiler: `miniupnpc`, which
  py-libp2p 0.8.3 uses, has no ready-made package for later ones (24 December 2026).
- **Install the guard before the host listens or dials.** It does not judge connections
  that already exist.
- **One guard for each host.** A second `install` with another guard raises `ValueError`.

## What the guard sees

| Connection | What the guard learns |
|---|---|
| TCP, WebSocket or relay with TLS | From Python 3.15 on, with OpenSSL 3.2 or newer, the group that ran, for example X25519MLKEM768 (level 3). Nothing with an older Python or OpenSSL. |
| TCP, WebSocket or relay with Noise | X25519 (level 0) |
| QUIC, WebTransport | The TLS group that ran, read from private parts of aioquic |
| WebRTC, or a transport that the guard does not know | Nothing |

- **A session of level 1 or higher makes a pin.** Noise is classical, so a host that has
  only Noise never learns a pin. Whether TLS runs a post-quantum group depends on OpenSSL;
  version 3.5 prefers X25519MLKEM768.
- **A pin counts for all transports.** A peer that ran X25519MLKEM768 over QUIC is refused
  when it comes back over Noise.
- **When the guard learns nothing, the session is unobservable.** The global floor, static
  pins and `on_unknown_suite` still apply, but a learned pin does not. A pinned peer can
  therefore still connect over WebRTC. Set a static pin for a peer that must never be weaker,
  or leave WebRTC out.
- **A peer with a pin has to prove who it is.** Plaintext proves nothing, and TLS with AutoTLS
  does not always, so the guard checks the certificate by itself. A session without proof makes
  no pin. When it claims to be a peer that has one, it counts as level 0, whatever ran, and is
  refused by default. When the peer has no pin, it is accepted, and could come from anybody.

[Internals](INTERNALS.md) has the exact mapping and what the guard reads.

## Keep the pins over a restart

`Guard()` forgets its pins when the process ends. A guard with a pin file loads
them again and saves every change by itself:

```python
import signal

import trio
from picr_libp2p import Guard, create_pin_file, install

# Once, in the step that creates the identity key of the node:
create_pin_file("pins.picr")


async def stop_on_sigterm(nursery):
    with trio.open_signal_receiver(signal.SIGTERM) as signals:
        async for _ in signals:
            nursery.cancel_scope.cancel()
            return


async def serve(host, listen_addrs):
    # At every start, before the node listens or dials:
    guard = Guard.open("pins.picr")
    try:
        install(host.get_network(), guard)
        async with trio.open_nursery() as nursery:
            nursery.start_soon(stop_on_sigterm, nursery)
            async with host.run(listen_addrs=listen_addrs):
                await trio.sleep_forever()  # or the work of the node
    finally:
        guard.close()
```

- `open` fails when the file is missing (`FileNotFoundError`) or damaged
  (`picr.PinSnapshotError`). Do not go on with `Guard()` then.
- **Take SIGTERM in a task, as above.** Without a handler it ends Python before `finally`
  runs. In a function for `signal.signal()`, `close()` can hang for ever, because the main
  thread may be inside the guard at that moment.
- `pin_file_status()` says how many pins there are and whether the last save worked.
- The guard saves changes that go through its own methods. A change on `guard.store` is not
  saved.

[Pin files](../../docs/design/pin-files.md) has the rules and limits.

## Refused connections

- **The error.** py-libp2p tries a failed dial again, three times by default, and the guard
  counts every try. In the end py-libp2p raises `SwarmDialAllFailedError`. `find` gets the
  error of the guard out of it, with `peer_id`, `protocol` and `outcome`:

  ```python
  except SwarmDialAllFailedError as error:
      refused = RefusedError.find(error)
      if refused is not None:
          # picr pin store refused session with 12D3KooW… negotiated as /noise:
          # level 0 is below the learned pin 3 [SuiteWeakened]
          print(refused)
  ```

  py-libp2p does not tell the application about inbound failures.
- **Dialing again.** After a failed dial py-libp2p does not try the peer again at
  once: a cache blocks the peer for 60 seconds, and each address has to wait 5
  seconds or more. This also holds after `reset`. The errors then name the negative
  cache or the dial backoff, and `RefusedError.find` finds nothing. To dial at once,
  clear both, where `peer_id` is the `ID` of the peer:

  ```python
  guard.reset(str(peer_id))
  network = host.get_network()
  network.unblock_peer(peer_id)
  network.dial_backoff.clear(peer_id)
  ```
- **The log.** The guard writes one warning, `picr: refused session`, to the logger
  `picr_libp2p.refusal`, with the fields `peer`, `protocol`, `reason`, `advice` and
  `left_out`. A peer gets at most one line in 10 minutes, and `left_out` counts the
  refusals without a line.
  If the policy only logs weaker sessions, they get the line `picr: weaker session accepted`
  instead. When the pin store is full and a new peer gets no pin, the guard writes
  `picr: pin store is full`, at most once in an hour. Raise the `capacity` of the pin
  policy then. When the guard accepts a session whose key exchange it
  [cannot see](#what-the-guard-sees), such as TLS with a Python older than 3.15, it writes
  `picr: cannot see the key exchange`, once for each protocol.
- **The counters.** `guard.stats()` counts accepted and refused sessions, every kind of
  finding and more. It never loses anything.
- **The audit events.** There is no queue. The result of `after_handshake` and of `reset` has
  them, and the installed guard writes them to the log at level INFO.

[When a session is refused](../../docs/add-picr-to-a-node.md#when-a-session-is-refused) says
what each finding means and what to do.

## Other calls

A peer ID is base58 text such as `12D3KooW…`, or the CID form such as `bafz…`. Other text
raises `ValueError`.

| Call | Use |
|---|---|
| `before_dial(peer)` | The level that this peer has to reach, and whether a binding is expected. Choose a transport that can do it. |
| `set_static_pin(peer, level)` | Refuse this peer below the level, also on first contact |
| `reset(peer)` | Forget the learned pin of a peer that changed on purpose |
| `pin(peer)` | Look at one peer |
| `export_pins()`, `restore_pin(peer, pin)` | Keep the pins in your own storage |
| `install(…, require_group_capture=True)` | Refuse a QUIC session when the guard cannot read groups at all, and count one without a group as level 0 |
| `Guard(protocol_suites=…)` | Name the suites of a private protocol. Name what runs, never what is only offered. |

## Experimental negotiation check

py-libp2p peers choose between TLS and Noise in plaintext. An attacker who is there on the
first connection can remove TLS, and the guard has no pin yet to compare with. The
[negotiation check](../../spec/bp-c-libp2p.md) closes this gap between two peers that both run
it. After the security handshake, each peer sends the protocols it was willing to use through
the secured channel. If the lists call for another protocol than the one that ran, both close
the connection before the muxer starts.

One more argument turns it on, for a host with a security list as [above](#use):

```python
install(host.get_network(), guard, negotiation_check=True)
```

- **A refusal is a `NegotiationError`.** Its text names the protocol that both peers support
  and the one that ran. It is in the chain of causes of `SwarmDialAllFailedError`, and
  `guard.stats().negotiation_refused` counts it, one for each attempt.
- **Peers without the check still connect.** `guard.stats().negotiation_absent` counts them.
  An attacker cannot fake this, because the answer comes through the secured channel. The
  first contact with such a peer stays unprotected. The option
  `require_negotiation_check=True` refuses them. Use it when every peer of the host runs the
  check.
- **Pins work as before.** A peer that drops TLS on purpose passes the check and is still
  refused below its pin.
- **Every protocol in the list must authenticate the peer.** Otherwise an attacker could steer
  both peers to one that does not, and forge the lists. `install` raises `ValueError` for a
  list with `/plaintext/2.0.0`, such as the default list of `new_host()`, with AutoTLS or with
  a protocol that it does not know, and for a TLS transport that offers muxers inside the
  handshake.
- **The check says that TLS ran as intended, not which group it used.**
- **The exchange takes one round trip, but a Python dialer loses no time.** py-libp2p waits for
  the listener's multistream-select header before it proposes a muxer. With the check, the muxer
  negotiation continues with the header that the exchange read, so the exchange takes the place
  of that wait. [`tools/interop`](../../tools/interop/README.md#cost) has measurements.
- A peer that does not answer ends the exchange after 30 seconds, the time that py-libp2p gives
  the muxer negotiation. A listener stops after 10 seconds, the time for the whole inbound
  upgrade.
- It covers TCP, WebSocket and relayed connections. QUIC, WebTransport and WebRTC do not choose
  their security protocol this way.

## Limits

- **A first contact is not protected by pins.** Only a global floor, a static pin or the
  negotiation check can refuse it.
- **An honest peer can be refused.** A peer that goes back to a classical transport stays out
  until somebody resets its pin or the pin expires after 180 days.
- **The guard sees what ran, not what was offered.** On first contact it cannot tell an attacker
  from a peer that never had TLS. The negotiation check can.
- **It reads private parts of py-libp2p 0.8.3 and aioquic.** For QUIC it patches methods of aioquic
  for the whole process. Another version can turn that off. QUIC sessions are then unobservable,
  never guessed.
- **Bytes can arrive before the refusal.** The QUIC layer accepts data from a peer before the guard
  is asked. Your stream handlers never see it.
- **The clock.** Within a process the guard never lets it go backwards. A restart with a clock that
  is behind loses no pin, but one that is far ahead can expire pins.

The [threat model](../../docs/threat-model.md) has the full picture.

## Running the tests

```sh
uv venv --python 3.15 venv
uv pip install --python venv/bin/python libp2p==0.8.3 aioquic==1.9.3
venv/bin/python -m unittest discover -s tests
```

Without libp2p, `python3 -m unittest discover -s tests` runs the tests of the guard itself and
skips the real connections. [Internals](INTERNALS.md) lists what the tests cover, how the guard
hooks into py-libp2p, and what py-libp2p would need for more.

## License

Apache-2.0. See `LICENSE`.
