# picr-libp2p-go

The PICR guard for go-libp2p. It remembers how strong the connections of each
peer were and refuses a later one that is weaker. The other peer needs no PICR,
and nothing changes on the wire.

**Status:** research prototype. No outside expert has reviewed it.

## Use

Go 1.26 or newer, with go-libp2p v0.55.0 or newer ([tested versions](../../docs/add-picr-to-a-node.md#tested-libp2p-versions)):

```sh
go get github.com/exllamav2/picr/impl/picr-libp2p-go@v0.3.0-alpha
```

One guard judges all connections of the host:

```go
guard, err := picrlibp2p.NewGuard(picr.DefaultPinPolicy())
// …
h, err := libp2p.New(
	// … your other options …
	picrlibp2p.Protect(guard), // the last option
)
```

`Protect` wraps every security protocol of the host. It also installs a gater, which
judges QUIC, WebTransport and WebRTC.

[Add PICR to a node](../../docs/add-picr-to-a-node.md#go) has the complete
program, which CI runs.

- **It must be the last option**, also after `libp2p.FallbackDefaults` and
  `libp2p.NoListenAddrs`. If an option after it adds a security protocol or a gater,
  the host does not start.
- **Put TLS first.** Only TLS can have a post-quantum key exchange today, and
  `Protect` keeps your order. A host without a security option gets TLS and then
  Noise, the defaults of go-libp2p.
- **Your own gater still works.** Set it with `libp2p.ConnectionGater` before
  `Protect`. The guard judges first, and then yours is asked. A gater inside
  `libp2p.SwarmOpts(swarm.WithConnectionGater(…))` is replaced, and nothing says so.
- **WebRTC stays a gap.** The guard [sees no key exchange](#what-the-guard-sees)
  there, so a learned pin does not hold. go-libp2p uses WebRTC unless the host has
  `libp2p.Transport` options without it.
- **Plaintext is not possible.** It does not prove who the peer is, so anyone could
  write the pin of another peer. Such a host does not start.
- **A security protocol of your own** needs a constructor of the type
  `picrlibp2p.SecurityConstructor`. If `Protect` does not know the type of a
  constructor, the host does not start.

### Each part by hand

You can also do without `Protect`:

```go
gater, err := picrlibp2p.NewGater(guard, nil) // or your own gater instead of nil
// …
h, err := libp2p.New(
	// … your other options …
	libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
	libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
	libp2p.ConnectionGater(gater),
)
```

Your host needs all of them, and nothing tells you when you forget one:

- The `libp2p.Security` lines judge TCP, WebSocket and relayed connections. They take
  the place of `libp2p.DefaultSecurity`. go-libp2p does not start with both.
- The gater judges QUIC, WebTransport and WebRTC, which do not use those lines.
  Without it nothing judges them, not even a static pin. go-libp2p tries QUIC first.
- go-libp2p takes one gater. So pass your own to `NewGater`, and remove your
  `libp2p.ConnectionGater` line.
- A session of a protocol that is not wrapped counts as level 0 at the gater, so a
  pinned peer is refused there. TLS that is not wrapped teaches the guard nothing.

## What the guard sees

| Connection | What the guard learns |
|---|---|
| TCP, WebSocket or relay with TLS | The group that ran, for example X25519MLKEM768 (level 3) |
| TCP, WebSocket or relay with Noise | X25519 (level 0) |
| QUIC, WebTransport | The TLS group that ran |
| WebRTC, or TLS that is not wrapped | Nothing |
| Another security protocol that is not wrapped, such as Noise or plaintext | Level 0 |

- **A session of level 1 or higher makes a pin.** Two go-libp2p hosts with Go 1.26
  or 1.27 use X25519MLKEM768 for TLS and QUIC without any setting. Noise is
  classical, so a host that has only Noise never learns a pin.
- **A pin counts for all transports.** A peer that ran X25519MLKEM768 over QUIC is
  refused when it comes back over Noise.
- **When the guard learns nothing, the session is unobservable.** The global
  floor, static pins and `OnUnknownSuite` still apply, but a learned pin does
  not. A pinned peer can therefore still connect over WebRTC. Set a static pin for
  a peer that must never be weaker, or leave WebRTC out.

[Internals](INTERNALS.md#suite-mapping) has the exact mapping.

## Keep the pins over a restart

`NewGuard` forgets its pins when the process ends. A guard with a pin file loads
them again and saves every change by itself:

```go
// Once, in the step that creates the identity key of the node:
err := picrlibp2p.CreatePinFile(path)

// At every start, in place of NewGuard:
guard, err := picrlibp2p.OpenGuard(path, picr.DefaultPinPolicy())
if err != nil {
	return err // do not go on with an empty guard
}
defer guard.Close()
```

`guard.PinFileStatus()` says how many pins there are and whether the last save
worked. [Pin files](../../docs/design/pin-files.md) has the rules and limits.

## Refused connections

- **The error.** A dial over TCP, WebSocket or a relay fails with a `RefusedError`,
  which has the peer, the protocol and the findings. go-libp2p wraps it, and
  `errors.As` gets it back:

  ```go
  var refused *picrlibp2p.RefusedError
  if errors.As(err, &refused) {
  	// picr pin store refused session with 12D3KooW… negotiated as /noise:
  	// level 0 is below the learned pin 3 [SuiteWeakened]
  	fmt.Println(refused)
  }
  ```

  Over QUIC, WebTransport and WebRTC the gater can only say no, so the dial fails
  with `swarm.ErrGaterDisallowedConnection` from go-libp2p.
- **Dialing again.** After a failed dial go-libp2p waits before it dials the same
  address again: 5 seconds, longer after each failure, at most 5 minutes. This also
  holds after `Reset`. To dial at once, clear the wait as well:

  ```go
  guard.Reset(id)
  h.Network().(*swarm.Swarm).Backoff().Clear(id) // go-libp2p/p2p/net/swarm
  ```
- **The log.** The guard writes one warning, to `slog.Default()` or to the logger of
  `WithLogger`. A peer gets at most one line in 10 minutes, and `left_out` counts
  the refusals without a line:

  ```text
  WARN picr: refused session peer=12D3KooW… protocol=/noise reason="level 0 is below the learned pin 3" advice="if the peer changed on purpose, call Reset(peer)" left_out=0
  ```

  If the policy only logs weaker sessions, they get the line
  `picr: weaker session accepted` instead. When the pin store is full and a new peer
  gets no pin, the guard writes `picr: pin store is full`, at most once in an hour.
  Raise the `Capacity` of the pin policy then. When the guard accepts a session whose
  key exchange it [cannot see](#what-the-guard-sees), such as one over WebRTC, it writes
  `picr: cannot see the key exchange`, once for each protocol.
- **The counters.** `guard.Stats()` counts accepted and refused sessions, every kind
  of finding and more. It never loses anything.
- **The audit events.** Read `guard.Events()` or call `guard.DrainEvents()`, but not
  both. The queue holds 1024 events unless `WithAuditCapacity` changes that. When
  it is full, the oldest event is dropped and `guard.DroppedEvents()` goes up. The
  handshake never waits for a reader.

[When a session is refused](../../docs/add-picr-to-a-node.md#when-a-session-is-refused)
says what each finding means and what to do.

## Other calls

| Call | Use |
|---|---|
| `BeforeDial(peer)` | The level that this peer has to reach, and whether a binding is expected. Choose a transport that can do it. |
| `SetStaticPin(peer, level)` | Refuse this peer below the level, also on first contact |
| `Reset(peer)` | Forget the learned pin of a peer that changed on purpose |
| `Pin(peer)`, `RequiredPQLevel(peer)`, `BindingExpected(peer)` | Look at one peer |
| `ExportPins()`, `RestorePin(peer, pin)` | Keep the pins in your own storage. Use `id.String()` as the key there. |
| `NewTransport(inner, guard)` | Wrap another security transport that authenticates the peer |
| `WithSuiteMapper`, `WithQUICSuiteMapper` | Name the suites of a private protocol. A mapper must report what ran, never what was configured or offered. |
| `WithRegistry`, `WithClock` | Your own suite table or clock |

## Experimental negotiation check

go-libp2p peers choose between TLS and Noise in plaintext. An attacker who is
there on the first connection can remove TLS, and the guard has no pin yet to
compare with. The [negotiation check](../../spec/bp-c-libp2p.md) closes this gap
between two peers that both run it. After the security handshake, each peer sends
the protocols it was willing to use through the secured channel. If the lists call
for another protocol than the one that ran, both close the connection before the
muxer starts.

`Security` replaces every `libp2p.Security` option:

```go
h, err := libp2p.New(
	// … your other options …
	// TLS and then Noise, both wrapped by guard, with the check.
	picrlibp2p.Security(guard),
	picrlibp2p.Protect(guard),
)
```

- **A refusal is a `NegotiationError`.** `errors.Is(err, picrlibp2p.ErrNegotiation)`
  finds it in a dial error. Its text names the protocol that both peers support and
  the one that ran. go-libp2p does not tell the application about inbound failures,
  so a listener finds them in `guard.TransportEvents()`, in `guard.Stats()` and in
  the log.
- **Peers without the check still connect.** `NegotiationAbsent` counts them. An
  attacker cannot fake this, because the answer comes through the secured channel.
  The first contact with such a peer stays unprotected. The option
  `RequireNegotiationCheck()` refuses them. Use it when every peer of the host runs
  the check.
- **Pins work as before.** A peer that drops TLS on purpose passes the check and is
  still refused below its pin.
- **`Security` must be the only security option**, apart from `Protect` after it. The
  check needs the complete list, so the host does not start when another option adds
  a protocol.
  `WithSecurityProtocols` sets another list or order. The order of the dialer
  decides, so put TLS first:

  ```go
  picrlibp2p.Security(guard, picrlibp2p.WithSecurityProtocols(
  	picrlibp2p.SecurityProtocol{ID: libp2ptls.ID, Constructor: picrlibp2p.TLSConstructor(guard)},
  	picrlibp2p.SecurityProtocol{ID: noise.ID, Constructor: picrlibp2p.NoiseConstructor(guard)},
  ))
  ```
- **It costs up to two round trips**, one for the check and one because the muxer is
  then chosen after the handshake. [`tools/interop`](../../tools/interop/README.md#cost)
  has measurements.
- It covers TCP, WebSocket and relayed connections. QUIC, WebTransport and WebRTC do
  not choose their security protocol this way.

## Experimental BP-T Noise profile

`BindNoiseConstructor` puts a PICR offer into the Noise handshake and checks the
offer of the peer there. [The profile](../../spec/bp-t-noise.md) is not part of the
specification, and only the Go guard has it. Use it in place of `NoiseConstructor`:

```go
// Noise runs X25519, so the offer must allow exactly that.
offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})

libp2p.Security(noise.ID, picrlibp2p.BindNoiseConstructor(guard, offer)),
```

- List only `picr.GroupX25519`, with `min_pq_level` 0. A hybrid suite in front of it
  can make an honest handshake fail.
- A malformed offer, two offers or an offer that does not fit the suite that ran end
  the handshake, whatever the policy says.
- A peer without an offer still connects. The guard emits
  `TransportAuditBindingAbsent`, and the pin policy decides. A stock Noise peer and
  a js-libp2p peer look like this.
- **It says nothing about the choice between TLS and Noise.** A verified Noise
  session is still refused below a pin from TLS.

## Limits

- **A first contact is not protected by pins.** Only a global floor, a static pin or
  the negotiation check can refuse it.
- **An honest peer can be refused.** A peer that goes back to a classical transport
  stays out until somebody resets its pin or the pin expires after 180 days.
- **The guard sees what ran, not what was offered.** On first contact it cannot tell
  an attacker from a peer that never had TLS. The negotiation check can.
- **Bytes can arrive before the refusal.** The QUIC layer accepts data from a peer
  before the gater is asked. Your stream handlers never see it.
- **`GODEBUG=tlsmlkem=0` turns the hybrid groups off.** The guard then sees the
  weaker group, and refuses peers with a pin.
- **The clock.** Within a process the guard never lets it go backwards. A restart with
  a clock that is behind loses no pin, but one that is far ahead can expire pins.

The [threat model](../../docs/threat-model.md) has the full picture.

## Tests

```sh
go vet ./...
go test -race ./...
```

[Internals](INTERNALS.md) lists what each test covers, how the guard hooks into
go-libp2p, and the exact versions.

## License

Apache-2.0. See `LICENSE`.
