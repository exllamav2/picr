# Adopting PICR

How to bring PICR to a libp2p network, or to a system with persistent peers
such as CometBFT, without locking out honest peers. A guard wraps the security
layer of a node. A post-quantum session sets a pin for its peer, and the guard
can refuse a later session that is weaker than the pin.

Today: give each node one guard, let it wrap every security protocol with TLS
first, and keep its pins in a pin file. Let the guard only log weaker sessions
at first, and let it refuse them once the log shows no honest peer that became
weaker. PICR does not protect a first contact unless you set a static pin for
the peer, a global floor for all peers or the negotiation check. It cannot keep
a connection alive either: an attacker can still block one.

PICR is research software, and no outside expert has reviewed it. Read the
[threat model](threat-model.md) before you let it refuse connections. [PICR in
five minutes](explainer.md) has the idea, and [Add PICR to a
node](add-picr-to-a-node.md) has the code for one node.

## Pick the integration path

| The node runs | Use | Good to know |
|---|---|---|
| go-libp2p | [`impl/picr-libp2p-go`](../impl/picr-libp2p-go/README.md) | `Protect` covers every connection, and the gater of the application is still asked. WebRTC does not report its key exchange, so learned pins do not apply there. |
| rust-libp2p | [`impl/picr-libp2p-rs`](../impl/picr-libp2p-rs/README.md) | `tls_and_noise` wraps TLS and Noise, `quic_transport` wraps QUIC, and the `Behaviour` judges every connection that the program has not wrapped. QUIC and WebRTC do not report their key exchange, so learned pins do not apply there. |
| js-libp2p | [`impl/picr-libp2p-js`](../impl/picr-libp2p-js/README.md) | `protect` covers every connection, and the gater of the application is still asked. QUIC, WebTransport and WebRTC do not report their key exchange, so learned pins do not apply there. On Node.js only the dialer can read the group of a TLS session. |
| py-libp2p | [`impl/picr-libp2p-py`](../impl/picr-libp2p-py/README.md) | `install` covers every connection. Set a security list with TLS first, because the default starts with Noise. TLS reports its group from Python 3.15 on, with OpenSSL 3.2 or newer. |
| Something else | A core: [Rust](../impl/picr-core/README.md), [Go](../impl/picr-go/README.md), [TypeScript](../impl/picr-js/README.md) or [Python](../impl/picr-py/README.md) | See [Other transports](#cometbft-and-other-transports) below. |

[Tested libp2p versions](add-picr-to-a-node.md#tested-libp2p-versions) lists
the versions of each stack that the guards work with, and how to test another.

Five rules hold for every node:

- **One guard for the whole node.** If TLS and Noise had a guard each, a peer
  with a pin from TLS could come back over Noise as a first contact.
- **No transport beside the guard.** A transport that the guard does not see is
  unprotected. Not even a global floor or a static pin applies there.
- **The guard wraps every security protocol, and each one proves who the peer
  is.** Leave plaintext out of the list, also where the libp2p stack has it by
  default, as py-libp2p does. Over plaintext anybody can claim to be any peer.
  The guards refuse such a claim for a peer with a pin, in Go and JavaScript
  with the gater and in Rust with the `Behaviour`. One gap is left: a Go host
  without `Protect` whose guard wraps no TLS does not hold a dial through a relay
  against the learned pin.
- **Pins in a [pin file](design/pin-files.md).** Without one, every restart
  turns every peer into a first contact.
- **Somebody looks.** The guard writes a warning to the log of the program when
  it refuses a session. Its counters, `stats()`, never lose anything. The queue
  of audit events has a limit and drops the oldest, so a host that needs the
  events has to read them all the time.

## Tried with real programs

On 24 December 2026 we added a guard to four existing programs and ran each
of them on loopback, in a network namespace without a way out. The guards came
from a checkout of this repository.

| Program | Lines added and removed | Tried besides the cases below |
|---|---|---|
| Kubo v0.43.2, with go-libp2p v0.52.0 | 67 and 13, in 5 Go files, one of them new, and 2 require and 2 replace lines in `go.mod` | A 2 MB file, QUIC, and the unchanged program on the repository of a node with PICR |
| The file-sharing example of rust-libp2p v0.57.1 | 37 and 5, in 3 files | The example as shipped, which has Noise only: it connects, and the guard learns no pin |
| Helia 7.2.2, with js-libp2p 3.6.1 | 16 and 1 | |
| The chat example of py-libp2p 0.8.3 | 29 and 3, without the lines that only moved into a `try` block | |

The counts include the command line options that the runs used. In all four
programs, a node with PICR and one without exchanged data in both directions,
and so did two nodes with PICR. A new process found the pin in the file.
Through [`tools/mitm`](../tools/mitm/README.md), which removes TLS, a node with
a pin refused the session, two nodes with the negotiation check refused on
first contact, and two nodes without PICR got a working session over classical
Noise. Without PICR, the programs worked as before.

The guards now ask for newer libp2p packages, and their set-up is shorter, so we
tried three of the programs again on 25 December 2026:

- **Helia 7.2.2** with js-libp2p 3.6.2 passed all its cases. With
  `libp2p: protect(guard)` it also learned a pin from an unchanged Helia, fetched a
  block, and refused the same peer when that one had only Noise.
- **Kubo v0.43.2**, built with go-libp2p v0.55.0 and with the guard as a plugin, moved
  a file between two nodes with PICR. A node with a pin refused the session after an
  attacker had removed TLS, before and after a restart.
- **The file-sharing example of rust-libp2p**, with `guard.tls_and_noise()` and the
  `Behaviour`, took 16 added and 4 removed lines in 3 files, and the compiler had no
  warning. Two changed programs learned level 3 from each other. Each of them then
  refused a program that had the key of the other one but only Noise, also after a
  restart, and refused the other one itself after an attacker had removed TLS.

What the runs showed:

- **A dialer without PICR does not learn why it was refused.** Only the side
  that refuses logs the reason. An unchanged Kubo that dialed a Kubo with PICR
  that knew it got `failed to negotiate stream multiplexer: EOF`. The unchanged
  rust-libp2p example got no error at all and waited for its file until it was
  stopped after 20 seconds. A dialer with PICR sees the same when the listener
  refuses first.
- **Many programs choose the security protocols themselves.** Kubo takes their
  order from its configuration, so it needs `WithSecurityProtocols` (see the
  [Go guard](../impl/picr-libp2p-go/README.md#experimental-negotiation-check)).
  Helia and py-libp2p put Noise first, and py-libp2p also offers plaintext, so
  the guard needs an explicit list with TLS first. The rust-libp2p example
  sets up Noise only, and the guard learns nothing until TLS is added.
- **The pin file has to exist before the first start.** Our change to Kubo
  creates it in `ipfs init`. With a repository made before that, the node stops
  with `picr cannot open the pin file: ... Create it once with CreatePinFile`.
- **A reset needs a way in.** The refusal line says `if the peer changed on
  purpose, call Reset(peer)`. Kubo has no command for that, so an operator stops
  the node and uses `python -m picr.pin_file`.
- **A Rust program that takes libp2p from a checkout,** as the examples of
  rust-libp2p do, needs a `[patch.crates-io]` entry. The refusal lines of the
  example only appear with `RUST_LOG=warn`. The [Rust
  guard](../impl/picr-libp2p-rs/README.md) says how.

## The order of a rollout

1. **List the transports.** Write down every way into a node and out of it,
   whether the guard sees it, and whether it reports its suite. The threat
   model has [a table for each
   stack](threat-model.md#what-the-current-guards-cover).
2. **Only log first.** Start with the policy that logs weaker sessions instead
   of refusing them: `ReportOnlyPolicy()` in Go, `PinPolicy::report_only()` in
   Rust, `reportOnlyPolicy()` in TypeScript and `PinPolicy.report_only()` in
   Python. The global floor and static pins still refuse. For a session that
   is weaker than its pin the guard writes the warning
   `picr: weaker session accepted`, with the peer and the reason, at most once
   per peer in 10 minutes. The counters show how many sessions were weaker than
   their pin, how many ran a suite that the registry does not know, and how
   many could not report their suite. For each protocol that cannot, the guard
   also writes `picr: cannot see the key exchange`, once.
3. **Keep the pins, and practise a reset.** Open the guard from a pin file that
   only the node can write, because the guard trusts it. On a stopped node,
   `python -m picr.pin_file reset FILE PEER` removes one pin. On a running one,
   the guard has a `reset` method.
4. **Refuse.** Change to the default policy when the log shows no honest peer
   that became weaker. From now on a peer that goes back to classical suites
   cannot connect until somebody resets its pin or the pin expires. An attacker
   who removes the strong suites causes the same refusal, so check the peer
   another way before you reset it.
5. **Ask for a minimum where you can.** Set a static pin for each persistent
   peer that you operate. The pin file does not have static pins, so set them at
   every start. Level 0 takes one back. Set a global floor only when the whole
   network has changed to post-quantum suites, because it refuses every peer that
   has not.
   Both also refuse every session whose suite the transport cannot report, such
   as inbound TLS in js-libp2p, whatever suite ran. [Withdrawing a
   suite](#withdrawing-a-suite) lists these transports.
6. **Turn on the [negotiation check](#negotiation-check-experimental)** if
   first contact matters to you and you can accept an experimental protocol.

Before step 4, test at least these cases with your own host: a strong session
and then a weak one, a first contact without a pin, a peer that has only
classical suites, a suite that the registry does not know, a restart, and a
transport that the guard does not see. [`tools/mitm`](../tools/mitm/README.md)
shows what a real attack looks like.

Two more actions stay on `Log` unless you change them. Think twice:

- `on_binding_lost = Refuse` refuses every session without a verified offer
  once a peer had one, also a session that is stronger than the pin. That is
  right for a network in which every host sends offers, and wrong during a
  migration.
- `on_unknown_suite = Refuse` refuses every session whose suite the transport
  cannot report, although the suite may be strong. [Withdrawing a
  suite](#withdrawing-a-suite) lists the transports.

[Refusal by default](design/learned-pin-default-enforcement.md) has the reasons
behind the defaults.

Hosts that send offers must list the strongest suite first. A verified offer
does not lift a pin, so two honest peers whose offers list the same suites in
different orders can refuse each other.

## Negotiation check (experimental)

libp2p peers choose between TLS and Noise in plaintext, so an attacker can
remove TLS before any key exchange. The pins catch that only after an earlier
post-quantum session. Two peers that both run the
[negotiation check](../spec/bp-c-libp2p.md) refuse such a connection from the
first contact on. All four guards have it, and it works between them:

| Host | Turn it on | Refuse peers without it |
| --- | --- | --- |
| [Go](../impl/picr-libp2p-go/README.md#experimental-negotiation-check) | `picrlibp2p.Security(guard)` before `Protect`, in place of your `libp2p.Security` options | `RequireNegotiationCheck()` |
| [Rust](../impl/picr-libp2p-rs/README.md#experimental-negotiation-check) | `security_config` in place of `tls_config` and `noise_config` | `require_negotiation_check()` |
| [JavaScript](../impl/picr-libp2p-js/README.md#experimental-negotiation-check) | `connectionEncrypters: checkedEncrypters(guard)` | `requireNegotiationCheck: true` |
| [Python](../impl/picr-libp2p-py/README.md#experimental-negotiation-check) | `install(network, guard, negotiation_check=True)` and a security list without plaintext | `require_negotiation_check=True` |

Turn it on without the requirement first. Peers that do not run it still
connect, and the guard counts them as absent. Require it when that counter no
longer grows, for example in a network where you control every host. A new
connection is ready up to two round trips later;
[`tools/interop`](../tools/interop/README.md#cost) has the numbers for every
pair. The message format may still change.

## CometBFT and other transports

Do not push another transport through the libp2p guards. Call the core of your
language where the transport has just authenticated the peer. The [integration
guide](integration-guide.md) says where the calls go, how to describe a session
and how to keep the pins, and it has a
[checklist](integration-guide.md#6-conformance-checklist). For a
network of persistent peers these points decide most:

- **Use the authenticated identity as the key**, such as the node ID, and never
  the address that was dialed.
- **One key per peer covers all its transports.** An attacker then cannot escape
  a pin by moving the peer to a weaker transport. A key per peer and transport
  avoids refusals when a peer honestly changes its transport, but it gives up
  this comparison.
- **Close the connection on `Refuse`** before consensus, block sync, the mempool
  or anything else uses it.
- **A classical transport gives PICR nothing to protect.** Its sessions have
  level 0 and create no pin. Start with a post-quantum key exchange in the
  transport, or with offers in its handshake.

## Withdrawing a suite

To stop using a suite, for example because it was broken:

1. Remove it from the transport configuration and from the offer. This
   node then neither proposes it nor accepts it.
2. If every transport in use reports its suite, let the guard check it
   too. Give it a registry without the suite (`WithRegistry` in Go,
   `with_registry` in Rust, the option `registry` in Python and
   JavaScript) and set `on_unknown_suite` to `Refuse`. The guard then
   refuses a session that still ran it, also on first contact and with a
   verified binding. The method `without` (`Without` in Go) makes such a
   registry from the one you use now.

Step 1 is what stops the suite: it cannot run without this node. Step 2
finds a transport that step 1 missed, but it refuses more than the
withdrawn suite. It refuses every suite that the registry does not have,
and every session whose suite the transport cannot report:

| Stack | Refused in step 2, whatever suite ran |
|---|---|
| go-libp2p | WebRTC. With `NewGater` in place of `Protect`, also every security protocol that is not wrapped, except Noise. Noise that the host dials through a relay is refused too |
| rust-libp2p | QUIC and WebRTC. With the `Behaviour`, also every security protocol that is not wrapped |
| js-libp2p | Inbound TLS on Node.js, QUIC, WebTransport and WebRTC. With `guardedGater` in place of `protect`, also every encrypter that is not wrapped |
| py-libp2p | TLS before Python 3.15, and WebRTC. QUIC and WebTransport too if the guard cannot read the group from aioquic |

A connection that the guard never sees, such as WebRTC without the gater,
is not refused: there step 1 is the only protection.

With one of these in use, stop after step 1 or turn that transport off
first. A js-libp2p node on Node.js that takes step 2 refuses every inbound
TLS session. The peer that dialed it does not try Noise instead, so a peer
that prefers TLS can no longer reach the node over TCP.

Keep the pins. They record what ran and do not allow anything. The
[specification](../spec/draft-v0.2.md#11-open-questions) (Q4) gives the
reasons.

## Rolling back a change

A change can make honest nodes weaker. For example, `GODEBUG=tlsmlkem=0` turns
off the hybrid groups in the TLS of Go (tested with Go 1.27.4). The sessions of
that node are then classical, and every peer that has a pin for it refuses them
by default. This lasts until the pin expires, up to 180 days after the last
strong session. Neither a refused session nor a weaker accepted one refreshes
the pin.

Recover in this order:

1. Undo the change. The next strong session is accepted and refreshes the pin.
2. If the change has to stay for now, set `on_weakened = Log` on the hosts that
   refuse, and set it back to `Refuse` afterwards. Until then they log
   `SuiteWeakened` and accept the session.
3. If one peer has to reconnect at once, check it another way and [reset its
   pin](integration-guide.md#reset-a-pin).

## See an attack

```sh
./tools/mitm/reproduce.sh
```

This puts an attacker between real go-libp2p and rust-libp2p nodes on loopback
and removes TLS from their negotiation. A run that succeeds ends with `cases
passed: 70/70` and `all mitm checks passed`. The cases include the same attack
with a policy that only logs, on first contact, against two peers that run the
negotiation check, and 20 classical peers that must cause no alarm.
[`tools/mitm/README.md`](../tools/mitm/README.md) describes each one.

It shows how the guards behave. It does not test your host, with its own
transports, storage and shutdown.
