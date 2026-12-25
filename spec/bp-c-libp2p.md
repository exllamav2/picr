# EXPERIMENTAL: BP-C check of the libp2p security negotiation

**EXPERIMENTAL. Not normative. Not part of draft-v0.2.** This is a
research draft of a check after the handshake, in the spirit of BP-C
(draft-v0.2 §6). It is not a BP-C binding: it carries no offers and
produces no binding evidence (§7). Names, version and bytes may change
or be dropped. Nothing here is proposed upstream.

Two libp2p peers choose between TLS and Noise in plaintext, before any
cryptography runs. An attacker on the path can answer `na` to the TLS
proposal and leave the peers on classical Noise. The pin store catches
this only when it has seen the peer run something stronger before
(draft-v0.2 §7). On first contact it accepts the session.

This profile closes that gap for two peers that both run it. As soon as
the secured channel exists, and before the stream muxer starts, each peer
sends the list of security protocols it was willing to use. Both peers
compute which protocol those lists select. If a different one ran, they
close the connection. No application data has been sent at that point.

The rest of this document calls this the **negotiation check**.

## 1. Scope

The check covers connections whose security protocol is chosen with
multistream-select: TCP, WebSocket, and relayed connections that are
upgraded the same way. QUIC, WebTransport and WebRTC do not make this
choice, so the check does not run there.

It covers the choice between security protocols. It does not cover:

- the choice of the group inside TLS. The TLS 1.3 transcript already
  protects it;
- the choice of the suite inside Noise. `/noise` has only one, and the
  hybrid variants have their own protocol ids, which this check covers;
- the choice between transports, for example QUIC or TCP.

## 2. Message

Each peer sends one message. It has the form of a multistream-select
protocol proposal, so a peer that does not know it answers `na`.

```abnf
message  = "/picr/negotiation/0.1.0:" role ":" protocol *( "," protocol ) LF
role     = "dialer" / "listener"
protocol = "/" 1*pchar
pchar    = %x21-2B / %x2D-7E     ; printable ASCII, no space, no comma
```

- `role` is the sender's role on this connection. The dialer is the peer
  that proposes in multistream-select, and the listener is the peer that
  answers.
- The protocols are the sender's security protocol ids. The dialer lists
  them in the order in which it proposes them. The listener lists all that
  it accepts. The listener's order carries no meaning.
- A protocol MUST NOT appear twice.
- A message has at most 1024 bytes, including the line feed. go-libp2p and
  js-libp2p refuse longer multistream-select messages.

The message is framed like every multistream-select message: an unsigned
varint with the number of bytes that follow, in its shortest form, then
the bytes.

`header` below is the framed `/multistream/1.0.0` line, 20 bytes.

## 3. Exchange

The exchange runs on the secured channel, directly after the security
handshake.

1. The dialer sends `header` and its message.
2. The listener reads `header` and sends `header`. It does not wait for
   the dialer's message first, because some dialers do not send a proposal
   before they have the listener's header.
3. The listener reads the first proposal.
   - It is a message of this profile. The listener sends its own message
     and runs the check. It sends the message even when the check fails,
     so that the dialer can see the reason too.
   - It starts with `/picr/negotiation/` but has another version. The
     listener answers `na` and reads the next proposal. A later version can
     then fall back to this one. Only the deadline of §6.4 limits how many
     such proposals a listener answers.
   - It is anything else. The peer does not run the check, and the proposal
     is its first muxer proposal (§6.3).

   A proposal is a message of this version when it starts with the 24
   bytes `/picr/negotiation/0.1.0:`. If anything after them breaks §2, the
   message is malformed. A proposal that starts with `/picr/negotiation/`
   and not with those 24 bytes is another version, for example
   `/picr/negotiation/0.1.0` without the colon.
4. The dialer reads `header` and one answer.
   - It is a message of this profile. The dialer runs the check.
   - It is `na`. The peer does not run the check.
   - It is anything else. The dialer closes the connection.

The dialer sends nothing else before step 4 is complete.

After the exchange, the muxer negotiation continues the same
multistream-select negotiation, whatever the result. Neither peer sends a
second header. §6.3 says how a stack hides the exchange from its own muxer
negotiation. Because both results continue alike, the bytes that a dialer
sends after step 4 do not depend on the answer.

The exchange takes one round trip, because the dialer waits for the answer
before it proposes a muxer. A listener waits only for data that the dialer
sends anyway, so the exchange costs a dialer that does not run the check no
time. §6.2 adds a second round trip on some stacks.
[`tools/interop`](../tools/interop/README.md#cost) has measurements.

## 4. The check

Both peers now hold the dialer's list, the listener's list, and the id of
the protocol that secured this connection, `ran`.

```
expected = the first protocol in the dialer's list
           that is also in the listener's list

accept if expected exists and expected == ran
otherwise close the connection
```

This is the rule of multistream-select itself: the dialer proposes in
order and the listener takes the first proposal it supports. Without
interference, both peers always end at `expected`.

This is the shape of draft-v0.2 §5 with protocol ids in place of suites.
Ids are the right unit here, for three reasons. The id is what the attacker
can change. The TLS group is not known when the choice is made. And no
suite registry is needed, so two peers cannot disagree about one.

Order decides, not strength. If the dialer prefers `/noise`, then `/noise`
is the expected result and the check accepts it. A host SHOULD list its
post-quantum protocols first.

## 5. Results

| Result | When | Action |
|---|---|---|
| verified | Both messages are valid and `expected == ran`. | Continue. |
| absent | The peer does not run the check: `na` for the dialer, a muxer proposal for the listener, or a muxer offer inside the handshake (§6.2). | Continue by default. Refuse if the host requires the check. |
| mismatch | `expected` exists and differs from `ran`. | Refuse. |
| no common protocol | The lists share no protocol. | Refuse. |
| malformed | A message breaks §2, or carries the wrong role. | Refuse. |
| unexpected | A frame length is zero, above 1024 or not in its shortest form, a frame does not end with a line feed, a header is missing, or the dialer gets an answer that is neither a message nor `na`. | Refuse. |

A refusal closes the connection in every policy mode (draft-v0.2 R4). A
connection that ends or times out during the exchange is a connection error,
not one of these results. This includes a connection that ends inside a
frame, also inside its length.

`absent` is a named state. A host MUST make it visible as a counter or an
event, never drop it silently.

A network attacker cannot cause `absent`. The answer comes through the
secured channel, and a muxer offer is part of the authenticated handshake,
so both come from the authenticated peer. This is why no memory of earlier
connections is needed to notice that the check is missing.

## 6. Rules for implementations

### 6.1 The list is the configuration

The list in the message MUST be the list that the multistream-select
negotiation of this connection uses, in the same order for the dialer. A
list that is shorter hides a downgrade. A list that is longer refuses
honest connections. An implementation SHOULD build the message and the
negotiation from one value.

Every protocol in the list MUST authenticate both peers and protect the
integrity of the channel. `/plaintext/2.0.0` MUST NOT be in the list. The
check MUST run whichever listed protocol was negotiated. A host that runs
it only after TLS leaves out the path on which the attacker ends.

### 6.2 No muxer inside the handshake

Some stacks can select the muxer inside the security handshake: TLS uses
ALPN for this, and Noise uses a handshake extension. After that, a peer
sends muxer frames where this profile expects multistream-select. A dialer
MUST NOT offer muxers inside the handshake. The peers then negotiate the
muxer afterwards. This costs a round trip on stacks that would otherwise
have saved it.

A dialer that offers a muxer inside the handshake therefore does not run
the check. A listener MAY select it. It then skips the exchange, and the
result is absent. The handshake authenticates the offer, so an attacker
cannot add one.

### 6.3 The muxer negotiation after the exchange

The rest of the stack must not notice that the exchange took place,
whether the peer ran the check or not.

- The dialer has sent `header` and read `header`. It drops the `header`
  that the local muxer negotiation sends, and returns the one it read.
- The listener has sent `header` and read `header`. It drops the `header`
  that the local muxer negotiation sends, and returns the frame of the
  header it read. If the peer does not run the check, the listener has
  also read that peer's first muxer proposal, and returns its frame after
  the header.

The returned frames are the bytes as they arrived, length included.
Proposals of another version that the listener answered with `na` are not
returned, because the peer already has its answer. Bytes that arrive after
the frames that the exchange needs belong to the muxer negotiation. An
implementation reads one frame at a time, or returns what it read ahead
as well.

A stack can write the header and the first proposal in one call. Only the
header is dropped. If the local negotiation starts with anything else, the
connection fails.

### 6.4 Time

The exchange MUST end after a limited time. A peer can stop sending at any
point, and it can send any number of proposals of other versions. The
exchange SHOULD use the deadline that the security handshake has. A guard
without one sets its own or tells the host to set one.

## 7. Relation to the pin store

The check only refuses. A session that passes it is given to the pin store
like any other session, with `binding_verified` false. In particular:

- It does not lift a learned floor. Not even a verified binding does that
  (draft-v0.2 §7.2 rule 3). A peer that truthfully stops offering TLS
  still falls below its pin and is still refused by default.
- It does not create or refresh a pin.
- A refused connection never reaches the pin store.

The two mechanisms cover different cases. The check needs no history, but
it needs a peer that runs it. The pin store needs history, but works with
every authenticated peer.

## 8. Difference from draft-v0.2 §6

Draft-v0.2 describes BP-C for offers that are first exchanged in plaintext.
Each peer then has to confirm the offer it sent and the offer it received,
because an attacker can change the plaintext copies. This profile has no
plaintext copies. The lists are sent for the first time inside the channel,
and each peer uses only its own list and the one it received there. A
second copy would add nothing to compare.

Draft-v0.2 R2 warns against lazy proposals. multistream-select is lazy: the
dialer sends its second proposal only after the first was refused. The rule
in §4 accounts for that. An honest negotiation stops exactly at `expected`.

## 9. What an attacker can do

The attacker can change everything before the secured channel exists. It
cannot break the protocol that ran while the connection is being set up.

- **Refuse TLS towards the dialer and propose Noise to the listener.** Both
  peers see a mismatch and close.
- **Show the two peers different results.** The security handshake runs
  between two different protocols and fails. If two ids ever shared one
  handshake, at least one peer would see a protocol other than `expected`.
- **Change or remove the messages.** They are inside the channel. A changed
  byte fails the integrity check of the channel.
- **Pretend that a peer does not run the check.** The `na` would have to
  come through the channel.
- **Block the connection.** This always works, and nothing in PICR prevents
  it.

An authenticated peer can send any list. It can leave out TLS and get a
Noise session, exactly like a peer that has no TLS. It affects only its own
connections.

The check rests on the authentication of the protocol that ran. If an
attacker can forge that in real time, for example with a quantum computer
that breaks the peer's identity key, the lists can be forged too. The check
protects today's connections from being recorded in a weaker form and
decrypted later. It does not make peer identities post-quantum.

## 10. Limits

- Both peers must run it. Against any other peer, first contact stays
  unprotected unless the host requires the check, sets a global floor or
  sets a static pin.
- Security protocols that the host adds outside the checked list are not
  covered.
- The authenticated peer learns that the host runs PICR and which security
  protocols it has. A peer could learn the second by asking.

## 11. Transcripts

These are the bytes inside the channel. The dialer offers
`/tls/1.0.0,/noise`. `tests/vectors/bp_c_libp2p.json` has these and further
cases in machine-readable form.

### T1: both peers run the check

```text
dialer    13 "/multistream/1.0.0" 0a
          31 "/picr/negotiation/0.1.0:dialer:/tls/1.0.0,/noise" 0a
listener  13 "/multistream/1.0.0" 0a
          33 "/picr/negotiation/0.1.0:listener:/tls/1.0.0,/noise" 0a
dialer    0d "/yamux/1.0.0" 0a
listener  0d "/yamux/1.0.0" 0a
```

If TLS secured the channel, both peers accept, and the muxer negotiation
continues without a second header. If Noise secured it, both peers see
the mismatch and close after the first four lines: `expected` is
`/tls/1.0.0`.

### T2: the listener does not run the check

```text
dialer    13 "/multistream/1.0.0" 0a
          31 "/picr/negotiation/0.1.0:dialer:/tls/1.0.0,/noise" 0a
listener  13 "/multistream/1.0.0" 0a
          03 "na" 0a
dialer    0d "/yamux/1.0.0" 0a
listener  0d "/yamux/1.0.0" 0a
```

### T3: the dialer does not run the check

```text
dialer    13 "/multistream/1.0.0" 0a
          0d "/yamux/1.0.0" 0a
listener  13 "/multistream/1.0.0" 0a
          0d "/yamux/1.0.0" 0a
```

The listener's local muxer negotiation reads the dialer's bytes again and
answers the proposal.

## 12. Open questions

- **Q1. Resolved: no.** A verified check is not binding evidence in the
  pin store (§7). The message travels inside the secured channel, so a
  network attacker cannot make a check absent; a latch would only catch
  the peer itself turning the check off. The check also does not cover
  the choice between transports, so it must not lower a learned level
  either. A peer that later stops running the check is not a finding.
- **Q2. Resolved: not in this version.** A peer's claim about the suite
  that ran is not a measurement, and it could name a stronger suite than
  the one that ran. A stack that cannot read its own TLS group should
  measure it locally where it can; Python's `ssl` adds
  `SSLSocket.group()` in 3.15 with OpenSSL 3.2 or later. A later message
  version can add a claim with its own rules.
- **Q3. Resolved: no.** A static pin above level 0 already refuses
  classical Noise on first contact (`BelowStaticPin` always refuses).
  Requiring the check by default would only refuse stock peers.
- **Q4. Resolved: no.** The lists do not travel inside the security
  handshake. libp2p-noise 0.47.0 offers no hook for its extensions
  (only `with_prologue` and `with_webtransport_certhashes`), and
  libp2p-tls 0.7.0 fixes its ALPN to `libp2p`. TLS ALPN lets the server
  answer with one of the client's names, never with its own list.
  `@libp2p/noise` fails a handshake whose `stream_muxers` has no muxer in
  common, and `@libp2p/tls` before 3.1.20 reads only the first certificate
  extension, so an extra extension in front breaks JavaScript peers.
