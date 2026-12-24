# Formal model

`picr_negotiation.spthy` is a [Tamarin](https://tamarin-prover.com) model of
three parts of PICR:

- the plaintext multistream-select choice between TLS and Noise, which an
  active attacker controls;
- the [negotiation check](../../spec/bp-c-libp2p.md) in the secured channel,
  and the muxer negotiation that continues after it (section 6.3);
- the learned pin of each host, with the rule that a verified binding does
  not exempt a session from the learned level
  ([draft v0.2 §7.2](../../spec/draft-v0.2.md#72-rules) rule 3).

The attacker chooses the settings of every host: TLS or not, the check or
not, and the BP-T profile for Noise or not. Every lemma therefore covers all
combinations.

## Running it

The results below come from Tamarin 1.12.0 with Maude 3.5.1. Each run took
between 11 and 30 seconds on a loaded machine with 12 cores.

```sh
tamarin-prover --derivcheck-timeout=0 --quit-on-warning --prove picr_negotiation.spthy
tamarin-prover --derivcheck-timeout=0 --quit-on-warning --prove -D=OLDRULE picr_negotiation.spthy
tamarin-prover --derivcheck-timeout=0 --quit-on-warning --prove -D=OLDWIRE picr_negotiation.spthy
```

`OLDRULE` puts back an old rule of the pin store: a bound session was exempt
from `SuiteWeakened`. `OLDWIRE` puts back a second multistream-select header
after a verified check, as in an early version of the check. Without
`--derivcheck-timeout=0`, a busy machine can stop a well-formedness check
early, and Tamarin then warns that the results might be wrong.

CI does not run the model.

## Lemmas

"Holds" means verified for an all-traces lemma and a trace found for an
exists-trace lemma. "Fails" means a counterexample for an all-traces lemma
and no trace for an exists-trace lemma.

| Lemma | What it says | Current rules | `OLDRULE` | `OLDWIRE` |
| --- | --- | --- | --- | --- |
| `exec_verified` | Two peers can connect over TLS with a verified check. | holds | holds | holds |
| `exec_absent` | A peer can connect to a peer without the check. | holds | holds | holds |
| `exec_bound_noise` | Two BP-T peers can connect over bound Noise. | holds | holds | holds |
| `strip_without_check` | Without the check, an attacker can steer two TLS peers to bound Noise. | holds | holds | holds |
| `check_stops_strip` | With the check on both sides, two TLS peers never connect over Noise. | holds | holds | holds |
| `absent_needs_a_peer_without_check` | The attacker cannot make the check absent. | holds | holds | holds |
| `no_noise_after_tls` | After a host has accepted TLS from a peer, it accepts no Noise from that peer, bound or not. | holds | fails | holds |
| `bound_noise_after_tls_is_refused` | That case happens, and the store refuses it. | holds | fails | holds |
| `bound_noise_after_tls` | The attack: bound Noise accepted below a learned TLS level. | fails | holds | fails |
| `bound_noise_after_tls_needs_a_peer_without_check` | The attack needs a peer without the check. | holds | holds | holds |
| `no_second_header` | No multistream-select header crosses the channel after the exchange. | holds | holds | fails |
| `dialer_bytes_do_not_depend_on_the_answer` | A dialer sends the same bytes after a verified and after an absent exchange. | holds | holds | fails |

The model is small, and several lemmas follow almost directly from its rules:
those about the header, and with the current rules also `no_noise_after_tls`.
Their value is the comparison. The same lemmas fail with the old rules, and
Tamarin finds the attack by itself.

With `OLDRULE`, Tamarin finds the attack in eight steps. Both peers run
BP-T, and one of them does not run the check. A first session runs TLS and
the host pins level 3. In a second session, the attacker removes TLS from
the plaintext negotiation. The session is bound Noise, the check is absent,
and the exemption lets the store accept it below the pin.

## What the model leaves out

- The cryptography of the handshakes. A secured channel is a fact that the
  attacker can neither read nor change. The model shows what follows from
  the rules, not that TLS or Noise provides such a channel.
- Every protocol except TLS with a hybrid group (level 3) and classical
  Noise (level 0).
- Pin expiry, static pins, global floors, the binding latch and
  `BindingLost`, and every policy except `on_weakened = Refuse`.
- Byte framing. A frame is a term, and the muxer negotiation is one header
  and one proposal.
