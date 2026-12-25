# Testing

What is tested, how to run it, and what the tests cannot show. The second half
of this page has the rules that the tests protect. Keep them when you change
the code.

## What is tested

| Layer | What it shows | Run it |
|---|---|---|
| Requirements | Every MUST, MUST NOT, SHOULD and SHOULD NOT of the specification has a test in each language, or the table says why not. | [`spec/requirements.md`](../spec/requirements.md); `python3 -m unittest tools/test_requirements.py` checks the table |
| Shared vectors | All four languages give the same bytes, results and audit events for offers, negotiation, pins, pin files and the negotiation check. All four guards map protocols and TLS groups to the same suites. | The tests of each package. [`tests/vectors/`](../tests/vectors/README.md) describes the files. |
| Random histories | Go, TypeScript and Python do what the Rust core does, also after restarts, with hostile records and with sessions that cannot report their suite. | `tools/difftest.sh` |
| Model of the pin store | The Rust store agrees with a separate reference model in every history of a small world. | `cargo test -p picr-core --test model_check` in `impl` |
| Random histories with rules | Random operations never break the rules [below](#the-pin-store), also when the clock goes backwards. | `cargo test -p picr-core --test pin_fuzz` in `impl` |
| Models of the messages | Every codec agrees with an independent model on valid and damaged input. | `tools/check_codec_properties.py` with `snapshots`, `noise` or `negotiation` |
| Model of the negotiation check | For every pair of short protocol lists, no change to the plaintext negotiation leads to a wrong result. | `python3 -m unittest tools/test_negotiation_check.py` |
| Fuzzing | The decoders survive hostile bytes and give the same answer as the model. | The jobs `fuzz` and `go` in [`ci.yml`](../.github/workflows/ci.yml) list the commands. |
| Real connections | Each guard refuses a weaker session before the muxer or the application uses it. | The tests of each guard |
| Between the languages | Nodes of all four stacks connect, send data both ways, pin each other and refuse a downgrade, with and without the negotiation check. Every guard starts with the pin file of every other guard. | [`tools/interop/run.sh`](../tools/interop/README.md) |
| Under attack | A proxy removes TLS between real Go and Rust nodes. The result fits the policy in every case, and a classical peer causes no alarm. | [`tools/mitm/run.sh`](../tools/mitm/README.md) |
| In a browser | The JavaScript guard works in Chrome. | [The browser check](../tools/interop/README.md#browser-check) |
| Pin files | A kill during a save, a full disk, two guards that save one file in turn and a clock that was behind lose no saved pin and leave no damaged file. | [Eight tests](design/pin-files.md#tests) in each guard |
| libp2p versions | Each guard passes its tests with older and newer versions of its libp2p packages. | `python3 tools/try_libp2p_version.py GUARD NAME=VERSION`, by hand, with the network; [the results](add-picr-to-a-node.md#tested-libp2p-versions) |
| Oldest versions | Each package passes its tests with the oldest language version that the [README](../README.md#requirements) names. | CI runs Go 1.22 and 1.26, builds with Rust 1.88, and runs Python 3.11 without py-libp2p. By hand, on 25 December 2026: the tests with Rust 1.88, Node 26.0 and 26.5, and Python 3.11 with py-libp2p. |
| Packages | A new project can install each package and use it. | `tools/release/consumers.sh all`. By hand, on 25 December 2026: the npm packages with pnpm 10 and 12, Yarn 1 and 4, and Bun 1.5. |
| Documents | The links work, and the programs in the guides run. | `tools/check_docs.sh --examples` |
| Real programs | Four existing programs work with a guard, together with nodes that have none. | By hand; [what it took](ADOPTION.md#tried-with-real-programs) |
| Long runs | Thousands of hostile peers, restarts, killed processes and power losses leave no leak and no wrong pin. | By hand; [the results](#long-runs) |

CI runs all of this on every pull request, except what the table marks as *by
hand*. For a change to one package, its own tests are enough to start with; the
README of the package has the command.

Some tools need more than the languages:

- `tools/small_disk.sh <command>` gives the command a file system of 64 KiB.
  The tests that fill a disk need it, for example
  `../../tools/small_disk.sh go test -run FullDisk .` in `impl/picr-libp2p-go`.
- `tools/difftest.sh` skips a language that is not installed. Set
  `PICR_REQUIRE_ALL_REPLAYS=1` to require all of them.
- `python3 tools/check_registry_parity.py` compares the suite tables of the four
  cores, and `python3 tools/gen_iana_snapshot.py --check` compares them with a
  saved copy of the IANA registry. Neither needs the network.
- `tools/check_pin_snapshot_parity.sh` lets each language read the pin files of
  the other three.
- `tools/formal/picr_negotiation.spthy` is a Tamarin model of the negotiation
  check, the muxer negotiation after it, and the pin rule for bound sessions.
  It needs Tamarin and Maude, and CI does not run it.
  [Its README](../tools/formal/README.md) has the commands and says what each
  lemma shows.

A test that only accepts the right sessions is not enough. Refusals, the order
of audit events, their fields, what is deleted and what is saved all count.

## What the tests cannot show

- **The proofs are about models, not the code.** The
  [Tamarin model](../tools/formal/README.md) proves the negotiation check and the
  pin rule for bound sessions for any number of sessions, but with two protocols,
  no cryptography and no expiry. The model check covers every history of three
  operations, or four for a store that is full, with two or three peers. It says
  nothing about longer ones.
- **It is all one computer.** The connections run over loopback. Only the [mixed
  networks](#long-runs) had delays and losses, and those were simulated. No node ran
  for longer than two hours.
- **CI tests each guard with one version of its libp2p.** Its `INTERNALS.md` names
  the versions. [Others were tried by
  hand](add-picr-to-a-node.md#tested-libp2p-versions). A version that nobody tried
  can behave differently, above all in Python, where the guard reads the TLS group
  of a QUIC session from private parts of aioquic.
- **WebRTC is only half tested.** The Go guard has tests with real WebRTC
  connections. The others use a stand-in, and real connections were tried by hand
  on 24 December 2026.
- **Fuzzing is short.** Each target runs for 30 seconds on a pull request, and
  for ten minutes once a week.
- **The disk is healthy.** The tests kill the process and fill the disk. Power
  losses, on a simulated disk that keeps what it has confirmed, and a network file
  system were tried only [by hand](#long-runs).
- **Linux comes first.** On macOS and Windows, CI runs only the tests of each
  package.
- **Time is not measured.** No test looks for something that an attacker could
  learn from how long a refusal takes.
- **Nobody from outside has looked.** The code and its tests come from the same
  project. A wrong idea in one can be in the other.

## The rules that the tests protect

### The pin store

The shared vectors and the random tests hold all four cores to these rules.
[Section 7 of the draft](../spec/draft-v0.2.md) has the full text.

- **The store never has more records than its capacity.** `observe` removes
  expired records when it needs room for a new peer. `restore` never does, so
  expired records count there. Replacing the record of a peer always works.
- **`restore` trusts its input.** It checks the form and the limits of a record.
  It cannot know whether the record is true: whether `last_suite` is a real suite,
  fits the level, or was written honestly. A forged `last_suite` can cause or hide
  an audit event, but it never changes a verdict.
- **Times stay as they were stored**, also when they are ahead of the clock. Each
  core has a test that starts once in 1970, saves, gets the right time and still
  refuses the weaker session.
- **A record without `last_suite` is valid.** The next session that refreshes the
  record fills it in without an event. An export and an import keep it exactly.
- **A record goes as a whole.** Expiry and `reset` also remove `last_suite`. The
  next accepted session starts a new record, and no event connects it with the old
  one.
- **The order of the audit events counts.** If one session raises the level, has
  the first binding and changes the suite, the order is `Raised`, `BindingPinned`,
  `SuiteChanged`.
- **An event is not a deletion.** A refused session can report `Expired`, but the
  record stays. An accepted one replaces the expired record with exactly the one
  that the rules give. Records that `observe` removes for room are really gone. A
  record that disappears in any other way is a fault, even if an event says so.
- **A refused or unauthenticated session changes nothing about its peer.** It does
  not change `last_suite` or `last_refreshed`, it removes no expired record, and it
  makes no new one.
- **The level of a record only goes up.** It can be lower only after the record was
  removed or replaced: by expiry, for room, by `reset` or by `restore`.
- **A record expires exactly `max_age` after `last_refreshed`**, that moment
  included. The clock of a host must not go backwards. Some tests do that anyway,
  and check only the rules that hold even then.
- **For two sessions with the same time and level, the order of their arrival
  counts.** The specification has no other rule for that.
- **Nothing outside can change the store.** What `restore`, the getters and the
  exports take or return is a copy. This matters in languages with pointers or
  references.

### The guards

Unknown, unobservable and missing evidence must never count as a strong suite.
That would be the worst fault of a guard: floors and static pins would no longer
refuse, and the guard would learn a pin that no session has earned.

- A protocol id or a TLS group that the registry does not have is unknown, not
  hybrid. The drafts for hybrid Noise are unknown too, until their ids are final.
- An unknown TLS group must not count as a common one, such as X25519MLKEM768. If a
  transport can never report its group, its sessions are unobservable.
- A global floor above 0, a static pin and `on_unknown_suite = Refuse` each refuse
  an unknown suite on their own.
- An accepted session with an unknown suite can remove an expired record. A refused
  one can report the expiry, but the record stays.
- An unobservable session, such as one over QUIC in Rust, is no evidence. The
  floor, the static pin and the action for unknown suites apply to it. The learned
  pin is neither read nor changed: no `SuiteWeakened`, no refresh, no expiry.
- The lists of transports are honest. *Unguarded* means that a transport bypasses
  the guard, *unobservable* that the guard judges its sessions without knowing the
  suite. The guard guesses in neither case. Such a transport stays in the list until
  it reports the group that ran.

### The negotiation check

The check of [spec/bp-c-libp2p.md](../spec/bp-c-libp2p.md) has the same shared
vectors in all four guards. Keep these properties when you change it:

- A refused check never reaches the pin store. It makes no pin, and the
  store's counters do not move.
- A verified check is not binding evidence. The learned floor still refuses a
  peer that truthfully dropped TLS.
- A peer that does not run the check is counted as absent. An error in the
  exchange is never counted as absent, and a connection that ends is never
  counted as a refusal.
- The listener answers before it checks, so that both peers can report the
  same reason.
- With an absent peer, the local muxer negotiation gets every byte that the
  exchange read, and the TLS state and the binding evidence of the session
  stay readable.
- The result does not depend on how the received bytes are split into reads.
- Each peer ends an exchange that stalls, at every point of it.

## Random histories with rules

`impl/picr-core/tests/pin_fuzz.rs` runs random sequences of `observe`, `restore`,
`reset`, export and import. The peers, the policy, the static pins, the capacity and
the clock are random too, and so are known, unknown and missing suites. The clock
can go backwards. Before each `observe`, a model calculates from the store what has
to happen. So a missing event, an extra event and a wrong record each make the test
fail. It compares:

- how many `Raised`, `BindingPinned`, `SuiteChanged`, `Expired` and `StoreFull`
  events there are, and their fields;
- the capacity, and the level that only goes up;
- which records `restore` accepts, and the store after it;
- that a refused or unauthenticated session changes nothing;
- that an export and an import lose nothing.

When it finds a failure, make the case as small as possible and add it to the shared
vectors, so that every language runs it.

This test has no unobservable sessions. The shared vectors, the model of the pin
store, the tests of the Rust guard and `tools/difftest.sh` have them. The last one
also compares the `TransportUnobserved` events of all four languages.

## Long runs

On 24 December 2026 we let every guard run for longer than a test can, on one
computer and over loopback. CI does not repeat these runs.

**Hostile peers.** One node with a guard, and thousands of peers that connect to
it, each with a new connection:

| The peer | Go | Rust | JavaScript | Python |
|---|---|---|---|---|
| comes with a suite below its learned pin | 10,000 | 10,000 | 10,000 | 3,000 |
| comes with a suite below its static pin | 1,000 | 1,000 | 1,000 | |
| fails the negotiation check | 5,000 | 5,000 | 5,000 | 1,500 |
| stays silent, or sends half of its offer | 330 | 1,500 | 6,000 | 900 |
| goes away right after the handshake | 10,000 | 10,000 | 10,000 | 3,000 |
| gives up during the handshake | 10,000 | 10,000 | 10,000 | 3,000 |

The guard refused every session that it had to refuse, before the muxer, and a
silent peer lost its connection when its time was over. Afterwards no connection,
task or open file was left. The memory went back, or it grew in the same way
without a guard, for example in the list of peers that go-libp2p, js-libp2p and
py-libp2p keep.

**New peers all the time.** One node got 40,000 connections in Go and in Rust and
10,000 in JavaScript, three of four from peers that it had not met. Its store had
room for 1,000 pins. In JavaScript it learned none, because a js-libp2p node cannot
see the group of a TLS session that it accepted. At the end the node had about as
much memory in use as the same one without a guard: 16.4 and 15.1 MB of heap in Go,
3.5 and 3.2 MB in Rust, 25.6 and 25.0 MB in JavaScript. In Python, 4,000
connections gave the same picture.

**Kills.** Four nodes with pin files connected to each other for ten
minutes. Their clock ran ahead, so that pins expired. Peers were reset and
refused, and nodes were killed with `kill -9` and started again:

| | Go | Rust | JavaScript | Python |
|---|---|---|---|---|
| Attempts to connect | 894 | 796 | 32,224 | 6,376 |
| Kills | 21 | 20 | 14 | 14 |

At the end, the store, the file and a model of the pins were the same on every
node. In JavaScript and Python every result on the way was compared with the model
too, 65,812 and 13,012 times, without a difference.

**A mixed network.** On 25 December 2026, two nodes of each language ran for two
hours on a simulated network with a delay of 40 ± 20 ms and 1 % of lost packets. They
dialed each other with TLS, Noise and QUIC, only JavaScript without QUIC. Nodes were
killed 186 times and closed 13 times, and no restart lost a saved pin. No guard refused
any of the 5,665 honest dials. 75 of them failed, all over QUIC to a Python node,
which [also happens without PICR](add-picr-to-a-node.md#tested-libp2p-versions). 70
times a program with the key of a known peer offered nothing but Noise, and was refused
each time.

The runs also showed two things that are different now. On a slow disk a new pin
reached its file up to a minute late; the limit is [ten seconds
now](design/pin-files.md#when-the-guard-saves). And after a refusal, `reset` alone
does not make the next connection work at once, because go-libp2p and py-libp2p
wait before they dial that address again. The READMEs of both guards say so, and
how to end the wait.

**One call for each node.** On 25 December 2026 eight nodes ran for 75 minutes, in
two runs, with the calls that set up a whole node: `Protect` in Go, `protect` in
JavaScript, `install` in Python, and `tls_and_noise` with the `Behaviour` in Rust. One
Rust node had a Noise without a guard on purpose. The network was a simulated one again,
first with a delay of 20 ± 10 ms and 1 % of lost packets, then with 40 ± 20 ms and 2 %.
Nodes were killed 217 times. Two more programs had the keys of all nodes. One of them
offered only Noise, and the other one only TLS without a post-quantum group.

- 6,809 times they tried to pass for a node with a known pin, over a connection that
  shows its key exchange. No try got through. Over the others, which are TLS that a
  JavaScript node accepts and QUIC at a Rust node, they got in, as the [threat
  model](threat-model.md#what-the-current-guards-cover) says.
- 6,294 times one honest node dialed another. No guard refused such a dial. 357
  failed: 306 because py-libp2p does not dial a peer again for a while after a dial that
  failed, 36 because the other node was killed just then, 9 because of a [bug in rustls
  0.23.48](https://github.com/rustls/rustls/issues/3520), which only the first run had,
  5 because rust-libp2p answers only one ping stream of a connection at a time, and 1
  because go-libp2p gives a dial to a local address 5 seconds, which lost packets can use
  up. Two programs without PICR had the same failure in 1 of 10,000 dials there.
- 2,133 times a program with the stolen key and the real node came to the same node at
  nearly the same moment. No guard refused the real node, and 105 of its dials failed
  for the reasons above. At the Rust node with the unguarded Noise, 21 connections with
  a stolen key were let in at first. The `Behaviour` closed each of them before the program
  with the stolen key got an answer to its ping.

**Power loss.** On 25 December 2026 every core and guard created a pin file and
saved pins on a simulated disk that can lose all that is not synced. The power went
off after each call, which could leave 12,597 states, and 1,600 times at random. The
file always had every pin from the last finished save. Before `create` returns, it can
be missing or damaged, and open refuses both. In a virtual machine the same held after
10,813 power losses on ext4, 551 on xfs, 981 on F2FS and 14,050 on btrfs. Two more
cut the superblock of btrfs, which then could not be mounted. On Windows, and on
[FAT and exFAT](design/pin-files.md#limits), a finished save can be lost. No drive that
loses synced data was tried.

**NFS.** On 25 December 2026 the tests of the pin files ran by hand on NFS 3 and 4.2
too, for every core and guard, but without the shared cases of the Rust core. One virtual
machine was the server and the client. Two tests failed, and no pin was wrong. The one
that reads the file while another program replaces it got the error "stale file handle" on
NFS 4.2, in all four cores. And one Go test could not remove its folder, because NFS
keeps a deleted file there while it is open.

In 32 more runs the server went away for 8 seconds in the middle of a save. The save
waited, and no pin was lost. In JavaScript the whole program stood still meanwhile: 9
seconds on NFS 3, and 23 on NFS 4.2, where a new server first waits for its old clients.
It waited 10 seconds here, and Linux has 90 as the default. The [limits of pin
files](design/pin-files.md#limits) say what this means for a node.

## Planted faults

A planted fault shows whether a test would notice: change one thing in the code, run
the tests, and put it back. On 24 and 25 December 2026 programs did this for every
small change of these kinds, one after the other: a comparison or another operator
swapped, a condition that always or never holds, a number plus one, a `true` for a
`false`, and a statement left out. That was a script of our own, which is not in this
repository. Rust had cargo-mutants 27.1.0 instead. It swaps operators too, and makes a
function return a default value, but it does not leave out statements, change numbers,
or let an `if` always or never hold. A fault that makes a test hang
counts as noticed. TypeScript ran without a check of its types.

The numbers are of 25 December 2026, 01:17 UTC, and those of the Rust guard of 06:20 UTC.
For the guards in Go, JavaScript and Python the second table has the code that is newer. In
the Rust guard, cargo-mutants finds nothing to change in `src/transport.rs`, so 3 faults
were planted there by hand, and the tests notice all of them. For the `Behaviour`, 39 faults
were also planted by hand. The tests did not notice 7 of them. Three were gaps that have a
test now, and 4 change nothing.

| Package | Changes | Do not compile | Noticed by a test | Left |
|---|---|---|---|---|
| `picr-core` | 405 | 67 | 321 | 17 |
| `picr-go` | 869 | 26 | 760 | 83 |
| `picr-js` | 1,009 | – | 939 | 70 |
| `picr-py` | 1,109 | 1 | 1,052 | 56 |
| `picr-libp2p-rs` | 602 | 194 | 401 | 7 |
| `picr-libp2p-go` | 1,244 | 51 | 1,132 | 61 |
| `picr-libp2p-js` | 825 | – | 799 | 26 |
| `picr-libp2p-py` | 1,365 | 2 | 1,280 | 83 |

The newer code of these three guards is `Protect` in Go, `protect` in JavaScript, the
latest log lines, and changed lines in the older files. TypeScript ran without a check of
its types here too, so its faults that do not compile are those that do not parse:

| Package | Changes | Do not compile | Noticed by a test | Left |
|---|---|---|---|---|
| `picr-libp2p-go` | 208 | 66 | 135 | 7 |
| `picr-libp2p-js` | 236 | 78 | 157 | 1 |
| `picr-libp2p-py` | 130 | 0 | 129 | 1 |

We have looked at each change that is left. None of them changes a verdict or a pin.
They are of these kinds:

- a check that another one repeats, for example the length of a key before the read
  that checks it again;
- an edge where both sides give the same result, such as `<=` for `<` where a minimum
  is computed. Do not bend a test to catch these;
- the size of a buffer, the name of a temporary file, or work that is done once more;
- the handling of a system call that a test cannot make fail, such as the close of a
  file on a broken disk. Here only reading the code helps. The tests on a full disk
  need a mount of their own and did not run here;
- the waiting for another program on Windows, because these runs were on Linux.

CI does not repeat these runs. What such faults have shown here:

- The shared vectors are good at finding faults in the rules: swapped actions, a
  level that goes the wrong way, a wrong edge of the expiry, a wrong minimum, a wrong
  `from` in an event.
- The texts of errors and simple getters need tests of their own. Empty error texts
  and a `PinStore::policy` that returned the default went unnoticed at first.
- A fault that only costs time needs a test too: a full store that forgets its next
  expiry time looks at every record for each new peer. Each core has a test for that.
- The times of a save need tests too. In Rust a worker that saved at once, one that tried
  a failed save again without a pause, and one that never slept again after another
  program had changed the file went unnoticed at first.
- Faults planted by hand found gaps in the tests of the negotiation check. A Go
  version that lost the binding evidence of an absent peer, and one that left its
  own deadline on the connection, passed every test at first.
- A run says something only about the code that it changed. Faults in a core say
  nothing about a guard or a real connection. A fault that does not compile shows
  what the types prevent, not what the tests find.

## Maintenance rule

Do not repair a failing implementation by deleting or weakening its test: not the
case that has to fail, not the unknown input, and not the exact events or records.
If the behaviour changes on purpose, first change the specification or the design
note, and then the shared vectors and every language in the same change. In a guard,
keep the difference between a measured suite, an unknown one, a transport that is
unobservable and one that is unguarded.
