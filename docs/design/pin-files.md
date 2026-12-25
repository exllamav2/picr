# Pin files

Date: 2026-12-24  
Status: the rules for the four libp2p guards. All four implement them.

A guard learns how strong the sessions with a peer are. Without a file it
forgets this when the process ends, and the next weak session looks like a
first contact. With a pin file the guard loads its pins when it starts and
saves every change by itself.

## In a host

```go
// Once, in the same step that creates the identity key of the node:
if err := picrlibp2p.CreatePinFile(path); err != nil {
	return err
}

// At every start, before the node listens or dials:
guard, err := picrlibp2p.OpenGuard(path, picr.DefaultPinPolicy())
if err != nil {
	return err // do not go on with an empty guard
}
defer guard.Close()
```

A node that already has its key needs the first step once by hand.

| | Go | Rust | JavaScript | Python |
| --- | --- | --- | --- | --- |
| Create, once | `CreatePinFile(path)` | `create_pin_file(path)` | `await createPinFile(path)` | `create_pin_file(path)` |
| Open, at every start | `OpenGuard(path, policy, options...)` | `Guard::open(path, policy)` | `await openGuard(path, policy, options)` | `Guard.open(path, policy=…)` |
| Save now | `Flush()` | `flush()` | `await flush()` | `flush()` |
| Stop | `Close()` | `close()` | `await close()` | `close()` |
| Look | `PinFileStatus()` | `pin_file_status()` | `pinFileStatus()` | `pin_file_status()` |
| Records without a guard | `SavePins`, `LoadPins` | `save_pins`, `load_pins` | `savePins`, `loadPins` | `save_pins`, `load_pins` |

Open takes the options of the normal constructor. In JavaScript everything
that needs the file system has its own entry point.

The first and the last row belong to the cores, for tools and for hosts with
their own storage. The guards pass the create function on. Load returns the
records and a stamp. Save takes the stamp of the content that the records are
based on and returns the new one:

```go
pins, stamp, err := picr.LoadPins(path, capacity)
// … change pins …
stamp, err = picr.SavePins(path, pins, stamp)
```

Without a stamp, save replaces whatever is there. It refuses records that no
store could have (`level_above_maximum`, `no_evidence`).

## Rules

### The file

- The format is [PICRPINS v1](../../tests/vectors/README.md#pin_snapshotjson).
  A file that one language wrote works in the other three.
- The key of a record is the peer ID in base58, such as `12D3KooW…` or
  `Qm…`. Go writes it with `peer.ID.String()`. Any other key is an error.
  The guard never skips a record. It also refuses to restore a pin for
  something that is not a peer ID, because the next start would then fail.
- Static pins, counters and audit events are not in the file.
- Open follows links once and then uses the real absolute path. A save
  therefore replaces the file and not a link to it. On Windows, the Go guard
  cannot follow the links of a path that goes through a junction or a mounted
  folder. It then uses the path as given, and it opens only if the file itself
  is no link.
- A save writes a new file beside the old one and renames it, so the guard must
  be able to write in the folder. A file that is itself mounted cannot be
  replaced: with `docker run -v ./pins:/app/pins`, or a `subPath` of Kubernetes
  that names the file, every save fails with `EBUSY`. Mount the folder instead.
- Create and open must mean the same file. For the system, `link/..` is the
  parent of the link's target. Windows removes both words before it looks.

### Create and open

- Create writes an empty file with mode 0600. It fails when the path exists,
  also as a link that leads nowhere. It never replaces anything, not even
  when two programs create the file at the same time. When it fails half way,
  it removes what it made.
- Open fails when the file is missing. The error says what to do: create it
  once, or restore a backup if the node had one. The host must not go on with
  an empty guard. A deleted file would then turn every peer into a first
  contact.
- Open fails on a damaged file, an unknown version, a wrong key and more
  records than the policy's capacity. It changes nothing on the disk.
- Open keeps every refresh time as stored, as section 7.5 of the
  specification says.

### When the guard saves

| Change | Saved |
| --- | --- |
| New pin, higher level, first binding, expired pin removed, reset, restored pin | 1 second after the first one |
| Only a newer time or another suite in a pin | Within an hour, or together with any other change |
| None: the session was refused or unobservable, or gave no evidence | Not at all |

- The delay starts with the first unsaved change, so a busy node cannot
  postpone its save.
- A slow save makes the next one wait 100 times as long as it took, at most
  ten seconds. So saving takes about 1 % of the time or less, unless one save
  needs more than 0.1 seconds. No save is planned while one runs, because the
  pause depends on it.
- A change that arrives during a save belongs to the next one.
- The delays use a clock that no time service changes.
- Flush saves at once. Close saves at once and ends the automatic saves. The
  guard then still works in memory. Both do nothing without a pin file.
- A JavaScript or Python program that ends by itself, without close, first saves
  a new pin or a reset that is due. That holds up its end for a second, or for up
  to ten seconds after a slow save. With close it ends at once. A Go or Rust
  program does not wait, so it loses such a change.
- A signal that nobody handles ends a program at once, and such a change is lost:
  SIGTERM, and Ctrl-C except in Python. In JavaScript `process.exit()` and an
  uncaught error lose it too. A service handles its signals and calls close.

### Locks

- The guard's lock covers only the copy of the records. Text form, checksum,
  write, sync and rename run without it, so handshakes do not wait for the
  disk.
- A second lock lets only one save run at a time. It is always taken first.
- JavaScript has no locks. There the write and the sync are asynchronous. The copy is
  not: with 100,000 pins nothing else runs for about half of the save. Nor are the calls
  that make, compare and rename the file. They are short, unless the
  [file system does not answer](#limits).

In Go, on btrfs on an encrypted SSD where one sync takes 2 ms (medians of 15
saves, Go 1.27.4, 24 December 2026):

| Pins | File | Guard locked | Whole save |
| --- | --- | --- | --- |
| 100 | 7 kB | 0.01 ms | 4 ms |
| 1,000 | 73 kB | 0.1 ms | 7 ms |
| 10,000 | 730 kB | 1.2 ms | 27 ms |
| 100,000 | 7.3 MB | 18 ms | 250 ms |

Every guard has a benchmark. It times a save and an open with 1,000 and 100,000 pins,
and measures how much memory a pin takes. Run it in the folder of the guard. The file
is in the temporary folder of the system, so `TMPDIR` chooses the disk.

| Guard | Benchmark |
| --- | --- |
| Go | `go test -run '^$' -bench PinFile` |
| Rust | `cargo run --release --example bench` |
| JavaScript | `node --expose-gc test-support/bench.ts` |
| Python | `python3 tests/bench.py` |

With many pins an open takes longer than a save, because it checks that every key is
a peer ID in base58. It runs once, before the node listens. A pin takes 110 to 130
bytes of memory in Go, Rust and JavaScript, and about 300 in Python. So a full store of
100,000 pins takes 11 to 30 MB.

### When a save fails

- The node keeps running, and the pins in memory still protect it.
- The old file stays as it was, and no temporary file is left.
- The guard tries again every 10 seconds until it works, also when more pins
  change in the meantime.
- Flush and Close return the error.

### When something else changes the file

- The guard knows its file by the stamp: the length and the checksum, which
  is the last four bytes. A copy with the same content is the same file.
- Every save compares the stamp before it writes anything, and again right
  before the rename. If the file has another content, the save fails with
  `PinSnapshotChangedError` (Rust: a variant `Changed`) and nothing is
  overwritten.
- After that the guard ends its automatic saves, because one of the two
  states would be lost. The node needs a restart to go on with the changed
  file. Until then flush and close fail with the same error, even if the old
  content is back or the file is gone.
- If the file is gone and was not changed before, the guard writes it again,
  because it has the content.
- There is no lock file. After a crash it would stop the next start.
- So stop the node before a tool changes the file. The tool is
  `python -m picr.pin_file` and works with the pin file of every guard:
  `create` writes the empty file once, `show` and `check` read it, and
  `reset FILE PEER` removes one pin (`reset FILE --all` removes all of
  them).

### Status

| Field | Meaning |
| --- | --- |
| path | The real path, empty without a pin file |
| pins, capacity | Records in memory, and how many fit |
| expired | Records that are too old to protect |
| future | Records with a refresh time ahead of the clock |
| unsaved | Whether the file lacks a change |
| last saved | Time of the last save by this guard, if any |
| failed saves, last error | Number of failed saves. The error is empty after a save that worked |

A full store gives new peers no pin. The guard's counters have the number of
sessions for which that happened (`StoreFull`, `store_full`, `storeFull`), and
its log says that the store is full, see below.

## What the guard logs

A guard writes to the usual log of its language: `log/slog`, `tracing`,
`logging` and `console`. Go and JavaScript have an option for another
target. Everything is a warning, except a failed save, which is an error.
[When a session is refused](../add-picr-to-a-node.md#when-a-session-is-refused)
says what a refusal means and what to do.

| Line | Fields | When |
| --- | --- | --- |
| `picr: refused session`, `picr: refused negotiation check` | `peer`, `protocol`, `reason`, `advice`, `left_out` | At most one line per peer in 10 minutes, and for at most 100 peers in that time, see below |
| `picr: weaker session accepted` | The same | The policy only logs weaker sessions (`on_weakened = Log`), and this one is below the learned pin. The same limits |
| `picr: pin store is full` | `pins`, `advice` | A new peer gets no pin because the store is full. At most once in an hour. `pins` is the number that the store holds. Raise the capacity of the pin policy |
| `picr: cannot see the key exchange` | `protocol`, `advice` | The guard accepts a session whose transport cannot report its key exchange. Such a session makes no learned pin and is held against none. Once for each protocol in the life of the guard, and for at most 16 protocols |
| `picr: no guard wraps the security protocol of a connection` | `transport`, `advice` | Only in Rust: the `Behaviour` accepts a connection over a security protocol that is not wrapped. It changes no pin. Once for each transport |
| `picr: …, so a peer without a pin could be anybody. …` | None | Only in Python: `install` finds a security protocol that does not always prove who the peer is, such as plaintext. Once for each protocol |
| `picr: stored pins are ahead of the clock` | `path`, `pins` | Open |
| `picr: saving the pins failed` | `path`, `error` | First failure of a series, and always when something else changed the file |
| `picr: saving the pins works again` | `path` | First save after a failure |

- `left_out` is the number of lines that these limits left out since the last
  one. Refusals and accepted sessions are counted apart, so an accepted session
  never uses up the line of a refusal. A reset allows the next line of both for
  that peer.
- A session below a static pin gets its line even if 100 other peers have had
  one. New identities are free, so strangers could otherwise use up the lines
  and hide the downgrade of a peer that the operator has named.
- `protocol` is the security protocol. A connection without one has the name
  of its transport there: `quic-v1`, `webtransport`, `webrtc-direct`, `webrtc`,
  or `native` if the guard cannot tell.
- The line is written after the guard has released its locks, so a slow log
  does not hold up other handshakes.
- The Python guard also writes the audit events of every session, at level INFO.
  And it has warnings without `picr:` in front: about QUIC sessions whose key
  exchange it cannot read, about values from a security transport of your own that
  it cannot use, and about connections that do not close.

The reason names every finding that refused, joined with `; `. The advice is
one text. If several fit, the one that is higher in this table counts.
`reset(peer)` is written as in the language, such as `Reset(peer)` in Go.

| Reason | Advice |
| --- | --- |
| Negotiation check required, and the peer does not run it | `update the peer or do not require the check` |
| Any other error text of the negotiation check | `a reset does not help against a refused negotiation check` |
| `level 0 is below the static pin 3` | `a reset does not help against a static pin` |
| `level 0 is below the global floor 1` | `a reset does not help against the global floor` |
| `the suite is unknown` | `a reset does not help: the policy refuses unknown suites` |
| Python only: `require_group_capture is set and the connection cannot report its TLS group` | `install the guard before the listeners start, or do not set require_group_capture` |
| `level 0 is below the learned pin 3 (the suite is unknown)` | `add the suite to the registry if it is strong enough` |
| `level 0 is below the learned pin 3` | `if the peer changed on purpose, call reset(peer)` |
| `the session has no binding, but earlier sessions had one` | The same |

A level can have a note that explains it:

- ` (the transport cannot report its key exchange)` for an unobservable
  session,
- ` (the suite is unknown)` when the policy only logs unknown suites. A reset
  would then give up the pin of a peer that has moved to a suite which this
  registry does not have yet.

An accepted weaker session has the reason of the learned pin, and always the
advice `the default policy would refuse this session`. Other findings that the
policy only logs get no line. The counters and the audit events have them.

## Tests

Every guard has these eight tests. They use the public functions and real
files.

| | Test | It passes when |
| --- | --- | --- |
| 1 | Learn and wait, without flush or close. Restart. Then reset, close and restart | The guard saves the pin by itself. The weaker session is refused after the first restart and accepted after the second |
| 2 | A process learns and flushes all the time. Kill it with `SIGKILL`, at least 20 times | The file opens every time and has every pin that a flush confirmed |
| 3 | Fill a real small disk, save, make room, save | The first save fails, the old file still loads, no temporary file is left, the weaker session is still refused, the second save works |
| 4 | Open a missing and a damaged file, create over a file and over a dead link | All four fail and change nothing |
| 5 | Two guards on one file, both learn, both save | The second save fails with `PinSnapshotChangedError`, and the first guard's pin is in the file |
| 6 | Learn, restart with the clock in 1970, learn from another peer, save, correct the clock, restart | The weaker session is refused at every step |
| 7 | Observe, reset and flush from several threads at once, then close | The file has exactly the pins in memory. In Go the race detector runs |
| 8 | Create and open `link/../pins`, where the link leads to another folder | Both mean the same file |

[`tools/interop`](../../tools/interop/README.md#pin-files) also starts every
guard with the file of every other guard.

`tools/small_disk.sh` runs a command with `PICR_SMALL_DIR` set to a 64 KiB
file system. Test 3 is skipped without it. The test must never fill a normal
disk: it writes at most 1 MiB and fails if that fits.

A disk can need 10 ms or more to sync a file, and then the pause after a save
is longer than a second. Tests that wait for a second automatic save must
shorten the pauses.

## Limits

- A crash loses the changes of the last second. On a slow disk it can be the
  last ten seconds and the time that the save takes. A change of only the time
  or the suite of a pin can wait up to an hour, so a crash can lose an hour of
  those.
- Open only reads. If the node may not write to the directory, the log says so
  after the first change, which can take an hour if no new peer comes.
- A pin file has at most 64 MiB. That is enough for about 900,000 pins. With
  more, every save fails.
- A pin that is first learned while the clock is far behind expires when the
  clock is corrected. Start the node after the time service.
- When the clock jumps ahead by more than `max_age`, a peer that connects at
  that time loses its pin. The other pins count again after a restart with the
  right time, unless the store was full: then the first new pin removes them all.
- A pin that is dated in the future lasts longer than `max_age`. Reset removes
  it.
- Another program can still change the file between the last check and the
  rename. There is nothing but these two system calls between them.
- The sync of the folder after the rename is best effort. If it fails, the save
  counts as done, but a power failure in the next seconds can bring back the file
  from before it.
- FAT and exFAT, the usual formats of USB sticks, have no journal, so keep the file
  on another file system. On FAT a power failure can leave a damaged file, even
  after the save has returned. On exFAT, one during a save can remove the file. ext4,
  xfs, btrfs and F2FS lost nothing in [our tests](../testing.md#long-runs).
- A save on a network drive waits until its server answers, and so do flush and
  close. They have no time limit of their own. Handshakes go on meanwhile, but in
  JavaScript the whole program stands still. So keep the file on a local disk there.
- On NFS 4 a program that reads the file while the guard replaces it can get the error
  "stale file handle" (`ESTALE`). It has to read the file again. We tried
  [NFS](../testing.md#long-runs) and no other network file system.
- A process that is killed while it saves can leave a temporary file with a
  name like `.pins.tmp-123` next to the pin file. Delete it when the node is
  stopped.
- A process that is killed in the middle of create can leave a file that open
  refuses. Delete it and create it again.
- Anyone who can write the file can lower pins. An older copy of the file is
  valid too. The checksum only finds damage.
- The file shows which peers the node had sessions with, and when.
- File modes are promised on Unix only. On Windows the file has the rights of
  its folder, also after each save. So protect the folder, not the file.
- Windows does not replace a file that has the read-only attribute. While the pin
  file has it, every save fails. On Unix a save replaces such a file.
- Windows does not rename or replace a file that another program has open, unless
  that program allows it. A virus scanner may open every new file for a moment,
  so a save tries again there for about a second, unless the pin file changes in
  the meantime. Then it fails like any other: the guard tries again by itself,
  and Flush and Close return the error, so call them again. Without a stamp, the
  save that fails can be the one with the newer records, so save the newest
  records again after its error. The temporary file can stay in the folder after
  such a failure.
- Windows cannot sync a folder. After a power failure, the file can be the one
  from before the last save.
