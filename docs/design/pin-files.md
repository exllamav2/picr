# Pin files

Date: 2026-12-24  
Status: the rules for the four libp2p guards. Go implements them.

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
| Open, at every start | `OpenGuard(path, policy, options...)` | `PicrHandle::open(path, policy)` | `await openGuard(path, policy, options)` | `DowngradeGuard.open(path, policy=…)` |
| Save now | `Flush()` | `flush()` | `await flush()` | `flush()` |
| Stop | `Close()` | `close()` | `await close()` | `close()` |
| Look | `PinFileStatus()` | `pin_file_status()` | `pinFileStatus()` | `pin_file_status()` |
| Records without a guard | `SavePins`, `LoadPins` | `save_pins`, `load_pins` | `savePins`, `loadPins` | `save_pins`, `load_pins` |

Open takes the options of the normal constructor. The last row belongs to
the cores, for tools and for hosts with their own storage. In JavaScript
everything that needs the file system has its own entry point.

## Rules

### The file

- The format is [PICRPINS v1](../../tests/vectors/README.md#pin_snapshotjson).
  A file that one language wrote works in the other three.
- The key of a record is the peer ID in base58, such as `12D3KooW…` or
  `Qm…`. Go writes it with `peer.ID.String()`. Any other key is an error.
  The guard never skips a record.
- Static pins, counters and audit events are not in the file.
- Open follows links once and then uses the real absolute path. A save
  therefore replaces the file and not a link to it.

### Create and open

- Create writes an empty file with mode 0600. It fails when the path exists,
  also as a link that leads nowhere. It never replaces anything.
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
  one minute. Saving takes about 1 % of the time or less.
- The delays use a clock that no time service changes.
- Flush saves at once. Close saves at once and ends the automatic saves. The
  guard then still works in memory. Both do nothing without a pin file.

### Locks

- The guard's lock covers only the copy of the records. Text form, checksum,
  write, sync and rename run without it, so handshakes do not wait for the
  disk.
- A second lock lets only one save run at a time. It is always taken first.
- JavaScript has no locks. There the write must be asynchronous.

### When a save fails

- The node keeps running, and the pins in memory still protect it.
- The old file stays as it was, and no temporary file is left.
- The guard tries again after 10 seconds, and again until it works.
- Flush and Close return the error.

### When something else changes the file

- The guard remembers the size, the modification time and the device and
  inode number of its file. It takes them before it reads the file and after
  each save. Right before the next save it compares them. If they differ, the
  save fails with `ErrPinFileChanged` and nothing is overwritten. The guard
  does not save again until the node restarts.
- If the file is gone, the guard writes it again, because it has the
  content.
- There is no lock file. After a crash it would stop the next start.
- So stop the node before a tool changes the file.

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
sessions for which that happened (`StoreFull`, `store_full`, `storeFull`).

## What the guard logs

A guard writes to the usual log of its language: `log/slog`, `tracing`,
`logging` and `console`. Go and JavaScript have an option for another
target. Everything is a warning, except a failed save, which is an error.

| Line | Fields | When |
| --- | --- | --- |
| Refused session, refused negotiation check | peer, protocol, reason, what to do, number of lines left out | At most one per peer in 10 minutes, and for at most 100 peers in that time |
| Pins ahead of the clock | path, number | Open |
| A save failed | path, error | First failure of a series |
| Saving works again | path | First save after a failure |

- "What to do" depends on the reason. A reset helps against a learned pin. It
  does not help against a static pin, the global floor or a refused
  negotiation check.
- A reset also allows the next line for that peer.
- The line is written after the guard has released its lock, so a slow log
  does not hold up other handshakes.

## Tests

Every guard has these seven tests. They use the public functions and real
files.

| | Test | It passes when |
| --- | --- | --- |
| 1 | Learn and wait, without flush or close. Restart. Then reset, close and restart | The file has the pin within 5 seconds. The weaker session is refused after the first restart and accepted after the second |
| 2 | A process learns and flushes all the time. Kill it with `SIGKILL`, at least 20 times | The file opens every time and has every pin that a flush confirmed |
| 3 | Fill a real small disk, save, make room, save | The first save fails, the old file still loads, no temporary file is left, the weaker session is still refused, the second save works |
| 4 | Open a missing and a damaged file, create over a file and over a dead link | All four fail and change nothing |
| 5 | Two guards on one file, both learn, both save | The second save fails with the error for a changed file, and the first guard's pin is in the file |
| 6 | Learn, restart with the clock in 1970, learn from another peer, save, correct the clock, restart | The weaker session is refused at every step |
| 7 | Observe, reset and flush from several threads at once, then close | The file has exactly the pins in memory. In Go the race detector runs |

`tools/small_disk.sh` runs a command with `PICR_SMALL_DIR` set to a 64 KiB
file system. Test 3 is skipped without it.

## Limits

- A crash loses the changes of the last second. After a slow save it can be up
  to a minute.
- A pin that is first learned while the clock is far behind expires when the
  clock is corrected. Start the node after the time service.
- When the clock jumps ahead by more than `max_age`, a peer that connects at
  that time loses its pin. The other pins count again after a restart with the
  right time.
- A pin that is dated in the future lasts longer than `max_age`. Reset removes
  it.
- Another program can still change the file between the check and the rename.
  This is a matter of milliseconds.
- Anyone who can write the file can lower pins. An older copy of the file is
  valid too. The checksum only finds damage.
- The file shows which peers the node had sessions with, and when.
- File modes are promised on Unix only.
