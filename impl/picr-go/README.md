# picr-go

The Go core of PICR, which protects the choice of a cipher suite against
downgrades. It has the suite registry, the offer, the negotiation check, the pin
store and pin files. It follows the Rust core in
[`impl/picr-core`](../picr-core/README.md).

The module needs only the standard library. It has no cryptography and opens no
connection.

For a go-libp2p node, use the guard in
[`impl/picr-libp2p-go`](../picr-libp2p-go/README.md), which contains this module.
Use the module directly to add PICR to another transport.

**Status:** research prototype, not audited.

## Install

Go 1.22 or newer:

```sh
go get github.com/exllamav2/picr/impl/picr-go@v0.3.0-alpha
```

## Use

The store learns how strong the sessions of a peer are and refuses a weaker one:

<!-- run -->
```go
package main

import (
	"log"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func main() {
	registry := picr.StandardRegistry()
	pins, err := picr.NewPinStore[string](picr.DefaultPinPolicy())
	if err != nil {
		log.Fatal(err)
	}

	// The transport authenticated the peer and ran X25519MLKEM768.
	hybrid := picr.GroupX25519MLKEM768
	out := pins.Observe("peer-a", picr.SessionUnbound(1_000, &hybrid), registry)
	if out.Verdict != picr.VerdictAccept {
		log.Fatal("a first session is accepted")
	}

	// The next connection of the same peer ran only X25519. Close it.
	classical := picr.GroupX25519
	out = pins.Observe("peer-a", picr.SessionUnbound(2_000, &classical), registry)
	if out.Verdict != picr.VerdictRefuse {
		log.Fatal("a weaker session is refused")
	}
}
```

The [integration guide](../../docs/integration-guide.md) shows where the calls go
in a transport. It also has a program with the negotiation check, which needs a
transport that carries offers inside its handshake.

- **One mutex for each store.** `PinStore` is not safe for concurrent use. Hold
  the mutex for every call, also for queries and saves.
- **The key must be equal to itself.** `NewPinStore` rejects float and complex
  keys, because `NaN != NaN`. It cannot find such a value inside a struct or an
  interface. A string or `peer.ID` is fine.
- **Start from `DefaultPinPolicy()`.** An empty `PinPolicy` is not valid.

## Sessions

| Session | Use it when |
|---|---|
| `SessionBound(now, binding)` | `VerifyBinding` or `VerifyBindingAs` passed on this connection. Its result is `binding`. |
| `SessionUnbound(now, suite)` | The handshake ran without that check. `nil` means that the transport can report a suite but did not do so this time. |
| `SessionUnobservable(now)` | This transport can never say which suite ran. |

Call `Observe` only when the transport authenticated the peer. In all other cases
call `ObserveUnauthenticated`, which reads and writes no pins. Never treat such a
connection as the peer that it claims to be: an attacker can claim any peer. [Typed
session evidence](../../docs/design/typed-evidence.md#go) has the reasons and lists
the old calls.

## Keep the pins in a file

`LoadPinStore` and `SavePinStore` keep a `PinStore[string]` over a restart:

<!-- run -->
```go
package main

import (
	"log"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func run(path string) error {
	pins, err := picr.LoadPinStore(path, picr.DefaultPinPolicy())
	if err != nil {
		return err
	}
	// Observe sessions, then, under the same mutex:
	return picr.SavePinStore(path, pins)
}

func main() {
	// Only at the very first start:
	if err := picr.CreatePinFile("picr-pins.bin"); err != nil {
		log.Fatal(err)
	}
	// At every start:
	if err := run("picr-pins.bin"); err != nil {
		log.Fatal(err)
	}
}
```

- `CreatePinFile` never replaces a file. If there is one, it returns an error
  that `errors.Is(err, fs.ErrExist)` finds.
- Later, a missing file (`errors.Is(err, fs.ErrNotExist)`) is an error that
  somebody has to look at. Do not go on with an empty store, because it protects
  nobody.
- Only one process may write a file. A save replaces the whole file.
- For libp2p peers use `id.String()` as the key. The raw bytes of a `peer.ID` may
  not be valid UTF-8.
- `LoadPinStoreWithReport` also counts the pins that are dated ahead of the clock.
- `LoadPins` and `SavePins` do the same with plain records. With the stamp of the
  last load or save, `SavePins` refuses to overwrite a file that another program has
  changed (`ErrPinSnapshotChanged`).

The [integration guide](../../docs/integration-guide.md#5-keep-the-pins-over-a-restart)
has the rules, all the errors and what to do about them.

## Test

```sh
go test ./...
```

The tests run the shared cases in `tests/vectors/` and a fuzz test of the offer.
`cmd/picr-difftest` repeats random histories of the Rust core; `tools/difftest.sh`
starts it.

## License

Apache-2.0. See `LICENSE`.
