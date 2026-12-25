package picrlibp2p

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

func newPinFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins")
	if err := CreatePinFile(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func openTestGuard(t *testing.T, path string, options ...GuardOption) *Guard {
	t.Helper()
	guard, err := OpenGuard(path, picr.DefaultPinPolicy(), options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guard.Close() })
	return guard
}

// saveWithoutDelay makes the automatic saves fast, also on a slow disk.
func saveWithoutDelay(guard *Guard) {
	delays := &guard.file.delays
	delays.save, delays.retry, delays.slow = time.Millisecond, time.Millisecond, time.Millisecond
}

// requirePinsInFile checks that the file has exactly the pins of these peers.
func requirePinsInFile(t *testing.T, path string, peers ...peer.ID) {
	t.Helper()
	pins, _, err := picr.LoadPins(path, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, 0, len(peers))
	for _, peerID := range peers {
		want = append(want, peerID.String())
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(pins)); !slices.Equal(got, want) {
		t.Fatalf("the file has the pins %v, want %v", got, want)
	}
}

func requireNoTempFiles(t *testing.T, path string) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".*.tmp-*"))
	if err != nil || len(left) != 0 {
		t.Fatalf("temporary files left: %v, %v", left, err)
	}
}

func requireVerdict(t *testing.T, guard *Guard, peerID peer.ID, protocolID string, want picr.Verdict) {
	t.Helper()
	if got := observeForTest(guard, peerID, protocolID).Verdict; got != want {
		t.Fatalf("a session over %s got %s, want %s", protocolID, got, want)
	}
}

func waitUntil(t *testing.T, limit time.Duration, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, limit)
		}
	}
}

// The seven tests of docs/design/pin-files.md follow in its order.

func TestPinFileKeepsPinsAcrossARestart(t *testing.T) {
	path := newPinFile(t)
	peerID := randomPeerID(t)
	guard := openTestGuard(t, path)
	requireVerdict(t, guard, peerID, hybridNoiseProtocol, picr.VerdictAccept)
	// No flush and no close: the process could end at any time.
	waitUntil(t, 30*time.Second, "automatic save", func() bool { return !guard.PinFileStatus().Unsaved })
	requirePinsInFile(t, path, peerID)

	guard = openTestGuard(t, path)
	requireVerdict(t, guard, peerID, plainNoiseProtocol, picr.VerdictRefuse)
	if _, ok := guard.Reset(peerID); !ok {
		t.Fatal("the pin was not loaded")
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}

	guard = openTestGuard(t, path)
	requireVerdict(t, guard, peerID, plainNoiseProtocol, picr.VerdictAccept)
}

const pinFileChild = "PICR_TEST_PIN_FILE_CHILD"

func TestPinFileSurvivesSIGKILL(t *testing.T) {
	if path := os.Getenv(pinFileChild); path != "" {
		learnAndFlushForever(t, path)
	}
	for worker := range 4 {
		t.Run(fmt.Sprint(worker), func(t *testing.T) {
			t.Parallel()
			for range 6 {
				killWhileSaving(t)
			}
		})
	}
}

// learnAndFlushForever is the child process. It prints each peer after the
// flush that saved its pin.
func learnAndFlushForever(t *testing.T, path string) {
	guard, err := OpenGuard(path, picr.DefaultPinPolicy())
	for err == nil {
		peerID := randomPeerID(t)
		observeForTest(guard, peerID, hybridNoiseProtocol)
		if err = guard.Flush(); err == nil {
			fmt.Println("saved", peerID)
		}
	}
	fmt.Println("failed", err)
	os.Exit(1)
}

func killWhileSaving(t *testing.T) {
	path := newPinFile(t)
	child := exec.Command(os.Args[0], "-test.run=^TestPinFileSurvivesSIGKILL$")
	child.Env = append(os.Environ(), pinFileChild+"="+path)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var saved []string
	enough := 1 + rand.IntN(30)
	for lines := bufio.NewScanner(out); lines.Scan(); {
		word, rest, _ := strings.Cut(lines.Text(), " ")
		if word != "saved" {
			t.Fatalf("the child says %q", lines.Text())
		}
		// The lines that were written before the kill still arrive after it.
		if saved = append(saved, rest); len(saved) == enough {
			time.Sleep(time.Duration(rand.IntN(3000)) * time.Microsecond)
			_ = child.Process.Kill()
		}
	}
	_ = child.Wait()
	if len(saved) < enough {
		t.Fatalf("the child ended after %d of %d pins", len(saved), enough)
	}
	pins := openTestGuard(t, path).ExportPins()
	for _, text := range saved {
		if peerID, err := peer.Decode(text); err != nil || pins[peerID].Level != 3 {
			t.Fatalf("the pin of %s was saved before the kill and is lost (%d of %d are left)", text, len(pins), len(saved))
		}
	}
}

func TestPinFileOnAFullDisk(t *testing.T) {
	small := os.Getenv("PICR_SMALL_DIR")
	if small == "" {
		t.Skip("needs a small file system: tools/small_disk.sh go test ./impl/picr-libp2p-go")
	}
	dir, err := os.MkdirTemp(small, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "pins")
	if err := CreatePinFile(path); err != nil {
		t.Fatal(err)
	}
	guard := openTestGuard(t, path)
	before, after := randomPeerID(t), randomPeerID(t)
	observeForTest(guard, before, hybridNoiseProtocol)
	if err := guard.Flush(); err != nil {
		t.Fatal(err)
	}

	// Never fill a normal disk, whatever the variable points to.
	filler := filepath.Join(dir, "filler")
	if err := os.WriteFile(filler, make([]byte, 1<<20), 0o600); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("PICR_SMALL_DIR has room for 1 MiB (%v)", err)
	}

	observeForTest(guard, after, hybridNoiseProtocol)
	if err := guard.Flush(); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("saving on a full disk: got %v, want ENOSPC", err)
	}
	requirePinsInFile(t, path, before)
	requireNoTempFiles(t, path)
	requireVerdict(t, guard, after, plainNoiseProtocol, picr.VerdictRefuse)

	// The next start must find a whole pin file or none.
	second := filepath.Join(dir, "second")
	if err := CreatePinFile(second); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("creating on a full disk: got %v, want ENOSPC", err)
	}
	if _, err := os.Lstat(second); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a failed create left a file: %v", err)
	}

	if err := os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	if err := guard.Flush(); err != nil {
		t.Fatal(err)
	}
	requirePinsInFile(t, path, before, after)
}

func TestPinFileIsNeverMadeOrReplacedByMistake(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "pins")
	_, err := OpenGuard(missing, picr.DefaultPinPolicy())
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("open without a file: %v, want fs.ErrNotExist", err)
	}
	for _, want := range []string{string(filepath.Separator) + "pins: ", "CreatePinFile", "backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("open without a file: %v, want the file and what to do", err)
		}
	}
	if entries, err := os.ReadDir(filepath.Dir(missing)); err != nil || len(entries) != 0 {
		t.Fatalf("open without a file left %v, %v", entries, err)
	}

	path := newPinFile(t)
	guard := openTestGuard(t, path)
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	good := readTestFile(t, path)
	if err := CreatePinFile(path); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("create over a file: %v, want fs.ErrExist", err)
	}
	if !bytes.Equal(readTestFile(t, path), good) {
		t.Fatal("create changed the file")
	}
	damaged := slices.Clone(good)
	damaged[len(damaged)/2] ^= 1
	if err := os.WriteFile(path, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenGuard(path, picr.DefaultPinPolicy()); !errors.Is(err, picr.ErrPinSnapshotCorrupt) {
		t.Fatalf("open a damaged file: %v, want picr.ErrPinSnapshotCorrupt", err)
	}
	if !bytes.Equal(readTestFile(t, path), damaged) {
		t.Fatal("open changed the damaged file")
	}

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(missing, link); err != nil {
		t.Fatal(err)
	}
	if err := CreatePinFile(link); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("create over a dead link: %v, want fs.ErrExist", err)
	}
	if target, err := os.Readlink(link); err != nil || target != missing {
		t.Fatalf("create changed the link: %q, %v", target, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create made the file behind the link: %v", err)
	}
}

func TestPinFileOfTwoGuards(t *testing.T) {
	path := newPinFile(t)
	first, second := openTestGuard(t, path), openTestGuard(t, path)
	peerID := randomPeerID(t)
	observeForTest(first, peerID, hybridNoiseProtocol)
	observeForTest(second, randomPeerID(t), hybridNoiseProtocol)
	if err := first.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := second.Flush(); !errors.Is(err, picr.ErrPinSnapshotChanged) {
		t.Fatalf("the second guard: %v, want picr.ErrPinSnapshotChanged", err)
	}
	requirePinsInFile(t, path, peerID)
	requireNoTempFiles(t, path)
}

func TestPinFileWithAStartIn1970(t *testing.T) {
	path := newPinFile(t)
	const today = 1_798_100_000
	now := picr.Time(today)
	clock := WithClock(func() picr.Time { return now })
	known, late := randomPeerID(t), randomPeerID(t)
	guard := openTestGuard(t, path, clock)
	observeForTest(guard, known, hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}

	now = 60
	guard = openTestGuard(t, path, clock)
	if status := guard.PinFileStatus(); status.Future != 1 || status.Expired != 0 {
		t.Fatalf("one pin is ahead of the clock, the status says %+v", status)
	}
	requireVerdict(t, guard, known, plainNoiseProtocol, picr.VerdictRefuse)
	observeForTest(guard, late, hybridNoiseProtocol)
	if err := guard.Flush(); err != nil {
		t.Fatal(err)
	}
	now = today + 300
	requireVerdict(t, guard, known, plainNoiseProtocol, picr.VerdictRefuse)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}

	guard = openTestGuard(t, path, clock)
	requireVerdict(t, guard, known, plainNoiseProtocol, picr.VerdictRefuse)
	// The pin from 1970 is the limit that the document names.
	if status := guard.PinFileStatus(); status.Future != 0 || status.Expired != 1 {
		t.Fatalf("the pin from 1970 has expired, the status says %+v", status)
	}
}

func TestPinFileInParallelUse(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	saveWithoutDelay(guard) // the automatic saves join in
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for i := range 60 {
				peerID := randomPeerID(t)
				observeForTest(guard, peerID, hybridNoiseProtocol)
				if i%10 == 0 {
					if err := guard.Flush(); err != nil {
						t.Error(err)
					}
				}
				if i%7 == 0 {
					guard.Reset(peerID)
				}
				_ = guard.PinFileStatus()
			}
		})
	}
	workers.Wait()
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	inMemory := slices.Collect(maps.Keys(guard.ExportPins()))
	if want := 8 * (60 - 9); len(inMemory) != want {
		t.Fatalf("%d pins in memory, want %d", len(inMemory), want)
	}
	requirePinsInFile(t, path, inMemory...)
	requireNoTempFiles(t, path)
	if status := guard.PinFileStatus(); status.Unsaved || status.FailedSaves != 0 || status.LastError != nil {
		t.Fatalf("after close: %+v", status)
	}
}

// The tests below cover the rules that the seven tests do not reach.

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Real hosts: learn over TLS, stop, start with the same file, and meet the same
// peer again when it offers only Noise.
func TestPinFileRefusesADowngradeAfterARestart(t *testing.T) {
	path := newPinFile(t)
	nodeKey, peerKey := generateIdentity(t), generateIdentity(t)
	peerGuard := newTestGuard(t, picr.DefaultPinPolicy())

	guard := openTestGuard(t, path)
	node := newGuardedHost(t, nodeKey, guard, tlsThenNoise)
	remote := newGuardedHost(t, peerKey, peerGuard, tlsThenNoise)
	requireConnect(t, node, remote)
	requirePinLevel(t, guard, remote.ID(), 3)
	if err := errors.Join(node.Close(), guard.Close(), remote.Close()); err != nil {
		t.Fatal(err)
	}

	log := new(testLog)
	guard = openTestGuard(t, path, WithLogger(log.logger()))
	node = newGuardedHost(t, nodeKey, guard, tlsThenNoise)
	remote = newGuardedHost(t, peerKey, peerGuard, noiseOnly)
	if err := connectHosts(node, remote); !errors.Is(err, ErrRefused) {
		t.Fatalf("the downgrade after the restart: %v, want ErrRefused", err)
	}
	lines := log.find("picr: refused session")
	if len(lines) != 1 {
		t.Fatalf("got the lines %v, want one", lines)
	}
	requireLine(t, lines[0], "picr: refused session", remote.ID(), plainNoiseProtocol,
		"level 0 is below the learned pin 3", "if the peer changed on purpose, call Reset(peer)", 0)
}

func TestCreatePinFile(t *testing.T) {
	path := newPinFile(t)
	requirePinsInFile(t, path)
	requireNoTempFiles(t, path)
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("mode %v, %v, want 0600", info.Mode(), err)
	}
	if err := CreatePinFile(filepath.Join(filepath.Dir(path), "missing", "pins")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create in a missing directory: %v", err)
	}
}

// Of many creators at the same time exactly one succeeds, and nobody damages
// its file.
func TestCreatePinFileIsExclusive(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	results := make(chan error, 16)
	for range cap(results) {
		go func() { results <- CreatePinFile(path) }()
	}
	created := 0
	for range cap(results) {
		if err := <-results; err == nil {
			created++
		} else if !errors.Is(err, fs.ErrExist) {
			t.Fatal(err)
		}
	}
	if created != 1 {
		t.Fatalf("%d creators succeeded, want 1", created)
	}
	requirePinsInFile(t, path)
}

func TestOpenGuardAcceptsOnlyBase58PeerIDs(t *testing.T) {
	pin := picr.Pin{Level: 3, LastRefreshed: 100}
	known := randomPeerID(t)
	old, err := peer.Decode("QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N")
	if err != nil {
		t.Fatal(err)
	}
	open := func(t *testing.T, key string) (*Guard, error) {
		path := filepath.Join(t.TempDir(), "pins")
		if _, err := picr.SavePins(path, map[string]picr.Pin{key: pin, known.String(): pin}, picr.PinSnapshotStamp{}); err != nil {
			t.Fatal(err)
		}
		return OpenGuard(path, picr.DefaultPinPolicy())
	}
	guard, err := open(t, old.String())
	if err != nil {
		t.Fatal(err)
	}
	if pins := guard.ExportPins(); len(pins) != 2 || pins[known].Level != 3 || pins[old].Level != 3 {
		t.Fatalf("loaded %v", pins)
	}
	data, err := os.ReadFile("../../tests/vectors/peer_ids.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Peers []struct {
			PeerID string
			CIDs   []string
		}
		Invalid []struct{ Text, Why string }
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	refused := map[string]string{"raw bytes": strings.ToValidUTF8(string(known), "?")}
	for _, vector := range vectors.Peers {
		if _, err := open(t, vector.PeerID); err != nil {
			t.Error(err)
		}
		for _, cid := range vector.CIDs {
			refused[cid] = cid
		}
	}
	for _, vector := range vectors.Invalid {
		refused[vector.Why] = vector.Text
	}
	if len(refused) != 1+2*len(vectors.Peers)+len(vectors.Invalid) {
		t.Fatalf("%d keys, two of them with the same name", len(refused))
	}
	for name, key := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := open(t, key); err == nil || !strings.Contains(err.Error(), "is not a peer ID in base58") {
				t.Fatalf("key %q: %v", key, err)
			}
		})
	}
}

// Such a record would stop the next start of the node.
func TestRestorePinRefusesWhatOpenGuardRefuses(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	known, other := randomPeerID(t), randomPeerID(t)
	pin := picr.Pin{Level: 3, LastRefreshed: 100}
	for name, peerID := range map[string]peer.ID{
		"empty":         "",
		"not an ID":     "x",
		"cut off":       known[:len(known)-1],
		"with a tail":   known + "x",
		"text of an ID": peer.ID(known.String()),
		"empty key":     "\x00\x00",
		"long key":      peer.ID("\x00\x2b" + strings.Repeat("k", 43)),
		"short hash":    peer.ID("\x12\x1f" + strings.Repeat("h", 31)),
		"other hash":    peer.ID("\x16\x20" + strings.Repeat("h", 32)),
		// The text begins with Qm, like that of a SHA-256 hash.
		"other Qm hash": peer.ID("\xee\x1d\x20" + strings.Repeat("h", 32)),
	} {
		if guard.RestorePin(peerID, pin) {
			t.Errorf("%s: RestorePin accepted %q", name, string(peerID))
		}
	}
	// And no store could have these pins.
	for _, impossible := range []picr.Pin{{LastRefreshed: 100}, {Level: picr.MaxPQLevel + 1, LastRefreshed: 100}} {
		if guard.RestorePin(known, impossible) {
			t.Errorf("RestorePin accepted %+v", impossible)
		}
	}
	if status := guard.PinFileStatus(); status.Pins != 0 || status.Unsaved {
		t.Fatalf("a refused record changed something: %+v", status)
	}
	shortest, longest := peer.ID("\x00\x01k"), peer.ID("\x00\x2a"+strings.Repeat("k", 42))
	for _, peerID := range []peer.ID{known, other, shortest, longest} {
		if !guard.RestorePin(peerID, pin) {
			t.Fatalf("RestorePin refused the peer ID %q", string(peerID))
		}
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if pins := openTestGuard(t, path).ExportPins(); len(pins) != 4 {
		t.Fatalf("the next start has %d pins, want 4", len(pins))
	}
}

func TestOpenGuardChecksPolicyOptionsAndCapacity(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	policy := picr.DefaultPinPolicy()
	policy.Capacity = 1
	if _, err := OpenGuard(path, policy); !errors.Is(err, picr.ErrPinSnapshotCorrupt) {
		t.Fatalf("two pins with capacity 1: %v", err)
	}
	policy.Capacity = 0
	if _, err := OpenGuard(path, policy); !errors.Is(err, picr.ErrZeroCapacity) {
		t.Fatalf("bad policy: %v", err)
	}
	if _, err := OpenGuard(path, picr.DefaultPinPolicy(), WithClock(nil)); err == nil {
		t.Fatal("a bad option was accepted")
	}
}

func TestPinFileBehindARelativePathOrALink(t *testing.T) {
	for _, name := range []string{"pins", "link"} {
		t.Run(name, func(t *testing.T) {
			path := newPinFile(t)
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(filepath.Dir(path), "link")
			if err := os.Symlink("pins", link); err != nil {
				t.Fatal(err)
			}
			t.Chdir(filepath.Dir(path))
			guard := openTestGuard(t, name)
			t.Chdir(t.TempDir()) // the host changes its working directory
			peerID := randomPeerID(t)
			observeForTest(guard, peerID, hybridNoiseProtocol)
			if err := guard.Flush(); err != nil {
				t.Fatal(err)
			}
			if got := guard.PinFileStatus().Path; got != real {
				t.Fatalf("path is %s, want %s", got, real)
			}
			requirePinsInFile(t, path, peerID)
			if target, err := os.Readlink(link); err != nil || target != "pins" {
				t.Fatalf("the save replaced the link: %q, %v", target, err)
			}
		})
	}
}

func TestPinFileErrorNamesThePath(t *testing.T) {
	path := newPinFile(t)
	loop := filepath.Join(filepath.Dir(path), "loop")
	if err := os.Symlink("loop", loop); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{filepath.Join(path, "x"), loop} {
		if _, err := OpenGuard(bad, picr.DefaultPinPolicy()); err == nil || !strings.Contains(err.Error(), bad) {
			t.Errorf("open %s: %v, want an error with the path", bad, err)
		}
	}
}

// "link/.." is the parent of the link's target, except on Windows. The link can also be
// in the name of the working directory.
func TestCreateAndOpenMeanTheSameFile(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"app", "releases/5"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "releases", "5"), filepath.Join(root, "app", "current")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dir, path string }{
		{"app/current", "../pins-1"},
		{"app", "current/../pins-2"},
		{"", root + "/app/current/../pins-3"},
	} {
		t.Run(filepath.Base(c.path), func(t *testing.T) {
			t.Chdir(filepath.Join(root, c.dir))
			if err := CreatePinFile(c.path); err != nil {
				t.Fatal(err)
			}
			guard := openTestGuard(t, c.path)
			peerID := randomPeerID(t)
			observeForTest(guard, peerID, hybridNoiseProtocol)
			if err := guard.Flush(); err != nil {
				t.Fatal(err)
			}
			requirePinsInFile(t, c.path, peerID)
			got := guard.PinFileStatus().Path
			if real, err := filepath.EvalSymlinks(got); err != nil || got != real {
				t.Fatalf("path is %s, want %s: %v", got, real, err)
			}
		})
	}
}

func TestPinFileSavesOnlyWhatChanged(t *testing.T) {
	path := newPinFile(t)
	now := picr.Time(1000)
	guard := openTestGuard(t, path, WithClock(func() picr.Time { return now }))
	file := guard.file
	known, other := randomPeerID(t), randomPeerID(t)
	session := func(protocol string) { observeForTest(guard, known, protocol) }
	// wait returns the time until the planned save, or 0 without a plan.
	wait := func() time.Duration {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		if file.timer == nil {
			return 0
		}
		return time.Until(file.due)
	}
	fileInfo := func() fs.FileInfo {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		// On Windows, SameFile looks up which file this is, and remembers it.
		os.SameFile(info, info)
		return info
	}
	for _, step := range []struct {
		name string
		do   func()
		// The wait until the save, at most. 0 means no save.
		atMost time.Duration
	}{
		{"first contact without evidence", func() { observeForTest(guard, other, plainNoiseProtocol) }, 0},
		{"unobservable session", func() { session("/tls/1.0.0") }, 0},
		{"new pin", func() { session(hybridNoiseProtocol) }, time.Second},
		{"refused session", func() { session(plainNoiseProtocol) }, 0},
		{"same second again", func() { session(hybridNoiseProtocol) }, 0},
		{"newer time", func() { now++; session(hybridNoiseProtocol) }, time.Hour},
		{"another suite", func() { guard.observe(newFakeTLSConn(known, tls.SecP256r1MLKEM768), libp2ptls.ID) }, time.Hour},
		{"first binding", func() { guard.observe(newBoundConn(t, known, picr.GroupX25519MLKEM768), hybridNoiseProtocol) }, time.Second},
		{"newer time and a new pin", func() {
			now++
			session(hybridNoiseProtocol)
			observeForTest(guard, other, hybridNoiseProtocol)
		}, time.Second},
		{"reset", func() { guard.Reset(other) }, time.Second},
		{"reset without a pin", func() { guard.Reset(other) }, 0},
		{"restored pin", func() { guard.RestorePin(other, picr.Pin{Level: 3, LastRefreshed: 5}) }, time.Second},
		{"impossible pin", func() { guard.RestorePin(other, picr.Pin{}) }, 0},
		{"restored pin of this second", func() { guard.RestorePin(other, picr.Pin{Level: 3, LastRefreshed: now}) }, time.Second},
		{"first suite of this pin", func() { observeForTest(guard, other, hybridNoiseProtocol) }, time.Hour},
		{"expired pin refused", func() {
			now += picr.DefaultPinPolicy().MaxAge
			if err := guard.SetStaticPin(other, 3); err != nil {
				t.Fatal(err)
			}
			requireVerdict(t, guard, other, plainNoiseProtocol, picr.VerdictRefuse)
		}, 0},
		{"expired pin removed", func() { session(plainNoiseProtocol) }, time.Second},
	} {
		file.took = 0 // a slow disk would make the next save wait longer
		before := fileInfo()
		step.do()
		got := wait()
		if (got == 0) != (step.atMost == 0) || got > step.atMost || got < step.atMost-step.atMost/2 {
			t.Fatalf("%s: the save is planned in %s, want %s", step.name, got, step.atMost)
		}
		if unsaved := guard.PinFileStatus().Unsaved; unsaved != (step.atMost != 0) {
			t.Fatalf("%s: unsaved is %t", step.name, unsaved)
		}
		if err := guard.Flush(); err != nil {
			t.Fatal(err)
		}
		// Every save makes a new file.
		if written := !os.SameFile(before, fileInfo()); written != (step.atMost != 0) {
			t.Fatalf("%s: a flush after it wrote the file: %t", step.name, written)
		}
	}
}

func TestPinFileBusyNodeCannotPostponeItsSave(t *testing.T) {
	guard := openTestGuard(t, newPinFile(t))
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	due := guard.file.due
	for range 100 {
		observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	}
	if !guard.file.due.Equal(due) {
		t.Fatalf("later changes moved the save by %s", guard.file.due.Sub(due))
	}
}

func TestPinFileChangeDuringASave(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	file := guard.file
	// Only the save of this test may run. On a busy machine an automatic one
	// would start before all pins are here.
	file.delays.save = time.Hour
	// Enough pins that the save takes a while.
	for i := range 20_000 {
		peerID := peer.ID(fmt.Sprintf("\x00\x08%08d", i))
		if !guard.RestorePin(peerID, picr.Pin{Level: 3, LastRefreshed: 1}) {
			t.Fatal("restore refused a pin")
		}
	}
	saved := make(chan error, 1)
	go func() { saved <- guard.Flush() }()
	waitUntil(t, 30*time.Second, "the start of the save", func() bool {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		return file.running
	})
	begun := time.Now()
	late := randomPeerID(t)
	observeForTest(guard, late, hybridNoiseProtocol)
	guard.mu.Lock()
	planned, running := file.timer != nil, file.running
	ran := time.Since(begun)
	guard.mu.Unlock()
	if !running {
		t.Skip("the save was too fast for this test")
	}
	if planned {
		t.Error("the next save is planned before this one has ended, so its pause cannot depend on this one")
	}
	if err := <-saved; err != nil {
		t.Fatal(err)
	}
	if !guard.PinFileStatus().Unsaved || file.timer == nil {
		t.Fatal("the change during the save is forgotten")
	}
	if file.took < ran {
		t.Errorf("the save ran for more than %s, and the pause after it counts %s", ran, file.took)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if pins := openTestGuard(t, path).ExportPins(); len(pins) != 20_001 || pins[late].Level != 3 {
		t.Fatalf("%d pins after the restart, want 20001", len(pins))
	}
}

func TestPinFilePauses(t *testing.T) {
	for _, test := range []struct {
		name   string
		took   time.Duration
		failed error
		want   time.Duration
	}{
		{"fast save", 5 * time.Millisecond, nil, time.Second},
		{"slow save", 50 * time.Millisecond, nil, 5 * time.Second},
		{"very slow save", 5 * time.Second, nil, 10 * time.Second},
		{"failed save", 5 * time.Millisecond, errors.New("no"), 10 * time.Second},
		{"slow failed save", 5 * time.Second, errors.New("no"), 10 * time.Second},
	} {
		guard := openTestGuard(t, newPinFile(t))
		guard.file.took, guard.file.lastError = test.took, test.failed
		observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
		if got := time.Until(guard.file.due); got > test.want || got < test.want-500*time.Millisecond {
			t.Errorf("after a %s the next one is in %s, want %s", test.name, got, test.want)
		}
	}
}

// failSaves makes every save to path fail until the returned function runs. On
// Unix the directory is read-only, on Windows another program has the file open.
func failSaves(t *testing.T, path string) (repair func()) {
	t.Helper()
	if runtime.GOOS == "windows" {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = file.Close() })
		return func() { _ = file.Close() }
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write in a read-only directory")
	}
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	repair = func() { _ = os.Chmod(dir, 0o700) }
	t.Cleanup(repair)
	return repair
}

// denied also takes every error of Windows, where it depends on how the other
// program has opened the file.
func denied(err error) bool {
	return errors.Is(err, fs.ErrPermission) || runtime.GOOS == "windows" && err != nil
}

func TestPinFileRetriesAFailedSave(t *testing.T) {
	path := newPinFile(t)
	log := new(testLog)
	guard := openTestGuard(t, path, WithLogger(log.logger()))
	saveWithoutDelay(guard)
	repair := failSaves(t, path)
	before := readTestFile(t, path)
	peerID := randomPeerID(t)
	observeForTest(guard, peerID, hybridNoiseProtocol)
	waitUntil(t, 30*time.Second, "three failed saves", func() bool { return guard.PinFileStatus().FailedSaves >= 3 })
	if err := guard.Flush(); !denied(err) {
		t.Fatalf("flush: %v, want fs.ErrPermission", err)
	}
	status := guard.PinFileStatus()
	var cause syscall.Errno
	if !status.Unsaved || !denied(status.LastError) || !errors.As(status.LastError, &cause) || !status.LastSaved.IsZero() {
		t.Fatalf("while saving fails: %+v", status)
	}
	if !bytes.Equal(readTestFile(t, path), before) {
		t.Fatal("a failed save changed the file")
	}
	requireVerdict(t, guard, peerID, plainNoiseProtocol, picr.VerdictRefuse)

	repair()
	waitUntil(t, 30*time.Second, "a save after the repair", func() bool { return !guard.PinFileStatus().Unsaved })
	requirePinsInFile(t, path, peerID)
	requireNoTempFiles(t, path)
	if status := guard.PinFileStatus(); status.LastError != nil || status.LastSaved.IsZero() || status.FailedSaves < 3 {
		t.Fatalf("after the repair: %+v", status)
	}
	waitUntil(t, 30*time.Second, "both lines", func() bool { return len(log.find("picr: saving the pins works again")) == 1 })
	failures := log.find("picr: saving the pins failed")
	if len(failures) != 1 || failures[0]["level"] != "ERROR" || failures[0]["path"] != status.Path || !strings.Contains(fmt.Sprint(failures[0]["error"]), cause.Error()) {
		t.Fatalf("lines about the failures: %v, want one", failures)
	}
}

func TestPinFileThatSomethingElseChanged(t *testing.T) {
	path := newPinFile(t)
	log := new(testLog)
	guard := openTestGuard(t, path, WithLogger(log.logger()))
	saveWithoutDelay(guard)
	foreign := randomPeerID(t)
	if _, err := picr.SavePins(path, map[string]picr.Pin{foreign.String(): {Level: 3, LastRefreshed: 1}}, picr.PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	waitUntil(t, 30*time.Second, "a failed save", func() bool { return guard.PinFileStatus().FailedSaves == 1 })
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	time.Sleep(50 * time.Millisecond)
	if status := guard.PinFileStatus(); status.FailedSaves != 1 || !status.Unsaved {
		t.Fatalf("the automatic saves went on: %+v", status)
	}
	for name, save := range map[string]func() error{"flush": guard.Flush, "close": guard.Close} {
		if err := save(); !errors.Is(err, picr.ErrPinSnapshotChanged) {
			t.Fatalf("%s: %v, want picr.ErrPinSnapshotChanged", name, err)
		}
	}
	requirePinsInFile(t, path, foreign)
	requireNoTempFiles(t, path)
	if lines := log.find("picr: saving the pins failed"); len(lines) != 1 {
		t.Fatalf("lines about the changed file: %v, want one", lines)
	}
}

// The first line of a series is about another problem. The operator must still
// read that the automatic saves have ended.
func TestPinFileChangedAfterAnotherFailure(t *testing.T) {
	path := newPinFile(t)
	log := new(testLog)
	guard := openTestGuard(t, path, WithLogger(log.logger()))
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	dir := filepath.Dir(path)
	if err := os.Rename(dir, dir+"-away"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := guard.Flush(); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("flush without the directory: %v, want fs.ErrNotExist", err)
		}
	}
	if err := os.Rename(dir+"-away", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := picr.SavePins(path, map[string]picr.Pin{randomPeerID(t).String(): {Level: 3, LastRefreshed: 1}}, picr.PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := guard.Flush(); !errors.Is(err, picr.ErrPinSnapshotChanged) {
			t.Fatalf("flush: %v, want picr.ErrPinSnapshotChanged", err)
		}
	}
	if lines := log.find("picr: saving the pins failed"); len(lines) != 2 {
		t.Fatalf("got the lines %v, want one for each problem", lines)
	}
}

// A save that works again would look as if all was well, but the automatic saves
// have ended.
func TestPinFileChangeLastsUntilARestart(t *testing.T) {
	path := newPinFile(t)
	log := new(testLog)
	guard := openTestGuard(t, path, WithLogger(log.logger()))
	known, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	foreign := randomPeerID(t)
	if _, err := picr.SavePins(path, map[string]picr.Pin{foreign.String(): {Level: 3, LastRefreshed: 1}}, picr.PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	observeForTest(guard, randomPeerID(t), hybridNoiseProtocol)
	requireChanged := func(when string) {
		t.Helper()
		for name, save := range map[string]func() error{"flush": guard.Flush, "close": guard.Close} {
			if err := save(); !errors.Is(err, picr.ErrPinSnapshotChanged) {
				t.Errorf("%s %s: %v, want picr.ErrPinSnapshotChanged", name, when, err)
			}
		}
		if status := guard.PinFileStatus(); !errors.Is(status.LastError, picr.ErrPinSnapshotChanged) || !status.Unsaved {
			t.Errorf("status %s: %+v", when, status)
		}
	}
	requireChanged("with other content")
	if err := os.WriteFile(path, known, 0o600); err != nil {
		t.Fatal(err)
	}
	requireChanged("with the old content back")
	requirePinsInFile(t, path)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	requireChanged("without the file")
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the guard wrote the file: %v", err)
	}
	if lines := log.find(""); len(lines) != 1 || lines[0]["msg"] != "picr: saving the pins failed" {
		t.Fatalf("got the lines %v, want one about the changed file", lines)
	}
}

func TestPinFileThatIsGoneIsWrittenAgain(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	first, second := randomPeerID(t), randomPeerID(t)
	observeForTest(guard, first, hybridNoiseProtocol)
	if err := errors.Join(guard.Flush(), os.Remove(path)); err != nil {
		t.Fatal(err)
	}
	observeForTest(guard, second, hybridNoiseProtocol)
	if err := guard.Flush(); err != nil {
		t.Fatal(err)
	}
	requirePinsInFile(t, path, first, second)
}

func TestCloseEndsTheAutomaticSaves(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	saveWithoutDelay(guard)
	first, second := randomPeerID(t), randomPeerID(t)
	observeForTest(guard, first, hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	requirePinsInFile(t, path, first)
	observeForTest(guard, second, hybridNoiseProtocol)
	time.Sleep(50 * time.Millisecond)
	requirePinsInFile(t, path, first)
	requireVerdict(t, guard, second, plainNoiseProtocol, picr.VerdictRefuse)
	if !guard.PinFileStatus().Unsaved {
		t.Fatal("the status hides a change after close")
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	requirePinsInFile(t, path, first, second)
}

// The timer can fire while Close still saves. Its own save then runs after Close,
// when another guard may have the file already.
func TestTimerThatFiresDuringClose(t *testing.T) {
	path := newPinFile(t)
	guard := openTestGuard(t, path)
	guard.file.delays.save = time.Hour // the test fires the timer itself
	first, second := randomPeerID(t), randomPeerID(t)
	observeForTest(guard, first, hybridNoiseProtocol)
	timer := guard.file.timer
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	observeForTest(guard, second, hybridNoiseProtocol)
	timer.Reset(0)
	time.Sleep(50 * time.Millisecond)
	requirePinsInFile(t, path, first)
}

func TestGuardWithoutAPinFile(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.Capacity, policy.MaxAge = 7, 100
	guard := newTestGuard(t, policy)
	live := 0
	for _, refreshed := range []picr.Time{1, testTime - 101, testTime - 100, testTime - 99, testTime, testTime + 1} {
		peerID := randomPeerID(t)
		if !guard.RestorePin(peerID, picr.Pin{Level: 3, LastRefreshed: refreshed}) {
			t.Fatal("restore refused a pin")
		}
		if _, ok := guard.Pin(peerID); ok {
			live++
		}
	}
	if err := errors.Join(guard.Flush(), guard.Close()); err != nil {
		t.Fatal(err)
	}
	want := PinFileStatus{Pins: 6, Capacity: 7, Expired: 3, Future: 1}
	if got := guard.PinFileStatus(); got != want || got.Pins-got.Expired != live {
		t.Fatalf("status %+v, want %+v; the store protects %d", got, want, live)
	}
}

func TestStoreFullIsCounted(t *testing.T) {
	policy := picr.DefaultPinPolicy()
	policy.Capacity = 1
	guard := newTestGuard(t, policy)
	known := randomPeerID(t)
	observeForTest(guard, known, hybridNoiseProtocol)
	observeForTest(guard, known, hybridNoiseProtocol)
	if got := guard.Stats().StoreFull; got != 0 {
		t.Fatalf("StoreFull is %d before the store is full", got)
	}
	for range 3 {
		requireVerdict(t, guard, randomPeerID(t), hybridNoiseProtocol, picr.VerdictAccept)
	}
	observeForTest(guard, randomPeerID(t), plainNoiseProtocol) // would not get a pin anyway
	if got, status := guard.Stats().StoreFull, guard.PinFileStatus(); got != 3 || status.Pins != 1 || status.Capacity != 1 {
		t.Fatalf("StoreFull is %d, want 3; status %+v", got, status)
	}
}
