package picr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func snapshotTestPolicy(capacity int) PinPolicy {
	policy := DefaultPinPolicy()
	policy.Capacity = capacity
	return policy
}

func seedSnapshotStore(t *testing.T, refreshedA, refreshedB Time) *PinStore[string] {
	t.Helper()
	store, err := NewPinStore[string](snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}
	hybrid := GroupX25519MLKEM768
	if !store.Restore("peer-a", Pin{
		Level:         3,
		Binding:       true,
		LastRefreshed: refreshedA,
		LastSuite:     &hybrid,
	}) {
		t.Fatal("seed restore peer-a was rejected")
	}
	if !store.Restore("peer-b", Pin{
		Level:         1,
		Binding:       false,
		LastRefreshed: refreshedB,
		LastSuite:     nil,
	}) {
		t.Fatal("seed restore peer-b was rejected")
	}
	return store
}

func sameSnapshotPins(a, b map[string]Pin) bool {
	if len(a) != len(b) {
		return false
	}
	for peer, left := range a {
		right, ok := b[peer]
		if !ok || !reflect.DeepEqual(left, right) {
			return false
		}
	}
	return true
}

func requireSameSnapshotPins(t *testing.T, got, want map[string]Pin) {
	t.Helper()
	if !sameSnapshotPins(got, want) {
		t.Fatalf("pins = %#v, want %#v", got, want)
	}
}

func requireNoSnapshotTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("leftover temporary file %q", entry.Name())
		}
	}
}

func writeSnapshotFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPinSnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	store := seedSnapshotStore(t, 100, 90)

	if err := SavePinStore(path, store); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPinStore(path, snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}

	requireSameSnapshotPins(t, loaded.Pins(), store.Pins())
	requireNoSnapshotTempFiles(t, dir)
}

func TestPinSnapshotMissingFileIsNotFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.bin")
	_, err := LoadPinStore(path, snapshotTestPolicy(10))
	if err == nil {
		t.Fatal("missing snapshot unexpectedly loaded")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file error = %v, want fs.ErrNotExist", err)
	}
}

func TestPinSnapshotCorruptTruncatedAndMalformedRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	valid, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	requireCorrupt := func(name string) {
		t.Helper()
		_, err := LoadPinStore(path, snapshotTestPolicy(10))
		if !errors.Is(err, ErrPinSnapshotCorrupt) {
			t.Fatalf("%s error = %v, want ErrPinSnapshotCorrupt", name, err)
		}
	}

	writeSnapshotFile(t, path, []byte("not a pin snapshot"))
	requireCorrupt("garbage")

	for length := 0; length < len(valid); length++ {
		writeSnapshotFile(t, path, valid[:length])
		_, err := LoadPinStore(path, snapshotTestPolicy(10))
		if !errors.Is(err, ErrPinSnapshotCorrupt) {
			t.Fatalf("truncated length %d error = %v, want ErrPinSnapshotCorrupt", length, err)
		}
	}

	corruptions := []struct {
		name    string
		corrupt func([]byte)
	}{
		{"bad magic", func(bytes []byte) { bytes[0] ^= 1 }},
		{"invalid utf8 key", func(bytes []byte) { bytes[28] = 0xff }},
		{"nonboolean binding", func(bytes []byte) { bytes[35] = 2 }},
		{"invalid suite tag", func(bytes []byte) { bytes[44] = 9 }},
		{"pin level above maximum", func(bytes []byte) { bytes[34] = 6 }},
		{"pin without evidence", func(bytes []byte) { bytes[34], bytes[35] = 0, 0 }},
	}
	for _, test := range corruptions {
		bytes := append([]byte(nil), valid...)
		test.corrupt(bytes)
		writeSnapshotFile(t, path, bytes)
		requireCorrupt(test.name)
	}

	trailing := append(append([]byte(nil), valid...), 0)
	writeSnapshotFile(t, path, trailing)
	requireCorrupt("trailing bytes")

	writeSnapshotFile(t, path, valid)
	_, err = LoadPinStore(path, snapshotTestPolicy(1))
	if !errors.Is(err, ErrPinSnapshotCorrupt) {
		t.Fatalf("over-capacity error = %v, want ErrPinSnapshotCorrupt", err)
	}
}

func TestPinSnapshotWrongVersionRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	bytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	bytes[8] = 99
	bytes[9], bytes[10], bytes[11] = 0, 0, 0
	bodyLen := len(bytes) - 4
	binary.LittleEndian.PutUint32(bytes[bodyLen:], crc32.ChecksumIEEE(bytes[:bodyLen]))
	writeSnapshotFile(t, path, bytes)

	_, err = LoadPinStore(path, snapshotTestPolicy(10))
	if !errors.Is(err, ErrPinSnapshotUnsupportedVersion) {
		t.Fatalf("wrong-version error = %v, want ErrPinSnapshotUnsupportedVersion", err)
	}
	var versionError *PinSnapshotUnsupportedVersionError
	if !errors.As(err, &versionError) || versionError.Version != 99 {
		t.Fatalf("wrong-version payload = %#v, want version 99", versionError)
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
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	repair = func() { _ = os.Chmod(dir, 0o755) }
	t.Cleanup(repair)
	return repair
}

func TestPinSnapshotFailedSavePreservesExistingSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	repair := failSaves(t, path)
	err = SavePinStore(path, seedSnapshotStore(t, 150, 140))
	repair()
	if err == nil || runtime.GOOS != "windows" && !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("save: %v, want fs.ErrPermission", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("failed save changed the existing snapshot")
	}
	requireNoSnapshotTempFiles(t, dir)
}

func TestPinSnapshotBareFileNameStagesInWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previous); err != nil {
			t.Fatal(err)
		}
	})
	// A temporary file in the system directory could not be renamed across
	// file systems, so the save must not depend on that directory.
	missing := filepath.Join(dir, "missing")
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, missing)
	}

	if err := SavePinStore("pins.bin", seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pins.bin")); err != nil {
		t.Fatal(err)
	}
	requireNoSnapshotTempFiles(t, dir)
}

func TestPinSnapshotFailedRenameCleansTempFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "occupied"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err == nil {
		t.Fatal("save unexpectedly replaced a non-empty directory")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		t.Fatalf("target after failed rename: info=%v err=%v, want directory", info, err)
	}
	requireNoSnapshotTempFiles(t, dir)
}

func TestPinSnapshotSuccessfulOverwriteReplacesSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	newer := seedSnapshotStore(t, 150, 140)
	if err := SavePinStore(path, newer); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadPinStore(path, snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}
	requireSameSnapshotPins(t, loaded.Pins(), newer.Pins())
	requireNoSnapshotTempFiles(t, dir)
}

func TestPinSnapshotFileIsOwnerOnlyAndOverwriteReplacesMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("snapshot mode = %o, want 600", got)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SavePinStore(path, seedSnapshotStore(t, 150, 140)); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("overwritten snapshot mode = %o, want 600", got)
	}
}

func TestPinSnapshotNonRegularFileRejectedBeforeReading(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := LoadPinStore(path, snapshotTestPolicy(10))
	if !errors.Is(err, ErrPinSnapshotNotRegularFile) {
		t.Fatalf("non-regular-file error = %v, want ErrPinSnapshotNotRegularFile", err)
	}
}

func TestPinSnapshotOversizeFileRejectedFromOpenHandleMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.bin")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(MaxPinSnapshotBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = LoadPinStore(path, snapshotTestPolicy(10))
	if !errors.Is(err, ErrPinSnapshotTooLarge) {
		t.Fatalf("too-large error = %v, want ErrPinSnapshotTooLarge", err)
	}
	var tooLarge *PinSnapshotTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Size != MaxPinSnapshotBytes+1 {
		t.Fatalf("too-large payload = %#v, want size %d", tooLarge, MaxPinSnapshotBytes+1)
	}
}

func TestPinSnapshotInvalidUTF8PreservesPreviousFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.bin")
	store := seedSnapshotStore(t, 100, 90)
	if err := SavePinStore(path, store); err != nil {
		t.Fatal(err)
	}
	if !store.Restore("peer-\xff", Pin{Level: 3, LastRefreshed: 100}) {
		t.Fatal("in-memory store rejected a binary key")
	}
	if err := SavePinStore(path, store); err == nil {
		t.Fatal("saved an invalid UTF-8 peer key")
	}
	loaded, err := LoadPinStore(path, snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}
	requireSameSnapshotPins(t, loaded.Pins(), seedSnapshotStore(t, 100, 90).Pins())
}

func TestPinSnapshotSizeLimitIncludesChecksumAndAllowsExactFit(t *testing.T) {
	// PICRPINS v1 has a 20-byte header, 4-byte CRC and 19 bytes per
	// record before the key and optional suite. Fill the last key to fit.
	const budget = int(MaxPinSnapshotBytes) - 24
	const width = int(MaxPinSnapshotKeyBytes)
	const full = budget / (width + 19)
	tail := strings.Repeat("z", budget%(width+19)-19)
	path := filepath.Join(t.TempDir(), "pins.bin")
	pin := Pin{Level: 3, LastRefreshed: 100}
	policy := snapshotTestPolicy(full + 1)
	store, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < full; i++ {
		if !store.Restore(fmt.Sprintf("%0*d", width, i), pin) {
			t.Fatalf("restore record %d", i)
		}
	}
	if !store.Restore(tail, pin) {
		t.Fatal("restore final record")
	}
	if err := SavePinStore(path, store); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != MaxPinSnapshotBytes {
		t.Fatalf("exact fit: info=%v, err=%v", info, err)
	}

	// Adding the suite fits the body, but puts the CRC two bytes over.
	suite := GroupX25519MLKEM768
	larger := pin
	larger.LastSuite = &suite
	if !store.Restore(tail, larger) {
		t.Fatal("replace final record")
	}
	err = SavePinStore(path, store)
	var tooLarge *PinSnapshotTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Size != MaxPinSnapshotBytes+2 {
		t.Fatalf("save error = %v, want size %d", err, MaxPinSnapshotBytes+2)
	}
	loaded, err := LoadPinStore(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := loaded.Pin(tail, 100); !ok || got != pin || loaded.Len() != full+1 {
		t.Fatalf("previous snapshot changed: final pin=%+v, count=%d", got, loaded.Len())
	}
}

func TestPinSnapshotOverlongKeyRejectedOnEncode(t *testing.T) {
	store, err := NewPinStore[string](snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}
	if !store.Restore(strings.Repeat("x", int(MaxPinSnapshotKeyBytes)+1), Pin{
		Level:         1,
		Binding:       false,
		LastRefreshed: 100,
	}) {
		t.Fatal("seed restore was rejected")
	}
	path := filepath.Join(t.TempDir(), "pins.bin")
	err = SavePinStore(path, store)
	if !errors.Is(err, ErrPinSnapshotCorrupt) {
		t.Fatalf("overlong-key encode error = %v, want ErrPinSnapshotCorrupt", err)
	}
	var corrupt *PinSnapshotCorruptError
	if !errors.As(err, &corrupt) || corrupt.Reason != "key_too_long" {
		t.Fatalf("overlong-key encode payload = %#v, want key_too_long", corrupt)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("snapshot exists after rejected encode: stat err=%v", statErr)
	}
}

func TestPinSnapshotConcurrentSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.bin")
	first := seedSnapshotStore(t, 100, 90)
	second := seedSnapshotStore(t, 150, 140)
	if err := SavePinStore(path, first); err != nil {
		t.Fatal(err)
	}
	firstPins := first.Pins()
	secondPins := second.Pins()

	errorsCh := make(chan error, 1)
	report := func(err error) {
		select {
		case errorsCh <- err:
		default:
		}
	}
	// Windows does not let anybody replace a file that is open, or open a file
	// that is being replaced.
	patiently := func(action func() error) error {
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
			err := action()
			var system syscall.Errno
			if runtime.GOOS != "windows" || !errors.As(err, &system) || time.Now().After(end) {
				return err
			}
		}
	}
	var done atomic.Bool
	firstRead := make(chan struct{})
	readerDone := make(chan struct{})
	var writers sync.WaitGroup
	for index := 0; index < 4; index++ {
		writers.Add(1)
		go func(index int) {
			defer writers.Done()
			for round := 0; round < 20; round++ {
				store := first
				if (index+round)%2 != 0 {
					store = second
				}
				if err := patiently(func() error { return SavePinStore(path, store) }); err != nil {
					report(err)
					return
				}
				// Keep one writer active until a complete file was read.
				if index == 0 && round == 0 {
					select {
					case <-firstRead:
					case <-readerDone:
						return
					}
				}
			}
		}(index)
	}

	go func() {
		defer close(readerDone)
		for reads := 0; !done.Load(); reads++ {
			var loaded *PinStore[string]
			err := patiently(func() (err error) {
				loaded, err = LoadPinStore(path, snapshotTestPolicy(10))
				return err
			})
			if err != nil {
				report(err)
				return
			}
			pins := loaded.Pins()
			if !sameSnapshotPins(pins, firstPins) && !sameSnapshotPins(pins, secondPins) {
				report(errors.New("reader observed a torn snapshot"))
				return
			}
			if reads == 0 {
				close(firstRead)
			}
			if runtime.GOOS == "windows" {
				time.Sleep(2 * time.Millisecond) // Let the writers have the file.
			}
		}
	}()

	writers.Wait()
	done.Store(true)
	<-readerDone
	select {
	case err := <-errorsCh:
		t.Fatal(err)
	default:
	}

	loaded, err := LoadPinStore(path, snapshotTestPolicy(10))
	if err != nil {
		t.Fatal(err)
	}
	if pins := loaded.Pins(); !sameSnapshotPins(pins, firstPins) && !sameSnapshotPins(pins, secondPins) {
		t.Fatalf("final pins = %#v, want either written snapshot", pins)
	}
	requireNoSnapshotTempFiles(t, dir)
}

func TestSerializedObserveAndSaveShareOneCapacitySlot(t *testing.T) {
	policy := regressionPolicy(2, 10)
	store, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatal(err)
	}
	seed := seedSnapshotStore(t, 9, 0).Pins()
	for peer, pin := range seed {
		if !store.Restore(peer, pin) {
			t.Fatal("restore", peer)
		}
	}
	path := filepath.Join(t.TempDir(), "pins.bin")
	start := make(chan struct{})
	results := make(chan Outcome[string], 2)
	var mu sync.Mutex
	for _, peer := range []string{"left", "right"} {
		go func(name string) {
			<-start
			// One host lock covers both peers, including the snapshot.
			mu.Lock()
			s := regressionSession(10, GroupMLKEM1024, false)
			out := store.Observe(name, s, StandardRegistry())
			if err := SavePinStore(path, store); err != nil {
				t.Error(err)
			}
			mu.Unlock()
			results <- out
		}(peer)
	}
	close(start)
	won, lost := <-results, <-results
	if len(lost.Events) == 2 {
		won, lost = lost, won
	}
	if won.Verdict != VerdictAccept || len(won.Events) != 2 || won.Events[0].Peer != "peer-b" ||
		won.Events[0].Kind != (Expired{Level: 1}) || won.Events[1].Kind != (Raised{To: 5}) ||
		lost.Verdict != VerdictAccept || len(lost.Events) != 1 || lost.Events[0].Kind != (StoreFull{}) {
		t.Fatalf("unexpected capacity outcomes: %+v, %+v", won, lost)
	}
	saved, err := LoadPinStore(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Pin{"peer-a": seed["peer-a"], won.Events[1].Peer: {
		Level: 5, LastRefreshed: 10, LastSuite: suitePointer(GroupMLKEM1024),
	}}
	requireSameSnapshotPins(t, store.Pins(), want)
	requireSameSnapshotPins(t, saved.Pins(), want)
}

func TestFailedStatStopsBeforeOpen(t *testing.T) {
	failure := errors.New("stat failed")
	_, err := readPinSnapshotFile(".", func(string) (os.FileInfo, error) {
		return nil, failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("stat error lost: %v", err)
	}
}

func TestReloadEnforcesFuturePinUnderCurrentPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	original := seedSnapshotStore(t, 100, 90)
	if err := original.SetStaticPin("peer-a", 5); err != nil {
		t.Fatal(err)
	}
	if original.RequiredPQLevel("peer-a", 100) != 5 {
		t.Fatal("missing static pin before save")
	}
	if err := SavePinStore(path, original); err != nil {
		t.Fatal(err)
	}

	report, err := LoadPinStoreWithReport(path, regressionPolicy(10, 10), 50)
	if err != nil {
		t.Fatal(err)
	}
	store := report.Store
	if report.FutureRecords != 2 {
		t.Fatalf("future records = %d, want 2", report.FutureRecords)
	}
	before := store.Pins()
	if before["peer-a"].LastRefreshed != 100 {
		t.Fatalf("the stored timestamp changed: %+v", before)
	}
	// The policy's MaxAge of 10 counts from the stored time, not from 50.
	for _, now := range []Time{50, 109} {
		if store.RequiredPQLevel("peer-a", now) != 3 || !store.BindingExpected("peer-a", now) {
			t.Fatalf("expected only the learned pin at %d after reload", now)
		}
		session := regressionSession(now, GroupX25519, false)
		if out := store.Observe("peer-a", session, StandardRegistry()); out.Verdict != VerdictRefuse {
			t.Fatalf("accepted downgrade at %d after reload: %+v", now, out)
		}
		requireSameSnapshotPins(t, store.Pins(), before)
	}
	if store.RequiredPQLevel("peer-a", 110) != 0 || store.BindingExpected("peer-a", 110) {
		t.Fatal("pin should expire at the current policy boundary")
	}
}

// A board without a battery clock can start in 1970 and get the right time
// later. Its pins must work before and after, and a save in between must not
// damage them.
func TestPinsSurviveAStartIn1970(t *testing.T) {
	const right = Time(1_798_100_000)
	path := filepath.Join(t.TempDir(), "pins")
	policy := snapshotTestPolicy(10)
	verdict := func(store *PinStore[string], suite SuiteID, now Time) Verdict {
		return store.Observe("peer-a", regressionSession(now, suite, false), StandardRegistry()).Verdict
	}
	load := func(now Time) *PinStore[string] {
		store, err := LoadPinStore(path, policy)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	save := func(store *PinStore[string]) {
		if err := SavePinStore(path, store); err != nil {
			t.Fatal(err)
		}
	}

	store, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatal(err)
	}
	if got := verdict(store, GroupX25519MLKEM768, right); got != VerdictAccept {
		t.Fatalf("hybrid session: %v", got)
	}
	save(store)

	store = load(60)
	if got := verdict(store, GroupX25519, 60); got != VerdictRefuse {
		t.Fatalf("classical session in 1970: %v", got)
	}
	if got := verdict(store, GroupX25519MLKEM768, 61); got != VerdictAccept {
		t.Fatalf("hybrid session in 1970: %v", got)
	}
	save(store)
	if got := verdict(store, GroupX25519, right+300); got != VerdictRefuse {
		t.Fatalf("classical session after the time was set: %v", got)
	}

	if got := verdict(load(right+400), GroupX25519, right+400); got != VerdictRefuse {
		t.Fatalf("classical session after one more restart: %v", got)
	}
}

// Without one of these errors, the host would go on with no store or crash.
func TestPinStoreFunctionsReportTheirErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	if err := SavePinStore(path, nil); err == nil {
		t.Error("saved a nil store")
	}
	if _, err := LoadPinStoreWithReport(path, snapshotTestPolicy(10), 0); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: got %v, want fs.ErrNotExist", err)
	}
	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	policy := snapshotTestPolicy(10)
	policy.OnWeakened = Action(9)
	if store, err := LoadPinStore(path, policy); store != nil || !errors.Is(err, ErrInvalidAction) {
		t.Errorf("a wrong policy: got %v and %v, want ErrInvalidAction", store, err)
	}
}

func TestInvalidStoreAndPeerPreserveSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	policy := snapshotTestPolicy(10)
	original := seedSnapshotStore(t, 100, 90)
	if err := SavePinStore(path, original); err != nil {
		t.Fatal(err)
	}
	t.Run("uninitialized", func(t *testing.T) {
		var empty PinStore[string]
		if err := SavePinStore(path, &empty); err == nil {
			t.Error("zero-value store overwrote the snapshot")
		}
	})
	t.Run("invalid key", func(t *testing.T) {
		bad := seedSnapshotStore(t, 1, 1)
		if !bad.Restore("\xff", Pin{Level: 3}) {
			t.Fatal("restore")
		}
		err := SavePinStore(path, bad)
		var corrupt *PinSnapshotCorruptError
		if !errors.As(err, &corrupt) || corrupt.Reason != "invalid_utf8" || corrupt.Path != path {
			t.Fatalf("expected typed invalid_utf8 error for %s, got %T %v", path, err, err)
		}
	})
	loaded, err := LoadPinStore(path, policy)
	if err != nil {
		t.Fatal(err)
	}
	requireSameSnapshotPins(t, loaded.Pins(), original.Pins())
	empty, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePinStore(path, empty); err != nil {
		t.Fatalf("saving initialized empty store: %v", err)
	}
}
