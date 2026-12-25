package picr

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestSavePinsAndLoadPinsMatchTheStoreFunctions(t *testing.T) {
	dir := t.TempDir()
	store := seedSnapshotStore(t, 100, 90)
	fromStore, fromPins := filepath.Join(dir, "store"), filepath.Join(dir, "pins")
	if err := SavePinStore(fromStore, store); err != nil {
		t.Fatal(err)
	}
	saved, err := SavePins(fromPins, store.Pins(), PinSnapshotStamp{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(readTestFile(t, fromPins), readTestFile(t, fromStore)) {
		t.Fatal("SavePins and SavePinStore wrote different files")
	}
	pins, loaded, err := LoadPins(fromPins, 2)
	if err != nil {
		t.Fatal(err)
	}
	requireSameSnapshotPins(t, pins, store.Pins())
	if loaded != saved {
		t.Fatalf("stamp after load is %v, after save %v", loaded, saved)
	}
}

func TestLoadPinsChecksTheCapacity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	if _, err := SavePins(path, seedSnapshotStore(t, 100, 90).Pins(), PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPins(path, 1); !errors.Is(err, ErrPinSnapshotCorrupt) {
		t.Fatalf("two records with capacity 1: got %v", err)
	}
	for _, capacity := range []int{0, -1} {
		if _, _, err := LoadPins(path, capacity); !errors.Is(err, ErrZeroCapacity) {
			t.Fatalf("capacity %d: got %v, want ErrZeroCapacity", capacity, err)
		}
	}
	if _, _, err := LoadPins(path+"-missing", 1); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing file: got %v", err)
	}
}

func TestSavePinsRefusesImpossibleRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	good := seedSnapshotStore(t, 100, 90).Pins()
	if _, err := SavePins(path, good, PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	before := readTestFile(t, path)
	for reason, pin := range map[string]Pin{
		"level_above_maximum": {Level: MaxPQLevel + 1, LastRefreshed: 100},
		"no_evidence":         {LastRefreshed: 100},
	} {
		_, err := SavePins(path, map[string]Pin{"peer": pin}, PinSnapshotStamp{})
		var corrupt *PinSnapshotCorruptError
		if !errors.As(err, &corrupt) || corrupt.Reason != reason {
			t.Fatalf("got %v, want reason %s", err, reason)
		}
	}
	if !bytes.Equal(readTestFile(t, path), before) {
		t.Fatal("a refused save changed the file")
	}
	requireNoSnapshotTempFiles(t, filepath.Dir(path))
}

func TestSavePinsKeepsAFileThatAnotherProgramChanged(t *testing.T) {
	base := map[string]Pin{"peer-a": {Level: 3, LastRefreshed: 100}}
	other := map[string]Pin{"peer-b": {Level: 3, LastRefreshed: 100}}
	longer := map[string]Pin{"peer-a": {Level: 3, LastRefreshed: 100}, "peer-b": {Level: 3, LastRefreshed: 100}}
	for name, change := range map[string]func(path string) error{
		"same length": func(path string) error {
			_, err := SavePins(path, other, PinSnapshotStamp{})
			return err
		},
		"longer": func(path string) error {
			_, err := SavePins(path, longer, PinSnapshotStamp{})
			return err
		},
		"appended": func(path string) error {
			data, err := os.ReadFile(path)
			return errors.Join(err, os.WriteFile(path, append(data, 0), 0o600))
		},
		"empty": func(path string) error { return os.Truncate(path, 0) },
		"directory": func(path string) error {
			return errors.Join(os.Remove(path), os.Mkdir(path, 0o700))
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pins")
			stamp, err := SavePins(path, base, PinSnapshotStamp{})
			if err != nil {
				t.Fatal(err)
			}
			if err := change(path); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(path)
			got, err := SavePins(path, base, stamp)
			var changed *PinSnapshotChangedError
			if !errors.Is(err, ErrPinSnapshotChanged) || !errors.As(err, &changed) || changed.Path != path {
				t.Fatalf("got %v, want a PinSnapshotChangedError for %s", err, path)
			}
			if got != stamp {
				t.Fatal("a failed save must return the stamp that it was given")
			}
			if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
				t.Fatal("the other program's file was overwritten")
			}
			requireNoSnapshotTempFiles(t, filepath.Dir(path))
		})
	}
}

func TestSavePinsNoticesAChangeWhileItWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	base := seedSnapshotStore(t, 100, 90).Pins()
	stamp, err := SavePins(path, base, PinSnapshotStamp{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := marshalPinSnapshot(path, base)
	if err != nil {
		t.Fatal(err)
	}
	checks := 0
	err = writePinSnapshotAtomic(path, data, func() error {
		checks++
		staged, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".pins.tmp-*"))
		if err != nil || len(staged) != checks-1 {
			t.Fatalf("check %d with %d temporary files (%v), want one before the file is made and one after", checks, len(staged), err)
		}
		if checks == 2 {
			// The other program saves after our first check.
			if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return checkPinSnapshotStamp(path, stamp)
	})
	if checks != 2 || !errors.Is(err, ErrPinSnapshotChanged) {
		t.Fatalf("got %v after %d checks, want ErrPinSnapshotChanged after 2", err, checks)
	}
	if got := string(readTestFile(t, path)); got != "other" {
		t.Fatalf("the file has %q, want the other program's content", got)
	}
	requireNoSnapshotTempFiles(t, filepath.Dir(path))
}

// A virus scanner may open every new file for a moment. Windows does not let
// anybody rename or replace the file then.
func TestASaveWaitsForAVirusScanner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins")
	if _, err := SavePins(path, nil, PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	data, err := marshalPinSnapshot(path, seedSnapshotStore(t, 100, 90).Pins())
	if err != nil {
		t.Fatal(err)
	}
	for _, scanned := range []string{"pins", ".pins.tmp-*"} {
		checks := 0
		err := writePinSnapshotAtomic(path, data, func() error {
			checks++
			if checks == 2 { // The rename comes next.
				names, err := filepath.Glob(filepath.Join(dir, scanned))
				if err != nil || len(names) != 1 {
					t.Fatalf("files %q: %v", names, err)
				}
				file, err := os.Open(names[0])
				if err != nil {
					t.Fatal(err)
				}
				time.AfterFunc(100*time.Millisecond, func() { _ = file.Close() })
			}
			return nil
		})
		if err != nil {
			t.Fatalf("%s is open for a moment: %v", scanned, err)
		}
		if !bytes.Equal(readTestFile(t, path), data) {
			t.Fatal("the file has other content")
		}
		// One before the write, and one before every try.
		if runtime.GOOS == "windows" && checks < 3 {
			t.Fatalf("%s: %d checks, so nothing was in the way or a try had none", scanned, checks)
		}
	}
}

// Another program can let nobody read the file while it has it open. The stamp
// cannot be compared then.
func TestASaveWaitsForAFileThatNobodyMayRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	busy := errors.New("in use")
	checks := 0
	err := writePinSnapshotAtomic(path, []byte("new"), func() error {
		if checks++; checks < 5 {
			return busy
		}
		return nil
	})
	if runtime.GOOS == "windows" {
		if err != nil || string(readTestFile(t, path)) != "new" {
			t.Fatalf("the save did not wait: %v after %d checks", err, checks)
		}
	} else if err != busy || checks != 2 {
		t.Fatalf("got %v after %d checks, want the error of the second one", err, checks)
	}
	requireNoSnapshotTempFiles(t, filepath.Dir(path))
}

// While a save waits, another one can put newer pins into the file.
func TestASaveThatWaitsKeepsNewerPins(t *testing.T) {
	newer := seedSnapshotStore(t, 100, 90).Pins()
	for _, withStamp := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "pins")
		last, err := SavePins(path, nil, PinSnapshotStamp{})
		if err != nil {
			t.Fatal(err)
		}
		if !withStamp {
			last = PinSnapshotStamp{}
		}
		checks := 0
		saved := make(chan error, 1)
		err = writePinSnapshotAtomic(path, readTestFile(t, path), func() error {
			if checks++; checks == 2 { // The rename comes next.
				names, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".pins.tmp-*"))
				if err != nil || len(names) != 1 {
					t.Fatalf("files %q: %v", names, err)
				}
				scanned, err := os.Open(names[0])
				if err != nil {
					t.Fatal(err)
				}
				time.AfterFunc(20*time.Millisecond, func() {
					_, err := SavePins(path, newer, PinSnapshotStamp{})
					saved <- errors.Join(err, scanned.Close())
				})
			}
			return checkPinSnapshotStamp(path, last)
		})
		if err := <-saved; err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS == "windows" && (err == nil || errors.Is(err, ErrPinSnapshotChanged) != withStamp) {
			t.Fatalf("got %v (with a stamp: %t)", err, withStamp)
		}
		if got, _, err := LoadPins(path, 100); err != nil || !reflect.DeepEqual(got, newer) {
			t.Fatalf("the newer pins are gone: %v, %v", got, err)
		}
	}
}

func TestSavePinsAcceptsAnEqualOrMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	stamp, err := SavePins(path, seedSnapshotStore(t, 100, 90).Pins(), PinSnapshotStamp{})
	if err != nil {
		t.Fatal(err)
	}
	// A backup tool puts the same content back: another inode and another time.
	same := readTestFile(t, path)
	if err := errors.Join(os.Remove(path), os.WriteFile(path, same, 0o600)); err != nil {
		t.Fatal(err)
	}
	newer := seedSnapshotStore(t, 150, 140).Pins()
	if stamp, err = SavePins(path, newer, stamp); err != nil {
		t.Fatalf("equal content: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err = SavePins(path, newer, stamp); err != nil {
		t.Fatalf("missing file: %v", err)
	}
	pins, _, err := LoadPins(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	requireSameSnapshotPins(t, pins, newer)
}

func TestSavePinsWithoutAStampReplacesAnything(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SavePins(path, nil, PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	pins, _, err := LoadPins(path, 1)
	if err != nil || len(pins) != 0 {
		t.Fatalf("got %d pins, %v", len(pins), err)
	}
}

func TestCreatePinFileMakesAnEmptyFileAndReplacesNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins")
	if err := CreatePinFile(path); err != nil {
		t.Fatal(err)
	}
	if pins, _, err := LoadPins(path, 1); err != nil || len(pins) != 0 {
		t.Fatalf("got the pins %v, %v, want an empty file", pins, err)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("got %v, %v, want mode 0600", info, err)
	}

	if err := SavePinStore(path, seedSnapshotStore(t, 100, 90)); err != nil {
		t.Fatal(err)
	}
	before := readTestFile(t, path)
	if err := CreatePinFile(path); !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), path) {
		t.Fatalf("create over a file: got %v, want fs.ErrExist with the path", err)
	}
	if !bytes.Equal(readTestFile(t, path), before) {
		t.Fatal("create changed the file")
	}

	gone, link := filepath.Join(dir, "gone"), filepath.Join(dir, "link")
	if err := os.Symlink(gone, link); err != nil {
		t.Skip(err)
	}
	if err := CreatePinFile(link); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("create over a link that leads nowhere: got %v, want fs.ErrExist", err)
	}
	if target, err := os.Readlink(link); err != nil || target != gone {
		t.Fatalf("create changed the link: %q, %v", target, err)
	}
	if _, err := os.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create made the file behind the link: %v", err)
	}
	requireNoSnapshotTempFiles(t, dir)
}

func TestAFailedCreatePinFileLeavesNothingBehind(t *testing.T) {
	dir := t.TempDir()
	if err := CreatePinFile(filepath.Join(dir, "missing", "pins")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("create in a missing directory: got %v, want fs.ErrNotExist", err)
	}
	// A name can have 255 bytes. That is enough for the file, but not for the
	// temporary file next to it, so the create fails half way.
	if err := CreatePinFile(filepath.Join(dir, strings.Repeat("p", 250))); err == nil {
		t.Fatal("create had room for its temporary file")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("a failed create left %v, %v", entries, err)
	}
}

func TestOnlyOneOfManyCreatorsSucceeds(t *testing.T) {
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
	if pins, _, err := LoadPins(path, 1); err != nil || len(pins) != 0 {
		t.Fatalf("got the pins %v, %v, want an empty file", pins, err)
	}
}
