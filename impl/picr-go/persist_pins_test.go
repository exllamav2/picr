package picr

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
