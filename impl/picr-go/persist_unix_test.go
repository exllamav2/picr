//go:build unix

package picr

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"syscall"
	"testing"
	"time"
)

func TestPinSnapshotFIFORejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.bin")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadPinStore(path, snapshotTestPolicy(10))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrPinSnapshotNotRegularFile) {
			t.Fatalf("FIFO error = %v, want ErrPinSnapshotNotRegularFile", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("loading a FIFO blocked")
	}
}

func TestSavePinsDoesNotOpenAFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	stamp, err := SavePins(path, nil, PinSnapshotStamp{})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(path), syscall.Mkfifo(path, 0o600)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := SavePins(path, nil, stamp)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrPinSnapshotChanged) {
			t.Fatalf("got %v, want ErrPinSnapshotChanged", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the save waits for a writer of the FIFO")
	}
}

func TestSnapshotWritePropagatesDiskFull(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires the Linux no-space device")
	}
	// Only write to the open device. It must never be a rename target.
	sink, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	// Exercise both a buffered flush and a write larger than the buffer.
	for _, n := range []int{24, 8192} {
		if err := writeAndSyncSnapshot(sink, make([]byte, n)); !errors.Is(err, syscall.ENOSPC) {
			t.Fatalf("writing %d bytes: got %v, want ENOSPC", n, err)
		}
	}
}

func TestSnapshotWriteSyncsTheFile(t *testing.T) {
	// Without the sync, a power loss can leave an empty file under the name
	// of the pin file. A pipe takes the bytes but cannot be synced.
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if err := writeAndSyncSnapshot(writer, make([]byte, 24)); err == nil {
		t.Fatal("the write did not sync")
	}
}

func TestNoFileStaysOpen(t *testing.T) {
	const list = "/proc/self/fd"
	open := func() int {
		entries, err := os.ReadDir(list)
		if err != nil {
			t.Skip(err)
		}
		return len(entries)
	}
	// The garbage collector closes a forgotten file and would hide it.
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	path := filepath.Join(t.TempDir(), "pins")
	before := open()
	for range 3 {
		if err := CreatePinFile(path); err != nil {
			t.Fatal(err)
		}
		stamp, err := SavePins(path, nil, PinSnapshotStamp{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SavePins(path, nil, stamp); err != nil {
			t.Fatal(err)
		}
		other := stamp
		other.checksum++
		if _, err := SavePins(path, nil, other); !errors.Is(err, ErrPinSnapshotChanged) {
			t.Fatalf("got %v, want ErrPinSnapshotChanged", err)
		}
		if _, _, err := LoadPins(path, 1); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if after := open(); after != before {
		t.Fatalf("%d files are open, %d before", after, before)
	}
}

func TestPinFileIsPrivateUnderAnyUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins")
	private := func() {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Fatalf("mode %o, want 600", mode)
		}
	}
	// The umask takes the rights of the owner too.
	defer syscall.Umask(syscall.Umask(0o777))
	if err := CreatePinFile(path); err != nil {
		t.Fatal(err)
	}
	private()
	if _, err := SavePins(path, nil, PinSnapshotStamp{}); err != nil {
		t.Fatal(err)
	}
	private()
}

func TestSavePinsReportsMissingRights(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root has every right")
	}
	dir := filepath.Join(t.TempDir(), "closed")
	path := filepath.Join(dir, "pins")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	stamp, err := SavePins(path, nil, PinSnapshotStamp{})
	if err != nil {
		t.Fatal(err)
	}
	// Nobody may read the file, and then nobody may enter the directory.
	for _, name := range []string{path, dir} {
		if err := os.Chmod(name, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := SavePins(path, nil, stamp); !errors.Is(err, os.ErrPermission) {
			t.Errorf("%s: got %v, want os.ErrPermission", name, err)
		}
	}
	// Otherwise the test cannot remove its files.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}
