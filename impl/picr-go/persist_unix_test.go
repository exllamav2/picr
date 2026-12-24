//go:build unix

package picr

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
