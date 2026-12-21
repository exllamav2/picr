//go:build unix

package picr

import (
	"errors"
	"path/filepath"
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
		_, err := LoadPinStore(path, snapshotTestPolicy(10), 200)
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
