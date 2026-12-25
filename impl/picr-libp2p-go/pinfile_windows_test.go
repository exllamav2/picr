package picrlibp2p

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

// junctionTo returns a junction that leads to folder. Unlike a link, it needs no
// right to create it.
func junctionTo(t *testing.T, folder string) string {
	t.Helper()
	junction := filepath.Join(t.TempDir(), "junction")
	out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, folder).CombinedOutput()
	if err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	// Removes the junction and not the folder, before the test removes its folders.
	t.Cleanup(func() { _ = os.Remove(junction) })
	return junction
}

func TestPinFileBelowAJunction(t *testing.T) {
	folder := t.TempDir()
	path := filepath.Join(junctionTo(t, folder), "pins")
	if err := CreatePinFile(path); err != nil {
		t.Fatal(err)
	}
	guard := openTestGuard(t, path)
	peerID := randomPeerID(t)
	observeForTest(guard, peerID, hybridNoiseProtocol)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	requirePinsInFile(t, filepath.Join(folder, "pins"), peerID)
}

// A save would replace a link and not the file, so a link that cannot be followed
// does not open.
func TestPinFileLinkBelowAJunction(t *testing.T) {
	folder := t.TempDir()
	file := filepath.Join(folder, "pins")
	if err := CreatePinFile(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, filepath.Join(folder, "link")); err != nil {
		t.Skipf("no right to create links: %v", err)
	}
	guard, err := OpenGuard(filepath.Join(junctionTo(t, folder), "link"), picr.DefaultPinPolicy())
	if err == nil {
		_ = guard.Close()
		t.Fatal("opened a link that it cannot follow")
	}
}
