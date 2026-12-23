package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	guard "github.com/exllamav2/picr/impl/picr-libp2p-go"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

const interopMainEnvironment = "PICR_INTEROP_TEST_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(interopMainEnvironment) == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func TestInteropPinsRequireHeader(t *testing.T) {
	key, err := loadOrCreateKey("")
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"empty":              "",
		"blank only":         "\n",
		"blank before a row": "\n" + peerID.String() + " 3 0 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			g, err := guard.NewGuard(picr.DefaultPinPolicy())
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "pins")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := restorePins(path, g); err == nil {
				t.Fatalf("accepted file with no header, bytes=%d, records=%d", len(body), len(g.ExportPins()))
			}
		})
	}

	t.Run("valid empty history", func(t *testing.T) {
		g, err := guard.NewGuard(picr.DefaultPinPolicy())
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "pins")
		if err := os.WriteFile(path, []byte("picr-pins-v1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := restorePins(path, g); err != nil {
			t.Fatalf("valid empty pin history rejected: %v", err)
		}
	})
}

func TestInteropAtomicWriteUsesPrivateUniqueTemp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "marker")
	fixedTemporary := path + ".tmp"
	if err := os.WriteFile(fixedTemporary, []byte("leftover"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(fixedTemporary, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%#o want 0600", info.Mode().Perm())
	}
	leftover, err := os.ReadFile(fixedTemporary)
	if err != nil {
		t.Fatalf("fixed temporary was consumed by the atomic write: %v", err)
	}
	if string(leftover) != "leftover" {
		t.Fatalf("fixed temporary was rewritten: %q", leftover)
	}
}

func TestInteropAuditSerializesAllEventKinds(t *testing.T) {
	changed := makeAuditLine(picr.AuditEvent[peer.ID]{Kind: picr.SuiteChanged{From: picr.GroupX25519MLKEM768}})
	if changed.Kind != "suite_changed" {
		t.Fatalf("SuiteChanged kind %q", changed.Kind)
	}
	if changed.From == nil || *changed.From != uint16(picr.GroupX25519MLKEM768) {
		t.Fatalf("SuiteChanged from %#v; want %#x", changed.From, picr.GroupX25519MLKEM768)
	}
	unobserved := makeAuditLine(picr.AuditEvent[peer.ID]{Kind: picr.TransportUnobserved{}})
	if unobserved.Kind != "transport_unobserved" {
		t.Fatalf("TransportUnobserved kind %q", unobserved.Kind)
	}
	raised := makeAuditLine(picr.AuditEvent[peer.ID]{Kind: picr.Raised{From: 1, To: 3}})
	if raised.From == nil || *raised.From != 1 || raised.To == nil || *raised.To != 3 {
		t.Fatalf("Raised lost its level fields: %+v", raised)
	}
}

type reviewHost struct{ host.Host }
type reviewNet struct{ network.Network }

func (reviewHost) Connect(context.Context, peer.AddrInfo) error { return nil }
func (reviewHost) Network() network.Network                     { return reviewNet{} }
func (reviewNet) ConnsToPeer(peer.ID) []network.Conn            { return nil }

func TestInteropDialCloseWaitHonorsContext(t *testing.T) {
	key, err := loadOrCreateKey("")
	if err != nil {
		t.Fatal(err)
	}
	peerID, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _ = dialOutcome(ctx, reviewHost{}, "/ip4/127.0.0.1/tcp/1/p2p/"+peerID.String(), nil, nil, "")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("30ms deadline, close wait took %v", elapsed)
	}
}

func TestInteropUsageErrorsUseJSONExitOne(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"bad timeout":   {"--timeout=bad"},
		"unknown flag":  {"--nonexistent"},
		"invalid value": {"--role=invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(executable, args...)
			cmd.Env = append(os.Environ(), interopMainEnvironment+"=1")
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			exit, ok := err.(*exec.ExitError)
			if !ok || exit.ExitCode() != 1 {
				t.Fatalf("err=%v stderr=%q; want exit 1", err, stderr.String())
			}
			var line errorLine
			if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &line); err != nil {
				t.Fatalf("stdout %q is not one JSON error line: %v", stdout.String(), err)
			}
			if line.Type != "error" || line.Implementation != "go" || line.Error == "" {
				t.Fatalf("wrong error line: %+v", line)
			}
		})
	}

	t.Run("help remains successful", func(t *testing.T) {
		cmd := exec.Command(executable, "--help")
		cmd.Env = append(os.Environ(), interopMainEnvironment+"=1")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("help err=%v stderr=%q", err, stderr.String())
		}
		if stdout.Len() != 0 || !bytes.Contains(stderr.Bytes(), []byte("Usage of picr-interop:")) {
			t.Fatalf("help stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})
}
