package picrlibp2p

import (
	"runtime"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/sec"
)

type keySecureConn struct {
	sec.SecureConn
	key crypto.PubKey
}

func (c keySecureConn) RemotePublicKey() crypto.PubKey { return c.key }

type keyNetworkConn struct {
	network.Conn
	key crypto.PubKey
}

func (c keyNetworkConn) RemotePublicKey() crypto.PubKey { return c.key }

// sessionKeys returns a function that makes a public key object as a handshake
// does: a new one for every session.
func sessionKeys(t *testing.T, keyType int) func() crypto.PubKey {
	t.Helper()
	_, public, err := crypto.GenerateKeyPair(keyType, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := crypto.MarshalPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return func() crypto.PubKey {
		key, err := crypto.UnmarshalPublicKey(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
}

func TestObservedMarkBelongsToOneSession(t *testing.T) {
	for name, keyType := range map[string]int{
		"Ed25519":   crypto.Ed25519,
		"Secp256k1": crypto.Secp256k1,
		"ECDSA":     crypto.ECDSA,
		"RSA":       crypto.RSA,
	} {
		t.Run(name, func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			newKey := sessionKeys(t, keyType)
			first, second := newKey(), newKey()
			guard.markObserved(keySecureConn{key: first})
			if guard.takeObserved(keyNetworkConn{key: second}) {
				t.Fatal("another session of the same peer took the mark")
			}
			if !guard.takeObserved(keyNetworkConn{key: first}) {
				t.Fatal("the mark of the session is missing")
			}
			if guard.takeObserved(keyNetworkConn{key: first}) {
				t.Fatal("the mark was taken twice")
			}
		})
	}
}

// Go gives the address of a dead object to a new one, sometimes before the
// cleanup of the dead one has run. A mark that is only an address then lets a
// session through that nothing has judged.
func TestObservedMarkDoesNotPassToANewSession(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	newKey := sessionKeys(t, crypto.Ed25519)
	for round := 0; round < 10; round++ {
		for i := 0; i < 2000; i++ {
			guard.markObserved(keySecureConn{key: newKey()})
		}
		// The cleanups wait for this lock, as they do in a busy guard.
		guard.mu.Lock()
		runtime.GC()
		alive := make([]crypto.PubKey, 4000)
		for i := range alive {
			alive[i] = newKey()
		}
		guard.mu.Unlock()
		for _, key := range alive {
			if guard.takeObserved(keyNetworkConn{key: key}) {
				t.Fatal("a new session has the mark of a dead one")
			}
		}
	}
}

func TestObservedMarksOfDeadSessionsAreRemoved(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	newKey := sessionKeys(t, crypto.Ed25519)
	for i := 0; i < 1000; i++ {
		guard.markObserved(keySecureConn{key: newKey()})
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		runtime.GC()
		guard.mu.Lock()
		left := len(guard.observed)
		guard.mu.Unlock()
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d marks of dead sessions are left", left)
		}
	}
}
