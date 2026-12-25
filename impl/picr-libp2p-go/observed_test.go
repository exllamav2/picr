package picrlibp2p

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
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

var sessionKeyTypes = map[string]int{
	"Ed25519":   crypto.Ed25519,
	"Secp256k1": crypto.Secp256k1,
	"ECDSA":     crypto.ECDSA,
	"RSA":       crypto.RSA,
}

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
	for name, keyType := range sessionKeyTypes {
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
	for _, keyType := range sessionKeyTypes {
		newKey := sessionKeys(t, keyType)
		for i := 0; i < 250; i++ {
			guard.markObserved(keySecureConn{key: newKey()})
		}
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

// cachingTransport stands for a transport of the application that hands out one
// key object for all sessions with a peer.
type cachingTransport struct {
	sec.SecureTransport
	session cachedSession
}

type cachedSession struct {
	keySecureConn
	peer peer.ID
}

func (s cachedSession) RemotePeer() peer.ID { return s.peer }

func (cachingTransport) ID() protocol.ID { return "/caching/1.0.0" }

func (t cachingTransport) SecureInbound(context.Context, net.Conn, peer.ID) (sec.SecureConn, error) {
	return t.session, nil
}

type cachedConn struct {
	fakeClaimConn
	key crypto.PubKey
}

func (c *cachedConn) RemotePublicKey() crypto.PubKey { return c.key }

// Two sessions that overlap and have one key object are both judged, so both
// must get through. A connection that nothing has judged must not get through on
// a mark that is left.
func TestObservedMarksOfOneKeyObjectAreCounted(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(func(protocol.ID, sec.SecureConn) SuiteReport {
		return SuiteRan(picr.GroupX25519MLKEM768)
	}))
	key := sessionKeys(t, crypto.Ed25519)()
	peerID := randomPeerID(t)
	transport, err := NewTransport(cachingTransport{session: cachedSession{keySecureConn{key: key}, peerID}}, guard)
	if err != nil {
		t.Fatal(err)
	}
	gater, err := NewGater(guard, nil)
	if err != nil {
		t.Fatal(err)
	}
	secure := func() {
		t.Helper()
		if _, err := transport.SecureInbound(context.Background(), nil, ""); err != nil {
			t.Fatal(err)
		}
	}
	upgrade := func() bool {
		allow, _ := gater.InterceptUpgraded(&cachedConn{key: key, fakeClaimConn: fakeClaimConn{
			claimed: peerID,
			fakeUpgradedConn: fakeUpgradedConn{
				remote: mustTestMultiaddr(t, "/ip4/127.0.0.1/tcp/4001"),
				state:  network.ConnectionState{Security: transport.ID(), Transport: "tcp"},
			},
		}})
		return allow
	}

	secure()
	secure()
	for range 2 {
		if !upgrade() {
			t.Fatal("a judged session was refused")
		}
	}
	// The gater judges this one by the name of the protocol, which it does not
	// know, against the pin of the two sessions above.
	if upgrade() {
		t.Fatal("a connection that nothing has judged passed the pin")
	}
	secure()
	if !upgrade() {
		t.Fatal("a judged session was refused after a connection without a mark")
	}
	want := GuardStats{Accepted: 3, Refused: 1, SuiteUnknown: 1, SuiteWeakened: 1}
	if got := guard.Stats(); got != want {
		t.Fatalf("stats %+v; want %+v", got, want)
	}
}
