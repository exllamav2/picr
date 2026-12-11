package picrlibp2p

import (
	"crypto/rand"
	"testing"

	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func generateIdentity(t *testing.T) ic.PrivKey {
	t.Helper()
	key, _, err := ic.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return key
}

func peerIDFromKey(t *testing.T, key ic.PrivKey) peer.ID {
	t.Helper()
	peerID, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatalf("derive peer id: %v", err)
	}
	return peerID
}

func randomPeerID(t *testing.T) peer.ID {
	t.Helper()
	return peerIDFromKey(t, generateIdentity(t))
}
