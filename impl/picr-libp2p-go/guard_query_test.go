package picrlibp2p

import (
	"crypto/tls"
	"sync"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// TestConcurrentQueryMethods hammers every read-only guard query while other
// goroutines mutate the same records. It is small enough for the normal suite,
// but its real oracle is the race detector: a query that bypasses the guard
// mutex races with pin-store mutation even when every result looks plausible.
func TestConcurrentQueryMethods(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithAuditCapacity(8))
	peers := make([]peer.ID, 4)
	for i := range peers {
		peers[i] = randomPeerID(t)
	}

	const (
		readers    = 6
		writers    = 2
		iterations = 250
	)
	var wg sync.WaitGroup
	for worker := 0; worker < readers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				peerID := peers[(worker+i)%len(peers)]
				_ = guard.BeforeDial(peerID)
				_ = guard.RequiredPQLevel(peerID)
				_ = guard.BindingExpected(peerID)
				_, _ = guard.Pin(peerID)
				_ = guard.ExportPins()
				_ = guard.Stats()
				_ = guard.DroppedEvents()
				_ = guard.DroppedTransportEvents()
				if i%25 == 0 {
					_ = guard.DrainEvents()
					_ = guard.DrainTransportEvents()
				}
			}
		}(worker)
	}
	for worker := 0; worker < writers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				peerID := peers[(worker*2+i)%len(peers)]
				guard.observe(newFakeSecureConn(peerID), noise.ID)
				guard.observe(newFakeTLSConn(peerID, tls.X25519MLKEM768), libp2ptls.ID)
				if i%3 == 0 {
					_, _ = guard.Reset(peerID)
				}
				if i%5 == 0 {
					guard.RestorePin(peerID, picr.Pin{Level: 2, LastRefreshed: testTime})
				}
			}
		}(worker)
	}
	wg.Wait()
}
