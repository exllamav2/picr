package picrlibp2p

import (
	"crypto/tls"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	ma "github.com/multiformats/go-multiaddr"
)

// fakeQUICConn only answers RemotePeer. The QUIC mapper used in this test
// reads the known flag and never touches the embedded nil network.Conn.
type fakeQUICConn struct {
	network.Conn
	remotePeer peer.ID
	known      bool
}

func (c *fakeQUICConn) ConnState() network.ConnectionState {
	return network.ConnectionState{Transport: "quic-v1"}
}

func (c *fakeQUICConn) RemotePeer() peer.ID {
	return c.remotePeer
}

func (c *fakeQUICConn) As(any) bool { return false }

func (c *fakeQUICConn) RemoteMultiaddr() ma.Multiaddr {
	return ma.StringCast("/ip4/127.0.0.1/udp/4001/quic-v1")
}

func TestConcurrentObserveWhileDrainingKeepsInvariants(t *testing.T) {
	const (
		observers     = 8
		iterations    = 300
		peerCount     = 4
		auditCapacity = 8
	)

	quicMapper := func(conn network.Conn) SuiteReport {
		fake, ok := conn.(*fakeQUICConn)
		if !ok || !fake.known {
			return SuiteUnobservable()
		}
		return SuiteRan(picr.GroupX25519MLKEM768)
	}
	guard := newTestGuard(t, picr.DefaultPinPolicy(),
		WithAuditCapacity(auditCapacity),
		WithQUICSuiteMapper(quicMapper),
	)

	peers := make([]peer.ID, 0, peerCount)
	known := make(map[peer.ID]bool, peerCount)
	for i := 0; i < peerCount; i++ {
		peerID := randomPeerID(t)
		peers = append(peers, peerID)
		known[peerID] = true
	}

	// Each session kind observes one peer through a different path. The mix
	// covers hybrid evidence, classical evidence, unobservable TLS, unknown
	// suites, and QUIC-family connections with and without a reported suite.
	sessions := []func(peerID peer.ID) picr.Outcome[peer.ID]{
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observe(newFakeSecureConn(peerID), hybridNoiseProtocol)
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observe(newFakeSecureConn(peerID), plainNoiseProtocol)
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observe(newFakeTLSConn(peerID, tls.X25519MLKEM768), libp2ptls.ID)
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observe(newFakeTLSConn(peerID, tls.X25519), libp2ptls.ID)
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			// TLS with no connection state cannot report a group: unobservable.
			return guard.observe(newFakeSecureConn(peerID), libp2ptls.ID)
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observe(newFakeSecureConn(peerID), "/future-security/1.0")
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observeUpgraded(&fakeQUICConn{remotePeer: peerID, known: true})
		},
		func(peerID peer.ID) picr.Outcome[peer.ID] {
			return guard.observeUpgraded(&fakeQUICConn{remotePeer: peerID, known: false})
		},
	}

	var produced atomic.Uint64
	var workers sync.WaitGroup
	for w := 0; w < observers; w++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			// Levels seen by this goroutine, per peer. The store is serialized
			// and the clock is fixed, so a pin level may rise but never fall.
			seen := make(map[peer.ID]uint8, peerCount)
			for i := 0; i < iterations; i++ {
				peerID := peers[(worker+i)%peerCount]
				session := sessions[(worker*5+i)%len(sessions)]
				outcome := session(peerID)
				produced.Add(uint64(len(outcome.Events)))

				var level uint8
				pin, ok := guard.Pin(peerID)
				if ok {
					level = pin.Level
					if pin.Binding {
						t.Errorf("pin for peer %s has binding set; no binding is verified in this integration", peerID)
					}
				}
				if level < seen[peerID] {
					t.Errorf("pin level for peer %s fell from %d to %d without reset or expiry", peerID, seen[peerID], level)
				}
				seen[peerID] = level
			}
		}(w)
	}

	// The drainer runs until every observer has finished, then the test
	// performs one final drain. Only this goroutine writes drained, and the
	// WaitGroup orders its final read after the last write.
	var drained uint64
	done := make(chan struct{})
	var drainer sync.WaitGroup
	drainer.Add(1)
	go func() {
		defer drainer.Done()
		for {
			for _, event := range guard.DrainEvents() {
				drained++
				if !known[event.Peer] {
					t.Errorf("audit event for unknown peer %s", event.Peer)
				}
			}
			if queued := len(guard.Events()); queued > auditCapacity {
				t.Errorf("audit queue holds %d events; capacity is %d", queued, auditCapacity)
			}
			select {
			case <-done:
				return
			default:
				runtime.Gosched()
			}
		}
	}()

	workers.Wait()
	close(done)
	drainer.Wait()

	drained += uint64(len(guard.DrainEvents()))
	dropped := guard.DroppedEvents()
	if got, want := drained+dropped, produced.Load(); got != want {
		t.Fatalf("drained %d + dropped %d = %d; produced %d", drained, dropped, got, want)
	}
	if produced.Load() == 0 {
		t.Fatal("no audit events were produced; the race test exercised nothing")
	}
}
