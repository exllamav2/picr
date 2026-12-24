package picrlibp2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	reuseport "github.com/libp2p/go-reuseport"
)

func newCheckedNoiseOnly(t *testing.T, guard *Guard) (*Transport, peer.ID) {
	t.Helper()
	entry := SecurityProtocol{ID: noise.ID, Constructor: NoiseConstructor(guard)}
	check, err := newNegotiationCheck(securityConfig{protocols: []SecurityProtocol{entry}})
	if err != nil {
		t.Fatal(err)
	}
	key := generateIdentity(t)
	transport, err := newCheckedTransport(entry, noise.ID, key, guard, check)
	if err != nil {
		t.Fatal(err)
	}
	return transport, peerIDFromKey(t, key)
}

// simultaneousOpen returns both ends of one TCP connection that both sides have
// dialed. On the loopback interface that needs two connect calls at the very
// same moment, so it tries until they meet. A busy machine needs hundreds of
// tries.
func simultaneousOpen(t *testing.T) (net.Conn, net.Conn, error) {
	t.Helper()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		// The listeners keep the two ports free for these dials.
		listenerA, err := reuseport.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		listenerB, err := reuseport.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			_ = listenerA.Close()
			return nil, nil, err
		}
		addrA, addrB := listenerA.Addr().String(), listenerB.Addr().String()
		start := make(chan struct{})
		dial := func(from, to string) chan dialResult {
			result := make(chan dialResult, 1)
			go func() {
				<-start
				conn, err := reuseport.DialTimeout("tcp4", from, to, 300*time.Millisecond)
				result <- dialResult{conn, err}
			}()
			return result
		}
		dialA, dialB := dial(addrA, addrB), dial(addrB, addrA)
		close(start)
		a, b := <-dialA, <-dialB
		_ = listenerA.Close()
		_ = listenerB.Close()
		if a.err == nil && b.err == nil {
			return a.conn, b.conn, nil
		}
		for _, result := range []dialResult{a, b} {
			if result.conn != nil {
				_ = result.conn.Close()
			}
		}
	}
	return nil, nil, errors.New("the two dials never met")
}

// TestSimultaneousOpenUsesAssignedRoles uses a real simultaneous-open TCP
// connection. Both sockets are active dials, so the security role cannot be
// inferred from socket ownership. In hole punching go-libp2p assigns one side
// the outbound role and the other the inbound role; the checked transports
// must follow those assigned roles.
func TestSimultaneousOpenUsesAssignedRoles(t *testing.T) {
	for _, aIsClient := range []bool{true, false} {
		t.Run(fmt.Sprint("aIsClient=", aIsClient), func(t *testing.T) {
			connA, connB, err := simultaneousOpen(t)
			if err != nil {
				t.Logf("no simultaneous open here, so the roles run over net.Pipe: %v", err)
				connA, connB = net.Pipe()
			}
			t.Cleanup(func() {
				_ = connA.Close()
				_ = connB.Close()
			})
			guardA := newTestGuard(t, picr.DefaultPinPolicy())
			guardB := newTestGuard(t, picr.DefaultPinPolicy())
			transportA, idA := newCheckedNoiseOnly(t, guardA)
			transportB, idB := newCheckedNoiseOnly(t, guardB)

			type secureResult struct {
				conn sec.SecureConn
				err  error
			}
			var secureA, secureB func(context.Context, net.Conn, peer.ID) (sec.SecureConn, error)
			if aIsClient {
				secureA, secureB = transportA.SecureOutbound, transportB.SecureInbound
			} else {
				secureA, secureB = transportA.SecureInbound, transportB.SecureOutbound
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			results := make(chan secureResult, 2)
			go func() {
				conn, err := secureA(ctx, connA, idB)
				results <- secureResult{conn, err}
			}()
			go func() {
				conn, err := secureB(ctx, connB, idA)
				results <- secureResult{conn, err}
			}()
			for i := 0; i < 2; i++ {
				result := <-results
				if result.err != nil {
					t.Fatalf("assigned-role security upgrade failed: %v", result.err)
				}
				if result.conn == nil {
					t.Fatal("assigned-role security upgrade returned no connection")
				}
			}
			for guard, remote := range map[*Guard]peer.ID{guardA: idB, guardB: idA} {
				stats := guard.Stats()
				if stats.Accepted != 1 || stats.NegotiationVerified != 1 || stats.Refused != 0 {
					t.Fatalf("stats for %s %+v; want one accepted verified session", remote, stats)
				}
			}
		})
	}
}
