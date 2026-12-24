package picrlibp2p

import (
	"context"
	"fmt"
	"net"
	"runtime"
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

func simultaneousOpenConn(t *testing.T) (net.Conn, net.Conn, error) {
	t.Helper()
	type dialResult struct {
		conn net.Conn
		err  error
	}
	for attempt := 0; attempt < 30; attempt++ {
		listenerA, err := reuseport.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reuseport listener A: %v", err)
		}
		listenerB, err := reuseport.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			_ = listenerA.Close()
			t.Fatalf("reuseport listener B: %v", err)
		}
		addrA, addrB := listenerA.Addr().String(), listenerB.Addr().String()
		start := make(chan struct{})
		results := make(chan dialResult, 2)
		go func() {
			<-start
			conn, err := reuseport.DialTimeout("tcp4", addrA, addrB, 300*time.Millisecond)
			results <- dialResult{conn, err}
		}()
		go func() {
			<-start
			conn, err := reuseport.DialTimeout("tcp4", addrB, addrA, 300*time.Millisecond)
			results <- dialResult{conn, err}
		}()
		close(start)
		first, second := <-results, <-results
		_ = listenerA.Close()
		_ = listenerB.Close()
		if first.err == nil && second.err == nil {
			return first.conn, second.conn, nil
		}
		if first.conn != nil {
			_ = first.conn.Close()
		}
		if second.conn != nil {
			_ = second.conn.Close()
		}
	}
	return nil, nil, fmt.Errorf("no simultaneous-open attempt paired both active dials")
}

// TestSimultaneousOpenUsesAssignedRoles uses a real simultaneous-open TCP
// connection. Both sockets are active dials, so the security role cannot be
// inferred from socket ownership. In hole punching go-libp2p assigns one side
// the outbound role and the other the inbound role; the checked transports
// must follow those assigned roles.
func TestSimultaneousOpenUsesAssignedRoles(t *testing.T) {
	for _, aIsClient := range []bool{true, false} {
		t.Run(fmt.Sprint("aIsClient=", aIsClient), func(t *testing.T) {
			connA, connB, err := simultaneousOpenConn(t)
			if err != nil {
				if runtime.GOOS == "linux" {
					t.Fatalf("simultaneous open on Linux: %v", err)
				}
				t.Logf("simultaneous open unavailable here (%v); testing assigned roles on net.Pipe", err)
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
