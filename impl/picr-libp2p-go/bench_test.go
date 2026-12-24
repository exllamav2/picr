package picrlibp2p

import (
	"context"
	"crypto/rand"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

// BenchmarkConnect times a whole connection over loopback, from the dial until
// the dialer can open streams. "stock" is go-libp2p alone, "guard" adds the pin
// store on both sides, and "check" also adds the negotiation check. Run with:
//
//	go test -run '^$' -bench Connect -benchtime 500x -count 5
func BenchmarkConnect(b *testing.B) {
	overTCP := func(security func(*Guard) libp2p.Option) func(*testing.B, *Guard) []libp2p.Option {
		return func(_ *testing.B, guard *Guard) []libp2p.Option {
			return []libp2p.Option{
				libp2p.Transport(tcp.NewTCPTransport),
				libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
				security(guard),
			}
		}
	}
	overQUIC := func(guarded bool) func(*testing.B, *Guard) []libp2p.Option {
		return func(b *testing.B, guard *Guard) []libp2p.Option {
			options := []libp2p.Option{
				libp2p.Transport(libp2pquic.NewTransport),
				libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1"),
			}
			if guarded {
				gater, err := NewGater(guard, nil)
				if err != nil {
					b.Fatal(err)
				}
				options = append(options, libp2p.ConnectionGater(gater))
			}
			return options
		}
	}
	for _, setup := range []struct {
		name    string
		options func(*testing.B, *Guard) []libp2p.Option
	}{
		{"tls/stock", overTCP(func(*Guard) libp2p.Option { return libp2p.Security(libp2ptls.ID, libp2ptls.New) })},
		{"tls/guard", overTCP(func(g *Guard) libp2p.Option { return libp2p.Security(libp2ptls.ID, TLSConstructor(g)) })},
		{"tls/check", overTCP(func(g *Guard) libp2p.Option { return Security(g) })},
		{"noise/stock", overTCP(func(*Guard) libp2p.Option { return libp2p.Security(noise.ID, noise.New) })},
		{"noise/guard", overTCP(func(g *Guard) libp2p.Option { return libp2p.Security(noise.ID, NoiseConstructor(g)) })},
		{"quic/stock", overQUIC(false)},
		{"quic/guard", overQUIC(true)},
	} {
		b.Run(setup.name, func(b *testing.B) {
			dialer := newBenchHost(b, setup.options)
			listener := newBenchHost(b, setup.options)
			dialer.Peerstore().AddAddrs(listener.ID(), listener.Addrs(), peerstore.PermanentAddrTTL)
			for b.Loop() {
				conn, err := dialer.Network().DialPeer(context.Background(), listener.ID())
				if err != nil {
					b.Fatal(err)
				}
				b.StopTimer()
				if err := conn.Close(); err != nil {
					b.Fatal(err)
				}
				b.StartTimer()
			}
		})
	}
}

func newBenchHost(b *testing.B, options func(*testing.B, *Guard) []libp2p.Option) host.Host {
	b.Helper()
	guard, err := NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		b.Fatal(err)
	}
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	h, err := libp2p.New(append(options(b, guard),
		libp2p.Identity(key),
		libp2p.DisableRelay(),
		libp2p.DisableMetrics(),
		libp2p.ResourceManager(&network.NullResourceManager{}),
	)...)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = h.Close() })
	return h
}
