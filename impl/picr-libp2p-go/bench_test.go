package picrlibp2p

import (
	"context"
	"crypto/rand"
	"fmt"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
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

// BenchmarkPinFile times a guard with a pin file, and measures the memory of its
// pins. The file is in TMPDIR, and a save waits for that disk. Run with:
//
//	go test -run '^$' -bench PinFile
func BenchmarkPinFile(b *testing.B) {
	suite := picr.GroupX25519MLKEM768
	pin := picr.Pin{Level: 3, LastRefreshed: picr.Time(time.Now().Unix()), LastSuite: &suite}
	// The peer ID of an Ed25519 key.
	id := func(i int) peer.ID { return peer.ID(fmt.Sprintf("\x00\x24\x08\x01\x12\x20%032d", i)) }
	for _, pins := range []int{1_000, 100_000} {
		path := filepath.Join(b.TempDir(), "guard.pins")
		if err := CreatePinFile(path); err != nil {
			b.Fatal(err)
		}
		open := func(b *testing.B) *Guard {
			guard, err := OpenGuard(path, picr.DefaultPinPolicy())
			if err != nil {
				b.Fatal(err)
			}
			return guard
		}
		guard := open(b)
		for i := range pins {
			if !guard.RestorePin(id(i), pin) {
				b.Fatal("the pin was refused")
			}
		}
		b.Run(fmt.Sprintf("save/%d", pins), func(b *testing.B) {
			for b.Loop() {
				guard.RestorePin(id(0), pin) // Something to save.
				if err := guard.Flush(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(fmt.Sprintf("open/%d", pins), func(b *testing.B) {
			for b.Loop() {
				open(b)
			}
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			again := open(b)
			runtime.GC()
			runtime.ReadMemStats(&after)
			b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/float64(pins), "B/pin")
			runtime.KeepAlive(again)
		})
	}
}
