// Command addpicr wraps a libp2p host with the PICR learned-floor guard.
package main

import (
	"crypto/rand"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func main() {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		panic(err)
	}

	// The default refuses a live pinned peer that weakens. Set
	// policy.OnWeakened to picr.ActionLog explicitly for a
	// measurement-only migration.
	policy := picr.DefaultPinPolicy()
	guard, err := picrlibp2p.NewGuard(policy)
	if err != nil {
		panic(err)
	}
	// Pass the application's own gater as the second argument.
	gater, err := picrlibp2p.NewGater(guard, nil)
	if err != nil {
		panic(err)
	}

	h, err := libp2p.New(
		libp2p.Identity(key),
		libp2p.ListenAddrStrings(
			"/ip4/127.0.0.1/tcp/0",
			"/ip4/127.0.0.1/udp/0/quic-v1",
		),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.Security(libp2ptls.ID, picrlibp2p.TLSConstructor(guard)),
		libp2p.Security(noise.ID, picrlibp2p.NoiseConstructor(guard)),
		libp2p.ConnectionGater(gater),
	)
	if err != nil {
		panic(err)
	}
	defer h.Close()

	fmt.Println("peer", h.ID(), "listening on", h.Addrs())
}
