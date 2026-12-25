// Command addpicr protects a libp2p host with a PICR guard.
package main

import (
	"crypto/rand"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

func main() {
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		panic(err)
	}

	// The default policy refuses a peer that comes back weaker than its
	// pin. picr.ReportOnlyPolicy() only logs it, for a migration that
	// measures first.
	policy := picr.DefaultPinPolicy()
	guard, err := picrlibp2p.NewGuard(policy)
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
		// The last option. The guard then judges every connection, over TCP
		// with TLS or Noise, which are the defaults of go-libp2p, and over QUIC.
		picrlibp2p.Protect(guard),
	)
	if err != nil {
		panic(err)
	}
	defer h.Close()

	fmt.Println("peer", h.ID(), "listening on", h.Addrs())
}
