// Listens for the browser interop test: one WebTransport address with
// NewGater, one WebSocket address with Noise and the negotiation check.
// Prints both addresses as one JSON object on stdout, then waits.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	libp2pwebtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	ma "github.com/multiformats/go-multiaddr"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
)

func identity() crypto.PrivKey {
	key, _, err := crypto.GenerateEd25519Key(nil)
	if err != nil {
		panic(err)
	}
	return key
}

func webTransportHost() (host.Host, error) {
	guard, err := picrlibp2p.NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		return nil, err
	}
	gater, err := picrlibp2p.NewGater(guard, nil)
	if err != nil {
		return nil, err
	}
	h, err := libp2p.New(
		libp2p.Identity(identity()),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1/webtransport"),
		libp2p.Transport(libp2pwebtransport.New),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, addr := range h.Addrs() {
			if _, err := addr.ValueForProtocol(ma.P_CERTHASH); err == nil {
				return h, nil
			}
		}
		if time.Now().After(deadline) {
			_ = h.Close()
			return nil, fmt.Errorf("no WebTransport certhash address: %v", h.Addrs())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func webSocketHost() (host.Host, error) {
	guard, err := picrlibp2p.NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		return nil, err
	}
	return libp2p.New(
		libp2p.Identity(identity()),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0/ws"),
		libp2p.Transport(websocket.New),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.DisableRelay(),
		picrlibp2p.Security(guard, picrlibp2p.RequireNegotiationCheck()),
	)
}

func fullAddr(h host.Host) (string, error) {
	for _, addr := range h.Addrs() {
		if _, err := addr.ValueForProtocol(ma.P_CERTHASH); err == nil {
			return addr.Encapsulate(ma.StringCast("/p2p/" + h.ID().String())).String(), nil
		}
	}
	if len(h.Addrs()) == 0 {
		return "", fmt.Errorf("no listen addresses")
	}
	return h.Addrs()[0].Encapsulate(ma.StringCast("/p2p/" + h.ID().String())).String(), nil
}

func main() {
	wt, err := webTransportHost()
	if err != nil {
		fmt.Fprintln(os.Stderr, "webtransport host:", err)
		os.Exit(1)
	}
	defer func() { _ = wt.Close() }()
	ws, err := webSocketHost()
	if err != nil {
		fmt.Fprintln(os.Stderr, "websocket host:", err)
		os.Exit(1)
	}
	defer func() { _ = ws.Close() }()

	wtAddr, err := fullAddr(wt)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	wsAddr, err := fullAddr(ws)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(map[string]string{"webtransport": wtAddr, "websocket": wsAddr}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	_ = context.Background()
}
