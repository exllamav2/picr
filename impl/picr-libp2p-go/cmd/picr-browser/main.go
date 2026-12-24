// Command picr-browser is the Go side of tools/interop/browser. It starts a
// guarded host for WebTransport and one for WebSocket on loopback, prints both
// addresses as one JSON object and runs until it gets SIGTERM.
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
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/p2p/transport/websocket"
	"github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "picr-browser:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	guard, err := picrlibp2p.NewGuard(picr.DefaultPinPolicy())
	if err != nil {
		return err
	}
	gater, err := picrlibp2p.NewGater(guard, nil)
	if err != nil {
		return err
	}
	webTransportHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/udp/0/quic-v1/webtransport"),
		libp2p.Transport(libp2pwebtransport.New),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
	)
	if err != nil {
		return fmt.Errorf("WebTransport host: %w", err)
	}
	defer func() { _ = webTransportHost.Close() }()
	webSocketHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0/ws"),
		libp2p.Transport(websocket.New),
		picrlibp2p.Security(guard, picrlibp2p.RequireNegotiationCheck()),
		libp2p.ConnectionGater(gater),
		libp2p.DisableRelay(),
	)
	if err != nil {
		return fmt.Errorf("WebSocket host: %w", err)
	}
	defer func() { _ = webSocketHost.Close() }()

	webTransportAddress, err := address(webTransportHost, ma.P_CERTHASH)
	if err != nil {
		return err
	}
	webSocketAddress, err := address(webSocketHost, ma.P_WS)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{
		"webtransport": webTransportAddress,
		"websocket":    webSocketAddress,
	}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// address waits until h has an address with the multiaddr protocol code. A
// browser needs the certificate hash in the address of a WebTransport host.
func address(h host.Host, code int) (string, error) {
	for range 500 {
		for _, addr := range h.Addrs() {
			for _, component := range addr {
				if component.Code() == code {
					return fmt.Sprintf("%s/p2p/%s", addr, h.ID()), nil
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return "", fmt.Errorf("no address with protocol %d: %v", code, h.Addrs())
}
