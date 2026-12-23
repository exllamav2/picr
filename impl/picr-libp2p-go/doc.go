// Package picrlibp2p puts the PICR learned floor inside go-libp2p
// security transports and QUIC-family connection gating.
//
// For transports that pass through go-libp2p's security upgrader, a
// wrapped Noise or TLS transport authenticates the peer first, then the
// guard records the negotiated suite in a shared pin store before muxer
// setup or application data. A Refuse verdict closes the secured connection
// as an upgrade failure.
//
// QUIC and WebTransport do not pass through that security upgrader. The
// package's ConnectionGater observes their negotiated QUIC TLS group at
// InterceptUpgraded and returns false on a Refuse verdict, after which
// go-libp2p closes the connection before registering it in the swarm.
// TCP connections already observed by the security wrapper are not observed
// again because they do not expose a quic-go connection through Conn.As.
//
// Current go-libp2p Noise, TLS, QUIC, and WebTransport transports do not
// carry PICR offers, so every observation has BindingVerified set to false.
// The per-handshake PICR check is not emulated here.
//
// Security installs both transports with the experimental negotiation check of
// spec/bp-c-libp2p.md. Two peers that run it compare their security protocols
// inside the secured channel, which also covers their first connection.
package picrlibp2p
