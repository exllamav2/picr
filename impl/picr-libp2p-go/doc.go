// Package picrlibp2p puts the PICR learned floor inside go-libp2p
// security transports.
//
// The package implements the cross-session half of PICR for transports
// that pass through go-libp2p's security upgrader. A wrapped Noise or TLS
// transport authenticates the peer first, then the guard records the
// negotiated suite in a shared pin store before muxer setup or application
// data. A Refuse verdict closes the secured connection as an upgrade failure.
//
// Current go-libp2p Noise and TLS transports do not carry PICR offers,
// so every observation has BindingVerified set to false. The per-handshake
// PICR check is not emulated here.
package picrlibp2p
