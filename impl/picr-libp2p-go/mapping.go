package picrlibp2p

import (
	"crypto/tls"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/quic-go/quic-go"
)

// tlsConnectionState is the method promoted onto go-libp2p's TLS secure
// connection. In go-libp2p v0.52.0, p2p/security/tls/conn.go defines
// type conn struct { *tls.Conn; ... }, so the returned sec.SecureConn has
// ConnectionState() tls.ConnectionState from the embedded standard library
// connection.
type tlsConnectionState interface {
	ConnectionState() tls.ConnectionState
}

// TLSGroupSuite reads the negotiated TLS key exchange group as an IANA
// u16 codepoint, which PICR uses directly as a suite id. The boolean is
// false when the connection is not a TLS connection exposing that state,
// or when TLS reports no key exchange mechanism.
func TLSGroupSuite(conn sec.SecureConn) (picr.SuiteID, bool) {
	stateConn, ok := conn.(tlsConnectionState)
	if !ok {
		return 0, false
	}
	curve := stateConn.ConnectionState().CurveID
	if curve == 0 {
		return 0, false
	}
	return picr.SuiteID(curve), true
}

// quicConn reaches the underlying quic-go connection on QUIC and
// WebTransport connections. swarm.Conn delegates As to the transport
// connection, the QUIC transport exposes **quic.Conn, and the WebTransport
// transport does the same. TCP connections upgraded through Noise or TLS do
// not expose this type through their muxer, so this is also the transport
// capability test used to avoid double observation.
func quicConn(conn network.Conn) (*quic.Conn, bool) {
	if conn == nil {
		return nil, false
	}
	var qconn *quic.Conn
	if !conn.As(&qconn) || qconn == nil {
		return nil, false
	}
	return qconn, true
}

// QUICGroupSuite reads the negotiated TLS key exchange group from a QUIC or
// WebTransport connection as an IANA u16 codepoint, which PICR uses directly
// as a suite id. The boolean is false when the connection does not expose a
// quic-go connection or when TLS reports no key exchange mechanism.
func QUICGroupSuite(conn network.Conn) (picr.SuiteID, bool) {
	qconn, ok := quicConn(conn)
	if !ok {
		return 0, false
	}
	curve := qconn.ConnectionState().TLS.CurveID
	if curve == 0 {
		return 0, false
	}
	return picr.SuiteID(curve), true
}

// DefaultQUICSuiteMapper is the default QUIC-family mapping. QUIC uses TLS
// 1.3 for its authenticated handshake, so the negotiated group is already the
// PICR suite codepoint.
func DefaultQUICSuiteMapper(conn network.Conn) (picr.SuiteID, bool) {
	return QUICGroupSuite(conn)
}

// DefaultSuiteMapper is the default go-libp2p security protocol mapping.
// Plain /noise is classical X25519. The three hybrid Noise ids denote
// X25519 plus ML-KEM-768, although no go-libp2p release implements those
// protocols yet. /tls/1.0.0 is resolved from the negotiated TLS group on
// each connection. Anything else is unknown and produces SuiteUnknown in
// the pin store.
func DefaultSuiteMapper(protocolID protocol.ID, conn sec.SecureConn) (picr.SuiteID, bool) {
	switch protocolID {
	case noise.ID:
		return picr.GroupX25519, true
	case "/noise-mlkem768-hfs/0.1.0", "/noise-mlkem768-hfs/0.2.0", "/noise-mlkem768-hfs/0.3.0":
		return picr.GroupX25519MLKEM768, true
	case libp2ptls.ID:
		return TLSGroupSuite(conn)
	default:
		return 0, false
	}
}
