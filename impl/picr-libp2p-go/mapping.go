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
// false only when the connection does not expose TLS state, so the runtime
// cannot report a group. A reported CurveID of 0 means no key exchange
// group ran (for example PSK-only resumption). It is returned as suite 0,
// which the registry does not know, so it is level 0 and not unobservable.
func TLSGroupSuite(conn sec.SecureConn) (picr.SuiteID, bool) {
	stateConn, ok := conn.(tlsConnectionState)
	if !ok {
		return 0, false
	}
	return tlsStateSuite(stateConn.ConnectionState())
}

// tlsStateSuite maps a reported TLS state to its suite. Every reported state
// is known, so the boolean is always true. CurveID 0 is suite 0, the same
// level-0 result on TCP and QUIC.
func tlsStateSuite(state tls.ConnectionState) (picr.SuiteID, bool) {
	return picr.SuiteID(state.CurveID), true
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
// as a suite id. The boolean is false only when the connection does not
// expose a quic-go connection. A reported CurveID of 0 is suite 0, as in
// TLSGroupSuite, not unobservable.
func QUICGroupSuite(conn network.Conn) (picr.SuiteID, bool) {
	qconn, ok := quicConn(conn)
	if !ok {
		return 0, false
	}
	return tlsStateSuite(qconn.ConnectionState().TLS)
}

// DefaultQUICSuiteMapper is the default QUIC-family mapping. QUIC uses TLS
// 1.3 for its authenticated handshake, so the negotiated group is already the
// PICR suite codepoint.
func DefaultQUICSuiteMapper(conn network.Conn) (picr.SuiteID, bool) {
	return QUICGroupSuite(conn)
}

type securityProtocolMappingKind uint8

const (
	securityProtocolFixed securityProtocolMappingKind = iota
	securityProtocolTLSNegotiatedGroup
)

type securityProtocolMapping struct {
	kind  securityProtocolMappingKind
	suite picr.SuiteID
}

var defaultSecurityProtocolMappings = map[protocol.ID]securityProtocolMapping{
	noise.ID:                    {kind: securityProtocolFixed, suite: picr.GroupX25519},
	"/noise-mlkem768-hfs/0.1.0": {kind: securityProtocolFixed, suite: picr.GroupX25519MLKEM768},
	libp2ptls.ID:                {kind: securityProtocolTLSNegotiatedGroup},
}

// groupUnobservable reports whether a failed default mapping for protocolID
// means the transport cannot tell which group ran, so the session is
// Unobservable. It is false for protocols this mapping does not know, which
// remain unknown suites.
func groupUnobservable(protocolID protocol.ID) bool {
	mapping, ok := defaultSecurityProtocolMappings[protocolID]
	return ok && mapping.kind == securityProtocolTLSNegotiatedGroup
}

// handshakeSuite is the suite that a fixed-mapping protocol id runs, read from
// the table DefaultSuiteMapper uses. It needs no connection and runs no user
// code, so the BP-T handler can verify before message 3 (R3). It is unknown for
// a TLS-negotiated or unlisted id, and verification is then skipped. In wrap,
// the guard's mapper must report the same suite for the session, or the
// handshake is refused.
func handshakeSuite(protocolID protocol.ID) (picr.SuiteID, bool) {
	mapping, ok := defaultSecurityProtocolMappings[protocolID]
	if !ok || mapping.kind != securityProtocolFixed {
		return 0, false
	}
	return mapping.suite, true
}

// DefaultSuiteMapper is the default go-libp2p security protocol mapping.
// Plain /noise is classical X25519. Only /noise-mlkem768-hfs/0.1.0, the
// hybrid Noise id named by the spec draft, denotes X25519 plus ML-KEM-768;
// the unsettled 0.2.0 and 0.3.0 draft ids are unknown. /tls/1.0.0 is
// resolved from the negotiated TLS group on each connection. Anything else
// is unknown and produces SuiteUnknown in the pin store.
func DefaultSuiteMapper(protocolID protocol.ID, conn sec.SecureConn) (picr.SuiteID, bool) {
	mapping, ok := defaultSecurityProtocolMappings[protocolID]
	if !ok {
		return 0, false
	}
	switch mapping.kind {
	case securityProtocolFixed:
		return mapping.suite, true
	case securityProtocolTLSNegotiatedGroup:
		return TLSGroupSuite(conn)
	default:
		return 0, false
	}
}
