package picrlibp2p

import (
	"crypto/tls"
	"net"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

type fakeSecureConn struct {
	net.Conn
	localPeer  peer.ID
	remotePeer peer.ID
}

func (c *fakeSecureConn) LocalPeer() peer.ID {
	return c.localPeer
}

func (c *fakeSecureConn) RemotePeer() peer.ID {
	return c.remotePeer
}

func (c *fakeSecureConn) RemotePublicKey() ic.PubKey {
	return nil
}

func (c *fakeSecureConn) ConnState() network.ConnectionState {
	return network.ConnectionState{}
}

type fakeTLSConn struct {
	fakeSecureConn
	curve tls.CurveID
}

func (c *fakeTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{CurveID: c.curve}
}

func newFakeSecureConn(remote peer.ID) *fakeSecureConn {
	return &fakeSecureConn{remotePeer: remote}
}

func newFakeTLSConn(remote peer.ID, curve tls.CurveID) *fakeTLSConn {
	return &fakeTLSConn{
		fakeSecureConn: fakeSecureConn{remotePeer: remote},
		curve:          curve,
	}
}

func TestDefaultSuiteMapper(t *testing.T) {
	remote := randomPeerID(t)
	plain := newFakeSecureConn(remote)

	if suite, ok := DefaultSuiteMapper("/noise", plain); !ok || suite != picr.GroupX25519 {
		t.Fatalf("/noise mapped to 0x%04x, %t; want 0x%04x, true", suite, ok, picr.GroupX25519)
	}
	if suite, ok := DefaultSuiteMapper("/noise-mlkem768-hfs/0.1.0", plain); !ok || suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("hybrid Noise 0.1.0 mapped to 0x%04x, %t; want 0x%04x, true", suite, ok, picr.GroupX25519MLKEM768)
	}
	for _, protocolID := range []string{
		"/noise-mlkem768-hfs/0.2.0",
		"/noise-mlkem768-hfs/0.3.0",
	} {
		if suite, ok := DefaultSuiteMapper(protocol.ID(protocolID), plain); ok {
			t.Fatalf("%s mapped to 0x%04x; want unknown", protocolID, suite)
		}
	}

	tlsConn := newFakeTLSConn(remote, tls.X25519MLKEM768)
	suite, ok := DefaultSuiteMapper(libp2ptls.ID, tlsConn)
	if !ok {
		t.Fatal("TLS connection did not report a suite")
	}
	if suite != picr.GroupX25519MLKEM768 {
		t.Fatalf("TLS X25519MLKEM768 mapped to 0x%04x; want standard suite", suite)
	}
	if suite != 0x11ec {
		t.Fatalf("TLS X25519MLKEM768 mapped to 0x%04x; want 0x11ec", suite)
	}

	if _, ok := DefaultSuiteMapper(libp2ptls.ID, plain); ok {
		t.Fatal("TLS protocol without TLS state reported a suite")
	}
	zeroCurve := newFakeTLSConn(remote, 0)
	if _, ok := DefaultSuiteMapper(libp2ptls.ID, zeroCurve); ok {
		t.Fatal("TLS connection with no key exchange mechanism reported a suite")
	}
	if _, ok := DefaultSuiteMapper("/future-security/1.0", plain); ok {
		t.Fatal("unknown protocol reported a suite")
	}
}

func TestTLSGroupSuiteReadsPromotedConnectionState(t *testing.T) {
	remote := randomPeerID(t)
	conn := newFakeTLSConn(remote, tls.SecP384r1MLKEM1024)
	suite, ok := TLSGroupSuite(conn)
	if !ok {
		t.Fatal("TLS group was not read")
	}
	if suite != picr.GroupSECP384R1MLKEM1024 {
		t.Fatalf("TLS group mapped to 0x%04x; want standard suite", suite)
	}
	if suite != 0x11ed {
		t.Fatalf("TLS group mapped to 0x%04x; want 0x11ed", suite)
	}
	if _, ok := TLSGroupSuite(newFakeSecureConn(remote)); ok {
		t.Fatal("non TLS connection reported a TLS group")
	}
}
