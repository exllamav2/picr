package picrlibp2p

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

// testMLKEMNoiseID is the hybrid Noise id. Its handshake suite is 0x11ec.
const testMLKEMNoiseID protocol.ID = "/noise-mlkem768-hfs/0.1.0"

// handshakeTransports runs one handshake between two transports over a pipe.
// It returns both outcomes, so tests can assert aborts on either side.
func handshakeTransports(t *testing.T, initiator, responder sec.SecureTransport, responderID peer.ID) (secureResult, secureResult) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()

	inbound := make(chan secureResult, 1)
	go func() {
		conn, err := responder.SecureInbound(ctx, right, "")
		if err != nil {
			_ = right.Close()
		}
		inbound <- secureResult{conn, err}
	}()
	outConn, outErr := initiator.SecureOutbound(ctx, left, responderID)
	if outErr != nil {
		_ = left.Close()
	}
	return secureResult{outConn, outErr}, <-inbound
}

// TestBindNoiseConstructionValidatesGuard checks that a nil guard is an error
// at construction. It must not panic later in the constructor.
func TestBindNoiseConstructionValidatesGuard(t *testing.T) {
	key := generateIdentity(t)
	offer := newOffer(t, 0, picr.GroupX25519)
	if _, err := newBindNoise(noise.ID, key, nil, offer, nil, bindOptions{}); err == nil {
		t.Fatal("newBindNoise with nil guard: no error")
	}
	if _, err := bindNoiseConstructor(nil, offer, bindOptions{})(noise.ID, key, nil); err == nil {
		t.Fatal("bind constructor with nil guard: no error")
	}
}

// TestBindNoiseConstructionNeverCallsConnMapper checks that construction does
// not call a mapper that dereferences the connection. Such a mapper would
// panic on a nil connection. The handshake still works, because the guard
// calls the mapper with the real session.
func TestBindNoiseConstructionNeverCallsConnMapper(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(func(_ protocol.ID, conn sec.SecureConn) SuiteReport {
		if conn.RemotePeer() == "" {
			return SuiteMissing()
		}
		return SuiteRan(picr.GroupX25519)
	}))
	offer := newOffer(t, 0, picr.GroupX25519)
	key := generateIdentity(t)
	if _, err := bindNoiseConstructor(guard, offer, bindOptions{})(noise.ID, key, nil); err != nil {
		t.Fatalf("construct with conn-dependent mapper: %v", err)
	}
	requireHandshake(t, newBindPeer(t, guard, offer), newBindPeer(t, guard, offer))
}

// TestBindUnknownSuiteIsNotBindingVerified checks the explicit unknown-suite
// state. A protocol id with no handshake suite skips verify. The handshake
// completes, and the session is recorded as present but not verified.
func TestBindUnknownSuiteIsNotBindingVerified(t *testing.T) {
	privateID := protocol.ID("/picr-private/0.1.0")
	offer := newOffer(t, 0, picr.GroupX25519)
	initiatorKey := generateIdentity(t)
	responderKey := generateIdentity(t)
	responderID := peerIDFromKey(t, responderKey)
	guard := newTestGuard(t, picr.DefaultPinPolicy())

	initiator, err := newBindNoise(privateID, initiatorKey, nil, offer, guard, bindOptions{})
	if err != nil {
		t.Fatalf("bind initiator: %v", err)
	}
	responder, err := newBindNoise(privateID, responderKey, nil, offer, guard, bindOptions{})
	if err != nil {
		t.Fatalf("bind responder: %v", err)
	}
	out, in := handshakeTransports(t, initiator, responder, responderID)
	if out.err != nil || in.err != nil {
		t.Fatalf("unknown suite: outbound %v, inbound %v; want both to complete", out.err, in.err)
	}
	for name, result := range map[string]secureResult{"initiator": out, "responder": in} {
		session, ok := result.conn.(*bindSession)
		if !ok {
			t.Fatalf("%s connection is %T; want *bindSession", name, result.conn)
		}
		if session.binding != bindingPresent {
			t.Fatalf("%s binding %v; want bindingPresent", name, session.binding)
		}
		if session.proof != (picr.VerifiedBinding{}) {
			t.Fatalf("%s session verified with an unknown suite; want unverified", name)
		}
		// Then the guard asks the mapper of the host.
		if suite, known := session.validatedSuite(); known {
			t.Fatalf("%s session reports the suite %#x; want none", name, suite)
		}
	}
}

// Without the error, the host would send no offer and not know it.
func TestBindNoiseRefusesAnOfferThatCannotBeSent(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	offer := picr.NewOffer(picr.MaxPQLevel+1, []picr.SuiteID{picr.GroupX25519})
	if _, err := newBindNoise(noise.ID, generateIdentity(t), nil, offer, guard, bindOptions{}); err == nil {
		t.Fatal("got a transport for an offer with the minimum level 6")
	}
}

func TestBindNoiseFreezesOfferAtConstruction(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	initiatorKey := generateIdentity(t)
	responderKey := generateIdentity(t)
	responderID := peerIDFromKey(t, responderKey)
	initiatorOffer := newOffer(t, 0, picr.GroupX25519)
	responderOffer := newOffer(t, 0, picr.GroupX25519)

	initiator, err := newBindNoise(noise.ID, initiatorKey, nil, initiatorOffer, guard, bindOptions{})
	if err != nil {
		t.Fatalf("bind initiator: %v", err)
	}
	responder, err := newBindNoise(noise.ID, responderKey, nil, responderOffer, guard, bindOptions{})
	if err != nil {
		t.Fatalf("bind responder: %v", err)
	}
	initiatorOffer.Suites[0] = picr.GroupX25519MLKEM768

	out, in := handshakeTransports(t, initiator, responder, responderID)
	if out.err != nil || in.err != nil {
		t.Fatalf("handshake after caller mutation: outbound %v, inbound %v; want both to use the encoded offer", out.err, in.err)
	}
}

func TestBindObservesValidatedSuiteOnce(t *testing.T) {
	var calls atomic.Uint64
	mapper := func(_ protocol.ID, conn sec.SecureConn) SuiteReport {
		calls.Add(1)
		if _, wrapped := conn.(*bindSession); wrapped {
			return SuiteMissing()
		}
		return SuiteRan(picr.GroupX25519)
	}
	initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(mapper))
	responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
	offer := newOffer(t, 0, picr.GroupX25519)
	initiator := newBindPeer(t, initiatorGuard, offer)
	responder := newBindPeer(t, responderGuard, offer)

	requireHandshake(t, initiator, responder)
	if got := calls.Load(); got != 1 {
		t.Fatalf("mapper called %d times; want 1", got)
	}
	pin, ok := initiatorGuard.Pin(responder.id(t))
	if !ok {
		t.Fatal("validated bound classical session did not create a pin")
	}
	if pin.Level != 0 || !pin.Binding {
		t.Fatalf("pin is level %d binding %t; want level 0 binding true", pin.Level, pin.Binding)
	}

	// The same goes for a peer that sends no offer.
	responder.opts = bindOptions{omitOffer: true}
	requireHandshake(t, initiator, responder)
	if got := calls.Load(); got != 2 {
		t.Fatalf("mapper called %d times in two handshakes; want 2", got)
	}
	if got := initiatorGuard.Stats().SuiteUnknown; got != 0 {
		t.Fatalf("%d sessions had no suite; want 0", got)
	}
}

// TestBindRefusesSuiteDivergence checks that verify and observe agree. Verify
// uses the handshake suite for noise.ID (X25519). A guard mapper that reports
// the hybrid suite for the same session disagrees, so both sides refuse.
func TestBindRefusesSuiteDivergence(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithSuiteMapper(func(protocol.ID, sec.SecureConn) SuiteReport {
		return SuiteRan(picr.GroupX25519MLKEM768)
	}))
	offer := newOffer(t, 0, picr.GroupX25519)
	out, in, _ := handshake(t, newBindPeer(t, guard, offer), newBindPeer(t, guard, offer), 0, 0)
	if !errors.Is(out.err, ErrBindingSuite) {
		t.Fatalf("initiator error %v; want ErrBindingSuite", out.err)
	}
	if !errors.Is(in.err, ErrBindingSuite) {
		t.Fatalf("responder error %v; want ErrBindingSuite", in.err)
	}
}

// TestBindResponderVerifyAsFailure checks the responder's VerifyAs failure
// (bind.go). The bytes are honest. The responder's protocol id is the hybrid
// id, so it verifies against 0x11ec, and the initiator verifies against
// X25519 that Noise really ran. The initiator passes. The responder fails in
// VerifyAs with a MismatchError, not in AEAD.
func TestBindResponderVerifyAsFailure(t *testing.T) {
	initiatorKey := generateIdentity(t)
	responderKey := generateIdentity(t)
	responderID := peerIDFromKey(t, responderKey)
	initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy())
	responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
	initiatorOffer := newOffer(t, 0, picr.GroupX25519)
	responderOffer := newOffer(t, 0, picr.GroupX25519MLKEM768, picr.GroupX25519)

	initiator, err := newBindNoise(noise.ID, initiatorKey, nil, initiatorOffer, initiatorGuard, bindOptions{})
	if err != nil {
		t.Fatalf("bind initiator: %v", err)
	}
	responder, err := newBindNoise(testMLKEMNoiseID, responderKey, nil, responderOffer, responderGuard, bindOptions{})
	if err != nil {
		t.Fatalf("bind responder: %v", err)
	}
	out, in := handshakeTransports(t, initiator, responder, responderID)
	if out.err != nil {
		t.Fatalf("initiator error %v; it verified against X25519 and should pass", out.err)
	}
	if !errors.Is(in.err, ErrBindingVerify) {
		t.Fatalf("responder error %v; want ErrBindingVerify", in.err)
	}
	var mismatch *picr.MismatchError
	if !errors.As(in.err, &mismatch) {
		t.Fatalf("responder error %v does not carry a VerifyAs MismatchError", in.err)
	}
	if mismatch.Expected != picr.GroupX25519 || mismatch.Actual != picr.GroupX25519MLKEM768 {
		t.Fatalf("mismatch expected %#x actual %#x; want 0x001d and 0x11ec", mismatch.Expected, mismatch.Actual)
	}
}
