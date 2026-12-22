package picrlibp2p

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

// enforcingPolicy refuses a pinned peer whose binding is lost (spec §7.3
// BindingLost, default Log). It is the enforcing configuration for the strip
// tests. The default policy is unchanged.
func enforcingPolicy() picr.PinPolicy {
	policy := picr.DefaultPinPolicy()
	policy.OnBindingLost = picr.ActionRefuse
	return policy
}

// bindPeer is one side of a handshake: its identity, guard, offer, and hooks.
type bindPeer struct {
	key   crypto.PrivKey
	guard *Guard
	offer picr.Offer
	opts  bindOptions
}

func newBindPeer(t *testing.T, guard *Guard, offer picr.Offer) bindPeer {
	t.Helper()
	return bindPeer{key: generateIdentity(t), guard: guard, offer: offer}
}

func (p bindPeer) id(t *testing.T) peer.ID {
	t.Helper()
	return peerIDFromKey(t, p.key)
}

func (p bindPeer) transport(t *testing.T) sec.SecureTransport {
	t.Helper()
	transport, err := bindNoiseConstructor(p.guard, p.offer, p.opts)(noise.ID, p.key, nil)
	if err != nil {
		t.Fatalf("bind transport: %v", err)
	}
	return transport
}

// secureResult is the outcome of one side of a handshake. The aborts are
// expected results, so they are returned rather than failing the test.
type secureResult struct {
	conn sec.SecureConn
	err  error
}

// faultConn wraps one end of a pipe. It counts writes, and it flips the last
// byte of write number corruptWrite (1-based, 0 for none). Noise writes each
// handshake message in one call, so write 1 is message 1, and writes 2 and 3
// are messages 2 and 3 from the initiator and responder. The last plaintext
// byte of a payload is in the offer (bind_verify_test). The AEAD tag follows
// it, so the flip is a modified offer byte.
type faultConn struct {
	net.Conn
	corruptWrite int

	mu     sync.Mutex
	writes int
}

func (c *faultConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	index := c.writes
	c.mu.Unlock()
	if index == c.corruptWrite && len(p) > 0 {
		q := append([]byte(nil), p...)
		q[len(q)-1] ^= 0x01
		return c.Conn.Write(q)
	}
	return c.Conn.Write(p)
}

func (c *faultConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writes
}

// handshake runs one Noise handshake over a pipe with the given faults. It
// returns both outcomes and the number of writes the initiator made.
func handshake(t *testing.T, initiator, responder bindPeer, initiatorCorrupt, responderCorrupt int) (secureResult, secureResult, int) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	initiatorConn := &faultConn{Conn: left, corruptWrite: initiatorCorrupt}
	responderConn := &faultConn{Conn: right, corruptWrite: responderCorrupt}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()

	initiatorTransport := initiator.transport(t)
	responderTransport := responder.transport(t)
	responderID := responder.id(t)
	inbound := make(chan secureResult, 1)
	go func() {
		conn, err := responderTransport.SecureInbound(ctx, responderConn, "")
		if err != nil {
			_ = responderConn.Close()
		}
		inbound <- secureResult{conn, err}
	}()
	outConn, outErr := initiatorTransport.SecureOutbound(ctx, initiatorConn, responderID)
	if outErr != nil {
		_ = initiatorConn.Close()
	}
	in := <-inbound
	return secureResult{outConn, outErr}, in, initiatorConn.writeCount()
}

// requireHandshake runs an honest handshake and fails the test unless both
// sides complete.
func requireHandshake(t *testing.T, initiator, responder bindPeer) {
	t.Helper()
	out, in, _ := handshake(t, initiator, responder, 0, 0)
	if out.err != nil || in.err != nil {
		t.Fatalf("honest handshake: outbound %v, inbound %v", out.err, in.err)
	}
}

// hasBindingLost reports whether a refusal or audit list has a BindingLost
// finding.
func hasBindingLost(events []picr.AuditEvent[peer.ID]) bool {
	for _, event := range events {
		finding, ok := event.Kind.(picr.FindingEvent)
		if !ok {
			continue
		}
		if _, ok := finding.Finding.(picr.BindingLost); ok {
			return true
		}
	}
	return false
}

func requireBindingAbsentEvent(t *testing.T, guard *Guard, peerID peer.ID) TransportAuditEvent {
	t.Helper()
	events := guard.DrainTransportEvents()
	if len(events) != 1 {
		t.Fatalf("drained %d transport audit events; want one BindingAbsent event", len(events))
	}
	event := events[0]
	if event.Kind != TransportAuditBindingAbsent || event.Peer != peerID {
		t.Fatalf("transport audit event %+v; want BindingAbsent for %s", event, peerID)
	}
	return event
}

// TestBoundOfferVerify covers spec/bp-t-noise.md §3 and §4 and draft-v0.2 §5:
// the honest exchange on two hosts, the stripped field of spec §6, and a
// tampered offer.
func TestBoundOfferVerify(t *testing.T) {
	// Noise runs X25519 (0x001d). Each offer must verify against it, so
	// min_pq_level stays 0 and the first suite both sides share is X25519.
	t.Run("honest exchange on two hosts is verified and accepted", func(t *testing.T) {
		listenerOffer := newOffer(t, 0, picr.GroupX25519)
		dialerOffer := newOffer(t, 0, picr.GroupX25519MLKEM768, picr.GroupX25519)
		listenerKey := generateIdentity(t)
		dialerKey := generateIdentity(t)
		listenerGuard := newTestGuard(t, picr.DefaultPinPolicy())
		dialerGuard := newTestGuard(t, picr.DefaultPinPolicy())
		listenerRecorder := &sessionRecorder{}
		dialerRecorder := &sessionRecorder{}

		listener := newBindHost(t, listenerKey, listenerGuard, listenerOffer, listenerRecorder)
		dialer := newBindHost(t, dialerKey, dialerGuard, dialerOffer, dialerRecorder)
		requireConnect(t, dialer, listener)

		requireConnState(t, dialer, listener.ID(), noise.ID)
		dialerSession := requireSingleSession(t, dialerRecorder)
		listenerSession := requireSingleSession(t, listenerRecorder)
		if !dialerSession.verified {
			t.Fatal("dialer did not verify the listener's offer")
		}
		if !listenerSession.verified {
			t.Fatal("listener did not verify the dialer's offer")
		}
		if pin, ok := dialerGuard.Pin(listener.ID()); !ok || !pin.Binding {
			t.Fatalf("dialer guard pin %+v, %t; want a binding pin for the listener", pin, ok)
		}
		if pin, ok := listenerGuard.Pin(dialer.ID()); !ok || !pin.Binding {
			t.Fatalf("listener guard pin %+v, %t; want a binding pin for the dialer", pin, ok)
		}
		if events := dialerGuard.DrainTransportEvents(); len(events) != 0 {
			t.Fatalf("verified offer produced dialer transport audit events: %+v", events)
		}
		if events := listenerGuard.DrainTransportEvents(); len(events) != 0 {
			t.Fatalf("verified offer produced listener transport audit events: %+v", events)
		}
	})

	t.Run("strip message 2 aborts under the enforcing policy", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, enforcingPolicy())
		responderGuard := newTestGuard(t, enforcingPolicy())
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519))

		// An honest handshake first, so each guard pins the other's binding.
		requireHandshake(t, initiator, responder)

		// Strip the responder's offer. Stripping leaves the handshake
		// itself intact (spec §6), so the refusal comes from the pin.
		responder.opts = bindOptions{omitOffer: true}
		out, in, _ := handshake(t, initiator, responder, 0, 0)
		if !errors.Is(out.err, ErrRefused) {
			t.Fatalf("initiator outbound error %v; want ErrRefused", out.err)
		}
		var refused *RefusedError
		if !errors.As(out.err, &refused) || !hasBindingLost(refused.Outcome.Events) {
			t.Fatalf("refusal %v does not carry BindingLost", out.err)
		}
		if in.err != nil {
			t.Fatalf("responder inbound error %v; the responder's own offer was verified", in.err)
		}
		requireBindingAbsentEvent(t, initiatorGuard, responder.id(t))
		if events := responderGuard.DrainTransportEvents(); len(events) != 0 {
			t.Fatalf("verified initiator offer produced responder transport audit events: %+v", events)
		}
	})

	t.Run("strip message 3 aborts under the enforcing policy", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, enforcingPolicy())
		responderGuard := newTestGuard(t, enforcingPolicy())
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519))

		requireHandshake(t, initiator, responder)

		initiator.opts = bindOptions{omitOffer: true}
		out, in, _ := handshake(t, initiator, responder, 0, 0)
		if !errors.Is(in.err, ErrRefused) {
			t.Fatalf("responder inbound error %v; want ErrRefused", in.err)
		}
		var refused *RefusedError
		if !errors.As(in.err, &refused) || !hasBindingLost(refused.Outcome.Events) {
			t.Fatalf("refusal %v does not carry BindingLost", in.err)
		}
		if out.err != nil {
			t.Fatalf("initiator outbound error %v; the initiator's own offer was verified", out.err)
		}
	})

	t.Run("strip under the default policy is accepted as unbound", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy())
		responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519))

		requireHandshake(t, initiator, responder)

		// Strip the responder's offer. The handshake does not abort (spec §6),
		// and the default policy logs BindingLost and accepts (spec §7.3).
		responder.opts = bindOptions{omitOffer: true}
		out, _, _ := handshake(t, initiator, responder, 0, 0)
		if out.err != nil {
			t.Fatalf("stripped handshake aborted: %v", out.err)
		}
		session, ok := out.conn.(*bindSession)
		if !ok {
			t.Fatalf("outbound connection is %T; want *bindSession", out.conn)
		}
		if session.binding != bindingAbsent || session.bindingVerified() {
			t.Fatalf("stripped session binding %v verified %t; want bindingAbsent and unverified", session.binding, session.bindingVerified())
		}
		if !hasBindingLost(initiatorGuard.DrainEvents()) {
			t.Fatal("initiator guard logged no BindingLost for the stripped peer")
		}
		requireBindingAbsentEvent(t, initiatorGuard, responder.id(t))
	})

	t.Run("tampered message 3 aborts the responder", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy())
		responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519))

		// Corrupt write 2 of the initiator, which is message 3.
		_, in, _ := handshake(t, initiator, responder, 2, 0)
		if in.err == nil {
			t.Fatal("responder accepted a tampered message 3")
		}
		if _, ok := responderGuard.Pin(initiator.id(t)); ok {
			t.Fatal("responder guard learned a pin from a tampered handshake")
		}
	})

	t.Run("tampered message 2 aborts the initiator before message 3", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy())
		responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519))

		// Corrupt write 1 of the responder, which is message 2. The initiator
		// must abort before it writes message 3 (spec §3, R3).
		out, _, writes := handshake(t, initiator, responder, 0, 1)
		if out.err == nil {
			t.Fatal("initiator accepted a tampered message 2")
		}
		if writes != 1 {
			t.Fatalf("initiator wrote %d messages; want 1 (message 1 only)", writes)
		}
	})

	t.Run("mismatched responder offer aborts the initiator before message 3", func(t *testing.T) {
		initiatorGuard := newTestGuard(t, picr.DefaultPinPolicy())
		responderGuard := newTestGuard(t, picr.DefaultPinPolicy())
		// The responder offers only the hybrid, so draft-v0.2 §5 expected is
		// 0x11ec. Noise ran 0x001d, so verify fails.
		initiator := newBindPeer(t, initiatorGuard, newOffer(t, 0, picr.GroupX25519, picr.GroupX25519MLKEM768))
		responder := newBindPeer(t, responderGuard, newOffer(t, 0, picr.GroupX25519MLKEM768))

		out, _, writes := handshake(t, initiator, responder, 0, 0)
		if !errors.Is(out.err, ErrBindingVerify) {
			t.Fatalf("initiator error %v; want ErrBindingVerify", out.err)
		}
		if writes != 1 {
			t.Fatalf("initiator wrote %d messages; want 1 (message 1 only)", writes)
		}
	})
}
