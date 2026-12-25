package picrlibp2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

func TestRefusalErrorDoesNotAliasQueuedAuditEvent(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	if err := guard.SetStaticPin(peerID, 3); err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	conn := newFakeSecureConn(peerID)
	conn.Conn = left
	transport, err := NewTransport(&staticSecureTransport{id: noise.ID, conn: conn}, guard)
	if err != nil {
		t.Fatal(err)
	}
	_, err = transport.SecureOutbound(context.Background(), nil, peerID)
	var refusal *RefusedError
	if !errors.As(err, &refusal) {
		t.Fatalf("error %v; want RefusedError", err)
	}
	if len(refusal.Outcome.Events) == 0 || refusal.Outcome.Events[0].Suite == nil {
		t.Fatalf("refusal has no suite-bearing audit event: %+v", refusal.Outcome.Events)
	}
	*refusal.Outcome.Events[0].Suite = 0

	events := guard.DrainEvents()
	if len(events) != 1 {
		t.Fatalf("queued %d audit events; want 1", len(events))
	}
	if events[0].Suite == nil || *events[0].Suite != picr.GroupX25519 {
		t.Fatalf("queued suite changed after caller edited the refusal: %#v", events[0].Suite)
	}
}

func TestBindNoiseRejectsUnknownOwnOfferSuite(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519, 0xfe01})
	_, err := BindNoiseConstructor(guard, offer)(noise.ID, generateIdentity(t), nil)
	if !errors.Is(err, picr.ErrUnknownSuite) {
		t.Fatalf("unknown suite in local offer, err=%v", err)
	}
}

func TestBindNoiseAcceptsRegisteredPrivateOwnOfferSuite(t *testing.T) {
	registry, err := picr.StandardRegistryWith([]picr.SuiteEntry{
		{ID: 0xfe01, Info: picr.ClassicalSuiteInfo()},
	})
	if err != nil {
		t.Fatal(err)
	}
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithRegistry(registry))
	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519, 0xfe01})
	if _, err := BindNoiseConstructor(guard, offer)(noise.ID, generateIdentity(t), nil); err != nil {
		t.Fatalf("registered private suite in local offer rejected: %v", err)
	}
}

func TestBindingAbsentFirstContactIsAudited(t *testing.T) {
	for _, dials := range []bool{true, false} {
		t.Run(fmt.Sprintf("the BP-T side dials: %t", dials), func(t *testing.T) {
			guard := newTestGuard(t, picr.DefaultPinPolicy())
			boundKey, stockKey := generateIdentity(t), generateIdentity(t)
			bound, err := BindNoiseConstructor(guard, picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519}))(noise.ID, boundKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			stock, err := noise.New(noise.ID, stockKey, nil)
			if err != nil {
				t.Fatal(err)
			}
			stockID := peerIDFromKey(t, stockKey)
			var out, in secureResult
			if dials {
				out, in = handshakeTransports(t, bound, stock, stockID)
			} else {
				out, in = handshakeTransports(t, stock, bound, peerIDFromKey(t, boundKey))
			}
			if out.err != nil || in.err != nil {
				t.Fatalf("dial %v listen %v", out.err, in.err)
			}

			if events := guard.DrainEvents(); len(events) != 0 {
				t.Fatalf("absent first contact produced learned-pin audit events: %#v", events)
			}
			events := guard.DrainTransportEvents()
			if len(events) != 1 {
				t.Fatalf("absent offer on first contact produced %d transport audit entries, stats=%+v", len(events), guard.Stats())
			}
			event := events[0]
			if event.Kind != TransportAuditBindingAbsent || event.Peer != stockID || event.Protocol != noise.ID {
				t.Fatalf("wrong BindingAbsent audit entry: %+v", event)
			}
			if event.Time != testTime || event.BindingVerified {
				t.Fatalf("wrong BindingAbsent time or verification state: %+v", event)
			}
			if event.Suite == nil || *event.Suite != picr.GroupX25519 {
				t.Fatalf("wrong BindingAbsent suite: %#v", event.Suite)
			}
		})
	}
}

func TestSessionsWithoutBindingLeaveNoBindingAbsentEvent(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	peerID := randomPeerID(t)
	guard.observe(newFakeSecureConn(peerID), noise.ID)
	guard.observeUpgraded(&fakeNetConn{remote: peerID})
	if stats := guard.Stats(); stats.Accepted != 2 {
		t.Fatalf("stats %+v; want 2 accepted sessions", stats)
	}
	if events := guard.DrainTransportEvents(); len(events) != 0 {
		t.Fatalf("transports without PICR offers reported %+v", events)
	}
}

func TestTransportAuditQueueDropsOldestEvents(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithAuditCapacity(1))
	first := randomPeerID(t)
	second := randomPeerID(t)
	for _, peerID := range []peer.ID{first, second} {
		conn := &bindSession{
			SecureConn: newFakeSecureConn(peerID),
			binding:    bindingAbsent,
		}
		guard.observe(conn, noise.ID)
	}

	events := guard.DrainTransportEvents()
	if len(events) != 1 {
		t.Fatalf("drained %d transport audit events; want the newest one", len(events))
	}
	if events[0].Peer != second || events[0].Kind != TransportAuditBindingAbsent {
		t.Fatalf("queue kept %+v; want the newest BindingAbsent event", events[0])
	}
	if got := guard.DroppedTransportEvents(); got != 1 {
		t.Fatalf("dropped transport events %d; want 1", got)
	}
	if events := guard.DrainEvents(); len(events) != 0 {
		t.Fatalf("first-contact absence produced learned-pin audit events: %#v", events)
	}
}

func TestNewTransportRejectsNilInputs(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	var typedNil *noise.Transport
	if _, err := NewTransport(typedNil, guard); err == nil {
		t.Fatal("typed nil *noise.Transport accepted")
	}
	if _, err := NewTransport(nil, guard); err == nil {
		t.Fatal("nil secure transport accepted")
	}
	conn := newFakeSecureConn(randomPeerID(t))
	if _, err := NewTransport(&staticSecureTransport{id: noise.ID, conn: conn}, nil); err == nil {
		t.Fatal("nil guard accepted")
	}
}

func TestBindNoiseConstructorFreezesOfferAtFactory(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})
	factory := BindNoiseConstructor(guard, offer)
	offer.Suites[0] = picr.GroupX25519MLKEM768
	transport, err := factory(noise.ID, generateIdentity(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	inner, ok := transport.(*Transport).Inner().(*bindNoise)
	if !ok {
		t.Fatalf("inner transport is %T; want *bindNoise", transport.(*Transport).Inner())
	}
	if inner.offer.Suites[0] != picr.GroupX25519 {
		t.Fatalf("factory retained caller input: %#x", inner.offer.Suites[0])
	}
}

func TestGuardFreezesRegistryAtConstruction(t *testing.T) {
	registry := picr.StandardRegistry()
	guard := newTestGuard(t, picr.DefaultPinPolicy(), WithRegistry(registry))
	*registry = picr.SuiteRegistry{}
	peerID := randomPeerID(t)
	observeForTest(guard, peerID, hybridNoiseProtocol)
	if got := guard.RequiredPQLevel(peerID); got != 3 {
		t.Fatalf("required level %d after replacing caller registry; want 3", got)
	}
}

// docs/ADOPTION.md, "Withdrawing a suite".
func TestAWithdrawnSuiteIsRefusedOnFirstContact(t *testing.T) {
	registry, err := picr.StandardRegistry().Without([]picr.SuiteID{picr.GroupX25519MLKEM768})
	if err != nil {
		t.Fatal(err)
	}
	policy := picr.DefaultPinPolicy()
	policy.OnUnknownSuite = picr.ActionRefuse
	guard := newTestGuard(t, policy, WithRegistry(registry))
	peerID := randomPeerID(t)

	outcome := observeForTest(guard, peerID, hybridNoiseProtocol)
	if outcome.Verdict != picr.VerdictRefuse || len(outcome.Events) != 1 {
		t.Fatalf("the withdrawn suite: verdict %v, events %#v", outcome.Verdict, outcome.Events)
	}
	finding, ok := outcome.Events[0].Kind.(picr.FindingEvent)
	if _, unknown := finding.Finding.(picr.SuiteUnknown); !ok || !unknown {
		t.Fatalf("the withdrawn suite: %#v, want SuiteUnknown", outcome.Events[0].Kind)
	}
	if pin, ok := guard.Pin(peerID); ok {
		t.Fatalf("the withdrawn suite made the pin %+v", pin)
	}

	// X25519 is still known.
	if outcome := observeForTest(guard, peerID, plainNoiseProtocol); outcome.Verdict != picr.VerdictAccept {
		t.Fatalf("X25519: verdict %v, events %#v", outcome.Verdict, outcome.Events)
	}
}

func TestInvalidOfferErrorHandlesNilCause(t *testing.T) {
	var zero OfferCarrierInvalidOfferError
	if got := zero.Error(); got != "invalid picr offer" {
		t.Fatalf("zero error text %q", got)
	}
	if err := zero.Unwrap(); err != nil {
		t.Fatalf("zero unwrap %v; want nil", err)
	}
	var nilError *OfferCarrierInvalidOfferError
	if got := nilError.Error(); got != "invalid picr offer" {
		t.Fatalf("nil error text %q", got)
	}
	if err := nilError.Unwrap(); err != nil {
		t.Fatalf("nil unwrap %v; want nil", err)
	}
}
