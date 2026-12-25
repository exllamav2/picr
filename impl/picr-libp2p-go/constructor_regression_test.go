package picrlibp2p

import (
	"errors"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	ic "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

func TestConstructorsRejectIncompatibleKnownProtocols(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})
	constructors := []struct {
		name      string
		construct SecurityConstructor
		own       protocol.ID
	}{
		{"stock Noise", NoiseConstructor(guard), noise.ID},
		{"experimental Noise", BindNoiseConstructor(guard, offer), noise.ID},
		{"stock TLS", TLSConstructor(guard), libp2ptls.ID},
	}
	known := []protocol.ID{
		noise.ID,
		testMLKEMNoiseID,
		"/noise-mlkem768-hfs/0.2.0",
		"/noise-mlkem768-hfs/0.3.0",
		libp2ptls.ID,
	}
	privateID := protocol.ID("/picr-test-private-security/1.0.0")

	for _, constructor := range constructors {
		t.Run(constructor.name, func(t *testing.T) {
			transport, err := constructor.construct(constructor.own, generateIdentity(t), nil)
			if err != nil {
				t.Fatalf("own protocol %q rejected: %v", constructor.own, err)
			}
			if transport == nil {
				t.Fatalf("own protocol %q returned a nil transport", constructor.own)
			}
			for _, id := range known {
				if id == constructor.own {
					continue
				}
				if transport, err := constructor.construct(id, generateIdentity(t), nil); err == nil {
					t.Fatalf("constructor accepted incompatible known protocol %q and returned %T", id, transport)
				}
			}
			if _, err := constructor.construct(privateID, generateIdentity(t), nil); err != nil {
				t.Fatalf("private unknown protocol %q rejected: %v", privateID, err)
			}
		})
	}
}

// deadKey is an identity key on a device that does not answer.
type deadKey struct{ ic.PrivKey }

type deadPublicKey struct{ ic.PubKey }

var errDeadKey = errors.New("the device does not answer")

func (deadKey) GetPublic() ic.PubKey { return deadPublicKey{} }

func (deadPublicKey) Raw() ([]byte, error) { return nil, errDeadKey }

func TestConstructorsReturnTheErrorOfTheKey(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	for name, construct := range map[string]SecurityConstructor{
		"Noise":           NoiseConstructor(guard),
		"Noise with BP-T": BindNoiseConstructor(guard, picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})),
		"TLS":             TLSConstructor(guard),
	} {
		if _, err := construct("/private/1.0.0", deadKey{}, nil); !errors.Is(err, errDeadKey) {
			t.Errorf("%s: got the error %v, want %v", name, err, errDeadKey)
		}
	}
}

func TestRepeatWrapSameGuardObservesOnce(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	transport, err := NoiseConstructor(guard)(noise.ID, generateIdentity(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	existing, ok := transport.(*Transport)
	if !ok {
		t.Fatalf("NoiseConstructor returned %T; want *Transport", transport)
	}
	wrapped, err := NewTransport(transport, guard)
	if err != nil {
		t.Fatalf("re-wrapping for the same guard: %v", err)
	}
	if wrapped != existing {
		t.Fatal("re-wrapping for the same guard created a second observer")
	}
	otherGuard := newTestGuard(t, picr.DefaultPinPolicy())
	if _, err := NewTransport(transport, otherGuard); err == nil {
		t.Fatal("re-wrapping for a different guard was accepted")
	}

	key := generateIdentity(t)
	responder, err := noise.New(noise.ID, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	out, in := handshakeTransports(t, wrapped, responder, peerIDFromKey(t, key))
	if out.err != nil || in.err != nil {
		t.Fatalf("dial %v listen %v", out.err, in.err)
	}
	if got := guard.Stats().Accepted; got != 1 {
		t.Fatalf("one local secure session counted %d times", got)
	}
}
