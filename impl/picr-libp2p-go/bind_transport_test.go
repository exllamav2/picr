package picrlibp2p

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"
)

// sessionRecorder collects the bindSession values a host secured. It is the
// test hook for the offer each side received.
type sessionRecorder struct {
	mu       sync.Mutex
	sessions []*bindSession
}

func (r *sessionRecorder) record(s *bindSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions = append(r.sessions, s)
}

func (r *sessionRecorder) snapshot() []*bindSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*bindSession(nil), r.sessions...)
}

// requireSingleSession waits until the recorder holds one session.
func requireSingleSession(t *testing.T, r *sessionRecorder) *bindSession {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sessions := r.snapshot()
		if len(sessions) == 1 {
			return sessions[0]
		}
		if len(sessions) > 1 {
			t.Fatalf("recorded %d sessions; want 1", len(sessions))
		}
		if time.Now().After(deadline) {
			t.Fatal("no session was secured")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newBindHost(t *testing.T, key crypto.PrivKey, guard *Guard, offer picr.Offer, recorder *sessionRecorder) host.Host {
	t.Helper()
	options := append(baseHostOptions(key),
		libp2p.Security(noise.ID, bindNoiseConstructor(guard, offer, bindOptions{onSecured: recorder.record})),
	)
	h, err := libp2p.New(options...)
	if err != nil {
		t.Fatalf("new bind host: %v", err)
	}
	t.Cleanup(func() {
		_ = h.Close()
	})
	return h
}

// streamMuxers builds the tptu.StreamMuxer list for ids. Only the ID is used
// by the Noise handshake.
func streamMuxers(ids []protocol.ID) []tptu.StreamMuxer {
	muxers := make([]tptu.StreamMuxer, 0, len(ids))
	for _, id := range ids {
		muxers = append(muxers, tptu.StreamMuxer{ID: id})
	}
	return muxers
}

// secureOverPipe runs one Noise handshake over an in-memory pipe and returns
// the initiator and responder connections.
func secureOverPipe(t *testing.T, initiator, responder sec.SecureTransport, responderID peer.ID) (sec.SecureConn, sec.SecureConn) {
	t.Helper()
	left, right := net.Pipe()
	t.Cleanup(func() {
		_ = left.Close()
		_ = right.Close()
	})
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()

	type result struct {
		conn sec.SecureConn
		err  error
	}
	inbound := make(chan result, 1)
	go func() {
		conn, err := responder.SecureInbound(ctx, right, "")
		inbound <- result{conn, err}
	}()
	outbound, err := initiator.SecureOutbound(ctx, left, responderID)
	if err != nil {
		t.Fatalf("outbound handshake: %v", err)
	}
	in := <-inbound
	if in.err != nil {
		t.Fatalf("inbound handshake: %v", in.err)
	}
	return outbound, in.conn
}

func TestBindTransportKeepsEarlyMuxer(t *testing.T) {
	t.Run("two hosts keep yamux and exchange offers", func(t *testing.T) {
		// Noise runs X25519, so both offers must verify against it (bind.go).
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
		if dialerSession.binding != bindingPresent {
			t.Fatalf("dialer binding %v; want bindingPresent", dialerSession.binding)
		}
		if listenerSession.binding != bindingPresent {
			t.Fatalf("listener binding %v; want bindingPresent", listenerSession.binding)
		}
		assertOffer(t, dialerSession.offer, listenerOffer)
		assertOffer(t, listenerSession.offer, dialerOffer)
		requireConnState(t, listener, dialer.ID(), noise.ID)
	})

	t.Run("differential against stock noise", func(t *testing.T) {
		// The muxer pairs match TestHandshakeWithTransportEarlyData in
		// go-libp2p's noise/transport_test.go.
		tests := []struct {
			name      string
			initiator []protocol.ID
			responder []protocol.ID
			wantMuxer protocol.ID
		}{
			{name: "no muxers", wantMuxer: ""},
			{name: "one shared muxer", initiator: []protocol.ID{"muxer1"}, responder: []protocol.ID{"muxer1"}, wantMuxer: "muxer1"},
			{name: "responder has none", initiator: []protocol.ID{"muxer1"}, responder: []protocol.ID{}, wantMuxer: ""},
			{name: "initiator has none", initiator: []protocol.ID{}, responder: []protocol.ID{"muxer2"}, wantMuxer: ""},
			{name: "disjoint muxers", initiator: []protocol.ID{"muxer2"}, responder: []protocol.ID{"muxer1"}, wantMuxer: ""},
			{name: "initiator order wins", initiator: []protocol.ID{"muxer1", "muxer2"}, responder: []protocol.ID{"muxer2", "muxer1"}, wantMuxer: "muxer1"},
			{name: "first common in initiator list", initiator: []protocol.ID{"muxer3", "muxer2", "muxer1"}, responder: []protocol.ID{"muxer2", "muxer1"}, wantMuxer: "muxer2"},
			{name: "no common muxer", initiator: []protocol.ID{"muxer1", "muxer2"}, responder: []protocol.ID{"muxer3"}, wantMuxer: ""},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				initiatorKey := generateIdentity(t)
				responderKey := generateIdentity(t)
				responderID, err := peer.IDFromPrivateKey(responderKey)
				if err != nil {
					t.Fatalf("responder id: %v", err)
				}
				// Noise runs X25519, so the offer must verify against it.
				offer := newOffer(t, 0, picr.GroupX25519)
				guard := newTestGuard(t, picr.DefaultPinPolicy())

				stockInitiator, err := noise.New(noise.ID, initiatorKey, streamMuxers(tc.initiator))
				if err != nil {
					t.Fatalf("stock initiator: %v", err)
				}
				stockResponder, err := noise.New(noise.ID, responderKey, streamMuxers(tc.responder))
				if err != nil {
					t.Fatalf("stock responder: %v", err)
				}
				stockOut, stockIn := secureOverPipe(t, stockInitiator, stockResponder, responderID)

				bindInitiator, err := newBindNoise(noise.ID, initiatorKey, streamMuxers(tc.initiator), offer, guard, bindOptions{})
				if err != nil {
					t.Fatalf("bind initiator: %v", err)
				}
				bindResponder, err := newBindNoise(noise.ID, responderKey, streamMuxers(tc.responder), offer, guard, bindOptions{})
				if err != nil {
					t.Fatalf("bind responder: %v", err)
				}
				bindOut, bindIn := secureOverPipe(t, bindInitiator, bindResponder, responderID)

				if got := stockOut.ConnState().StreamMultiplexer; got != tc.wantMuxer {
					t.Fatalf("stock initiator muxer %q; want %q", got, tc.wantMuxer)
				}
				if got := stockIn.ConnState().StreamMultiplexer; got != tc.wantMuxer {
					t.Fatalf("stock responder muxer %q; want %q", got, tc.wantMuxer)
				}
				if got := bindOut.ConnState().StreamMultiplexer; got != tc.wantMuxer {
					t.Fatalf("bind initiator muxer %q; want %q", got, tc.wantMuxer)
				}
				if got := bindIn.ConnState().StreamMultiplexer; got != tc.wantMuxer {
					t.Fatalf("bind responder muxer %q; want %q", got, tc.wantMuxer)
				}
				if bindOut.ConnState().UsedEarlyMuxerNegotiation != (tc.wantMuxer != "") {
					t.Fatalf("bind initiator early negotiation flag does not match muxer %q", tc.wantMuxer)
				}
			})
		}
	})
}

// receivedExtensions builds a NoiseExtensions with the given raw unknown
// fields and muxer list.
func receivedExtensions(muxers []protocol.ID, unknown []byte) *pb.NoiseExtensions {
	extensions := &pb.NoiseExtensions{StreamMuxers: protocol.ConvertToStrings(muxers)}
	extensions.ProtoReflect().SetUnknown(unknown)
	return extensions
}

func TestBindEDHReceivedCarrier(t *testing.T) {
	offer := newOffer(t, 1, picr.GroupX25519MLKEM768)
	validField, err := encodeOfferExtension(offer)
	if err != nil {
		t.Fatalf("encode offer: %v", err)
	}
	// Field 100 with wire type varint. It is present but has the wrong type.
	wrongWire := binary.AppendUvarint(nil, picrOfferField<<3|wireVarint)
	wrongWire = binary.AppendUvarint(wrongWire, 1)

	t.Run("absent records BindingAbsent", func(t *testing.T) {
		edh := &bindEDH{}
		if err := edh.Received(context.Background(), nil, receivedExtensions([]protocol.ID{"muxer1"}, nil)); err != nil {
			t.Fatalf("absent offer returned %v", err)
		}
		if edh.binding != bindingAbsent {
			t.Fatalf("binding %v; want bindingAbsent", edh.binding)
		}
		if len(edh.receivedMuxers) != 1 {
			t.Fatalf("received %d muxers; want 1", len(edh.receivedMuxers))
		}
	})
	t.Run("nil extensions record BindingAbsent", func(t *testing.T) {
		edh := &bindEDH{}
		if err := edh.Received(context.Background(), nil, nil); err != nil {
			t.Fatalf("nil extensions returned %v", err)
		}
		if edh.binding != bindingAbsent {
			t.Fatalf("binding %v; want bindingAbsent", edh.binding)
		}
	})
	t.Run("valid offer is recorded", func(t *testing.T) {
		edh := &bindEDH{}
		if err := edh.Received(context.Background(), nil, receivedExtensions(nil, validField)); err != nil {
			t.Fatalf("valid offer returned %v", err)
		}
		if edh.binding != bindingPresent {
			t.Fatalf("binding %v; want bindingPresent", edh.binding)
		}
		assertOffer(t, edh.offer, offer)
	})
	t.Run("duplicate, malformed and wrong wire type fail closed", func(t *testing.T) {
		malformed := appendBytesField(nil, picrOfferField, []byte{0x00})
		tests := map[string][]byte{
			"duplicate":  append(append([]byte(nil), validField...), validField...),
			"malformed":  malformed,
			"wrong wire": wrongWire,
		}
		for name, unknown := range tests {
			edh := &bindEDH{}
			err := edh.Received(context.Background(), nil, receivedExtensions(nil, unknown))
			if !errors.Is(err, ErrOfferCarrierMalformed) {
				t.Fatalf("%s: error %v does not match ErrOfferCarrierMalformed", name, err)
			}
		}
	})
	t.Run("more than 100 muxers are ignored, not fatal", func(t *testing.T) {
		for sent, want := range map[int]int{100: 100, 101: 0} {
			muxers := slices.Repeat([]protocol.ID{"muxer"}, sent)
			edh := &bindEDH{}
			if err := edh.Received(context.Background(), nil, receivedExtensions(muxers, validField)); err != nil {
				t.Fatalf("a list of %d muxers returned %v", sent, err)
			}
			if len(edh.receivedMuxers) != want {
				t.Fatalf("got %d muxers from a list of %d; want %d", len(edh.receivedMuxers), sent, want)
			}
			if edh.binding != bindingPresent {
				t.Fatalf("binding %v; want bindingPresent", edh.binding)
			}
		}
	})
}
