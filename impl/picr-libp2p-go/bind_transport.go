package picrlibp2p

// EXPERIMENTAL. This is the BP-T Noise transport of spec/bp-t-noise.md. It
// runs the stock Noise handshake with a custom EarlyDataHandler, which
// carries the PICR offer as field 100 (bind_codec.go) next to the muxer
// list. It is not normative and is not part of draft-v0.2.
//
// Stock noise.Transport and noise.SessionTransport do not set
// ConnState().StreamMultiplexer when a custom handler is installed. The
// session wrapper below sets it, so early muxer negotiation is kept.

import (
	"context"
	"net"
	"slices"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	"github.com/libp2p/go-libp2p/p2p/security/noise/pb"
)

// bindMaxMuxers is the largest muxer list the handler accepts. It copies
// go-libp2p's maxProtoNum (noise/transport.go:21), which is unexported.
const bindMaxMuxers = 100

// bindingEvidence is the spec §6 state of the peer's picr_offer.
type bindingEvidence uint8

const (
	// bindingAbsent means no picr_offer was received. This is not an error:
	// the session is unbound (spec §6 BindingAbsent).
	bindingAbsent bindingEvidence = iota
	// bindingPresent means a valid picr_offer was received and decoded.
	bindingPresent
)

// bindEDH is the early-data handler for one handshake. It sends the local
// muxers and offer, and it records the muxers and offer the peer sent. A
// handler is created per call and is not reused.
type bindEDH struct {
	initiator      bool
	ownMuxers      []protocol.ID
	offerExtension []byte

	receivedMuxers []protocol.ID
	binding        bindingEvidence
	offer          picr.Offer
}

var _ noise.EarlyDataHandler = (*bindEDH)(nil)

// Send returns the muxer list plus the picr_offer field in the unknown
// fields.
func (e *bindEDH) Send(context.Context, net.Conn, peer.ID) *pb.NoiseExtensions {
	extensions := &pb.NoiseExtensions{
		StreamMuxers: protocol.ConvertToStrings(e.ownMuxers),
	}
	extensions.ProtoReflect().SetUnknown(e.offerExtension)
	return extensions
}

// Received records the peer's muxers and offer. A malformed or duplicate
// picr_offer returns an error, which aborts the handshake in every mode
// (spec §6). A missing picr_offer records bindingAbsent.
func (e *bindEDH) Received(_ context.Context, _ net.Conn, extensions *pb.NoiseExtensions) error {
	e.binding, e.offer = bindingAbsent, picr.Offer{}
	if extensions == nil {
		return nil
	}
	// Same gate as go-libp2p: an oversized muxer list is ignored, not fatal.
	if len(extensions.StreamMuxers) <= bindMaxMuxers {
		e.receivedMuxers = protocol.ConvertFromStrings(extensions.GetStreamMuxers())
	}
	// picr_offer is unknown to go-libp2p, so it is among the raw fields.
	// DecodeOfferCarrier reads a field 4 wrapper, so the wrapper lets the
	// existing codec check framing, duplicates and the offer itself.
	wrapped := appendBytesField(nil, noiseExtensionsField, extensions.ProtoReflect().GetUnknown())
	offer, found, err := DecodeOfferCarrier(wrapped)
	if err != nil {
		return err
	}
	if found {
		e.binding, e.offer = bindingPresent, offer
	}
	return nil
}

// matchMuxers returns the first muxer of the initiator's list that the
// responder also offers. The initiator iterates its own list, and the
// responder iterates the received list. This copies go-libp2p's
// matchMuxers (noise/transport.go:91), which is unexported.
func (e *bindEDH) matchMuxers() protocol.ID {
	if e.initiator {
		return firstCommonMuxer(e.ownMuxers, e.receivedMuxers)
	}
	return firstCommonMuxer(e.receivedMuxers, e.ownMuxers)
}

func firstCommonMuxer(initiatorMuxers, responderMuxers []protocol.ID) protocol.ID {
	for _, initMuxer := range initiatorMuxers {
		if slices.Contains(responderMuxers, initMuxer) {
			return initMuxer
		}
	}
	return ""
}

// bindNoise is the BP-T Noise sec.SecureTransport. It is wrapped by
// Transport, which observes the authenticated session.
type bindNoise struct {
	inner          *noise.Transport
	ownMuxers      []protocol.ID
	offerExtension []byte
	// onSecured is a test hook. It is nil in production.
	onSecured func(*bindSession)
}

var _ sec.SecureTransport = (*bindNoise)(nil)

func newBindNoise(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer, offer picr.Offer, onSecured func(*bindSession)) (*bindNoise, error) {
	inner, err := noise.New(id, key, muxers)
	if err != nil {
		return nil, err
	}
	offerExtension, err := encodeOfferExtension(offer)
	if err != nil {
		return nil, err
	}
	ownMuxers := make([]protocol.ID, 0, len(muxers))
	for _, m := range muxers {
		ownMuxers = append(ownMuxers, m.ID)
	}
	return &bindNoise{
		inner:          inner,
		ownMuxers:      ownMuxers,
		offerExtension: offerExtension,
		onSecured:      onSecured,
	}, nil
}

// ID returns the Noise protocol id.
func (b *bindNoise) ID() protocol.ID {
	return b.inner.ID()
}

// SecureInbound runs the Noise responder handshake. Peer ID checks follow
// stock Noise: an empty p skips the check.
func (b *bindNoise) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	edh := b.newHandler(false)
	session, err := b.inner.WithSessionOptions(noise.EarlyData(nil, edh))
	if err != nil {
		return nil, err
	}
	sconn, err := session.SecureInbound(ctx, insecure, p)
	return b.wrap(sconn, err, edh)
}

// SecureOutbound runs the Noise initiator handshake. The peer ID is always
// checked, as in stock Noise.
func (b *bindNoise) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	edh := b.newHandler(true)
	session, err := b.inner.WithSessionOptions(noise.EarlyData(edh, nil))
	if err != nil {
		return nil, err
	}
	sconn, err := session.SecureOutbound(ctx, insecure, p)
	return b.wrap(sconn, err, edh)
}

func (b *bindNoise) newHandler(initiator bool) *bindEDH {
	return &bindEDH{
		initiator:      initiator,
		ownMuxers:      b.ownMuxers,
		offerExtension: b.offerExtension,
	}
}

func (b *bindNoise) wrap(sconn sec.SecureConn, err error, edh *bindEDH) (sec.SecureConn, error) {
	if err != nil {
		return nil, err
	}
	session := &bindSession{
		SecureConn: sconn,
		muxer:      edh.matchMuxers(),
		binding:    edh.binding,
		offer:      edh.offer,
	}
	if b.onSecured != nil {
		b.onSecured(session)
	}
	return session, nil
}

// bindSession is a secured Noise connection that reports the muxer chosen
// during the handshake. SessionTransport does not set it when a custom
// handler is used.
type bindSession struct {
	sec.SecureConn
	muxer   protocol.ID
	binding bindingEvidence
	offer   picr.Offer
}

// ConnState returns the stock state with the early-negotiated muxer. The
// stock state sets StreamMultiplexer and UsedEarlyMuxerNegotiation the same
// way (noise/session.go:134).
func (s *bindSession) ConnState() network.ConnectionState {
	state := s.SecureConn.ConnState()
	state.StreamMultiplexer = s.muxer
	state.UsedEarlyMuxerNegotiation = s.muxer != ""
	return state
}

// BindNoiseConstructor returns a go-libp2p security constructor for the
// BP-T Noise profile (spec/bp-t-noise.md) wrapped by guard. It sends offer
// in the picr_offer field and keeps the early muxer negotiation of stock
// Noise. Only picr-libp2p-go peers carry the offer. NoiseConstructor is
// unchanged.
func BindNoiseConstructor(guard *Guard, offer picr.Offer) SecurityConstructor {
	return bindNoiseConstructor(guard, offer, nil)
}

func bindNoiseConstructor(guard *Guard, offer picr.Offer, onSecured func(*bindSession)) SecurityConstructor {
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		inner, err := newBindNoise(id, key, muxers, offer, onSecured)
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
}
