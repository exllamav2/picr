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
	"errors"
	"fmt"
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
	// omitOffer sends no picr_offer. It is the stripped case of spec §6 and
	// is a test hook only.
	omitOffer bool

	// localOffer is this side's offer. suite is the Noise suite that ran,
	// valid when suiteKnown is set. registry is the guard's registry.
	localOffer picr.Offer
	suite      picr.SuiteID
	suiteKnown bool
	registry   *picr.SuiteRegistry

	receivedMuxers []protocol.ID
	binding        bindingEvidence
	offer          picr.Offer
	// verified is set by Received when the peer's offer passes verify.
	verified bool
}

var _ noise.EarlyDataHandler = (*bindEDH)(nil)

// Send returns the muxer list plus the picr_offer field in the unknown
// fields.
func (e *bindEDH) Send(context.Context, net.Conn, peer.ID) *pb.NoiseExtensions {
	extensions := &pb.NoiseExtensions{
		StreamMuxers: protocol.ConvertToStrings(e.ownMuxers),
	}
	if !e.omitOffer {
		extensions.ProtoReflect().SetUnknown(e.offerExtension)
	}
	return extensions
}

// Received records the peer's muxers and offer, then verifies the offer
// (bind.go). A malformed or duplicate picr_offer, or a failed verify, returns
// an error, which aborts the handshake in every mode (spec §6, R4). A missing
// picr_offer records bindingAbsent and does not abort.
func (e *bindEDH) Received(_ context.Context, _ net.Conn, extensions *pb.NoiseExtensions) error {
	e.binding, e.offer, e.verified = bindingAbsent, picr.Offer{}, false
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
	if !found {
		return nil
	}
	e.binding, e.offer = bindingPresent, offer
	verified, err := e.verify()
	if err != nil {
		return err
	}
	e.verified = verified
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
	id             protocol.ID
	inner          *noise.Transport
	guard          *Guard
	offer          picr.Offer
	ownMuxers      []protocol.ID
	offerExtension []byte
	// suite is the Noise suite that verify uses, from handshakeSuite (mapping.go).
	// It needs no connection, so it is safe to read before the handshake. It is
	// not the guard's mapper, which is called with the session in wrap.
	suite      picr.SuiteID
	suiteKnown bool
	omitOffer  bool
	// onSecured is a test hook. It is nil in production.
	onSecured func(*bindSession)
}

// bindOptions are test hooks. The zero value is production behaviour.
type bindOptions struct {
	// onSecured observes each session that passes verification, or nil.
	onSecured func(*bindSession)
	// omitOffer sends no picr_offer. This is the stripped case of spec §6.
	omitOffer bool
}

var _ sec.SecureTransport = (*bindNoise)(nil)

func newBindNoise(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer, offer picr.Offer, guard *Guard, opts bindOptions) (*bindNoise, error) {
	// Validate before anything else. The guard is used in every later step.
	if guard == nil {
		return nil, errors.New("picr guard must not be nil")
	}
	offer.Suites = append([]picr.SuiteID(nil), offer.Suites...)
	offerExtension, err := encodeOfferExtension(offer)
	if err != nil {
		return nil, err
	}
	if err := guard.registry.CheckOwnOffer(offer.Suites); err != nil {
		return nil, err
	}
	inner, err := noise.New(id, key, muxers)
	if err != nil {
		return nil, err
	}
	ownMuxers := make([]protocol.ID, 0, len(muxers))
	for _, m := range muxers {
		ownMuxers = append(ownMuxers, m.ID)
	}
	suite, suiteKnown := handshakeSuite(id)
	return &bindNoise{
		id:             id,
		inner:          inner,
		guard:          guard,
		offer:          offer,
		ownMuxers:      ownMuxers,
		offerExtension: offerExtension,
		suite:          suite,
		suiteKnown:     suiteKnown,
		omitOffer:      opts.omitOffer,
		onSecured:      opts.onSecured,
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
		omitOffer:      b.omitOffer,
		localOffer:     b.offer,
		suite:          b.suite,
		suiteKnown:     b.suiteKnown,
		registry:       b.guard.registry,
	}
}

func (b *bindNoise) wrap(sconn sec.SecureConn, err error, edh *bindEDH) (sec.SecureConn, error) {
	if err != nil {
		return nil, err
	}
	// The guard resolves the suite from the actual session. If verify ran on a
	// suite, the session must report the same one, or the handshake is refused.
	// Otherwise verify and observe could disagree on what was bound.
	if edh.suiteKnown {
		observed, measured := b.guard.mapper(b.id, sconn).Measured()
		if !measured || observed != edh.suite {
			_ = sconn.Close()
			return nil, fmt.Errorf("%w: verified suite %#x, session reports %#x (measured %t)", ErrBindingSuite, edh.suite, observed, measured)
		}
	}
	session := &bindSession{
		SecureConn: sconn,
		muxer:      edh.matchMuxers(),
		binding:    edh.binding,
		offer:      edh.offer,
		verified:   edh.verified,
	}
	if edh.suiteKnown {
		session.observedSuite, session.observedSuiteKnown = edh.suite, true
	}
	if b.onSecured != nil {
		b.onSecured(session)
	}
	return session, nil
}

// bindSession is a secured Noise connection that reports the muxer chosen
// during the handshake. SessionTransport does not set it when a custom
// handler is used. verified is true only when the peer's offer passed
// verify (bind.go), and Transport passes it to the guard.
type bindSession struct {
	sec.SecureConn
	muxer              protocol.ID
	binding            bindingEvidence
	offer              picr.Offer
	verified           bool
	observedSuite      picr.SuiteID
	observedSuiteKnown bool
}

var _ bindingReporter = (*bindSession)(nil)
var _ validatedSuiteReporter = (*bindSession)(nil)
var _ bindingAbsentReporter = (*bindSession)(nil)

// bindingVerified reports whether the peer's offer passed verify.
func (s *bindSession) bindingVerified() bool {
	return s.verified
}

func (s *bindSession) bindingOfferAbsent() bool {
	return s.binding == bindingAbsent
}

func (s *bindSession) validatedSuite() (picr.SuiteID, bool) {
	return s.observedSuite, s.observedSuiteKnown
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
// Noise. Each side verifies the peer's offer against the suite that ran
// (bind.go), and the guard sees binding verified only when that passes. A
// verification failure aborts the handshake. Only picr-libp2p-go peers carry
// the offer. Noise runs X25519 (0x001d), so offer must list only suites that
// Noise can run. Otherwise the honest handshake aborts. NoiseConstructor is
// unchanged.
func BindNoiseConstructor(guard *Guard, offer picr.Offer) SecurityConstructor {
	return bindNoiseConstructor(guard, offer, bindOptions{})
}

func bindNoiseConstructor(guard *Guard, offer picr.Offer, opts bindOptions) SecurityConstructor {
	offer.Suites = append([]picr.SuiteID(nil), offer.Suites...)
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		if err := validateConstructorProtocol(id, constructorNoise); err != nil {
			return nil, err
		}
		inner, err := newBindNoise(id, key, muxers, offer, guard, opts)
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
}
