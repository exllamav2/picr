package picrlibp2p

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// ErrRefused is matched by errors.Is when a RefusedError is in an error
// chain. RefusedError carries the peer, protocol, outcome, and findings.
var ErrRefused = errors.New("picr pin store refused session")

// RefusedError is returned when the pin store refuses an authenticated
// session. The secured connection has already been closed, before muxer
// setup or application data.
type RefusedError struct {
	Peer     peer.ID
	Protocol protocol.ID
	Outcome  picr.Outcome[peer.ID]
}

func (e *RefusedError) Error() string {
	var text strings.Builder
	fmt.Fprintf(&text, "picr pin store refused session with %s negotiated as %s", e.Peer, e.Protocol)
	first := true
	for _, event := range e.Outcome.Events {
		finding, ok := event.Kind.(picr.FindingEvent)
		if !ok {
			continue
		}
		if first {
			text.WriteString(": ")
			first = false
		} else {
			text.WriteString(", ")
		}
		fmt.Fprintf(&text, "%T %+v (%s)", finding.Finding, finding.Finding, finding.Action)
	}
	if first {
		text.WriteString(": policy refusal")
	}
	return text.String()
}

// Is reports whether target is ErrRefused.
func (e *RefusedError) Is(target error) bool {
	return target == ErrRefused
}

// Transport is a sec.SecureTransport wrapper inserted at the security
// upgrade step. It delegates protocol negotiation and cryptography to the
// inner transport. The inner transport must authenticate the peer identity.
// Never wrap plaintext, the insecure development transport, or another
// non-authenticating transport. After the inner transport authenticates a
// peer, this wrapper observes exactly one session in the shared guard. A Refuse
// verdict becomes an upgrade error, so neither the muxer nor application
// protocols receive the connection.
//
// A transport that Security creates also runs the negotiation check of
// spec/bp-c-libp2p.md before it observes the session.
type Transport struct {
	inner sec.SecureTransport
	guard *Guard
	// negotiation is nil without the negotiation check.
	negotiation *negotiationCheck
}

var _ sec.SecureTransport = (*Transport)(nil)

// NewTransport wraps inner with guard. Both arguments must be non-nil.
// Re-wrapping a transport for the same guard returns the existing wrapper
// so one handshake is observed once; re-wrapping it for another guard is
// rejected rather than silently changing the observation owner.
func NewTransport(inner sec.SecureTransport, guard *Guard) (*Transport, error) {
	if nilSecureTransport(inner) {
		return nil, errors.New("picr secure transport must not be nil")
	}
	if guard == nil {
		return nil, errors.New("picr guard must not be nil")
	}
	if wrapped, ok := inner.(*Transport); ok {
		if wrapped.guard != guard {
			return nil, errors.New("picr transport is already wrapped for a different guard")
		}
		return wrapped, nil
	}
	return &Transport{inner: inner, guard: guard}, nil
}

func nilSecureTransport(inner sec.SecureTransport) bool {
	if inner == nil {
		return true
	}
	value := reflect.ValueOf(inner)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}

// Inner returns the wrapped transport.
func (t *Transport) Inner() sec.SecureTransport {
	return t.inner
}

// Guard returns the shared guard.
func (t *Transport) Guard() *Guard {
	return t.guard
}

// ID returns the inner transport protocol id.
func (t *Transport) ID() protocol.ID {
	return t.inner.ID()
}

// SecureInbound secures an inbound connection and then observes it.
func (t *Transport) SecureInbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	sconn, err := t.inner.SecureInbound(ctx, insecure, p)
	if err != nil {
		return nil, err
	}
	return t.finish(ctx, sconn, negotiationListener)
}

// SecureOutbound secures an outbound connection and then observes it.
func (t *Transport) SecureOutbound(ctx context.Context, insecure net.Conn, p peer.ID) (sec.SecureConn, error) {
	sconn, err := t.inner.SecureOutbound(ctx, insecure, p)
	if err != nil {
		return nil, err
	}
	return t.finish(ctx, sconn, negotiationDialer)
}

// finish decides on a session that the inner transport has authenticated. The
// negotiation check comes first, so a session that was steered to another
// protocol never reaches the pin store.
func (t *Transport) finish(ctx context.Context, sconn sec.SecureConn, role negotiationRole) (sec.SecureConn, error) {
	// The guard reads the suite from sconn itself, not from the connection
	// that the check may put in front of it.
	upgraded := sconn
	if t.negotiation != nil {
		conn, verified, err := t.negotiation.run(ctx, sconn, role, t.inner.ID())
		t.guard.recordNegotiation(sconn.RemotePeer(), t.inner.ID(), verified, err)
		if err != nil {
			return nil, err
		}
		upgraded = conn
	}
	if err := t.observe(sconn); err != nil {
		return nil, err
	}
	return upgraded, nil
}

// bindingReporter is implemented by BP-T sessions (bind.go). It reports
// whether the picr_offer exchange was verified. Other sessions do not
// implement it, so they are observed as unbound.
type bindingReporter interface {
	bindingVerified() bool
}

type validatedSuiteReporter interface {
	validatedSuite() (picr.SuiteID, bool)
}

type bindingAbsentReporter interface {
	bindingOfferAbsent() bool
}

func (t *Transport) observe(sconn sec.SecureConn) error {
	peerID := sconn.RemotePeer()
	verified := false
	if reporter, ok := sconn.(bindingReporter); ok {
		verified = reporter.bindingVerified()
	}
	var outcome picr.Outcome[peer.ID]
	if reporter, ok := sconn.(validatedSuiteReporter); ok {
		if suite, known := reporter.validatedSuite(); known {
			outcome = t.guard.observeBindingReport(sconn, t.inner.ID(), verified, SuiteRan(suite))
		} else {
			outcome = t.guard.observeBinding(sconn, t.inner.ID(), verified)
		}
	} else {
		outcome = t.guard.observeBinding(sconn, t.inner.ID(), verified)
	}
	if outcome.Verdict != picr.VerdictRefuse {
		t.guard.markObserved(sconn)
		return nil
	}
	_ = sconn.Close()
	return &RefusedError{
		Peer:     peerID,
		Protocol: t.inner.ID(),
		Outcome:  outcome,
	}
}

// SecurityConstructor is the constructor shape used by libp2p.Security
// for the standard Noise and TLS transports.
type SecurityConstructor func(protocol.ID, crypto.PrivKey, []tptu.StreamMuxer) (sec.SecureTransport, error)

type constructorImplementation uint8

const (
	constructorNoise constructorImplementation = iota
	constructorHybridNoise
	constructorTLS
)

var constructorProtocolImplementations = map[protocol.ID]constructorImplementation{
	noise.ID:                    constructorNoise,
	"/noise-mlkem768-hfs/0.1.0": constructorHybridNoise,
	"/noise-mlkem768-hfs/0.2.0": constructorHybridNoise,
	"/noise-mlkem768-hfs/0.3.0": constructorHybridNoise,
	libp2ptls.ID:                constructorTLS,
}

func validateConstructorProtocol(id protocol.ID, implementation constructorImplementation) error {
	protocolImplementation, ok := constructorProtocolImplementations[id]
	if !ok || protocolImplementation == implementation {
		return nil
	}
	return fmt.Errorf("picr constructor for %v cannot implement known protocol %q", implementation, id)
}

func (i constructorImplementation) String() string {
	switch i {
	case constructorNoise:
		return "Noise"
	case constructorHybridNoise:
		return "hybrid Noise"
	case constructorTLS:
		return "TLS"
	default:
		return "unknown"
	}
}

// TLSConstructor returns a go-libp2p security constructor for TLS wrapped
// by guard.
func TLSConstructor(guard *Guard) SecurityConstructor {
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		if err := validateConstructorProtocol(id, constructorTLS); err != nil {
			return nil, err
		}
		inner, err := libp2ptls.New(id, key, muxers)
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
}

// NoiseConstructor returns a go-libp2p security constructor for Noise
// wrapped by guard.
func NoiseConstructor(guard *Guard) SecurityConstructor {
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		if err := validateConstructorProtocol(id, constructorNoise); err != nil {
			return nil, err
		}
		inner, err := noise.New(id, key, muxers)
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
}
