package picrlibp2p

// EXPERIMENTAL. This installs the negotiation check of spec/bp-c-libp2p.md
// (negotiation.go) in a libp2p host. It is not normative.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/insecure"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// negotiationTimeout limits the exchange when the context has no earlier
// deadline. go-libp2p gives its muxer negotiation the same time.
const negotiationTimeout = 60 * time.Second

// SecurityProtocol is one security protocol for Security.
type SecurityProtocol struct {
	ID protocol.ID
	// Constructor must be one of the constructors of this package, such as
	// TLSConstructor, for the same guard.
	Constructor SecurityConstructor
}

type securityConfig struct {
	protocols []SecurityProtocol
	required  bool
}

// SecurityOption configures Security.
type SecurityOption func(*securityConfig) error

// WithSecurityProtocols replaces the default list of TLS and then Noise. The
// first protocol is the most preferred one, so list post-quantum protocols
// first.
func WithSecurityProtocols(protocols ...SecurityProtocol) SecurityOption {
	return func(config *securityConfig) error {
		config.protocols = slices.Clone(protocols)
		return nil
	}
}

// RequireNegotiationCheck refuses every peer that does not run the check. Use
// it only when all peers of this host run it. Without it, such a peer is
// accepted as before and counted in GuardStats.NegotiationAbsent.
func RequireNegotiationCheck() SecurityOption {
	return func(config *securityConfig) error {
		config.required = true
		return nil
	}
}

// Security returns a libp2p option that installs the security protocols of a
// host, each wrapped by guard, together with the negotiation check of
// spec/bp-c-libp2p.md.
//
// The check runs inside the secured channel. Two peers that both run it
// refuse a connection when someone on the path changed their choice between
// TLS and Noise, also on first contact. Other peers keep working. A refusal
// is a NegotiationError.
//
// Security must be the only security option of the host. The check needs the
// complete list of protocols, so the host fails to start when another option
// adds one. The muxer is negotiated after the check, not inside the security
// handshake. This costs one round trip.
func Security(guard *Guard, options ...SecurityOption) libp2p.Option {
	return func(cfg *libp2p.Config) error {
		if guard == nil {
			return errors.New("picr guard must not be nil")
		}
		config := securityConfig{protocols: []SecurityProtocol{
			{ID: libp2ptls.ID, Constructor: TLSConstructor(guard)},
			{ID: noise.ID, Constructor: NoiseConstructor(guard)},
		}}
		for _, option := range options {
			if option == nil {
				continue
			}
			if err := option(&config); err != nil {
				return err
			}
		}
		check, err := newNegotiationCheck(config)
		if err != nil {
			return err
		}
		for _, entry := range config.protocols {
			var constructor SecurityConstructor = func(id protocol.ID, key crypto.PrivKey, _ []tptu.StreamMuxer) (sec.SecureTransport, error) {
				// The host builds its transports after it has applied every
				// option, so this sees options that follow Security too.
				if err := check.matchesHost(cfg); err != nil {
					return nil, err
				}
				return newCheckedTransport(entry, id, key, guard, check)
			}
			if err := libp2p.Security(string(entry.ID), constructor)(cfg); err != nil {
				return err
			}
		}
		return check.matchesHost(cfg)
	}
}

// newCheckedTransport builds one guarded transport and adds the check to it.
func newCheckedTransport(entry SecurityProtocol, id protocol.ID, key crypto.PrivKey, guard *Guard, check *negotiationCheck) (*Transport, error) {
	// No muxers: the check needs the peers to negotiate the muxer afterwards.
	inner, err := entry.Constructor(id, key, nil)
	if err != nil {
		return nil, err
	}
	transport, ok := inner.(*Transport)
	if !ok || transport == nil || transport.guard != guard {
		return nil, fmt.Errorf("picr constructor for %s does not return a transport wrapped by this guard", id)
	}
	if transport.ID() != entry.ID {
		return nil, fmt.Errorf("picr constructor for %s returns a transport for %s", entry.ID, transport.ID())
	}
	checked := *transport
	checked.negotiation = check
	return &checked, nil
}

// negotiationCheck is the part of the check that all transports of one host
// share.
type negotiationCheck struct {
	own      []protocol.ID
	required bool
	// frames holds the encoded message for each role.
	frames [2][]byte
}

func newNegotiationCheck(config securityConfig) (*negotiationCheck, error) {
	check := &negotiationCheck{required: config.required}
	for _, entry := range config.protocols {
		// An attacker could steer both peers to plaintext and forge the lists.
		if entry.ID == insecure.ID {
			return nil, fmt.Errorf("picr negotiation check: %s does not authenticate the peer", entry.ID)
		}
		if entry.Constructor == nil {
			return nil, fmt.Errorf("picr negotiation check: %q has no constructor", string(entry.ID))
		}
		check.own = append(check.own, entry.ID)
	}
	for _, role := range []negotiationRole{negotiationDialer, negotiationListener} {
		frame, err := encodeNegotiation(role, check.own)
		if err != nil {
			return nil, fmt.Errorf("picr negotiation check: %w", err)
		}
		check.frames[role] = frame
	}
	return check, nil
}

// matchesHost reports an error when the host has other security protocols
// than the ones that the check sends to the peer.
func (n *negotiationCheck) matchesHost(cfg *libp2p.Config) error {
	configured := make([]protocol.ID, 0, len(cfg.SecurityTransports))
	for _, entry := range cfg.SecurityTransports {
		configured = append(configured, entry.ID)
	}
	if !slices.Equal(configured, n.own) {
		return fmt.Errorf("picr negotiation check: the host has the security protocols %v, but Security installs %v; Security must be the only security option", configured, n.own)
	}
	return nil
}

// run performs the exchange on a new session of the transport for ran. It
// returns the connection for the muxer. It closes sconn on every error.
func (n *negotiationCheck) run(ctx context.Context, sconn sec.SecureConn, role negotiationRole, ran protocol.ID) (sec.SecureConn, bool, error) {
	result, err := n.exchange(ctx, sconn, role, ran)
	if err == nil && !result.verified && n.required {
		err = &NegotiationError{Kind: NegotiationAbsent}
	}
	if err != nil {
		_ = sconn.Close()
		var refused *NegotiationError
		if errors.As(err, &refused) {
			refused.Peer, refused.Ran = sconn.RemotePeer(), ran
			return nil, false, refused
		}
		return nil, false, fmt.Errorf("picr negotiation check with %s: %w", sconn.RemotePeer(), err)
	}
	if result.verified {
		return sconn, true, nil
	}
	return newReplayConn(sconn, result.unread), false, nil
}

func (n *negotiationCheck) exchange(ctx context.Context, sconn sec.SecureConn, role negotiationRole, ran protocol.ID) (negotiationResult, error) {
	if muxer := sconn.ConnState().StreamMultiplexer; muxer != "" {
		return negotiationResult{}, unexpectedFrame(fmt.Sprintf("the security handshake already selected the muxer %s", muxer))
	}
	deadline := time.Now().Add(negotiationTimeout)
	if limit, ok := ctx.Deadline(); ok && limit.Before(deadline) {
		deadline = limit
	}
	if err := sconn.SetDeadline(deadline); err != nil {
		return negotiationResult{}, err
	}
	// A cancelled context ends a blocked read or write.
	stop := context.AfterFunc(ctx, func() { _ = sconn.SetDeadline(time.Unix(1, 0)) })
	result, err := exchangeNegotiation(sconn, role, n.own, n.frames[role], ran)
	if !stop() {
		return negotiationResult{}, context.Cause(ctx)
	}
	if err != nil {
		return negotiationResult{}, err
	}
	return result, sconn.SetDeadline(time.Time{})
}
