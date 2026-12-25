package picrlibp2p

import (
	"errors"
	"fmt"
	"slices"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/insecure"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"go.uber.org/fx"
)

// Protect returns a libp2p option with which guard judges every connection of a
// host. It must be the last option:
//
//	h, err := libp2p.New(
//		// … your other options …
//		picrlibp2p.Protect(guard),
//	)
//
// It wraps every security protocol of the host and keeps their order. A host
// without a security option gets those of libp2p.DefaultSecurity, which are TLS
// and then Noise. It also installs the Gater, for QUIC, WebTransport and WebRTC.
// The gater that the host already has is asked after the guard.
//
// The host does not start when Protect cannot do that:
//   - It has libp2p.NoSecurity or plaintext, which do not prove who the peer is.
//   - The constructor of a protocol has a type that Protect does not know. It
//     knows those of tls.New, noise.New and SecurityConstructor.
//   - A later option adds a security protocol or changes the gater.
//
// What this package has made for the same guard stays as it is. So Protect also
// works after Security, TLSConstructor or NewGater.
func Protect(guard *Guard) libp2p.Option {
	return func(cfg *libp2p.Config) error {
		if len(cfg.SecurityTransports) == 0 {
			// This fails after libp2p.NoSecurity.
			if err := libp2p.DefaultSecurity(cfg); err != nil {
				return err
			}
		}
		// The list can belong to the program, which may use it for another host.
		protocols := slices.Clone(cfg.SecurityTransports)
		for i, entry := range protocols {
			constructor, err := protectConstructor(guard, entry.ID, entry.Constructor)
			if err != nil {
				return err
			}
			protocols[i].Constructor = constructor
		}
		gater, err := protectGater(guard, cfg.ConnectionGater)
		if err != nil {
			return err
		}
		cfg.SecurityTransports = protocols
		cfg.ConnectionGater = gater
		// fx calls this after the last option and before it builds the host.
		check := func() error { return checkProtected(cfg, gater) }
		return libp2p.WithFxOption(fx.Module("picr", fx.Invoke(check)))(cfg)
	}
}

// protectedConstructor is the type of the constructors that Protect installs.
// Nothing else has it, so checkProtected finds every other constructor.
type protectedConstructor SecurityConstructor

// constructorOf is the signature of tls.New and noise.New, which return their
// own types.
type constructorOf[T sec.SecureTransport] = func(protocol.ID, crypto.PrivKey, []tptu.StreamMuxer) (T, error)

func protectConstructor(guard *Guard, id protocol.ID, constructor any) (protectedConstructor, error) {
	if id == insecure.ID {
		return nil, fmt.Errorf("picr cannot protect a host with %s: it does not authenticate the peer", id)
	}
	switch build := constructor.(type) {
	case constructorOf[*libp2ptls.Transport]:
		return protectBuilt(guard, build), nil
	case constructorOf[*noise.Transport]:
		return protectBuilt(guard, build), nil
	case constructorOf[*Transport]:
		return protectBuilt(guard, build), nil
	case constructorOf[sec.SecureTransport]:
		return protectBuilt(guard, build), nil
	case SecurityConstructor:
		return protectBuilt(guard, build), nil
	case protectedConstructor:
		return protectBuilt(guard, build), nil
	}
	return nil, fmt.Errorf("picr cannot wrap the security protocol %q: its constructor is a %T; use a picrlibp2p.SecurityConstructor", id, constructor)
}

// protectBuilt wraps what build returns.
func protectBuilt[T sec.SecureTransport](guard *Guard, build constructorOf[T]) protectedConstructor {
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		inner, err := build(id, key, muxers)
		if err != nil {
			return nil, err
		}
		switch any(inner).(type) {
		case *libp2ptls.Transport:
			err = validateConstructorProtocol(id, constructorTLS)
		case *noise.Transport, *noise.SessionTransport:
			err = validateConstructorProtocol(id, constructorNoise)
		case *insecure.Transport:
			err = fmt.Errorf("picr cannot wrap the plaintext transport for %s: it does not authenticate the peer", id)
		}
		if err != nil {
			return nil, err
		}
		return NewTransport(inner, guard)
	}
}

// protectGater puts guard in front of the gater that the host has. It never
// puts the same guard there twice, because that would judge a session twice.
func protectGater(guard *Guard, current connmgr.ConnectionGater) (*Gater, error) {
	gater, ok := current.(*Gater)
	if !ok {
		return NewGater(guard, current)
	}
	if gater == nil || gater.guard != guard {
		return nil, errors.New("picr gater of the host does not belong to this guard")
	}
	return gater, nil
}

// checkProtected reports an error when an option after Protect has undone a
// part of it.
func checkProtected(cfg *libp2p.Config, gater *Gater) error {
	changed := ""
	for _, entry := range cfg.SecurityTransports {
		if _, ok := entry.Constructor.(protectedConstructor); !ok {
			changed = fmt.Sprintf("added the security protocol %q", entry.ID)
		}
	}
	switch {
	case cfg.Insecure:
		changed = "turned security off"
	case cfg.ConnectionGater != connmgr.ConnectionGater(gater):
		changed = "changed the connection gater"
	}
	if changed != "" {
		return fmt.Errorf("picr: an option after Protect %s; Protect must be the last option", changed)
	}
	return nil
}
