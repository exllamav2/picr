package picrlibp2p

// EXPERIMENTAL. Binding verification for the BP-T Noise profile of
// spec/bp-t-noise.md §3 and §4. It is not normative and is not part of
// draft-v0.2.
//
// Each side checks the peer's offer inside the handshake, in the early-data
// Received hook, against the suite the transport ran (draft-v0.2 §5 verify).
// The initiator checks message 2 before it writes message 3 (R3). A failed
// check returns an error from the hook, so the handshake aborts before any
// application data. The result is reported to the guard as binding verified
// only with the proof of picr.VerifyBindingAs.

import (
	"errors"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

// ErrBindingVerify reports that a received picr_offer does not match the
// suite that ran (draft-v0.2 §5: a mismatch or NO_SUITE MUST abort). Errors
// from picr.VerifyBindingAs are wrapped too, so errors.Is also matches picr-go's
// sentinels.
var ErrBindingVerify = errors.New("picr binding verification failed")

// ErrBindingSuite reports that the suite verify used differs from the suite
// the guard observes on the session, or that the session reports none. The
// handshake is refused, so verify and observe never disagree.
var ErrBindingSuite = errors.New("picr binding suite does not match the session")

// verify runs draft-v0.2 §5 verify for this side on the peer's offer, which
// bindEDH.Received has just recorded. It returns a proof only when the check
// passes. When the handshake suite is unknown (handshakeSuite), it returns the
// zero value and no error. That is the explicit unknown-suite state: the
// session is not binding-verified, as in draft-v0.2 §7.2 rule 2, and the
// handshake continues.
func (e *bindEDH) verify() (picr.VerifiedBinding, error) {
	if !e.suiteKnown {
		return picr.VerifiedBinding{}, nil
	}
	role := picr.RoleResponder
	if e.initiator {
		role = picr.RoleInitiator
	}
	proof, err := picr.VerifyBindingAs(role, e.localOffer, e.offer, e.suite, e.registry)
	if err != nil {
		return picr.VerifiedBinding{}, fmt.Errorf("%w: %w", ErrBindingVerify, err)
	}
	return proof, nil
}
