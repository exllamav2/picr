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
// only when picr.VerifyAs passes.

import (
	"errors"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

// ErrBindingVerify reports that a received picr_offer does not match the
// suite that ran (draft-v0.2 §5: a mismatch or NO_SUITE MUST abort). Errors
// from picr.VerifyAs are wrapped too, so errors.Is also matches picr-go's
// sentinels.
var ErrBindingVerify = errors.New("picr binding verification failed")

// verify runs draft-v0.2 §5 verify for this side on the peer's offer, which
// bindEDH.Received has just recorded. It returns true only when the check
// passes. When the suite that ran is unknown to the mapper, it returns false
// and no error. The session is then unbound, as in draft-v0.2 §7.2 rule 2.
func (e *bindEDH) verify() (bool, error) {
	if !e.suiteKnown {
		return false, nil
	}
	role := picr.RoleResponder
	if e.initiator {
		role = picr.RoleInitiator
	}
	if _, err := picr.VerifyAs(role, e.localOffer, e.offer, e.suite, e.registry); err != nil {
		return false, fmt.Errorf("%w: %w", ErrBindingVerify, err)
	}
	return true, nil
}
