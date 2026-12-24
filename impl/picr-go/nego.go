package picr

// Role is the side of the handshake this host played.
type Role int

const (
	RoleInitiator Role = iota
	RoleResponder
)

// VerifiedBinding is the proof that VerifyBinding or VerifyBindingAs succeeded,
// with the suite that it confirmed. Nothing else makes one. The zero value is
// no proof.
//
// It does not say for which connection the check ran. Use the proof only for the
// session of that connection.
type VerifiedBinding struct {
	suite    SuiteID
	verified bool
}

// Suite returns the suite that the check confirmed.
func (b VerifiedBinding) Suite() SuiteID {
	return b.suite
}

// Expected returns the suite negotiation must produce absent an
// attacker: the first suite in the initiator's order that the responder
// also offered and whose PQ level meets both peers' minimum.
func Expected(initiator, responder Offer, registry *SuiteRegistry) (SuiteID, error) {
	if err := initiator.Validate(); err != nil {
		return 0, &InitiatorMalformedError{Err: err}
	}
	if err := responder.Validate(); err != nil {
		return 0, &ResponderMalformedError{Err: err}
	}
	floor := initiator.MinPQLevel
	if responder.MinPQLevel > floor {
		floor = responder.MinPQLevel
	}
	for _, suite := range initiator.Suites {
		if !suiteIn(responder.Suites, suite) {
			continue
		}
		level, known := registry.PQLevel(suite)
		if known && level >= floor {
			return suite, nil
		}
	}
	return 0, &NoMutualSuiteError{}
}

// VerifyBinding checks the transport's actual choice against Expected and
// returns the proof for SessionBound.
//
// Arguments are always the initiator's offer first and the responder's
// offer second, whichever side calls it. Hosts should normally call
// VerifyBindingAs, which takes the local role and orders them correctly.
func VerifyBinding(initiator, responder Offer, actual SuiteID, registry *SuiteRegistry) (VerifiedBinding, error) {
	expected, err := Expected(initiator, responder, registry)
	if err != nil {
		return VerifiedBinding{}, err
	}
	if expected != actual {
		return VerifiedBinding{}, &MismatchError{Expected: expected, Actual: actual}
	}
	return VerifiedBinding{suite: expected, verified: true}, nil
}

// VerifyBindingAs is VerifyBinding from one side's point of view. It takes this
// host's own offer and the peer's, and puts them in initiator, responder order.
func VerifyBindingAs(role Role, local, remote Offer, actual SuiteID, registry *SuiteRegistry) (VerifiedBinding, error) {
	switch role {
	case RoleInitiator:
		return VerifyBinding(local, remote, actual, registry)
	case RoleResponder:
		return VerifyBinding(remote, local, actual, registry)
	default:
		return VerifiedBinding{}, &InvalidRoleError{Role: role}
	}
}

// Verify is VerifyBinding for a caller that needs only the suite.
func Verify(initiator, responder Offer, actual SuiteID, registry *SuiteRegistry) (SuiteID, error) {
	binding, err := VerifyBinding(initiator, responder, actual, registry)
	return binding.suite, err
}

// VerifyAs is VerifyBindingAs for a caller that needs only the suite.
func VerifyAs(role Role, local, remote Offer, actual SuiteID, registry *SuiteRegistry) (SuiteID, error) {
	binding, err := VerifyBindingAs(role, local, remote, actual, registry)
	return binding.suite, err
}

func suiteIn(suites []SuiteID, needle SuiteID) bool {
	for _, suite := range suites {
		if suite == needle {
			return true
		}
	}
	return false
}
