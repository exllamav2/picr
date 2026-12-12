package picr

// Role is the side of the handshake this host played.
type Role int

const (
	RoleInitiator Role = iota
	RoleResponder
)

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

// Verify checks the transport's actual choice against Expected. It
// returns the verified suite on success.
//
// Arguments are always the initiator's offer first and the responder's
// offer second, whichever side calls it. Hosts should normally call
// VerifyAs, which takes the local role and orders them correctly.
func Verify(initiator, responder Offer, actual SuiteID, registry *SuiteRegistry) (SuiteID, error) {
	expected, err := Expected(initiator, responder, registry)
	if err != nil {
		return 0, err
	}
	if expected == actual {
		return expected, nil
	}
	return 0, &MismatchError{Expected: expected, Actual: actual}
}

// VerifyAs is Verify from one side's point of view. It takes this host's
// own offer and the peer's, and puts them in initiator, responder order.
func VerifyAs(role Role, local, remote Offer, actual SuiteID, registry *SuiteRegistry) (SuiteID, error) {
	switch role {
	case RoleInitiator:
		return Verify(local, remote, actual, registry)
	case RoleResponder:
		return Verify(remote, local, actual, registry)
	default:
		return 0, &InvalidRoleError{Role: role}
	}
}

func suiteIn(suites []SuiteID, needle SuiteID) bool {
	for _, suite := range suites {
		if suite == needle {
			return true
		}
	}
	return false
}
