package picr

import (
	"errors"
	"testing"
)

// allSentinels lists every exported sentinel in errors.go. The exclusivity
// test checks each concrete error against all of them.
var allSentinels = []error{
	ErrRegistryDuplicateSuite,
	ErrRegistryLevelAboveMax,
	ErrUnknownSuite,
	ErrOfferTruncated,
	ErrOfferTrailingBytes,
	ErrOfferUnsupportedVersion,
	ErrOfferNoSuites,
	ErrOfferTooManySuites,
	ErrOfferDuplicateSuite,
	ErrOfferMinPQLevelOutOfRange,
	ErrInitiatorMalformed,
	ErrResponderMalformed,
	ErrNoMutualSuite,
	ErrMismatch,
	ErrInvalidRole,
	ErrGlobalMinAboveMax,
	ErrStaticPinAboveMax,
	ErrZeroMaxAge,
	ErrZeroCapacity,
	ErrInvalidAction,
	ErrNonReflexiveKey,
	ErrPinSnapshotCorrupt,
	ErrPinSnapshotUnsupportedVersion,
	ErrPinSnapshotNotRegularFile,
	ErrPinSnapshotTooLarge,
}

// leafErrors pairs each non-wrapping concrete error type with the single
// sentinel it must match. Wrapping errors are tested separately because
// they also match whatever they wrap.
func leafErrors() []struct {
	name string
	err  error
	want error
} {
	return []struct {
		name string
		err  error
		want error
	}{
		{"RegistryDuplicateSuite", &RegistryDuplicateSuiteError{Suite: GroupX25519}, ErrRegistryDuplicateSuite},
		{"RegistryLevelAboveMax", &RegistryLevelAboveMaxError{Suite: GroupMLKEM768, Level: 6}, ErrRegistryLevelAboveMax},
		{"UnknownSuite", &UnknownSuiteError{Suite: 0x9999}, ErrUnknownSuite},
		{"OfferTruncated", &OfferTruncatedError{}, ErrOfferTruncated},
		{"OfferTrailingBytes", &OfferTrailingBytesError{}, ErrOfferTrailingBytes},
		{"OfferUnsupportedVersion", &OfferUnsupportedVersionError{Version: 1}, ErrOfferUnsupportedVersion},
		{"OfferNoSuites", &OfferNoSuitesError{}, ErrOfferNoSuites},
		{"OfferTooManySuites", &OfferTooManySuitesError{Count: 65}, ErrOfferTooManySuites},
		{"OfferDuplicateSuite", &OfferDuplicateSuiteError{Suite: GroupX25519}, ErrOfferDuplicateSuite},
		{"OfferMinPQLevelOutOfRange", &OfferMinPQLevelOutOfRangeError{Level: 6}, ErrOfferMinPQLevelOutOfRange},
		{"NoMutualSuite", &NoMutualSuiteError{}, ErrNoMutualSuite},
		{"Mismatch", &MismatchError{Expected: GroupX25519, Actual: GroupMLKEM768}, ErrMismatch},
		{"InvalidRole", &InvalidRoleError{Role: Role(7)}, ErrInvalidRole},
		{"GlobalMinAboveMax", &GlobalMinAboveMaxError{Level: 6}, ErrGlobalMinAboveMax},
		{"StaticPinAboveMax", &StaticPinAboveMaxError{Level: 6}, ErrStaticPinAboveMax},
		{"ZeroMaxAge", &ZeroMaxAgeError{}, ErrZeroMaxAge},
		{"ZeroCapacity", &ZeroCapacityError{}, ErrZeroCapacity},
		{"NonReflexiveKey", &NonReflexiveKeyError{Type: "float64"}, ErrNonReflexiveKey},
		{"InvalidAction", &InvalidActionError{Field: "refuse", Action: Action(9)}, ErrInvalidAction},
		{"PinSnapshotCorrupt", &PinSnapshotCorruptError{Path: "pins.bin", Reason: "truncated"}, ErrPinSnapshotCorrupt},
		{"PinSnapshotUnsupportedVersion", &PinSnapshotUnsupportedVersionError{Path: "pins.bin", Version: 99}, ErrPinSnapshotUnsupportedVersion},
		{"PinSnapshotNotRegularFile", &PinSnapshotNotRegularFileError{Path: "pins.bin"}, ErrPinSnapshotNotRegularFile},
		{"PinSnapshotTooLarge", &PinSnapshotTooLargeError{Path: "pins.bin", Size: MaxPinSnapshotBytes + 1}, ErrPinSnapshotTooLarge},
	}
}

func TestLeafErrorsMatchOnlyTheirOwnSentinel(t *testing.T) {
	for _, tt := range leafErrors() {
		t.Run(tt.name, func(t *testing.T) {
			for _, sentinel := range allSentinels {
				got := errors.Is(tt.err, sentinel)
				want := sentinel == tt.want
				if got != want {
					t.Fatalf("errors.Is(%T, %v) = %v, want %v", tt.err, sentinel, got, want)
				}
			}
		})
	}
}

func TestWrappingErrorsMatchExactlyOuterAndInnerSentinels(t *testing.T) {
	tests := []struct {
		name  string
		err   error
		outer error
		inner error
	}{
		{
			name:  "initiator wraps no suites",
			err:   &InitiatorMalformedError{Err: &OfferNoSuitesError{}},
			outer: ErrInitiatorMalformed,
			inner: ErrOfferNoSuites,
		},
		{
			name:  "responder wraps truncation",
			err:   &ResponderMalformedError{Err: &OfferTruncatedError{}},
			outer: ErrResponderMalformed,
			inner: ErrOfferTruncated,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, sentinel := range allSentinels {
				got := errors.Is(tt.err, sentinel)
				want := sentinel == tt.outer || sentinel == tt.inner
				if got != want {
					t.Fatalf("errors.Is(%T, %v) = %v, want %v", tt.err, sentinel, got, want)
				}
			}
		})
	}
}

func TestWrapperWithNilInnerErrorIsSafe(t *testing.T) {
	err := &InitiatorMalformedError{}
	if got := err.Error(); got != "initiator offer malformed: <nil>" {
		t.Fatalf("Error() = %q", got)
	}
	if inner := errors.Unwrap(err); inner != nil {
		t.Fatalf("Unwrap() = %v, want nil", inner)
	}
	if !errors.Is(err, ErrInitiatorMalformed) {
		t.Fatal("nil-inner wrapper does not match its own sentinel")
	}
	if errors.Is(err, ErrOfferNoSuites) {
		t.Fatal("nil-inner wrapper matched an offer sentinel")
	}
}

func TestErrorMessagesCarryPayloadInExpectedOrder(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "mismatch prints actual before expected",
			err:  &MismatchError{Expected: GroupX25519, Actual: GroupMLKEM768},
			want: "negotiated 0x0201 but the offers imply 0x001d",
		},
		{
			name: "offer duplicate suite",
			err:  &OfferDuplicateSuiteError{Suite: GroupX25519},
			want: "suite 0x001d listed twice",
		},
		{
			name: "unsupported version",
			err:  &OfferUnsupportedVersionError{Version: 1},
			want: "unsupported PICR version 1",
		},
		{
			name: "too many suites",
			err:  &OfferTooManySuitesError{Count: 65},
			want: "offer lists 65 suites, more than 64",
		},
		{
			name: "min pq level above maximum",
			err:  &OfferMinPQLevelOutOfRangeError{Level: 6},
			want: "min_pq_level 6 above 5",
		},
		{
			name: "invalid action names the field",
			err:  &InvalidActionError{Field: "refuse", Action: Action(9)},
			want: "refuse must be ActionLog or ActionRefuse",
		},
		{
			name: "invalid role",
			err:  &InvalidRoleError{Role: Role(7)},
			want: "invalid PICR role",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Fatalf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestPinPolicyRejectsNegativeCapacityAsZeroCapacity(t *testing.T) {
	policy := DefaultPinPolicy()
	policy.Capacity = -1
	_, err := NewPinStore[string](policy)
	if !errors.Is(err, ErrZeroCapacity) {
		t.Fatalf("negative capacity error = %v, want %v", err, ErrZeroCapacity)
	}
}

func TestVerifyAsRejectsInvalidRoleWithTypedError(t *testing.T) {
	offer := NewOffer(0, []SuiteID{GroupX25519})
	for _, role := range []Role{Role(-1), Role(2), Role(7)} {
		_, err := VerifyAs(role, offer, offer, GroupX25519, StandardRegistry())
		if !errors.Is(err, ErrInvalidRole) {
			t.Fatalf("VerifyAs(role %d) error = %v, want %v", role, err, ErrInvalidRole)
		}
		var invalid *InvalidRoleError
		if !errors.As(err, &invalid) || invalid.Role != role {
			t.Fatalf("VerifyAs(role %d) payload = %#v", role, err)
		}
	}
}
