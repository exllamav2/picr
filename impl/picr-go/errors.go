package picr

import (
	"errors"
	"fmt"
)

// Sentinel errors for use with errors.Is. The values carry no payload;
// the concrete error types below carry the same fields as the Rust
// error variants and can be recovered with errors.As.
var (
	ErrRegistryDuplicateSuite = errors.New("duplicate suite in registry")
	ErrRegistryLevelAboveMax  = errors.New("suite pq level above maximum")
	ErrUnknownSuite           = errors.New("suite is not in registry")

	ErrOfferTruncated            = errors.New("offer truncated")
	ErrOfferTrailingBytes        = errors.New("trailing bytes after offer")
	ErrOfferUnsupportedVersion   = errors.New("unsupported PICR version")
	ErrOfferNoSuites             = errors.New("offer lists no suites")
	ErrOfferTooManySuites        = errors.New("offer lists too many suites")
	ErrOfferDuplicateSuite       = errors.New("suite listed twice")
	ErrOfferMinPQLevelOutOfRange = errors.New("min pq level out of range")

	ErrInitiatorMalformed = errors.New("initiator offer malformed")
	ErrResponderMalformed = errors.New("responder offer malformed")
	ErrNoMutualSuite      = errors.New("no mutual suite meets both floors")
	ErrMismatch           = errors.New("negotiated suite mismatch")
	ErrInvalidRole        = errors.New("invalid role")

	ErrGlobalMinAboveMax = errors.New("global minimum pq level above maximum")
	ErrStaticPinAboveMax = errors.New("static pin level above maximum")
	ErrZeroMaxAge        = errors.New("max age must be above zero")
	ErrZeroCapacity      = errors.New("capacity must be above zero")
	ErrInvalidAction     = errors.New("invalid action")
	ErrNonReflexiveKey   = errors.New("pin store key type lacks reflexive equality")

	ErrPinSnapshotCorrupt            = errors.New("pin snapshot corrupt")
	ErrPinSnapshotUnsupportedVersion = errors.New("unsupported pin snapshot version")
	ErrPinSnapshotNotRegularFile     = errors.New("pin snapshot is not a regular file")
	ErrPinSnapshotTooLarge           = errors.New("pin snapshot is too large")
	ErrPinSnapshotChanged            = errors.New("pin snapshot was changed by another program")
)

// RegistryDuplicateSuiteError is returned when a registry table lists a
// suite id twice.
type RegistryDuplicateSuiteError struct {
	Suite SuiteID
}

func (e *RegistryDuplicateSuiteError) Error() string {
	return fmt.Sprintf("duplicate suite id 0x%04x", e.Suite)
}

func (e *RegistryDuplicateSuiteError) Is(target error) bool {
	return target == ErrRegistryDuplicateSuite
}

// RegistryLevelAboveMaxError is returned when a registry entry has a PQ
// level above MaxPQLevel.
type RegistryLevelAboveMaxError struct {
	Suite SuiteID
	Level uint8
}

func (e *RegistryLevelAboveMaxError) Error() string {
	return fmt.Sprintf("suite 0x%04x has pq_level %d > %d", e.Suite, e.Level, MaxPQLevel)
}

func (e *RegistryLevelAboveMaxError) Is(target error) bool {
	return target == ErrRegistryLevelAboveMax
}

// UnknownSuiteError is returned by CheckOwnOffer and Without for the
// first given suite the local registry does not know.
type UnknownSuiteError struct {
	Suite SuiteID
}

func (e *UnknownSuiteError) Error() string {
	return fmt.Sprintf("suite 0x%04x is not in registry", e.Suite)
}

func (e *UnknownSuiteError) Is(target error) bool {
	return target == ErrUnknownSuite
}

// OfferTruncatedError reports input that ends before the declared offer
// structure is complete.
type OfferTruncatedError struct{}

func (e *OfferTruncatedError) Error() string { return "offer truncated" }
func (e *OfferTruncatedError) Is(target error) bool {
	return target == ErrOfferTruncated
}

// OfferTrailingBytesError reports bytes after the declared suite list.
type OfferTrailingBytesError struct{}

func (e *OfferTrailingBytesError) Error() string { return "trailing bytes after offer" }
func (e *OfferTrailingBytesError) Is(target error) bool {
	return target == ErrOfferTrailingBytes
}

// OfferUnsupportedVersionError reports a version other than PICRVersion.
type OfferUnsupportedVersionError struct {
	Version uint16
}

func (e *OfferUnsupportedVersionError) Error() string {
	return fmt.Sprintf("unsupported PICR version %d", e.Version)
}

func (e *OfferUnsupportedVersionError) Is(target error) bool {
	return target == ErrOfferUnsupportedVersion
}

// OfferNoSuitesError reports an empty suite list.
type OfferNoSuitesError struct{}

func (e *OfferNoSuitesError) Error() string { return "offer lists no suites" }
func (e *OfferNoSuitesError) Is(target error) bool {
	return target == ErrOfferNoSuites
}

// OfferTooManySuitesError reports more than MaxSuites suite ids.
type OfferTooManySuitesError struct {
	Count int
}

func (e *OfferTooManySuitesError) Error() string {
	return fmt.Sprintf("offer lists %d suites, more than %d", e.Count, MaxSuites)
}

func (e *OfferTooManySuitesError) Is(target error) bool {
	return target == ErrOfferTooManySuites
}

// OfferDuplicateSuiteError reports a repeated suite id in one offer.
type OfferDuplicateSuiteError struct {
	Suite SuiteID
}

func (e *OfferDuplicateSuiteError) Error() string {
	return fmt.Sprintf("suite 0x%04x listed twice", e.Suite)
}

func (e *OfferDuplicateSuiteError) Is(target error) bool {
	return target == ErrOfferDuplicateSuite
}

// OfferMinPQLevelOutOfRangeError reports a floor above MaxPQLevel.
type OfferMinPQLevelOutOfRangeError struct {
	Level uint8
}

func (e *OfferMinPQLevelOutOfRangeError) Error() string {
	return fmt.Sprintf("min_pq_level %d above %d", e.Level, MaxPQLevel)
}

func (e *OfferMinPQLevelOutOfRangeError) Is(target error) bool {
	return target == ErrOfferMinPQLevelOutOfRange
}

// InitiatorMalformedError wraps the validation error in the initiator's
// offer. errors.Is and errors.As see the wrapped offer error as well.
type InitiatorMalformedError struct {
	Err error
}

func (e *InitiatorMalformedError) Error() string {
	return "initiator offer malformed: " + errorString(e.Err)
}

func (e *InitiatorMalformedError) Unwrap() error { return e.Err }
func (e *InitiatorMalformedError) Is(target error) bool {
	return target == ErrInitiatorMalformed
}

// ResponderMalformedError wraps the validation error in the responder's
// offer. errors.Is and errors.As see the wrapped offer error as well.
type ResponderMalformedError struct {
	Err error
}

func (e *ResponderMalformedError) Error() string {
	return "responder offer malformed: " + errorString(e.Err)
}

func (e *ResponderMalformedError) Unwrap() error { return e.Err }
func (e *ResponderMalformedError) Is(target error) bool {
	return target == ErrResponderMalformed
}

// NoMutualSuiteError reports that no suite is in both offers and at or
// above both minimum PQ levels.
type NoMutualSuiteError struct{}

func (e *NoMutualSuiteError) Error() string { return "no mutual suite meets both floors" }
func (e *NoMutualSuiteError) Is(target error) bool {
	return target == ErrNoMutualSuite
}

// MismatchError reports that the transport negotiated something other
// than the suite implied by the two authenticated offers.
type MismatchError struct {
	Expected SuiteID
	Actual   SuiteID
}

func (e *MismatchError) Error() string {
	return fmt.Sprintf("negotiated 0x%04x but the offers imply 0x%04x", e.Actual, e.Expected)
}

func (e *MismatchError) Is(target error) bool {
	return target == ErrMismatch
}

// InvalidRoleError reports a role other than RoleInitiator or
// RoleResponder. Rust cannot represent this state; Go can because Role
// is an integer type.
type InvalidRoleError struct {
	Role Role
}

func (e *InvalidRoleError) Error() string { return "invalid PICR role" }
func (e *InvalidRoleError) Is(target error) bool {
	return target == ErrInvalidRole
}

// GlobalMinAboveMaxError reports a global floor above MaxPQLevel.
type GlobalMinAboveMaxError struct {
	Level uint8
}

func (e *GlobalMinAboveMaxError) Error() string {
	return fmt.Sprintf("global_min_pq_level %d above %d", e.Level, MaxPQLevel)
}

func (e *GlobalMinAboveMaxError) Is(target error) bool {
	return target == ErrGlobalMinAboveMax
}

// StaticPinAboveMaxError reports a static pin level above MaxPQLevel.
type StaticPinAboveMaxError struct {
	Level uint8
}

func (e *StaticPinAboveMaxError) Error() string {
	return fmt.Sprintf("static pin level %d above %d", e.Level, MaxPQLevel)
}

func (e *StaticPinAboveMaxError) Is(target error) bool {
	return target == ErrStaticPinAboveMax
}

// ZeroMaxAgeError reports a zero max age.
type ZeroMaxAgeError struct{}

func (e *ZeroMaxAgeError) Error() string { return "max_age must be above zero" }
func (e *ZeroMaxAgeError) Is(target error) bool {
	return target == ErrZeroMaxAge
}

// ZeroCapacityError reports a zero or negative capacity.
type ZeroCapacityError struct{}

func (e *ZeroCapacityError) Error() string { return "capacity must be above zero" }
func (e *ZeroCapacityError) Is(target error) bool {
	return target == ErrZeroCapacity
}

// NonReflexiveKeyError reports a pin store key type whose values are
// not all equal to themselves. Go map lookup uses ==, and NaN != NaN,
// so a float or complex key would write records that no lookup could
// ever find. Rust cannot represent this state: Eq requires reflexive
// equality.
type NonReflexiveKeyError struct {
	Type string
}

func (e *NonReflexiveKeyError) Error() string {
	return "pin store key type " + e.Type + " lacks reflexive equality"
}

func (e *NonReflexiveKeyError) Is(target error) bool {
	return target == ErrNonReflexiveKey
}

// InvalidActionError reports an action outside ActionLog and
// ActionRefuse, including the unset zero value. Rust cannot represent
// this state; Go can because Action is an integer type.
type InvalidActionError struct {
	Field  string
	Action Action
}

func (e *InvalidActionError) Error() string {
	return e.Field + " must be ActionLog or ActionRefuse"
}

func (e *InvalidActionError) Is(target error) bool {
	return target == ErrInvalidAction
}

// PinSnapshotCorruptError reports a truncated, malformed, or logically
// impossible pin snapshot record.
type PinSnapshotCorruptError struct {
	Path   string
	Reason string
}

func (e *PinSnapshotCorruptError) Error() string {
	return "pin snapshot " + e.Path + " is corrupt: " + e.Reason
}

func (e *PinSnapshotCorruptError) Is(target error) bool {
	return target == ErrPinSnapshotCorrupt
}

// PinSnapshotUnsupportedVersionError reports a pin snapshot format
// version this implementation does not understand.
type PinSnapshotUnsupportedVersionError struct {
	Path    string
	Version uint32
}

func (e *PinSnapshotUnsupportedVersionError) Error() string {
	return fmt.Sprintf("pin snapshot %s uses unsupported format version %d", e.Path, e.Version)
}

func (e *PinSnapshotUnsupportedVersionError) Is(target error) bool {
	return target == ErrPinSnapshotUnsupportedVersion
}

// PinSnapshotNotRegularFileError reports a snapshot path that resolves to
// something other than a regular file when inspected through its open handle.
type PinSnapshotNotRegularFileError struct {
	Path string
}

func (e *PinSnapshotNotRegularFileError) Error() string {
	return "pin snapshot " + e.Path + " is not a regular file"
}

func (e *PinSnapshotNotRegularFileError) Is(target error) bool {
	return target == ErrPinSnapshotNotRegularFile
}

// PinSnapshotTooLargeError reports a snapshot or encoded snapshot above the
// 64 MiB format cap.
type PinSnapshotTooLargeError struct {
	Path string
	Size int64
}

func (e *PinSnapshotTooLargeError) Error() string {
	return fmt.Sprintf("pin snapshot %s is %d bytes, above the %d byte cap", e.Path, e.Size, MaxPinSnapshotBytes)
}

func (e *PinSnapshotTooLargeError) Is(target error) bool {
	return target == ErrPinSnapshotTooLarge
}

// PinSnapshotChangedError reports that the file no longer has the content of
// the stamp that was passed to SavePins. Nothing was written.
type PinSnapshotChangedError struct {
	Path string
}

func (e *PinSnapshotChangedError) Error() string {
	return "pin snapshot " + e.Path + " was changed by another program, so it was not overwritten"
}

func (e *PinSnapshotChangedError) Is(target error) bool {
	return target == ErrPinSnapshotChanged
}

func errorString(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}
