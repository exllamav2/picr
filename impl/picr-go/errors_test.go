package picr

import (
	"errors"
	"testing"
)

func TestTypedErrorsWorkWithErrorsIsAndAs(t *testing.T) {
	_, err := DecodeOffer([]byte{0, 2, 0, 1, 0})
	if err == nil {
		t.Fatal("decode unexpectedly succeeded")
	}
	if !errors.Is(err, ErrOfferTruncated) {
		t.Fatalf("errors.Is failed for %T", err)
	}
	var truncated *OfferTruncatedError
	if !errors.As(err, &truncated) {
		t.Fatalf("errors.As failed for %T", err)
	}

	bad := Offer{PICRVersion: PICRVersion, MinPQLevel: 0, Suites: []SuiteID{}}
	good := NewOffer(0, []SuiteID{GroupX25519})
	_, err = Expected(bad, good, StandardRegistry())
	if !errors.Is(err, ErrInitiatorMalformed) {
		t.Fatalf("errors.Is failed for malformed initiator: %T", err)
	}
	if !errors.Is(err, ErrOfferNoSuites) {
		t.Fatalf("wrapped offer error is not visible through errors.Is: %v", err)
	}
	var malformed *InitiatorMalformedError
	if !errors.As(err, &malformed) {
		t.Fatalf("errors.As failed for malformed initiator: %T", err)
	}
	var noSuites *OfferNoSuitesError
	if !errors.As(err, &noSuites) {
		t.Fatalf("errors.As does not reach wrapped offer error: %T", err)
	}

	policy := DefaultPinPolicy()
	policy.Capacity = 0
	_, err = NewPinStore[string](policy)
	if !errors.Is(err, ErrZeroCapacity) {
		t.Fatalf("errors.Is failed for config error: %T", err)
	}
	var zeroCapacity *ZeroCapacityError
	if !errors.As(err, &zeroCapacity) {
		t.Fatalf("errors.As failed for config error: %T", err)
	}
}

func TestRegistryErrorsCarryPayloads(t *testing.T) {
	entries := []SuiteEntry{
		{ID: GroupX25519, Info: ClassicalSuiteInfo()},
		{ID: GroupX25519, Info: ClassicalSuiteInfo()},
	}
	_, err := NewSuiteRegistry(entries)
	if !errors.Is(err, ErrRegistryDuplicateSuite) {
		t.Fatalf("duplicate registry error is not matched by errors.Is: %T", err)
	}
	var duplicate *RegistryDuplicateSuiteError
	if !errors.As(err, &duplicate) || duplicate.Suite != GroupX25519 {
		t.Fatalf("duplicate registry payload = %#v", err)
	}

	_, err = NewSuiteRegistry([]SuiteEntry{{ID: GroupMLKEM768, Info: PQOnlySuiteInfo(MaxPQLevel + 1)}})
	if !errors.Is(err, ErrRegistryLevelAboveMax) {
		t.Fatalf("level registry error is not matched by errors.Is: %T", err)
	}
	var aboveMax *RegistryLevelAboveMaxError
	if !errors.As(err, &aboveMax) || aboveMax.Suite != GroupMLKEM768 || aboveMax.Level != MaxPQLevel+1 {
		t.Fatalf("level registry payload = %#v", err)
	}

	err = StandardRegistry().CheckOwnOffer([]SuiteID{0x9999, GroupPrivateUseStart})
	var unknown *UnknownSuiteError
	if !errors.As(err, &unknown) || unknown.Suite != 0x9999 {
		t.Fatalf("check own offer payload = %#v", err)
	}
	if !errors.Is(err, ErrUnknownSuite) {
		t.Fatalf("unknown suite error is not matched by errors.Is: %T", err)
	}
	if err := StandardRegistry().CheckOwnOffer([]SuiteID{GroupX25519MLKEM768}); err != nil {
		t.Fatalf("known offer rejected: %v", err)
	}
}

func TestPinPolicyConfigErrorsCarryPayloads(t *testing.T) {
	policy := DefaultPinPolicy()
	policy.GlobalMinPQLevel = MaxPQLevel + 1
	_, err := NewPinStore[string](policy)
	if !errors.Is(err, ErrGlobalMinAboveMax) {
		t.Fatalf("global floor error is not matched by errors.Is: %T", err)
	}
	var global *GlobalMinAboveMaxError
	if !errors.As(err, &global) || global.Level != MaxPQLevel+1 {
		t.Fatalf("global floor payload = %#v", err)
	}

	policy = DefaultPinPolicy()
	policy.MaxAge = 0
	if _, err := NewPinStore[string](policy); !errors.Is(err, ErrZeroMaxAge) {
		t.Fatalf("zero max age error is not matched by errors.Is: %T", err)
	}

	store, err := NewPinStore[string](DefaultPinPolicy())
	if err != nil {
		t.Fatalf("default policy: %v", err)
	}
	err = store.SetStaticPin("peer", MaxPQLevel+1)
	if !errors.Is(err, ErrStaticPinAboveMax) {
		t.Fatalf("static pin error is not matched by errors.Is: %T", err)
	}
	var static *StaticPinAboveMaxError
	if !errors.As(err, &static) || static.Level != MaxPQLevel+1 {
		t.Fatalf("static pin payload = %#v", err)
	}
}
