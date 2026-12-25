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

func TestConfigErrorsNameTheFieldAsInGo(t *testing.T) {
	store, err := NewPinStore[string](DefaultPinPolicy())
	if err != nil {
		t.Fatal(err)
	}
	changed := func(change func(*PinPolicy)) error {
		policy := DefaultPinPolicy()
		change(&policy)
		return policy.Validate()
	}
	for want, err := range map[string]error{
		"GlobalMinPQLevel 6 above 5":                   changed(func(p *PinPolicy) { p.GlobalMinPQLevel = 6 }),
		"MaxAge must be above zero":                    changed(func(p *PinPolicy) { p.MaxAge = 0 }),
		"Capacity must be above zero":                  changed(func(p *PinPolicy) { p.Capacity = 0 }),
		"OnWeakened must be ActionLog or ActionRefuse": changed(func(p *PinPolicy) { p.OnWeakened = ActionUnset }),
		"static pin level 6 above 5":                   store.SetStaticPin("peer", 6),
	} {
		if err == nil || err.Error() != want {
			t.Errorf("got %v, want %q", err, want)
		}
	}
	if err := changed(func(p *PinPolicy) { p.GlobalMinPQLevel = MaxPQLevel }); err != nil {
		t.Errorf("the highest level is refused as the global floor: %v", err)
	}
}

func TestZeroActionRejected(t *testing.T) {
	if ActionUnset == ActionLog || ActionUnset == ActionRefuse {
		t.Fatal("ActionUnset equals a usable action")
	}
	if validAction(ActionUnset) {
		t.Fatal("ActionUnset is a valid action")
	}
	if got := ActionUnset.String(); got != "Unset" {
		t.Fatalf("ActionUnset.String() = %q", got)
	}

	fields := []struct {
		name string
		set  func(*PinPolicy)
	}{
		{"OnWeakened", func(policy *PinPolicy) { policy.OnWeakened = ActionUnset }},
		{"OnBindingLost", func(policy *PinPolicy) { policy.OnBindingLost = ActionUnset }},
		{"OnUnknownSuite", func(policy *PinPolicy) { policy.OnUnknownSuite = ActionUnset }},
	}
	for _, tc := range fields {
		t.Run(tc.name, func(t *testing.T) {
			policy := DefaultPinPolicy()
			tc.set(&policy)
			if err := policy.Validate(); !errors.Is(err, ErrInvalidAction) {
				t.Fatalf("Validate error = %T %[1]v", err)
			}
			_, err := NewPinStore[string](policy)
			if !errors.Is(err, ErrInvalidAction) {
				t.Fatalf("NewPinStore error = %T %[1]v", err)
			}
			var invalid *InvalidActionError
			if !errors.As(err, &invalid) {
				t.Fatalf("zero action error type = %T", err)
			}
			if invalid.Field != tc.name || invalid.Action != ActionUnset {
				t.Fatalf("zero action payload = %#v", invalid)
			}
		})
	}

	literal := PinPolicy{
		GlobalMinPQLevel: 0,
		MaxAge:           100,
		Capacity:         10,
	}
	if _, err := NewPinStore[string](literal); !errors.Is(err, ErrInvalidAction) {
		t.Fatalf("zero-value literal error = %T %[1]v", err)
	}
}

func TestNamedPolicies(t *testing.T) {
	defaultPolicy := DefaultPinPolicy()
	if defaultPolicy.OnWeakened != ActionRefuse ||
		defaultPolicy.OnBindingLost != ActionLog ||
		defaultPolicy.OnUnknownSuite != ActionLog {
		t.Fatalf("DefaultPinPolicy actions changed: %#v", defaultPolicy)
	}
	if err := defaultPolicy.Validate(); err != nil {
		t.Fatalf("DefaultPinPolicy invalid: %v", err)
	}

	enforce := EnforcePolicy()
	if enforce != defaultPolicy {
		t.Fatalf("EnforcePolicy = %#v, want DefaultPinPolicy %#v", enforce, defaultPolicy)
	}
	if err := enforce.Validate(); err != nil {
		t.Fatalf("EnforcePolicy invalid: %v", err)
	}

	reportOnly := ReportOnlyPolicy()
	for field, action := range map[string]Action{
		"OnWeakened":     reportOnly.OnWeakened,
		"OnBindingLost":  reportOnly.OnBindingLost,
		"OnUnknownSuite": reportOnly.OnUnknownSuite,
	} {
		if action != ActionLog {
			t.Fatalf("ReportOnlyPolicy %s = %s", field, action)
		}
	}
	if err := reportOnly.Validate(); err != nil {
		t.Fatalf("ReportOnlyPolicy invalid: %v", err)
	}
	if reportOnly.GlobalMinPQLevel != defaultPolicy.GlobalMinPQLevel ||
		reportOnly.MaxAge != defaultPolicy.MaxAge ||
		reportOnly.Capacity != defaultPolicy.Capacity {
		t.Fatalf("ReportOnlyPolicy does not preserve non-action defaults: %#v", reportOnly)
	}

	for name, policy := range map[string]PinPolicy{
		"enforce":     enforce,
		"report_only": reportOnly,
	} {
		if _, err := NewPinStore[string](policy); err != nil {
			t.Fatalf("%s NewPinStore: %v", name, err)
		}
	}
}
