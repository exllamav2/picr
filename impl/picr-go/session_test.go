package picr

import (
	"errors"
	"reflect"
	"testing"
)

// The initiator prefers the classical suite, so that suite must run.
var (
	evidenceInitiator = NewOffer(0, []SuiteID{GroupX25519, GroupX25519MLKEM768})
	evidenceResponder = NewOffer(0, []SuiteID{GroupX25519MLKEM768, GroupX25519})
)

func evidenceProof(t *testing.T) VerifiedBinding {
	t.Helper()
	binding, err := VerifyBinding(evidenceInitiator, evidenceResponder, GroupX25519, StandardRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return binding
}

func evidenceStore(t *testing.T, policy PinPolicy) *PinStore[string] {
	t.Helper()
	store, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func requireOutcome(t *testing.T, got Outcome[string], verdict Verdict, kinds ...EventKind) {
	t.Helper()
	events := make([]EventKind, len(got.Events))
	for i, event := range got.Events {
		events[i] = event.Kind
	}
	if got.Verdict != verdict || len(events) != len(kinds) || len(kinds) > 0 && !reflect.DeepEqual(events, kinds) {
		t.Fatalf("got %v %+v, want %v %+v", got.Verdict, events, verdict, kinds)
	}
}

func TestOnlyAPassingCheckGivesAProof(t *testing.T) {
	registry := StandardRegistry()
	var mismatch *MismatchError
	var role *InvalidRoleError
	noProof := func(binding VerifiedBinding, err error, target any) {
		t.Helper()
		if !errors.As(err, target) || binding != (VerifiedBinding{}) {
			t.Fatalf("got %+v, %v", binding, err)
		}
	}
	binding, err := VerifyBinding(evidenceInitiator, evidenceResponder, GroupX25519MLKEM768, registry)
	noProof(binding, err, &mismatch)
	binding, err = VerifyBindingAs(RoleResponder, evidenceInitiator, evidenceResponder, GroupX25519, registry)
	noProof(binding, err, &mismatch)
	binding, err = VerifyBindingAs(Role(7), evidenceInitiator, evidenceResponder, GroupX25519, registry)
	noProof(binding, err, &role)

	want := evidenceProof(t)
	if want.Suite() != GroupX25519 || !SessionBound(1, want).BindingVerified() {
		t.Fatalf("got the proof %+v", want)
	}
	for role, offers := range map[Role][2]Offer{
		RoleInitiator: {evidenceInitiator, evidenceResponder},
		RoleResponder: {evidenceResponder, evidenceInitiator},
	} {
		if got, err := VerifyBindingAs(role, offers[0], offers[1], GroupX25519, registry); err != nil || got != want {
			t.Fatalf("role %v: %+v, %v", role, got, err)
		}
		if got, err := VerifyAs(role, offers[0], offers[1], GroupX25519, registry); err != nil || got != GroupX25519 {
			t.Fatalf("role %v: %v, %v", role, got, err)
		}
	}
}

func TestSessionKinds(t *testing.T) {
	suite := GroupX25519MLKEM768
	for _, test := range []struct {
		name         string
		session      Session
		suite        SuiteID
		hasSuite     bool
		verified     bool
		unobservable bool
	}{
		{"bound", SessionBound(7, evidenceProof(t)), GroupX25519, true, true, false},
		{"unbound", SessionUnbound(7, &suite), GroupX25519MLKEM768, true, false, false},
		{"unbound without a suite", SessionUnbound(7, nil), 0, false, false, false},
		{"unobservable", SessionUnobservable(7), 0, false, false, true},
		// A host can always write VerifiedBinding{}.
		{"bound without a proof", SessionBound(7, VerifiedBinding{}), 0, false, false, false},
	} {
		// A session does not follow a later change of the variable.
		suite = 0xfe00
		got, hasSuite := test.session.Suite()
		if test.session.Time() != 7 || got != test.suite || hasSuite != test.hasSuite ||
			test.session.BindingVerified() != test.verified || test.session.Unobservable() != test.unobservable {
			t.Errorf("%s: %+v", test.name, test.session)
		}
	}
}

func TestEventsAndPinsHaveTheirOwnSuite(t *testing.T) {
	store := evidenceStore(t, DefaultPinPolicy())
	suite := GroupX25519MLKEM768
	session := SessionUnbound(1, &suite)
	first := store.Observe("a", session, StandardRegistry())
	*first.Events[0].Suite = 0xfe00
	second := store.Observe("b", session, StandardRegistry())
	if got := *second.Events[0].Suite; got != GroupX25519MLKEM768 {
		t.Fatalf("the second event has the suite %#04x", got)
	}
	for peer, pin := range store.Pins() {
		if *pin.LastSuite != GroupX25519MLKEM768 {
			t.Fatalf("the pin of %s has the suite %#04x", peer, *pin.LastSuite)
		}
	}
}

// A proof covers only the suites its offers list, not the earlier choice
// that led to them, so a bound session is compared with the level too.
func TestProofDoesNotExplainASuiteBelowTheLearnedPin(t *testing.T) {
	registry := StandardRegistry()
	store := evidenceStore(t, DefaultPinPolicy())
	store.Observe("peer", regressionSession(1, GroupX25519MLKEM768, false), registry)

	weakened := FindingEvent{Finding: SuiteWeakened{Pinned: 3, Actual: 0}, Action: ActionRefuse}
	requireOutcome(t, store.Observe("peer", regressionSession(2, GroupX25519, false), registry), VerdictRefuse, weakened)
	requireOutcome(t, store.Observe("peer", SessionBound(3, VerifiedBinding{}), registry), VerdictRefuse,
		FindingEvent{Finding: SuiteUnknown{}, Action: ActionLog}, weakened)
	requireOutcome(t, store.Observe("peer", SessionBound(4, evidenceProof(t)), registry), VerdictRefuse, weakened)
	if pin, ok := store.Pin("peer", 4); !ok || pin.Level != 3 || pin.Binding {
		t.Fatalf("got the pin %+v", pin)
	}
}

// The zero proof must not count for a registry that has a suite with the ID 0.
func TestNoProofIsNoEvidenceForSuiteZero(t *testing.T) {
	registry, err := NewSuiteRegistry([]SuiteEntry{{ID: 0, Info: HybridSuiteInfo(5)}})
	if err != nil {
		t.Fatal(err)
	}
	store := evidenceStore(t, DefaultPinPolicy())
	out := store.Observe("peer", SessionBound(1, VerifiedBinding{}), registry)
	requireOutcome(t, out, VerdictAccept, FindingEvent{Finding: SuiteUnknown{}, Action: ActionLog})
	if out.Events[0].Suite != nil || out.Events[0].BindingVerified || !store.IsEmpty() {
		t.Fatalf("got %+v and the pins %v", out.Events[0], store.Pins())
	}
}

func TestProofForASuiteThatTheRegistryDoesNotKnowIsNoBinding(t *testing.T) {
	narrow, err := NewSuiteRegistry([]SuiteEntry{{ID: GroupX25519, Info: ClassicalSuiteInfo()}})
	if err != nil {
		t.Fatal(err)
	}
	store := evidenceStore(t, DefaultPinPolicy())
	out := store.Observe("peer", SessionBound(1, proof(0xfe00)), narrow)
	requireOutcome(t, out, VerdictAccept, FindingEvent{Finding: SuiteUnknown{}, Action: ActionLog})
	if !store.IsEmpty() {
		t.Fatalf("got the pins %v", store.Pins())
	}
}

func TestSessionWithoutAnAuthenticatedPeerTouchesNoPeerState(t *testing.T) {
	registry := StandardRegistry()
	policy := DefaultPinPolicy()
	policy.GlobalMinPQLevel = 1
	policy.MaxAge = 10
	store := evidenceStore(t, policy)
	if err := store.SetStaticPin("peer", 5); err != nil {
		t.Fatal(err)
	}
	pin := Pin{Level: 4, Binding: true, LastRefreshed: 1}
	if !store.Restore("peer", pin) {
		t.Fatal("restore failed")
	}

	// The pin of the peer has expired at this time.
	requireOutcome(t, store.ObserveUnauthenticated("peer", regressionSession(20, GroupX25519MLKEM768, true), registry),
		VerdictAccept, Unauthenticated{})
	requireOutcome(t, store.ObserveUnauthenticated("peer", regressionSession(20, GroupX25519, true), registry),
		VerdictRefuse, FindingEvent{Finding: BelowGlobalFloor{Floor: 1, Actual: 0}, Action: ActionRefuse}, Unauthenticated{})
	requireOutcome(t, store.ObserveUnauthenticated("peer", SessionUnobservable(20), registry),
		VerdictRefuse, FindingEvent{Finding: SuiteUnknown{}, Action: ActionLog},
		FindingEvent{Finding: BelowGlobalFloor{Floor: 1, Actual: 0}, Action: ActionRefuse}, Unauthenticated{})
	if pins := store.Pins(); len(pins) != 1 || pins["peer"] != pin {
		t.Fatalf("got the pins %+v", pins)
	}
	requireOutcome(t, store.Observe("peer", regressionSession(5, GroupX25519MLKEM768, false), registry),
		VerdictRefuse, FindingEvent{Finding: BelowStaticPin{Pinned: 5, Actual: 3}, Action: ActionRefuse},
		FindingEvent{Finding: SuiteWeakened{Pinned: 4, Actual: 3}, Action: ActionRefuse},
		FindingEvent{Finding: BindingLost{}, Action: ActionLog})
}
