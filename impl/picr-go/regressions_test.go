package picr

import "testing"

const (
	regressionClassical SuiteID = 0x001d
	regressionHybrid1   SuiteID = 0x0201
	regressionHybrid2   SuiteID = 0x0202
	regressionHybrid3   SuiteID = 0x11ec
	regressionHybrid5   SuiteID = 0x0205
	regressionPQ5       SuiteID = 0x0301
)

func regressionRegistry(t *testing.T) *SuiteRegistry {
	t.Helper()
	registry, err := NewSuiteRegistry([]SuiteEntry{
		{ID: regressionClassical, Info: ClassicalSuiteInfo()},
		{ID: regressionHybrid1, Info: HybridSuiteInfo(1)},
		{ID: regressionHybrid2, Info: HybridSuiteInfo(2)},
		{ID: regressionHybrid3, Info: HybridSuiteInfo(3)},
		{ID: regressionHybrid5, Info: HybridSuiteInfo(5)},
		{ID: regressionPQ5, Info: PQOnlySuiteInfo(5)},
	})
	if err != nil {
		t.Fatalf("registry: %v", err)
	}
	return registry
}

func suitePointer(suite SuiteID) *SuiteID {
	return &suite
}

func regressionSession(time Time, suite *SuiteID, authenticated bool, binding bool) Session {
	return Session{
		Time:                  time,
		IdentityAuthenticated: authenticated,
		Suite:                 suite,
		BindingVerified:       binding,
	}
}

func regressionPolicy(capacity int, maxAge Time) PinPolicy {
	policy := DefaultPinPolicy()
	policy.Capacity = capacity
	policy.MaxAge = maxAge
	return policy
}

func hasEventKind(events []AuditEvent[string], want EventKind) bool {
	for _, event := range events {
		if event.Kind == want {
			return true
		}
	}
	return false
}

func eventKinds(events []AuditEvent[string]) []EventKind {
	kinds := make([]EventKind, len(events))
	for i, event := range events {
		kinds[i] = event.Kind
	}
	return kinds
}

func equalEventKinds(got []EventKind, want ...EventKind) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func newRegressionStore(t *testing.T, policy PinPolicy) *PinStore[string] {
	t.Helper()
	store, err := NewPinStore[string](policy)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return store
}

func TestPurgeBoundCoversRestoredStaleRecord(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(1, 10))
	old := Pin{Level: 5, Binding: true, LastRefreshed: 0}
	if !store.Restore("old", old, 20) {
		t.Fatal("restore rejected the old record")
	}

	out := store.Observe("new", regressionSession(20, suitePointer(regressionHybrid5), true, true), registry)
	if !hasEventKind(out.Events, Expired{Level: 5, Binding: true}) {
		t.Fatalf("purge did not report expired old record: %#v", eventKinds(out.Events))
	}
	if hasEventKind(out.Events, StoreFull{}) {
		t.Fatalf("new peer was not pinned after purge: %#v", eventKinds(out.Events))
	}
	if _, ok := store.Pin("new", 20); !ok {
		t.Fatal("new peer has no live pin")
	}
}

func TestPurgeBoundIsRecomputedAfterPurge(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(2, 100))
	store.Observe("a", regressionSession(0, suitePointer(regressionHybrid5), true, true), registry)
	store.Observe("b", regressionSession(50, suitePointer(regressionHybrid5), true, true), registry)

	early := store.Observe("x", regressionSession(99, suitePointer(regressionHybrid5), true, true), registry)
	if !equalEventKinds(eventKinds(early.Events), StoreFull{}) {
		t.Fatalf("at time 99 events = %#v, want only StoreFull", eventKinds(early.Events))
	}

	first := store.Observe("c", regressionSession(100, suitePointer(regressionHybrid5), true, true), registry)
	if _, ok := store.Pin("a", 100); ok {
		t.Fatal("pin a is still live at time 100")
	}
	if _, ok := store.Pin("c", 100); !ok {
		t.Fatal("pin c is not live at time 100")
	}
	if hasEventKind(first.Events, StoreFull{}) {
		t.Fatalf("insert at time 100 unexpectedly hit StoreFull: %#v", eventKinds(first.Events))
	}

	mid := store.Observe("y", regressionSession(149, suitePointer(regressionHybrid5), true, true), registry)
	if !equalEventKinds(eventKinds(mid.Events), StoreFull{}) {
		t.Fatalf("at time 149 events = %#v, want only StoreFull", eventKinds(mid.Events))
	}

	second := store.Observe("d", regressionSession(150, suitePointer(regressionHybrid5), true, true), registry)
	if hasEventKind(second.Events, StoreFull{}) {
		t.Fatalf("insert at time 150 unexpectedly hit StoreFull: %#v", eventKinds(second.Events))
	}
	if _, ok := store.Pin("d", 150); !ok {
		t.Fatal("pin d is not live at time 150")
	}
}

func TestVerifyAsKeepsBothSidesOnSameExpectedSuite(t *testing.T) {
	registry := regressionRegistry(t)
	initiator := NewOffer(0, []SuiteID{regressionHybrid5, regressionHybrid3})
	responder := NewOffer(0, []SuiteID{regressionHybrid3, regressionHybrid5})

	if got, err := Verify(initiator, responder, regressionHybrid5, registry); err != nil || got != regressionHybrid5 {
		t.Fatalf("Verify initiator order = (%#06x, %v), want hybrid5 success", got, err)
	}
	if _, err := Verify(responder, initiator, regressionHybrid5, registry); err == nil {
		t.Fatal("Verify with reversed offers unexpectedly succeeded")
	} else {
		mismatch, ok := err.(*MismatchError)
		if !ok {
			t.Fatalf("Verify with reversed offers error = %T, want MismatchError", err)
		}
		if mismatch.Expected != regressionHybrid3 || mismatch.Actual != regressionHybrid5 {
			t.Fatalf("mismatch payload = (%#06x, %#06x), want (%#06x, %#06x)", mismatch.Expected, mismatch.Actual, regressionHybrid3, regressionHybrid5)
		}
	}

	if got, err := VerifyAs(RoleInitiator, initiator, responder, regressionHybrid5, registry); err != nil || got != regressionHybrid5 {
		t.Fatalf("VerifyAs initiator = (%#06x, %v), want hybrid5 success", got, err)
	}
	if got, err := VerifyAs(RoleResponder, responder, initiator, regressionHybrid5, registry); err != nil || got != regressionHybrid5 {
		t.Fatalf("VerifyAs responder = (%#06x, %v), want hybrid5 success", got, err)
	}
	if _, err := VerifyAs(Role(99), initiator, responder, regressionHybrid5, registry); err == nil {
		t.Fatal("VerifyAs with invalid role unexpectedly succeeded")
	}
}
