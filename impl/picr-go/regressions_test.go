package picr

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"testing"
)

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

// proof returns the proof that two peers with only this suite have verified it.
func proof(suite SuiteID) VerifiedBinding {
	registry, err := NewSuiteRegistry([]SuiteEntry{{ID: suite, Info: ClassicalSuiteInfo()}})
	if err != nil {
		panic(err)
	}
	offer := NewOffer(0, []SuiteID{suite})
	binding, err := VerifyBinding(offer, offer, suite, registry)
	if err != nil {
		panic(err)
	}
	return binding
}

func regressionSession(time Time, suite SuiteID, binding bool) Session {
	if binding {
		return SessionBound(time, proof(suite))
	}
	return SessionUnbound(time, &suite)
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

func TestDefaultPinnedWeakeningRefusesAndLogIsExplicitOptOut(t *testing.T) {
	registry := regressionRegistry(t)

	strict := newRegressionStore(t, DefaultPinPolicy())
	strict.Observe("peer", regressionSession(0, regressionHybrid3, false), registry)
	before, ok := strict.Pin("peer", 0)
	if !ok {
		t.Fatal("hybrid session did not create a pin")
	}
	refused := strict.Observe("peer", regressionSession(1, regressionClassical, false), registry)
	if refused.Verdict != VerdictRefuse {
		t.Fatalf("default weakened verdict = %v, want Refuse", refused.Verdict)
	}
	if !hasEventKind(refused.Events, FindingEvent{Finding: SuiteWeakened{Pinned: 3, Actual: 0}, Action: ActionRefuse}) {
		t.Fatalf("default weakened events lack SuiteWeakened/Refuse: %#v", eventKinds(refused.Events))
	}
	after, ok := strict.Pin("peer", 1)
	if !ok || after.Level != before.Level || after.Binding != before.Binding || after.LastRefreshed != before.LastRefreshed {
		t.Fatalf("refused session changed pin: before %#v after %#v ok %v", before, after, ok)
	}
	if (after.LastSuite == nil) != (before.LastSuite == nil) {
		t.Fatalf("refused session changed last-suite presence: before %#v after %#v", before, after)
	}
	if after.LastSuite != nil && *after.LastSuite != *before.LastSuite {
		t.Fatalf("refused session changed last suite: before %#v after %#v", before, after)
	}

	logPolicy := DefaultPinPolicy()
	logPolicy.OnWeakened = ActionLog
	logging := newRegressionStore(t, logPolicy)
	logging.Observe("peer", regressionSession(0, regressionHybrid3, false), registry)
	accepted := logging.Observe("peer", regressionSession(1, regressionClassical, false), registry)
	if accepted.Verdict != VerdictAccept {
		t.Fatalf("log opt-out weakened verdict = %v, want Accept", accepted.Verdict)
	}
	if !hasEventKind(accepted.Events, FindingEvent{Finding: SuiteWeakened{Pinned: 3, Actual: 0}, Action: ActionLog}) {
		t.Fatalf("log opt-out events lack SuiteWeakened/Log: %#v", eventKinds(accepted.Events))
	}
}

func TestMLKEM1024X448RaisesPinAndMLKEM512StaysRefused(t *testing.T) {
	registry := StandardRegistry()
	store := newRegressionStore(t, DefaultPinPolicy())

	store.Observe("peer", regressionSession(0, regressionHybrid3, false), registry)
	if pin, ok := store.Pin("peer", 0); !ok || pin.Level != 3 {
		t.Fatalf("X25519MLKEM768 did not pin level 3: %#v ok %v", pin, ok)
	}

	raised := store.Observe("peer", regressionSession(1, GroupMLKEM1024X448, false), registry)
	if raised.Verdict != VerdictAccept {
		t.Fatalf("MLKEM1024X448 verdict = %v, want Accept", raised.Verdict)
	}
	if !equalEventKinds(eventKinds(raised.Events), Raised{From: 3, To: 5}, SuiteChanged{From: regressionHybrid3}) {
		t.Fatalf("MLKEM1024X448 events = %#v, want Raised 3->5 then SuiteChanged", eventKinds(raised.Events))
	}
	if pin, ok := store.Pin("peer", 1); !ok || pin.Level != 5 {
		t.Fatalf("pin after MLKEM1024X448 = %#v ok %v, want level 5", pin, ok)
	}

	refused := store.Observe("peer", regressionSession(2, GroupSECP256R1MLKEM512, false), registry)
	if refused.Verdict != VerdictRefuse {
		t.Fatalf("SecP256r1MLKEM512 after level 5 verdict = %v, want Refuse", refused.Verdict)
	}
	if !hasEventKind(refused.Events, FindingEvent{Finding: SuiteWeakened{Pinned: 5, Actual: 1}, Action: ActionRefuse}) {
		t.Fatalf("SecP256r1MLKEM512 events lack SuiteWeakened/Refuse: %#v", eventKinds(refused.Events))
	}
}

func TestPurgeBoundCoversRestoredStaleRecord(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(1, 10))
	old := Pin{Level: 5, Binding: true, LastRefreshed: 0}
	if !store.Restore("old", old) {
		t.Fatal("restore rejected the old record")
	}

	out := store.Observe("new", regressionSession(20, regressionHybrid5, true), registry)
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
	store.Observe("a", regressionSession(0, regressionHybrid5, true), registry)
	store.Observe("b", regressionSession(50, regressionHybrid5, true), registry)

	early := store.Observe("x", regressionSession(99, regressionHybrid5, true), registry)
	if !equalEventKinds(eventKinds(early.Events), StoreFull{}) {
		t.Fatalf("at time 99 events = %#v, want only StoreFull", eventKinds(early.Events))
	}

	first := store.Observe("c", regressionSession(100, regressionHybrid5, true), registry)
	if _, ok := store.Pin("a", 100); ok {
		t.Fatal("pin a is still live at time 100")
	}
	if _, ok := store.Pin("c", 100); !ok {
		t.Fatal("pin c is not live at time 100")
	}
	if hasEventKind(first.Events, StoreFull{}) {
		t.Fatalf("insert at time 100 unexpectedly hit StoreFull: %#v", eventKinds(first.Events))
	}

	mid := store.Observe("y", regressionSession(149, regressionHybrid5, true), registry)
	if !equalEventKinds(eventKinds(mid.Events), StoreFull{}) {
		t.Fatalf("at time 149 events = %#v, want only StoreFull", eventKinds(mid.Events))
	}

	second := store.Observe("d", regressionSession(150, regressionHybrid5, true), registry)
	if hasEventKind(second.Events, StoreFull{}) {
		t.Fatalf("insert at time 150 unexpectedly hit StoreFull: %#v", eventKinds(second.Events))
	}
	if _, ok := store.Pin("d", 150); !ok {
		t.Fatal("pin d is not live at time 150")
	}
}

// Go walks a map in random order. With sixteen pins, a search that misses the
// next time a pin expires cannot pass by luck.
func TestFullStoreTakesANewPeerWheneverAPinExpires(t *testing.T) {
	const pins = 16
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(pins, 100))
	for i := range pins {
		store.Observe(fmt.Sprint("old ", i), regressionSession(Time(i), regressionHybrid5, true), registry)
	}
	for i := range pins {
		out := store.Observe(fmt.Sprint("new ", i), regressionSession(Time(100+i), regressionHybrid5, true), registry)
		if hasEventKind(out.Events, StoreFull{}) || !hasEventKind(out.Events, Expired{Level: 5, Binding: true}) {
			t.Fatalf("at %d the new peer got the events %#v; want a place that has expired", 100+i, eventKinds(out.Events))
		}
	}
}

func TestFullStoreIsNotSearchedBeforeAPinCanExpire(t *testing.T) {
	// Otherwise every new peer costs a look at every record.
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(2, 100))
	store.Observe("a", regressionSession(0, regressionHybrid5, true), registry)
	store.Observe("b", regressionSession(10, regressionHybrid5, true), registry)
	store.Observe("a", regressionSession(50, regressionHybrid5, true), registry)
	full := func(peer string, time Time) bool {
		out := store.Observe(peer, regressionSession(time, regressionHybrid5, true), registry)
		return hasEventKind(out.Events, StoreFull{})
	}
	// A search finds nothing at 105, and 110 as the next time.
	if !full("c", 105) || *store.noStaleBefore != 110 {
		t.Fatalf("after a search at 105 the next time is %d, want 110", *store.noStaleBefore)
	}
	// With a later time, the store does not even see that b has expired.
	*store.noStaleBefore = 112
	if !full("d", 111) {
		t.Fatal("the store searched its records before the next time")
	}
	if full("e", 112) {
		t.Fatal("the store did not search its records at the next time")
	}
	// A pin that never expires has no next time.
	forever := newRegressionStore(t, regressionPolicy(1, math.MaxUint64))
	forever.Observe("a", regressionSession(1, regressionHybrid5, true), registry)
	if *forever.noStaleBefore != math.MaxUint64 {
		t.Fatalf("a pin that never expires has the next time %d", *forever.noStaleBefore)
	}
}

// Review finding: a float64 or complex key compiles under `comparable`
// but NaN keys write records no lookup can read back. NewPinStore now
// rejects the float and complex kinds outright.
func TestNonReflexiveKeyTypesAreRejected(t *testing.T) {
	type namedFloat float64
	attempts := map[string]func() error{
		"float64":    func() error { _, err := NewPinStore[float64](DefaultPinPolicy()); return err },
		"float32":    func() error { _, err := NewPinStore[float32](DefaultPinPolicy()); return err },
		"complex64":  func() error { _, err := NewPinStore[complex64](DefaultPinPolicy()); return err },
		"complex128": func() error { _, err := NewPinStore[complex128](DefaultPinPolicy()); return err },
		"namedFloat": func() error { _, err := NewPinStore[namedFloat](DefaultPinPolicy()); return err },
	}
	for name, attempt := range attempts {
		err := attempt()
		if !errors.Is(err, ErrNonReflexiveKey) {
			t.Fatalf("%s key error = %v, want ErrNonReflexiveKey", name, err)
		}
		var typed *NonReflexiveKeyError
		if !errors.As(err, &typed) || typed.Type == "" {
			t.Fatalf("%s key error payload = %#v", name, err)
		}
	}
}

// Review finding: ClearStaticPin had no coverage at all. Clearing must
// remove the refusal for that peer only and must not touch other
// peers' static pins or learned pins.
func TestClearStaticPinRemovesOnlyThatPeersRefusal(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(100, 1_000))
	if err := store.SetStaticPin("pinned", 3); err != nil {
		t.Fatalf("set static pin: %v", err)
	}
	if err := store.SetStaticPin("other", 5); err != nil {
		t.Fatalf("set static pin: %v", err)
	}
	store.Observe("learned", regressionSession(0, regressionHybrid3, false), registry)

	refused := store.Observe("pinned", regressionSession(0, regressionClassical, false), registry)
	if refused.Verdict != VerdictRefuse {
		t.Fatalf("session below static pin verdict = %v, want Refuse", refused.Verdict)
	}
	if !hasEventKind(refused.Events, FindingEvent{Finding: BelowStaticPin{Pinned: 3, Actual: 0}, Action: ActionRefuse}) {
		t.Fatalf("events = %#v, want a BelowStaticPin refusal", eventKinds(refused.Events))
	}

	store.ClearStaticPin("pinned")
	accepted := store.Observe("pinned", regressionSession(1, regressionClassical, false), registry)
	if accepted.Verdict != VerdictAccept {
		t.Fatalf("after clear verdict = %v, want Accept", accepted.Verdict)
	}
	if got := store.RequiredPQLevel("pinned", 1); got != 0 {
		t.Fatalf("required level after clear = %d, want 0", got)
	}

	stillRefused := store.Observe("other", regressionSession(1, regressionHybrid3, false), registry)
	if stillRefused.Verdict != VerdictRefuse {
		t.Fatalf("other peer's static pin lost: verdict = %v, want Refuse", stillRefused.Verdict)
	}
	if got := store.RequiredPQLevel("other", 1); got != 5 {
		t.Fatalf("other peer required level = %d, want 5", got)
	}

	pin, ok := store.Pin("learned", 1)
	if !ok || pin.Level != 3 || pin.Binding || pin.LastRefreshed != 0 ||
		pin.LastSuite == nil || *pin.LastSuite != regressionHybrid3 {
		t.Fatalf("learned pin = %#v, %v, want level 3 record", pin, ok)
	}

	// Clearing a peer with no static pin is a no-op.
	store.ClearStaticPin("absent")
	store.ClearStaticPin("pinned")
	again := store.Observe("other", regressionSession(2, regressionHybrid3, false), registry)
	if again.Verdict != VerdictRefuse {
		t.Fatalf("other peer's static pin lost after no-op clears: verdict = %v, want Refuse", again.Verdict)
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

func TestSuiteInfoSaysWhichComponentsASuiteHas(t *testing.T) {
	for got, want := range map[SuiteInfo]SuiteInfo{
		ClassicalSuiteInfo(): {PQLevel: 0, Hybrid: false},
		HybridSuiteInfo(3):   {PQLevel: 3, Hybrid: true},
		PQOnlySuiteInfo(3):   {PQLevel: 3, Hybrid: false},
	} {
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
}

func TestNilRegistryKnowsNoSuite(t *testing.T) {
	var none *SuiteRegistry
	if info, ok := none.Get(GroupX25519); ok || info != (SuiteInfo{}) {
		t.Fatalf("got %+v, %t", info, ok)
	}
	if level, ok := none.PQLevel(GroupX25519); ok || level != 0 {
		t.Fatalf("got level %d, %t", level, ok)
	}
	var unknown *UnknownSuiteError
	if err := none.CheckOwnOffer([]SuiteID{GroupX25519}); !errors.As(err, &unknown) || unknown.Suite != GroupX25519 {
		t.Fatalf("got %v", err)
	}
}

func TestStandardRegistryExtensionRules(t *testing.T) {
	for _, info := range []SuiteInfo{ClassicalSuiteInfo(), HybridSuiteInfo(5)} {
		if _, err := StandardRegistryWith([]SuiteEntry{{ID: GroupX25519, Info: info}}); !errors.Is(err, ErrRegistryDuplicateSuite) {
			t.Fatalf("repeated standard id: %v", err)
		}
	}
	if GroupPrivateUseStart != 0xfe00 || GroupPrivateUseEnd != 0xfeff {
		t.Fatalf("private use is %#x to %#x", GroupPrivateUseStart, GroupPrivateUseEnd)
	}
	reg, err := StandardRegistryWith([]SuiteEntry{
		{ID: GroupPrivateUseStart, Info: HybridSuiteInfo(1)},
		{ID: GroupPrivateUseEnd, Info: PQOnlySuiteInfo(5)},
		{ID: 0x11f0, Info: HybridSuiteInfo(3)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.CheckOwnOffer([]SuiteID{GroupX25519, GroupPrivateUseStart, GroupPrivateUseEnd, 0x11f0}); err != nil {
		t.Fatal(err)
	}
	var unknown *UnknownSuiteError
	if err := reg.CheckOwnOffer([]SuiteID{GroupX25519, 0x9999, 0x9998}); !errors.As(err, &unknown) || unknown.Suite != 0x9999 {
		t.Fatalf("first unknown: %v", err)
	}
	for _, order := range [][]SuiteID{{GroupMLKEM768, 0x11f0}, {0x11f0, GroupMLKEM768}} {
		got, err := Expected(NewOffer(3, order), NewOffer(3, []SuiteID{order[1], order[0]}), reg)
		if err != nil || got != order[0] {
			t.Fatalf("order %v: got %d, %v", order, got, err)
		}
	}
}

func TestWithoutTakesOutTheGivenSuitesAndNothingElse(t *testing.T) {
	withdrawn := []SuiteID{GroupX25519MLKEM768, GroupPrivateUseStart}
	all, err := StandardRegistryWith([]SuiteEntry{{ID: GroupPrivateUseStart, Info: HybridSuiteInfo(1)}})
	if err != nil {
		t.Fatal(err)
	}
	rest, err := all.Without(withdrawn)
	if err != nil {
		t.Fatal(err)
	}
	for id := 0; id <= 0xffff; id++ {
		suite := SuiteID(id)
		want, known := all.Get(suite)
		if slices.Contains(withdrawn, suite) {
			if !known {
				t.Fatalf("the first table lost %#06x", suite)
			}
			want, known = SuiteInfo{}, false
		}
		if got, ok := rest.Get(suite); got != want || ok != known {
			t.Fatalf("%#06x: got (%+v, %t), want (%+v, %t)", suite, got, ok, want, known)
		}
	}

	// A wrong id must not pass in silence, also not next to a right one.
	var unknown *UnknownSuiteError
	if got, err := all.Without([]SuiteID{GroupPrivateUseStart, 0x9999, 0x7777}); got != nil ||
		!errors.As(err, &unknown) || unknown.Suite != 0x9999 {
		t.Fatalf("wrong id: %v, %v", got, err)
	}
	if got, err := rest.Without(withdrawn[1:]); got != nil ||
		!errors.As(err, &unknown) || unknown.Suite != GroupPrivateUseStart {
		t.Fatalf("second withdrawal: %v, %v", got, err)
	}

	var none *SuiteRegistry
	if got, err := none.Without(nil); err != nil || got == nil {
		t.Fatalf("nil registry: %v, %v", got, err)
	}
}

func TestPinPolicyReferenceDefaults(t *testing.T) {
	want := PinPolicy{GlobalMinPQLevel: 0, OnWeakened: ActionRefuse, OnBindingLost: ActionLog,
		OnUnknownSuite: ActionLog, MaxAge: 180 * 86400, Capacity: 100000}
	if got := DefaultPinPolicy(); got != want {
		t.Fatalf("defaults = %+v, want %+v", got, want)
	}
}

func TestUnobservableSessionHasNoClaims(t *testing.T) {
	store, err := NewPinStore[string](DefaultPinPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetStaticPin("p", 1); err != nil {
		t.Fatal(err)
	}
	out := store.Observe("p", SessionUnobservable(17), StandardRegistry())
	want := []EventKind{
		FindingEvent{Finding: SuiteUnknown{}, Action: ActionLog},
		FindingEvent{Finding: BelowStaticPin{Pinned: 1, Actual: 0}, Action: ActionRefuse},
		TransportUnobserved{},
	}
	if out.Verdict != VerdictRefuse || !store.IsEmpty() || len(out.Events) != len(want) {
		t.Fatalf("unexpected result: %+v, pins: %v", out, store.Pins())
	}
	for i, ev := range out.Events {
		if ev.Kind != want[i] || ev.Peer != "p" || ev.Time != 17 || ev.Suite != nil || ev.BindingVerified {
			t.Fatalf("event %d: %+v, want %v without claims", i, ev, want[i])
		}
	}
}

func TestStoreValueCopySharesPurgeBound(t *testing.T) {
	store, err := NewPinStore[string](regressionPolicy(1, 1))
	if err != nil {
		t.Fatal(err)
	}
	alias := *store
	if !alias.Restore("old", Pin{Level: 3, LastRefreshed: 1}) {
		t.Fatal("restore")
	}
	session := regressionSession(2, GroupX25519MLKEM768, false)
	out := store.Observe("new", session, StandardRegistry())
	if _, ok := alias.Pin("new", 2); !ok || store.Len() != 1 {
		t.Fatalf("stale peer blocked insertion: events=%+v pins=%+v", out.Events, store.Pins())
	}
}
