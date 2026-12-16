package picr

import "testing"

// hasAnyFinding reports whether events contain any FindingEvent, whatever
// its finding.
func hasAnyFinding(events []AuditEvent[string]) bool {
	for _, event := range events {
		if _, ok := event.Kind.(FindingEvent); ok {
			return true
		}
	}
	return false
}

// Restore is documented as trusting its storage. These tests pin down what
// it does to a record that is already live, and to snapshots that are
// already expired. They use only fixed times, so they are deterministic.

func TestRestoreOverwritesLiveHigherPinWithoutLevelComparison(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(10, 100))
	out := store.Observe("p", regressionSession(10, suitePointer(regressionHybrid5), true, true), registry)
	if out.Verdict != VerdictAccept {
		t.Fatalf("seed verdict = %v, want Accept", out.Verdict)
	}
	if pin, ok := store.Pin("p", 20); !ok || pin.Level != 5 || !pin.Binding {
		t.Fatalf("seed pin = %#v, live=%v; want level 5 binding", pin, ok)
	}

	// A lower-level snapshot with an earlier LastRefreshed replaces the live
	// record outright. Restore does not compare levels, binding or times.
	if !store.Restore("p", Pin{Level: 1, Binding: false, LastRefreshed: 5}, 20) {
		t.Fatal("restore over a live pin was rejected")
	}
	pin, ok := store.Pin("p", 20)
	if !ok {
		t.Fatal("restored pin is not live")
	}
	if pin.Level != 1 || pin.Binding || pin.LastRefreshed != 5 {
		t.Fatalf("pin after overwrite = %#v, want level 1, no binding, LastRefreshed 5", pin)
	}
	if got := store.RequiredPQLevel("p", 20); got != 1 {
		t.Fatalf("RequiredPQLevel after overwrite = %d, want 1", got)
	}
	if store.BindingExpected("p", 20) {
		t.Fatal("binding still expected after overwrite cleared it")
	}
}

func TestRestoreLowerLevelDoesNotFlagLaterWeakenedSession(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(10, 100))
	store.Observe("p", regressionSession(10, suitePointer(regressionHybrid5), true, true), registry)

	if !store.Restore("p", Pin{Level: 1, LastRefreshed: 20}, 20) {
		t.Fatal("restore of lower level was rejected")
	}

	// The record was lowered, so an unbound session at level 1 is not a
	// SuiteWeakened finding. The lowered snapshot is trusted as written.
	out := store.Observe("p", regressionSession(30, suitePointer(regressionHybrid1), true, false), registry)
	if out.Verdict != VerdictAccept {
		t.Fatalf("verdict = %v, want Accept", out.Verdict)
	}
	if hasAnyFinding(out.Events) {
		t.Fatalf("unexpected finding after lowering restore: %#v", eventKinds(out.Events))
	}

	// Control: the same unbound level 1 session against an un-lowered pin
	// at level 5 is flagged, so the absence above comes from the restore.
	control := newRegressionStore(t, regressionPolicy(10, 100))
	control.Observe("q", regressionSession(10, suitePointer(regressionHybrid5), true, true), registry)
	ctl := control.Observe("q", regressionSession(30, suitePointer(regressionHybrid1), true, false), registry)
	if !hasAnyFinding(ctl.Events) {
		t.Fatalf("control session was not flagged: %#v", eventKinds(ctl.Events))
	}
}

func TestRestoreExpiredSnapshotIsStoredButNotLive(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(10, 100))

	// Age 99 is still live; age 100 is stale because expiry is age >= MaxAge.
	if !store.Restore("p", Pin{Level: 5, Binding: true, LastRefreshed: 0}, 99) {
		t.Fatal("restore of a live snapshot was rejected")
	}
	if _, ok := store.Pin("p", 99); !ok {
		t.Fatal("snapshot at age 99 should be live")
	}
	if _, ok := store.Pin("p", 100); ok {
		t.Fatal("snapshot at age 100 should be stale")
	}

	// Restoring an already-expired snapshot is accepted and stored. It is
	// not live, so it imposes no requirement and binds nothing.
	if !store.Restore("e", Pin{Level: 5, Binding: true, LastRefreshed: 0}, 200) {
		t.Fatal("restore of an expired snapshot was rejected")
	}
	if store.Len() != 2 {
		t.Fatalf("Len = %d, want 2 (expired record is kept until purge or observe)", store.Len())
	}
	if _, ok := store.Pin("e", 200); ok {
		t.Fatal("expired snapshot is live")
	}
	if got := store.RequiredPQLevel("e", 200); got != 0 {
		t.Fatalf("RequiredPQLevel for expired snapshot = %d, want 0", got)
	}
	if store.BindingExpected("e", 200) {
		t.Fatal("binding expected for expired snapshot")
	}

	// The next accepted observation reports the expiry, then replaces the
	// record with a fresh one at the session's level.
	out := store.Observe("e", regressionSession(200, suitePointer(regressionHybrid1), true, false), registry)
	if out.Verdict != VerdictAccept {
		t.Fatalf("verdict = %v, want Accept", out.Verdict)
	}
	if !hasEventKind(out.Events, Expired{Level: 5, Binding: true}) {
		t.Fatalf("expired snapshot not reported: %#v", eventKinds(out.Events))
	}
	if !hasEventKind(out.Events, FindingEvent{Finding: PostExpiryBelowPrior{Prior: 5, Actual: 1}, Action: ActionLog}) {
		t.Fatalf("expected PostExpiryBelowPrior on expired snapshot: %#v", eventKinds(out.Events))
	}
	pin, ok := store.Pin("e", 200)
	if !ok || pin.Level != 1 || pin.Binding {
		t.Fatalf("pin after post-expiry observe = %#v, live=%v; want level 1, no binding", pin, ok)
	}
}

func TestRestoreStaleSnapshotOverLivePinExpiresIt(t *testing.T) {
	registry := regressionRegistry(t)
	store := newRegressionStore(t, regressionPolicy(10, 100))
	store.Observe("p", regressionSession(150, suitePointer(regressionHybrid5), true, true), registry)
	if _, ok := store.Pin("p", 200); !ok {
		t.Fatal("seed pin should be live at 200")
	}

	// The stale snapshot overwrites the live record, so the peer is no longer
	// pinned at 200 even though the live record was refreshed at 150.
	if !store.Restore("p", Pin{Level: 1, LastRefreshed: 0}, 200) {
		t.Fatal("restore of stale snapshot over live pin was rejected")
	}
	if _, ok := store.Pin("p", 200); ok {
		t.Fatal("pin is live after restoring an expired snapshot over it")
	}
	if got := store.RequiredPQLevel("p", 200); got != 0 {
		t.Fatalf("RequiredPQLevel = %d, want 0 after stale overwrite", got)
	}
}
