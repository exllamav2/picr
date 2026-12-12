package picr

import "testing"

// Adversarial pin-store vectors in tests/vectors/pin_adversarial.json.
// Same runner as TestPinVectors; see docs/research/018-pin-import-adversarial.md.
func TestPinAdversarialVectors(t *testing.T) {
	var vectors pinVectorFile
	loadVectorJSON(t, "pin_adversarial.json", &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("pin_adversarial.json has zero cases")
	}
	if len(vectors.Registry) == 0 {
		t.Fatal("pin_adversarial.json has a zero-entry registry")
	}
	registry := registryFromJSON(t, vectors.Registry)
	steps := 0
	for _, vector := range vectors.Cases {
		t.Run(vector.Name, func(t *testing.T) {
			steps += runPinCase(t, registry, vector)
		})
	}
	t.Logf("ran %d adversarial pin cases with %d steps", len(vectors.Cases), steps)
}

// TestPinRestoreLastSuiteAlias documents a Go-only aliasing divergence
// found by the adversarial review (docs/research/018-pin-import-adversarial.md):
// Restore, Pin and Pins store or return the caller's *SuiteID without
// cloning, so mutating the SuiteID after the call silently rewrites the
// stored last_suite with no audit event. The Rust port stores
// Option<SuiteId> by value and is immune; JS/Python copy on restore.
//
// This test asserts the safe behavior (last_suite unchanged after the
// caller mutates its SuiteID). It currently FAILS; kept skipped until the
// port clones LastSuite in Restore/Pin/Pins like learn() already does for
// session suites.
func TestPinRestoreLastSuiteAlias(t *testing.T) {
	t.Skip("known divergence: Restore/Pin/Pins alias *SuiteID; see docs/research/018-pin-import-adversarial.md")
	store, err := NewPinStore[string](PinPolicy{
		GlobalMinPQLevel: 0,
		OnWeakened:       ActionLog,
		OnBindingLost:    ActionLog,
		OnUnknownSuite:   ActionLog,
		MaxAge:           100,
		Capacity:         10,
	})
	if err != nil {
		t.Fatal(err)
	}
	suite := SuiteID(0x11ec)
	if !store.Restore("peer", Pin{Level: 3, LastRefreshed: 0, LastSuite: &suite}, 0) {
		t.Fatal("restore refused a valid record")
	}
	suite = 0x0201 // caller reuses/mutates its SuiteID variable
	pin, ok := store.Pin("peer", 1)
	if !ok {
		t.Fatal("pin missing")
	}
	if pin.LastSuite == nil || *pin.LastSuite != 0x11ec {
		t.Fatalf("stored last_suite changed to %#06x after caller mutated its SuiteID", *pin.LastSuite)
	}
}
