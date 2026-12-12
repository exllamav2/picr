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

func newAliasTestStore(t *testing.T) *PinStore[string] {
	t.Helper()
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
	return store
}

func requireStoredSuite(t *testing.T, store *PinStore[string], peer string, want SuiteID) {
	t.Helper()
	pin, ok := store.Pin(peer, 1)
	if !ok {
		t.Fatal("pin missing")
	}
	if pin.LastSuite == nil {
		t.Fatalf("stored last_suite = nil, want %#06x", want)
	}
	if *pin.LastSuite != want {
		t.Fatalf("stored last_suite = %#06x, want %#06x", *pin.LastSuite, want)
	}
}

// TestPinLastSuiteAlias documents a Go-only aliasing divergence found by
// the adversarial review (docs/research/018-pin-import-adversarial.md):
// Restore stores the caller's *SuiteID, and Pin/Pins return pointers into
// live store state, so mutating a SuiteID after the call silently rewrites
// the stored last_suite with no audit event. learn() already clones suite
// ids on write (cloneSuiteID); these entry points do not. The Rust port
// stores Option<SuiteId> by value and is immune; JS copies on restore
// (copyPin) and Python's Pin is a frozen dataclass.
//
// Each arm asserts the safe behavior (stored last_suite unchanged after
// the caller mutates its SuiteID). They currently FAIL; the test stays
// skipped until the port clones LastSuite in Restore, Pin and Pins.
func TestPinLastSuiteAlias(t *testing.T) {
	t.Skip("known divergence: Restore/Pin/Pins alias *SuiteID; see docs/research/018-pin-import-adversarial.md")

	t.Run("restore_aliased_suite_id", func(t *testing.T) {
		store := newAliasTestStore(t)
		suite := SuiteID(0x11ec)
		if !store.Restore("peer", Pin{Level: 3, LastRefreshed: 0, LastSuite: &suite}, 0) {
			t.Fatal("restore refused a valid record")
		}
		suite = 0x0201 // caller reuses/mutates its SuiteID variable
		requireStoredSuite(t, store, "peer", 0x11ec)
	})

	t.Run("pin_getter_aliased_suite_id", func(t *testing.T) {
		store := newAliasTestStore(t)
		suite := SuiteID(0x11ec)
		if !store.Restore("peer", Pin{Level: 3, LastRefreshed: 0, LastSuite: &suite}, 0) {
			t.Fatal("restore refused a valid record")
		}
		pin, ok := store.Pin("peer", 1)
		if !ok || pin.LastSuite == nil {
			t.Fatal("pin missing")
		}
		*pin.LastSuite = 0x0201 // caller mutates through the getter
		requireStoredSuite(t, store, "peer", 0x11ec)
	})

	t.Run("pins_export_aliased_suite_id", func(t *testing.T) {
		store := newAliasTestStore(t)
		suite := SuiteID(0x11ec)
		if !store.Restore("peer", Pin{Level: 3, LastRefreshed: 0, LastSuite: &suite}, 0) {
			t.Fatal("restore refused a valid record")
		}
		exported := store.Pins()
		pin, ok := exported["peer"]
		if !ok || pin.LastSuite == nil {
			t.Fatal("exported pin missing")
		}
		*pin.LastSuite = 0x0201 // caller mutates through the export
		requireStoredSuite(t, store, "peer", 0x11ec)
	})
}
