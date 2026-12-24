package picrlibp2p

import (
	"errors"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

// The tests in this file prove requirements that spec/requirements.md lists
// without another test.

// TestBindNoiseRefusesAnOwnSuiteThatTheRegistryDoesNotKnow proves draft-v0.2
// §5: a host must not offer a suite that its own registry does not know.
func TestBindNoiseRefusesAnOwnSuiteThatTheRegistryDoesNotKnow(t *testing.T) {
	guard := newTestGuard(t, picr.DefaultPinPolicy())
	key := generateIdentity(t)
	const unknown picr.SuiteID = 0x9999

	offer := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519, unknown})
	_, err := BindNoiseConstructor(guard, offer)(noise.ID, key, nil)
	var unknownSuite *picr.UnknownSuiteError
	if !errors.As(err, &unknownSuite) || unknownSuite.Suite != unknown {
		t.Fatalf("got %v; want an UnknownSuiteError for %#04x", err, unknown)
	}

	known := picr.NewOffer(0, []picr.SuiteID{picr.GroupX25519})
	if _, err := BindNoiseConstructor(guard, known)(noise.ID, key, nil); err != nil {
		t.Fatalf("an offer of known suites was refused: %v", err)
	}
}
