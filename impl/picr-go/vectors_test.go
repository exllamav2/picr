package picr

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"testing"
)

const vectorDir = "../../tests/vectors"

func loadVectorJSON(t *testing.T, name string, target any) {
	t.Helper()
	path := filepath.Join(vectorDir, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func parseSuiteID(t *testing.T, value string) SuiteID {
	t.Helper()
	if len(value) != 6 || value[:2] != "0x" {
		t.Fatalf("bad suite id %q", value)
	}
	for _, c := range value[2:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			t.Fatalf("bad suite id %q", value)
		}
	}
	n, err := strconv.ParseUint(value[2:], 16, 16)
	if err != nil {
		t.Fatalf("bad suite id %q: %v", value, err)
	}
	return SuiteID(n)
}

func parseSuiteList(t *testing.T, values []string) []SuiteID {
	t.Helper()
	out := make([]SuiteID, len(values))
	for i, value := range values {
		out[i] = parseSuiteID(t, value)
	}
	return out
}

type registryEntryJSON struct {
	ID      string `json:"id"`
	PQLevel uint8  `json:"pq_level"`
	Hybrid  bool   `json:"hybrid"`
}

func registryFromJSON(t *testing.T, entries []registryEntryJSON) *SuiteRegistry {
	t.Helper()
	suites := make([]SuiteEntry, len(entries))
	for i, entry := range entries {
		info := PQOnlySuiteInfo(entry.PQLevel)
		if entry.Hybrid {
			info = HybridSuiteInfo(entry.PQLevel)
		}
		suites[i] = SuiteEntry{ID: parseSuiteID(t, entry.ID), Info: info}
	}
	registry, err := NewSuiteRegistry(suites)
	if err != nil {
		t.Fatalf("invalid registry vector: %v", err)
	}
	return registry
}

func vectorRegistry(t *testing.T) *SuiteRegistry {
	t.Helper()
	var entries []registryEntryJSON
	loadVectorJSON(t, "registry.json", &entries)
	if len(entries) == 0 {
		t.Fatal("registry.json has zero entries")
	}
	return registryFromJSON(t, entries)
}

type offerErrorJSON struct {
	Kind    string  `json:"kind"`
	Version *uint16 `json:"version"`
	Level   *uint8  `json:"level"`
	Count   *int    `json:"count"`
	Suite   *string `json:"suite"`
}

func checkOfferError(t *testing.T, spec offerErrorJSON, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected offer error %s, got success", spec.Kind)
	}

	var sentinel error
	switch spec.Kind {
	case "Truncated":
		sentinel = ErrOfferTruncated
		var target *OfferTruncatedError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
	case "TrailingBytes":
		sentinel = ErrOfferTrailingBytes
		var target *OfferTrailingBytesError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
	case "UnsupportedVersion":
		sentinel = ErrOfferUnsupportedVersion
		var target *OfferUnsupportedVersionError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		if spec.Version == nil || target.Version != *spec.Version {
			t.Fatalf("unsupported version payload = %d, want %v", target.Version, spec.Version)
		}
	case "NoSuites":
		sentinel = ErrOfferNoSuites
		var target *OfferNoSuitesError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
	case "TooManySuites":
		sentinel = ErrOfferTooManySuites
		var target *OfferTooManySuitesError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		if spec.Count == nil || target.Count != *spec.Count {
			t.Fatalf("too many suites payload = %d, want %v", target.Count, spec.Count)
		}
	case "DuplicateSuite":
		sentinel = ErrOfferDuplicateSuite
		var target *OfferDuplicateSuiteError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		if spec.Suite == nil || target.Suite != parseSuiteID(t, *spec.Suite) {
			t.Fatalf("duplicate suite payload = %#06x, want %v", target.Suite, spec.Suite)
		}
	case "MinPqLevelOutOfRange":
		sentinel = ErrOfferMinPQLevelOutOfRange
		var target *OfferMinPQLevelOutOfRangeError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		if spec.Level == nil || target.Level != *spec.Level {
			t.Fatalf("min pq level payload = %d, want %v", target.Level, spec.Level)
		}
	default:
		t.Fatalf("unknown offer error kind %q", spec.Kind)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(%T, %v) is false", err, sentinel)
	}
}

type offerVectorFile struct {
	Encode []struct {
		Name       string         `json:"name"`
		Version    uint16         `json:"version"`
		MinPQLevel uint8          `json:"min_pq_level"`
		Suites     []string       `json:"suites"`
		Hex        *string        `json:"hex"`
		Error      offerErrorJSON `json:"error"`
	} `json:"encode"`
	DecodeReject []struct {
		Name  string         `json:"name"`
		Hex   string         `json:"hex"`
		Error offerErrorJSON `json:"error"`
	} `json:"decode_reject"`
}

func TestOfferEncodeVectors(t *testing.T) {
	var vectors offerVectorFile
	loadVectorJSON(t, "offer.json", &vectors)
	if len(vectors.Encode) == 0 {
		t.Fatal("offer.json has zero encode cases")
	}
	for _, vector := range vectors.Encode {
		t.Run(vector.Name, func(t *testing.T) {
			offer := Offer{
				PICRVersion: vector.Version,
				MinPQLevel:  vector.MinPQLevel,
				Suites:      parseSuiteList(t, vector.Suites),
			}
			encoded, err := offer.Encode()
			if vector.Hex != nil {
				if err != nil {
					t.Fatalf("Encode returned %v, want hex", err)
				}
				want, decodeErr := hex.DecodeString(*vector.Hex)
				if decodeErr != nil {
					t.Fatalf("bad vector hex: %v", decodeErr)
				}
				if !reflect.DeepEqual(encoded, want) {
					t.Fatalf("Encode = %x, want %x", encoded, want)
				}
				decoded, decodeErr := DecodeOffer(want)
				if decodeErr != nil {
					t.Fatalf("DecodeOffer(valid encoding) returned %v", decodeErr)
				}
				if !reflect.DeepEqual(decoded, offer) {
					t.Fatalf("DecodeOffer(valid encoding) = %#v, want %#v", decoded, offer)
				}
			}
			if vector.Error.Kind != "" {
				if err == nil {
					t.Fatalf("Encode succeeded, want error %s", vector.Error.Kind)
				}
				checkOfferError(t, vector.Error, err)
			}
			if vector.Hex == nil && vector.Error.Kind == "" {
				t.Fatal("case has neither hex nor error")
			}
		})
	}
	t.Logf("ran %d offer encode cases", len(vectors.Encode))
}

func TestOfferDecodeRejectVectors(t *testing.T) {
	var vectors offerVectorFile
	loadVectorJSON(t, "offer.json", &vectors)
	if len(vectors.DecodeReject) == 0 {
		t.Fatal("offer.json has zero decode_reject cases")
	}
	for _, vector := range vectors.DecodeReject {
		t.Run(vector.Name, func(t *testing.T) {
			buf, err := hex.DecodeString(vector.Hex)
			if err != nil {
				t.Fatalf("bad vector hex: %v", err)
			}
			_, decodeErr := DecodeOffer(buf)
			checkOfferError(t, vector.Error, decodeErr)
		})
	}
	t.Logf("ran %d offer decode reject cases", len(vectors.DecodeReject))
}

func TestRegistryVector(t *testing.T) {
	registry := vectorRegistry(t)
	checks := []struct {
		suite SuiteID
		level uint8
		known bool
	}{
		{0x001d, 0, true},
		{0x11ec, 3, true},
		{0x0301, 5, true},
	}
	for _, check := range checks {
		level, known := registry.PQLevel(check.suite)
		if known != check.known || level != check.level {
			t.Fatalf("PQLevel(%#06x) = (%d, %v), want (%d, %v)", check.suite, level, known, check.level, check.known)
		}
	}
	info, ok := registry.Get(0x11ec)
	if !ok || info != HybridSuiteInfo(3) {
		t.Fatalf("Get(0x11ec) = (%v, %v), want hybrid level 3", info, ok)
	}
	info, ok = registry.Get(0x0301)
	if !ok || info != PQOnlySuiteInfo(5) {
		t.Fatalf("Get(0x0301) = (%v, %v), want pq-only level 5", info, ok)
	}
}

type standardRegistryJSON struct {
	Version uint16              `json:"version"`
	Suites  []registryEntryJSON `json:"suites"`
}

func TestStandardRegistryVector(t *testing.T) {
	var data standardRegistryJSON
	loadVectorJSON(t, "standard_registry.json", &data)
	if len(data.Suites) == 0 {
		t.Fatal("standard_registry.json has zero suites")
	}
	if data.Version != StandardRegistryVersion {
		t.Fatalf("standard registry version = %d, want %d", data.Version, StandardRegistryVersion)
	}
	standard := StandardRegistry()
	listed := registryFromJSON(t, data.Suites)
	count := 0
	for id := 0; id <= 0xffff; id++ {
		suite := SuiteID(id)
		standardInfo, standardOK := standard.Get(suite)
		listedInfo, listedOK := listed.Get(suite)
		if standardOK != listedOK || standardInfo != listedInfo {
			t.Fatalf("suite %#06x: standard = (%v, %v), listed = (%v, %v)", suite, standardInfo, standardOK, listedInfo, listedOK)
		}
		if standardOK {
			count++
		}
	}
	if count != len(data.Suites) {
		t.Fatalf("standard registry has %d entries, vector lists %d", count, len(data.Suites))
	}
}

type negoOfferJSON struct {
	MinPQLevel uint8    `json:"min_pq_level"`
	Suites     []string `json:"suites"`
}

type negoErrorJSON struct {
	Kind     string         `json:"kind"`
	Expected string         `json:"expected"`
	Actual   string         `json:"actual"`
	Error    offerErrorJSON `json:"error"`
}

type negoResultJSON struct {
	OK    *string       `json:"ok"`
	Error negoErrorJSON `json:"error"`
}

type negoVectorFile struct {
	Expected []struct {
		Name      string         `json:"name"`
		Initiator negoOfferJSON  `json:"initiator"`
		Responder negoOfferJSON  `json:"responder"`
		Result    negoResultJSON `json:"result"`
	} `json:"expected"`
	Verify []struct {
		Name      string         `json:"name"`
		Initiator negoOfferJSON  `json:"initiator"`
		Responder negoOfferJSON  `json:"responder"`
		Actual    string         `json:"actual"`
		Result    negoResultJSON `json:"result"`
	} `json:"verify"`
}

func makeNegoOffer(t *testing.T, spec negoOfferJSON) Offer {
	t.Helper()
	return NewOffer(spec.MinPQLevel, parseSuiteList(t, spec.Suites))
}

func checkNegoError(t *testing.T, spec negoErrorJSON, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected negotiation error %s, got success", spec.Kind)
	}
	var sentinel error
	switch spec.Kind {
	case "NoMutualSuite":
		sentinel = ErrNoMutualSuite
		var target *NoMutualSuiteError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
	case "Mismatch":
		sentinel = ErrMismatch
		var target *MismatchError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		if target.Expected != parseSuiteID(t, spec.Expected) || target.Actual != parseSuiteID(t, spec.Actual) {
			t.Fatalf("mismatch payload = (%#06x, %#06x), want (%s, %s)", target.Expected, target.Actual, spec.Expected, spec.Actual)
		}
	case "InitiatorMalformed":
		sentinel = ErrInitiatorMalformed
		var target *InitiatorMalformedError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		checkOfferError(t, spec.Error, target.Err)
	case "ResponderMalformed":
		sentinel = ErrResponderMalformed
		var target *ResponderMalformedError
		if !errors.As(err, &target) {
			t.Fatalf("error has type %T, want %s", err, spec.Kind)
		}
		checkOfferError(t, spec.Error, target.Err)
	default:
		t.Fatalf("unknown negotiation error kind %q", spec.Kind)
	}
	if !errors.Is(err, sentinel) {
		t.Fatalf("errors.Is(%T, %v) is false", err, sentinel)
	}
}

func checkNegoResult(t *testing.T, spec negoResultJSON, got SuiteID, err error) {
	t.Helper()
	if spec.OK != nil {
		if err != nil {
			t.Fatalf("got error %v, want suite %s", err, *spec.OK)
		}
		if want := parseSuiteID(t, *spec.OK); got != want {
			t.Fatalf("got suite %#06x, want %#06x", got, want)
		}
		return
	}
	checkNegoError(t, spec.Error, err)
}

func TestNegoExpectedVectors(t *testing.T) {
	var vectors negoVectorFile
	loadVectorJSON(t, "nego.json", &vectors)
	if len(vectors.Expected) == 0 {
		t.Fatal("nego.json has zero expected cases")
	}
	registry := vectorRegistry(t)
	for _, vector := range vectors.Expected {
		t.Run(vector.Name, func(t *testing.T) {
			initiator := makeNegoOffer(t, vector.Initiator)
			responder := makeNegoOffer(t, vector.Responder)
			got, err := Expected(initiator, responder, registry)
			checkNegoResult(t, vector.Result, got, err)
		})
	}
	t.Logf("ran %d negotiation expected cases", len(vectors.Expected))
}

func TestNegoVerifyVectors(t *testing.T) {
	var vectors negoVectorFile
	loadVectorJSON(t, "nego.json", &vectors)
	if len(vectors.Verify) == 0 {
		t.Fatal("nego.json has zero verify cases")
	}
	registry := vectorRegistry(t)
	for _, vector := range vectors.Verify {
		t.Run(vector.Name, func(t *testing.T) {
			initiator := makeNegoOffer(t, vector.Initiator)
			responder := makeNegoOffer(t, vector.Responder)
			actual := parseSuiteID(t, vector.Actual)
			got, err := Verify(initiator, responder, actual, registry)
			checkNegoResult(t, vector.Result, got, err)
		})
	}
	t.Logf("ran %d negotiation verify cases", len(vectors.Verify))
}

type pinPolicyJSON struct {
	GlobalMinPQLevel uint8  `json:"global_min_pq_level"`
	OnWeakened       string `json:"on_weakened"`
	OnBindingLost    string `json:"on_binding_lost"`
	OnUnknownSuite   string `json:"on_unknown_suite"`
	MaxAge           Time   `json:"max_age"`
	Capacity         int    `json:"capacity"`
}

type pinSessionJSON struct {
	Time                  Time    `json:"time"`
	IdentityAuthenticated bool    `json:"identity_authenticated"`
	Suite                 *string `json:"suite"`
	BindingVerified       bool    `json:"binding_verified"`
	Unobservable          bool    `json:"unobservable"`
}

type pinJSON struct {
	Level         uint8   `json:"level"`
	Binding       bool    `json:"binding"`
	LastRefreshed Time    `json:"last_refreshed"`
	LastSuite     *string `json:"last_suite"`
}

type eventJSON struct {
	Peer            string          `json:"peer"`
	Kind            string          `json:"kind"`
	Time            *Time           `json:"time"`
	Suite           json.RawMessage `json:"suite"`
	BindingVerified *bool           `json:"binding_verified"`
	Finding         string          `json:"finding"`
	Action          string          `json:"action"`
	Floor           *uint8          `json:"floor"`
	Actual          *uint8          `json:"actual"`
	Pinned          *uint8          `json:"pinned"`
	Prior           *uint8          `json:"prior"`
	From            json.RawMessage `json:"from"`
	To              *uint8          `json:"to"`
	Level           *uint8          `json:"level"`
	Binding         *bool           `json:"binding"`
}

type pinExpectJSON struct {
	Verdict         string             `json:"verdict"`
	Events          []eventJSON        `json:"events"`
	OK              *bool              `json:"ok"`
	RequiredPQLevel *uint8             `json:"required_pq_level"`
	BindingExpected *bool              `json:"binding_expected"`
	Pins            map[string]pinJSON `json:"pins"`
}

type pinStepJSON struct {
	Op      string         `json:"op"`
	Peer    string         `json:"peer"`
	Session pinSessionJSON `json:"session"`
	Time    Time           `json:"time"`
	Pin     pinJSON        `json:"pin"`
	Expect  pinExpectJSON  `json:"expect"`
}

type pinCaseJSON struct {
	Name       string            `json:"name"`
	Policy     pinPolicyJSON     `json:"policy"`
	StaticPins map[string]*uint8 `json:"static_pins"`
	Steps      []pinStepJSON     `json:"steps"`
}

type pinVectorFile struct {
	Registry []registryEntryJSON `json:"registry"`
	Cases    []pinCaseJSON       `json:"cases"`
}

func parseAction(t *testing.T, value string) Action {
	t.Helper()
	switch value {
	case "Log":
		return ActionLog
	case "Refuse":
		return ActionRefuse
	default:
		t.Fatalf("bad action %q", value)
		return ActionUnset
	}
}

func makePinPolicy(t *testing.T, spec pinPolicyJSON) PinPolicy {
	t.Helper()
	return PinPolicy{
		GlobalMinPQLevel: spec.GlobalMinPQLevel,
		OnWeakened:       parseAction(t, spec.OnWeakened),
		OnBindingLost:    parseAction(t, spec.OnBindingLost),
		OnUnknownSuite:   parseAction(t, spec.OnUnknownSuite),
		MaxAge:           spec.MaxAge,
		Capacity:         spec.Capacity,
	}
}

// recordedSession returns the session of an observe step. The JSON has separate
// fields, so it can claim a verified binding for a missing suite or for one that
// the registry does not know. No Session can say that. Such a step gets an
// unbound session, and dropped is true.
func recordedSession(t *testing.T, spec pinSessionJSON, registry *SuiteRegistry) (session Session, dropped bool) {
	t.Helper()
	var suite *SuiteID
	known := false
	if spec.Suite != nil {
		id := parseSuiteID(t, *spec.Suite)
		suite = &id
		_, known = registry.PQLevel(id)
	}
	switch {
	case spec.Unobservable:
		if suite != nil || spec.BindingVerified {
			t.Fatal("an unobservable session has no suite and no binding")
		}
		return SessionUnobservable(spec.Time), false
	case spec.BindingVerified && known:
		return SessionBound(spec.Time, proof(*suite)), false
	default:
		return SessionUnbound(spec.Time, suite), spec.BindingVerified
	}
}

func requireU8Field(t *testing.T, got uint8, want *uint8, field string) {
	t.Helper()
	if want == nil {
		t.Fatalf("vector event is missing %s", field)
	}
	if got != *want {
		t.Fatalf("%s = %d, want %d", field, got, *want)
	}
}

func checkFindingEvent(t *testing.T, spec eventJSON, event FindingEvent) {
	t.Helper()
	if event.Action.String() != spec.Action {
		t.Fatalf("finding action = %s, want %s", event.Action.String(), spec.Action)
	}
	switch finding := event.Finding.(type) {
	case BelowGlobalFloor:
		if spec.Finding != "BelowGlobalFloor" {
			t.Fatalf("finding = BelowGlobalFloor, want %s", spec.Finding)
		}
		requireU8Field(t, finding.Floor, spec.Floor, "floor")
		requireU8Field(t, finding.Actual, spec.Actual, "actual")
	case BelowStaticPin:
		if spec.Finding != "BelowStaticPin" {
			t.Fatalf("finding = BelowStaticPin, want %s", spec.Finding)
		}
		requireU8Field(t, finding.Pinned, spec.Pinned, "pinned")
		requireU8Field(t, finding.Actual, spec.Actual, "actual")
	case SuiteWeakened:
		if spec.Finding != "SuiteWeakened" {
			t.Fatalf("finding = SuiteWeakened, want %s", spec.Finding)
		}
		requireU8Field(t, finding.Pinned, spec.Pinned, "pinned")
		requireU8Field(t, finding.Actual, spec.Actual, "actual")
	case SuiteUnknown:
		if spec.Finding != "SuiteUnknown" {
			t.Fatalf("finding = SuiteUnknown, want %s", spec.Finding)
		}
	case BindingLost:
		if spec.Finding != "BindingLost" {
			t.Fatalf("finding = BindingLost, want %s", spec.Finding)
		}
	case PostExpiryBelowPrior:
		if spec.Finding != "PostExpiryBelowPrior" {
			t.Fatalf("finding = PostExpiryBelowPrior, want %s", spec.Finding)
		}
		requireU8Field(t, finding.Prior, spec.Prior, "prior")
		requireU8Field(t, finding.Actual, spec.Actual, "actual")
	case PostExpiryBindingLost:
		if spec.Finding != "PostExpiryBindingLost" {
			t.Fatalf("finding = PostExpiryBindingLost, want %s", spec.Finding)
		}
	default:
		t.Fatalf("unknown finding type %T", event.Finding)
	}
}

func checkEvent(t *testing.T, spec eventJSON, event AuditEvent[string]) {
	t.Helper()
	if event.Peer != spec.Peer {
		t.Fatalf("event peer = %q, want %q", event.Peer, spec.Peer)
	}
	// The AuditEvent time, suite and binding_verified fields are compared
	// whenever the spec event carries them. pin.json and the generated
	// traces record them on every event.
	if spec.Time != nil && event.Time != *spec.Time {
		t.Fatalf("event time = %d, want %d", event.Time, *spec.Time)
	}
	if spec.Suite != nil {
		var suiteName string
		if string(spec.Suite) != "null" {
			if err := json.Unmarshal(spec.Suite, &suiteName); err != nil {
				t.Fatalf("bad event suite %s: %v", spec.Suite, err)
			}
		}
		if suiteName == "" {
			if event.Suite != nil {
				t.Fatalf("event suite = %#06x, want none", *event.Suite)
			}
		} else {
			want := parseSuiteID(t, suiteName)
			if event.Suite == nil || *event.Suite != want {
				t.Fatalf("event suite = %v, want %s", event.Suite, suiteName)
			}
		}
	}
	if spec.BindingVerified != nil && event.BindingVerified != *spec.BindingVerified {
		t.Fatalf("event binding_verified = %v, want %v", event.BindingVerified, *spec.BindingVerified)
	}
	switch kind := event.Kind.(type) {
	case FindingEvent:
		if spec.Kind != "Finding" {
			t.Fatalf("event kind = Finding, want %s", spec.Kind)
		}
		checkFindingEvent(t, spec, kind)
	case Raised:
		if spec.Kind != "Raised" {
			t.Fatalf("event kind = Raised, want %s", spec.Kind)
		}
		var from uint8
		if spec.From == nil || json.Unmarshal(spec.From, &from) != nil {
			t.Fatalf("raised event is missing or has a bad from: %s", spec.From)
		}
		requireU8Field(t, kind.From, &from, "from")
		requireU8Field(t, kind.To, spec.To, "to")
	case BindingPinned:
		if spec.Kind != "BindingPinned" {
			t.Fatalf("event kind = BindingPinned, want %s", spec.Kind)
		}
	case SuiteChanged:
		if spec.Kind != "SuiteChanged" {
			t.Fatalf("event kind = SuiteChanged, want %s", spec.Kind)
		}
		var fromName string
		if spec.From == nil || json.Unmarshal(spec.From, &fromName) != nil {
			t.Fatalf("suite_changed event is missing or has a bad from: %s", spec.From)
		}
		if want := parseSuiteID(t, fromName); kind.From != want {
			t.Fatalf("suite_changed from = %#06x, want %s", kind.From, fromName)
		}
	case Expired:
		if spec.Kind != "Expired" {
			t.Fatalf("event kind = Expired, want %s", spec.Kind)
		}
		requireU8Field(t, kind.Level, spec.Level, "level")
		if spec.Binding == nil || kind.Binding != *spec.Binding {
			t.Fatalf("expired binding = %v, want %v", kind.Binding, spec.Binding)
		}
	case Reset:
		if spec.Kind != "Reset" {
			t.Fatalf("event kind = Reset, want %s", spec.Kind)
		}
		requireU8Field(t, kind.Level, spec.Level, "level")
		if spec.Binding == nil || kind.Binding != *spec.Binding {
			t.Fatalf("reset binding = %v, want %v", kind.Binding, spec.Binding)
		}
	case StoreFull:
		if spec.Kind != "StoreFull" {
			t.Fatalf("event kind = StoreFull, want %s", spec.Kind)
		}
	case Unauthenticated:
		if spec.Kind != "Unauthenticated" {
			t.Fatalf("event kind = Unauthenticated, want %s", spec.Kind)
		}
	case TransportUnobserved:
		if spec.Kind != "TransportUnobserved" {
			t.Fatalf("event kind = TransportUnobserved, want %s", spec.Kind)
		}
	default:
		t.Fatalf("unknown event kind %T", event.Kind)
	}
}

// expiredKey is the canonical sort key for one Expired event: (peer,
// time, suite, binding_verified, level, binding). One capacity purge can
// expire several records in a single scan; those events are simultaneous
// and their relative order is unspecified, so both sides are sorted
// before comparing.
type expiredKey struct {
	peer            string
	time            uint64
	suiteSet        bool
	suite           uint64
	bindingVerified bool
	level           uint8
	binding         bool
}

func (k expiredKey) less(o expiredKey) bool {
	if k.peer != o.peer {
		return k.peer < o.peer
	}
	if k.time != o.time {
		return k.time < o.time
	}
	if k.suiteSet != o.suiteSet {
		return o.suiteSet
	}
	if k.suite != o.suite {
		return k.suite < o.suite
	}
	if k.bindingVerified != o.bindingVerified {
		return o.bindingVerified
	}
	if k.level != o.level {
		return k.level < o.level
	}
	return !k.binding && o.binding
}

func specExpiredKey(t *testing.T, spec eventJSON) expiredKey {
	t.Helper()
	key := expiredKey{peer: spec.Peer}
	if spec.Time != nil {
		key.time = *spec.Time
	}
	if spec.Suite != nil && string(spec.Suite) != "null" {
		var suiteName string
		if err := json.Unmarshal(spec.Suite, &suiteName); err != nil {
			t.Fatalf("bad expired event suite %s: %v", spec.Suite, err)
		}
		key.suiteSet = true
		key.suite = uint64(parseSuiteID(t, suiteName))
	}
	if spec.BindingVerified != nil {
		key.bindingVerified = *spec.BindingVerified
	}
	if spec.Level == nil || spec.Binding == nil {
		t.Fatal("expired vector event is missing level or binding")
	}
	key.level = *spec.Level
	key.binding = *spec.Binding
	return key
}

func eventExpiredKey(event AuditEvent[string]) expiredKey {
	expired, ok := event.Kind.(Expired)
	if !ok {
		panic("eventExpiredKey on a non-Expired event")
	}
	key := expiredKey{
		peer:            event.Peer,
		time:            event.Time,
		bindingVerified: event.BindingVerified,
		level:           expired.Level,
		binding:         expired.Binding,
	}
	if event.Suite != nil {
		key.suiteSet = true
		key.suite = uint64(*event.Suite)
	}
	return key
}

func canonicalizeExpiredSpecs(t *testing.T, specs []eventJSON) []eventJSON {
	t.Helper()
	out := make([]eventJSON, 0, len(specs))
	index := 0
	for index < len(specs) {
		if specs[index].Kind != "Expired" {
			out = append(out, specs[index])
			index++
			continue
		}
		end := index
		for end < len(specs) && specs[end].Kind == "Expired" {
			end++
		}
		run := append([]eventJSON(nil), specs[index:end]...)
		sort.Slice(run, func(a, b int) bool {
			return specExpiredKey(t, run[a]).less(specExpiredKey(t, run[b]))
		})
		out = append(out, run...)
		index = end
	}
	return out
}

func canonicalizeExpiredEvents(events []AuditEvent[string]) []AuditEvent[string] {
	out := make([]AuditEvent[string], 0, len(events))
	index := 0
	for index < len(events) {
		if _, ok := events[index].Kind.(Expired); !ok {
			out = append(out, events[index])
			index++
			continue
		}
		end := index
		for end < len(events) {
			if _, ok := events[end].Kind.(Expired); !ok {
				break
			}
			end++
		}
		run := append([]AuditEvent[string](nil), events[index:end]...)
		sort.Slice(run, func(a, b int) bool {
			return eventExpiredKey(run[a]).less(eventExpiredKey(run[b]))
		})
		out = append(out, run...)
		index = end
	}
	return out
}

func checkEvents(t *testing.T, specs []eventJSON, events []AuditEvent[string]) {
	t.Helper()
	specs = canonicalizeExpiredSpecs(t, specs)
	events = canonicalizeExpiredEvents(events)
	if len(events) != len(specs) {
		t.Fatalf("got %d events, want %d: %#v", len(events), len(specs), events)
	}
	for i := range specs {
		checkEvent(t, specs[i], events[i])
	}
}

func runPinCase(t *testing.T, registry *SuiteRegistry, vector pinCaseJSON) int {
	t.Helper()
	store, err := NewPinStore[string](makePinPolicy(t, vector.Policy))
	if err != nil {
		t.Fatalf("invalid policy: %v", err)
	}
	for peer, level := range vector.StaticPins {
		if level == nil {
			t.Fatalf("static pin for %q has a null level", peer)
		}
		if err := store.SetStaticPin(peer, *level); err != nil {
			t.Fatalf("invalid static pin for %q: %v", peer, err)
		}
	}
	for index, step := range vector.Steps {
		t.Run(fmt.Sprintf("step_%02d_%s", index, step.Op), func(t *testing.T) {
			switch step.Op {
			case "observe":
				session, dropped := recordedSession(t, step.Session, registry)
				observe := store.Observe
				if !step.Session.IdentityAuthenticated {
					observe = store.ObserveUnauthenticated
				}
				outcome := observe(step.Peer, session, registry)
				if dropped {
					// The expected events still have the claim.
					for i := range outcome.Events {
						if outcome.Events[i].BindingVerified {
							t.Fatalf("an unbound session has a binding: %#v", outcome.Events[i])
						}
						outcome.Events[i].BindingVerified = true
					}
				}
				if outcome.Verdict.String() != step.Expect.Verdict {
					t.Fatalf("verdict = %s, want %s", outcome.Verdict.String(), step.Expect.Verdict)
				}
				checkEvents(t, step.Expect.Events, outcome.Events)
			case "reset":
				event, ok := store.Reset(step.Peer, step.Time)
				if len(step.Expect.Events) == 0 {
					if ok {
						t.Fatalf("reset returned event %#v, want none", event)
					}
					return
				}
				if !ok {
					t.Fatal("reset returned no event, want one")
				}
				if len(step.Expect.Events) != 1 {
					t.Fatalf("reset vector has %d events, want at most one", len(step.Expect.Events))
				}
				checkEvent(t, step.Expect.Events[0], event)
			case "restore":
				var lastSuite *SuiteID
				if step.Pin.LastSuite != nil {
					id := parseSuiteID(t, *step.Pin.LastSuite)
					lastSuite = &id
				}
				ok := store.Restore(step.Peer, Pin{
					Level:         step.Pin.Level,
					Binding:       step.Pin.Binding,
					LastRefreshed: step.Pin.LastRefreshed,
					LastSuite:     lastSuite,
				})
				if step.Expect.OK == nil {
					t.Fatal("restore vector is missing expect.ok")
				}
				if ok != *step.Expect.OK {
					t.Fatalf("restore = %v, want %v", ok, *step.Expect.OK)
				}
			case "query":
				if step.Expect.RequiredPQLevel == nil {
					t.Fatal("query vector is missing required_pq_level")
				}
				if got := store.RequiredPQLevel(step.Peer, step.Time); got != *step.Expect.RequiredPQLevel {
					t.Fatalf("required pq level = %d, want %d", got, *step.Expect.RequiredPQLevel)
				}
				if step.Expect.BindingExpected == nil {
					t.Fatal("query vector is missing binding_expected")
				}
				if got := store.BindingExpected(step.Peer, step.Time); got != *step.Expect.BindingExpected {
					t.Fatalf("binding expected = %v, want %v", got, *step.Expect.BindingExpected)
				}
			case "check_pins":
				got := store.Pins()
				if len(got) != len(step.Expect.Pins) {
					t.Fatalf("pins length = %d, want %d: %#v", len(got), len(step.Expect.Pins), got)
				}
				for peer, want := range step.Expect.Pins {
					pin, ok := got[peer]
					if !ok {
						t.Fatalf("missing pin for %q", peer)
					}
					if pin.Level != want.Level || pin.Binding != want.Binding || pin.LastRefreshed != want.LastRefreshed {
						t.Fatalf("pin for %q = %#v, want %#v", peer, pin, want)
					}
					if want.LastSuite == nil {
						if pin.LastSuite != nil {
							t.Fatalf("pin for %q last_suite = %#06x, want none", peer, *pin.LastSuite)
						}
					} else {
						wantSuite := parseSuiteID(t, *want.LastSuite)
						if pin.LastSuite == nil || *pin.LastSuite != wantSuite {
							t.Fatalf("pin for %q last_suite = %v, want %s", peer, pin.LastSuite, *want.LastSuite)
						}
					}
				}
			default:
				t.Fatalf("unknown pin vector op %q", step.Op)
			}
		})
	}
	return len(vector.Steps)
}

func TestPinVectors(t *testing.T) {
	var vectors pinVectorFile
	loadVectorJSON(t, "pin.json", &vectors)
	if len(vectors.Cases) == 0 {
		t.Fatal("pin.json has zero cases")
	}
	if len(vectors.Registry) == 0 {
		t.Fatal("pin.json has a zero-entry registry")
	}
	registry := registryFromJSON(t, vectors.Registry)
	steps := 0
	for _, vector := range vectors.Cases {
		t.Run(vector.Name, func(t *testing.T) {
			steps += runPinCase(t, registry, vector)
		})
	}
	t.Logf("ran %d pin cases with %d steps", len(vectors.Cases), steps)
}
