package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

type registryEntry struct {
	ID      string `json:"id"`
	PQLevel uint8  `json:"pq_level"`
	Hybrid  bool   `json:"hybrid"`
}

type pinPolicyInput struct {
	GlobalMinPQLevel uint8  `json:"global_min_pq_level"`
	OnWeakened       string `json:"on_weakened"`
	OnBindingLost    string `json:"on_binding_lost"`
	OnUnknownSuite   string `json:"on_unknown_suite"`
	MaxAge           uint64 `json:"max_age"`
	Capacity         int    `json:"capacity"`
}

type sessionInput struct {
	Time                  uint64  `json:"time"`
	IdentityAuthenticated bool    `json:"identity_authenticated"`
	Suite                 *string `json:"suite"`
	BindingVerified       bool    `json:"binding_verified"`
}

type pinInput struct {
	Level         uint8  `json:"level"`
	Binding       bool   `json:"binding"`
	LastRefreshed uint64 `json:"last_refreshed"`
}

type pinStepInput struct {
	Op      string          `json:"op"`
	Peer    string          `json:"peer"`
	Session sessionInput    `json:"session"`
	Time    uint64          `json:"time"`
	Pin     pinInput        `json:"pin"`
	Expect  json.RawMessage `json:"expect"`
}

type pinCaseInput struct {
	Name       string           `json:"name"`
	Policy     pinPolicyInput   `json:"policy"`
	StaticPins map[string]uint8 `json:"static_pins"`
	Steps      []pinStepInput   `json:"steps"`
}

type offerInput struct {
	MinPQLevel uint8    `json:"min_pq_level"`
	Suites     []string `json:"suites"`
}

type negoCaseInput struct {
	Name      string          `json:"name"`
	Initiator offerInput      `json:"initiator"`
	Responder offerInput      `json:"responder"`
	Actual    string          `json:"actual"`
	Result    json.RawMessage `json:"result"`
}

type negoInput struct {
	Expected []negoCaseInput `json:"expected"`
	Verify   []negoCaseInput `json:"verify"`
}

type decodeCaseInput struct {
	Hex    string          `json:"hex"`
	Result json.RawMessage `json:"result"`
}

type traceInput struct {
	Registry []registryEntry   `json:"registry"`
	Cases    []pinCaseInput    `json:"cases"`
	Nego     negoInput         `json:"nego"`
	Decode   []decodeCaseInput `json:"decode"`
}

type runCounts struct {
	pinCases     int
	pinSteps     int
	negoExpected int
	negoVerify   int
	decodeCases  int
}

func parseSuiteID(value string) (picr.SuiteID, error) {
	if len(value) != 6 || value[:2] != "0x" {
		return 0, fmt.Errorf("bad suite id %q", value)
	}
	for _, c := range value[2:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0, fmt.Errorf("bad suite id %q", value)
		}
	}
	n, err := strconv.ParseUint(value[2:], 16, 16)
	if err != nil {
		return 0, fmt.Errorf("bad suite id %q: %w", value, err)
	}
	return picr.SuiteID(n), nil
}

func parseSuiteList(values []string) ([]picr.SuiteID, error) {
	out := make([]picr.SuiteID, len(values))
	for i, value := range values {
		suite, err := parseSuiteID(value)
		if err != nil {
			return nil, err
		}
		out[i] = suite
	}
	return out, nil
}

func suiteHex(suite picr.SuiteID) string {
	return fmt.Sprintf("0x%04x", suite)
}

func buildRegistry(entries []registryEntry) (*picr.SuiteRegistry, error) {
	suites := make([]picr.SuiteEntry, len(entries))
	for i, entry := range entries {
		id, err := parseSuiteID(entry.ID)
		if err != nil {
			return nil, fmt.Errorf("registry entry %d: %w", i, err)
		}
		info := picr.PQOnlySuiteInfo(entry.PQLevel)
		if entry.Hybrid {
			info = picr.HybridSuiteInfo(entry.PQLevel)
		}
		suites[i] = picr.SuiteEntry{ID: id, Info: info}
	}
	registry, err := picr.NewSuiteRegistry(suites)
	if err != nil {
		return nil, fmt.Errorf("invalid trace registry: %w", err)
	}
	return registry, nil
}

func parseAction(value string) (picr.Action, error) {
	switch value {
	case "Log":
		return picr.ActionLog, nil
	case "Refuse":
		return picr.ActionRefuse, nil
	default:
		return picr.ActionLog, fmt.Errorf("bad action %q", value)
	}
}

func makePolicy(input pinPolicyInput) (picr.PinPolicy, error) {
	weakened, err := parseAction(input.OnWeakened)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	bindingLost, err := parseAction(input.OnBindingLost)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	unknownSuite, err := parseAction(input.OnUnknownSuite)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	return picr.PinPolicy{
		GlobalMinPQLevel: input.GlobalMinPQLevel,
		OnWeakened:       weakened,
		OnBindingLost:    bindingLost,
		OnUnknownSuite:   unknownSuite,
		MaxAge:           input.MaxAge,
		Capacity:         input.Capacity,
	}, nil
}

func makeSession(input sessionInput) (picr.Session, error) {
	var suite *picr.SuiteID
	if input.Suite != nil {
		id, err := parseSuiteID(*input.Suite)
		if err != nil {
			return picr.Session{}, err
		}
		suite = &id
	}
	return picr.Session{
		Time:                  input.Time,
		IdentityAuthenticated: input.IdentityAuthenticated,
		Suite:                 suite,
		BindingVerified:       input.BindingVerified,
	}, nil
}

func makeOffer(input offerInput) (picr.Offer, error) {
	suites, err := parseSuiteList(input.Suites)
	if err != nil {
		return picr.Offer{}, err
	}
	return picr.NewOffer(input.MinPQLevel, suites), nil
}

func findingJSON(finding picr.Finding) (map[string]any, error) {
	out := make(map[string]any)
	switch f := finding.(type) {
	case picr.BelowGlobalFloor:
		out["finding"] = "BelowGlobalFloor"
		out["floor"] = f.Floor
		out["actual"] = f.Actual
	case picr.BelowStaticPin:
		out["finding"] = "BelowStaticPin"
		out["pinned"] = f.Pinned
		out["actual"] = f.Actual
	case picr.SuiteWeakened:
		out["finding"] = "SuiteWeakened"
		out["pinned"] = f.Pinned
		out["actual"] = f.Actual
	case picr.SuiteUnknown:
		out["finding"] = "SuiteUnknown"
	case picr.BindingLost:
		out["finding"] = "BindingLost"
	case picr.PostExpiryBelowPrior:
		out["finding"] = "PostExpiryBelowPrior"
		out["prior"] = f.Prior
		out["actual"] = f.Actual
	case picr.PostExpiryBindingLost:
		out["finding"] = "PostExpiryBindingLost"
	default:
		return nil, fmt.Errorf("unknown finding type %T", finding)
	}
	return out, nil
}

func eventJSON(event picr.AuditEvent[string]) (map[string]any, error) {
	out := map[string]any{
		"peer":             event.Peer,
		"time":             event.Time,
		"binding_verified": event.BindingVerified,
	}
	if event.Suite != nil {
		out["suite"] = suiteHex(*event.Suite)
	} else {
		out["suite"] = nil
	}
	switch kind := event.Kind.(type) {
	case picr.FindingEvent:
		finding, err := findingJSON(kind.Finding)
		if err != nil {
			return nil, err
		}
		for key, value := range finding {
			out[key] = value
		}
		out["kind"] = "Finding"
		out["action"] = kind.Action.String()
	case picr.Raised:
		out["kind"] = "Raised"
		out["from"] = kind.From
		out["to"] = kind.To
	case picr.BindingPinned:
		out["kind"] = "BindingPinned"
	case picr.Expired:
		out["kind"] = "Expired"
		out["level"] = kind.Level
		out["binding"] = kind.Binding
	case picr.Reset:
		out["kind"] = "Reset"
		out["level"] = kind.Level
		out["binding"] = kind.Binding
	case picr.StoreFull:
		out["kind"] = "StoreFull"
	case picr.Unauthenticated:
		out["kind"] = "Unauthenticated"
	default:
		return nil, fmt.Errorf("unknown event kind %T", event.Kind)
	}
	return out, nil
}

func eventsJSON(events []picr.AuditEvent[string]) ([]map[string]any, error) {
	out := make([]map[string]any, len(events))
	for i, event := range events {
		encoded, err := eventJSON(event)
		if err != nil {
			return nil, err
		}
		out[i] = encoded
	}
	return out, nil
}

func normalizeJSON(data []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("trailing JSON value")
		}
		return nil, err
	}
	return value, nil
}

func actualJSON(value any) (any, []byte, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, nil, err
	}
	normalized, err := normalizeJSON(encoded)
	if err != nil {
		return nil, nil, err
	}
	return normalized, encoded, nil
}

// isExpiredEvent reports whether a normalized JSON event object is an
// Expired audit event.
func isExpiredEvent(value any) bool {
	event, ok := value.(map[string]any)
	return ok && event["kind"] == "Expired"
}

// canonicalizeExpiredRuns sorts each consecutive run of Expired events
// inside an "events" array by the complete JSON encoding, a stable key
// that covers peer, time, suite, binding_verified, level and binding.
// One capacity purge can expire several records in a single scan; those
// events are simultaneous and their relative order is unspecified, so
// both sides are canonicalized before comparing.
func canonicalizeExpiredRuns(value any) {
	obj, ok := value.(map[string]any)
	if !ok {
		return
	}
	events, ok := obj["events"].([]any)
	if !ok {
		return
	}
	index := 0
	for index < len(events) {
		if !isExpiredEvent(events[index]) {
			index++
			continue
		}
		end := index
		for end < len(events) && isExpiredEvent(events[end]) {
			end++
		}
		sort.Slice(events[index:end], func(a, b int) bool {
			left, _ := json.Marshal(events[index+a])
			right, _ := json.Marshal(events[index+b])
			return string(left) < string(right)
		})
		index = end
	}
}

func compareJSON(wantRaw json.RawMessage, actual any) error {
	if len(wantRaw) == 0 {
		return errors.New("missing expected JSON")
	}
	want, err := normalizeJSON(wantRaw)
	if err != nil {
		return fmt.Errorf("invalid expected JSON: %w", err)
	}
	got, gotBytes, err := actualJSON(actual)
	if err != nil {
		return fmt.Errorf("cannot encode actual JSON: %w", err)
	}
	canonicalizeExpiredRuns(got)
	canonicalizeExpiredRuns(want)
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("got %s, want %s", gotBytes, wantRaw)
	}
	return nil
}

func replayPinCase(input pinCaseInput, registry *picr.SuiteRegistry) error {
	policy, err := makePolicy(input.Policy)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	store, err := picr.NewPinStore[string](policy)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	for peer, level := range input.StaticPins {
		if err := store.SetStaticPin(peer, level); err != nil {
			return fmt.Errorf("static pin for %q: %w", peer, err)
		}
	}

	for index, step := range input.Steps {
		context := fmt.Sprintf("pin case %s step %d (%s)", input.Name, index, step.Op)
		var actual any
		switch step.Op {
		case "observe":
			session, err := makeSession(step.Session)
			if err != nil {
				return fmt.Errorf("%s: session: %w", context, err)
			}
			outcome := store.Observe(step.Peer, session, registry)
			events, err := eventsJSON(outcome.Events)
			if err != nil {
				return fmt.Errorf("%s: %w", context, err)
			}
			actual = map[string]any{
				"verdict": outcome.Verdict.String(),
				"events":  events,
			}
		case "reset":
			events := make([]map[string]any, 0, 1)
			if event, ok := store.Reset(step.Peer, step.Time); ok {
				encoded, err := eventJSON(event)
				if err != nil {
					return fmt.Errorf("%s: %w", context, err)
				}
				events = append(events, encoded)
			}
			actual = map[string]any{"events": events}
		case "restore":
			ok := store.Restore(step.Peer, picr.Pin{
				Level:         step.Pin.Level,
				Binding:       step.Pin.Binding,
				LastRefreshed: step.Pin.LastRefreshed,
			}, step.Time)
			actual = map[string]any{"ok": ok}
		case "query":
			actual = map[string]any{
				"required_pq_level": store.RequiredPQLevel(step.Peer, step.Time),
				"binding_expected":  store.BindingExpected(step.Peer, step.Time),
			}
		case "check_pins":
			pins := make(map[string]any)
			for peer, pin := range store.Pins() {
				pins[peer] = map[string]any{
					"level":          pin.Level,
					"binding":        pin.Binding,
					"last_refreshed": pin.LastRefreshed,
				}
			}
			actual = map[string]any{"pins": pins}
		default:
			return fmt.Errorf("%s: unknown op", context)
		}
		if err := compareJSON(step.Expect, actual); err != nil {
			return fmt.Errorf("%s: %w", context, err)
		}
	}
	return nil
}

func offerErrorJSON(err error) (map[string]any, error) {
	out := make(map[string]any)
	var truncated *picr.OfferTruncatedError
	var trailing *picr.OfferTrailingBytesError
	var version *picr.OfferUnsupportedVersionError
	var noSuites *picr.OfferNoSuitesError
	var tooMany *picr.OfferTooManySuitesError
	var duplicate *picr.OfferDuplicateSuiteError
	var minPQ *picr.OfferMinPQLevelOutOfRangeError
	switch {
	case errors.As(err, &truncated):
		out["kind"] = "Truncated"
	case errors.As(err, &trailing):
		out["kind"] = "TrailingBytes"
	case errors.As(err, &version):
		out["kind"] = "UnsupportedVersion"
		out["version"] = version.Version
	case errors.As(err, &noSuites):
		out["kind"] = "NoSuites"
	case errors.As(err, &tooMany):
		out["kind"] = "TooManySuites"
		out["count"] = tooMany.Count
	case errors.As(err, &duplicate):
		out["kind"] = "DuplicateSuite"
		out["suite"] = suiteHex(duplicate.Suite)
	case errors.As(err, &minPQ):
		out["kind"] = "MinPqLevelOutOfRange"
		out["level"] = minPQ.Level
	default:
		return nil, fmt.Errorf("unknown offer error type %T", err)
	}
	return out, nil
}

func negoErrorJSON(err error) (map[string]any, error) {
	out := make(map[string]any)
	var noMutual *picr.NoMutualSuiteError
	var mismatch *picr.MismatchError
	var initiator *picr.InitiatorMalformedError
	var responder *picr.ResponderMalformedError
	switch {
	case errors.As(err, &noMutual):
		out["kind"] = "NoMutualSuite"
	case errors.As(err, &mismatch):
		out["kind"] = "Mismatch"
		out["expected"] = suiteHex(mismatch.Expected)
		out["actual"] = suiteHex(mismatch.Actual)
	case errors.As(err, &initiator):
		inner, innerErr := offerErrorJSON(initiator.Err)
		if innerErr != nil {
			return nil, innerErr
		}
		out["kind"] = "InitiatorMalformed"
		out["error"] = inner
	case errors.As(err, &responder):
		inner, innerErr := offerErrorJSON(responder.Err)
		if innerErr != nil {
			return nil, innerErr
		}
		out["kind"] = "ResponderMalformed"
		out["error"] = inner
	default:
		return nil, fmt.Errorf("unknown negotiation error type %T", err)
	}
	return out, nil
}

func negoResultJSON(suite picr.SuiteID, err error) (map[string]any, error) {
	if err == nil {
		return map[string]any{"ok": suiteHex(suite)}, nil
	}
	encoded, encodeErr := negoErrorJSON(err)
	if encodeErr != nil {
		return nil, encodeErr
	}
	return map[string]any{"error": encoded}, nil
}

func replayNegoCase(input negoCaseInput, verify bool, registry *picr.SuiteRegistry) error {
	initiator, err := makeOffer(input.Initiator)
	if err != nil {
		return fmt.Errorf("initiator offer: %w", err)
	}
	responder, err := makeOffer(input.Responder)
	if err != nil {
		return fmt.Errorf("responder offer: %w", err)
	}
	var suite picr.SuiteID
	var resultErr error
	operation := "expected"
	if verify {
		operation = "verify"
		actual, err := parseSuiteID(input.Actual)
		if err != nil {
			return fmt.Errorf("actual suite: %w", err)
		}
		suite, resultErr = picr.Verify(initiator, responder, actual, registry)
	} else {
		suite, resultErr = picr.Expected(initiator, responder, registry)
	}
	actualJSONValue, err := negoResultJSON(suite, resultErr)
	if err != nil {
		return fmt.Errorf("nego case %s %s: %w", input.Name, operation, err)
	}
	if err := compareJSON(input.Result, actualJSONValue); err != nil {
		return fmt.Errorf("nego case %s %s: %w", input.Name, operation, err)
	}
	return nil
}

func replayDecodeCase(index int, input decodeCaseInput) error {
	buf, err := hex.DecodeString(input.Hex)
	if err != nil {
		return fmt.Errorf("decode case %d has invalid hex: %w", index, err)
	}
	offer, decodeErr := picr.DecodeOffer(buf)
	var actual any
	if decodeErr == nil {
		suites := make([]string, len(offer.Suites))
		for i, suite := range offer.Suites {
			suites[i] = suiteHex(suite)
		}
		actual = map[string]any{
			"version":      offer.PICRVersion,
			"min_pq_level": offer.MinPQLevel,
			"suites":       suites,
		}
	} else {
		encoded, err := offerErrorJSON(decodeErr)
		if err != nil {
			return fmt.Errorf("decode case %d: %w", index, err)
		}
		actual = encoded
	}
	if err := compareJSON(input.Result, actual); err != nil {
		return fmt.Errorf("decode case %d: %w", index, err)
	}
	return nil
}

func replay(path string) (runCounts, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return runCounts{}, err
	}
	var trace traceInput
	if err := json.Unmarshal(data, &trace); err != nil {
		return runCounts{}, fmt.Errorf("invalid trace JSON: %w", err)
	}
	registry, err := buildRegistry(trace.Registry)
	if err != nil {
		return runCounts{}, err
	}
	counts := runCounts{
		pinCases:     len(trace.Cases),
		negoExpected: len(trace.Nego.Expected),
		negoVerify:   len(trace.Nego.Verify),
		decodeCases:  len(trace.Decode),
	}
	if counts.pinCases == 0 || counts.negoExpected == 0 || counts.negoVerify == 0 || counts.decodeCases == 0 {
		return counts, fmt.Errorf("trace has an empty section: pin %d, nego expected %d, nego verify %d, decode %d", counts.pinCases, counts.negoExpected, counts.negoVerify, counts.decodeCases)
	}
	for _, pinCase := range trace.Cases {
		counts.pinSteps += len(pinCase.Steps)
		if err := replayPinCase(pinCase, registry); err != nil {
			return counts, err
		}
	}
	for _, negoCase := range trace.Nego.Expected {
		if err := replayNegoCase(negoCase, false, registry); err != nil {
			return counts, err
		}
	}
	for _, negoCase := range trace.Nego.Verify {
		if err := replayNegoCase(negoCase, true, registry); err != nil {
			return counts, err
		}
	}
	for index, decodeCase := range trace.Decode {
		if err := replayDecodeCase(index, decodeCase); err != nil {
			return counts, err
		}
	}
	return counts, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintf(os.Stderr, "usage: %s TRACE.json\n", os.Args[0])
		os.Exit(2)
	}
	counts, err := replay(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "picr-difftest: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("ok: %d pin cases, %d pin steps, %d nego expected, %d nego verify, %d decode cases\n",
		counts.pinCases, counts.pinSteps, counts.negoExpected, counts.negoVerify, counts.decodeCases)
}
