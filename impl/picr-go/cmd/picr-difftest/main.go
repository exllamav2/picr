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
	"strings"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

// Input fields decode as pointers so an absent or null key stays nil:
// encoding/json would otherwise zero fill it, which is exactly the
// silent defaulting the JS and Python replays reject. Fields that are
// only read for some step ops are required lazily at the use site, the
// same way the other replays read them lazily.
type registryEntry struct {
	ID      *string `json:"id"`
	PQLevel *uint8  `json:"pq_level"`
	Hybrid  *bool   `json:"hybrid"`
}

type pinPolicyInput struct {
	GlobalMinPQLevel *uint8  `json:"global_min_pq_level"`
	OnWeakened       *string `json:"on_weakened"`
	OnBindingLost    *string `json:"on_binding_lost"`
	OnUnknownSuite   *string `json:"on_unknown_suite"`
	MaxAge           *uint64 `json:"max_age"`
	Capacity         *int    `json:"capacity"`
}

// sessionInput.Suite stays a json.RawMessage because the field is
// required but may be null: a nil RawMessage means the key was absent,
// while "null" means a session without a negotiated suite.
type sessionInput struct {
	Time                  *uint64         `json:"time"`
	IdentityAuthenticated *bool           `json:"identity_authenticated"`
	Suite                 json.RawMessage `json:"suite"`
	BindingVerified       *bool           `json:"binding_verified"`
	Unobservable          json.RawMessage `json:"unobservable"`
}

type pinInput struct {
	Level         *uint8          `json:"level"`
	Binding       *bool           `json:"binding"`
	LastRefreshed *uint64         `json:"last_refreshed"`
	LastSuite     json.RawMessage `json:"last_suite"`
}

type exportRestorePinInput struct {
	Peer *string   `json:"peer"`
	Pin  *pinInput `json:"pin"`
}

type pinStepInput struct {
	Op        *string                  `json:"op"`
	Peer      *string                  `json:"peer"`
	Session   *sessionInput            `json:"session"`
	Time      *uint64                  `json:"time"`
	Pin       *pinInput                `json:"pin"`
	ProbePeer *string                  `json:"probe_peer"`
	Probe     *sessionInput            `json:"probe"`
	ExtraPins *[]exportRestorePinInput `json:"extra_pins"`
	Expect    json.RawMessage          `json:"expect"`
}

type pinCaseInput struct {
	Name        *string            `json:"name"`
	Policy      *pinPolicyInput    `json:"policy"`
	PolicyError json.RawMessage    `json:"policy_error"`
	StaticPins  *map[string]*uint8 `json:"static_pins"`
	Steps       *[]pinStepInput    `json:"steps"`
}

type offerInput struct {
	MinPQLevel *uint8    `json:"min_pq_level"`
	Suites     *[]string `json:"suites"`
}

type negoCaseInput struct {
	Name      *string         `json:"name"`
	Initiator *offerInput     `json:"initiator"`
	Responder *offerInput     `json:"responder"`
	Actual    *string         `json:"actual"`
	Result    json.RawMessage `json:"result"`
}

type negoInput struct {
	Expected *[]negoCaseInput `json:"expected"`
	Verify   *[]negoCaseInput `json:"verify"`
}

type decodeCaseInput struct {
	Hex    *string         `json:"hex"`
	Result json.RawMessage `json:"result"`
}

type traceInput struct {
	Registry *[]registryEntry   `json:"registry"`
	Cases    *[]pinCaseInput    `json:"cases"`
	Nego     *negoInput         `json:"nego"`
	Decode   *[]decodeCaseInput `json:"decode"`
}

// required unwraps a field decoded as a pointer. A nil pointer means the
// key was absent or null, which the JS and Python replays reject rather
// than treating as a zero value.
func required[T any](context, field string, value *T) (T, error) {
	if value == nil {
		var zero T
		return zero, fmt.Errorf("%s: missing field %s", context, field)
	}
	return *value, nil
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

// parseHexBytes decodes the lowercase hex byte strings the trace format
// documents in tests/vectors/README.md; the JS replay's hexToBytes is
// just as strict, so this is too.
func parseHexBytes(value string) ([]byte, error) {
	if len(value)%2 != 0 {
		return nil, errors.New("bad lowercase hex byte string")
	}
	for _, c := range value {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, errors.New("bad lowercase hex byte string")
		}
	}
	return hex.DecodeString(value)
}

func buildRegistry(entries []registryEntry) (*picr.SuiteRegistry, error) {
	suites := make([]picr.SuiteEntry, len(entries))
	for i, entry := range entries {
		context := fmt.Sprintf("registry entry %d", i)
		idText, err := required(context, "id", entry.ID)
		if err != nil {
			return nil, err
		}
		id, err := parseSuiteID(idText)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", context, err)
		}
		pqLevel, err := required(context, "pq_level", entry.PQLevel)
		if err != nil {
			return nil, err
		}
		hybrid, err := required(context, "hybrid", entry.Hybrid)
		if err != nil {
			return nil, err
		}
		info := picr.PQOnlySuiteInfo(pqLevel)
		if hybrid {
			info = picr.HybridSuiteInfo(pqLevel)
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
		return picr.ActionUnset, fmt.Errorf("bad action %q", value)
	}
}

func makePolicy(input pinPolicyInput) (picr.PinPolicy, error) {
	globalMin, err := required("policy", "global_min_pq_level", input.GlobalMinPQLevel)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	onWeakened, err := required("policy", "on_weakened", input.OnWeakened)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	onBindingLost, err := required("policy", "on_binding_lost", input.OnBindingLost)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	onUnknownSuite, err := required("policy", "on_unknown_suite", input.OnUnknownSuite)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	maxAge, err := required("policy", "max_age", input.MaxAge)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	capacity, err := required("policy", "capacity", input.Capacity)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	weakened, err := parseAction(onWeakened)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	bindingLost, err := parseAction(onBindingLost)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	unknownSuite, err := parseAction(onUnknownSuite)
	if err != nil {
		return picr.PinPolicy{}, err
	}
	return picr.PinPolicy{
		GlobalMinPQLevel: globalMin,
		OnWeakened:       weakened,
		OnBindingLost:    bindingLost,
		OnUnknownSuite:   unknownSuite,
		MaxAge:           maxAge,
		Capacity:         capacity,
	}, nil
}

func makePin(context string, input pinInput) (picr.Pin, error) {
	level, err := required(context, "pin.level", input.Level)
	if err != nil {
		return picr.Pin{}, err
	}
	binding, err := required(context, "pin.binding", input.Binding)
	if err != nil {
		return picr.Pin{}, err
	}
	lastRefreshed, err := required(context, "pin.last_refreshed", input.LastRefreshed)
	if err != nil {
		return picr.Pin{}, err
	}
	var lastSuite *picr.SuiteID
	if len(input.LastSuite) > 0 && string(input.LastSuite) != "null" {
		var name string
		if err := json.Unmarshal(input.LastSuite, &name); err != nil {
			return picr.Pin{}, fmt.Errorf("%s: bad pin.last_suite: %w", context, err)
		}
		id, err := parseSuiteID(name)
		if err != nil {
			return picr.Pin{}, fmt.Errorf("%s: %w", context, err)
		}
		lastSuite = &id
	}
	return picr.Pin{
		Level:         level,
		Binding:       binding,
		LastRefreshed: lastRefreshed,
		LastSuite:     lastSuite,
	}, nil
}

func pinJSON(pin picr.Pin) map[string]any {
	var lastSuite any
	if pin.LastSuite != nil {
		lastSuite = suiteHex(*pin.LastSuite)
	}
	return map[string]any{
		"level":          pin.Level,
		"binding":        pin.Binding,
		"last_refreshed": pin.LastRefreshed,
		"last_suite":     lastSuite,
	}
}

func pinsJSON(pins map[string]picr.Pin) map[string]any {
	out := make(map[string]any, len(pins))
	for peer, pin := range pins {
		out[peer] = pinJSON(pin)
	}
	return out
}

func observe(store *picr.PinStore[string], peer string, input sessionInput, registry *picr.SuiteRegistry) (picr.Outcome[string], error) {
	authenticated, err := required("session", "identity_authenticated", input.IdentityAuthenticated)
	if err != nil {
		return picr.Outcome[string]{}, err
	}
	session, err := makeSession(input, registry)
	if err != nil {
		return picr.Outcome[string]{}, err
	}
	if !authenticated {
		return store.ObserveUnauthenticated(peer, session, registry), nil
	}
	return store.Observe(peer, session, registry), nil
}

func makeSession(input sessionInput, registry *picr.SuiteRegistry) (picr.Session, error) {
	time, err := required("session", "time", input.Time)
	if err != nil {
		return picr.Session{}, err
	}
	if input.Suite == nil {
		return picr.Session{}, errors.New("session: missing field suite")
	}
	var suiteText *string
	if err := json.Unmarshal(input.Suite, &suiteText); err != nil {
		return picr.Session{}, fmt.Errorf("session: bad suite: %w", err)
	}
	var suite *picr.SuiteID
	if suiteText != nil {
		id, err := parseSuiteID(*suiteText)
		if err != nil {
			return picr.Session{}, err
		}
		suite = &id
	}
	bound, err := required("session", "binding_verified", input.BindingVerified)
	if err != nil {
		return picr.Session{}, err
	}
	unobservable := false
	if len(input.Unobservable) != 0 {
		var marker any
		if err := json.Unmarshal(input.Unobservable, &marker); err != nil {
			return picr.Session{}, fmt.Errorf("session: bad unobservable marker: %w", err)
		}
		value, ok := marker.(bool)
		if !ok {
			return picr.Session{}, errors.New("session: unobservable marker must be a boolean")
		}
		unobservable = value
	}
	switch {
	case unobservable:
		if suite != nil || bound {
			return picr.Session{}, errors.New("session: unobservable session must have a null suite and no binding claim")
		}
		return picr.SessionUnobservable(time), nil
	case bound:
		// gen_traces only claims a binding for a suite of the registry.
		if suite == nil {
			return picr.Session{}, errors.New("session: binding claim without a suite")
		}
		offer := picr.NewOffer(0, []picr.SuiteID{*suite})
		binding, err := picr.VerifyBinding(offer, offer, *suite, registry)
		if err != nil {
			return picr.Session{}, fmt.Errorf("session: binding claim: %w", err)
		}
		return picr.SessionBound(time, binding), nil
	default:
		return picr.SessionUnbound(time, suite), nil
	}
}

func makeOffer(input offerInput) (picr.Offer, error) {
	minPQLevel, err := required("offer", "min_pq_level", input.MinPQLevel)
	if err != nil {
		return picr.Offer{}, err
	}
	suiteTexts, err := required("offer", "suites", input.Suites)
	if err != nil {
		return picr.Offer{}, err
	}
	suites, err := parseSuiteList(suiteTexts)
	if err != nil {
		return picr.Offer{}, err
	}
	return picr.NewOffer(minPQLevel, suites), nil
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
	case picr.SuiteChanged:
		out["kind"] = "SuiteChanged"
		out["from"] = suiteHex(kind.From)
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
	case picr.TransportUnobserved:
		out["kind"] = "TransportUnobserved"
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

func configErrorJSON(err error) (map[string]any, error) {
	out := make(map[string]any)
	var globalMin *picr.GlobalMinAboveMaxError
	var staticPin *picr.StaticPinAboveMaxError
	var zeroMaxAge *picr.ZeroMaxAgeError
	var zeroCapacity *picr.ZeroCapacityError
	switch {
	case errors.As(err, &globalMin):
		out["kind"] = "GlobalMinAboveMax"
		out["level"] = globalMin.Level
	case errors.As(err, &staticPin):
		out["kind"] = "StaticPinAboveMax"
		out["level"] = staticPin.Level
	case errors.As(err, &zeroMaxAge):
		out["kind"] = "ZeroMaxAge"
	case errors.As(err, &zeroCapacity):
		out["kind"] = "ZeroCapacity"
	default:
		return nil, fmt.Errorf("unknown config error type %T", err)
	}
	return out, nil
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
	name, err := required("pin case", "name", input.Name)
	if err != nil {
		return err
	}
	caseContext := fmt.Sprintf("pin case %s", name)
	policyInput, err := required(caseContext, "policy", input.Policy)
	if err != nil {
		return err
	}
	policy, err := makePolicy(policyInput)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	staticPinInput, err := required(caseContext, "static_pins", input.StaticPins)
	if err != nil {
		return err
	}
	staticPins := make(map[string]uint8, len(staticPinInput))
	for peer, level := range staticPinInput {
		if level == nil {
			return fmt.Errorf("%s: static pin for %q has a null level", caseContext, peer)
		}
		staticPins[peer] = *level
	}
	steps, err := required(caseContext, "steps", input.Steps)
	if err != nil {
		return err
	}
	store, err := picr.NewPinStore[string](policy)
	if len(input.PolicyError) != 0 {
		if err == nil {
			return errors.New("pin store constructor unexpectedly accepted invalid policy")
		}
		actual, conversionErr := configErrorJSON(err)
		if conversionErr != nil {
			return fmt.Errorf("policy: %w", conversionErr)
		}
		if err := compareJSON(input.PolicyError, actual); err != nil {
			return fmt.Errorf("policy error: %w", err)
		}
		if len(staticPins) != 0 {
			return errors.New("invalid-policy case has static pins")
		}
		if len(steps) != 0 {
			return errors.New("invalid-policy case has replay steps")
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	for peer, level := range staticPins {
		if err := store.SetStaticPin(peer, level); err != nil {
			return fmt.Errorf("static pin for %q: %w", peer, err)
		}
	}

	for index, step := range steps {
		stepContext := fmt.Sprintf("%s step %d", caseContext, index)
		op, err := required(stepContext, "op", step.Op)
		if err != nil {
			return err
		}
		context := fmt.Sprintf("%s (%s)", stepContext, op)
		var actual any
		var replacementStore *picr.PinStore[string]
		switch op {
		case "observe":
			peer, err := required(context, "peer", step.Peer)
			if err != nil {
				return err
			}
			sessionInput, err := required(context, "session", step.Session)
			if err != nil {
				return err
			}
			outcome, err := observe(store, peer, sessionInput, registry)
			if err != nil {
				return fmt.Errorf("%s: session: %w", context, err)
			}
			events, err := eventsJSON(outcome.Events)
			if err != nil {
				return fmt.Errorf("%s: %w", context, err)
			}
			actual = map[string]any{
				"verdict": outcome.Verdict.String(),
				"events":  events,
			}
		case "reset":
			peer, err := required(context, "peer", step.Peer)
			if err != nil {
				return err
			}
			now, err := required(context, "time", step.Time)
			if err != nil {
				return err
			}
			events := make([]map[string]any, 0, 1)
			if event, ok := store.Reset(peer, now); ok {
				encoded, err := eventJSON(event)
				if err != nil {
					return fmt.Errorf("%s: %w", context, err)
				}
				events = append(events, encoded)
			}
			actual = map[string]any{"events": events}
		case "restore":
			peer, err := required(context, "peer", step.Peer)
			if err != nil {
				return err
			}
			pinInput, err := required(context, "pin", step.Pin)
			if err != nil {
				return err
			}
			pin, err := makePin(context, pinInput)
			if err != nil {
				return err
			}
			if _, err := required(context, "time", step.Time); err != nil {
				return err
			}
			ok := store.Restore(peer, pin)
			actual = map[string]any{"ok": ok}
		case "query":
			peer, err := required(context, "peer", step.Peer)
			if err != nil {
				return err
			}
			now, err := required(context, "time", step.Time)
			if err != nil {
				return err
			}
			actual = map[string]any{
				"required_pq_level": store.RequiredPQLevel(peer, now),
				"binding_expected":  store.BindingExpected(peer, now),
			}
		case "check_pins":
			actual = map[string]any{"pins": pinsJSON(store.Pins())}
		case "export_restore":
			if _, err := required(context, "time", step.Time); err != nil {
				return err
			}
			exportedPins := store.Pins()
			exported := pinsJSON(exportedPins)
			migrated, err := picr.NewPinStore[string](policy)
			if err != nil {
				return fmt.Errorf("%s: policy: %w", context, err)
			}
			for peer, level := range staticPins {
				if err := migrated.SetStaticPin(peer, level); err != nil {
					return fmt.Errorf("%s: static pin for %q: %w", context, peer, err)
				}
			}

			peers := make([]string, 0, len(exportedPins))
			for peer := range exportedPins {
				peers = append(peers, peer)
			}
			sort.Strings(peers)
			restore := make([]map[string]any, 0, len(peers))
			for _, peer := range peers {
				ok := migrated.Restore(peer, exportedPins[peer])
				restore = append(restore, map[string]any{"peer": peer, "ok": ok})
			}
			extraPins, err := required(context, "extra_pins", step.ExtraPins)
			if err != nil {
				return err
			}
			for index, extra := range extraPins {
				extraContext := fmt.Sprintf("%s extra_pins[%d]", context, index)
				peer, err := required(extraContext, "peer", extra.Peer)
				if err != nil {
					return err
				}
				pinInput, err := required(extraContext, "pin", extra.Pin)
				if err != nil {
					return err
				}
				pin, err := makePin(extraContext, pinInput)
				if err != nil {
					return err
				}
				ok := migrated.Restore(peer, pin)
				restore = append(restore, map[string]any{"peer": peer, "ok": ok})
			}

			probePeer, err := required(context, "probe_peer", step.ProbePeer)
			if err != nil {
				return err
			}
			probeInput, err := required(context, "probe", step.Probe)
			if err != nil {
				return err
			}
			outcome, err := observe(migrated, probePeer, probeInput, registry)
			if err != nil {
				return fmt.Errorf("%s: probe: %w", context, err)
			}
			events, err := eventsJSON(outcome.Events)
			if err != nil {
				return fmt.Errorf("%s: %w", context, err)
			}
			actual = map[string]any{
				"exported": exported,
				"restore":  restore,
				"verdict":  outcome.Verdict.String(),
				"events":   events,
				"pins":     pinsJSON(migrated.Pins()),
			}
			replacementStore = migrated
		default:
			return fmt.Errorf("%s: unknown op", context)
		}
		if err := compareJSON(step.Expect, actual); err != nil {
			return fmt.Errorf("%s: %w", context, err)
		}
		if replacementStore != nil {
			store = replacementStore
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
	operation := "expected"
	if verify {
		operation = "verify"
	}
	name, err := required("nego case", "name", input.Name)
	if err != nil {
		return err
	}
	context := fmt.Sprintf("nego case %s %s", name, operation)
	initiatorInput, err := required(context, "initiator", input.Initiator)
	if err != nil {
		return err
	}
	initiator, err := makeOffer(initiatorInput)
	if err != nil {
		return fmt.Errorf("%s: initiator offer: %w", context, err)
	}
	responderInput, err := required(context, "responder", input.Responder)
	if err != nil {
		return err
	}
	responder, err := makeOffer(responderInput)
	if err != nil {
		return fmt.Errorf("%s: responder offer: %w", context, err)
	}
	var suite picr.SuiteID
	var resultErr error
	if verify {
		actualText, err := required(context, "actual", input.Actual)
		if err != nil {
			return err
		}
		actual, err := parseSuiteID(actualText)
		if err != nil {
			return fmt.Errorf("%s: actual suite: %w", context, err)
		}
		suite, resultErr = picr.Verify(initiator, responder, actual, registry)
	} else {
		suite, resultErr = picr.Expected(initiator, responder, registry)
	}
	actualJSONValue, err := negoResultJSON(suite, resultErr)
	if err != nil {
		return fmt.Errorf("%s: %w", context, err)
	}
	if err := compareJSON(input.Result, actualJSONValue); err != nil {
		return fmt.Errorf("%s: %w", context, err)
	}
	return nil
}

func replayDecodeCase(index int, input decodeCaseInput) error {
	context := fmt.Sprintf("decode case %d", index)
	hexText, err := required(context, "hex", input.Hex)
	if err != nil {
		return err
	}
	buf, err := parseHexBytes(hexText)
	if err != nil {
		return fmt.Errorf("%s: %w", context, err)
	}
	offer, decodeErr := picr.DecodeOffer(buf)
	var actual any
	if decodeErr == nil {
		encoded, err := offer.Encode()
		if err != nil {
			return fmt.Errorf("%s: accepted offer failed to encode: %w", context, err)
		}
		if !bytes.Equal(encoded, buf) {
			return fmt.Errorf("%s: re-encoded %x, want %x", context, encoded, buf)
		}
		again, err := picr.DecodeOffer(encoded)
		if err != nil || !reflect.DeepEqual(again, offer) {
			return fmt.Errorf("%s: round trip got %+v (%v), want %+v", context, again, err, offer)
		}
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

// checkFieldNames rejects object keys that match a field of the input
// type only when case is ignored. encoding/json accepts such keys, while
// the JS and Python replays treat the real field as missing.
func checkFieldNames(context string, value any, typ reflect.Type) error {
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	switch typ.Kind() {
	case reflect.Struct:
		object, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		for index := range typ.NumField() {
			field := typ.Field(index)
			name := field.Tag.Get("json")
			for key, child := range object {
				if key == name {
					if err := checkFieldNames(context+"."+name, child, field.Type); err != nil {
						return err
					}
				} else if strings.EqualFold(key, name) {
					return fmt.Errorf("%s: field %q must be spelled %q", context, key, name)
				}
			}
		}
	case reflect.Slice:
		items, ok := value.([]any)
		if !ok {
			return nil
		}
		for index, item := range items {
			if err := checkFieldNames(fmt.Sprintf("%s[%d]", context, index), item, typ.Elem()); err != nil {
				return err
			}
		}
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
	var untyped any
	if err := json.Unmarshal(data, &untyped); err != nil {
		return runCounts{}, fmt.Errorf("invalid trace JSON: %w", err)
	}
	if err := checkFieldNames("trace", untyped, reflect.TypeOf(trace)); err != nil {
		return runCounts{}, err
	}
	registryEntries, err := required("trace", "registry", trace.Registry)
	if err != nil {
		return runCounts{}, err
	}
	registry, err := buildRegistry(registryEntries)
	if err != nil {
		return runCounts{}, err
	}
	pinCases, err := required("trace", "cases", trace.Cases)
	if err != nil {
		return runCounts{}, err
	}
	nego, err := required("trace", "nego", trace.Nego)
	if err != nil {
		return runCounts{}, err
	}
	expectedCases, err := required("trace nego", "expected", nego.Expected)
	if err != nil {
		return runCounts{}, err
	}
	verifyCases, err := required("trace nego", "verify", nego.Verify)
	if err != nil {
		return runCounts{}, err
	}
	decodeCases, err := required("trace", "decode", trace.Decode)
	if err != nil {
		return runCounts{}, err
	}
	counts := runCounts{
		pinCases:     len(pinCases),
		negoExpected: len(expectedCases),
		negoVerify:   len(verifyCases),
		decodeCases:  len(decodeCases),
	}
	if counts.pinCases == 0 || counts.negoExpected == 0 || counts.negoVerify == 0 || counts.decodeCases == 0 {
		return counts, fmt.Errorf("trace has an empty section: pin %d, nego expected %d, nego verify %d, decode %d", counts.pinCases, counts.negoExpected, counts.negoVerify, counts.decodeCases)
	}
	for _, pinCase := range pinCases {
		if pinCase.Steps != nil {
			counts.pinSteps += len(*pinCase.Steps)
		}
		if err := replayPinCase(pinCase, registry); err != nil {
			return counts, err
		}
	}
	for _, negoCase := range expectedCases {
		if err := replayNegoCase(negoCase, false, registry); err != nil {
			return counts, err
		}
	}
	for _, negoCase := range verifyCases {
		if err := replayNegoCase(negoCase, true, registry); err != nil {
			return counts, err
		}
	}
	for index, decodeCase := range decodeCases {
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
