package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func decodeSessionInput(t *testing.T, raw string) sessionInput {
	t.Helper()
	var input sessionInput
	if err := json.Unmarshal([]byte(raw), &input); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	return input
}

func TestMakeSession(t *testing.T) {
	registry := picr.StandardRegistry()
	suite := func(id picr.SuiteID) *picr.SuiteID { return &id }
	offer := picr.NewOffer(0, []picr.SuiteID{0x0202})
	binding, err := picr.VerifyBinding(offer, offer, 0x0202, registry)
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]picr.Session{
		`{"time":7,"suite":"0x0202","binding_verified":true}`:                   picr.SessionBound(7, binding),
		`{"time":7,"suite":"0x0202","binding_verified":false}`:                  picr.SessionUnbound(7, suite(0x0202)),
		`{"time":7,"suite":"0xfe00","binding_verified":false}`:                  picr.SessionUnbound(7, suite(0xfe00)),
		`{"time":7,"suite":null,"binding_verified":false}`:                      picr.SessionUnbound(7, nil),
		`{"time":7,"suite":null,"binding_verified":false,"unobservable":false}`: picr.SessionUnbound(7, nil),
		`{"time":7,"suite":null,"binding_verified":false,"unobservable":true}`:  picr.SessionUnobservable(7),
	} {
		if got, err := makeSession(decodeSessionInput(t, raw), registry); err != nil || got != want {
			t.Errorf("%s: got %+v, %v, want %+v", raw, got, err, want)
		}
	}
}

func TestMakeSessionRejectsClaimsThatNoSessionCanMake(t *testing.T) {
	for _, raw := range []string{
		`{"time":7,"suite":"0x0202","binding_verified":false,"unobservable":true}`,
		`{"time":7,"suite":null,"binding_verified":true,"unobservable":true}`,
		`{"time":7,"suite":null,"binding_verified":true}`,
		`{"time":7,"suite":"0xfe00","binding_verified":true}`,
	} {
		if got, err := makeSession(decodeSessionInput(t, raw), picr.StandardRegistry()); err == nil {
			t.Errorf("%s: got %+v, want an error", raw, got)
		}
	}
}

func TestObserveUsesTheIdentityFlag(t *testing.T) {
	registry := picr.StandardRegistry()
	for authenticated, pins := range map[string]int{"true": 1, "false": 0} {
		store, err := picr.NewPinStore[string](picr.DefaultPinPolicy())
		if err != nil {
			t.Fatal(err)
		}
		input := decodeSessionInput(t, `{"time":7,"identity_authenticated":`+authenticated+`,"suite":"0x0202","binding_verified":true}`)
		if _, err := observe(store, "peer", input, registry); err != nil || store.Len() != pins {
			t.Errorf("identity_authenticated %s: %d pins, %v, want %d", authenticated, store.Len(), err, pins)
		}
	}
	if _, err := observe(nil, "peer", decodeSessionInput(t, `{"time":7,"suite":null,"binding_verified":false}`), registry); err == nil {
		t.Error("observe accepted a session without identity_authenticated")
	}
}

func TestEventJSONTransportUnobserved(t *testing.T) {
	event := picr.AuditEvent[string]{
		Peer: "peer-u",
		Time: 3,
		Kind: picr.TransportUnobserved{},
	}
	out, err := eventJSON(event)
	if err != nil {
		t.Fatalf("eventJSON: %v", err)
	}
	if out["kind"] != "TransportUnobserved" {
		t.Fatalf("kind = %v, want TransportUnobserved", out["kind"])
	}
	if out["suite"] != nil {
		t.Fatalf("suite = %v, want nil", out["suite"])
	}
}

const replaySchemaControlTrace = `{
  "registry": [{"id":"0x0202","pq_level":3,"hybrid":true}],
  "cases": [{
    "name":"schema-control",
    "policy":{
      "global_min_pq_level":0,
      "on_weakened":"Log",
      "on_binding_lost":"Log",
      "on_unknown_suite":"Log",
      "max_age":100,
      "capacity":10
    },
    "static_pins":{"peer-a":3},
    "steps":[]
  }],
  "nego": {
    "expected": [{
      "name":"expected-control",
      "initiator":{"min_pq_level":0,"suites":["0x0202"]},
      "responder":{"min_pq_level":0,"suites":["0x0202"]},
      "result":{"ok":"0x0202"}
    }],
    "verify": [{
      "name":"verify-control",
      "initiator":{"min_pq_level":0,"suites":["0x0202"]},
      "responder":{"min_pq_level":0,"suites":["0x0202"]},
      "actual":"0x0202",
      "result":{"ok":"0x0202"}
    }]
  },
  "decode": [{
    "hex":"000200010202",
    "result":{"version":2,"min_pq_level":0,"suites":["0x0202"]}
  }]
}`

func runReplaySchemaTrace(t *testing.T, raw string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "trace.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := replay(path)
	return err
}

func TestReplayRejectsNullStaticPinLevel(t *testing.T) {
	if err := runReplaySchemaTrace(t, replaySchemaControlTrace); err != nil {
		t.Fatalf("control trace rejected: %v", err)
	}
	malformed := strings.Replace(replaySchemaControlTrace, `"static_pins":{"peer-a":3}`, `"static_pins":{"peer-a":null}`, 1)
	if err := runReplaySchemaTrace(t, malformed); err == nil {
		t.Fatal("replay accepted a null static pin level")
	}
}

func TestReplayRejectsCaseVariantFieldNames(t *testing.T) {
	for _, testCase := range []struct {
		name string
		old  string
		new  string
	}{
		{"policy floor", `"global_min_pq_level"`, `"GLOBAL_MIN_PQ_LEVEL"`},
		{"static pins", `"static_pins"`, `"STATIC_PINS"`},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			malformed := strings.Replace(replaySchemaControlTrace, testCase.old, testCase.new, 1)
			if malformed == replaySchemaControlTrace {
				t.Fatal("test fixture did not contain the field name")
			}
			if err := runReplaySchemaTrace(t, malformed); err == nil {
				t.Fatalf("replay accepted case-variant field %s", testCase.new)
			}
		})
	}
}
