package main

import (
	"encoding/json"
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

func TestMakeSessionPassesUnobservableThrough(t *testing.T) {
	input := decodeSessionInput(t, `{"time":7,"identity_authenticated":true,"suite":null,"binding_verified":false,"unobservable":true}`)
	session, err := makeSession(input)
	if err != nil {
		t.Fatalf("makeSession: %v", err)
	}
	if !session.Unobservable {
		t.Fatal("Unobservable = false, want true")
	}
	if session.Suite != nil || session.BindingVerified {
		t.Fatalf("unobservable session carried suite %v binding %v", session.Suite, session.BindingVerified)
	}
}

func TestMakeSessionAbsentUnobservableIsObservable(t *testing.T) {
	input := decodeSessionInput(t, `{"time":7,"identity_authenticated":true,"suite":"0x0202","binding_verified":false}`)
	session, err := makeSession(input)
	if err != nil {
		t.Fatalf("makeSession: %v", err)
	}
	if session.Unobservable {
		t.Fatal("absent unobservable key produced Unobservable = true")
	}
}

func TestMakeSessionRejectsUnobservableWithClaim(t *testing.T) {
	for _, raw := range []string{
		`{"time":7,"identity_authenticated":true,"suite":"0x0202","binding_verified":false,"unobservable":true}`,
		`{"time":7,"identity_authenticated":true,"suite":null,"binding_verified":true,"unobservable":true}`,
	} {
		input := decodeSessionInput(t, raw)
		if _, err := makeSession(input); err == nil {
			t.Fatalf("makeSession accepted an unobservable session with a claim: %s", raw)
		}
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
