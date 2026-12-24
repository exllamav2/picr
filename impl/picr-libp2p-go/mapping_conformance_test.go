package picrlibp2p

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type guardMappingVector struct {
	Version           int `json:"version"`
	SecurityProtocols []struct {
		ID         string `json:"id"`
		Kind       string `json:"kind"`
		Suite      string `json:"suite"`
		Provenance string `json:"provenance"`
	} `json:"securityProtocols"`
	TransportProtocols []struct {
		ID      string            `json:"id"`
		Kind    string            `json:"kind"`
		Support map[string]string `json:"support"`
	} `json:"transportProtocols"`
	TLSGroups []struct {
		Suite     string   `json:"suite"`
		Canonical string   `json:"canonical"`
		Aliases   []string `json:"aliases"`
	} `json:"tlsGroups"`
	UnknownExamples struct {
		Protocols     []string `json:"protocols"`
		TLSGroupNames []string `json:"tlsGroupNames"`
	} `json:"unknownExamples"`
}

func loadGuardMappingVector(t *testing.T) guardMappingVector {
	t.Helper()
	data, err := os.ReadFile("../../tests/vectors/guard_mapping.json")
	if err != nil {
		t.Fatalf("read guard mapping vector: %v", err)
	}
	var vector guardMappingVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatalf("parse guard mapping vector: %v", err)
	}
	return vector
}

func mappingSuiteHex(t *testing.T, value string) picr.SuiteID {
	t.Helper()
	hex, ok := strings.CutPrefix(value, "0x")
	if !ok {
		t.Fatalf("suite %q does not use 0x hexadecimal", value)
	}
	parsed, err := strconv.ParseUint(hex, 16, 16)
	if err != nil {
		t.Fatalf("suite %q is not hexadecimal: %v", value, err)
	}
	return picr.SuiteID(parsed)
}

func TestSharedGuardMappingConformance(t *testing.T) {
	vector := loadGuardMappingVector(t)
	if vector.Version != 1 {
		t.Fatalf("guard mapping version %d; want 1", vector.Version)
	}
	remote := randomPeerID(t)
	plain := newFakeSecureConn(remote)
	tlsConn := newFakeTLSConn(remote, 0x11ec)

	type securityRow struct {
		kind  string
		suite string
	}
	rowsByID := make(map[string]securityRow)
	for _, row := range vector.SecurityProtocols {
		if row.Provenance != "observed" && row.Provenance != "asserted" {
			t.Fatalf("%s has provenance %q", row.ID, row.Provenance)
		}
		if _, duplicate := rowsByID[row.ID]; duplicate {
			t.Fatalf("duplicate security protocol row %s", row.ID)
		}
		rowsByID[row.ID] = securityRow{kind: row.Kind, suite: row.Suite}

		switch row.Kind {
		case "fixed":
			suite, ok := DefaultSuiteMapper(protocol.ID(row.ID), plain)
			want := mappingSuiteHex(t, row.Suite)
			if !ok || suite != want {
				t.Fatalf("%s mapped to 0x%04x, %t; want 0x%04x, true", row.ID, suite, ok, want)
			}
		case "tls-negotiated-group":
			suite, ok := DefaultSuiteMapper(protocol.ID(row.ID), tlsConn)
			if !ok || suite != 0x11ec {
				t.Fatalf("%s with TLS group 0x11ec mapped to 0x%04x, %t; want 0x11ec, true", row.ID, suite, ok)
			}
			if _, ok := DefaultSuiteMapper(protocol.ID(row.ID), plain); ok {
				t.Fatalf("%s without TLS state reported a suite", row.ID)
			}
		case "unknown":
			if suite, ok := DefaultSuiteMapper(protocol.ID(row.ID), plain); ok {
				t.Fatalf("%s mapped to 0x%04x; want unknown", row.ID, suite)
			}
		default:
			t.Fatalf("%s has unknown row kind %q", row.ID, row.Kind)
		}
	}

	for id, mapping := range defaultSecurityProtocolMappings {
		row, ok := rowsByID[string(id)]
		if !ok {
			t.Fatalf("production protocol mapping %s is missing from guard_mapping.json", id)
		}
		switch mapping.kind {
		case securityProtocolFixed:
			if row.kind != "fixed" || mappingSuiteHex(t, row.suite) != mapping.suite {
				t.Fatalf("production fixed mapping %s does not match vector row %#v", id, row)
			}
		case securityProtocolTLSNegotiatedGroup:
			if row.kind != "tls-negotiated-group" {
				t.Fatalf("production negotiated-group mapping %s does not match vector row kind %q", id, row.kind)
			}
		}
	}

	for _, id := range vector.UnknownExamples.Protocols {
		if _, ok := rowsByID[id]; ok {
			t.Fatalf("unknown example %s has an explicit protocol row", id)
		}
		if suite, ok := DefaultSuiteMapper(protocol.ID(id), plain); ok {
			t.Fatalf("unknown example %s mapped to 0x%04x", id, suite)
		}
	}

	suites := make(map[picr.SuiteID]bool)
	aliases := make(map[string]bool)
	canonicalSuites := make(map[string]picr.SuiteID)
	for _, row := range vector.TLSGroups {
		suite := mappingSuiteHex(t, row.Suite)
		if suites[suite] {
			t.Fatalf("duplicate TLS group suite %#x", suite)
		}
		suites[suite] = true
		canonicalSuites[row.Canonical] = suite
		canonicalPresent := false
		for _, alias := range row.Aliases {
			if alias == row.Canonical {
				canonicalPresent = true
			}
			if aliases[alias] {
				t.Fatalf("duplicate TLS group alias %q", alias)
			}
			aliases[alias] = true
		}
		if !canonicalPresent {
			t.Fatalf("canonical TLS group %q missing from its aliases", row.Canonical)
		}
	}
	for canonical, want := range map[string]picr.SuiteID{
		"x25519":         picr.GroupX25519,
		"MLKEM768":       picr.GroupMLKEM768,
		"X25519MLKEM768": picr.GroupX25519MLKEM768,
	} {
		if got := canonicalSuites[canonical]; got != want {
			t.Fatalf("TLS group %s is 0x%04x in the vector; want 0x%04x", canonical, got, want)
		}
	}

	if len(vector.TransportProtocols) == 0 {
		t.Fatal("guard mapping vector has no transport protocol rows")
	}
	wantTransports := map[string]string{
		"/quic":          "observed",
		"/quic-v1":       "observed",
		"/webtransport":  "observed",
		"/webrtc-direct": "unobservable",
	}
	transportIDs := make(map[string]bool)
	for _, row := range vector.TransportProtocols {
		transportIDs[row.ID] = true
	}
	for required := range wantTransports {
		if !transportIDs[required] {
			t.Fatalf("missing transport row %s", required)
		}
	}
	for _, row := range vector.TransportProtocols {
		if row.Kind != "tls-negotiated-group" {
			t.Fatalf("transport %s kind %q; want tls-negotiated-group", row.ID, row.Kind)
		}
		for _, implementation := range []string{"rust", "go", "python", "js"} {
			if row.Support[implementation] == "" {
				t.Fatalf("transport %s lacks support state for %s", row.ID, implementation)
			}
		}
		want, known := wantTransports[row.ID]
		if !known {
			t.Fatalf("unreviewed Go support row for %s", row.ID)
		}
		if row.Support["go"] != want {
			t.Fatalf("transport %s Go support is %q; want %s", row.ID, row.Support["go"], want)
		}
	}
}
