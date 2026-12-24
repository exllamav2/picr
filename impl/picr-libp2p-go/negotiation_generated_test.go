package picrlibp2p

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"testing"

	"github.com/libp2p/go-libp2p/core/protocol"
)

// TestSharedNegotiationDecodeConformance replays the generated decode cases
// that tools/check_codec_properties.py negotiation writes into
// PICR_NEGOTIATION_CASES. The expected outcome comes from the independent
// model in tools/test_negotiation_check.py.
func TestSharedNegotiationDecodeConformance(t *testing.T) {
	path := os.Getenv("PICR_NEGOTIATION_CASES")
	if path == "" {
		t.Skip("PICR_NEGOTIATION_CASES is not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Decode []struct {
			Name   string `json:"name"`
			Hex    string `json:"frame_hex"`
			Role   string `json:"role"`
			Expect struct {
				Result    string   `json:"result"`
				Kind      string   `json:"kind"`
				Protocols []string `json:"protocols"`
				RawHex    string   `json:"raw_hex"`
			} `json:"expect"`
		} `json:"decode"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Decode) == 0 {
		t.Fatal("no generated negotiation cases")
	}
	for _, tc := range cases.Decode {
		input := fromHex(t, tc.Hex)
		role := negotiationDialer
		if tc.Role == "listener" {
			role = negotiationListener
		}
		raw, line, err := readNegotiationFrame(bytes.NewReader(input))
		switch tc.Expect.Result {
		case "closed":
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("%s: got %v, want an EOF error", tc.Name, err)
			}
		case "refused":
			switch tc.Expect.Kind {
			case "Unexpected":
				var refused *NegotiationError
				if !errors.As(err, &refused) || refused.Kind != NegotiationUnexpected {
					t.Fatalf("%s: got %v, want an Unexpected refusal", tc.Name, err)
				}
			case "Malformed":
				if err != nil {
					t.Fatalf("%s: frame read failed: %v", tc.Name, err)
				}
				if bytes.Compare(raw, fromHex(t, tc.Expect.RawHex)) != 0 {
					t.Fatalf("%s: read %x, want frame %s", tc.Name, raw, tc.Expect.RawHex)
				}
				if _, err := decodeNegotiation(line, role); err == nil {
					t.Fatalf("%s: malformed message decoded", tc.Name)
				}
			default:
				t.Fatalf("%s: unknown refusal kind %q", tc.Name, tc.Expect.Kind)
			}
		case "message":
			if err != nil {
				t.Fatalf("%s: frame read failed: %v", tc.Name, err)
			}
			if bytes.Compare(raw, fromHex(t, tc.Expect.RawHex)) != 0 {
				t.Fatalf("%s: read %x, want frame %s", tc.Name, raw, tc.Expect.RawHex)
			}
			protocols, err := decodeNegotiation(line, role)
			if err != nil {
				t.Fatalf("%s: %v", tc.Name, err)
			}
			want := make([]protocol.ID, len(tc.Expect.Protocols))
			for i, id := range tc.Expect.Protocols {
				want[i] = protocol.ID(id)
			}
			if !slices.Equal(protocols, want) {
				t.Fatalf("%s: decoded %v, want %v", tc.Name, protocols, want)
			}
			// A decoded message has exactly one encoding: its own.
			encoded, err := encodeNegotiation(role, protocols)
			if err != nil {
				t.Fatalf("%s: decoded list does not encode: %v", tc.Name, err)
			}
			if bytes.Compare(encoded, raw) != 0 {
				t.Fatalf("%s: %x encodes to %x", tc.Name, raw, encoded)
			}
		default:
			t.Fatalf("%s: unknown result %q", tc.Name, tc.Expect.Result)
		}
	}
}
