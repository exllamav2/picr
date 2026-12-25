package picrlibp2p

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

// Spec bp-t-noise.md §7 transcripts, copied byte-for-byte.
const (
	// T1 message 2 (responder): min 3, suites [0x11ec, 0x001d].
	specT1Message2 = "22 0b ca 61 08 00 02 03 02 11 ec 00 1d"
	// T1 message 3 (initiator): min 0, suites [0x001d].
	specT1Message3 = "22 09 ca 61 06 00 02 00 01 00 1d"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	clean := strings.Join(strings.Fields(s), "")
	b, err := hex.DecodeString(clean)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func newOffer(t *testing.T, minPQ uint8, suites ...picr.SuiteID) picr.Offer {
	t.Helper()
	return picr.NewOffer(minPQ, suites)
}

func assertOffer(t *testing.T, got picr.Offer, want picr.Offer) {
	t.Helper()
	if got.PICRVersion != want.PICRVersion || got.MinPQLevel != want.MinPQLevel || !slices.Equal(got.Suites, want.Suites) {
		t.Fatalf("offer = %+v, want %+v", got, want)
	}
}

func TestOfferCarrierRoundTrip(t *testing.T) {
	maxSuites := make([]picr.SuiteID, picr.MaxSuites)
	for i := range maxSuites {
		maxSuites[i] = picr.SuiteID(0x1000 + i)
	}
	offers := []picr.Offer{
		newOffer(t, 0, 0x001d),
		newOffer(t, 3, 0x11ec, 0x001d),
		newOffer(t, 5, 0x11ec, 0x11ed, 0x001d),
		newOffer(t, 1, 0x9999, 0x0301),
		picr.NewOffer(picr.MaxPQLevel, maxSuites),
	}
	for _, want := range offers {
		field, err := EncodeOfferField(want)
		if err != nil {
			t.Fatalf("encode %+v: %v", want, err)
		}
		got, present, err := DecodeOfferCarrier(field)
		if err != nil {
			t.Fatalf("decode %+v: %v", want, err)
		}
		if !present {
			t.Fatalf("decode %+v: offer reported absent", want)
		}
		assertOffer(t, got, want)
	}
}

func TestOfferCarrierSpecT1Transcripts(t *testing.T) {
	responder := newOffer(t, 3, 0x11ec, 0x001d)
	initiator := newOffer(t, 0, 0x001d)

	cases := []struct {
		name  string
		offer picr.Offer
		hex   string
	}{
		{"message 2 responder", responder, specT1Message2},
		{"message 3 initiator", initiator, specT1Message3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := mustHex(t, tc.hex)
			got, err := EncodeOfferField(tc.offer)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("encode = %x, want %x", got, want)
			}
			decoded, present, err := DecodeOfferCarrier(want)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !present {
				t.Fatal("decode: offer reported absent")
			}
			assertOffer(t, decoded, tc.offer)
		})
	}
}

func TestOfferCarrierSpecT1ExactLength(t *testing.T) {
	// §7 T1: the message 2 fragment is 13 bytes, the message 3 fragment 11.
	if n := len(mustHex(t, specT1Message2)); n != 13 {
		t.Fatalf("message 2 fragment is %d bytes, want 13", n)
	}
	if n := len(mustHex(t, specT1Message3)); n != 11 {
		t.Fatalf("message 3 fragment is %d bytes, want 11", n)
	}
}

func TestOfferCarrierSpecT2Absent(t *testing.T) {
	// §7 T2: the initiator sends no picr_offer. Each of these is a
	// legitimate absent state, not an error.
	absent := map[string][]byte{
		"empty payload":           {},
		"no extensions field":     mustHex(t, "0a 02 61 62"),       // identity_key only
		"empty extensions":        mustHex(t, "22 00"),             // NoiseExtensions with no fields
		"stock extensions only":   mustHex(t, "22 04 0a 00 12 00"), // webtransport_certhashes, stream_muxers
		"unknown extension field": mustHex(t, "22 03 a8 06 01"),    // field 101, varint
		// The pre-1561 experimental field 100 is just another unknown
		// field now: a v0.2.0-alpha carrier counts as absent, not
		// as an offer.
		"legacy field 100 offer": mustHex(t, "22 0b a2 06 08 00 02 03 02 11 ec 00 1d"),
	}
	for name, payload := range absent {
		t.Run(name, func(t *testing.T) {
			_, present, err := DecodeOfferCarrier(payload)
			if err != nil {
				t.Fatalf("decode %x: unexpected error %v", payload, err)
			}
			if present {
				t.Fatalf("decode %x: reported present, want absent", payload)
			}
		})
	}
}

func TestOfferCarrierSkipsUnknownFields(t *testing.T) {
	// Unknown top-level fields of each wire type ahead of a valid carrier
	// must be skipped, not treated as errors.
	payload := mustHex(t, "08 05 0d 01 02 03 04 "+specT1Message2)
	got, present, err := DecodeOfferCarrier(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !present {
		t.Fatal("offer reported absent")
	}
	assertOffer(t, got, newOffer(t, 3, 0x11ec, 0x001d))
}

func TestOfferCarrierMalformedFailsClosed(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		// wantSentinel, if set, must also match via errors.Is.
		wantSentinel error
	}{
		// §7 malformed example: n_suites = 0.
		{"no suites", "22 07 ca 61 04 00 02 00 00", picr.ErrOfferNoSuites},
		{"trailing byte in offer", "22 0c ca 61 09 00 02 03 02 11 ec 00 1d 00", nil},
		{"truncated offer", "22 06 ca 61 03 00 02 03", nil},
		{"empty picr_offer", "22 03 ca 61 00", nil},
		{"bad picr_version", "22 09 ca 61 06 00 01 00 01 00 1d", picr.ErrOfferUnsupportedVersion},
		{"min_pq_level out of range", "22 09 ca 61 06 00 02 06 01 00 1d", nil},
		{"duplicate suite", "22 0b ca 61 08 00 02 00 02 11 ec 11 ec", nil},
		// Duplicate picr_offer fields. Spec Q3 is open; this codec rejects.
		{"duplicate picr_offer in one extensions", "22 12 " +
			"ca 61 06 00 02 00 01 00 1d " +
			"ca 61 06 00 02 00 01 00 1d", nil},
		{"duplicate picr_offer across extensions", "22 09 ca 61 06 00 02 00 01 00 1d " +
			"22 09 ca 61 06 00 02 00 01 00 1d", nil},
		{"picr_offer wrong wire type", "22 03 c8 61 01", nil},
		{"extensions wrong wire type", "20 01", nil},
		{"truncated inner length", "22 05 ca 61 08 00 02", nil},
		{"truncated tag", "a2", nil},
		{"zero field number", "02 00", nil},
		{"group wire type", "23", nil},
		{"unsupported wire type 6", "26 00", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := mustHex(t, tc.payload)
			_, present, err := DecodeOfferCarrier(payload)
			if err == nil {
				t.Fatalf("decode %x: no error", payload)
			}
			if present {
				t.Fatalf("decode %x: present set alongside error", payload)
			}
			if !errors.Is(err, ErrOfferCarrierMalformed) {
				t.Fatalf("decode %x: error %v does not wrap ErrOfferCarrierMalformed", payload, err)
			}
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("decode %x: error %v does not match %v", payload, err, tc.wantSentinel)
			}
			if tc.wantSentinel != nil && !strings.Contains(err.Error(), tc.wantSentinel.Error()) {
				t.Fatalf("decode %x: %q does not say %q", payload, err, tc.wantSentinel)
			}
		})
	}
}

func TestEncodeOfferFieldRejectsInvalidOffer(t *testing.T) {
	if _, err := EncodeOfferField(picr.NewOffer(0, nil)); !errors.Is(err, picr.ErrOfferNoSuites) {
		t.Fatalf("encode empty offer: err = %v, want ErrOfferNoSuites", err)
	}
	bad := picr.NewOffer(picr.MaxPQLevel+1, []picr.SuiteID{0x001d})
	if _, err := EncodeOfferField(bad); err == nil {
		t.Fatal("encode min_pq_level 6: no error")
	}
}

func TestOfferCarrierRejectsNonMinimalVarints(t *testing.T) {
	// Each tag, length and varint value must use the canonical (minimal)
	// encoding. The overlong forms carry a redundant trailing 0x00 byte.
	const offerBody = "ca 61 08 00 02 03 02 11 ec 00 1d"
	tests := []struct {
		name    string
		payload string
	}{
		// 12490 is ca 61. ca e1 00 is the same value with a redundant byte.
		{"overlong picr_offer tag", "22 0c ca e1 00 08 00 02 03 02 11 ec 00 1d"},
		// Field 4 wire type 2 is 0x22. a2 00 is the same value.
		{"overlong extensions tag", "a2 00 0b " + offerBody},
		// Length 11 is 0b. 8b 00 is the same value.
		{"overlong extensions length", "22 8b 00 " + offerBody},
		// Field 101 varint, tag a8 06. The overlong a8 86 00 is rejected.
		{"overlong unknown field tag", "a8 86 00 01"},
		// Value 1 is 01. 81 00 is the same value.
		{"overlong unknown varint value", "a8 06 81 00"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := mustHex(t, tc.payload)
			_, present, err := DecodeOfferCarrier(payload)
			if err == nil {
				t.Fatalf("decode %x: no error", payload)
			}
			if present {
				t.Fatalf("decode %x: present set alongside error", payload)
			}
			if !errors.Is(err, ErrOfferCarrierMalformed) {
				t.Fatalf("decode %x: error %v does not wrap ErrOfferCarrierMalformed", payload, err)
			}
		})
	}

	// The canonical multi-byte forms still decode. Field 101 = 128 is 80 01,
	// and it is skipped as an unknown field.
	t.Run("canonical multi-byte unknown varint is skipped", func(t *testing.T) {
		payload := mustHex(t, "22 04 a8 06 80 01")
		_, present, err := DecodeOfferCarrier(payload)
		if err != nil {
			t.Fatalf("decode %x: unexpected error %v", payload, err)
		}
		if present {
			t.Fatalf("decode %x: reported present, want absent", payload)
		}
	})
	t.Run("canonical zero varint value is accepted", func(t *testing.T) {
		payload := mustHex(t, "a8 06 00")
		if _, _, err := DecodeOfferCarrier(payload); err != nil {
			t.Fatalf("decode %x: unexpected error %v", payload, err)
		}
	})
}
