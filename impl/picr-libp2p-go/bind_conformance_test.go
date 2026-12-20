package picrlibp2p

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

type bpTNoiseVector struct {
	Version  int                  `json:"version"`
	Registry string               `json:"registry"`
	Decode   []bpTNoiseDecodeCase `json:"decode"`
	Verify   []bpTNoiseVerifyCase `json:"verify"`
}

type bpTNoiseDecodeCase struct {
	Name       string             `json:"name"`
	PayloadHex string             `json:"payload_hex"`
	Comment    string             `json:"comment"`
	Expect     bpTNoiseDecodeWant `json:"expect"`
}

type bpTNoiseDecodeWant struct {
	Outcome      string                  `json:"outcome"`
	Offer        *bpTNoiseOffer          `json:"offer"`
	CanonicalHex string                  `json:"canonical_hex"`
	OfferError   *bpTNoiseOfferErrorWant `json:"offer_error"`
}

type bpTNoiseOffer struct {
	Version    uint16   `json:"version"`
	MinPQLevel uint8    `json:"min_pq_level"`
	Suites     []string `json:"suites"`
}

type bpTNoiseOfferErrorWant struct {
	Kind    string `json:"kind"`
	Version uint16 `json:"version"`
	Count   int    `json:"count"`
	Level   uint8  `json:"level"`
	Suite   string `json:"suite"`
}

type bpTNoiseVerifyCase struct {
	Name   string               `json:"name"`
	Role   string               `json:"role"`
	Local  bpTNoiseNegoOffer    `json:"local"`
	Remote bpTNoiseNegoOffer    `json:"remote"`
	Actual string               `json:"actual"`
	Result bpTNoiseVerifyResult `json:"result"`
}

type bpTNoiseNegoOffer struct {
	MinPQLevel uint8    `json:"min_pq_level"`
	Suites     []string `json:"suites"`
}

type bpTNoiseVerifyResult struct {
	OK    string                 `json:"ok"`
	Error *bpTNoiseNegoErrorWant `json:"error"`
}

type bpTNoiseNegoErrorWant struct {
	Kind     string                  `json:"kind"`
	Expected string                  `json:"expected"`
	Actual   string                  `json:"actual"`
	Error    *bpTNoiseOfferErrorWant `json:"error"`
}

func loadBPNoiseVector(t *testing.T) bpTNoiseVector {
	t.Helper()
	data, err := os.ReadFile("../../tests/vectors/bp_t_noise.json")
	if err != nil {
		t.Fatalf("read BP-T Noise vector: %v", err)
	}
	var vector bpTNoiseVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatalf("parse BP-T Noise vector: %v", err)
	}
	return vector
}

func bpTHex(t *testing.T, s string) []byte {
	t.Helper()
	if len(s)%2 != 0 {
		t.Fatalf("odd-length hex %q", s)
	}
	decoded, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return decoded
}

func bpTSuite(t *testing.T, value string) picr.SuiteID {
	t.Helper()
	hexValue, ok := strings.CutPrefix(value, "0x")
	if !ok || len(hexValue) != 4 {
		t.Fatalf("suite %q is not a four-digit hexadecimal suite id", value)
	}
	parsed, err := strconv.ParseUint(hexValue, 16, 16)
	if err != nil {
		t.Fatalf("suite %q is not hexadecimal: %v", value, err)
	}
	return picr.SuiteID(parsed)
}

func bpTSuites(t *testing.T, values []string) []picr.SuiteID {
	t.Helper()
	suites := make([]picr.SuiteID, len(values))
	for i, value := range values {
		suites[i] = bpTSuite(t, value)
	}
	return suites
}

func bpTOffer(t *testing.T, value bpTNoiseOffer) picr.Offer {
	t.Helper()
	return picr.Offer{
		PICRVersion: value.Version,
		MinPQLevel:  value.MinPQLevel,
		Suites:      bpTSuites(t, value.Suites),
	}
}

func bpTNegoOffer(t *testing.T, value bpTNoiseNegoOffer) picr.Offer {
	t.Helper()
	return picr.NewOffer(value.MinPQLevel, bpTSuites(t, value.Suites))
}

func assertBPNoiseOfferError(t *testing.T, err error, want *bpTNoiseOfferErrorWant) {
	t.Helper()
	if want == nil {
		return
	}
	switch want.Kind {
	case "Truncated":
		var target *picr.OfferTruncatedError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry OfferTruncatedError", err)
		}
	case "TrailingBytes":
		var target *picr.OfferTrailingBytesError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry OfferTrailingBytesError", err)
		}
	case "UnsupportedVersion":
		var target *picr.OfferUnsupportedVersionError
		if !errors.As(err, &target) || target.Version != want.Version {
			t.Fatalf("error %v does not carry UnsupportedVersion(%d)", err, want.Version)
		}
	case "NoSuites":
		var target *picr.OfferNoSuitesError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry OfferNoSuitesError", err)
		}
	case "TooManySuites":
		var target *picr.OfferTooManySuitesError
		if !errors.As(err, &target) || target.Count != want.Count {
			t.Fatalf("error %v does not carry TooManySuites(%d)", err, want.Count)
		}
	case "DuplicateSuite":
		var target *picr.OfferDuplicateSuiteError
		if !errors.As(err, &target) || target.Suite != bpTSuite(t, want.Suite) {
			t.Fatalf("error %v does not carry DuplicateSuite(%s)", err, want.Suite)
		}
	case "MinPqLevelOutOfRange":
		var target *picr.OfferMinPQLevelOutOfRangeError
		if !errors.As(err, &target) || target.Level != want.Level {
			t.Fatalf("error %v does not carry MinPqLevelOutOfRange(%d)", err, want.Level)
		}
	default:
		t.Fatalf("unknown offer error kind %q", want.Kind)
	}
}

func assertBPNoiseNegoError(t *testing.T, err error, want *bpTNoiseNegoErrorWant) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error; want %s", want.Kind)
	}
	switch want.Kind {
	case "NoMutualSuite":
		var target *picr.NoMutualSuiteError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry NoMutualSuiteError", err)
		}
	case "Mismatch":
		var target *picr.MismatchError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry MismatchError", err)
		}
		if target.Expected != bpTSuite(t, want.Expected) || target.Actual != bpTSuite(t, want.Actual) {
			t.Fatalf("mismatch expected %#x actual %#x; want %s/%s", target.Expected, target.Actual, want.Expected, want.Actual)
		}
	case "InitiatorMalformed":
		var target *picr.InitiatorMalformedError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry InitiatorMalformedError", err)
		}
		assertBPNoiseOfferError(t, err, want.Error)
	case "ResponderMalformed":
		var target *picr.ResponderMalformedError
		if !errors.As(err, &target) {
			t.Fatalf("error %v does not carry ResponderMalformedError", err)
		}
		assertBPNoiseOfferError(t, err, want.Error)
	default:
		t.Fatalf("unknown negotiation error kind %q", want.Kind)
	}
}

func TestSharedBPNoiseCarrierConformance(t *testing.T) {
	vector := loadBPNoiseVector(t)
	if vector.Version != 1 {
		t.Fatalf("BP-T Noise vector version %d; want 1", vector.Version)
	}
	if vector.Registry != "standard" {
		t.Fatalf("BP-T Noise vector registry %q; want standard", vector.Registry)
	}
	if len(vector.Decode) == 0 {
		t.Fatal("BP-T Noise vector has no decode cases")
	}

	names := make(map[string]bool)
	for _, tc := range vector.Decode {
		if names[tc.Name] {
			t.Fatalf("duplicate decode case %q", tc.Name)
		}
		names[tc.Name] = true
		t.Run("decode/"+tc.Name, func(t *testing.T) {
			payload := bpTHex(t, tc.PayloadHex)
			got, present, err := DecodeOfferCarrier(payload)
			switch tc.Expect.Outcome {
			case "present":
				if err != nil {
					t.Fatalf("decode: unexpected error %v", err)
				}
				if !present {
					t.Fatal("decode: offer reported absent")
				}
				if tc.Expect.Offer == nil {
					t.Fatal("present case lacks an offer expectation")
				}
				want := bpTOffer(t, *tc.Expect.Offer)
				if got.PICRVersion != want.PICRVersion || got.MinPQLevel != want.MinPQLevel || !slices.Equal(got.Suites, want.Suites) {
					t.Fatalf("offer = %+v, want %+v", got, want)
				}
				canonical, err := EncodeOfferField(got)
				if err != nil {
					t.Fatalf("re-encode decoded offer: %v", err)
				}
				if wantCanonical := bpTHex(t, tc.Expect.CanonicalHex); !bytes.Equal(canonical, wantCanonical) {
					t.Fatalf("canonical encode = %x, want %x", canonical, wantCanonical)
				}
			case "absent":
				if err != nil {
					t.Fatalf("decode: unexpected error %v", err)
				}
				if present {
					t.Fatal("decode: offer reported present, want absent")
				}
			case "malformed":
				if err == nil {
					t.Fatal("decode: no error")
				}
				if present {
					t.Fatal("decode: present set alongside error")
				}
				if !errors.Is(err, ErrOfferCarrierMalformed) {
					t.Fatalf("decode error %v does not wrap ErrOfferCarrierMalformed", err)
				}
				assertBPNoiseOfferError(t, err, tc.Expect.OfferError)
			default:
				t.Fatalf("unknown decode outcome %q", tc.Expect.Outcome)
			}
		})
	}
}

func TestSharedBPNoiseVerifyConformance(t *testing.T) {
	vector := loadBPNoiseVector(t)
	if len(vector.Verify) == 0 {
		t.Fatal("BP-T Noise vector has no verify cases")
	}
	registry := picr.StandardRegistry()
	names := make(map[string]bool)
	for _, tc := range vector.Verify {
		if names[tc.Name] {
			t.Fatalf("duplicate verify case %q", tc.Name)
		}
		names[tc.Name] = true
		t.Run("verify/"+tc.Name, func(t *testing.T) {
			var role picr.Role
			switch tc.Role {
			case "initiator":
				role = picr.RoleInitiator
			case "responder":
				role = picr.RoleResponder
			default:
				t.Fatalf("unknown role %q", tc.Role)
			}
			local := bpTNegoOffer(t, tc.Local)
			remote := bpTNegoOffer(t, tc.Remote)
			actual := bpTSuite(t, tc.Actual)
			got, err := picr.VerifyAs(role, local, remote, actual, registry)
			if tc.Result.OK != "" {
				if tc.Result.Error != nil {
					t.Fatal("verify result has both ok and error")
				}
				want := bpTSuite(t, tc.Result.OK)
				if err != nil || got != want {
					t.Fatalf("verify = %#x, %v; want %#x, nil", got, err, want)
				}
				return
			}
			if tc.Result.Error == nil {
				t.Fatal("verify result has neither ok nor error")
			}
			if err == nil {
				t.Fatalf("verify succeeded with %#x; want %s", got, tc.Result.Error.Kind)
			}
			assertBPNoiseNegoError(t, err, tc.Result.Error)
		})
	}
}

func TestBPNoiseVectorSuiteFormatting(t *testing.T) {
	vector := loadBPNoiseVector(t)
	for _, tc := range vector.Decode {
		if strings.ToLower(tc.PayloadHex) != tc.PayloadHex {
			t.Fatalf("%s payload_hex is not lowercase", tc.Name)
		}
		if tc.Expect.Outcome == "present" && tc.Expect.Offer != nil {
			if strings.ToLower(tc.Expect.CanonicalHex) != tc.Expect.CanonicalHex {
				t.Fatalf("%s canonical_hex is not lowercase", tc.Name)
			}
			for _, suite := range tc.Expect.Offer.Suites {
				if fmt.Sprintf("0x%04x", bpTSuite(t, suite)) != suite {
					t.Fatalf("%s suite %q is not canonical hexadecimal", tc.Name, suite)
				}
			}
		}
	}
}
