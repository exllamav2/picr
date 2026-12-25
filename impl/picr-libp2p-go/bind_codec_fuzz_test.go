package picrlibp2p

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

func addOfferCarrierFuzzSeed(f *testing.F, seed string) {
	compact := bytes.ReplaceAll([]byte(seed), []byte(" "), nil)
	raw, err := hex.DecodeString(string(compact))
	if err != nil {
		f.Fatalf("bad offer carrier seed: %v", err)
	}
	f.Add(raw)
}

func FuzzDecodeOfferCarrier(f *testing.F) {
	for _, seed := range []string{
		"22 0b ca 61 08 00 02 03 02 11 ec 00 1d",
		"22 09 ca 61 06 00 02 00 01 00 1d",
		"22 00",
		"",
		"22",
		"ca 61 08 00 02 03 02 11 ec 00 1d",
		"22 0b ca 61 08 00 02 03 02 11 ec 11 ec",
		"22 0c ca 61 00 ca 61 06 00 02 00 01 00 1d",
		"2d 00 00 00 00 22 09 ca 61 06 00 02 00 01 00 1d",
		// Pre-1561 legacy field 100: an unknown field now.
		"22 0b a2 06 08 00 02 03 02 11 ec 00 1d",
	} {
		addOfferCarrierFuzzSeed(f, seed)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		offer, present, err := DecodeOfferCarrier(input)
		if err != nil {
			return
		}
		if !present {
			return
		}
		encoded, err := offer.Encode()
		if err != nil {
			t.Fatalf("decoded carrier offer does not encode: %v", err)
		}
		decodedAgain, err := picr.DecodeOffer(encoded)
		if err != nil {
			t.Fatalf("encoded carrier offer does not decode: %v", err)
		}
		if !reflect.DeepEqual(decodedAgain, offer) {
			t.Fatalf("carrier offer round trip changed value: got %#v, want %#v", decodedAgain, offer)
		}
		field, err := EncodeOfferField(offer)
		if err != nil {
			t.Fatalf("decoded carrier offer does not encode as a carrier: %v", err)
		}
		canonical, present, err := DecodeOfferCarrier(field)
		if err != nil {
			t.Fatalf("canonical carrier does not decode: %v", err)
		}
		if !present {
			t.Fatalf("canonical carrier lost its offer")
		}
		if !reflect.DeepEqual(canonical, offer) {
			t.Fatalf("canonical carrier round trip changed value: got %#v, want %#v", canonical, offer)
		}
	})
}
