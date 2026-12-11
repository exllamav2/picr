package picr

import (
	"bytes"
	"encoding/hex"
	"reflect"
	"testing"
)

func FuzzDecodeOffer(f *testing.F) {
	seeds := []string{
		"0002000211ec001d",
		"0002030111ec",
		"0002050311ec11ed001d",
		"00020001001d",
		"00020000",
		"00010001001d",
		"00020601001d",
		"00020041",
		"0002000211ec11ec",
		"00020001001dff",
		"0002000100",
		"",
		"0002",
		"000200ff",
		"00030001001d",
		"0002ff01001d",
	}
	for _, seed := range seeds {
		buf, err := hex.DecodeString(seed)
		if err != nil {
			f.Fatalf("bad seed: %v", err)
		}
		f.Add(buf)
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		offer, err := DecodeOffer(input)
		if err != nil {
			return
		}
		encoded, err := offer.Encode()
		if err != nil {
			t.Fatalf("decoded offer does not encode: %v", err)
		}
		if !bytes.Equal(encoded, input) {
			t.Fatalf("decode/encode round trip changed bytes: input %x, encoded %x", input, encoded)
		}
		decodedAgain, err := DecodeOffer(encoded)
		if err != nil {
			t.Fatalf("encoded offer does not decode: %v", err)
		}
		if !reflect.DeepEqual(decodedAgain, offer) {
			t.Fatalf("round trip changed offer: got %#v, want %#v", decodedAgain, offer)
		}
	})
}
