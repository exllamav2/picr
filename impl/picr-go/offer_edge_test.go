package picr

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// edgeSuites returns n distinct suite ids, none of them duplicates.
func edgeSuites(n int) []SuiteID {
	suites := make([]SuiteID, n)
	for i := range suites {
		suites[i] = SuiteID(0x1000 + i)
	}
	return suites
}

// encodeRaw builds wire bytes without going through Encode, so tests can
// produce inputs that Encode itself refuses to emit.
func encodeRaw(version uint16, minPQLevel uint8, count uint8, suites []SuiteID) []byte {
	buf := make([]byte, 0, 4+2*len(suites))
	buf = binary.BigEndian.AppendUint16(buf, version)
	buf = append(buf, minPQLevel, count)
	for _, suite := range suites {
		buf = binary.BigEndian.AppendUint16(buf, suite)
	}
	return buf
}

func TestOfferEncodeBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		offer   Offer
		wantErr error
	}{
		{
			name:  "min pq level zero",
			offer: NewOffer(0, []SuiteID{GroupX25519}),
		},
		{
			name:  "min pq level at maximum",
			offer: NewOffer(MaxPQLevel, []SuiteID{GroupX25519}),
		},
		{
			name:    "min pq level one above maximum",
			offer:   NewOffer(MaxPQLevel+1, []SuiteID{GroupX25519}),
			wantErr: ErrOfferMinPQLevelOutOfRange,
		},
		{
			name:    "nil suite list",
			offer:   NewOffer(0, nil),
			wantErr: ErrOfferNoSuites,
		},
		{
			name:    "empty suite list",
			offer:   NewOffer(0, []SuiteID{}),
			wantErr: ErrOfferNoSuites,
		},
		{
			name:  "exactly MaxSuites suites",
			offer: NewOffer(0, edgeSuites(MaxSuites)),
		},
		{
			name:    "MaxSuites plus one suites",
			offer:   NewOffer(0, edgeSuites(MaxSuites+1)),
			wantErr: ErrOfferTooManySuites,
		},
		{
			name:    "duplicate suite",
			offer:   NewOffer(0, []SuiteID{GroupX25519, GroupMLKEM768, GroupX25519}),
			wantErr: ErrOfferDuplicateSuite,
		},
		{
			name:    "version zero",
			offer:   Offer{PICRVersion: 0, Suites: []SuiteID{GroupX25519}},
			wantErr: ErrOfferUnsupportedVersion,
		},
		{
			name:    "version one below current",
			offer:   Offer{PICRVersion: PICRVersion - 1, Suites: []SuiteID{GroupX25519}},
			wantErr: ErrOfferUnsupportedVersion,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := tt.offer.Encode()
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Encode error = %v, want %v", err, tt.wantErr)
				}
				if encoded != nil {
					t.Fatalf("Encode returned bytes %x alongside error", encoded)
				}
				return
			}
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}
			if want := 4 + 2*len(tt.offer.Suites); len(encoded) != want {
				t.Fatalf("encoded length = %d, want %d", len(encoded), want)
			}
			decoded, err := DecodeOffer(encoded)
			if err != nil {
				t.Fatalf("DecodeOffer(Encode output): %v", err)
			}
			if decoded.PICRVersion != tt.offer.PICRVersion ||
				decoded.MinPQLevel != tt.offer.MinPQLevel ||
				len(decoded.Suites) != len(tt.offer.Suites) {
				t.Fatalf("round trip = %#v, want %#v", decoded, tt.offer)
			}
		})
	}
}

func TestOfferDecodeBoundaries(t *testing.T) {
	twoSuites := encodeRaw(PICRVersion, 0, 2, []SuiteID{GroupX25519, GroupMLKEM768})

	tests := []struct {
		name    string
		buf     []byte
		wantErr error
	}{
		{
			name:    "nil input",
			buf:     nil,
			wantErr: ErrOfferTruncated,
		},
		{
			name:    "empty input",
			buf:     []byte{},
			wantErr: ErrOfferTruncated,
		},
		{
			name:    "count zero",
			buf:     encodeRaw(PICRVersion, 0, 0, nil),
			wantErr: ErrOfferNoSuites,
		},
		{
			name:    "count byte above MaxSuites with no body",
			buf:     encodeRaw(PICRVersion, 0, 0xff, nil),
			wantErr: ErrOfferTooManySuites,
		},
		{
			name:    "count MaxSuites plus one with full body",
			buf:     encodeRaw(PICRVersion, 0, MaxSuites+1, edgeSuites(MaxSuites+1)),
			wantErr: ErrOfferTooManySuites,
		},
		{
			name:    "wrong version with trailing byte",
			buf:     append(encodeRaw(PICRVersion-1, 0, 1, []SuiteID{GroupX25519}), 0x00),
			wantErr: ErrOfferTrailingBytes,
		},
		{
			name:    "min pq level above maximum",
			buf:     encodeRaw(PICRVersion, MaxPQLevel+1, 1, []SuiteID{GroupX25519}),
			wantErr: ErrOfferMinPQLevelOutOfRange,
		},
		{
			name:    "duplicate suite on the wire",
			buf:     encodeRaw(PICRVersion, 0, 2, []SuiteID{GroupX25519, GroupX25519}),
			wantErr: ErrOfferDuplicateSuite,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeOffer(tt.buf)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("DecodeOffer error = %v, want %v", err, tt.wantErr)
			}
		})
	}

	t.Run("every strict prefix of a valid offer is truncated", func(t *testing.T) {
		for n := 0; n < len(twoSuites); n++ {
			_, err := DecodeOffer(twoSuites[:n])
			if !errors.Is(err, ErrOfferTruncated) {
				t.Fatalf("prefix length %d: error = %v, want %v", n, err, ErrOfferTruncated)
			}
		}
	})

	t.Run("exactly MaxSuites decodes", func(t *testing.T) {
		suites := edgeSuites(MaxSuites)
		buf := encodeRaw(PICRVersion, MaxPQLevel, MaxSuites, suites)
		offer, err := DecodeOffer(buf)
		if err != nil {
			t.Fatalf("DecodeOffer: %v", err)
		}
		if len(offer.Suites) != MaxSuites || offer.MinPQLevel != MaxPQLevel {
			t.Fatalf("decoded = %#v", offer)
		}
		for i, suite := range suites {
			if offer.Suites[i] != suite {
				t.Fatalf("suite %d = %#04x, want %#04x", i, offer.Suites[i], suite)
			}
		}
	})

	t.Run("unknown and private-use suite ids are accepted", func(t *testing.T) {
		buf := encodeRaw(PICRVersion, 0, 3, []SuiteID{0xffff, GroupPrivateUseStart, 0x0000})
		offer, err := DecodeOffer(buf)
		if err != nil {
			t.Fatalf("DecodeOffer: %v", err)
		}
		if len(offer.Suites) != 3 {
			t.Fatalf("decoded suites = %v", offer.Suites)
		}
	})
}

func TestNewOfferCopiesSuiteSlice(t *testing.T) {
	input := []SuiteID{GroupX25519, GroupMLKEM768}
	offer := NewOffer(1, input)
	input[0] = GroupX448
	if offer.Suites[0] != GroupX25519 {
		t.Fatalf("offer aliases caller slice: first suite = %#04x", offer.Suites[0])
	}
	if _, err := offer.Encode(); err != nil {
		t.Fatalf("Encode after caller mutation: %v", err)
	}
}

func TestOfferEncodeIsBigEndianAndDeterministic(t *testing.T) {
	offer := NewOffer(3, []SuiteID{0x1234, 0xabcd})
	got, err := offer.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := []byte{0x00, 0x02, 0x03, 0x02, 0x12, 0x34, 0xab, 0xcd}
	if !bytes.Equal(got, want) {
		t.Fatalf("Encode = %x, want %x", got, want)
	}
	again, err := offer.Encode()
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("second Encode = %x, %v; want %x", again, err, got)
	}
}
