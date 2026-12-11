package picr

import "encoding/binary"

// PICRVersion is the only version accepted by this implementation.
const PICRVersion uint16 = 2

// MaxSuites is the upper bound on suites in one offer. Real deployments
// offer a handful; the bound keeps decoding cheap and the length prefix
// unambiguous.
const MaxSuites = 64

// Offer is a v0.2 offer: a version, a minimum PQ level, and the suites
// in preference order, most preferred first.
type Offer struct {
	PICRVersion uint16
	// MinPQLevel is the lowest PQ level this peer will accept, 0 to 5.
	MinPQLevel uint8
	// Suites is the preference order, most preferred first.
	Suites []SuiteID
}

// NewOffer constructs an offer at PICRVersion. The suite slice is copied.
func NewOffer(minPQLevel uint8, suites []SuiteID) Offer {
	copied := make([]SuiteID, len(suites))
	copy(copied, suites)
	return Offer{
		PICRVersion: PICRVersion,
		MinPQLevel:  minPQLevel,
		Suites:      copied,
	}
}

// Encode encodes the offer in its canonical big-endian form. It fails
// instead of truncating when the offer is outside the valid domain.
func (o Offer) Encode() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 4+2*len(o.Suites))
	var fixed [2]byte
	binary.BigEndian.PutUint16(fixed[:], o.PICRVersion)
	out = append(out, fixed[:]...)
	out = append(out, o.MinPQLevel)
	// Validate bounds the count to MaxSuites, which fits in a byte.
	out = append(out, byte(len(o.Suites)))
	for _, suite := range o.Suites {
		binary.BigEndian.PutUint16(fixed[:], suite)
		out = append(out, fixed[:]...)
	}
	return out, nil
}

// DecodeOffer strictly decodes an offer and then validates it. A failure
// is a present-but-malformed binding and aborts in every policy mode.
func DecodeOffer(buf []byte) (Offer, error) {
	r := offerReader{buf: buf}
	picrVersion, err := r.uint16()
	if err != nil {
		return Offer{}, err
	}
	minPQLevel, err := r.uint8()
	if err != nil {
		return Offer{}, err
	}
	nByte, err := r.uint8()
	if err != nil {
		return Offer{}, err
	}
	n := int(nByte)
	if n > MaxSuites {
		return Offer{}, &OfferTooManySuitesError{Count: n}
	}
	suites := make([]SuiteID, 0, n)
	for i := 0; i < n; i++ {
		suite, err := r.uint16()
		if err != nil {
			return Offer{}, err
		}
		suites = append(suites, suite)
	}
	if r.pos != len(buf) {
		return Offer{}, &OfferTrailingBytesError{}
	}
	offer := Offer{
		PICRVersion: picrVersion,
		MinPQLevel:  minPQLevel,
		Suites:      suites,
	}
	if err := offer.Validate(); err != nil {
		return Offer{}, err
	}
	return offer, nil
}

// Validate applies the structural checks shared by encoder and decoder.
// Unknown suite ids are allowed: a newer peer may offer suites an older
// one has never heard of, and those simply never match.
func (o Offer) Validate() error {
	if o.PICRVersion != PICRVersion {
		return &OfferUnsupportedVersionError{Version: o.PICRVersion}
	}
	if o.MinPQLevel > MaxPQLevel {
		return &OfferMinPQLevelOutOfRangeError{Level: o.MinPQLevel}
	}
	if len(o.Suites) == 0 {
		return &OfferNoSuitesError{}
	}
	if len(o.Suites) > MaxSuites {
		return &OfferTooManySuitesError{Count: len(o.Suites)}
	}
	// Quadratic like the Rust reference: at most 64 suites, so this is
	// at most 2016 comparisons and needs no map allocation.
	for i, suite := range o.Suites {
		for _, earlier := range o.Suites[:i] {
			if earlier == suite {
				return &OfferDuplicateSuiteError{Suite: suite}
			}
		}
	}
	return nil
}

type offerReader struct {
	buf []byte
	pos int
}

func (r *offerReader) bytes(n int) ([]byte, error) {
	if n < 0 || r.pos < 0 || r.pos > len(r.buf) || n > len(r.buf)-r.pos {
		return nil, &OfferTruncatedError{}
	}
	start := r.pos
	r.pos += n
	return r.buf[start:r.pos], nil
}

func (r *offerReader) uint8() (uint8, error) {
	b, err := r.bytes(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *offerReader) uint16() (uint16, error) {
	b, err := r.bytes(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}
