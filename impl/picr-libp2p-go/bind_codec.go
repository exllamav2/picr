package picrlibp2p

// EXPERIMENTAL. This is the codec for spec/bp-t-noise.md §2 and §7: a PICR
// offer carried as the private field picr_offer (field 100) of
// NoiseExtensions, which sits in field 4 (extensions) of the Noise
// handshake payload. It is not normative and is not part of draft-v0.2.
//
// The wire format is written directly, so no protobuf code generation is
// needed and go-libp2p is not forked or replaced.

import (
	"encoding/binary"
	"errors"
	"fmt"

	picr "github.com/exllamav2/picr/impl/picr-go"
)

const (
	// noiseExtensionsField is NoiseHandshakePayload.extensions (spec §2).
	noiseExtensionsField = 4
	// picrOfferField is NoiseExtensions.picr_offer (spec §2, EXPERIMENTAL).
	picrOfferField = 100
	// maxFieldNumber is the largest field number protobuf allows.
	maxFieldNumber = 1<<29 - 1
)

// Protobuf wire types used by this codec.
const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
	wireFixed32 = 5
)

// ErrOfferCarrierMalformed reports a present-but-invalid picr_offer carrier
// or payload framing. The host must abort on it in every policy mode
// (spec §6, R4). Errors from picr.DecodeOffer are wrapped too, so
// errors.Is also matches picr-go's sentinels.
var ErrOfferCarrierMalformed = errors.New("picr offer carrier malformed")

// EncodeOfferField returns the NoiseHandshakePayload field 4 fragment that
// carries offer: tag 0x22, its length, then NoiseExtensions with a single
// picr_offer field. The bytes match spec §7 T1 exactly. It fails if the
// offer is outside the valid domain.
func EncodeOfferField(offer picr.Offer) ([]byte, error) {
	extensions, err := encodeOfferExtension(offer)
	if err != nil {
		return nil, err
	}
	return appendBytesField(nil, noiseExtensionsField, extensions), nil
}

// encodeOfferExtension returns the NoiseExtensions body holding offer as
// picr_offer (field 100). The BP-T handler puts it in the message's unknown
// fields, since go-libp2p's generated type does not know field 100.
func encodeOfferExtension(offer picr.Offer) ([]byte, error) {
	body, err := offer.Encode()
	if err != nil {
		return nil, err
	}
	return appendBytesField(nil, picrOfferField, body), nil
}

// DecodeOfferCarrier reads the picr_offer carried in a Noise handshake
// payload.
//
// It returns (offer, true, nil) when exactly one picr_offer is present and
// valid. It returns (zero, false, nil) when no picr_offer is present, which
// is the BindingAbsent state of spec §6. The caller applies the unbound
// session rules and does not abort. Any other outcome is an error that
// wraps ErrOfferCarrierMalformed: bad framing, a wrong wire type for field 4
// or 100, a second picr_offer (spec §8 Q3, rejected here), or an offer that
// fails picr.DecodeOffer.
func DecodeOfferCarrier(payload []byte) (picr.Offer, bool, error) {
	var raw []byte
	found := 0
	err := walkFields(payload, func(num, wire uint64, body []byte) error {
		if num != noiseExtensionsField {
			return nil
		}
		if wire != wireBytes {
			return fmt.Errorf("extensions field has wire type %d", wire)
		}
		return walkFields(body, func(num, wire uint64, body []byte) error {
			if num != picrOfferField {
				return nil
			}
			if wire != wireBytes {
				return fmt.Errorf("picr_offer field has wire type %d", wire)
			}
			found++
			if found > 1 {
				return errors.New("duplicate picr_offer field")
			}
			raw = body
			return nil
		})
	})
	if err != nil {
		return picr.Offer{}, false, fmt.Errorf("%w: %w", ErrOfferCarrierMalformed, err)
	}
	if found == 0 {
		return picr.Offer{}, false, nil
	}
	offer, err := picr.DecodeOffer(raw)
	if err != nil {
		return picr.Offer{}, false, fmt.Errorf("%w: %w", ErrOfferCarrierMalformed, err)
	}
	return offer, true, nil
}

// appendBytesField appends a length-delimited protobuf field to dst.
func appendBytesField(dst []byte, num uint64, body []byte) []byte {
	dst = binary.AppendUvarint(dst, num<<3|wireBytes)
	dst = binary.AppendUvarint(dst, uint64(len(body)))
	return append(dst, body...)
}

// readVarint reads one protobuf varint from buf and returns its value and
// encoded length. It fails on truncated input and on a non-minimal (overlong)
// encoding, such as a2 86 00 for 802, which has a redundant final 0x00 byte.
// Only the canonical encoding is accepted (spec/bp-t-noise.md §2 and §7).
func readVarint(buf []byte) (uint64, int, error) {
	value, n := binary.Uvarint(buf)
	if n <= 0 {
		return 0, 0, errors.New("truncated varint")
	}
	if n > 1 && buf[n-1] == 0 {
		return 0, 0, errors.New("non-minimal varint")
	}
	return value, n, nil
}

// walkFields calls visit for each top-level field of a protobuf message
// body. For length-delimited fields, body is the value; for other wire
// types it is nil. Groups (wire types 3 and 4) and unknown wire types are
// rejected, so the walker fails closed on framing it cannot skip. Tags,
// varint values and lengths must use the canonical encoding.
func walkFields(buf []byte, visit func(num, wire uint64, body []byte) error) error {
	for len(buf) > 0 {
		key, n, err := readVarint(buf)
		if err != nil {
			return fmt.Errorf("field tag: %w", err)
		}
		buf = buf[n:]
		num, wire := key>>3, key&7
		if num == 0 || num > maxFieldNumber {
			return fmt.Errorf("invalid field number %d", num)
		}
		var body []byte
		switch wire {
		case wireVarint:
			_, n, err := readVarint(buf)
			if err != nil {
				return err
			}
			buf = buf[n:]
		case wireFixed64:
			if len(buf) < 8 {
				return errors.New("truncated fixed64")
			}
			buf = buf[8:]
		case wireBytes:
			length, n, err := readVarint(buf)
			if err != nil {
				return fmt.Errorf("length: %w", err)
			}
			buf = buf[n:]
			if length > uint64(len(buf)) {
				return errors.New("length exceeds remaining input")
			}
			body = buf[:length]
			buf = buf[length:]
		case wireFixed32:
			if len(buf) < 4 {
				return errors.New("truncated fixed32")
			}
			buf = buf[4:]
		default:
			return fmt.Errorf("unsupported wire type %d", wire)
		}
		if err := visit(num, wire, body); err != nil {
			return err
		}
	}
	return nil
}
