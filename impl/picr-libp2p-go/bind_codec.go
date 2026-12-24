package picrlibp2p

// EXPERIMENTAL. This is the codec for spec/bp-t-noise.md §2 and §7: a PICR
// offer carried as the private field picr_offer (field 1561) of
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
	// 1561 is unregistered experimental space: 1025 plus the first 8 bytes
	// of SHA-256("picr_offer"), read big-endian, modulo 1023.
	picrOfferField = 1561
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
// (spec §6, R4). Errors from picr.DecodeOffer are wrapped underneath
// OfferCarrierInvalidOfferError, so errors.Is also matches picr-go's
// sentinels.
var ErrOfferCarrierMalformed = errors.New("picr offer carrier malformed")

// OfferCarrierInvalidFieldNumberError reports protobuf field number zero or
// a field number above the protobuf maximum.
type OfferCarrierInvalidFieldNumberError struct {
	Number uint64
}

func (e *OfferCarrierInvalidFieldNumberError) Error() string {
	return fmt.Sprintf("invalid field number %d", e.Number)
}

// OfferCarrierUnsupportedWireTypeError reports a group or otherwise
// unsupported protobuf wire type.
type OfferCarrierUnsupportedWireTypeError struct {
	Wire uint64
}

func (e *OfferCarrierUnsupportedWireTypeError) Error() string {
	return fmt.Sprintf("unsupported wire type %d", e.Wire)
}

// OfferCarrierWrongExtensionsWireTypeError reports an extensions field with
// a wire type other than length-delimited.
type OfferCarrierWrongExtensionsWireTypeError struct {
	Wire uint64
}

func (e *OfferCarrierWrongExtensionsWireTypeError) Error() string {
	return fmt.Sprintf("extensions field has wire type %d", e.Wire)
}

// OfferCarrierWrongOfferWireTypeError reports a picr_offer field with a wire
// type other than length-delimited.
type OfferCarrierWrongOfferWireTypeError struct {
	Wire uint64
}

func (e *OfferCarrierWrongOfferWireTypeError) Error() string {
	return fmt.Sprintf("picr_offer field has wire type %d", e.Wire)
}

// OfferCarrierDuplicateOfferError reports more than one picr_offer in one or
// several extensions entries.
type OfferCarrierDuplicateOfferError struct{}

func (e *OfferCarrierDuplicateOfferError) Error() string { return "duplicate picr_offer field" }

// OfferCarrierTruncatedVarintError reports a varint that ends before its
// terminal byte.
type OfferCarrierTruncatedVarintError struct{}

func (e *OfferCarrierTruncatedVarintError) Error() string { return "truncated varint" }

// OfferCarrierNonMinimalVarintError reports a varint with a redundant
// terminal zero byte.
type OfferCarrierNonMinimalVarintError struct{}

func (e *OfferCarrierNonMinimalVarintError) Error() string { return "non-minimal varint" }

// OfferCarrierVarintOverflowError reports a varint that exceeds the protobuf
// uint64 width.
type OfferCarrierVarintOverflowError struct{}

func (e *OfferCarrierVarintOverflowError) Error() string { return "varint overflows uint64" }

// OfferCarrierTruncatedFixed64Error reports a fixed64 field that ends before
// eight bytes.
type OfferCarrierTruncatedFixed64Error struct{}

func (e *OfferCarrierTruncatedFixed64Error) Error() string { return "truncated fixed64" }

// OfferCarrierTruncatedFixed32Error reports a fixed32 field that ends before
// four bytes.
type OfferCarrierTruncatedFixed32Error struct{}

func (e *OfferCarrierTruncatedFixed32Error) Error() string { return "truncated fixed32" }

// OfferCarrierLengthExceedsInputError reports a length-delimited field that
// declares more bytes than remain.
type OfferCarrierLengthExceedsInputError struct{}

func (e *OfferCarrierLengthExceedsInputError) Error() string {
	return "length exceeds remaining input"
}

// OfferCarrierInvalidOfferError reports a byte string framed as picr_offer
// that is not a valid PICR offer. errors.As and errors.Is still see the
// wrapped picr-go offer error.
type OfferCarrierInvalidOfferError struct {
	Err error
}

func (e *OfferCarrierInvalidOfferError) Error() string {
	if e == nil || e.Err == nil {
		return "invalid picr offer"
	}
	return "invalid picr offer: " + e.Err.Error()
}

func (e *OfferCarrierInvalidOfferError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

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
// picr_offer (field 1561). The BP-T handler puts it in the message's
// unknown fields, since go-libp2p's generated type does not know it.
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
// or 1561, a second picr_offer (spec §8 Q3, rejected here), or an offer
// that fails picr.DecodeOffer. The exact carrier error can be recovered
// with
// errors.As; OfferCarrierInvalidOfferError wraps the underlying offer error.
func DecodeOfferCarrier(payload []byte) (picr.Offer, bool, error) {
	var raw []byte
	found := 0
	err := walkFields(payload, func(num, wire uint64, body []byte) error {
		if num != noiseExtensionsField {
			return nil
		}
		if wire != wireBytes {
			return &OfferCarrierWrongExtensionsWireTypeError{Wire: wire}
		}
		return walkFields(body, func(num, wire uint64, body []byte) error {
			if num != picrOfferField {
				return nil
			}
			if wire != wireBytes {
				return &OfferCarrierWrongOfferWireTypeError{Wire: wire}
			}
			found++
			if found > 1 {
				return &OfferCarrierDuplicateOfferError{}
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
		carrierErr := &OfferCarrierInvalidOfferError{Err: err}
		return picr.Offer{}, false, fmt.Errorf("%w: %w", ErrOfferCarrierMalformed, carrierErr)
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
	var value uint64
	for index := 0; index < 10; index++ {
		if index >= len(buf) {
			return 0, 0, &OfferCarrierTruncatedVarintError{}
		}
		byteValue := buf[index]
		if index == 9 && byteValue > 1 {
			return 0, 0, &OfferCarrierVarintOverflowError{}
		}
		value |= uint64(byteValue&0x7f) << (7 * index)
		if byteValue&0x80 == 0 {
			if index > 0 && byteValue == 0 {
				return 0, 0, &OfferCarrierNonMinimalVarintError{}
			}
			return value, index + 1, nil
		}
	}
	return 0, 0, &OfferCarrierVarintOverflowError{}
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
			return &OfferCarrierInvalidFieldNumberError{Number: num}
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
				return &OfferCarrierTruncatedFixed64Error{}
			}
			buf = buf[8:]
		case wireBytes:
			length, n, err := readVarint(buf)
			if err != nil {
				return fmt.Errorf("length: %w", err)
			}
			buf = buf[n:]
			if length > uint64(len(buf)) {
				return &OfferCarrierLengthExceedsInputError{}
			}
			body = buf[:length]
			buf = buf[length:]
		case wireFixed32:
			if len(buf) < 4 {
				return &OfferCarrierTruncatedFixed32Error{}
			}
			buf = buf[4:]
		default:
			return &OfferCarrierUnsupportedWireTypeError{Wire: wire}
		}
		if err := visit(num, wire, body); err != nil {
			return err
		}
	}
	return nil
}
