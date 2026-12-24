package picrlibp2p

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
)

// FuzzDecodeNegotiation checks that there is one encoding per message: every
// accepted frame is exactly what the encoder writes for its content.
func FuzzDecodeNegotiation(f *testing.F) {
	vectors := loadNegotiationVectors(f)
	for _, cases := range [][]negotiationMessageCase{vectors.Messages, vectors.MalformedMessages, vectors.MalformedFrames} {
		for _, test := range cases {
			f.Add(fromHex(f, test.Hex))
		}
	}
	f.Fuzz(func(t *testing.T, input []byte) {
		reader := bytes.NewReader(input)
		raw, line, err := readNegotiationFrame(reader)
		if err != nil {
			return
		}
		if !bytes.Equal(raw, input[:len(input)-reader.Len()]) || !bytes.HasSuffix(raw, []byte(line)) {
			t.Fatalf("read %x and %q from %x", raw, line, input)
		}
		if !strings.HasPrefix(line, negotiationPrefix) {
			return
		}
		for _, role := range []negotiationRole{negotiationDialer, negotiationListener} {
			protocols, err := decodeNegotiation(line, role)
			if err != nil {
				continue
			}
			frame, err := encodeNegotiation(role, protocols)
			if err != nil {
				t.Fatalf("%v cannot be encoded again: %v", protocols, err)
			}
			if !bytes.Equal(frame, raw) {
				t.Fatalf("%x decodes to %v, which encodes to %x", raw, protocols, frame)
			}
		}
	})
}

// FuzzNegotiationExchange feeds arbitrary bytes to one side. It must end with
// an error, a peer without the check, or a message that selects the protocol
// that ran. It must not read past the exchange.
func FuzzNegotiationExchange(f *testing.F) {
	for _, test := range loadNegotiationVectors(f).Exchanges {
		f.Add(test.Role == "dialer", test.Ran == libp2ptls.ID, fromHex(f, test.Receive))
	}
	own := []protocol.ID{libp2ptls.ID, noise.ID}
	f.Fuzz(func(t *testing.T, dialer, tls bool, input []byte) {
		role, ran := negotiationListener, protocol.ID(noise.ID)
		if dialer {
			role = negotiationDialer
		}
		if tls {
			ran = libp2ptls.ID
		}
		frame, err := encodeNegotiation(role, own)
		if err != nil {
			t.Fatal(err)
		}
		channel := newScriptedChannel(input, len(input)+1, role)
		result, err := exchangeNegotiation(channel, role, own, frame, ran)
		if err != nil {
			var refused *NegotiationError
			if !errors.As(err, &refused) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("unexpected error %v", err)
			}
			return
		}
		read := input[:len(input)-channel.receive.Len()]
		header := appendNegotiationFrame(nil, multistreamHeader)
		if !bytes.HasPrefix(read, header) {
			t.Fatalf("accepted %x without a header", read)
		}
		if !result.verified {
			if !bytes.HasPrefix(result.unread, header) || (!dialer && !bytes.HasSuffix(read, result.unread[len(header):])) {
				t.Fatalf("read %x, but the muxer negotiation gets %x", read, result.unread)
			}
			return
		}
		// After a verified exchange the muxer negotiation gets only the header.
		if !bytes.Equal(result.unread, header) {
			t.Fatalf("verified, but the muxer negotiation gets %x", result.unread)
		}
		// The accepted message is the last thing that was read.
		message := read[bytes.LastIndex(read, []byte(negotiationPrefix)):]
		remote, err := decodeNegotiation(string(message), role.peer())
		if err != nil {
			t.Fatalf("accepted %q: %v", message, err)
		}
		lists := [2][]protocol.ID{own, remote}
		if !dialer {
			lists = [2][]protocol.ID{remote, own}
		}
		if expected, ok := expectedProtocol(lists[0], lists[1]); !ok || expected != ran {
			t.Fatalf("accepted %v while %s ran", lists, ran)
		}
	})
}
