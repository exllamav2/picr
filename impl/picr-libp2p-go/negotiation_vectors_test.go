package picrlibp2p

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/libp2p/go-libp2p/core/protocol"
)

// negotiationVectors is tests/vectors/bp_c_libp2p.json.
type negotiationVectors struct {
	Version           int                       `json:"version"`
	Messages          []negotiationMessageCase  `json:"messages"`
	MalformedMessages []negotiationMessageCase  `json:"malformed_messages"`
	MalformedFrames   []negotiationMessageCase  `json:"malformed_frames"`
	Check             []negotiationCheckCase    `json:"check"`
	Exchanges         []negotiationExchangeCase `json:"exchanges"`
}

type negotiationMessageCase struct {
	Name      string        `json:"name"`
	Role      string        `json:"role"`
	Protocols []protocol.ID `json:"protocols"`
	Hex       string        `json:"hex"`
	Comment   string        `json:"comment"`
}

type negotiationVectorError struct {
	Kind     string      `json:"kind"`
	Expected protocol.ID `json:"expected"`
}

type negotiationCheckCase struct {
	Name     string        `json:"name"`
	Dialer   []protocol.ID `json:"dialer"`
	Listener []protocol.ID `json:"listener"`
	Ran      protocol.ID   `json:"ran"`
	Result   struct {
		OK    protocol.ID             `json:"ok"`
		Error *negotiationVectorError `json:"error"`
	} `json:"result"`
	Comment string `json:"comment"`
}

type negotiationExchangeCase struct {
	Name      string          `json:"name"`
	Role      string          `json:"role"`
	Protocols []protocol.ID   `json:"protocols"`
	Ran       protocol.ID     `json:"ran"`
	Receive   string          `json:"receive"`
	Send      string          `json:"send"`
	Result    json.RawMessage `json:"result"`
	Comment   string          `json:"comment"`
	Replay    *struct {
		LocalWrite   string `json:"local_write"`
		ChannelWrite string `json:"channel_write"`
		ChannelRead  string `json:"channel_read"`
		LocalRead    string `json:"local_read"`
	} `json:"replay"`
}

func loadNegotiationVectors(t testing.TB) negotiationVectors {
	t.Helper()
	data, err := os.ReadFile("../../tests/vectors/bp_c_libp2p.json")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var vectors negotiationVectors
	if err := decoder.Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.Version != 1 {
		t.Fatalf("vector version %d; want 1", vectors.Version)
	}
	for name, count := range map[string]int{
		"messages":           len(vectors.Messages),
		"malformed_messages": len(vectors.MalformedMessages),
		"malformed_frames":   len(vectors.MalformedFrames),
		"check":              len(vectors.Check),
		"exchanges":          len(vectors.Exchanges),
	} {
		if count == 0 {
			t.Fatalf("the vector file has no %s", name)
		}
	}
	return vectors
}

func fromHex(t testing.TB, s string) []byte {
	t.Helper()
	data, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func roleFromName(t testing.TB, name string) negotiationRole {
	t.Helper()
	for _, role := range []negotiationRole{negotiationDialer, negotiationListener} {
		if role.String() == name {
			return role
		}
	}
	t.Fatalf("unknown role %q", name)
	return 0
}

// requireNegotiationError compares an error with the vector notation.
func requireNegotiationError(t *testing.T, err error, want negotiationVectorError) {
	t.Helper()
	if want.Kind == "Closed" {
		var refused *NegotiationError
		if !errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &refused) {
			t.Fatalf("got %v; want a closed connection", err)
		}
		return
	}
	var refused *NegotiationError
	if !errors.As(err, &refused) {
		t.Fatalf("got %v; want a NegotiationError %s", err, want.Kind)
	}
	if refused.Kind.String() != want.Kind || refused.Expected != want.Expected {
		t.Fatalf("got %s (expected %q); want %s (expected %q)", refused.Kind, refused.Expected, want.Kind, want.Expected)
	}
}

func TestNegotiationMessageVectors(t *testing.T) {
	for _, test := range loadNegotiationVectors(t).Messages {
		t.Run(test.Name, func(t *testing.T) {
			role, want := roleFromName(t, test.Role), fromHex(t, test.Hex)
			frame, err := encodeNegotiation(role, test.Protocols)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(frame, want) {
				t.Fatalf("encoded %x; want %x", frame, want)
			}
			raw, line, err := readNegotiationFrame(iotest.OneByteReader(bytes.NewReader(want)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(raw, want) {
				t.Fatalf("read %x; want %x", raw, want)
			}
			protocols, err := decodeNegotiation(line, role)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(protocols, test.Protocols) {
				t.Fatalf("decoded %v; want %v", protocols, test.Protocols)
			}
		})
	}
}

func TestNegotiationMalformedVectors(t *testing.T) {
	vectors := loadNegotiationVectors(t)
	for _, test := range vectors.MalformedMessages {
		t.Run(test.Name, func(t *testing.T) {
			_, line, err := readNegotiationFrame(bytes.NewReader(fromHex(t, test.Hex)))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(line, negotiationPrefix) {
				t.Fatalf("%q does not start like a message", line)
			}
			if protocols, err := decodeNegotiation(line, roleFromName(t, test.Role)); err == nil {
				t.Fatalf("decoded %v from a malformed message", protocols)
			}
		})
	}
	for _, test := range vectors.MalformedFrames {
		t.Run(test.Name, func(t *testing.T) {
			_, line, err := readNegotiationFrame(bytes.NewReader(fromHex(t, test.Hex)))
			if err == nil {
				t.Fatalf("read %q from a malformed frame", line)
			}
			requireNegotiationError(t, err, negotiationVectorError{Kind: "Unexpected"})
		})
	}
}

func TestNegotiationCheckVectors(t *testing.T) {
	for _, test := range loadNegotiationVectors(t).Check {
		t.Run(test.Name, func(t *testing.T) {
			result, err := checkNegotiation(test.Dialer, test.Listener, test.Ran)
			if test.Result.Error != nil {
				requireNegotiationError(t, err, *test.Result.Error)
				return
			}
			if err != nil || !result.verified || test.Result.OK != test.Ran {
				t.Fatalf("got %+v, %v; want verified", result, err)
			}
		})
	}
}

// scriptedChannel plays the peer of one recorded exchange. It returns at most
// chunk bytes per read. A dialer's first read waits for its own message, so
// that the sent bytes are complete when the exchange ends early.
type scriptedChannel struct {
	receive *bytes.Reader
	chunk   int
	dialer  bool

	wrote sync.Once
	ready chan struct{}
	mu    sync.Mutex
	sent  []byte
}

// scriptedSecureConn is a secured connection over a scriptedChannel.
type scriptedSecureConn struct {
	fakeSecureConn
	io.ReadWriter
}

func newScriptedChannel(receive []byte, chunk int, role negotiationRole) *scriptedChannel {
	return &scriptedChannel{
		receive: bytes.NewReader(receive),
		chunk:   chunk,
		dialer:  role == negotiationDialer,
		ready:   make(chan struct{}),
	}
}

func (c *scriptedChannel) Read(p []byte) (int, error) {
	if c.dialer {
		<-c.ready
	}
	return c.receive.Read(p[:min(len(p), c.chunk)])
}

func (c *scriptedChannel) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.sent = append(c.sent, p...)
	c.mu.Unlock()
	c.wrote.Do(func() { close(c.ready) })
	return len(p), nil
}

func (c *scriptedChannel) written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sent)
}

func TestNegotiationExchangeVectors(t *testing.T) {
	for _, test := range loadNegotiationVectors(t).Exchanges {
		for _, chunk := range []int{1, 7, 4096} {
			t.Run(test.Name, func(t *testing.T) {
				role := roleFromName(t, test.Role)
				frame, err := encodeNegotiation(role, test.Protocols)
				if err != nil {
					t.Fatal(err)
				}
				channel := newScriptedChannel(fromHex(t, test.Receive), chunk, role)
				result, err := exchangeNegotiation(channel, role, test.Protocols, frame, test.Ran)
				if got, want := channel.written(), fromHex(t, test.Send); !bytes.Equal(got, want) {
					t.Fatalf("sent %x; want %x", got, want)
				}
				var state string
				if json.Unmarshal(test.Result, &state) != nil {
					var want struct {
						Error negotiationVectorError `json:"error"`
					}
					if err := json.Unmarshal(test.Result, &want); err != nil {
						t.Fatal(err)
					}
					requireNegotiationError(t, err, want.Error)
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if channel.receive.Len() != 0 {
					t.Fatalf("%d bytes were left unread", channel.receive.Len())
				}
				if result.verified != (state == "verified") || result.verified != (len(result.unread) == 0) {
					t.Fatalf("got %+v; want %s", result, state)
				}
				if result.verified {
					return
				}
				requireReplay(t, test, result.unread, chunk)
			})
		}
	}
}

// requireReplay runs the recorded muxer negotiation of the local side over the
// connection that an exchange with an unaware peer leaves behind.
func requireReplay(t *testing.T, test negotiationExchangeCase, unread []byte, chunk int) {
	t.Helper()
	channel := newScriptedChannel(fromHex(t, test.Replay.ChannelRead), chunk, negotiationListener)
	conn := newReplayConn(&scriptedSecureConn{ReadWriter: channel}, unread)
	local := fromHex(t, test.Replay.LocalWrite)
	for len(local) > 0 {
		n := min(chunk, len(local))
		if written, err := conn.Write(local[:n]); err != nil || written != n {
			t.Fatalf("write returned %d, %v; want %d", written, err, n)
		}
		local = local[n:]
	}
	if got, want := channel.written(), fromHex(t, test.Replay.ChannelWrite); !bytes.Equal(got, want) {
		t.Fatalf("the channel got %x; want %x", got, want)
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if want := fromHex(t, test.Replay.LocalRead); !bytes.Equal(got, want) {
		t.Fatalf("the local side read %x; want %x", got, want)
	}
}
