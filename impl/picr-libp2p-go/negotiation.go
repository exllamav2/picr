package picrlibp2p

// EXPERIMENTAL. This is the negotiation check of spec/bp-c-libp2p.md. It is
// not normative and is not part of draft-v0.2.
//
// libp2p peers choose between TLS and Noise in plaintext. After the security
// handshake, both peers send the list of protocols they were willing to use
// through the secured channel, and compare the result with the protocol that
// ran. security.go installs the check in a libp2p host.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
)

const (
	// negotiationFamily starts the message of every version.
	negotiationFamily = "/picr/negotiation/"
	// negotiationPrefix starts the message of the version implemented here.
	negotiationPrefix = negotiationFamily + "0.1.0:"
	// negotiationMaxFrame is the largest accepted frame body. go-libp2p
	// refuses longer multistream-select messages.
	negotiationMaxFrame = 1024

	multistreamHeader = "/multistream/1.0.0\n"
	multistreamNA     = "na\n"
)

// ErrNegotiation is matched by errors.Is when a NegotiationError is in an
// error chain.
var ErrNegotiation = errors.New("picr negotiation check refused connection")

// NegotiationErrorKind says why the negotiation check refused a connection.
type NegotiationErrorKind uint8

const (
	// NegotiationMismatch means that both peers support Expected, but Ran
	// secured the connection. Someone changed the plaintext negotiation.
	NegotiationMismatch NegotiationErrorKind = iota + 1
	// NegotiationNoCommonProtocol means that the two lists share no protocol,
	// although one of them secured the connection.
	NegotiationNoCommonProtocol
	// NegotiationMalformed means that the peer sent an invalid message.
	NegotiationMalformed
	// NegotiationUnexpected means that the peer sent something that is not
	// part of the exchange.
	NegotiationUnexpected
	// NegotiationAbsent means that the peer does not run the check and
	// RequireNegotiationCheck is set.
	NegotiationAbsent
)

func (k NegotiationErrorKind) String() string {
	switch k {
	case NegotiationMismatch:
		return "Mismatch"
	case NegotiationNoCommonProtocol:
		return "NoCommonProtocol"
	case NegotiationMalformed:
		return "Malformed"
	case NegotiationUnexpected:
		return "Unexpected"
	case NegotiationAbsent:
		return "Absent"
	default:
		return fmt.Sprintf("NegotiationErrorKind(%d)", uint8(k))
	}
}

// NegotiationError is returned when the negotiation check refuses a
// connection. The secured connection has already been closed, before muxer
// setup or application data, and the pin store has not seen the session.
type NegotiationError struct {
	// Kind says why the check refused.
	Kind NegotiationErrorKind
	// Peer is the authenticated remote peer.
	Peer peer.ID
	// Ran is the protocol that secured the connection.
	Ran protocol.ID
	// Expected is the protocol that both lists select. It is set only for
	// NegotiationMismatch.
	Expected protocol.ID
	// Detail describes a malformed or unexpected message.
	Detail string
}

func (e *NegotiationError) Error() string {
	return fmt.Sprintf("picr negotiation check refused connection with %s: %s", e.Peer, e.reason())
}

func (e *NegotiationError) reason() string {
	switch e.Kind {
	case NegotiationMismatch:
		return fmt.Sprintf("both peers support %s, but the connection was secured with %s", e.Expected, e.Ran)
	case NegotiationNoCommonProtocol:
		return fmt.Sprintf("the peers list no common security protocol, but the connection was secured with %s", e.Ran)
	case NegotiationMalformed:
		return "malformed message: " + e.Detail
	case NegotiationUnexpected:
		return "unexpected answer: " + e.Detail
	case NegotiationAbsent:
		return "the peer does not run the check"
	default:
		return e.Kind.String()
	}
}

// Is reports whether target is ErrNegotiation.
func (e *NegotiationError) Is(target error) bool {
	return target == ErrNegotiation
}

type negotiationRole uint8

const (
	negotiationDialer negotiationRole = iota
	negotiationListener
)

func (r negotiationRole) String() string {
	if r == negotiationDialer {
		return "dialer"
	}
	return "listener"
}

// peer is the role of the other side.
func (r negotiationRole) peer() negotiationRole {
	if r == negotiationDialer {
		return negotiationListener
	}
	return negotiationDialer
}

// validateNegotiationProtocols checks a list against spec/bp-c-libp2p.md §2.
func validateNegotiationProtocols(protocols []protocol.ID) error {
	if len(protocols) == 0 {
		return errors.New("the protocol list is empty")
	}
	for i, id := range protocols {
		if len(id) < 2 || id[0] != '/' {
			return fmt.Errorf("protocol %q does not start with a slash and a name", string(id))
		}
		for _, c := range []byte(id) {
			if c < 0x21 || c > 0x7e || c == ',' {
				return fmt.Errorf("protocol %q has a character that is not allowed", string(id))
			}
		}
		if slices.Contains(protocols[:i], id) {
			return fmt.Errorf("protocol %q is listed twice", string(id))
		}
	}
	return nil
}

// encodeNegotiation returns the framed message for one role.
func encodeNegotiation(role negotiationRole, protocols []protocol.ID) ([]byte, error) {
	if err := validateNegotiationProtocols(protocols); err != nil {
		return nil, err
	}
	line := negotiationPrefix + role.String() + ":" + strings.Join(protocol.ConvertToStrings(protocols), ",") + "\n"
	if len(line) > negotiationMaxFrame {
		return nil, fmt.Errorf("the protocol list needs %d bytes, the limit is %d", len(line), negotiationMaxFrame)
	}
	return appendNegotiationFrame(nil, line), nil
}

// decodeNegotiation returns the protocols of one message. line starts with
// negotiationPrefix and includes the line feed.
func decodeNegotiation(line string, sender negotiationRole) ([]protocol.ID, error) {
	rest := strings.TrimSuffix(strings.TrimPrefix(line, negotiationPrefix), "\n")
	list, ok := strings.CutPrefix(rest, sender.String()+":")
	if !ok {
		return nil, fmt.Errorf("it is not a message of a %s", sender)
	}
	protocols := protocol.ConvertFromStrings(strings.Split(list, ","))
	if err := validateNegotiationProtocols(protocols); err != nil {
		return nil, err
	}
	return protocols, nil
}

// expectedProtocol is the protocol that an undisturbed multistream-select
// negotiation chooses: the first one of the dialer that the listener has.
func expectedProtocol(dialer, listener []protocol.ID) (protocol.ID, bool) {
	for _, id := range dialer {
		if slices.Contains(listener, id) {
			return id, true
		}
	}
	return "", false
}

// appendNegotiationFrame adds the length prefix of multistream-select.
func appendNegotiationFrame(out []byte, line string) []byte {
	n := len(line)
	for n >= 0x80 {
		out = append(out, byte(n)|0x80)
		n >>= 7
	}
	out = append(out, byte(n))
	return append(out, line...)
}

// readNegotiationFrame reads exactly one frame. It returns the bytes as they
// arrived and the line inside them, including the line feed. It never reads
// past the frame, because the bytes after it belong to the muxer.
func readNegotiationFrame(r io.Reader) (raw []byte, line string, err error) {
	var length int
	for shift := 0; ; shift += 7 {
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return nil, "", eofIsUnexpected(err)
		}
		raw = append(raw, b[0])
		length |= int(b[0]&0x7f) << shift
		if b[0] < 0x80 {
			if b[0] == 0 && shift > 0 {
				return nil, "", unexpectedFrame("the frame length is not in its shortest form")
			}
			break
		}
		if shift == 7 {
			return nil, "", unexpectedFrame("the frame is too long")
		}
	}
	if length > negotiationMaxFrame {
		return nil, "", unexpectedFrame("the frame is too long")
	}
	if length == 0 {
		return nil, "", unexpectedFrame("the frame is empty")
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, "", eofIsUnexpected(err)
	}
	if body[length-1] != '\n' {
		return nil, "", unexpectedFrame("the frame does not end with a line feed")
	}
	return append(raw, body...), string(body), nil
}

func unexpectedFrame(detail string) error {
	return &NegotiationError{Kind: NegotiationUnexpected, Detail: detail}
}

func eofIsUnexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// negotiationResult is a completed exchange that did not refuse.
type negotiationResult struct {
	// verified is false when the peer does not run the check.
	verified bool
	// unread is what the local muxer negotiation still has to see: the
	// peer's header, and on a listener whose peer does not run the check
	// also that peer's first proposal. The muxer negotiation continues the
	// one that the exchange started.
	unread []byte
}

// exchangeNegotiation runs spec/bp-c-libp2p.md §3 and §4 on a secured
// channel. ownFrame is the encoded message for role and own. An error of type
// NegotiationError has no Peer yet. Any other error comes from conn. The
// caller closes the connection on every error.
func exchangeNegotiation(conn io.ReadWriter, role negotiationRole, own []protocol.ID, ownFrame []byte, ran protocol.ID) (negotiationResult, error) {
	if role == negotiationDialer {
		return dialNegotiation(conn, own, ownFrame, ran)
	}
	return listenNegotiation(conn, own, ownFrame, ran)
}

func dialNegotiation(conn io.ReadWriter, own []protocol.ID, ownFrame []byte, ran protocol.ID) (negotiationResult, error) {
	header := appendNegotiationFrame(nil, multistreamHeader)
	// A listener can send its header before it reads. Write and read at the
	// same time, as go-multistream does, so that unbuffered connections do
	// not block both sides. The caller closes the connection when reading
	// fails, which also ends a blocked write.
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(append(slices.Clone(header), ownFrame...))
		written <- err
	}()
	_, line, err := readNegotiationFrame(conn)
	if err != nil {
		return negotiationResult{}, err
	}
	if line != multistreamHeader {
		return negotiationResult{}, unexpectedFrame("the peer did not send a multistream-select header")
	}
	_, line, err = readNegotiationFrame(conn)
	if err != nil {
		return negotiationResult{}, err
	}
	if err := <-written; err != nil {
		return negotiationResult{}, err
	}
	switch {
	case line == multistreamNA:
		return negotiationResult{unread: header}, nil
	case strings.HasPrefix(line, negotiationPrefix):
		remote, err := decodeNegotiation(line, negotiationListener)
		if err != nil {
			return negotiationResult{}, &NegotiationError{Kind: NegotiationMalformed, Detail: err.Error()}
		}
		if err := checkNegotiation(own, remote, ran); err != nil {
			return negotiationResult{}, err
		}
		return negotiationResult{verified: true, unread: header}, nil
	default:
		return negotiationResult{}, unexpectedFrame("the peer answered with neither its own list nor na")
	}
}

func listenNegotiation(conn io.ReadWriter, own []protocol.ID, ownFrame []byte, ran protocol.ID) (negotiationResult, error) {
	header, line, err := readNegotiationFrame(conn)
	if err != nil {
		return negotiationResult{}, err
	}
	if line != multistreamHeader {
		return negotiationResult{}, unexpectedFrame("the peer did not send a multistream-select header")
	}
	// Some dialers wait for this header before they send a proposal.
	if _, err := conn.Write(header); err != nil {
		return negotiationResult{}, err
	}
	for {
		raw, line, err := readNegotiationFrame(conn)
		if err != nil {
			return negotiationResult{}, err
		}
		if strings.HasPrefix(line, negotiationPrefix) {
			remote, err := decodeNegotiation(line, negotiationDialer)
			if err != nil {
				return negotiationResult{}, &NegotiationError{Kind: NegotiationMalformed, Detail: err.Error()}
			}
			// The dialer gets the list even when the check fails, so that
			// both sides can report the reason.
			if _, err := conn.Write(ownFrame); err != nil {
				return negotiationResult{}, err
			}
			if err := checkNegotiation(remote, own, ran); err != nil {
				return negotiationResult{}, err
			}
			return negotiationResult{verified: true, unread: header}, nil
		}
		if !strings.HasPrefix(line, negotiationFamily) {
			return negotiationResult{unread: append(header, raw...)}, nil
		}
		// Another version of this message. The dialer may know this one too.
		if _, err := conn.Write(appendNegotiationFrame(nil, multistreamNA)); err != nil {
			return negotiationResult{}, err
		}
	}
}

func checkNegotiation(dialer, listener []protocol.ID, ran protocol.ID) error {
	expected, ok := expectedProtocol(dialer, listener)
	if !ok {
		return &NegotiationError{Kind: NegotiationNoCommonProtocol, Ran: ran}
	}
	if expected != ran {
		return &NegotiationError{Kind: NegotiationMismatch, Ran: ran, Expected: expected}
	}
	return nil
}

// errNegotiationReplay means that the local muxer negotiation did not start
// with the multistream-select header.
var errNegotiationReplay = errors.New("picr negotiation check: the local muxer negotiation did not start with a multistream-select header")

// replayConn hides a finished exchange from the local muxer negotiation,
// which continues the negotiation that the exchange started. The header was
// already sent, so the one that the local side writes is dropped. The bytes
// that the exchange read for the muxer negotiation are returned first.
type replayConn struct {
	sec.SecureConn

	readMu sync.Mutex
	unread []byte

	writeMu sync.Mutex
	drop    []byte
}

// replayTLSConn keeps the TLS state readable, so that TLSGroupSuite works on
// the connection that the host receives.
type replayTLSConn struct {
	*replayConn
	tlsConnectionState
}

func newReplayConn(conn sec.SecureConn, unread []byte) sec.SecureConn {
	replay := &replayConn{
		SecureConn: conn,
		unread:     unread,
		drop:       appendNegotiationFrame(nil, multistreamHeader),
	}
	if state, ok := conn.(tlsConnectionState); ok {
		return &replayTLSConn{replay, state}
	}
	return replay
}

func (c *replayConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	if len(c.unread) > 0 {
		n := copy(p, c.unread)
		c.unread = c.unread[n:]
		c.readMu.Unlock()
		return n, nil
	}
	c.readMu.Unlock()
	return c.SecureConn.Read(p)
}

func (c *replayConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	if len(c.drop) == 0 {
		c.writeMu.Unlock()
		return c.SecureConn.Write(p)
	}
	defer c.writeMu.Unlock()
	n := min(len(p), len(c.drop))
	if !bytes.Equal(p[:n], c.drop[:n]) {
		return 0, errNegotiationReplay
	}
	c.drop = c.drop[n:]
	if n == len(p) {
		return n, nil
	}
	m, err := c.SecureConn.Write(p[n:])
	return n + m, err
}
