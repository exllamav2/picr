package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	tptu "github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	ma "github.com/multiformats/go-multiaddr"
)

type config struct {
	role             string
	mode             string
	keyFile          string
	pinsFile         string
	dial             string
	registeredFile   string
	onWeakened       string
	staticPinLevel   int
	negotiationCheck bool
	timeout          time.Duration
}

type readyLine struct {
	Type           string `json:"type"`
	Implementation string `json:"implementation"`
	Role           string `json:"role"`
	Mode           string `json:"mode"`
	Peer           string `json:"peer"`
	Addr           string `json:"addr"`
}

type errorLine struct {
	Type           string `json:"type"`
	Implementation string `json:"implementation"`
	Error          string `json:"error"`
}

type auditLine struct {
	Type            string        `json:"type"`
	Peer            string        `json:"peer"`
	Time            picr.Time     `json:"time"`
	Suite           *picr.SuiteID `json:"suite"`
	SuiteHex        string        `json:"suite_hex,omitempty"`
	BindingVerified bool          `json:"binding_verified"`
	Kind            string        `json:"kind"`
	Finding         string        `json:"finding,omitempty"`
	Action          string        `json:"action,omitempty"`
	From            *uint16       `json:"from,omitempty"`
	To              *uint8        `json:"to,omitempty"`
	Floor           *uint8        `json:"floor,omitempty"`
	Pinned          *uint8        `json:"pinned,omitempty"`
	Actual          *uint8        `json:"actual,omitempty"`
	Prior           *uint8        `json:"prior,omitempty"`
	Level           *uint8        `json:"level,omitempty"`
	Binding         *bool         `json:"binding,omitempty"`
}

type pinLine struct {
	Level         uint8     `json:"level"`
	Binding       bool      `json:"binding"`
	LastRefreshed picr.Time `json:"last_refreshed"`
}

// negotiationLine has the counters of the negotiation check.
type negotiationLine struct {
	Verified uint64 `json:"verified"`
	Absent   uint64 `json:"absent"`
	Refused  uint64 `json:"refused"`
}

type summaryLine struct {
	Type             string          `json:"type"`
	Implementation   string          `json:"implementation"`
	Role             string          `json:"role"`
	Mode             string          `json:"mode"`
	Peer             string          `json:"peer"`
	RemotePeer       string          `json:"remote_peer"`
	Connected        bool            `json:"connected"`
	Refused          bool            `json:"refused"`
	Security         *protocol.ID    `json:"security"`
	ObservedSuite    *picr.SuiteID   `json:"observed_suite"`
	ObservedSuiteHex string          `json:"observed_suite_hex,omitempty"`
	Pin              *pinLine        `json:"pin"`
	Negotiation      negotiationLine `json:"negotiation"`
	Error            string          `json:"error,omitempty"`
}

var errPicrRefused = errors.New("picr refused session")

type observedSession struct {
	security protocol.ID
	suite    *picr.SuiteID
}

// refusal is a session that PICR refused.
type refusal struct {
	peer     peer.ID
	security protocol.ID
	text     string
}

// asRefusal finds a refusal of the pin store or of the negotiation check.
func asRefusal(err error) (refusal, bool) {
	var refused *picrlibp2p.RefusedError
	if errors.As(err, &refused) {
		return refusal{peer: refused.Peer, security: refused.Protocol, text: refused.Error()}, true
	}
	var negotiation *picrlibp2p.NegotiationError
	if errors.As(err, &negotiation) {
		return refusal{peer: negotiation.Peer, security: negotiation.Ran, text: negotiation.Error()}, true
	}
	return refusal{}, false
}

type sessionRecorder struct {
	mu       sync.Mutex
	sessions map[peer.ID]observedSession
	// inboundRefusals carries guard refusals of inbound sessions. The
	// swarm does not report those to the application.
	inboundRefusals chan refusal
}

func newSessionRecorder() *sessionRecorder {
	return &sessionRecorder{
		sessions:        make(map[peer.ID]observedSession),
		inboundRefusals: make(chan refusal, 4),
	}
}

func (r *sessionRecorder) record(peerID peer.ID, security protocol.ID, conn sec.SecureConn) {
	var suite *picr.SuiteID
	if value, ok := picrlibp2p.DefaultSuiteMapper(security, conn).Measured(); ok {
		copied := value
		suite = &copied
	}
	r.mu.Lock()
	r.sessions[peerID] = observedSession{security: security, suite: suite}
	r.mu.Unlock()
}

func (r *sessionRecorder) lookup(peerID peer.ID) (observedSession, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[peerID]
	return session, ok
}

type recordingTransport struct {
	inner    sec.SecureTransport
	recorder *sessionRecorder
}

func (t *recordingTransport) ID() protocol.ID {
	return t.inner.ID()
}

func (t *recordingTransport) SecureInbound(ctx context.Context, insecure net.Conn, remote peer.ID) (sec.SecureConn, error) {
	conn, err := t.inner.SecureInbound(ctx, insecure, remote)
	if err != nil {
		if refused, ok := asRefusal(err); ok {
			select {
			case t.recorder.inboundRefusals <- refused:
			default:
			}
		}
		return nil, err
	}
	t.recorder.record(conn.RemotePeer(), t.inner.ID(), conn)
	return conn, nil
}

func (t *recordingTransport) SecureOutbound(ctx context.Context, insecure net.Conn, remote peer.ID) (sec.SecureConn, error) {
	conn, err := t.inner.SecureOutbound(ctx, insecure, remote)
	if err != nil {
		return nil, err
	}
	t.recorder.record(conn.RemotePeer(), t.inner.ID(), conn)
	return conn, nil
}

// recordSessions wraps every security transport that the options before it
// installed.
func recordSessions(recorder *sessionRecorder) libp2p.Option {
	return func(cfg *libp2p.Config) error {
		for i, entry := range cfg.SecurityTransports {
			base, ok := entry.Constructor.(picrlibp2p.SecurityConstructor)
			if !ok {
				return fmt.Errorf("security protocol %s has a constructor of type %T", entry.ID, entry.Constructor)
			}
			cfg.SecurityTransports[i].Constructor = recordingConstructor(base, recorder)
		}
		return nil
	}
}

func recordingConstructor(base picrlibp2p.SecurityConstructor, recorder *sessionRecorder) picrlibp2p.SecurityConstructor {
	return func(id protocol.ID, key crypto.PrivKey, muxers []tptu.StreamMuxer) (sec.SecureTransport, error) {
		inner, err := base(id, key, muxers)
		if err != nil {
			return nil, err
		}
		return &recordingTransport{inner: inner, recorder: recorder}, nil
	}
}

type connectionNotice struct {
	peer     peer.ID
	security protocol.ID
}

type sessionOutcome struct {
	remote    peer.ID
	security  *protocol.ID
	connected bool
	refused   bool
	errText   string
}

func main() {
	if err := run(); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		if errors.Is(err, errPicrRefused) {
			os.Exit(2)
		}
		line := errorLine{Type: "error", Implementation: "go", Error: err.Error()}
		_ = json.NewEncoder(os.Stdout).Encode(line)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := parseFlags()
	if err != nil {
		return err
	}
	key, err := loadOrCreateKey(cfg.keyFile)
	if err != nil {
		return err
	}

	policy := picr.DefaultPinPolicy()
	if cfg.onWeakened == "log" {
		policy.OnWeakened = picr.ActionLog
	} else {
		policy.OnWeakened = picr.ActionRefuse
	}
	guard, err := picrlibp2p.NewGuard(policy)
	if err != nil {
		return fmt.Errorf("new guard: %w", err)
	}
	if err := restorePins(cfg.pinsFile, guard); err != nil {
		return err
	}
	if cfg.staticPinLevel != 0 {
		address, err := ma.NewMultiaddr(cfg.dial)
		if err != nil {
			return fmt.Errorf("parse dial multiaddr for static pin: %w", err)
		}
		info, err := peer.AddrInfoFromP2pAddr(address)
		if err != nil {
			return fmt.Errorf("dial multiaddr lacks a peer id for static pin: %w", err)
		}
		if err := guard.SetStaticPin(info.ID, uint8(cfg.staticPinLevel)); err != nil {
			return fmt.Errorf("set static pin: %w", err)
		}
	}

	recorder := newSessionRecorder()
	h, err := newHost(key, guard, cfg, recorder)
	if err != nil {
		return err
	}
	defer func() { _ = h.Close() }()

	connected := make(chan connectionNotice, 4)
	disconnected := make(chan peer.ID, 4)
	h.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(_ network.Network, conn network.Conn) {
			select {
			case connected <- connectionNotice{peer: conn.RemotePeer(), security: conn.ConnState().Security}:
			default:
			}
		},
		DisconnectedF: func(_ network.Network, conn network.Conn) {
			select {
			case disconnected <- conn.RemotePeer():
			default:
			}
		},
	})

	if err := printReady(h, cfg); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()
	var outcome sessionOutcome
	if cfg.role == "listener" {
		outcome, err = waitForListenerOutcome(ctx, connected, recorder.inboundRefusals)
		if err == nil && outcome.connected && cfg.registeredFile != "" {
			err = writeFileAtomic(cfg.registeredFile, []byte(outcome.remote.String()+"\n"), 0o600)
			if err != nil {
				return fmt.Errorf("write listener registration marker: %w", err)
			}
			err = waitForMarker(ctx, cfg.registeredFile, false)
		}
	} else {
		outcome, err = dialOutcome(ctx, h, cfg.dial, connected, disconnected, cfg.registeredFile)
	}
	if err != nil {
		return err
	}
	if err := printOutcome(h, guard, cfg, outcome, recorder); err != nil {
		return err
	}
	if outcome.refused {
		return errPicrRefused
	}
	return nil
}

func parseFlags() (config, error) {
	return parseFlagArgs(os.Args[1:])
}

func parseFlagArgs(args []string) (config, error) {
	var cfg config
	flags := flag.NewFlagSet("picr-interop", flag.ContinueOnError)
	var usage bytes.Buffer
	flags.SetOutput(&usage)
	flags.StringVar(&cfg.role, "role", "", "listener or dialer")
	flags.StringVar(&cfg.mode, "mode", "tls", "tls, noise, or auto")
	flags.StringVar(&cfg.keyFile, "key-file", "", "private key file")
	flags.StringVar(&cfg.pinsFile, "pins-file", "", "pin persistence file")
	flags.StringVar(&cfg.dial, "dial", "", "multiaddr to dial")
	flags.StringVar(&cfg.registeredFile, "registered-file", "", "listener registration synchronization file")
	flags.StringVar(&cfg.onWeakened, "on-weakened", "refuse", "learned weakening action: refuse or log")
	flags.IntVar(&cfg.staticPinLevel, "static-pin-level", 0, "required static pin level for the dialed peer")
	flags.BoolVar(&cfg.negotiationCheck, "negotiation-check", false, "run the experimental negotiation check")
	flags.DurationVar(&cfg.timeout, "timeout", 12*time.Second, "session timeout")
	flags.Usage = func() {
		fmt.Fprintln(&usage, "Usage of picr-interop:")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = os.Stderr.Write(usage.Bytes())
		}
		return cfg, err
	}

	if cfg.role != "listener" && cfg.role != "dialer" {
		return cfg, fmt.Errorf("role must be listener or dialer, got %q", cfg.role)
	}
	if cfg.mode != "tls" && cfg.mode != "noise" && cfg.mode != "auto" && cfg.mode != "both" {
		return cfg, fmt.Errorf("mode must be tls, noise, auto, or both, got %q", cfg.mode)
	}
	if cfg.onWeakened != "refuse" && cfg.onWeakened != "log" {
		return cfg, fmt.Errorf("on-weakened must be refuse or log, got %q", cfg.onWeakened)
	}
	if cfg.role == "dialer" && cfg.dial == "" {
		return cfg, errors.New("dialer requires -dial")
	}
	if cfg.staticPinLevel < 0 || cfg.staticPinLevel > int(picr.MaxPQLevel) {
		return cfg, fmt.Errorf("static pin level must be between 0 and %d, got %d", picr.MaxPQLevel, cfg.staticPinLevel)
	}
	if cfg.staticPinLevel != 0 && cfg.role != "dialer" {
		return cfg, errors.New("static pin level is supported for dialers")
	}
	if cfg.timeout <= 0 {
		return cfg, fmt.Errorf("timeout must be positive, got %s", cfg.timeout)
	}
	return cfg, nil
}

func loadOrCreateKey(path string) (crypto.PrivKey, error) {
	if path != "" {
		data, err := os.ReadFile(path)
		if err == nil {
			key, err := crypto.UnmarshalPrivateKey(data)
			if err != nil {
				return nil, fmt.Errorf("read private key %s: %w", path, err)
			}
			return key, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read private key %s: %w", path, err)
		}
	}

	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate identity: %w", err)
	}
	if path == "" {
		return key, nil
	}
	data, err := crypto.MarshalPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	if err := writeFileAtomic(path, data, 0o600); err != nil {
		return nil, fmt.Errorf("write private key %s: %w", path, err)
	}
	return key, nil
}

func writeFileAtomic(path string, data []byte, perm fs.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, bytes.NewReader(data)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	keep = true
	return nil
}

func restorePins(path string, guard *picrlibp2p.Guard) error {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read pins %s: %w", path, err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNumber := 0
	sawHeader := false
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !sawHeader {
			if line != "picr-pins-v1" {
				return fmt.Errorf("pins %s has unsupported header %q", path, line)
			}
			sawHeader = true
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 {
			return fmt.Errorf("pins %s line %d has %d fields, want 4", path, lineNumber, len(fields))
		}
		peerID, err := peer.Decode(fields[0])
		if err != nil {
			return fmt.Errorf("pins %s line %d peer: %w", path, lineNumber, err)
		}
		level, err := strconv.ParseUint(fields[1], 10, 8)
		if err != nil {
			return fmt.Errorf("pins %s line %d level: %w", path, lineNumber, err)
		}
		var binding bool
		switch fields[2] {
		case "0":
		case "1":
			binding = true
		default:
			return fmt.Errorf("pins %s line %d binding must be 0 or 1", path, lineNumber)
		}
		lastRefreshed, err := strconv.ParseUint(fields[3], 10, 64)
		if err != nil {
			return fmt.Errorf("pins %s line %d time: %w", path, lineNumber, err)
		}
		pin := picr.Pin{Level: uint8(level), Binding: binding, LastRefreshed: lastRefreshed}
		if !guard.RestorePin(peerID, pin) {
			return fmt.Errorf("pins %s line %d was refused by the pin store", path, lineNumber)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan pins %s: %w", path, err)
	}
	if !sawHeader {
		return fmt.Errorf("pins %s has no picr-pins-v1 header", path)
	}
	return nil
}

func exportPins(path string, guard *picrlibp2p.Guard) error {
	if path == "" {
		return nil
	}
	pins := guard.ExportPins()
	peers := make([]peer.ID, 0, len(pins))
	for peerID := range pins {
		peers = append(peers, peerID)
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i] < peers[j] })

	var text strings.Builder
	text.WriteString("picr-pins-v1\n")
	for _, peerID := range peers {
		pin := pins[peerID]
		binding := 0
		if pin.Binding {
			binding = 1
		}
		fmt.Fprintf(&text, "%s %d %d %d\n", peerID, pin.Level, binding, pin.LastRefreshed)
	}
	if err := writeFileAtomic(path, []byte(text.String()), 0o600); err != nil {
		return fmt.Errorf("write pins %s: %w", path, err)
	}
	return nil
}

func newHost(key crypto.PrivKey, guard *picrlibp2p.Guard, cfg config, recorder *sessionRecorder) (host.Host, error) {
	options := []libp2p.Option{
		libp2p.Identity(key),
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.DisableRelay(),
		libp2p.Ping(false),
	}
	var protocols []picrlibp2p.SecurityProtocol
	if cfg.mode != "noise" {
		protocols = append(protocols, picrlibp2p.SecurityProtocol{ID: libp2ptls.ID, Constructor: picrlibp2p.TLSConstructor(guard)})
	}
	if cfg.mode != "tls" {
		protocols = append(protocols, picrlibp2p.SecurityProtocol{ID: noise.ID, Constructor: picrlibp2p.NoiseConstructor(guard)})
	}
	if cfg.negotiationCheck {
		options = append(options, picrlibp2p.Security(guard, picrlibp2p.WithSecurityProtocols(protocols...)))
	} else {
		for _, entry := range protocols {
			options = append(options, libp2p.Security(string(entry.ID), entry.Constructor))
		}
	}
	options = append(options, recordSessions(recorder))
	h, err := libp2p.New(options...)
	if err != nil {
		return nil, fmt.Errorf("new host: %w", err)
	}
	return h, nil
}

func printReady(h host.Host, cfg config) error {
	deadline := time.Now().Add(3 * time.Second)
	for len(h.Addrs()) == 0 {
		if time.Now().After(deadline) {
			return errors.New("host did not report a listen address")
		}
		time.Sleep(10 * time.Millisecond)
	}
	info := peer.AddrInfo{ID: h.ID(), Addrs: h.Addrs()}
	addrs, err := peer.AddrInfoToP2pAddrs(&info)
	if err != nil {
		return fmt.Errorf("format listen address: %w", err)
	}
	if len(addrs) == 0 {
		return errors.New("host produced no public listen address")
	}
	line := readyLine{
		Type:           "ready",
		Implementation: "go",
		Role:           cfg.role,
		Mode:           cfg.mode,
		Peer:           h.ID().String(),
		Addr:           addrs[0].String(),
	}
	return json.NewEncoder(os.Stdout).Encode(line)
}

func waitForListenerOutcome(ctx context.Context, connected <-chan connectionNotice, refusals <-chan refusal) (sessionOutcome, error) {
	select {
	case notice := <-connected:
		return sessionOutcome{
			remote:    notice.peer,
			security:  observedSecurity(notice.security),
			connected: true,
		}, nil
	case refused := <-refusals:
		return sessionOutcome{
			remote:   refused.peer,
			security: observedSecurity(refused.security),
			refused:  true,
			errText:  refused.text,
		}, nil
	case <-ctx.Done():
		return sessionOutcome{}, fmt.Errorf("listener timed out waiting for a connection: %w", ctx.Err())
	}
}

func waitForPeerClose(ctx context.Context, peerID peer.ID, disconnected <-chan peer.ID, limit time.Duration) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		select {
		case closed := <-disconnected:
			if closed == peerID {
				return
			}
		case <-timer.C:
			return
		case <-ctx.Done():
			return
		}
	}
}

// waitForMarker waits until the registration marker exists, or until it is
// gone.
func waitForMarker(ctx context.Context, path string, exists bool) error {
	for {
		_, err := os.Stat(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("stat registration marker: %w", err)
		}
		if (err == nil) == exists {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for the registration marker: %w", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func dialOutcome(ctx context.Context, h host.Host, dial string, connected <-chan connectionNotice, disconnected <-chan peer.ID, registeredFile string) (sessionOutcome, error) {
	address, err := ma.NewMultiaddr(dial)
	if err != nil {
		return sessionOutcome{}, fmt.Errorf("parse dial multiaddr: %w", err)
	}
	info, err := peer.AddrInfoFromP2pAddr(address)
	if err != nil {
		return sessionOutcome{}, fmt.Errorf("parse dial peer: %w", err)
	}
	if len(info.Addrs) == 0 {
		return sessionOutcome{}, errors.New("dial multiaddr has no transport address")
	}

	err = h.Connect(ctx, *info)
	outcome := sessionOutcome{remote: info.ID}
	if err != nil {
		outcome.errText = err.Error()
		if refused, ok := asRefusal(err); ok {
			outcome.refused = true
			outcome.security = observedSecurity(refused.security)
		} else if strings.Contains(outcome.errText, "picr pin store refused session") {
			outcome.refused = true
			outcome.security = protocolFromRefusalText(outcome.errText)
		}
		return outcome, nil
	}

	outcome.connected = true
	select {
	case notice := <-connected:
		if notice.peer == info.ID {
			outcome.security = observedSecurity(notice.security)
		}
	default:
	}
	conns := h.Network().ConnsToPeer(info.ID)
	if len(conns) != 0 {
		outcome.security = observedSecurity(conns[0].ConnState().Security)
	}
	if registeredFile != "" {
		if err := waitForMarker(ctx, registeredFile, true); err != nil {
			return sessionOutcome{}, err
		}
		if err := os.Remove(registeredFile); err != nil {
			return sessionOutcome{}, fmt.Errorf("remove registration marker: %w", err)
		}
	} else {
		waitForPeerClose(ctx, info.ID, disconnected, 2*time.Second)
	}
	return outcome, nil
}

func protocolFromRefusalText(text string) *protocol.ID {
	marker := "negotiated as "
	start := strings.Index(text, marker)
	if start < 0 {
		return nil
	}
	tail := text[start+len(marker):]
	end := strings.IndexAny(tail, ":) \t\r\n")
	if end < 0 {
		end = len(tail)
	}
	value := protocol.ID(strings.TrimSpace(tail[:end]))
	if value == "" {
		return nil
	}
	return &value
}

func observedSecurity(security protocol.ID) *protocol.ID {
	if security == "" {
		return nil
	}
	return &security
}

func printOutcome(h host.Host, guard *picrlibp2p.Guard, cfg config, outcome sessionOutcome, recorder *sessionRecorder) error {
	events := guard.DrainEvents()
	var observed *picr.SuiteID
	for _, event := range events {
		line := makeAuditLine(event)
		if err := json.NewEncoder(os.Stdout).Encode(line); err != nil {
			return fmt.Errorf("print audit event: %w", err)
		}
		if event.Peer == outcome.remote && event.Suite != nil {
			suite := *event.Suite
			observed = &suite
		}
	}
	if observed == nil {
		if session, ok := recorder.lookup(outcome.remote); ok {
			observed = session.suite
			if outcome.security == nil {
				outcome.security = observedSecurity(session.security)
			}
		}
	}
	var pin *pinLine
	if outcome.remote != "" {
		if stored, ok := guard.Pin(outcome.remote); ok {
			pin = &pinLine{Level: stored.Level, Binding: stored.Binding, LastRefreshed: stored.LastRefreshed}
		}
	}
	suiteHex := ""
	if observed != nil {
		suiteHex = fmt.Sprintf("0x%04x", *observed)
	}
	stats := guard.Stats()
	line := summaryLine{
		Type:             "summary",
		Implementation:   "go",
		Role:             cfg.role,
		Mode:             cfg.mode,
		Peer:             h.ID().String(),
		RemotePeer:       outcome.remote.String(),
		Connected:        outcome.connected,
		Refused:          outcome.refused,
		Security:         outcome.security,
		ObservedSuite:    observed,
		ObservedSuiteHex: suiteHex,
		Pin:              pin,
		Negotiation: negotiationLine{
			Verified: stats.NegotiationVerified,
			Absent:   stats.NegotiationAbsent,
			Refused:  stats.NegotiationRefused,
		},
		Error: outcome.errText,
	}
	if err := json.NewEncoder(os.Stdout).Encode(line); err != nil {
		return fmt.Errorf("print summary: %w", err)
	}
	return exportPins(cfg.pinsFile, guard)
}

func makeAuditLine(event picr.AuditEvent[peer.ID]) auditLine {
	line := auditLine{
		Type:            "audit",
		Peer:            event.Peer.String(),
		Time:            event.Time,
		Suite:           event.Suite,
		BindingVerified: event.BindingVerified,
	}
	if event.Suite != nil {
		line.SuiteHex = fmt.Sprintf("0x%04x", *event.Suite)
	}

	switch kind := event.Kind.(type) {
	case picr.FindingEvent:
		line.Kind = "finding"
		line.Action = strings.ToLower(kind.Action.String())
		setFindingFields(&line, kind.Finding)
	case picr.Raised:
		line.Kind = "raised"
		line.From = uint16Pointer(uint16(kind.From))
		line.To = uint8Pointer(kind.To)
	case picr.BindingPinned:
		line.Kind = "binding_pinned"
	case picr.SuiteChanged:
		line.Kind = "suite_changed"
		line.From = uint16Pointer(uint16(kind.From))
	case picr.Expired:
		line.Kind = "expired"
		line.Level = uint8Pointer(kind.Level)
		line.Binding = boolPointer(kind.Binding)
	case picr.Reset:
		line.Kind = "reset"
		line.Level = uint8Pointer(kind.Level)
		line.Binding = boolPointer(kind.Binding)
	case picr.StoreFull:
		line.Kind = "store_full"
	case picr.Unauthenticated:
		line.Kind = "unauthenticated"
	case picr.TransportUnobserved:
		line.Kind = "transport_unobserved"
	default:
		line.Kind = "unknown"
	}
	return line
}

func setFindingFields(line *auditLine, finding picr.Finding) {
	switch value := finding.(type) {
	case picr.BelowGlobalFloor:
		line.Finding = "below_global_floor"
		line.Floor = uint8Pointer(value.Floor)
		line.Actual = uint8Pointer(value.Actual)
	case picr.BelowStaticPin:
		line.Finding = "below_static_pin"
		line.Pinned = uint8Pointer(value.Pinned)
		line.Actual = uint8Pointer(value.Actual)
	case picr.SuiteWeakened:
		line.Finding = "suite_weakened"
		line.Pinned = uint8Pointer(value.Pinned)
		line.Actual = uint8Pointer(value.Actual)
	case picr.SuiteUnknown:
		line.Finding = "suite_unknown"
	case picr.BindingLost:
		line.Finding = "binding_lost"
	case picr.PostExpiryBelowPrior:
		line.Finding = "post_expiry_below_prior"
		line.Prior = uint8Pointer(value.Prior)
		line.Actual = uint8Pointer(value.Actual)
	case picr.PostExpiryBindingLost:
		line.Finding = "post_expiry_binding_lost"
	default:
		line.Finding = "unknown"
	}
}

func uint8Pointer(value uint8) *uint8 {
	return &value
}

func uint16Pointer(value uint16) *uint16 {
	return &value
}

func boolPointer(value bool) *bool {
	return &value
}
