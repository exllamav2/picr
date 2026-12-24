//! EXPERIMENTAL. The negotiation check of `spec/bp-c-libp2p.md`. It is not
//! normative and is not part of draft-v0.2.
//!
//! libp2p peers choose between TLS and Noise in plaintext. After the security
//! handshake, both peers send the list of protocols they were willing to use
//! through the secured channel, and compare the result with the protocol that
//! ran. `security.rs` installs the check in a security upgrade.

use std::error::Error;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use libp2p::PeerId;
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use picr_core::SuiteId;

use crate::{GuardId, SessionEvidence};

/// Starts the message of every version.
const FAMILY: &str = "/picr/negotiation/";
/// Starts the message of the version implemented here.
const PREFIX: &str = "/picr/negotiation/0.1.0:";
/// The largest accepted frame body. go-libp2p and js-libp2p refuse longer
/// multistream-select messages.
const MAX_FRAME: usize = 1024;

/// The framed multistream-select header.
const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
/// The framed answer to a proposal that the peer does not know.
const NA: &[u8] = b"\x03na\n";

/// Why the negotiation check refused a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiationErrorKind {
    /// Both peers support `expected`, but another protocol secured the
    /// connection. Someone changed the plaintext negotiation.
    Mismatch { expected: String },
    /// The two lists share no protocol, although one of them secured the
    /// connection.
    NoCommonProtocol,
    /// The peer sent an invalid message.
    Malformed { detail: String },
    /// The peer sent something that is not part of the exchange.
    Unexpected { detail: &'static str },
    /// The peer does not run the check, and this host requires it.
    Absent,
}

/// The negotiation check refused a connection. The secured stream has been
/// dropped, before muxer setup or application data, and the pin store has not
/// seen the session.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NegotiationError {
    /// The authenticated remote peer.
    pub peer: PeerId,
    /// The protocol that secured the connection.
    pub ran: String,
    pub kind: NegotiationErrorKind,
}

impl NegotiationError {
    pub(crate) fn reason(&self) -> String {
        let ran = &self.ran;
        match &self.kind {
            NegotiationErrorKind::Mismatch { expected } => {
                format!("both peers support {expected}, but the connection was secured with {ran}")
            }
            NegotiationErrorKind::NoCommonProtocol => {
                format!(
                    "the peers list no common security protocol, but the connection was secured with {ran}"
                )
            }
            NegotiationErrorKind::Malformed { detail } => format!("malformed message: {detail}"),
            NegotiationErrorKind::Unexpected { detail } => format!("unexpected answer: {detail}"),
            NegotiationErrorKind::Absent => "the peer does not run the check".to_owned(),
        }
    }
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "picr negotiation check refused connection with {}: ",
            self.peer
        )?;
        let ran = &self.ran;
        match &self.kind {
            NegotiationErrorKind::Mismatch { expected } => write!(
                f,
                "both peers support {expected}, but the connection was secured with {ran}"
            ),
            NegotiationErrorKind::NoCommonProtocol => write!(
                f,
                "the peers list no common security protocol, but the connection was secured with {ran}"
            ),
            NegotiationErrorKind::Malformed { detail } => write!(f, "malformed message: {detail}"),
            NegotiationErrorKind::Unexpected { detail } => write!(f, "unexpected answer: {detail}"),
            NegotiationErrorKind::Absent => write!(f, "the peer does not run the check"),
        }
    }
}

impl Error for NegotiationError {}

/// The role of a peer in multistream-select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Dialer,
    Listener,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Dialer => "dialer",
            Role::Listener => "listener",
        }
    }
}

/// Check a list against section 2 of the spec.
fn validate(protocols: &[String]) -> Result<(), String> {
    if protocols.is_empty() {
        return Err("the protocol list is empty".to_owned());
    }
    for (index, id) in protocols.iter().enumerate() {
        if !id.starts_with('/') || id.len() < 2 {
            return Err(format!(
                "protocol {id:?} does not start with a slash and a name"
            ));
        }
        if !id
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
        {
            return Err(format!(
                "protocol {id:?} has a character that is not allowed"
            ));
        }
        if protocols[..index].contains(id) {
            return Err(format!("protocol {id:?} is listed twice"));
        }
    }
    Ok(())
}

/// Add the length prefix of multistream-select.
fn frame(line: &str) -> Vec<u8> {
    let mut length = line.len();
    let mut framed = Vec::with_capacity(length + 2);
    while length >= 0x80 {
        framed.push(length as u8 | 0x80);
        length >>= 7;
    }
    framed.push(length as u8);
    framed.extend_from_slice(line.as_bytes());
    framed
}

/// The framed message for one role.
fn encode(role: Role, protocols: &[String]) -> Result<Vec<u8>, String> {
    validate(protocols)?;
    let line = format!("{PREFIX}{}:{}\n", role.name(), protocols.join(","));
    if line.len() > MAX_FRAME {
        return Err(format!(
            "the protocol list needs {} bytes, the limit is {MAX_FRAME}",
            line.len()
        ));
    }
    Ok(frame(&line))
}

/// The protocols of one message. `line` starts with `PREFIX`.
fn decode(line: &[u8], sender: Role) -> Result<Vec<String>, String> {
    let line = std::str::from_utf8(line).map_err(|_| "it is not text".to_owned())?;
    let list = line
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix('\n'))
        .and_then(|rest| rest.strip_prefix(sender.name()))
        .and_then(|rest| rest.strip_prefix(':'))
        .ok_or_else(|| format!("it is not a message of a {}", sender.name()))?;
    let protocols: Vec<String> = list.split(',').map(str::to_owned).collect();
    validate(&protocols)?;
    Ok(protocols)
}

/// Compare the protocol that `ran` with the one that an undisturbed
/// multistream-select negotiation chooses: the first one of the dialer that
/// the listener has.
fn check(dialer: &[String], listener: &[String], ran: &str) -> Result<(), NegotiationErrorKind> {
    match dialer.iter().find(|id| listener.contains(id)) {
        None => Err(NegotiationErrorKind::NoCommonProtocol),
        Some(expected) if expected != ran => Err(NegotiationErrorKind::Mismatch {
            expected: expected.clone(),
        }),
        Some(_) => Ok(()),
    }
}

/// Why an exchange did not finish.
#[derive(Debug)]
pub(crate) enum ExchangeError {
    Refused(NegotiationErrorKind),
    /// The connection ended or failed. This is not a refusal.
    Connection(io::Error),
}

impl From<io::Error> for ExchangeError {
    fn from(error: io::Error) -> Self {
        ExchangeError::Connection(error)
    }
}

impl From<NegotiationErrorKind> for ExchangeError {
    fn from(kind: NegotiationErrorKind) -> Self {
        ExchangeError::Refused(kind)
    }
}

fn unexpected(detail: &'static str) -> ExchangeError {
    NegotiationErrorKind::Unexpected { detail }.into()
}

fn malformed(detail: String) -> ExchangeError {
    NegotiationErrorKind::Malformed { detail }.into()
}

/// One frame as it arrived, including its length prefix.
struct Frame {
    bytes: Vec<u8>,
    prefix: usize,
}

impl Frame {
    /// The content, including the line feed.
    fn line(&self) -> &[u8] {
        &self.bytes[self.prefix..]
    }
}

/// Read exactly one frame. It never reads past the frame, because the bytes
/// after it belong to the muxer.
async fn read_frame<S>(stream: &mut S) -> Result<Frame, ExchangeError>
where
    S: AsyncRead + Unpin,
{
    let mut bytes = Vec::new();
    let mut length = 0;
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        let [byte] = byte;
        length |= usize::from(byte & 0x7f) << (7 * bytes.len());
        bytes.push(byte);
        if byte & 0x80 == 0 {
            if byte == 0 && bytes.len() > 1 {
                return Err(unexpected("the frame length is not in its shortest form"));
            }
            break;
        }
        if bytes.len() == 2 {
            return Err(unexpected("the frame is too long"));
        }
    }
    if length > MAX_FRAME {
        return Err(unexpected("the frame is too long"));
    }
    if length == 0 {
        return Err(unexpected("the frame is empty"));
    }
    let prefix = bytes.len();
    bytes.resize(prefix + length, 0);
    stream.read_exact(&mut bytes[prefix..]).await?;
    if bytes.last() != Some(&b'\n') {
        return Err(unexpected("the frame does not end with a line feed"));
    }
    Ok(Frame { bytes, prefix })
}

async fn read_header<S>(stream: &mut S) -> Result<Frame, ExchangeError>
where
    S: AsyncRead + Unpin,
{
    let header = read_frame(stream).await?;
    if header.bytes != HEADER {
        return Err(unexpected(
            "the peer did not send a multistream-select header",
        ));
    }
    Ok(header)
}

async fn send<S>(stream: &mut S, bytes: &[u8]) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    stream.write_all(bytes).await?;
    stream.flush().await
}

/// A finished exchange that did not refuse.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Exchange {
    /// Both peers ran the check. They negotiate the muxer from the start.
    Verified,
    /// The peer does not run the check. The local muxer negotiation still has
    /// to see the `unread` bytes.
    Absent { unread: Vec<u8> },
}

/// The local side of the check, shared by all connections of one upgrade.
#[derive(Debug)]
pub(crate) struct NegotiationCheck {
    own: Vec<String>,
    dialer_message: Vec<u8>,
    listener_message: Vec<u8>,
}

impl NegotiationCheck {
    /// `own` is the list that multistream-select uses, in the same order.
    pub(crate) fn new(own: Vec<String>) -> Result<Self, String> {
        Ok(Self {
            dialer_message: encode(Role::Dialer, &own)?,
            listener_message: encode(Role::Listener, &own)?,
            own,
        })
    }

    /// Run sections 3 and 4 of the spec on a secured channel. The caller drops
    /// the stream on every error.
    pub(crate) async fn exchange<S>(
        &self,
        stream: &mut S,
        role: Role,
        ran: &str,
    ) -> Result<Exchange, ExchangeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match role {
            Role::Dialer => self.dial(stream, ran).await,
            Role::Listener => self.listen(stream, ran).await,
        }
    }

    async fn dial<S>(&self, stream: &mut S, ran: &str) -> Result<Exchange, ExchangeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        send(stream, &[HEADER, &self.dialer_message].concat()).await?;
        let header = read_header(stream).await?;
        let answer = read_frame(stream).await?;
        if answer.bytes == NA {
            return Ok(Exchange::Absent {
                unread: header.bytes,
            });
        }
        if !answer.line().starts_with(PREFIX.as_bytes()) {
            return Err(unexpected(
                "the peer answered with neither its own list nor na",
            ));
        }
        let remote = decode(answer.line(), Role::Listener).map_err(malformed)?;
        check(&self.own, &remote, ran)?;
        Ok(Exchange::Verified)
    }

    async fn listen<S>(&self, stream: &mut S, ran: &str) -> Result<Exchange, ExchangeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let header = read_header(stream).await?;
        // Some dialers wait for this header before they send a proposal.
        send(stream, HEADER).await?;
        loop {
            let proposal = read_frame(stream).await?;
            if proposal.line().starts_with(PREFIX.as_bytes()) {
                let remote = decode(proposal.line(), Role::Dialer).map_err(malformed)?;
                // The dialer gets the list even when the check fails, so that
                // both sides can report the reason.
                send(stream, &self.listener_message).await?;
                check(&remote, &self.own, ran)?;
                return Ok(Exchange::Verified);
            }
            if !proposal.line().starts_with(FAMILY.as_bytes()) {
                return Ok(Exchange::Absent {
                    unread: [header.bytes, proposal.bytes].concat(),
                });
            }
            // Another version of this message. The dialer may know this one too.
            send(stream, NA).await?;
        }
    }
}

/// The secured stream after the negotiation check.
///
/// It hides a finished exchange from the local muxer negotiation when the peer
/// does not run the check. The header was already sent, so the one that the
/// local side writes is dropped. The bytes that the exchange read are returned
/// first. In every other case the stream only passes data through.
#[derive(Debug)]
pub struct CheckedStream<S> {
    inner: S,
    unread: Vec<u8>,
    /// The part of the header that the local side has not written yet.
    drop: &'static [u8],
    observed_by: Option<GuardId>,
}

impl<S> CheckedStream<S> {
    pub(crate) fn new(inner: S, exchange: Exchange, observed_by: Option<GuardId>) -> Self {
        let (unread, drop): (_, &[u8]) = match exchange {
            Exchange::Verified => (Vec::new(), &[]),
            Exchange::Absent { unread } => (unread, HEADER),
        };
        Self {
            inner,
            unread,
            drop,
            observed_by,
        }
    }
}

impl<S> SessionEvidence for CheckedStream<S>
where
    S: SessionEvidence,
{
    fn tls_group(&self) -> Option<SuiteId> {
        self.inner.tls_group()
    }

    fn observed_by(&self) -> Option<GuardId> {
        self.observed_by.or_else(|| self.inner.observed_by())
    }
}

impl<S> AsyncRead for CheckedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.unread.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let count = buf.len().min(self.unread.len());
        buf[..count].copy_from_slice(&self.unread[..count]);
        self.unread.drain(..count);
        Poll::Ready(Ok(count))
    }
}

impl<S> AsyncWrite for CheckedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let count = buf.len().min(self.drop.len());
        if count == 0 {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf[..count] != self.drop[..count] {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "picr negotiation check: the local muxer negotiation did not start with a multistream-select header",
            )));
        }
        // A short write. The caller writes the rest next.
        self.drop = &self.drop[count..];
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use libp2p::futures::FutureExt;
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/vectors/bp_c_libp2p.json"
        );
        let vectors: Value = serde_json::from_str(&fs::read_to_string(path).expect("vector file"))
            .expect("vector file is JSON");
        assert_eq!(vectors["version"], 1);
        vectors
    }

    fn cases<'a>(vectors: &'a Value, name: &str) -> &'a [Value] {
        let cases = vectors[name].as_array().expect("an array of cases");
        assert!(!cases.is_empty(), "the vector file has no {name}");
        cases
    }

    fn text<'a>(case: &'a Value, field: &str) -> &'a str {
        case[field]
            .as_str()
            .unwrap_or_else(|| panic!("{field} is missing in {case}"))
    }

    fn bytes(case: &Value, field: &str) -> Vec<u8> {
        let hex = text(case, field);
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hexadecimal"))
            .collect()
    }

    fn list(case: &Value, field: &str) -> Vec<String> {
        case[field]
            .as_array()
            .expect("a protocol list")
            .iter()
            .map(|id| id.as_str().expect("a protocol id").to_owned())
            .collect()
    }

    fn role(case: &Value) -> Role {
        [Role::Dialer, Role::Listener]
            .into_iter()
            .find(|role| role.name() == text(case, "role"))
            .expect("a known role")
    }

    /// A stream that returns recorded bytes, at most `chunk` at a time, and
    /// keeps what is written to it.
    struct Recorded {
        receive: Vec<u8>,
        chunk: usize,
        sent: Vec<u8>,
        flushed: usize,
    }

    impl Recorded {
        fn new(receive: Vec<u8>, chunk: usize) -> Self {
            Self {
                receive,
                chunk,
                sent: Vec::new(),
                flushed: 0,
            }
        }
    }

    impl AsyncRead for Recorded {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let count = buf.len().min(self.chunk).min(self.receive.len());
            buf[..count].copy_from_slice(&self.receive[..count]);
            self.receive.drain(..count);
            Poll::Ready(Ok(count))
        }
    }

    impl AsyncWrite for Recorded {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let count = buf.len().min(self.chunk);
            self.sent.extend_from_slice(&buf[..count]);
            Poll::Ready(Ok(count))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushed = self.sent.len();
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    /// Run a future that never waits.
    fn ready<F: Future>(future: F) -> F::Output {
        future
            .now_or_never()
            .expect("recorded streams never return Pending")
    }

    fn read_one(bytes: &[u8]) -> Result<Frame, ExchangeError> {
        let mut stream = Recorded::new(bytes.to_vec(), 1);
        let frame = ready(read_frame(&mut stream))?;
        assert!(stream.receive.is_empty(), "bytes were left unread");
        Ok(frame)
    }

    /// Compare an error with the vector notation.
    fn assert_error(name: &str, error: &ExchangeError, want: &Value) {
        let kind = text(want, "kind");
        let expected = want.get("expected").and_then(Value::as_str);
        match error {
            ExchangeError::Connection(error) => {
                assert_eq!(kind, "Closed", "{name}: {error}");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{name}");
            }
            ExchangeError::Refused(refused) => {
                let (got, got_expected) = match refused {
                    NegotiationErrorKind::Mismatch { expected } => {
                        ("Mismatch", Some(expected.as_str()))
                    }
                    NegotiationErrorKind::NoCommonProtocol => ("NoCommonProtocol", None),
                    NegotiationErrorKind::Malformed { .. } => ("Malformed", None),
                    NegotiationErrorKind::Unexpected { .. } => ("Unexpected", None),
                    NegotiationErrorKind::Absent => ("Absent", None),
                };
                assert_eq!((got, got_expected), (kind, expected), "{name}");
            }
        }
    }

    #[test]
    fn message_vectors() {
        let vectors = vectors();
        for case in cases(&vectors, "messages") {
            let name = text(case, "name");
            let (role, protocols) = (role(case), list(case, "protocols"));
            let wire = bytes(case, "hex");
            assert_eq!(
                encode(role, &protocols).as_deref(),
                Ok(&wire[..]),
                "{name}: encode"
            );
            let frame = read_one(&wire).expect(name);
            assert_eq!(frame.bytes, wire, "{name}: raw bytes");
            assert_eq!(decode(frame.line(), role), Ok(protocols), "{name}: decode");
        }
    }

    #[test]
    fn malformed_vectors() {
        let vectors = vectors();
        for case in cases(&vectors, "malformed_messages") {
            let name = text(case, "name");
            let frame = read_one(&bytes(case, "hex")).expect(name);
            assert!(frame.line().starts_with(PREFIX.as_bytes()), "{name}");
            assert!(decode(frame.line(), role(case)).is_err(), "{name}");
        }
        for case in cases(&vectors, "malformed_frames") {
            let mut stream = Recorded::new(bytes(case, "hex"), 1);
            let name = text(case, "name");
            match ready(read_frame(&mut stream)) {
                Ok(_) => panic!("{name}: accepted"),
                Err(error) => {
                    assert_error(name, &error, &serde_json::json!({"kind": "Unexpected"}))
                }
            }
        }
    }

    #[test]
    fn check_vectors() {
        let vectors = vectors();
        for case in cases(&vectors, "check") {
            let name = text(case, "name");
            let ran = text(case, "ran");
            let result = check(&list(case, "dialer"), &list(case, "listener"), ran);
            match result {
                Ok(()) => assert_eq!(case["result"]["ok"], ran, "{name}"),
                Err(kind) => assert_error(name, &kind.into(), &case["result"]["error"]),
            }
        }
    }

    #[test]
    fn exchange_vectors() {
        let vectors = vectors();
        for case in cases(&vectors, "exchanges") {
            for chunk in [1, 7, 4096] {
                let name = text(case, "name");
                let check = NegotiationCheck::new(list(case, "protocols")).expect(name);
                let mut stream = Recorded::new(bytes(case, "receive"), chunk);
                let result = ready(check.exchange(&mut stream, role(case), text(case, "ran")));
                assert_eq!(stream.sent, bytes(case, "send"), "{name}: sent bytes");
                assert_eq!(stream.flushed, stream.sent.len(), "{name}: unflushed bytes");
                match result {
                    Err(error) => assert_error(name, &error, &case["result"]["error"]),
                    Ok(exchange) => {
                        assert!(stream.receive.is_empty(), "{name}: unread bytes");
                        match &exchange {
                            Exchange::Verified => assert_eq!(case["result"], "verified", "{name}"),
                            Exchange::Absent { .. } => {
                                assert_eq!(case["result"], "absent", "{name}");
                                assert_replay(name, &case["replay"], exchange, chunk);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Run the recorded muxer negotiation of the local side over the stream
    /// that an exchange with an unaware peer leaves behind.
    fn assert_replay(name: &str, replay: &Value, exchange: Exchange, chunk: usize) {
        let channel = Recorded::new(bytes(replay, "channel_read"), chunk);
        let mut stream = CheckedStream::new(channel, exchange, None);
        ready(stream.write_all(&bytes(replay, "local_write"))).expect(name);
        assert_eq!(
            stream.inner.sent,
            bytes(replay, "channel_write"),
            "{name}: the channel got other bytes"
        );
        let mut read = Vec::new();
        ready(stream.read_to_end(&mut read)).expect(name);
        assert_eq!(
            read,
            bytes(replay, "local_read"),
            "{name}: the local side read other bytes"
        );
    }

    #[test]
    fn stream_refuses_other_first_bytes() {
        for write in [&b"\x0d/yamux/1.0.0\n"[..], b"\x13/multistream/1.0.1\n"] {
            let exchange = Exchange::Absent { unread: Vec::new() };
            let mut stream = CheckedStream::new(Recorded::new(Vec::new(), 4096), exchange, None);
            let error = ready(stream.write_all(write)).expect_err("this is not the header");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(stream.inner.sent.is_empty());
        }
    }

    #[test]
    fn verified_stream_passes_everything_through() {
        let channel = Recorded::new(b"from the peer".to_vec(), 4096);
        let mut stream = CheckedStream::new(channel, Exchange::Verified, None);
        ready(stream.write_all(b"to the peer")).expect("write");
        let mut read = Vec::new();
        ready(stream.read_to_end(&mut read)).expect("read");
        assert_eq!(stream.inner.sent, b"to the peer");
        assert_eq!(read, b"from the peer");
    }

    #[test]
    fn stream_keeps_the_tls_group_readable() {
        struct Tls;
        impl SessionEvidence for Tls {
            fn tls_group(&self) -> Option<SuiteId> {
                Some(0x11ec)
            }
        }
        let exchange = Exchange::Absent { unread: Vec::new() };
        assert_eq!(
            CheckedStream::new(Tls, exchange, None).tls_group(),
            Some(0x11ec)
        );
    }

    #[test]
    fn own_list_must_be_valid() {
        let long = format!("/{}", "a".repeat(MAX_FRAME));
        for (list, reason) in [
            (vec![], "the protocol list is empty"),
            (
                vec!["noise"],
                "protocol \"noise\" does not start with a slash and a name",
            ),
            (
                vec!["/tls,/noise"],
                "protocol \"/tls,/noise\" has a character that is not allowed",
            ),
            (
                vec!["/noise", "/noise"],
                "protocol \"/noise\" is listed twice",
            ),
            (
                vec![long.as_str()],
                "the protocol list needs 1057 bytes, the limit is 1024",
            ),
        ] {
            let list = list.into_iter().map(str::to_owned).collect();
            assert_eq!(
                NegotiationCheck::new(list).map(|_| ()),
                Err(reason.to_owned())
            );
        }
    }

    #[test]
    fn error_text_names_both_protocols() {
        let peer = PeerId::random();
        for (kind, reason) in [
            (
                NegotiationErrorKind::Mismatch {
                    expected: "/tls/1.0.0".to_owned(),
                },
                "both peers support /tls/1.0.0, but the connection was secured with /noise",
            ),
            (
                NegotiationErrorKind::NoCommonProtocol,
                "the peers list no common security protocol, but the connection was secured with /noise",
            ),
            (
                NegotiationErrorKind::Malformed {
                    detail: "why".to_owned(),
                },
                "malformed message: why",
            ),
            (
                NegotiationErrorKind::Unexpected { detail: "why" },
                "unexpected answer: why",
            ),
            (
                NegotiationErrorKind::Absent,
                "the peer does not run the check",
            ),
        ] {
            let error = NegotiationError {
                peer,
                ran: "/noise".to_owned(),
                kind,
            };
            assert_eq!(
                error.to_string(),
                format!("picr negotiation check refused connection with {peer}: {reason}")
            );
        }
    }
}
