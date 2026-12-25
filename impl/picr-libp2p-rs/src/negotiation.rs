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

use crate::marks::StreamMark;
use crate::{GuardId, StreamEvidence};

mod decode;

#[cfg(test)]
use decode::MAX_FRAME;
pub use decode::NegotiationErrorKind;
pub(crate) use decode::{
    FAMILY, HEADER, NA, PREFIX, Role, check, decode, encode, frame_length, frame_line,
};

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
    /// Why the check refused the connection.
    pub kind: NegotiationErrorKind,
}

impl NegotiationError {
    /// Look for a refusal of the negotiation check in `error` and in its causes,
    /// as [`RefusedError::find`](crate::RefusedError::find) does.
    pub fn find<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a Self> {
        crate::error::find(error)
    }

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
            "picr negotiation check refused connection with {}: {}",
            self.peer,
            self.reason()
        )
    }
}

impl Error for NegotiationError {}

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
#[derive(Debug)]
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
    let (prefix, length) = loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).await?;
        bytes.push(byte[0]);
        if let Some(bounds) = frame_length(&bytes).map_err(unexpected)? {
            break bounds;
        }
    };
    bytes.resize(prefix + length, 0);
    stream.read_exact(&mut bytes[prefix..]).await?;
    frame_line(&bytes, prefix).map_err(unexpected)?;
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

/// A finished exchange that did not refuse. The muxer negotiation continues
/// the one that the exchange started, and the local side still has to see the
/// `unread` bytes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Exchange {
    /// Both peers ran the check. `unread` is the peer's header.
    Verified { unread: Vec<u8> },
    /// The peer does not run the check. `unread` is the peer's header, and on
    /// a listener also the peer's first proposal.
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
        Ok(Exchange::Verified {
            unread: header.bytes,
        })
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
                return Ok(Exchange::Verified {
                    unread: header.bytes,
                });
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
/// It hides a finished exchange from the local muxer negotiation, which
/// continues the negotiation that the exchange started. The header was already
/// sent, so the one that the local side writes is dropped. The bytes that the
/// exchange read for the muxer negotiation are returned first. After that the
/// stream only passes data through.
#[derive(Debug)]
pub struct CheckedStream<S> {
    inner: S,
    unread: Vec<u8>,
    /// The part of the header that the local side has not written yet.
    drop: &'static [u8],
    observed_by: Option<GuardId>,
    /// Lets `Behaviour` find this session again.
    mark: Option<StreamMark>,
}

impl<S> CheckedStream<S> {
    pub(crate) fn new(inner: S, exchange: Exchange, observed_by: Option<GuardId>) -> Self {
        let (Exchange::Verified { unread } | Exchange::Absent { unread }) = exchange;
        Self {
            inner,
            unread,
            drop: HEADER,
            observed_by,
            mark: None,
        }
    }

    pub(crate) fn marked(self, mark: Option<StreamMark>) -> Self {
        Self { mark, ..self }
    }
}

impl<S> StreamEvidence for CheckedStream<S>
where
    S: StreamEvidence,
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
        let result = if self.unread.is_empty() {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        } else {
            let count = buf.len().min(self.unread.len());
            buf[..count].copy_from_slice(&self.unread[..count]);
            self.unread.drain(..count);
            Poll::Ready(Ok(count))
        };
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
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
        let result = if count == 0 {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        } else if buf[..count] != self.drop[..count] {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "picr negotiation check: the local muxer negotiation did not start with a multistream-select header",
            )))
        } else {
            // A short write. The caller writes the rest next.
            self.drop = &self.drop[count..];
            Poll::Ready(Ok(count))
        };
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_flush(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.inner).poll_close(cx);
        StreamMark::polled(&mut self.mark, cx, result.is_pending());
        result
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
        closed: bool,
    }

    impl Recorded {
        fn new(receive: Vec<u8>, chunk: usize) -> Self {
            Self {
                receive,
                chunk,
                sent: Vec::new(),
                flushed: 0,
                closed: false,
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

        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closed = true;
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

    /// Replay the decode cases that tools/check_codec_properties.py
    /// negotiation writes into PICR_NEGOTIATION_CASES; the expected outcome
    /// comes from the independent model in tools/test_negotiation_check.py.
    #[test]
    fn generated_decode_cases_match_the_model() {
        let Some(path) = std::env::var_os("PICR_NEGOTIATION_CASES") else {
            return;
        };
        let generated: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("cases file")).expect("cases JSON");
        let cases = generated["decode"].as_array().expect("decode cases");
        assert!(!cases.is_empty());
        for case in cases {
            let name = text(case, "name");
            let input = bytes(case, "frame_hex");
            let role = role(case);
            let mut stream = Recorded::new(input.clone(), 1);
            let frame = ready(read_frame(&mut stream));
            match text(&case["expect"], "result") {
                "closed" => match &frame {
                    Err(ExchangeError::Connection(error)) => {
                        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{name}")
                    }
                    other => panic!("{name}: {other:?}"),
                },
                "refused" => match text(&case["expect"], "kind") {
                    "Unexpected" => match &frame {
                        Err(ExchangeError::Refused(NegotiationErrorKind::Unexpected {
                            ..
                        })) => {}
                        other => panic!("{name}: {other:?}"),
                    },
                    "Malformed" => {
                        let frame = frame.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                        assert_eq!(frame.bytes, bytes(&case["expect"], "raw_hex"), "{name}");
                        assert!(decode(frame.line(), role).is_err(), "{name}: decoded");
                    }
                    kind => panic!("{name}: unknown refusal kind {kind}"),
                },
                "message" => {
                    let frame = frame.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                    assert_eq!(frame.bytes, bytes(&case["expect"], "raw_hex"), "{name}");
                    let protocols = decode(frame.line(), role)
                        .unwrap_or_else(|error| panic!("{name}: {error}"));
                    assert_eq!(protocols, list(&case["expect"], "protocols"), "{name}");
                    assert_eq!(
                        encode(role, &protocols).as_deref(),
                        Ok(&frame.bytes[..]),
                        "{name}: a decoded message has exactly one encoding"
                    );
                }
                result => panic!("{name}: unknown result {result}"),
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
                        let state = match &exchange {
                            Exchange::Verified { .. } => "verified",
                            Exchange::Absent { .. } => "absent",
                        };
                        assert_eq!(case["result"], state, "{name}");
                        assert_replay(name, &case["replay"], exchange, chunk);
                    }
                }
            }
        }
    }

    /// Run the recorded muxer negotiation of the local side over the stream
    /// that a finished exchange leaves behind.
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
            for exchange in [
                Exchange::Verified { unread: Vec::new() },
                Exchange::Absent { unread: Vec::new() },
            ] {
                let mut stream =
                    CheckedStream::new(Recorded::new(Vec::new(), 4096), exchange, None);
                let error = ready(stream.write_all(write)).expect_err("this is not the header");
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                assert!(stream.inner.sent.is_empty());
            }
        }
    }

    #[test]
    fn stream_drops_only_the_first_header() {
        let channel = Recorded::new(b"from the peer".to_vec(), 4096);
        let exchange = Exchange::Verified {
            unread: HEADER.to_vec(),
        };
        let mut stream = CheckedStream::new(channel, exchange, None);
        ready(stream.write_all(&[HEADER, b"to the peer"].concat())).expect("write");
        ready(stream.write_all(HEADER)).expect("write");
        let mut read = Vec::new();
        ready(stream.read_to_end(&mut read)).expect("read");
        assert_eq!(stream.inner.sent, [&b"to the peer"[..], HEADER].concat());
        assert_eq!(read, [HEADER, b"from the peer"].concat());
    }

    #[test]
    fn stream_closes_the_channel() {
        let exchange = Exchange::Absent { unread: Vec::new() };
        let mut stream = CheckedStream::new(Recorded::new(Vec::new(), 4096), exchange, None);
        ready(stream.close()).expect("close");
        assert!(stream.inner.closed);
    }

    #[test]
    fn stream_keeps_the_tls_group_readable() {
        struct Tls;
        impl StreamEvidence for Tls {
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

    // Without the mark, a guard around the check would judge the session again.
    #[test]
    fn stream_has_the_mark_of_the_guard() {
        struct Judged(Option<GuardId>);
        impl StreamEvidence for Judged {
            fn observed_by(&self) -> Option<GuardId> {
                self.0
            }
        }
        let guard = crate::Guard::new(picr_core::PinPolicy::default()).expect("valid policy");
        let id = Some(guard.guard_id());
        let mark = |inner, own| {
            let exchange = Exchange::Absent { unread: Vec::new() };
            CheckedStream::new(Judged(inner), exchange, own).observed_by()
        };
        assert_eq!(mark(None, id), id);
        assert_eq!(mark(id, None), id);
        assert_eq!(mark(None, None), None);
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
