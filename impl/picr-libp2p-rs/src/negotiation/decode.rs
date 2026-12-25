//! The wire format of `spec/bp-c-libp2p.md` section 2: the length-prefixed
//! multistream-select frame and the `/picr/negotiation/0.1.0:` message in it.
//! Everything here is pure bytes; `super` adds the streams and the check.

/// Starts the message of every version.
pub(crate) const FAMILY: &str = "/picr/negotiation/";
/// Starts the message of the version implemented here.
pub(crate) const PREFIX: &str = "/picr/negotiation/0.1.0:";
/// The largest accepted frame body. go-libp2p and js-libp2p refuse longer
/// multistream-select messages.
pub(crate) const MAX_FRAME: usize = 1024;

/// The framed multistream-select header.
pub(crate) const HEADER: &[u8] = b"\x13/multistream/1.0.0\n";
/// The framed answer to a proposal that the peer does not know.
pub(crate) const NA: &[u8] = b"\x03na\n";

/// Why the negotiation check refused a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NegotiationErrorKind {
    /// Both peers support `expected`, but another protocol secured the
    /// connection. Someone changed the plaintext negotiation.
    Mismatch {
        /// The protocol that follows from the two lists.
        expected: String,
    },
    /// The two lists share no protocol, although one of them secured the
    /// connection.
    NoCommonProtocol,
    /// The peer sent an invalid message.
    Malformed {
        /// What is wrong with it.
        detail: String,
    },
    /// The peer sent something that is not part of the exchange.
    Unexpected {
        /// What the peer sent.
        detail: &'static str,
    },
    /// The peer does not run the check, and this host requires it.
    Absent,
}

/// The role of a peer in multistream-select.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    Dialer,
    Listener,
}

impl Role {
    pub(crate) fn name(self) -> &'static str {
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
pub(crate) fn encode(role: Role, protocols: &[String]) -> Result<Vec<u8>, String> {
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
pub(crate) fn decode(line: &[u8], sender: Role) -> Result<Vec<String>, String> {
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
pub(crate) fn check(
    dialer: &[String],
    listener: &[String],
    ran: &str,
) -> Result<(), NegotiationErrorKind> {
    match dialer.iter().find(|id| listener.contains(id)) {
        None => Err(NegotiationErrorKind::NoCommonProtocol),
        Some(expected) if expected != ran => Err(NegotiationErrorKind::Mismatch {
            expected: expected.clone(),
        }),
        Some(_) => Ok(()),
    }
}

/// The length prefix of one frame at the start of `bytes`, as
/// `(prefix, body)` byte counts. `Ok(None)` means that `bytes` is a strict
/// prefix of a legal length field; feeding it more bytes can complete it.
pub(crate) fn frame_length(bytes: &[u8]) -> Result<Option<(usize, usize)>, &'static str> {
    let mut length = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        length |= usize::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            if byte == 0 && index > 0 {
                return Err("the frame length is not in its shortest form");
            }
            if length > MAX_FRAME {
                return Err("the frame is too long");
            }
            if length == 0 {
                return Err("the frame is empty");
            }
            return Ok(Some((index + 1, length)));
        }
        if index == 1 {
            return Err("the frame is too long");
        }
    }
    Ok(None)
}

/// The line of a complete `frame` whose content starts at `prefix`.
pub(crate) fn frame_line(frame: &[u8], prefix: usize) -> Result<&[u8], &'static str> {
    if frame.last() != Some(&b'\n') {
        return Err("the frame does not end with a line feed");
    }
    Ok(&frame[prefix..])
}
