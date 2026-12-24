use std::error::Error;
use std::fmt;
use std::io;

use libp2p::PeerId;
use libp2p::swarm::DialError;
use picr_core::{Action, EventKind, Outcome};

use crate::guard::describe_refusal;

/// The pin store refused an authenticated session. The connection is closed,
/// before muxer setup or application data.
///
/// libp2p wraps this error several times. [`RefusedError::find`] gets it out of
/// the errors of a swarm:
///
/// ```
/// use libp2p::swarm::SwarmEvent;
/// use picr_libp2p::RefusedError;
///
/// fn refusal<T>(event: &SwarmEvent<T>) -> Option<&RefusedError> {
///     match event {
///         SwarmEvent::OutgoingConnectionError { error, .. } => RefusedError::find(error),
///         SwarmEvent::IncomingConnectionError { error, .. } => RefusedError::find(error),
///         _ => None,
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusedError {
    /// The authenticated remote peer.
    pub peer: PeerId,
    /// The security protocol of the session. A transport that secures itself
    /// has its own name here, such as `quic-v1`.
    pub protocol: String,
    /// The findings and events of the session.
    pub outcome: Outcome<PeerId>,
}

impl RefusedError {
    /// Look for a refusal of the pin store in `error` and in its causes.
    ///
    /// This also looks into `DialError` and `io::Error`, which do not report
    /// the error inside as their source. If a DNS name has several addresses,
    /// libp2p keeps only the error of the last one.
    pub fn find<'a>(error: &'a (dyn Error + 'static)) -> Option<&'a Self> {
        find(error)
    }
}

// The guards of all four languages use this text.
impl fmt::Display for RefusedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (reason, _) = describe_refusal(&self.outcome);
        let mut names = Vec::new();
        for event in &self.outcome.events {
            if let EventKind::Finding { finding, action } = event.kind
                && action == Action::Refuse
            {
                let text = format!("{finding:?}");
                names.push(text.split(' ').next().unwrap_or_default().to_owned());
            }
        }
        write!(
            f,
            "picr pin store refused session with {} negotiated as {}: {reason} [{}]",
            self.peer,
            self.protocol,
            names.join(", ")
        )
    }
}

impl Error for RefusedError {}

/// Error of a security upgrade or a transport with a guard.
///
/// Like the errors of libp2p, it says only what failed. The reason is its
/// [`source`](Error::source).
#[derive(Debug)]
#[non_exhaustive]
pub enum GuardError<E> {
    /// The wrapped upgrade or transport failed.
    Inner(E),
    /// The pin store refused the session.
    Refused(RefusedError),
}

impl<E> fmt::Display for GuardError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GuardError::Inner(_) => "the connection failed",
            GuardError::Refused(_) => "the pin store refused the session",
        })
    }
}

impl<E> Error for GuardError<E>
where
    E: Error + 'static,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            GuardError::Inner(error) => Some(error),
            GuardError::Refused(error) => Some(error),
        }
    }
}

/// Look for an error of type `T` in `error` and in its causes.
pub(crate) fn find<'a, T: Error + 'static>(error: &'a (dyn Error + 'static)) -> Option<&'a T> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(found) = error.downcast_ref() {
            return Some(found);
        }
        if let Some(DialError::Transport(addresses)) = error.downcast_ref() {
            return addresses.iter().find_map(|(_, error)| find(error));
        }
        next = match error.downcast_ref::<io::Error>() {
            // Its source is the source of the error inside, not that error.
            Some(error) => error.get_ref().map(|inside| inside as _),
            None => error.source(),
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use libp2p::Multiaddr;
    use libp2p::core::transport::TransportError;
    use picr_core::{AuditEvent, Finding, Verdict};

    use super::*;

    fn refused(findings: &[(Finding, Action)]) -> RefusedError {
        let peer = PeerId::random();
        RefusedError {
            peer,
            protocol: "/noise".to_owned(),
            outcome: Outcome {
                verdict: Verdict::Refuse,
                events: findings
                    .iter()
                    .map(|&(finding, action)| AuditEvent {
                        peer,
                        time: 10,
                        suite: Some(0x001d),
                        binding_verified: false,
                        kind: EventKind::Finding { finding, action },
                    })
                    .collect(),
            },
        }
    }

    const WEAKENED: Finding = Finding::SuiteWeakened {
        pinned: 3,
        actual: 0,
    };

    #[test]
    fn a_refusal_has_the_text_of_all_four_languages() {
        let floor = Finding::BelowGlobalFloor {
            floor: 1,
            actual: 0,
        };
        for (findings, reason) in [
            (
                &[(WEAKENED, Action::Refuse)][..],
                "level 0 is below the learned pin 3 [SuiteWeakened]",
            ),
            // A finding that the policy only logs did not refuse the session.
            (
                &[
                    (Finding::SuiteUnknown, Action::Log),
                    (floor, Action::Refuse),
                    (WEAKENED, Action::Refuse),
                    (Finding::BindingLost, Action::Log),
                ],
                "level 0 is below the global floor 1 (the suite is unknown); \
                 level 0 is below the learned pin 3 (the suite is unknown) \
                 [BelowGlobalFloor, SuiteWeakened]",
            ),
            (
                &[(Finding::SuiteUnknown, Action::Refuse)],
                "the suite is unknown [SuiteUnknown]",
            ),
        ] {
            let error = refused(findings);
            assert_eq!(
                error.to_string(),
                format!(
                    "picr pin store refused session with {} negotiated as /noise: {reason}",
                    error.peer
                )
            );
        }
    }

    #[test]
    fn a_guard_error_says_what_failed_and_its_source_says_why() {
        let texts = |error: &dyn Error| {
            let source = error.source().expect("a source").to_string();
            (error.to_string(), source)
        };
        let refusal = refused(&[(WEAKENED, Action::Refuse)]);
        assert_eq!(
            texts(&GuardError::<io::Error>::Refused(refusal.clone())),
            (
                "the pin store refused the session".to_owned(),
                refusal.to_string()
            )
        );
        assert_eq!(
            texts(&GuardError::Inner(io::Error::other("reset by peer"))),
            (
                "the connection failed".to_owned(),
                "reset by peer".to_owned()
            )
        );
    }

    #[test]
    fn find_looks_into_the_errors_that_hide_their_cause() {
        let refusal = refused(&[(WEAKENED, Action::Refuse)]);
        let boxed = || io::Error::other(GuardError::<io::Error>::Refused(refusal.clone()));
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/1".parse().expect("multiaddr");
        let failed = || (address.clone(), TransportError::Other(boxed()));
        let no_answer = || {
            let error = io::Error::from(io::ErrorKind::ConnectionRefused);
            (address.clone(), TransportError::Other(error))
        };

        let errors: [Box<dyn Error>; 6] = [
            Box::new(refusal.clone()),
            Box::new(boxed()),
            Box::new(io::Error::other(boxed())),
            Box::new(GuardError::Inner(boxed())),
            Box::new(DialError::Transport(vec![no_answer(), failed()])),
            Box::new(io::Error::other(DialError::Transport(vec![failed()]))),
        ];
        for error in &errors {
            assert_eq!(
                RefusedError::find(error.as_ref()),
                Some(&refusal),
                "{error:?}"
            );
        }

        let errors: [Box<dyn Error>; 4] = [
            Box::new(io::Error::from(io::ErrorKind::ConnectionRefused)),
            Box::new(io::Error::other("no refusal")),
            Box::new(DialError::Transport(vec![no_answer()])),
            Box::new(DialError::Aborted),
        ];
        for error in &errors {
            assert_eq!(RefusedError::find(error.as_ref()), None, "{error:?}");
        }
    }
}
