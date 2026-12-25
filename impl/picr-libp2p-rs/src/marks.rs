//! Which connections of a swarm carry a session that the guard has judged.
//!
//! libp2p tells a behaviour the peer of a new connection, but nothing that leads
//! to its stream. So every judged stream leaves a mark here, under its peer, until
//! its connection claims it.
//!
//! A new connection starts with its candidates: the marks of its peer that can be
//! its own. A session that is still being set up is no candidate. It waits for the
//! other side, and a finished one does not. A connection without a candidate was
//! never judged.
//!
//! With a candidate, the task decides. A connection polls its handler and then its
//! stream in one task, and no other connection has that task. So a candidate that
//! is polled in the task of the connection is its own. One that is polled in
//! another task is not, and neither is one whose stream is gone. A connection that
//! has lost its last candidate was never judged.
//!
//! A count for each peer would not do. An old connection can end while a new one
//! with the same peer is made, and then the count is short of one. And an attacker
//! could keep an old connection open and hide a new one behind it.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Waker};

use libp2p::PeerId;

/// The marks of one guard. Every clone of the guard shares them.
#[derive(Default)]
pub(crate) struct Marks {
    /// Whether a behaviour asks for marks. Without one they are of no use.
    wanted: AtomicBool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next: u64,
    peers: HashMap<PeerId, Peer>,
}

#[derive(Default)]
struct Peer {
    /// The marks that nobody has claimed, and whether their streams had to wait
    /// when they were polled last.
    marks: HashMap<u64, bool>,
    /// The connections that have a candidate, or have not asked again since.
    undecided: HashMap<u64, Undecided>,
}

struct Undecided {
    candidates: Vec<u64>,
    judged: bool,
    /// The task of the connection, once it has run.
    task: Option<Waker>,
}

impl Undecided {
    /// Whether the connection runs in the task of `waker`. `Waker::will_wake` is too
    /// strict for this: it also compares the addresses of the functions, and an
    /// optimised build can have the same functions twice.
    fn runs_in(&self, waker: &Waker) -> bool {
        self.task
            .as_ref()
            .is_some_and(|own| own.data() == waker.data())
    }
}

/// What a connection learns about its own stream.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    /// The guard has judged it.
    Judged,
    /// Not known yet. The task is woken if the answer is `Unjudged`.
    Later,
    /// The guard has not judged it.
    Unjudged,
}

impl Marks {
    /// From now on, judged streams leave a mark.
    pub(crate) fn want(&self) {
        self.wanted.store(true, Ordering::Relaxed);
    }

    /// Mark a stream with `peer` that the guard has judged.
    pub(crate) fn add(self: &Arc<Self>, peer: PeerId) -> Option<StreamMark> {
        if !self.wanted.load(Ordering::Relaxed) {
            return None;
        }
        let mut state = self.lock();
        let id = state.id();
        state.peers.entry(peer).or_default().marks.insert(id, false);
        drop(state);
        Some(StreamMark {
            marks: self.clone(),
            peer,
            id,
        })
    }

    /// Look for the mark of a connection with `peer` that is new, so nothing has
    /// polled it yet. Without a candidate there is no search: the guard has not
    /// judged this connection.
    pub(crate) fn search(self: &Arc<Self>, peer: PeerId) -> Option<Search> {
        let mut state = self.lock();
        let candidates: Vec<u64> = state
            .peers
            .get(&peer)?
            .marks
            .iter()
            .filter(|(_, waits)| !**waits)
            .map(|(id, _)| *id)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let id = state.id();
        let undecided = Undecided {
            candidates,
            judged: false,
            task: None,
        };
        let entry = state.peers.entry(peer).or_default();
        entry.undecided.insert(id, undecided);
        drop(state);
        Some(Search {
            marks: self.clone(),
            peer,
            id,
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl State {
    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// Forget a peer that has nothing left here.
    fn tidy(&mut self, peer: &PeerId) {
        if let Some(entry) = self.peers.get(peer)
            && entry.marks.is_empty()
            && entry.undecided.is_empty()
        {
            self.peers.remove(peer);
        }
    }
}

impl Peer {
    /// Take a mark away from every connection. The tasks are those of the
    /// connections that have no candidate left.
    #[must_use]
    fn rule_out(&mut self, mark: u64) -> Vec<Waker> {
        let mut unjudged = Vec::new();
        for connection in self.undecided.values_mut() {
            let before = connection.candidates.len();
            connection.candidates.retain(|other| *other != mark);
            if before > 0 && connection.candidates.is_empty() {
                unjudged.extend(connection.task.take());
            }
        }
        unjudged
    }
}

/// The mark of one judged stream. It lives in the stream, so it is gone when the
/// stream is.
pub(crate) struct StreamMark {
    marks: Arc<Marks>,
    peer: PeerId,
    id: u64,
}

impl StreamMark {
    /// The stream was polled, and `waits` tells whether it was not ready. The mark
    /// goes away when a connection claims it. From then on the stream costs nothing
    /// more.
    pub(crate) fn polled(mark: &mut Option<Self>, cx: &Context<'_>, waits: bool) {
        if mark
            .as_ref()
            .is_some_and(|own| own.claimed_by(cx.waker(), waits))
        {
            *mark = None;
        }
    }

    fn claimed_by(&self, task: &Waker, waits: bool) -> bool {
        let mut state = self.marks.lock();
        let Some(entry) = state.peers.get_mut(&self.peer) else {
            return true;
        };
        // The handler of a connection runs before its stream. So a connection whose
        // task is not known here has not polled this stream. A swarm with two
        // behaviours of this guard looks twice for the mark of a connection.
        let mut claimed = false;
        for connection in entry.undecided.values_mut() {
            if connection.candidates.contains(&self.id) && connection.runs_in(task) {
                connection.judged = true;
                connection.candidates.clear();
                claimed = true;
            }
        }
        if claimed {
            entry.marks.remove(&self.id);
        } else {
            entry.marks.insert(self.id, waits);
        }
        let unjudged = entry.rule_out(self.id);
        drop(state);
        wake(unjudged);
        claimed
    }
}

impl Drop for StreamMark {
    fn drop(&mut self) {
        let mut state = self.marks.lock();
        let Some(entry) = state.peers.get_mut(&self.peer) else {
            return;
        };
        entry.marks.remove(&self.id);
        let unjudged = entry.rule_out(self.id);
        state.tidy(&self.peer);
        drop(state);
        wake(unjudged);
    }
}

/// Wakers are foreign code, so nothing here wakes or drops one under the lock.
fn wake(tasks: Vec<Waker>) {
    for task in tasks {
        task.wake();
    }
}

/// A connection that looks for its mark.
pub(crate) struct Search {
    marks: Arc<Marks>,
    peer: PeerId,
    id: u64,
}

impl Search {
    /// Ask from the handler, which runs in `task`.
    pub(crate) fn claim(&self, task: &Waker) -> Claim {
        let task = task.clone();
        let mut state = self.marks.lock();
        let own = state
            .peers
            .get_mut(&self.peer)
            .and_then(|entry| entry.undecided.get_mut(&self.id));
        let Some(own) = own else {
            return Claim::Unjudged;
        };
        if own.judged {
            return Claim::Judged;
        }
        if own.candidates.is_empty() {
            return Claim::Unjudged;
        }
        let old = own.task.replace(task);
        drop(state);
        drop(old);
        Claim::Later
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        let mut state = self.marks.lock();
        let own = state
            .peers
            .get_mut(&self.peer)
            .and_then(|entry| entry.undecided.remove(&self.id));
        state.tidy(&self.peer);
        drop(state);
        drop(own);
    }
}

// The streams and handlers that hold these can be printed. They have nothing to
// say there.
impl fmt::Debug for StreamMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamMark").finish_non_exhaustive()
    }
}

impl fmt::Debug for Search {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Search").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Poll, RawWaker, RawWakerVTable};

    use libp2p::Multiaddr;
    use libp2p::core::muxing::{StreamMuxer, StreamMuxerEvent};
    use libp2p::futures::task::{ArcWake, waker};
    use libp2p::futures::{AsyncRead, AsyncWrite};

    use super::*;
    use crate::evidence::{GuardedConnection, GuardedStream};
    use crate::negotiation::{CheckedStream, Exchange};

    /// A task that counts how often it is woken.
    #[derive(Default)]
    struct Task(AtomicUsize);

    impl ArcWake for Task {
        fn wake_by_ref(task: &Arc<Self>) {
            task.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Task {
        fn woken(&self) -> usize {
            self.0.swap(0, Ordering::Relaxed)
        }
    }

    fn task() -> (Arc<Task>, Waker) {
        let task = Arc::new(Task::default());
        (task.clone(), waker(task))
    }

    fn marks() -> Arc<Marks> {
        let marks = Arc::new(Marks::default());
        marks.want();
        marks
    }

    fn is_empty(marks: &Marks) -> bool {
        marks.lock().peers.is_empty()
    }

    const WAITS: bool = true;
    const READY: bool = false;

    fn poll(mark: &mut Option<StreamMark>, task: &Waker, waits: bool) {
        StreamMark::polled(mark, &Context::from_waker(task), waits);
    }

    #[test]
    fn a_connection_claims_the_mark_of_its_own_task() {
        let marks = marks();
        let peer = PeerId::random();
        assert!(marks.search(peer).is_none());
        let mut mark = marks.add(peer);

        // The task that sets the session up polls the stream first.
        poll(&mut mark, &task().1, WAITS);
        poll(&mut mark, &task().1, READY);
        assert!(marks.search(PeerId::random()).is_none());
        let search = marks.search(peer).expect("a candidate");

        // Then the connection runs: its handler, its stream, its handler.
        let (own, own_waker) = task();
        assert_eq!(search.claim(&own_waker), Claim::Later);
        assert!(mark.is_some());
        poll(&mut mark, &own_waker, WAITS);
        assert!(mark.is_none(), "from now on the stream costs nothing");
        assert_eq!(search.claim(&own_waker), Claim::Judged);
        assert_eq!(own.woken(), 0, "nothing to do");

        // The mark is good for one connection.
        assert!(marks.search(peer).is_none());
        drop(search);
        assert!(is_empty(&marks));
    }

    /// What a wrapper has inside. It gives the same answer to every poll.
    struct Inner(bool);

    impl Inner {
        fn answer<T>(&self, value: T) -> Poll<io::Result<T>> {
            if self.0 == WAITS {
                Poll::Pending
            } else {
                Poll::Ready(Ok(value))
            }
        }
    }

    impl AsyncRead for Inner {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.answer(0)
        }
    }

    impl AsyncWrite for Inner {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.answer(0)
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.answer(())
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.answer(())
        }
    }

    impl StreamMuxer for Inner {
        type Substream = Self;
        type Error = io::Error;

        fn poll_inbound(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<Self>> {
            self.answer(Self(WAITS))
        }

        fn poll_outbound(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<Self>> {
            self.answer(Self(WAITS))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.answer(())
        }

        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<StreamMuxerEvent>> {
            self.answer(StreamMuxerEvent::AddressChange(Multiaddr::empty()))
        }
    }

    /// Polls a wrapper in one way, and tells whether it had to wait.
    type Once<S> = fn(Pin<&mut S>, &mut Context<'_>) -> bool;

    fn polls_of_a_stream<S: AsyncRead + AsyncWrite>() -> [(&'static str, Once<S>); 4] {
        [
            ("read", |s, cx| s.poll_read(cx, &mut [0]).is_pending()),
            ("write", |s, cx| s.poll_write(cx, &[]).is_pending()),
            ("flush", |s, cx| s.poll_flush(cx).is_pending()),
            ("close", |s, cx| s.poll_close(cx).is_pending()),
        ]
    }

    /// The multiplexer decides how it polls a new connection first. So every poll has
    /// to tell the mark which task it runs in, and whether the stream had to wait.
    #[test]
    fn every_poll_of_a_wrapper_tells_its_mark() {
        fn check<S: Unpin>(
            wrapper: &str,
            wrap: impl Fn(Inner, Option<StreamMark>) -> S,
            polls: &[(&str, Once<S>)],
        ) {
            for (name, once) in polls {
                for waits in [WAITS, READY] {
                    let marks = marks();
                    let peer = PeerId::random();
                    let wrapped = || wrap(Inner(waits), marks.add(peer));
                    let once = |stream: &mut S, task: &Waker| {
                        let waited = once(Pin::new(stream), &mut Context::from_waker(task));
                        assert_eq!(waited, waits, "{wrapper} {name}");
                    };

                    let mut stream = wrapped();
                    let search = marks.search(peer).expect("a candidate");
                    let (_, own) = task();
                    assert_eq!(search.claim(&own), Claim::Later);
                    once(&mut stream, &own);
                    assert_eq!(search.claim(&own), Claim::Judged, "{wrapper} {name}");

                    // A session that still waits is no candidate for a new connection.
                    let mut stream = wrapped();
                    once(&mut stream, &task().1);
                    assert_eq!(marks.search(peer).is_none(), waits, "{wrapper} {name}");
                }
            }
        }

        let guard = crate::Guard::new(picr_core::PinPolicy::default()).expect("valid policy");
        check(
            "GuardedStream",
            |inner, mark| GuardedStream::new(inner, guard.guard_id()).marked(mark),
            &polls_of_a_stream(),
        );
        check(
            "CheckedStream",
            |inner, mark| {
                let exchange = Exchange::Absent { unread: Vec::new() };
                CheckedStream::new(inner, exchange, None).marked(mark)
            },
            &polls_of_a_stream(),
        );
        check(
            "GuardedConnection",
            GuardedConnection::new,
            &[
                ("inbound", |c, cx| c.poll_inbound(cx).is_pending()),
                ("outbound", |c, cx| c.poll_outbound(cx).is_pending()),
                ("close", |c, cx| c.poll_close(cx).is_pending()),
                ("poll", |c, cx| c.poll(cx).is_pending()),
            ],
        );
    }

    /// A library can add the behaviour, and the program too. Then one connection has
    /// two handlers.
    #[test]
    fn a_connection_can_look_twice_for_its_mark() {
        let marks = marks();
        let peer = PeerId::random();
        let mut mark = marks.add(peer);
        let searches = [(); 2].map(|()| marks.search(peer).expect("a candidate"));
        let (_, own) = task();
        for search in &searches {
            assert_eq!(search.claim(&own), Claim::Later);
        }
        poll(&mut mark, &own, WAITS);
        for search in &searches {
            assert_eq!(search.claim(&own), Claim::Judged);
        }
        drop(searches);
        assert!(is_empty(&marks));
    }

    /// An optimised build can have the functions of a waker twice, at two addresses.
    /// The task is still the same.
    #[test]
    fn only_the_data_of_a_waker_names_the_task() {
        fn copy(data: *const ()) -> RawWaker {
            RawWaker::new(data, &OTHER)
        }
        fn nothing(_: *const ()) {}
        static OTHER: RawWakerVTable = RawWakerVTable::new(copy, nothing, nothing, nothing);

        let marks = marks();
        let peer = PeerId::random();
        let mut mark = marks.add(peer);
        let search = marks.search(peer).expect("a candidate");
        let (_, own) = task();
        assert_eq!(search.claim(&own), Claim::Later);
        // SAFETY: none of these functions looks at the data.
        let same_task = unsafe { Waker::from_raw(RawWaker::new(own.data(), &OTHER)) };
        assert!(!own.will_wake(&same_task));
        poll(&mut mark, &same_task, WAITS);
        assert_eq!(search.claim(&own), Claim::Judged);
    }

    /// Somebody can hold a session between its security handshake and the
    /// multiplexer for as long as the host waits. No connection may hide behind it.
    #[test]
    fn a_session_that_waits_for_the_other_side_is_no_candidate() {
        let marks = marks();
        let peer = PeerId::random();
        let mut stalled = marks.add(peer);
        assert!(marks.search(peer).is_some(), "it can be finished already");
        poll(&mut stalled, &task().1, WAITS);
        assert!(marks.search(peer).is_none());
        poll(&mut stalled, &task().1, READY);
        assert!(marks.search(peer).is_some());
        drop(stalled);
        assert!(marks.search(peer).is_none());
        assert!(is_empty(&marks));
    }

    #[test]
    fn a_connection_that_loses_its_last_candidate_was_never_judged() {
        #[derive(Debug)]
        enum End {
            Claimed,
            PolledElsewhere(bool),
            Dropped,
        }
        for end in [
            End::Claimed,
            End::PolledElsewhere(WAITS),
            End::PolledElsewhere(READY),
            End::Dropped,
        ] {
            let marks = marks();
            let peer = PeerId::random();
            let mut mark = marks.add(peer);
            let (unjudged, unjudged_waker) = task();
            let search = marks.search(peer).expect("a candidate");
            for _ in 0..2 {
                assert_eq!(search.claim(&unjudged_waker), Claim::Later);
            }

            // A session that starts now does not make it wait any longer.
            let later = marks.add(peer);
            let mut owner = None;
            match end {
                End::Claimed => {
                    let search = owner.insert(marks.search(peer).expect("a candidate"));
                    let (_, waker) = task();
                    assert_eq!(search.claim(&waker), Claim::Later);
                    assert_eq!(unjudged.woken(), 0);
                    poll(&mut mark, &waker, READY);
                    assert_eq!(search.claim(&waker), Claim::Judged);
                }
                End::PolledElsewhere(waits) => poll(&mut mark, &task().1, waits),
                End::Dropped => mark = None,
            }
            assert_eq!(unjudged.woken(), 1, "{end:?}");
            assert_eq!(search.claim(&unjudged_waker), Claim::Unjudged, "{end:?}");
            drop((search, mark, later, owner));
            assert!(is_empty(&marks), "{end:?}");
        }
    }

    /// The handler can run for the first time when all is decided.
    #[test]
    fn a_connection_can_be_decided_before_it_runs() {
        let marks = marks();
        let peer = PeerId::random();
        let mark = marks.add(peer);
        let search = marks.search(peer).expect("a candidate");
        drop(mark);
        assert_eq!(search.claim(&task().1), Claim::Unjudged);
    }

    #[test]
    fn a_connection_that_ends_no_longer_waits() {
        let marks = marks();
        let peer = PeerId::random();
        let mark = marks.add(peer);
        let (ended, waiting) = (task(), task());
        let searches = [&ended, &waiting].map(|task| {
            let search = marks.search(peer).expect("a candidate");
            assert_eq!(search.claim(&task.1), Claim::Later);
            search
        });
        let [ended_search, waiting_search] = searches;
        drop(ended_search);
        drop(mark);
        assert_eq!((ended.0.woken(), waiting.0.woken()), (0, 1));
        drop(waiting_search);
        assert!(is_empty(&marks));
    }

    #[test]
    fn without_a_behaviour_there_are_no_marks() {
        let marks = Arc::new(Marks::default());
        assert!(marks.add(PeerId::random()).is_none());
        assert!(is_empty(&marks));
    }

    /// One session of the model below, and the connection that it becomes.
    struct Session {
        /// Whether the guard has judged it.
        judged: bool,
        /// The mark while there is one.
        mark: Option<StreamMark>,
        /// The last answer to the task that sets it up.
        waits: bool,
        task: (Arc<Task>, Waker),
        /// The behaviour has let it in.
        established: bool,
        search: Option<Search>,
        /// What its handler has found out.
        found: Option<Claim>,
    }

    impl Session {
        /// Poll the connection as libp2p does: its handler first, then its stream.
        fn run(&mut self, waits: bool) {
            if !self.established {
                return;
            }
            if let Some(search) = &self.search {
                match search.claim(&self.task.1) {
                    Claim::Later => {}
                    found => {
                        assert_eq!(found == Claim::Judged, self.judged, "mixed up");
                        self.found = Some(found);
                        self.search = None;
                    }
                }
            }
            poll(&mut self.mark, &self.task.1, waits);
        }
    }

    /// Any order of events of many sessions with one peer. A judged connection is
    /// never taken for another, and an unjudged one is always found.
    #[test]
    fn no_order_of_events_mixes_two_connections_up() {
        let mut random = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |limit: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            usize::try_from(random % u64::try_from(limit).unwrap()).unwrap()
        };
        let (mut refused_at_once, mut found_later, mut let_in) = (0, 0, 0);
        for _ in 0..4000 {
            let marks = marks();
            let peer = PeerId::random();
            let mut sessions: Vec<Session> = Vec::new();
            for _ in 0..40 {
                if sessions.is_empty() || (sessions.len() < 8 && below(4) == 0) {
                    let judged = below(3) > 0;
                    sessions.push(Session {
                        judged,
                        mark: judged.then(|| marks.add(peer).expect("a mark")),
                        waits: false,
                        task: task(),
                        established: false,
                        search: None,
                        found: None,
                    });
                    continue;
                }
                let at = below(sessions.len());
                let session = &mut sessions[at];
                match below(8) {
                    // The task that sets a session up polls its stream.
                    0..=2 if !session.established => {
                        session.waits = below(2) == 0;
                        poll(&mut session.mark, &session.task.1, session.waits);
                    }
                    // The swarm asks the behaviour about a finished session. The
                    // connection gets a task of its own.
                    3 | 4 if !session.established && !session.waits => {
                        session.search = marks.search(peer);
                        if session.search.is_none() {
                            assert!(!session.judged, "refused a judged connection");
                            refused_at_once += 1;
                            sessions.swap_remove(at);
                        } else {
                            session.established = true;
                            session.task = task();
                        }
                    }
                    // Anything ends at any time.
                    5 if below(3) == 0 => drop(sessions.swap_remove(at)),
                    _ => session.run(below(2) == 0),
                }
            }
            // The sessions that never became a connection end. All others run
            // once, and then whenever they are woken.
            sessions.retain(|session| session.established);
            for session in &mut sessions {
                session.task.0.woken();
                session.run(WAITS);
            }
            while let Some(session) = sessions
                .iter_mut()
                .find(|session| session.task.0.woken() > 0)
            {
                session.run(WAITS);
            }
            for session in &sessions {
                if session.judged {
                    // It asks again when it has something to do.
                    assert!(session.mark.is_none());
                    let_in += 1;
                } else {
                    assert_eq!(session.found, Some(Claim::Unjudged));
                    found_later += 1;
                }
            }
            drop(sessions);
            assert!(is_empty(&marks));
        }
        // The model has seen every case often.
        for seen in [refused_at_once, found_later, let_in] {
            assert!(seen > 500, "{refused_at_once} {found_later} {let_in}");
        }
    }
}
