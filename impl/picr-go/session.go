package picr

// Session is what a host observed about one completed handshake. There are
// three kinds, and each has its own constructor:
//
//   - SessionBound: the offers of both peers were verified.
//   - SessionUnbound: the handshake ran without that proof.
//   - SessionUnobservable: this transport can never say which suite ran.
//
// A session does not name the peer. Pass it to PinStore.Observe when the
// transport authenticated the peer, and to PinStore.ObserveUnauthenticated when
// it did not.
//
// The zero value is an unbound session without a suite at time 0.
type Session struct {
	time         Time
	suite        SuiteID
	hasSuite     bool
	verified     bool
	unobservable bool
}

// SessionBound is a session whose offers were verified on this connection.
// binding names the suite.
//
// Without a proof, so with the zero VerifiedBinding, the result is an unbound
// session without a suite, which counts as level 0.
func SessionBound(now Time, binding VerifiedBinding) Session {
	return Session{time: now, suite: binding.suite, hasSuite: binding.verified, verified: binding.verified}
}

// SessionUnbound is a session without a verified binding. suite is the suite
// that ran, known to the registry or not. Use nil when the transport can report
// a suite but did not do so this time. That counts as level 0.
func SessionUnbound(now Time, suite *SuiteID) Session {
	if suite == nil {
		return Session{time: now}
	}
	return Session{time: now, suite: *suite, hasSuite: true}
}

// SessionUnobservable is a session of a transport that can never say which
// suite ran, for example a TLS stack that hides the group. It is a statement
// about the transport of this host and not about the peer. The session counts as
// level 0 for global floors and static pins. It neither reads nor writes the
// learned record of the peer (spec section 7.2 rule 8).
func SessionUnobservable(now Time) Session {
	return Session{time: now, unobservable: true}
}

// Time is when the handshake was completed.
func (s Session) Time() Time {
	return s.time
}

// Suite returns the suite that ran. The boolean is false when the transport did
// not report one.
func (s Session) Suite() (SuiteID, bool) {
	return s.suite, s.hasSuite
}

// BindingVerified reports whether the session has the proof of a verified
// binding.
func (s Session) BindingVerified() bool {
	return s.verified
}

// Unobservable reports whether the transport can never say which suite ran.
func (s Session) Unobservable() bool {
	return s.unobservable
}

// suitePointer returns a new pointer for each caller, so nobody shares one.
func (s Session) suitePointer() *SuiteID {
	if !s.hasSuite {
		return nil
	}
	suite := s.suite
	return &suite
}
