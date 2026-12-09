# Prior art: pinning, TOFU and HSTS-style floor elevation

Date: 2026-12-09. Survey of deployed pinning mechanisms, their measured failure modes, and what
they imply for the migration state machine (008). Status: working document, informs spec v0.1.

Note: written against the first version of 008. The revised 008 adopts recommendations 1, 3, 4
and 6 from §7 (no clock-driven elevation, static vs learned floors, operator reset, starvation
documented) and removes DEGRADE_SILENT. Recommendations 2 (TACK-style lifetime) and 5
(report-only soak) are tracked as open questions OQ-SM6 and OQ-SM7 in 008. References below to
"the current design" describe the first version.

---

A reviewer of PICR will immediately call the migration state machine trust on first use for
cipher suites, "HSTS for suites". They are mostly right, and the failure modes are already
measured in production. This note collects the prior art, maps it onto the state machine, and
states plainly which parts of PICR re-apply a known pattern and which parts are new.

## 1. HSTS (RFC 6797): the template

The `Strict-Transport-Security` response header carries `max-age` (seconds the user agent
enforces the policy), optional `includeSubDomains` (policy covers the name subtree), and a
non-normative `preload` flag. While fresh, the UA refuses plaintext HTTP to that host; `max-age=0`
deletes the policy and every HTTPS response refreshes the timer [R1]. The bootstrap problem is
explicit: the policy can only be learned over a connection that may already be intercepted. HSTS
accepts this and compensates with the preload list, hostnames shipped inside browser binaries
(Chrome-run, consumed by all major browsers; submission requires a year-long max-age and
includeSubDomains) [R2]. Policies are indexed strictly by issuing domain: only the issuer can
update or delete its own entry [R1].

Mapping to PICR: max-age is decay of a learned floor (`max_age` in revised 008); includeSubDomains is floor scope over an
identity namespace (fleets, OQ-SM3); preload is a statically configured initial floor (OQ-SM4);
max-age=0 is the operator reset; "only the issuer updates its policy" is "only the peer's own
evidence moves its floor".

Lessons: bounded pin lifetime is what makes pinning survivable, since a non-expiring pin turns
any mistake into permanent lockout. First contact stays unprotected and the RFC says so;
DISCOVER is the same admission, and the fix is pre-positioning, which PICR has twice over
(static floors, BP-P bulletins). An attacker who isolates a client until the policy lapses
defeats the learned policy; HSTS accepts this residual risk (item 6 below).

## 2. HPKP (RFC 7469): the cautionary tale

`Public-Key-Pins` carried `pin-sha256` digests of SubjectPublicKeyInfo, `max-age`,
`includeSubDomains`, `report-uri`, and required at least one backup pin not in the served chain;
a Report-Only variant gave an observe-before-enforcing mode [R3]. Chrome announced intent to
remove in October 2017 [R4], deprecated in Chrome 67, removed in Chrome 72 [R5]; Firefox 72
ignored the headers and Firefox 78 removed the code, while static built-in pins survived
[R6][R7]. Stated reasons: very low adoption, pin-sets nearly impossible to build correctly
across varying trust stores and CA operations, error fatigue, denial of service risk, hostile
pinning risk [R4].

The named failure modes:

- HPKP suicide: the operator pins to a key set, then loses the keys; the site is unreachable for
  the full max-age. Smashing Magazine's post-mortem documents days of outage from a header error
  [R8][R9].

- RansomPKP: an attacker with brief control of a site serves pins to attacker-held keys with a
  long max-age; after the operator regains control, clients keep refusing the site, and the
  attacker can sell the surviving pinned key back (Zadegan and Lester, DEF CON 2016, documented
  by Helme [R10]).

- The unkillable pin: the spec's escape (`max-age=0`) cannot be delivered, because the pin
  blocks the connection needed to deliver the deletion. Once a bad pin is stored there is no
  in-protocol recovery path.

- Backup pin as false comfort: the requirement existed to prevent lockout and did not, because
  the pinned object (which CAs appear in the chain) was never fully under the pinner's control
  [R4].

Mapping each failure onto PICR:

- F1, lockout. `floor` is a per-peer pin on a suite lattice, and the HYBRID to PQ_ONLY
  transition in the first version of 008 fired when the migration window ended even if the peer
  never demonstrated PQ capability: a pin applied without evidence from the pinned party. That is a weaker
  footing than HPKP had, since HPKP pins were at least asserted by the site being pinned. For a
  genuinely classical-only peer, window-end elevation means every future connection refused:
  self-inflicted lockout at ecosystem scale. If flag-day refusal is the intent (Signal took that
  path, §6), the spec must name it as a refusal policy driven by global policy, kept separate
  from evidence-driven per-peer elevation.

- F2, hostile pinning. Can an attacker induce elevation? Under T1 (authenticated evidence
  required), a network MITM cannot fabricate a TRANSCRIPT_PROOF, and impersonating the peer is
  out of scope. Two caveats. The CAPABILITY_CLAIM evidence class must only count when it arrived
  inside an authenticated channel; a pre-auth banner claim is the HPKP-header shape, forgeable
  on path. And the profitable direction is inverted relative to ransom pinning: raising a
  victim's floor hurts the attacker, so the real analogue is induced lockout via
  misclassification (a classical-only peer cached as HYBRID, then stranded by window end).
  Induced DEGRADED via a stripped handshake only produces a refusal the attacker could cause by
  dropping packets, unless re-verification is expensive (OQ-SM2). Keep re-verification cheap.

- F3, unkillable pin. PICR's equivalent escape is an operator override of a peer floor: local
  config, no connection to the pinned peer required, audited (item 4 below).

- F4, error fatigue. Every false DEGRADED alert trains operators toward silencing regression (the first
  version of 008 even offered a DEGRADE_SILENT policy, since removed), which forfeits the whole
  property; HPKP's spurious errors killed adoption the same way. Fleet
  heterogeneity (OQ-SM3) is the largest known source of false positives.

## 3. SSH: known_hosts, strict KEX

`known_hosts` is the canonical TOFU mechanism: accept the host key on first connection, warn or
refuse on change. The usability record is bleak: Gutmann reports a base rate of out-of-band
fingerprint verification of effectively zero [R11]; a monitored host-key change found under 10%
of users even asked whether the change was legitimate, none verified the key, and users deleted
`known_hosts` lines to bypass strict checking [R12]; Ylonen concludes TOFU host authentication
has effectively broken down in large dynamic environments [R13]. Lessons: a mechanism whose
recovery path is "a human verifies a fingerprint under time pressure" has no recovery path, so
DEGRADED handling must be pre-decided policy, config rather than prompt; and indiscriminate
refusal provokes bypass, since users deleted state to get work done and PICR operators will do
the same to peer records.

Strict KEX is the recent precedent for gating strictness on proven mutual capability. After
Terrapin (CVE-2023-48795, prefix truncation deleting post-auth negotiation), OpenSSH 9.6 added
strict KEX: terminate on unexpected messages during key exchange, reset the MAC sequence counter
at each KEX boundary [R14][R15]. It activates only when both sides support it: enforce the
strict rule once both peers prove they speak it, tolerate the weaker rule until then.

## 4. TACK: hysteresis done right, and expired

TACK (draft-perrin-tls-tack, Marlinspike and Perrin, 2013, expired before standardisation)
pinned (hostname, TACK signing key) pairs [R16]. A pin's active period was
`MIN(30 days, current - initial)`, where `initial` is the first observation of that pair:
a pin seen once for an hour protected for an hour, one observed for a month protected for a
month. Transient attacker control cannot mint a long-lived pin, operators can experiment
safely, and the cap bounds worst-case recovery. Two pins per hostname allowed rotation overlap;
`min_generation` gave monotonic pin revocation.

This formula is a more principled hysteresis than PICR's bare count `hysteresis_n` (OQ-SM1):
elevation strength proportional to the span of authenticated observation, capped, decaying
unless refreshed. A single stripped handshake cannot then manufacture a durable wrong
classification.

## 5. Expect-CT and Certificate Transparency

Expect-CT (RFC 9163) let sites opt in to CT enforcement or reporting before CT was universal;
Chrome deprecated it in Chrome 107 once it required CT on all public certificates (May 2018
onward) [R17][R18]. Its lifecycle is a template: per-site opt-in as migration scaffolding,
retired when the property became universal. PICR's learned floors are the same kind of
scaffolding; the spec should plan for DISCOVER becoming vestigial once the global floor reaches
PQ_ONLY.

CT itself (RFC 6962, revised by RFC 9162) is what browsers chose over pinning [R19][R20]. The
reasoning transfers: when prevention is fragile and silent failure is what you fear, an
append-only public log turns invisible failures into auditable events. That is the argument 008 §8
makes for the mandatory audit trail, with one difference: CT's value came from the log leaving
the local machine. PICR's audit trail is local-only; the A2 measurement goal will need
aggregation.

## 6. Deployment-era precedent specific to PQ migration

Signal PQXDH. Signal shipped X25519+Kyber-1024 hybrid in September 2023, staged: support both,
run new chats on PQXDH when both clients are updated, then disable X3DH for new chats once
adoption sufficed [R21][R22]. No per-peer floor machinery: migration security came from
controlling both ends and shipping a flag-day cutover. When one vendor can update the whole
fleet, hard cutover beats pinning; the state machine exists for ecosystems without that
property.

TLS 1.3 sentinel. RFC 8446 §4.1.3: a TLS 1.3-capable server that negotiates TLS 1.2 or below
writes a "DOWNGRD" sentinel into `ServerHello.random`, authenticated by the older protocol's own
Finished MAC; a 1.3-offering client that sees it aborts [R23]. This is D4's "signal the fallback
version authenticates" in production, and the strongest precedent for the `picr_version` open
question (§7.4): the older PICR version should carry a marker indicating newer-version support.

DANE and SSHFP. DANE (RFC 6698, guidance in RFC 7671) publishes the expected credential in
DNSSEC-signed TLSA records, an authenticated out-of-band channel replacing TOFU [R24][R25];
SSHFP (RFC 4255) does the same for SSH host keys [R26]. DANE saw real adoption in SMTP, almost
none in browsers. A pre-positioned channel is exactly what DISCOVER lacks: where DNSSEC or an
equivalent directory exists, it can serve as a floor-preload source under BP-P. But distribution
achieves nothing if verifiers do not check, which was DANE's browser failure.

Chrome's Kyber rollout. Chrome enabled X25519Kyber768 by default on desktop in Chrome 124 [R27].
Fallback during rollout was silent: servers ignore unknown key shares and negotiate classical,
so Chrome accepted exactly the stripping PICR is designed to detect, because availability
outranked per-connection downgrade security for harvest-now-decrypt-later defence. Middlebox
breakage produced a temporary, explicitly time-bounded enterprise policy
(`PostQuantumKeyAgreementEnabled`) as escape hatch. When ML-KEM replaced draft-Kyber, Chrome
swapped codepoints and dropped the old one to avoid ossification [R28]: a migration-window end
that worked because it was global, announced, and centrally deployable, the opposite shape from
a per-peer window-end pin.

## 7. What PICR must take from this

1. Elevation only on evidence from the peer itself. The window-end HYBRID to PQ_ONLY transition in the
   first version of 008 violated this and was the HPKP-shaped footgun. Window end should raise
   `global_floor` for future DISCOVER peers and new sessions uniformly (a named flag-day refusal
   policy); a per-peer floor should move to PQ_ONLY only on PQ evidence from that peer or an
   explicit operator preload, per RFC 6797's issuer-only update rule.

2. Bound every learned floor. Decay must be mandatory with a policy-set duration, and a TACK-
   style activation curve (floor lifetime proportional to the span of authenticated observation,
   hard-capped) is preferable to a flat decay timer plus a bare count `hysteresis_n`. Every
   learned pin needs a worst-case recovery time.

3. Distinguish preloaded from learned floors in the data model. PeerRecord needs an explicit
   origin marker (preloaded, learned, global default). Preloaded floors do not decay and
   represent intent; learned floors always decay and represent observation. Audit records must
   say which kind moved. This is the HSTS preload vs learned-policy split.

4. A real escape hatch. Operator override of a peer floor must be local (no connection to the
   pinned peer required), emit an audit record, and preferably be time-bounded like Chrome's
   enterprise policy. HPKP proves an in-band pin-clear directive is not an escape hatch. Keep
   post-DEGRADED re-verification cheap, since its cost is attacker-triggerable (§2, F2).

5. Soak in report-only before enforcing. Report-Only and Expect-CT existed because nobody can
   safely hard-fail on unobserved data. New deployments should default to DEGRADE_LOG for a
   defined observation period before REFUSE. Every spurious DEGRADED pushes operators toward
   turning the alerts off.

6. Document the starvation attack as accepted risk. An attacker who persistently isolates a peer
   prevents evidence arriving, lets floors decay, and wins by waiting. HSTS accepts exactly this
   residual risk; PICR should say so plainly. Mitigations: preload floors for important peers,
   mandatory audit entries on decay (decay under isolation is the serial-gap analogue of T6).
   The alternative, non-expiring pins, is the HPKP failure.

7. Treat the audit trail as the CT component. Prevention is per-peer and partial; detection is
   the durable property. Audit records should be append-only and exportable, and the spec should
   admit an aggregate or transparency mode as a future extension for A2.

8. Frame the novelty honestly. Per-peer learned floors are HSTS re-applied to suite negotiation;
   TOFU pinning is well understood with known failure modes. The claims that survive review are
   narrower: the formal composition of per-handshake downgrade security with cross-session floor
   state over migration time (which BBF+16, DS15 and BFG19 do not model), evidence-graded
   elevation, regression as a named never-silent state, and directional floors. Claim those, and
   cite this note's prior art where the pattern is inherited.

## 8. References

- [R1] RFC 6797, HTTP Strict Transport Security (HSTS), 2012. https://www.rfc-editor.org/rfc/rfc6797.html
- [R2] HSTS Preload List submission requirements. https://hstspreload.org/
- [R3] RFC 7469, Public Key Pinning Extension for HTTP, 2015. https://www.rfc-editor.org/rfc/rfc7469.html
- [R4] C. Palmer, "Intent to Deprecate and Remove: Public Key Pinning", blink-dev, Oct 2017. https://groups.google.com/a/chromium.org/g/blink-dev/c/he9tr7p3rZ8
- [R5] Chromium Blog, "Chrome 72 Beta" (HPKP removal), Dec 2018. https://blog.chromium.org/2018/12/chrome-72-beta-public-class-fields-user.html
- [R6] Firefox 72 release notes (HPKP headers ignored). https://developer.mozilla.org/en-US/docs/Mozilla/Firefox/Releases/72
- [R7] Mozilla bug 1412438, removal of HPKP. https://bugzilla.mozilla.org/show_bug.cgi?id=1412438
- [R8] M. Biilmann Christensen, "Be Afraid Of HTTP Public Key Pinning (HPKP)", Smashing Magazine, Oct 2016. https://www.smashingmagazine.com/2016/10/be-afraid-of-public-key-pinning/
- [R9] S. Helme, "I'm giving up on HPKP", Aug 2017. https://scotthelme.co.uk/im-giving-up-on-hpkp/
- [R10] S. Helme, "Using security features to do bad things" (RansomPKP; after Zadegan and Lester, DEF CON 2016). https://scotthelme.co.uk/using-security-features-to-do-bad-things/
- [R11] P. Gutmann, "Do Users Verify SSH Keys?", ;login:, USENIX. https://www.usenix.org/system/files/login/articles/105484-Gutmann.pdf
- [R12] J. Wu, A. Prakash et al., "Security in Practice: Security-Usability Chasm" (SSH host key change study). https://web.eecs.umich.edu/~aprakash/papers/iciss-prakash.pdf
- [R13] T. Ylonen, "Challenges in Managing SSH Keys, and a Call for Solutions". https://ylonen.org/papers/ssh-key-challenges.pdf
- [R14] OpenSSH 9.6 release notes (strict KEX, Terrapin mitigation), Dec 2023. https://www.openssh.com/txt/release-9.6
- [R15] Bäumer, Brinkmann, Schwenk, Terrapin attack, CVE-2023-48795. https://terrapin-attack.com/
- [R16] M. Marlinspike, T. Perrin, "Trust Assertions for Certificate Keys" (TACK), draft-perrin-tls-tack-02, Jan 2013. https://datatracker.ietf.org/doc/html/draft-perrin-tls-tack-02
- [R17] RFC 9163, Expect-CT Extension for HTTP. https://www.rfc-editor.org/rfc/rfc9163.html
- [R18] Chrome 107 beta, Expect-CT deprecation, Sep 2022. https://developer.chrome.com/blog/chrome-107-beta
- [R19] RFC 6962, Certificate Transparency. https://www.rfc-editor.org/rfc/rfc6962.html
- [R20] RFC 9162, Certificate Transparency Version 2.0. https://www.rfc-editor.org/rfc/rfc9162.html
- [R21] E. Kret, R. Schmidt, "The PQXDH Key Agreement Protocol", Signal spec, rev. 3. https://signal.org/docs/specifications/pqxdh/
- [R22] Signal, "Quantum Resistance and the Signal Protocol", Sep 2023. https://signal.org/blog/pqxdh/
- [R23] RFC 8446, TLS 1.3, section 4.1.3 (downgrade sentinel). https://www.rfc-editor.org/rfc/rfc8446.html
- [R24] RFC 6698, DANE TLSA. https://www.rfc-editor.org/rfc/rfc6698.html
- [R25] RFC 7671, DANE operational guidance. https://www.rfc-editor.org/rfc/rfc7671.html
- [R26] RFC 4255, Using DNS to Securely Publish SSH Key Fingerprints (SSHFP). https://www.rfc-editor.org/rfc/rfc4255.html
- [R27] Chromium Blog, "Protecting Chrome Traffic with Hybrid Kyber KEM", Aug 2023. https://blog.chromium.org/2023/08/protecting-chrome-traffic-with-hybrid.html
- [R28] Google Online Security Blog, "A new path for Kyber on the web", Sep 2024. https://security.googleblog.com/2024/09/a-new-path-for-kyber-on-web.html
