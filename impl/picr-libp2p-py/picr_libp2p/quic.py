"""Observation of the connections that do not use the upgrader.

QUIC, WebTransport and WebRTC do not pass through
TransportUpgrader.upgrade_security in py-libp2p: these transports
authenticate the peer and carry streams themselves. Like every other
connection, theirs converge in Swarm.add_conn, after py-libp2p has
verified the peer identity. This module wraps that single point, before
SwarmConn starts the stream accept loop that dispatches application
streams. It judges each connection that the wrapped upgrader has not
already reported to the guard, so no connection stays unjudged:

- QUIC and WebTransport run TLS 1.3 in aioquic. The capture below reads
  the negotiated group.
- Everything else, WebRTC for example, cannot report a group here. The
  session is unobservable (spec section 7.2 rule 8): the global floor,
  static pins and on_unknown_suite apply, and the learned record stays as
  it is.

aioquic 1.9.3 computes the negotiated TLS group but does not retain it
in public post-handshake state. The capture below is prototype surgery:
it records the group whose key exchange computation succeeds, on the
TLS context performing that handshake, and separately records whether
that context's handshake ran under the capture. It never reads the
offered group list. Other changes to their behavior are unsupported
prototype risk.

If the capture is not installed (the private methods are absent), the
runtime cannot report a group, so the session is unobservable. If the
capture is installed but a connection records no group, the default is
the same: the session is unobservable (accepted under a pin, logged as a
warning). A host that opts in with install(..., require_group_capture=True)
gets fail-closed handling instead: such a session is a reported but unknown
suite (level 0), which the default policy refuses under a live pin, and a
session whose handshake ran without the capture is refused outright.
"""

from __future__ import annotations

import copy
import functools
import logging
import math
import operator
import threading
import weakref
from typing import Any, Optional, Tuple

from picr import Outcome, Verdict
from picr._validation import require_bool, require_u64

from ._cleanup import close_best_effort
from .guard import DowngradeGuard
from .refusal import protocol_name

logger: logging.Logger = logging.getLogger(__name__)

QUIC_V1_PROTOCOL_ID = "/quic-v1"
QUIC_DRAFT29_PROTOCOL_ID = "/quic"
WEBTRANSPORT_PROTOCOL_ID = "/webtransport"
QUIC_PROTOCOL_NAMES = frozenset(
    {"quic-v1", "quic", QUIC_V1_PROTOCOL_ID, QUIC_DRAFT29_PROTOCOL_ID}
)

_GROUP_ATTRIBUTE = "picr_negotiated_group"
_CAPTURE_PARTICIPATED_ATTRIBUTE = "picr_capture_participated"
_REPORTED_ATTRIBUTE = "picr_reported_to"
_capture_lock = threading.Lock()
_capture_local = threading.local()
_capture_installed = False


class _IdentityKey:
    """Weak dictionary key that compares object identity, not __eq__."""

    __slots__ = ("_hash", "_ref")

    def __init__(self, obj: Any, on_expire: Any = None) -> None:
        self._hash = id(obj)
        if on_expire is None:
            self._ref = weakref.ref(obj)
        else:
            self._ref = weakref.ref(obj, on_expire)

    def __hash__(self) -> int:
        return self._hash

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, _IdentityKey):
            return NotImplemented
        mine = self._ref()
        return mine is not None and mine is other._ref()


class _IdentityWeakKeyDict:
    """Very small identity-keyed weak dictionary for observation memos."""

    def __init__(self) -> None:
        self._data: dict[_IdentityKey, Any] = {}

    def get(self, obj: Any) -> Any:
        try:
            key = _IdentityKey(obj)
        except TypeError:
            return None
        return self._data.get(key)

    def set(self, obj: Any, value: Any) -> bool:
        holder: dict[str, _IdentityKey] = {}
        data = self._data

        def expire(ref: Any, holder: dict = holder, data: dict = data) -> None:
            key = holder.get("key")
            if key is not None:
                data.pop(key, None)

        try:
            key = _IdentityKey(obj, expire)
        except TypeError:
            return False
        holder["key"] = key
        data[key] = value
        return True


_observed_outcomes = _IdentityWeakKeyDict()
_observed_lock = threading.Lock()


def mark_reported(connection: Any, guard: DowngradeGuard) -> None:
    """Remember on the connection that guard has judged its session.

    The add_conn hook judges a connection without this mark, so a type that
    does not take new attributes is judged twice, never missed.
    """
    try:
        setattr(connection, _REPORTED_ATTRIBUTE, guard)
    except AttributeError:
        pass


def is_reported(connection: Any, guard: DowngradeGuard) -> bool:
    """Whether mark_reported() was called for this connection and guard."""
    return getattr(connection, _REPORTED_ATTRIBUTE, None) is guard


def _group_value(value: Any) -> Optional[int]:
    """Coerce an IANA TLS group codepoint, or return None."""
    if isinstance(value, bool):
        return None
    try:
        if isinstance(value, float):
            if not math.isfinite(value) or not value.is_integer():
                return None
            group_value = int(value)
        else:
            group_value = operator.index(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if 0 <= group_value <= 0xFFFF:
        return group_value
    return None


def _remember_group(context: Any, value: Any) -> None:
    group_value = _group_value(value)
    if group_value is not None:
        setattr(context, _GROUP_ATTRIBUTE, group_value)


def _mark_capture_participated(context: Any) -> None:
    state_name = getattr(getattr(context, "state", None), "name", "")
    if isinstance(state_name, str) and state_name.endswith("POST_HANDSHAKE"):
        return
    setattr(context, _CAPTURE_PARTICIPATED_ATTRIBUTE, True)


def _install_aioquic_group_capture() -> bool:
    """Install the process-wide aioquic group capture once.

    Returns False when this aioquic version lacks the private methods
    the capture relies on. In that case QUIC sessions still run, but no
    group is reported, so the guard treats them as unobservable.
    """
    global _capture_installed
    if _capture_installed:
        return True
    with _capture_lock:
        if _capture_installed:
            return True
        try:
            from aioquic import tls
        except Exception as exc:
            logger.warning(
                "aioquic is not importable; QUIC sessions unobservable: %s",
                exc,
            )
            return False

        try:
            original_handle_message = tls.Context.handle_message
            original_complete = tls.KeyExchange.complete
            raw_respond = tls.KeyExchange.__dict__["respond"]
            if not isinstance(raw_respond, classmethod):
                raise AttributeError(
                    "aioquic KeyExchange.respond is not a classmethod"
                )
            original_respond = raw_respond.__func__
        except (AttributeError, KeyError) as exc:
            logger.warning(
                "aioquic TLS internals changed; QUIC sessions unobservable: %s",
                exc,
            )
            return False

        @functools.wraps(original_handle_message)
        def handle_message_with_capture(
            self: Any, input_data: bytes, output_buf: Any
        ) -> Any:
            # KeyExchange.complete and KeyExchange.respond run
            # synchronously inside handle_message. A thread-local marks
            # which TLS context is performing that handshake.
            had_prior = hasattr(_capture_local, "context")
            prior = getattr(_capture_local, "context", None)
            _mark_capture_participated(self)
            _capture_local.context = self
            try:
                return original_handle_message(self, input_data, output_buf)
            finally:
                if had_prior:
                    _capture_local.context = prior
                else:
                    try:
                        del _capture_local.context
                    except AttributeError:
                        pass

        @functools.wraps(original_complete)
        def complete_with_capture(self: Any, peer_key_share: bytes) -> bytes:
            # Client side: complete runs only for the group the server
            # selected in ServerHello. Record it only after the key
            # exchange computation itself succeeds.
            shared_secret = original_complete(self, peer_key_share)
            context = getattr(_capture_local, "context", None)
            key_share = getattr(self, "key_share", None)
            if context is not None and key_share:
                _remember_group(context, key_share[0])
            return shared_secret

        def respond_with_capture(
            cls: type, group: int, peer_key_share: bytes
        ) -> tuple[bytes, tuple[int, bytes]]:
            # Server side: respond runs for the selected group. The
            # hybrid implementation recursively runs its classical
            # component, so only the outermost call is the negotiated
            # group; the recursive X25519 call is a component, not the
            # TLS group codepoint.
            depth = getattr(_capture_local, "respond_depth", 0)
            _capture_local.respond_depth = depth + 1
            try:
                result = original_respond(cls, group, peer_key_share)
            finally:
                _capture_local.respond_depth = depth
            if depth == 0:
                context = getattr(_capture_local, "context", None)
                if context is not None:
                    _remember_group(context, group)
            return result

        # setattr, because these are methods of another package.
        setattr(tls.Context, "handle_message", handle_message_with_capture)
        setattr(tls.KeyExchange, "complete", complete_with_capture)
        setattr(tls.KeyExchange, "respond", classmethod(respond_with_capture))
        _capture_installed = True
        logger.debug("installed aioquic negotiated group capture")
        return True


def negotiated_group(connection: Any) -> Optional[int]:
    """The negotiated QUIC TLS group, or None when unreadable."""
    native = getattr(connection, "_quic", None)
    tls_context = getattr(native, "tls", None)
    return _group_value(getattr(tls_context, _GROUP_ATTRIBUTE, None))


def _capture_participated(connection: Any) -> bool:
    """Whether this connection's TLS context ran inside the capture."""
    native = getattr(connection, "_quic", None)
    tls_context = getattr(native, "tls", None)
    return (
        getattr(tls_context, _CAPTURE_PARTICIPATED_ATTRIBUTE, False) is True
    )


def protocol_id_for(connection: Any) -> str:
    """Map the negotiated QUIC wire version to the guard protocol id."""
    native = getattr(connection, "_quic", None)
    wire_version = getattr(native, "_version", None)
    if wire_version == 0x00000001:
        return QUIC_V1_PROTOCOL_ID
    return QUIC_DRAFT29_PROTOCOL_ID


def verified_remote_peer_id(connection: Any) -> Any:
    """The canonical authenticated peer ID accessor, without fallback."""
    getter = getattr(connection, "remote_peer_id", None)
    if not callable(getter):
        return None
    try:
        return getter()
    except Exception:
        return None


# Peer, protocol id, whether the peer is authenticated, and TLS group. The
# protocol id is None for a connection that cannot report a group.
_Facts = Tuple[str, Optional[str], bool, Optional[int]]


def _connection_facts(connection: Any) -> _Facts:
    if is_webtransport_connection(connection):
        # py-libp2p sets this when the Noise handshake inside the session is
        # complete, and passes only such a session to the swarm. Without it
        # the connection is judged like one of an unknown transport.
        peer = getattr(connection, "_remote_peer_id", None)
        if peer is not None:
            return (
                str(peer),
                WEBTRANSPORT_PROTOCOL_ID,
                True,
                negotiated_group(connection),
            )
    if not is_quic_connection(connection):
        # The swarm files the connection under this peer, so the static pin of
        # this peer has to hold. An unobservable session writes no learned
        # state, whoever the peer is.
        peer = getattr(connection, "peer_id", None)
        if peer is None:
            peer = verified_remote_peer_id(connection)
        return (
            str(peer) if peer is not None else "unknown",
            None,
            peer is not None,
            None,
        )
    authenticated_peer = verified_remote_peer_id(connection)
    peer = authenticated_peer
    if peer is None:
        peer = getattr(connection, "peer_id", None)
    peer_str = str(peer) if peer is not None else "unknown"
    verified = getattr(connection, "is_peer_verified", False) is True
    authenticated = verified and authenticated_peer is not None
    return (
        peer_str,
        protocol_id_for(connection),
        authenticated,
        negotiated_group(connection),
    )


def observe_connection(
    connection: Any,
    guard: DowngradeGuard,
    *,
    group_capture: bool = False,
) -> Outcome[str]:
    """Feed one connection that did not use the upgrader into the pin store.

    On QUIC, identity_authenticated is true only when py-libp2p's QUIC
    connection reports that certificate peer verification succeeded and a
    remote peer ID exists. None of these transports carries a PICR offer
    in py-libp2p, so no session here has a binding proof. group_capture is the
    fail-closed switch: when True, a connection with no recorded group is a
    reported unknown suite (level 0). The default False judges it
    unobservable. enforce_connection passes True only with
    require_group_capture and capture participation in this handshake.
    """
    require_bool("group_capture", group_capture)
    return _report(
        _connection_facts(connection),
        guard,
        None,
        group_capture,
        _transport_name(connection),
    )


def _report(
    facts: _Facts,
    guard: DowngradeGuard,
    now: Optional[int],
    group_capture: bool,
    transport: str,
) -> Outcome[str]:
    peer_str, protocol_id, authenticated, group = facts
    if protocol_id is None:
        return guard.after_unobservable_handshake(
            peer_str, authenticated=authenticated, now=now, transport=transport
        )
    return guard.after_handshake(
        peer_str,
        protocol_id,
        authenticated=authenticated,
        binding=None,
        now=now,
        tls_group=group,
        group_capture=group_capture,
    )


def _copy_outcome(outcome: Outcome[str]) -> Outcome[str]:
    return Outcome(
        verdict=outcome.verdict,
        events=copy.deepcopy(outcome.events),
    )


def _outcome_time(outcome: Outcome[str]) -> Optional[int]:
    if not outcome.events:
        return None
    return outcome.events[0].time


class _CachedObservation:
    """Immutable connection facts plus a private outcome snapshot."""

    __slots__ = (
        "peer_id",
        "protocol_id",
        "authenticated",
        "tls_group",
        "capture_at_handshake",
        "time",
        "strict",
        "outcome",
    )

    def __init__(
        self,
        *,
        peer_id: str,
        protocol_id: Optional[str],
        authenticated: bool,
        tls_group: Optional[int],
        capture_at_handshake: bool,
        strict: bool,
        outcome: Outcome[str],
    ) -> None:
        self.peer_id = peer_id
        self.protocol_id = protocol_id
        self.authenticated = authenticated
        self.tls_group = tls_group
        self.capture_at_handshake = capture_at_handshake
        self.replace_outcome(outcome, strict=strict)

    def replace_outcome(
        self, outcome: Outcome[str], *, strict: bool
    ) -> None:
        self.outcome = _copy_outcome(outcome)
        self.time = _outcome_time(outcome)
        self.strict = strict


async def enforce_connection(
    connection: Any,
    guard: DowngradeGuard,
    refused_error: type,
    *,
    require_group_capture: bool = False,
) -> Outcome[str]:
    """Judge a connection that did not use the upgrader, and close it when
    the verdict is Refuse.

    With require_group_capture, a connection whose handshake ran without
    the aioquic group capture installed is also closed, whatever the pin
    verdict, and a connection that ran with the capture but recorded no
    group is a reported unknown suite (level 0), refused under a live pin
    by the default policy. Without it (the default) both are accepted as
    unobservable (spec rule 8); the second case is logged as a warning.
    """
    require_bool("require_group_capture", require_group_capture)
    facts = _connection_facts(connection)
    peer_str, protocol_id, authenticated, group = facts
    capture_at_handshake = _capture_participated(connection)
    log_observation = False

    sampled = None
    try:
        # The synchronous cache-and-observe section is serialized. A
        # connection object is keyed by identity, not by any __eq__ it
        # defines, and each cached result is a private snapshot. A fresh
        # observation needs a clock sample, but the host clock is a
        # callback and must not run while this lock is held. On a cache
        # miss, release the lock, sample, and re-check the cache before
        # observing so concurrent duplicate enforcement still observes once.
        while True:
            with _observed_lock:
                guard_memos = _observed_outcomes.get(connection)
                cached = (
                    guard_memos.get(guard) if guard_memos is not None else None
                )

                if cached is not None:
                    peer_str = cached.peer_id
                    protocol_id = cached.protocol_id
                    if require_group_capture and not cached.strict:
                        if (
                            cached.capture_at_handshake
                            and cached.tls_group is not None
                        ):
                            # A recorded group is judged the same way in both
                            # modes; only the strictness watermark changes.
                            cached.strict = True
                        elif (
                            cached.protocol_id is None
                            or not cached.capture_at_handshake
                        ):
                            corrected = guard._unobservable_refusal(
                                cached.peer_id,
                                cached.authenticated,
                                now=cached.time,
                                superseded=cached.outcome,
                                protocol_id=cached.protocol_id
                                or _transport_name(connection),
                            )
                            cached.replace_outcome(corrected, strict=True)
                            log_observation = True
                        else:
                            corrected = guard._observe_handshake_common(
                                cached.peer_id,
                                cached.protocol_id,
                                cached.authenticated,
                                None,
                                now=cached.time,
                                tls_group=cached.tls_group,
                                group_capture=True,
                                superseded=cached.outcome,
                            )
                            cached.replace_outcome(corrected, strict=True)
                            log_observation = True
                    outcome = _copy_outcome(cached.outcome)
                    break

                if sampled is not None:
                    # Without a protocol ID the connection has no shape that
                    # this adapter knows, so its group proves nothing.
                    if require_group_capture and (
                        protocol_id is None or not capture_at_handshake
                    ):
                        fresh = guard._unobservable_refusal(
                            peer_str,
                            authenticated,
                            now=sampled,
                            protocol_id=protocol_id
                            or _transport_name(connection),
                        )
                    else:
                        if (
                            capture_at_handshake
                            and not require_group_capture
                            and protocol_id is not None
                            and group is None
                        ):
                            logger.warning(
                                "QUIC session with %s recorded no TLS group "
                                "although the capture is installed; judged "
                                "unobservable (set require_group_capture=True "
                                "to fail closed)",
                                peer_str,
                            )
                        fresh = _report(
                            facts,
                            guard,
                            sampled,
                            capture_at_handshake and require_group_capture,
                            _transport_name(connection),
                        )
                    log_observation = True
                    memo = _CachedObservation(
                        peer_id=peer_str,
                        protocol_id=protocol_id,
                        authenticated=authenticated,
                        tls_group=group,
                        capture_at_handshake=capture_at_handshake,
                        strict=require_group_capture,
                        outcome=fresh,
                    )
                    if guard_memos is None:
                        guard_memos = _IdentityWeakKeyDict()
                        if not _observed_outcomes.set(connection, guard_memos):
                            guard_memos = None
                    if guard_memos is not None:
                        guard_memos.set(guard, memo)
                    outcome = _copy_outcome(fresh)
                    break

            sampled = guard._clock()
            require_u64("time", sampled)
    except BaseException:
        await close_best_effort(connection)
        raise

    if log_observation:
        for event in outcome.events:
            logger.info("picr audit %s", event)
    if outcome.verdict is Verdict.Refuse:
        await close_best_effort(connection)
        protocol = protocol_name(protocol_id or _transport_name(connection))
        raise refused_error(peer_str, protocol, outcome)
    return outcome


def is_quic_transport(transport: Any) -> bool:
    """Duck-type check for py-libp2p's QUICTransport shape."""
    protocols = getattr(transport, "protocols", None)
    if not callable(protocols):
        return False
    try:
        names = {str(name) for name in protocols()}
    except Exception:
        return False
    return bool(names.intersection(QUIC_PROTOCOL_NAMES))


def is_quic_connection(connection: Any) -> bool:
    """Whether a muxed connection is py-libp2p's QUIC connection shape."""
    if getattr(connection, "_quic", None) is None:
        return False
    return is_quic_transport(getattr(connection, "_transport", None))


def is_webtransport_connection(connection: Any) -> bool:
    """Whether a muxed connection is py-libp2p's WebTransport connection."""
    if getattr(connection, "_quic", None) is None:
        return False
    return "webtransport" in _connection_type_name(connection).lower()


def _registered_quic_transports(network: Any) -> int:
    manager = getattr(network, "transport_manager", None)
    get_transports = getattr(manager, "get_transports", None)
    if not callable(get_transports):
        return 0
    return sum(
        1 for transport in get_transports() if is_quic_transport(transport)
    )


def _aioquic_importable() -> bool:
    try:
        from aioquic import tls  # noqa: F401
    except Exception:
        return False
    return True


def _install_capture_or_warn() -> bool:
    if _install_aioquic_group_capture():
        return True
    logger.warning("QUIC sessions will be unobservable: no TLS group capture")
    return False


_HOOK_STATE_ATTRIBUTE = "_picr_quic_hook_state"
_unrecognised_lock = threading.Lock()
_unrecognised_warned: set = set()


class _HookState:
    """Settings enforced by the single add_conn hook on one network."""

    def __init__(
        self, guard: DowngradeGuard, require_group_capture: bool
    ) -> None:
        self.guard = guard
        self.require_group_capture = require_group_capture


def _existing_hook_state(network: Any) -> Optional[_HookState]:
    add_conn = getattr(network, "add_conn", None)
    if not getattr(add_conn, "_picr_quic_wrapped", False):
        return None
    return getattr(add_conn, _HOOK_STATE_ATTRIBUTE, None)


def check_repeat_install(network: Any, guard: DowngradeGuard) -> None:
    """Refuse a repeat install() that names a different guard.

    The add_conn hook enforces exactly one guard per network, and the
    upgrader wrapper from the first install() already feeds that guard. A
    second guard would be silently ignored for QUIC, so it is an error.
    Repeating the same guard is accepted; see install_add_conn_hook.
    """
    state = _existing_hook_state(network)
    if state is not None and state.guard is not guard:
        raise ValueError(
            "network already has a PICR QUIC hook bound to a different "
            "DowngradeGuard; a repeat install() must pass the same guard"
        )


def _connection_type_name(connection: Any) -> str:
    cls = type(connection)
    return f"{cls.__module__}.{cls.__qualname__}"


def _transport_name(connection: Any) -> str:
    """The protocol field of a refusal line without a security protocol.

    The name comes from the address of the connection, else from its type.
    """
    names: set[str] = set()
    try:
        for address in connection.get_transport_addresses():
            names.update(protocol.name for protocol in address.protocols())
    except Exception:
        # A field of a log line must not fail a connection.
        pass
    for name in ("webrtc-direct", "webrtc", "webtransport", "quic-v1", "quic"):
        if name in names:
            return name
    type_name = _connection_type_name(connection).lower()
    for part, name in (
        ("webtransport", "webtransport"),
        ("webrtc", "webrtc"),
        ("quic", "quic-v1"),
    ):
        if part in type_name:
            return name
    return "native"


def _looks_like_unrecognised_quic(connection: Any) -> bool:
    """A connection whose type name says QUIC but has no QUIC shape.

    is_quic_connection cannot see the attributes that the group is read
    from, so the session is unobservable. Warned about once per type.
    """
    type_name = _connection_type_name(connection)
    if "quic" not in type_name.lower():
        return False
    with _unrecognised_lock:
        first_sighting = type_name not in _unrecognised_warned
        _unrecognised_warned.add(type_name)
    if first_sighting:
        logger.warning(
            "connection type %s looks like QUIC but lacks the expected "
            "transport attributes; its sessions are unobservable",
            type_name,
        )
    return True


def install_add_conn_hook(
    network: Any,
    guard: DowngradeGuard,
    refused_error: type,
    *,
    require_group_capture: bool = False,
) -> int:
    """Wrap Swarm.add_conn, which every connection of the swarm passes.

    py-libp2p verifies the peer identity before either dial returns or the
    listener invokes the swarm inbound handler. Both paths then converge in
    add_conn, before SwarmConn starts accepting application streams. The
    hook judges a connection unless GuardedUpgrader has already reported it
    to the same guard (mark_reported).

    add_conn is wrapped whatever is registered at install time, so a
    transport registered later is still observed. The aioquic capture is
    process-wide and acts only on aioquic handshakes, so it is installed now
    whenever aioquic is importable, regardless of registered transports.
    Only when aioquic is not importable at install time is it attempted on
    the first QUIC or WebTransport connection seen. That connection's
    handshake has already run without the capture, so it is judged as
    unobservable. Later handshakes report a group.

    A repeat call on the same network with the same guard keeps the
    strictest setting: require_group_capture becomes the OR of every call.
    A repeat call with a different guard raises ValueError (see
    check_repeat_install). require_group_capture applies to QUIC and
    WebTransport, and to connections whose type name contains "quic" but
    that lack the QUIC shape. The latter are warned about once per type.

    Returns the number of registered transports that look like QUIC.
    """
    require_bool("require_group_capture", require_group_capture)
    check_repeat_install(network, guard)
    quic_transports = _registered_quic_transports(network)
    if quic_transports or _aioquic_importable():
        _install_capture_or_warn()

    original_add_conn = getattr(network, "add_conn", None)
    if not callable(original_add_conn):
        return quic_transports
    existing = _existing_hook_state(network)
    if existing is not None:
        existing.require_group_capture = (
            existing.require_group_capture or require_group_capture
        )
        return quic_transports

    state = _HookState(guard, require_group_capture)

    @functools.wraps(original_add_conn)
    async def guarded_add_conn(
        muxed_conn: Any, direction: str = "unknown"
    ) -> Any:
        if is_quic_connection(muxed_conn) or is_webtransport_connection(
            muxed_conn
        ):
            try:
                await enforce_connection(
                    muxed_conn,
                    state.guard,
                    refused_error,
                    require_group_capture=state.require_group_capture,
                )
            finally:
                # Late registration: capture for later handshakes. This runs
                # after enforce_connection, which already judged this one.
                if not _capture_installed:
                    _install_capture_or_warn()
        elif not is_reported(muxed_conn, state.guard):
            await enforce_connection(
                muxed_conn,
                state.guard,
                refused_error,
                require_group_capture=(
                    _looks_like_unrecognised_quic(muxed_conn)
                    and state.require_group_capture
                ),
            )
        return await original_add_conn(muxed_conn, direction)

    guarded_add_conn._picr_quic_wrapped = True  # type: ignore[attr-defined]
    setattr(guarded_add_conn, _HOOK_STATE_ATTRIBUTE, state)
    network.add_conn = guarded_add_conn
    return quic_transports
