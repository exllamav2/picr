"""Manage a PICRPINS pin file from the command line.

    python -m picr.pin_file create FILE
    python -m picr.pin_file show   FILE [PEER]
    python -m picr.pin_file check  FILE
    python -m picr.pin_file reset  FILE [PEER]

The rules of the file are in docs/design/pin-files.md. Stop the node
before ``reset``: a running guard keeps its pins in memory and stops
saving when it sees the changed file (``PinSnapshotChangedError``).
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from typing import NoReturn

from .peer_id import canonical_peer_id
from .persist import (
    PinSnapshotChangedError,
    PinSnapshotError,
    PinSnapshotStamp,
    _encode_snapshot,
    _fsync_directory,
    load_pins,
    save_pins,
)
from .pin import Pin, PinPolicy

_STOPPED = (
    "the node using this file must be stopped first: a running guard "
    "keeps its pins in memory and stops saving when it sees the changed "
    "file, so the reset also needs a restart of the node"
)

# load_pins needs a capacity bound; a file fit for the reference policy
# is what the tool accepts.
_CAPACITY = PinPolicy().capacity


def _fail(message: str) -> NoReturn:
    print(f"picr pin_file: {message}", file=sys.stderr)
    raise SystemExit(1)


def _path(arg: str) -> str:
    target = os.fspath(arg)
    if not target:
        _fail("empty file path")
    return target


def _peer(text: str) -> str:
    try:
        return canonical_peer_id(text)
    except (TypeError, ValueError) as error:
        _fail(f"{error}")


def _load(path: str) -> tuple[dict[str, Pin], PinSnapshotStamp]:
    if not os.path.isfile(path):
        _fail(
            f"{path}: no pin file. Create it once with "
            f"'{sys.argv[0].rsplit('/', 1)[-1]} create FILE', or restore "
            "a backup if the node had one"
        )
    try:
        return load_pins(path, _CAPACITY)
    except PinSnapshotError as error:
        _fail(str(error))


def _future_count(pins: dict[str, Pin]) -> int:
    now = int(time.time())
    return sum(pin.last_refreshed > now for pin in pins.values())


def _non_peer_keys(pins: dict[str, Pin]) -> list[str]:
    bad = []
    for key in pins:
        try:
            if canonical_peer_id(key) != key:
                bad.append(key)
        except (TypeError, ValueError):
            bad.append(key)
    return bad


def _line(peer: str, pin: Pin) -> str:
    suite = "-" if pin.last_suite is None else f"0x{pin.last_suite:04x}"
    return (
        f"{peer}  level={pin.level} binding={int(pin.binding)} "
        f"last_refreshed={pin.last_refreshed} last_suite={suite}"
    )


def _cmd_create(args: argparse.Namespace) -> int:
    path = _path(args.file)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        _fail(f"{path}: exists; create never replaces anything")
    except OSError as error:
        _fail(f"{path}: {error.strerror or error}")
    try:
        os.write(fd, _encode_snapshot(path, []))
        os.fsync(fd)
        os.close(fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    _fsync_directory(os.path.dirname(os.path.realpath(path)) or ".")
    print(f"{path}: created empty pin file")
    return 0


def _cmd_show(args: argparse.Namespace) -> int:
    path = _path(args.file)
    pins, _ = _load(path)
    if args.peer is not None:
        peer = _peer(args.peer)
        pin = pins.get(peer)
        if pin is None:
            _fail(f"{path}: no pin for {peer}")
        print(_line(peer, pin))
        return 0
    for peer, pin in pins.items():
        print(_line(peer, pin))
    future = _future_count(pins)
    note = f" ({future} ahead of the clock)" if future else ""
    print(f"{path}: {len(pins)} pins{note}")
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    path = _path(args.file)
    try:
        pins, _ = load_pins(path, _CAPACITY)
    except (PinSnapshotError, OSError) as error:
        _fail(str(error))
    bad = _non_peer_keys(pins)
    if bad:
        _fail(
            f"{path}: {len(bad)} record keys are not peer IDs in base58; "
            f"a guard refuses this file. First: {bad[0]!r}"
        )
    future = _future_count(pins)
    if future:
        print(
            f"{path}: {future} records are dated ahead of the clock; "
            "they are kept and last longer than max_age",
            file=sys.stderr,
        )
    print(f"{path}: ok, {len(pins)} pins")
    return 0


def _cmd_reset(args: argparse.Namespace) -> int:
    path = _path(args.file)
    print(f"picr pin_file: {_STOPPED}", file=sys.stderr)
    pins, stamp = _load(path)
    metadata = os.stat(path)
    if args.peer is None:
        removed = len(pins)
        pins.clear()
    else:
        peer = _peer(args.peer)
        if peer not in pins:
            _fail(f"{path}: no pin for {peer}")
        del pins[peer]
        removed = 1
    try:
        save_pins(path, pins, stamp)
    except PinSnapshotChangedError:
        _fail(
            f"{path}: the file changed while it was being reset; "
            "nothing was written. Is the node really stopped?"
        )
    except PinSnapshotError as error:
        _fail(str(error))
    # save_pins replaces the file, so a run as root would leave it owned
    # by root with mode 0600. Keep the owner and the mode of the file.
    if hasattr(os, "chown") and os.geteuid() == 0:
        os.chown(path, metadata.st_uid, metadata.st_gid)
    try:
        os.chmod(path, metadata.st_mode & 0o7777)
    except OSError:
        pass
    what = "all pins" if args.peer is None else f"pin of {peer}"
    print(f"{path}: reset removed {what} ({removed} records)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m picr.pin_file",
        description="Manage a PICRPINS pin file (docs/design/pin-files.md).",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser(
        "create", help="create an empty pin file once; never replaces"
    )
    create.add_argument("file")
    create.set_defaults(run=_cmd_create)

    show = commands.add_parser("show", help="list the pins of the file")
    show.add_argument("file")
    show.add_argument("peer", nargs="?", help="peer ID; any accepted text form")
    show.set_defaults(run=_cmd_show)

    check = commands.add_parser(
        "check", help="validate the file as a guard's open would"
    )
    check.add_argument("file")
    check.set_defaults(run=_cmd_check)

    reset = commands.add_parser(
        "reset", help="remove one pin, or all pins without PEER"
    )
    reset.add_argument("file")
    reset.add_argument("peer", nargs="?", help="peer ID; any accepted text form")
    reset.set_defaults(run=_cmd_reset)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
