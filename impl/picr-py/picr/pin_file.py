"""Manage a PICRPINS pin file from the command line.

    python -m picr.pin_file create FILE
    python -m picr.pin_file show   FILE [PEER]
    python -m picr.pin_file check  FILE
    python -m picr.pin_file reset  FILE (PEER | --all)

The format is shared by all four guards (docs/design/pin-files.md), so
this works with the pin file of the Go, Rust, JavaScript and Python
guards. Stop the node before ``reset``: a running guard keeps its pins
in memory and stops saving when it sees the changed file
(``PinSnapshotChangedError``).
"""

from __future__ import annotations

import argparse
import errno
import os
import sys
import time
from datetime import datetime, timezone
from typing import NoReturn

from .peer_id import canonical_peer_id
from .persist import (
    MAX_PIN_SNAPSHOT_BYTES,
    PinSnapshotChangedError,
    PinSnapshotError,
    PinSnapshotStamp,
    create_pin_file,
    load_pins,
    save_pins,
)
from .pin import Pin, PinPolicy

_STOPPED = (
    "the node using this file must be stopped first: a running guard "
    "keeps its pins in memory and stops saving when it sees the changed "
    "file, so the reset also needs a restart of the node"
)

# load_pins takes a capacity bound. A file physically cannot hold more
# records than one record per minimal record length, so a bound this big
# accepts every file that can exist; the node's own policy bound belongs
# to its config, not to this tool.
_CAPACITY = MAX_PIN_SNAPSHOT_BYTES


def _fail(message: str, code: int = 1) -> NoReturn:
    print(f"picr pin_file: {message}", file=sys.stderr)
    raise SystemExit(code)


def _usage_fail(message: str) -> NoReturn:
    print(f"picr pin_file: {message}", file=sys.stderr)
    print("usage: picr pin_file reset FILE (PEER | --all)", file=sys.stderr)
    raise SystemExit(2)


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
    try:
        return load_pins(path, _CAPACITY)
    except FileNotFoundError:
        _fail(
            f"{path}: no pin file. Create it once with "
            "'python -m picr.pin_file create FILE', or restore "
            "a backup if the node had one"
        )
    except (PinSnapshotError, OSError) as error:
        _fail(str(error))


def _future_count(pins: dict[str, Pin]) -> int:
    now = int(time.time())
    return sum(pin.last_refreshed > now for pin in pins.values())


def _is_peer_key(key: str) -> bool:
    try:
        return canonical_peer_id(key) == key
    except (TypeError, ValueError):
        return False


def _non_peer_keys(pins: dict[str, Pin]) -> list[str]:
    return [key for key in pins if not _is_peer_key(key)]


def _shown_key(peer: str) -> str:
    # A file can carry a key the guards would refuse; quote it instead of
    # letting escapes and newlines reach the terminal raw.
    return peer if _is_peer_key(peer) else repr(peer)


def _when(last_refreshed: int) -> str:
    try:
        date = datetime.fromtimestamp(last_refreshed, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return str(last_refreshed)
    return f"{last_refreshed} ({date:%Y-%m-%dT%H:%M:%SZ})"


def _line(peer: str, pin: Pin) -> str:
    suite = "-" if pin.last_suite is None else f"0x{pin.last_suite:04x}"
    return (
        f"{_shown_key(peer)}  level={pin.level} binding={int(pin.binding)} "
        f"last_refreshed={_when(pin.last_refreshed)} last_suite={suite}"
    )


def _cmd_create(args: argparse.Namespace) -> int:
    path = _path(args.file)
    try:
        create_pin_file(path)
    except FileExistsError:
        _fail(f"{path}: exists; create never replaces anything")
    except (PinSnapshotError, OSError) as error:
        _fail(str(error))
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print(
            "picr pin_file: running as root; the file is owned by root "
            "with mode 0600. If the node runs as another user, its guard "
            "cannot open the file. Then delete it and run create as the "
            "user of the node.",
            file=sys.stderr,
        )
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
    pins, _ = _load(path)
    bad = _non_peer_keys(pins)
    if bad:
        _fail(
            f"{path}: {len(bad)} record keys are not peer IDs in base58; "
            f"a guard refuses this file. First: {bad[0]!r}"
        )
    default_capacity = PinPolicy().capacity
    if len(pins) > default_capacity:
        print(
            f"{path}: {len(pins)} pins: the guard needs a capacity of "
            f"at least {len(pins)}",
            file=sys.stderr,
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
    if args.peer is None and not args.all:
        _usage_fail("reset needs a PEER, or --all to remove every pin")
    if args.peer is not None and args.all:
        _usage_fail("reset takes a PEER or --all, not both")
    given = _path(args.file)
    print(f"picr pin_file: {_STOPPED}", file=sys.stderr)
    # The system looks for the file first: realpath accepts a path that goes
    # through a file, such as "pins/../other".
    pins, stamp = _load(given)
    # A save replaces the file and not a link to it (pin-files.md), so
    # every operation below works on the real path.
    path = os.path.realpath(given)
    metadata = os.stat(path)
    if args.all:
        removed = dict(pins)
        pins.clear()
    else:
        peer = _peer(args.peer)
        if peer not in pins:
            _fail(f"{path}: no pin for {peer}")
        removed = {peer: pins.pop(peer)}
    try:
        save_pins(path, pins, stamp)
    except PinSnapshotChangedError:
        _fail(
            f"{path}: the file changed while it was being reset; "
            "nothing was written. Is the node really stopped?"
        )
    except (PinSnapshotError, OSError) as error:
        _fail(str(error))
    # save_pins replaces the file, so a run as root would leave it owned
    # by root with mode 0600. Keep the owner and the mode of the file.
    if hasattr(os, "chown") and os.geteuid() == 0:
        try:
            os.chown(path, metadata.st_uid, metadata.st_gid)
        except OSError as error:
            _fail(
                f"{path}: the reset is done, but the file now belongs to "
                f"root and the node cannot read it: {error}"
            )
    try:
        os.chmod(path, metadata.st_mode & 0o7777)
    except OSError:
        pass
    for peer, pin in removed.items():
        print(f"removed {_line(peer, pin)}")
    print(f"{path}: reset removed {len(removed)} records")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the tool with these arguments, or with those of the process.
    Returns the exit code."""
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
        "reset", help="remove one pin, or all pins with --all"
    )
    reset.add_argument("file")
    reset.add_argument("peer", nargs="?", help="peer ID; any accepted text form")
    reset.add_argument("--all", action="store_true", help="remove every pin")
    reset.set_defaults(run=_cmd_reset)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    try:
        code: int = main()
        sys.stdout.flush()
        sys.exit(code)
    except OSError as error:
        # `show | head` closed the pipe; do not die with a traceback. Windows
        # can call this an invalid argument.
        if error.errno != errno.EPIPE and not (
            os.name == "nt" and error.errno == errno.EINVAL
        ):
            raise
        devnull: int = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        sys.exit(0)
