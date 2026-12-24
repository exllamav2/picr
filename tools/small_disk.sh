#!/usr/bin/env bash
# Usage: tools/small_disk.sh <command> [<argument>...]
#
# Runs the command with PICR_SMALL_DIR set to an empty file system of 64 KiB.
# The tests that fill a disk need it and are skipped without it. Linux only.
set -euo pipefail

if [ $# -eq 0 ]; then
	echo "usage: $0 <command> [<argument>...]" >&2
	exit 2
fi

PICR_SMALL_DIR=$(mktemp -d)
export PICR_SMALL_DIR
mount_it='mount -t tmpfs -o size=64k,mode=0700 tmpfs "$PICR_SMALL_DIR"'

# Most systems let a normal user mount in a private namespace. The mount ends
# with the command.
if unshare -Urm sh -c "$mount_it" 2>/dev/null; then
	trap 'rmdir "$PICR_SMALL_DIR"' EXIT
	unshare -Urm sh -c "$mount_it && exec \"\$@\"" sh "$@"
elif [ "${CI:-}" = true ]; then
	# The runners of GitHub do not allow that, but they have sudo.
	trap 'sudo umount "$PICR_SMALL_DIR"; rmdir "$PICR_SMALL_DIR"' EXIT
	sudo mount -t tmpfs -o "size=64k,mode=0700,uid=$(id -u),gid=$(id -g)" tmpfs "$PICR_SMALL_DIR"
	"$@"
else
	rmdir "$PICR_SMALL_DIR"
	echo "$0: this system does not let a normal user mount a file system" >&2
	exit 1
fi
