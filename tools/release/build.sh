#!/bin/sh
# Build a deterministic source-release tarball from HEAD.
#
# Usage: tools/release/build.sh <version>
#
# Writes dist/picr-<version>.tar.gz and dist/picr-<version>.tar.gz.sha256.
# The version may carry a leading "v" (v0.2.0-alpha -> picr-0.2.0-alpha).
#
# Local build only: this script never tags, pushes, uploads, or touches the
# network. Tagging and publishing are owner-only actions (gates G4/G5); see
# docs/release-checklist.md.
#
# Reproducibility: the archive is produced by `git archive` from HEAD, so only
# tracked files are included. Entries carry the HEAD commit time as mtime and
# numeric owner 0/0, and gzip runs with -n so no name or timestamp is stored
# in the gzip header. Two runs at the same HEAD are byte-identical.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <version>" >&2
    exit 2
fi

RAW_VERSION=$1
VERSION=${RAW_VERSION#v}
case "$VERSION" in
    ''|*/*|*' '*)
        echo "error: invalid version '$RAW_VERSION'" >&2
        exit 2
        ;;
esac

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
PREFIX="picr-$VERSION"
NAME="$PREFIX.tar.gz"
DIST="$ROOT/dist"

MTIME=$(git -C "$ROOT" log -1 --format=%ct HEAD)
case "$MTIME" in
    ''|*[!0-9]*)
        echo "error: could not read HEAD commit time" >&2
        exit 1
        ;;
esac

mkdir -p "$DIST"
TMP="$DIST/.$NAME.tmp.$$"
TAR="$TMP.tar"
trap 'rm -f "$TMP" "$TAR"' EXIT INT TERM

# git archive uses the HEAD commit time for every entry and owner 0/0.
# Write the tar to a file first so a git failure stops the script; a pipe
# would report only gzip's exit status without pipefail.
ia=$(git -C "$ROOT" rev-parse --git-path info/attributes)
case "$ia" in
    /*) ;;
    *) ia="$ROOT/$ia" ;;
esac
if [ -s "$ia" ]; then
    echo "build.sh: $ia is not empty; it changes git archive output" >&2
    exit 1
fi
git -c core.autocrlf=false -c core.eol=lf -c core.attributesFile=/dev/null -C "$ROOT" archive --format=tar --prefix="$PREFIX/" HEAD > "$TAR"
gzip -n < "$TAR" > "$TMP"
rm -f "$TAR"
mv -f "$TMP" "$DIST/$NAME"
trap - EXIT INT TERM

# Checksum file names the tarball by basename so it verifies from dist/.
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$DIST" && sha256sum "$NAME" > "$NAME.sha256")
else
    (cd "$DIST" && shasum -a 256 "$NAME" > "$NAME.sha256")
fi

echo "built dist/$NAME (mtime $MTIME, HEAD $(git -C "$ROOT" rev-parse --short HEAD))"
echo "wrote dist/$NAME.sha256"
