#!/bin/sh
# Check that a release version is spelled consistently across the tree.
#
# Usage: tools/check_release_version.sh <version>
#
# The version may carry a leading "v" (v0.3.0-alpha). Every package
# manifest must name that version, ecosystem spellings are derived from
# it (PEP 440 pre-release "a0", Go module "v" prefix), the Go guard must
# require the matching picr-go module version, and the changelog must
# have a section for it.
#
# Local check only: reads files, exits nonzero on the first list of
# mismatches. release.yml runs it on the pushed tag so a release can
# never ship manifests that name a different version.
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: $0 <version>" >&2
    exit 2
fi

VERSION=${1#v}
case "$VERSION" in
    ''|*/*|*' '*)
        echo "error: invalid version '$1'" >&2
        exit 2
        ;;
esac

# Python artifacts use the PEP 440 canonical spelling: -alpha -> a0.
PY_VERSION=$(printf '%s' "$VERSION" | sed -e 's/-alpha/a0/' -e 's/-beta/b0/' -e 's/-rc/rc0/')

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

fail=0
report_ok() { echo "ok:      $1"; }
report_bad() { echo "MISSING: $1"; fail=1; }

# want <file> <grep -F pattern> <description>
want() {
    if grep -qF "$2" "$1"; then
        report_ok "$3"
    else
        report_bad "$3 ($1 does not contain '$2')"
    fi
}

# want_version_toml <file>: a [package] version line for $VERSION.
want_version_toml() {
    if grep -qF "version = \"$VERSION\"" "$1"; then
        report_ok "$1 version = $VERSION"
    else
        report_bad "$1 does not declare version = \"$VERSION\""
    fi
}

want_version_json() {
    if grep -qF "\"version\": \"$VERSION\"" "$1"; then
        report_ok "$1 version = $VERSION"
    else
        report_bad "$1 does not declare \"version\": \"$VERSION\""
    fi
}

want_version_toml impl/picr-core/Cargo.toml
want_version_toml impl/picr-demo/Cargo.toml
want_version_toml impl/picr-libp2p-rs/Cargo.toml
want impl/picr-demo/Cargo.toml "picr-core = { path = \"../picr-core\", version = \"$VERSION\" }" "picr-demo depends on picr-core $VERSION"
want impl/picr-libp2p-rs/Cargo.toml "picr-core = { path = \"../picr-core\", version = \"$VERSION\" }" "picr-libp2p-rs depends on picr-core $VERSION"

for lock in impl/Cargo.lock impl/picr-libp2p-rs/Cargo.lock; do
    if awk -v v="$VERSION" '
        /^name = "picr-/ { name = $3 }
        /^version = / { if (name != "" && $3 != "\"" v "\"") { bad++; print FILENAME ": " name " is " $3 > "/dev/stderr" } name = "" }
        END { exit bad ? 1 : 0 }' "$lock"; then
        report_ok "$lock picr-* packages are $VERSION"
    else
        report_bad "$lock has a picr-* package that is not $VERSION"
    fi
done

want_version_json impl/picr-js/package.json
want_version_json impl/picr-libp2p-js/package.json
want impl/picr-js/package-lock.json "\"version\": \"$VERSION\"" "picr-js package-lock.json is on $VERSION"
want impl/picr-libp2p-js/package-lock.json "\"version\": \"$VERSION\"" "package-lock.json is on $VERSION"

for pp in impl/picr-py/pyproject.toml impl/picr-libp2p-py/pyproject.toml; do
    if grep -qF "version = \"$PY_VERSION\"" "$pp"; then
        report_ok "$pp version = $PY_VERSION"
    else
        report_bad "$pp does not declare version = \"$PY_VERSION\""
    fi
done
want impl/picr-libp2p-py/pyproject.toml "picr==$PY_VERSION" "picr-libp2p-py requires picr==$PY_VERSION"

want impl/picr-libp2p-go/go.mod "picr/impl/picr-go v$VERSION" "picr-libp2p-go requires picr-go v$VERSION"

if grep -qE "^## ${VERSION}([^0-9.]|$)" CHANGELOG.md; then
    report_ok "CHANGELOG.md has a $VERSION section"
else
    report_bad "CHANGELOG.md has no '## $VERSION' section"
fi

if [ "$fail" -ne 0 ]; then
    echo "check_release_version: the tree is not on one version" >&2
    exit 1
fi
echo "check_release_version: the tree consistently says $VERSION (Python $PY_VERSION, Go v$VERSION)"
