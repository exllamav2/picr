#!/bin/sh
# Check that a release version is spelled consistently across the tree.
#
# Usage: tools/check_release_version.sh <version>
#
# The version may carry a leading "v" (v0.3.0-alpha). Every package
# manifest must name that version, ecosystem spellings are derived from
# it (PEP 440 pre-release "a0", Go module "v" prefix), the Go guard must
# require the matching picr-go module version, the changelog must have a
# section for it, the install lines must name it, and no README may name
# another PICR version.
#
# The script only reads files. It prints every mismatch and then exits
# nonzero. release.yml runs it on the pushed tag, so a release cannot ship
# manifests that name a different version.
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

# want_version_json <file>: every version of a PICR package in a
# package.json or package-lock.json.
want_version_json() {
    if python3 - "$1" "$VERSION" <<'PY'
import json
import sys

path, want = sys.argv[1:]
with open(path, encoding="utf-8") as file:
    data = json.load(file)
found = {"the file": data.get("version")}
for place, entry in data.get("packages", {}).items():
    # npm leaves the name out when it is the last part of the path.
    name = entry.get("name", place.rsplit("/", 1)[-1])
    if name.startswith("picr-") and not entry.get("link"):
        found[place or "the root package"] = entry.get("version")
bad = [f"{name} says {got}" for name, got in found.items() if got != want]
if bad:
    sys.exit(f"{path}: " + ", ".join(bad))
PY
    then
        report_ok "$1 version = $VERSION"
    else
        report_bad "$1 is not on $VERSION"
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

for package in impl/picr-js impl/picr-libp2p-js; do
    want_version_json "$package/package.json"
    want_version_json "$package/package-lock.json"
done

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

# The lines that install a release straight from GitHub.
RELEASES=https://github.com/exllamav2/picr/releases/download
for page in README.md docs/add-picr-to-a-node.md; do
    want "$page" "go get github.com/exllamav2/picr/impl/picr-libp2p-go@v$VERSION" "$page installs the Go guard v$VERSION"
    want "$page" "tag = \"v$VERSION\"" "$page installs the Rust guard v$VERSION"
    for package in picr-js picr-libp2p-js; do
        want "$page" "$RELEASES/v$VERSION/$package-$VERSION.tgz" "$page installs $package $VERSION"
    done
    for package in picr-py picr-libp2p-py; do
        want "$page" "picr@v$VERSION#subdirectory=impl/$package\"" "$page installs $package v$VERSION"
    done
done

# Every PICR version so far looks like 0.2.0-alpha, or 0.2.0a0 in Python.
stale=$(find . \( -name node_modules -o -name target -o -name dist -o -name .git \) -prune \
    -o \( -name README.md -o -name add-picr-to-a-node.md \) -exec grep -HnE '(^|[^0-9.])0\.[0-9]+\.[0-9]+(-(alpha|beta|rc)|(a|b|rc)[0-9])' {} + |
    grep -vF -e "$VERSION" -e "$PY_VERSION" || true)
if [ -z "$stale" ]; then
    report_ok "no README and no install page names another version"
else
    report_bad "a README or the install page names another version:"
    echo "$stale" | cut -c1-160
fi

if [ "$fail" -ne 0 ]; then
    echo "check_release_version: the tree is not on one version" >&2
    exit 1
fi
echo "check_release_version: the tree consistently says $VERSION (Python $PY_VERSION, Go v$VERSION)"
