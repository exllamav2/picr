#!/bin/sh
# Check that the source-release tarball works for a consumer exactly as
# docs/add-picr-to-a-node.md describes: build the tarball, unpack it, depend
# on it from an empty project with the dependency lines of the page, run the
# example program of the page, and then run a pin-file create/open/close/open
# round trip as docs/design/pin-files.md shows.
#
# Usage: tools/release/consumers.sh <go|rust|js|py|all>
#
# Each language check is self-contained: it builds and unpacks its own copy
# of the tarball and works in its own temporary folder, so the four can run
# side by side. The normal package-manager settings apply; to run offline,
# set GOPROXY=off, CARGO_NET_OFFLINE=true etc. from outside. Temporary files
# are deleted on exit, including the tarball that the check built in dist/.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

case "${1:-}" in
    go|rust|js|py|all) ;;
    *)
        echo "usage: $0 <go|rust|js|py|all>" >&2
        exit 2
        ;;
esac

# Run all four languages in sequence.
if [ "$1" = "all" ]; then
    status=0
    for language in go rust js py; do
        "$0" "$language" || status=1
    done
    exit $status
fi

LANGUAGE=$1
VERSION="0.0.0-consumers-$LANGUAGE-$$"
TARBALL="$ROOT/dist/picr-$VERSION.tar.gz"
WORK=""
CREATED_DIST=
SERVER=

cleanup() {
    [ -z "$SERVER" ] || kill "$SERVER" 2>/dev/null || true
    rm -rf "$WORK" "$TARBALL" "$TARBALL.sha256"
    if [ -n "$CREATED_DIST" ]; then
        rmdir "$ROOT/dist" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM

WORK=$(mktemp -d "${TMPDIR:-/tmp}/picr-consumers-$LANGUAGE.XXXXXX")
[ -d "$ROOT/dist" ] || CREATED_DIST=1

# The artifact under test is the one that tools/release/build.sh produces.
"$ROOT/tools/release/build.sh" "$VERSION" >/dev/null
mkdir "$WORK/src"
tar -xzf "$TARBALL" -C "$WORK/src"
SRC="$WORK/src/picr-$VERSION"
[ -f "$SRC/docs/add-picr-to-a-node.md" ] || {
    echo "consumers.sh: tarball has no docs/add-picr-to-a-node.md" >&2
    exit 1
}

echo "== $LANGUAGE consumer against $(basename "$TARBALL")"


go_check() {
    dir=$WORK/go-consumer
    mkdir -p "$dir/pin"
    cp "$SRC/impl/picr-libp2p-go/examples/addpicr/main.go" "$dir/main.go"
    cat >"$dir/go.mod" <<EOF
module consumers/picr-check

go 1.26.0

require (
	github.com/exllamav2/picr/impl/picr-go v0.0.0
	github.com/exllamav2/picr/impl/picr-libp2p-go v0.0.0
	github.com/libp2p/go-libp2p v0.55.0
)

replace github.com/exllamav2/picr/impl/picr-go => $SRC/impl/picr-go
replace github.com/exllamav2/picr/impl/picr-libp2p-go => $SRC/impl/picr-libp2p-go
EOF
    # docs/design/pin-files.md: create once, open at every start, close.
    cat >"$dir/pin/main.go" <<'EOF'
package main

import (
	"fmt"
	"time"

	picr "github.com/exllamav2/picr/impl/picr-go"
	picrlibp2p "github.com/exllamav2/picr/impl/picr-libp2p-go"
	"github.com/libp2p/go-libp2p/core/peer"
)

func main() {
	path := "guard.pins"
	if err := picrlibp2p.CreatePinFile(path); err != nil {
		panic(err)
	}
	guard, err := picrlibp2p.OpenGuard(path, picr.DefaultPinPolicy())
	if err != nil {
		panic(err)
	}
	remote, err := peer.Decode("12D3KooWKq1mSdk4B2ePxV4QrUfYHUxVgnECaNBpVK4KwwMST2BV")
	if err != nil {
		panic(err)
	}
	if !guard.RestorePin(remote, picr.Pin{Level: 3, Binding: false, LastRefreshed: picr.Time(time.Now().Unix())}) {
		panic("restore refused the pin")
	}
	if err := guard.Close(); err != nil {
		panic(err)
	}
	again, err := picrlibp2p.OpenGuard(path, picr.DefaultPinPolicy())
	if err != nil {
		panic(err)
	}
	if status := again.PinFileStatus(); status.Pins != 1 {
		panic(fmt.Sprintf("the reopened guard forgot the pin: %d pins", status.Pins))
	}
	if err := again.Close(); err != nil {
		panic(err)
	}
	fmt.Println("pin file kept the learned pin over a restart")
}
EOF
    (
        cd "$dir"
        go mod tidy
        go run .
        go run ./pin
    )
    echo "go: example ran, pin file round trip ok"
}


rust_check() {
    dir=$WORK/rust-consumer
    mkdir -p "$dir/src"
    cp "$SRC/impl/picr-libp2p-rs/examples/add_picr.rs" "$dir/src/main.rs"
    mkdir -p "$dir/src/bin"
    # The page says: a git dependency on the tag. The tag does not exist
    # before the release, so the rehearsal uses the checkout itself.
    rev=$(git -C "$ROOT" rev-parse HEAD)
    cat >"$dir/Cargo.toml" <<EOF
[package]
name = "consumer"
version = "0.0.0"
edition = "2024"

[dependencies]
picr-libp2p = { git = "file://$ROOT", rev = "$rev" }
libp2p = { version = "=0.57.1", default-features = false, features = [
    "tcp", "noise", "tls", "quic", "yamux", "tokio", "macros",
] }
tokio = { version = "1.54.1", default-features = false, features = ["macros", "rt-multi-thread"] }
EOF
    # Resolve to the versions the crate was tested with, not today's index.
    cp "$ROOT/impl/picr-libp2p-rs/Cargo.lock" "$dir/Cargo.lock"
    cat >"$dir/src/bin/pin.rs" <<'EOF'
// docs/design/pin-files.md: create once, open at every start, close.
use std::time::{SystemTime, UNIX_EPOCH};

use libp2p::PeerId;
use picr_libp2p::picr_core::{Pin, PinPolicy};
use picr_libp2p::{Guard, create_pin_file};

fn main() -> Result<(), String> {
    let path = "guard.pins";
    create_pin_file(path).map_err(|error| error.to_string())?;
    let peer: PeerId = "12D3KooWKq1mSdk4B2ePxV4QrUfYHUxVgnECaNBpVK4KwwMST2BV"
        .parse()
        .map_err(|error| format!("{error}"))?;
    let guard = Guard::open(path, PinPolicy::default()).map_err(|error| error.to_string())?;
    if !guard.restore_pin(peer, Pin {
        level: 3,
        binding: false,
        last_refreshed: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs(),
        last_suite: None,
    }) {
        return Err("restore refused the pin".to_owned());
    }
    guard.close().map_err(|error| error.to_string())?;
    let again = Guard::open(path, PinPolicy::default()).map_err(|error| error.to_string())?;
    if again.pin_file_status().pins != 1 {
        return Err("the reopened guard forgot the pin".to_owned());
    }
    again.close().map_err(|error| error.to_string())?;
    println!("pin file kept the learned pin over a restart");
    Ok(())
}
EOF
    (
        cd "$dir"
        cargo run --bin consumer
        cargo run --bin pin
    )
    echo "rust: example ran, pin file round trip ok"
}


js_check() {
    # The page installs the two tarballs of a release from their web address,
    # and "Use a checkout" names the folders. A pushed tag builds the tarballs
    # with this script.
    "$SRC/tools/release/npm_pack.sh" "$WORK/npm"
    js_page_commands >"$WORK/install.sh"
    js_project tarballs
    # The page tells the user to run this first: npm only links a file:
    # package and does not install what it depends on.
    (cd "$SRC/impl/picr-libp2p-js" && npm ci --ignore-scripts --no-audit --no-fund --prefer-offline)
    js_project folders "$SRC/impl/picr-js" "$SRC/impl/picr-libp2p-js"
}

# js_page_commands prints the commands of the page that install the two tarballs,
# with the address of a web server that has the new ones. A file would not do: npm
# has other rules for a web address.
js_page_commands() {
    node -e '
        const [folder, portFile] = process.argv.slice(1);
        const server = require("node:http").createServer((request, response) => {
            const name = require("node:path").basename(request.url);
            const file = require("node:fs").createReadStream(`${folder}/${name}`);
            file.on("error", () => response.writeHead(404).end()).pipe(response);
        });
        server.listen(0, "127.0.0.1", () =>
            require("node:fs").writeFileSync(portFile, String(server.address().port)));
    ' "$WORK/npm" "$WORK/port" >/dev/null &
    SERVER=$!
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        [ -s "$WORK/port" ] && break
        sleep 1
    done
    awk '/^```sh$/ { inside = 1; block = ""; next }
        /^```$/ { if (block ~ /releases\/download/) { printf "%s", block; exit } inside = 0 }
        inside { block = block $0 "\n" }' "$SRC/docs/add-picr-to-a-node.md" |
        sed "s|https://[^ ]*/releases/download/[^/]*/|http://127.0.0.1:$(cat "$WORK/port")/|"
}

# js_project tarballs, or js_project folders <picr-js> <picr-libp2p-js>
js_project() {
    dir=$WORK/js-$1
    mkdir "$dir"
    cp "$SRC/impl/picr-libp2p-js/examples/add_picr.ts" "$dir/"
    if [ "$1" = tarballs ]; then
        # The commands of the page add the dependencies themselves, see below.
        echo '{ "name": "consumer", "version": "1.0.0", "private": true, "type": "module" }' >"$dir/package.json"
    else
        cat >"$dir/package.json" <<EOF
{
  "name": "consumer",
  "version": "1.0.0",
  "private": true,
  "type": "module",
  "dependencies": {
    "libp2p": "3.6.2",
    "@libp2p/tcp": "11.0.37",
    "@libp2p/yamux": "8.0.16",
    "picr-js": "file:$2",
    "picr-libp2p-js": "file:$3"
  }
}
EOF
    fi
    # docs/design/pin-files.md: create once, open at every start, close.
    cat >"$dir/pin.ts" <<'EOF'
import { strict as assert } from "node:assert";
import { defaultPinPolicy } from "picr-js";
import { createPinFile, openGuard } from "picr-libp2p-js/persist";

const path = "guard.pins";
const peer = "12D3KooWKq1mSdk4B2ePxV4QrUfYHUxVgnECaNBpVK4KwwMST2BV";
await createPinFile(path);
const guard = await openGuard(path, defaultPinPolicy());
assert.equal(
  guard.restorePin(peer, { level: 3, binding: false, lastRefreshed: BigInt(Math.floor(Date.now() / 1000)), lastSuite: null }),
  true,
);
await guard.close();
const again = await openGuard(path, defaultPinPolicy());
assert.equal(again.pinFileStatus().pins, 1);
await again.close();
console.log("pin file kept the learned pin over a restart");
EOF
    (
        cd "$dir"
        if [ "$1" = tarballs ]; then
            # npm 12 refuses a web address, unless the project allows it. With this
            # file an older npm that knows the setting does the same.
            {
                cat "$(npm config get userconfig)" 2>/dev/null || true
                printf '\nallow-remote=none\nignore-scripts=true\naudit=false\nfund=false\n'
            } >"$WORK/npmrc"
            NPM_CONFIG_USERCONFIG=$WORK/npmrc
            export NPM_CONFIG_USERCONFIG
            cat "$WORK/install.sh"
            sh -eu "$WORK/install.sh"
        else
            npm install --ignore-scripts --no-audit --no-fund --prefer-offline
        fi
        node add_picr.ts
        node pin.ts
    )
    echo "js: example ran, pin file round trip ok ($1)"
}


py_check() {
    dir=$WORK/py-consumer
    mkdir "$dir"
    VENV="$dir/venv"
    python3 -m venv "$VENV"
    # The page says: pip with git+https at the tag and #subdirectory=, with the
    # libp2p extra, which brings py-libp2p and aioquic. The tag does not exist
    # before the release, so the rehearsal uses the checkout itself.
    rev=$(git -C "$ROOT" rev-parse HEAD)
    # pip asks git for a partial clone. From a shallow clone that never ends.
    if [ "$(git -C "$ROOT" rev-parse --is-shallow-repository)" = true ]; then
        echo "py: pip cannot install from a shallow clone. Run git fetch --unshallow first." >&2
        exit 1
    fi
    "$VENV/bin/pip" install \
        "picr @ git+file://$ROOT@$rev#subdirectory=impl/picr-py" \
        "picr-libp2p[libp2p] @ git+file://$ROOT@$rev#subdirectory=impl/picr-libp2p-py"
    cp "$SRC/impl/picr-libp2p-py/examples/add_picr.py" "$dir/"
    # docs/design/pin-files.md: create once, open at every start, close.
    cat >"$dir/pin.py" <<'EOF'
import time

import picr
import picr_libp2p

path = "guard.pins"
peer = "12D3KooWKq1mSdk4B2ePxV4QrUfYHUxVgnECaNBpVK4KwwMST2BV"
picr_libp2p.create_pin_file(path)
guard = picr_libp2p.Guard.open(path)
assert guard.restore_pin(peer, picr.Pin(level=3, binding=False, last_refreshed=int(time.time())))
guard.close()
again = picr_libp2p.Guard.open(path)
assert again.pin_file_status().pins == 1
again.close()
print("pin file kept the learned pin over a restart")
EOF
    (
        cd "$dir"
        "$VENV/bin/python" add_picr.py
        "$VENV/bin/python" pin.py
    )
    echo "py: example ran, pin file round trip ok"
}


"${LANGUAGE}_check"
