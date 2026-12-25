#!/bin/sh
# Build npm tarballs with compiled JavaScript and type declarations.
#
# Usage: tools/release/npm_pack.sh [OUT_DIR]
#
# Writes picr-js-<version>.tgz and picr-libp2p-js-<version>.tgz to OUT_DIR
# (default: dist/npm), then installs both in an empty project, runs a
# refusal and a pin file through them and type-checks a strict consumer.
#
# The source packages export .ts files. Node does not strip types from
# files under node_modules, so those files cannot be published as they are.
# This script works on a temporary copy and leaves the packages unchanged.
#
# It never publishes. Both tarballs keep "private": true, which makes
# `npm publish` refuse them. Dependencies come from the npm registry or the
# local npm cache.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
OUT=${1:-"$ROOT/dist/npm"}
mkdir -p "$OUT"
OUT=$(CDPATH= cd -- "$OUT" && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/picr-npm.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM

NODE_TYPES=26.6.12

for package in picr-js picr-libp2p-js; do
    mkdir "$WORK/$package"
    for entry in src package.json tsconfig.json README.md LICENSE; do
        cp -R "$ROOT/impl/$package/$entry" "$WORK/$package/$entry"
    done
done
cp "$ROOT/impl/picr-libp2p-js/package-lock.json" "$WORK/picr-libp2p-js/"

echo "installing the locked build dependencies"
(
    cd "$WORK/picr-libp2p-js"
    npm ci --ignore-scripts --no-audit --no-fund >/dev/null
    npm install --no-save --ignore-scripts --no-audit --no-fund \
        "@types/node@$NODE_TYPES" >/dev/null
)
TSC="$WORK/picr-libp2p-js/node_modules/.bin/tsc"
TYPES="$WORK/picr-libp2p-js/node_modules/@types"

compile() {
    "$TSC" -p "$WORK/$1/tsconfig.json" --noEmit false \
        --rootDir "$WORK/$1/src" --outDir "$WORK/$1/dist" \
        --declaration --rewriteRelativeImportExtensions \
        --lib es2024 --types node --typeRoots "$TYPES"
}

# Point the manifest at the compiled files.
rewrite() {
    node - "$WORK/$1/package.json" <<'JS'
const fs = require("node:fs");
const file = process.argv[2];
const manifest = JSON.parse(fs.readFileSync(file, "utf8"));
for (const [entry, source] of Object.entries(manifest.exports)) {
  const base = source.replace(/^\.\/src\//, "./dist/").replace(/\.ts$/, "");
  manifest.exports[entry] = { types: `${base}.d.ts`, default: `${base}.js` };
}
manifest.files = ["dist"];
delete manifest.scripts;
delete manifest.devDependencies;
if (manifest.dependencies?.["picr-js"]) {
  // The program installs picr-js of the same release next to the guard, and both
  // have to use that copy. As a dependency of the guard, only npm would find it:
  // pnpm, Yarn and Bun would ask the npm registry, which does not have it.
  delete manifest.dependencies["picr-js"];
  manifest.peerDependencies = { "picr-js": manifest.version };
}
fs.writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`);
JS
}

pack() {
    (cd "$WORK/$1" && npm pack --ignore-scripts --silent --pack-destination "$OUT")
}

echo "building picr-js"
compile picr-js
rewrite picr-js
CORE="$OUT/$(pack picr-js)"

echo "building picr-libp2p-js"
# Compile the guard against the compiled core, as a consumer would see it.
rm -rf "$WORK/picr-libp2p-js/node_modules/picr-js"
mkdir "$WORK/picr-libp2p-js/node_modules/picr-js"
tar -xzf "$CORE" -C "$WORK/picr-libp2p-js/node_modules/picr-js" --strip-components=1
compile picr-libp2p-js
rewrite picr-libp2p-js
GUARD="$OUT/$(pack picr-libp2p-js)"

echo "checking the tarballs in an empty project"
mkdir "$WORK/consumer"
cd "$WORK/consumer"
cat >package.json <<'JSON'
{ "name": "consumer", "version": "1.0.0", "private": true, "type": "module" }
JSON
npm install --ignore-scripts --no-audit --no-fund "$CORE" "$GUARD" >/dev/null

if find node_modules/picr-js node_modules/picr-libp2p-js -name '*.ts' ! -name '*.d.ts' | grep .; then
    echo "error: a tarball contains TypeScript source" >&2
    exit 1
fi

cat >app.ts <<'TS'
import { strict as assert } from "node:assert";
import { GROUP, PinStore, Session, Verdict, defaultPinPolicy, standardRegistry } from "picr-js";
import { loadPinStore, savePinStore } from "picr-js/persist";
import { Guard } from "picr-libp2p-js";
import { createPinFile, openGuard } from "picr-libp2p-js/persist";

const registry = standardRegistry();
const store = new PinStore(defaultPinPolicy());
assert.equal(store.observe("peer", Session.unbound(100n, GROUP.X25519_MLKEM768), registry).verdict, Verdict.Accept);
savePinStore("pins.bin", store);
const loaded = loadPinStore("pins.bin", defaultPinPolicy());
assert.equal(loaded.observe("peer", Session.unbound(102n, GROUP.X25519), registry).verdict, Verdict.Refuse);
assert.equal(new Guard(defaultPinPolicy()).stats().refused, 0);

const peer = "12D3KooWKq1mSdk4B2ePxV4QrUfYHUxVgnECaNBpVK4KwwMST2BV";
await createPinFile("guard.pins");
const guard = await openGuard("guard.pins", defaultPinPolicy());
const lastRefreshed = BigInt(Math.floor(Date.now() / 1000));
assert.equal(guard.restorePin(peer, { level: 3, binding: false, lastRefreshed, lastSuite: null }), true);
await guard.close();
assert.equal((await openGuard("guard.pins", defaultPinPolicy())).requiredPqLevel(peer), 3);
console.log("installed packages refuse a downgrade after a restart");
TS
# @libp2p/interface declarations use DOM types.
"$TSC" --strict --target es2024 --module nodenext --lib es2024,dom \
    --types node --typeRoots "$TYPES" --outDir . app.ts
node app.js

echo "wrote $CORE"
echo "wrote $GUARD"
