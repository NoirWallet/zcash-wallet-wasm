#!/usr/bin/env bash
# Run the phone side of the cross-device interop script against the merged dependency set.
#
# Same preparation as `test-signer-with-merged-lock.sh`: copy the signer crate next to itself (same
# depth, so relative path dependencies resolve), add the merged patch entries, use the merged lock and
# the repository nightly. The copy is removed on exit; tracked files are never touched.
#
# The other half of the interop script is the browser extension, which lives in its own repository;
# point `NOIR_WASM_DIR` at a `make build-all-wasm` output and run this from a machine that has the
# extension checkout available to `node crates/noir-mobile/interop/run.mjs`.
#
# Usage: ./interop-with-merged-lock.sh [--build-only]
set -euo pipefail
cd "$(dirname "$0")"

SOURCE=../noir-mobile
WORK=$SOURCE-merged-test
TOOLCHAIN=nightly-2026-10-20
BUILD_ONLY=${1:-}

rm -rf "$WORK"
cp -R "$SOURCE" "$WORK"
trap 'rm -rf "$WORK"' EXIT

python3 - "$WORK/Cargo.toml" <<'PY'
import sys

path = sys.argv[1]
text = open(path).read()
addition = """zcash_client_backend = { path = "../../librustzcash/zcash_client_backend" }
zcash_client_sqlite = { path = "../../librustzcash/zcash_client_sqlite" }
voting-crypto-deps = { path = "../../zcash_voting/browser-deps/voting-crypto-deps" }
"""
anchor = 'zcash_keys = { path = "../../librustzcash/zcash_keys" }\n'
assert anchor in text, "the patch entry for zcash_keys moved; update this script"
open(path, "w").write(text.replace(anchor, anchor + addition, 1))
PY

cp Cargo.lock "$WORK/Cargo.lock"
# This directory's config pins an Apple target; build for whatever host is running.
HOST=$(RUSTUP_TOOLCHAIN=$TOOLCHAIN rustc -vV | sed -n 's/^host: //p')
echo "building the interop phone example for $HOST with $TOOLCHAIN"
RUSTUP_TOOLCHAIN=$TOOLCHAIN cargo build --release --offline --target "$HOST" --example interop_phone --manifest-path "$WORK/Cargo.toml"
echo "interop phone example built from $WORK"

if [ "$BUILD_ONLY" = "--build-only" ]; then
  exit 0
fi
NOIR_WASM_DIR=${NOIR_WASM_DIR:-$PWD/../../pkg-all} node "$WORK/interop/run.mjs"
