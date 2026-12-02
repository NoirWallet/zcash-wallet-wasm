#!/usr/bin/env bash
# Run the signer's tests against the dependency set the merged iOS library builds with.
#
# `crates/noir-mobile` resolves its own `Cargo.lock` for the standalone SDK. The merged library
# resolves the same crates together with the wallet's, so versions differ; this runs the signer's
# tests once against the merged lock and toolchain, then restores both files.
#
# Two adjustments are needed and are made in a copy only:
#   - the merged patch table adds `zcash_client_backend`, `zcash_client_sqlite` and
#     `voting-crypto-deps`, which the standalone manifest does not carry;
#   - the merged lock then needs a small re-resolution, so `--locked` is not used here.
set -euo pipefail
cd "$(dirname "$0")"

SIGNER=../noir-mobile
MANIFEST=$SIGNER/Cargo.toml
SIGNER_LOCK=$SIGNER/Cargo.lock
TOOLCHAIN=nightly-2026-10-20
TARGET=${1:-}

backup_manifest=$(mktemp)
backup_lock=$(mktemp)
cp "$MANIFEST" "$backup_manifest"
cp "$SIGNER_LOCK" "$backup_lock"
restore() {
  mv -f "$backup_manifest" "$MANIFEST"
  mv -f "$backup_lock" "$SIGNER_LOCK"
}
trap restore EXIT

python3 - "$MANIFEST" <<'PY'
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

cp Cargo.lock "$SIGNER_LOCK"
echo "signer tests with the merged lock and $TOOLCHAIN${TARGET:+, target $TARGET}"
# The signer's toolchain file pins 1.90.0, which cannot build the merged graph (it needs 1.97), so
# the repository nightly is selected explicitly.
RUSTUP_TOOLCHAIN=$TOOLCHAIN cargo test --release --offline --manifest-path "$SIGNER/Cargo.toml" ${TARGET:+--target "$TARGET"}
