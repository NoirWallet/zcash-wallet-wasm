#!/usr/bin/env bash
# Build NoirWalletCore.xcframework plus the Swift bindings it belongs with.
#
# One static library carries both ABIs: the UniFFI signer (`noir_coreFFI`) and the wallet (`ZcashWallet`).
# Everything is built into a temporary directory first; `dist/` is only replaced once every step succeeded, so a
# failed build cannot leave an empty or half-written deliverable behind.
set -euo pipefail
cd "$(dirname "$0")"

# Keep this in step with the app's deployment target: Rust and the C code it links compile against it too.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.6}"

# `PANIC_HARNESS=1` builds the same library with the test-only panic entry points and writes to
# `dist-harness/` instead of `dist/`, so a harness artifact can never be mistaken for a release one.
HARNESS=${PANIC_HARNESS:-0}
OUT=dist
FEATURES=()
if [ "$HARNESS" = "1" ]; then
  OUT=dist-harness
  FEATURES=(--features panic-harness)
fi
LIB=libnoir_wallet_core.a
DEVICE=aarch64-apple-ios
# Only arm64 for the simulator, matching what the app ships.
SIM=aarch64-apple-ios-sim
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/noir-wallet-core.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

source_revision=$(git rev-parse --short HEAD)
if [ -n "$(git status --porcelain)" ]; then
  echo "warning: working tree is dirty; the artifacts will not match commit $source_revision exactly" >&2
fi
echo "building from $source_revision"

# A build must not modify tracked files: if it does, the artifacts cannot be attributed to a commit.
# `librustzcash`'s proto build is opt-in (`ZCASH_REGEN_PROTO`) precisely so this stays true.
expect_clean() {
  local changed
  # Only tracked files matter: a developer's leftover untracked artifact directory is not a reason to
  # reject the build, and `dist*` is written by this script anyway.
  changed=$(git status --porcelain --untracked-files=no -- ':!crates/noir-ios-sdk/dist' ':!crates/noir-ios-sdk/dist-harness')
  if [ -n "$changed" ]; then
    echo "error: the build modified tracked files:" >&2
    echo "$changed" >&2
    exit 1
  fi
}

for target in "$DEVICE" "$SIM"; do
  cargo build --release --lib --locked --target "$target" "${FEATURES[@]+"${FEATURES[@]}"}"
done

# The Swift bindings must come from the same compile as the library, so they are extracted from the device slice.
# The generator lives in the signer's crate: adding one here would make this package depend on `uniffi`
# directly, and building it also builds the wallet crate's `cdylib` for the host, which is not what an iOS
# build should do. Extracting from the merged library picks up the same component either way.
BINDGEN_FEATURES=(--features bindgen)
if [ "$HARNESS" = "1" ]; then
  BINDGEN_FEATURES=(--features bindgen,panic-harness)
fi
cargo run --release --locked --manifest-path ../noir-mobile/Cargo.toml "${BINDGEN_FEATURES[@]}" --bin uniffi-bindgen -- generate \
  --library "$PWD/target/$DEVICE/release/$LIB" \
  --language swift --out-dir "$STAGE/generated"

# Two modules, one headers directory. uniffi emits a modulemap for its own module; the wallet's C ABI is
# declared alongside it.
HDR=$STAGE/headers
mkdir -p "$HDR"
cp "$STAGE/generated"/*.h "$HDR"/
cp ../../native/include/zcash_wallet.h "$HDR"/
{
  echo "module noir_coreFFI {"
  echo '    header "noir_coreFFI.h"'
  echo "    export *"
  echo '    use "Darwin"'
  echo '    use "_Builtin_stdbool"'
  echo '    use "_Builtin_stdint"'
  echo "}"
  echo
  echo "module ZcashWallet {"
  echo '    header "zcash_wallet.h"'
  echo "    export *"
  echo "}"
} > "$HDR/module.modulemap"

NAME=NoirWalletCore
if [ "$HARNESS" = "1" ]; then
  NAME=NoirWalletCoreHarness
fi
xcodebuild -create-xcframework \
  -library "target/$DEVICE/release/$LIB" -headers "$HDR" \
  -library "target/$SIM/release/$LIB" -headers "$HDR" \
  -output "$STAGE/$NAME.xcframework"

mkdir -p "$STAGE/Swift"
cp "$STAGE/generated"/*.swift "$STAGE/Swift/"

expect_clean

# Everything exists: swap it into place.
rm -rf "$OUT"
mkdir -p "$OUT"
cp -R "$STAGE/$NAME.xcframework" "$OUT/"
cp -R "$STAGE/Swift" "$OUT/"
echo "built $OUT/$NAME.xcframework and $OUT/Swift/ from $source_revision"
