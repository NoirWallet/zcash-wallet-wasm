#!/usr/bin/env bash
# Build NoirCore.xcframework and its Swift bindings. The output goes to dist/.
set -euo pipefail
cd "$(dirname "$0")"

# Keep this in step with the app's deployment target: Rust and the C code it links compile against it too, which
# avoids symbols or instructions that older systems do not have.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-17.6}"

TARGETS=(aarch64-apple-ios aarch64-apple-ios-sim)
LIB=libnoir_core.a
OUT=dist
GEN=$OUT/generated

rm -rf "$OUT"; mkdir -p "$GEN"

for t in "${TARGETS[@]}"; do
  cargo build --release --lib --target "$t"
done

# Read the metadata out of the compiled library to generate the Swift bindings.
cargo run --release --features bindgen --bin uniffi-bindgen -- generate \
  --library "target/aarch64-apple-ios/release/$LIB" \
  --language swift --out-dir "$GEN"

# Headers directory: uniffi's generated modulemap has to be renamed to module.modulemap.
HDR=$OUT/headers; mkdir -p "$HDR"
cp "$GEN"/*.h "$HDR"/
cp "$GEN"/*.modulemap "$HDR/module.modulemap"

xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/$LIB" -headers "$HDR" \
  -library "target/aarch64-apple-ios-sim/release/$LIB" -headers "$HDR" \
  -output "$OUT/NoirCore.xcframework"

mkdir -p "$OUT/Swift"; cp "$GEN"/*.swift "$OUT/Swift/"
echo "built $OUT/NoirCore.xcframework and $OUT/Swift/"
