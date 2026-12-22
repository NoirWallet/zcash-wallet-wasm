#!/usr/bin/env bash
set -euo pipefail

# Build Android signer libraries and generate their Kotlin bindings from the same source.
paired=false
if [[ ${1:-} == --paired-bindings ]]; then
    paired=true
    shift
fi
if [[ $# -gt 1 ]]; then
    echo "Usage: $0 [--paired-bindings] [validation-notes.md]" >&2
    exit 2
fi
notes=${1:-}
if [[ -n "$notes" ]]; then
    [[ -f "$notes" ]] || { echo "Validation notes not found: $notes" >&2; exit 2; }
    notes="$(cd "$(dirname "$notes")" && pwd)/$(basename "$notes")"
fi
cd "$(dirname "$0")"

fail() { echo "$*" >&2; exit 1; }

rust=nightly-2026-10-20
ndk_version=28.2.13676358
api=31
targets=(aarch64-linux-android x86_64-linux-android)
abis=(arm64-v8a x86_64)
command -v python3 >/dev/null || fail "Install Python 3 to prepare the Android delivery."
command -v rustup >/dev/null || fail "Install rustup and run: rustup toolchain install $rust"
rust_info=$(rustup run "$rust" rustc -vV) || fail "Run: rustup toolchain install $rust"
host=$(awk '/^host:/ {print $2}' <<< "$rust_info")
case "$host" in
    x86_64-unknown-linux-gnu) ndk_host=linux-x86_64; host_extension=so ;;
    *-apple-darwin) ndk_host=darwin-x86_64; host_extension=dylib ;;
    *) fail "Unsupported build host: $host. Use x86_64 Linux or macOS." ;;
esac

installed=$(rustup target list --installed --toolchain "$rust")
for target in "${targets[@]}"; do
    grep -Fxq "$target" <<< "$installed" ||
        fail "Run: rustup target add --toolchain $rust ${targets[*]}"
done

sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-${sdk:+$sdk/ndk/$ndk_version}}}
if [[ -z "$ndk" || ! -f "$ndk/source.properties" ]]; then
    fail "Run: sdkmanager 'ndk;$ndk_version'. Set ANDROID_NDK_HOME to that installation."
fi
ndk=$(cd "$ndk" && pwd)
revision=$(awk -F ' *= *' '$1 == "Pkg.Revision" {print $2}' "$ndk/source.properties")
[[ "$revision" == "$ndk_version" ]] || fail "Expected NDK $ndk_version, found $revision at $ndk."
bin="$ndk/toolchains/llvm/prebuilt/$ndk_host/bin"
for tool in llvm-ar llvm-readelf "${targets[0]}${api}-clang" "${targets[1]}${api}-clang"; do
    [[ -x "$bin/$tool" ]] || fail "NDK executable missing: $bin/$tool. Reinstall NDK $ndk_version."
done

export CARGO_PROFILE_RELEASE_PANIC=unwind
out="$PWD/dist-android"
mkdir -p "$out"
stage=$(mktemp -d "$out/.build.XXXXXX")
trap 'rm -rf "$stage"' EXIT
bundle="$stage/noir-core-android"
mkdir -p "$bundle"

read_lock_hash() { python3 -c 'import hashlib; print(hashlib.sha256(open("Cargo.lock", "rb").read()).hexdigest())'; }
commit=$(git rev-parse HEAD)
worktree=$(git status --porcelain --untracked-files=all)
lock_hash=$(read_lock_hash)
cargo=(cargo "+$rust")
host_target_dir="$PWD/target"
android_target_dir="$PWD/target/android"

run() {
    local status=0
    printf ' +' >&2
    printf ' %q' "$@" >&2
    printf '\n' >&2
    { printf '$'; printf ' %q' "$@"; printf '\n'; } >> "$stage/commands"
    "$@" > "$stage/result" 2>&1 || status=$?
    cat "$stage/result"
    printf 'Exit status %s\n' "$status" >> "$stage/commands"
    grep -E '^(test result:|PASS:|[[:space:]]*Finished )' "$stage/result" >> "$stage/commands" || true
    return "$status"
}

run "${cargo[@]}" test --locked --lib --target "$host" --target-dir "$host_target_dir" password::tests
run "${cargo[@]}" test --locked --lib --target "$host" --target-dir "$host_target_dir" recovery_handshake::tests
for index in "${!targets[@]}"; do
    target=${targets[$index]}
    abi=${abis[$index]}
    underscored=${target//-/_}
    cargo_target=$(tr '[:lower:]' '[:upper:]' <<< "$underscored")
    clang="$bin/$target$api-clang"

    run env "CARGO_TARGET_${cargo_target}_LINKER=$clang" "CC_$underscored=$clang" "AR_$underscored=$bin/llvm-ar" \
        "${cargo[@]}" build --locked --release --lib --no-default-features --target "$target" --target-dir "$android_target_dir"
    mkdir -p "$bundle/jniLibs/$abi"
    cp "$android_target_dir/$target/release/libnoir_core.so" "$bundle/jniLibs/$abi/"
done

# UniFFI reads the host library's symbol table, which the normal release profile strips.
run env CARGO_PROFILE_RELEASE_STRIP=none "${cargo[@]}" build --locked --release --lib --no-default-features \
    --target "$host" --target-dir "$host_target_dir"
host_lib="$stage/libnoir_core.$host_extension"
cp "$host_target_dir/$host/release/libnoir_core.$host_extension" "$host_lib"
run "${cargo[@]}" run --locked --release --no-default-features --features bindgen \
    --target "$host" --target-dir "$host_target_dir" --bin uniffi-bindgen -- \
    generate --library "$host_lib" --language kotlin --no-format --out-dir "$bundle/kotlin"

run python3 prepare_android_delivery.py check-files "$bundle" "$bin/llvm-readelf" "$api"
run python3 check_android_uniffi_abi.py "$bundle/kotlin/uniffi/noir_core/noir_core.kt" "$host_lib"
abi_status=pass
if ! run python3 check_android_uniffi_abi.py android-uniffi-baseline.json "$host_lib"; then
    abi_status=fail
    cat "$stage/result" >> "$stage/commands"
fi

[[ "$(git rev-parse HEAD)" == "$commit" && "$(git status --porcelain --untracked-files=all)" == "$worktree" &&
    "$(read_lock_hash)" == "$lock_hash" ]] || fail "The source revision or worktree status changed during the build. Re-run the script."

dirty=false
[[ -z "$worktree" ]] || dirty=true
python3 prepare_android_delivery.py package "$bundle" "$commit" "$dirty" "$lock_hash" \
    "$rust" "$ndk_version" "$api" "$host" "$abi_status" "$stage/commands" "$notes" "$paired"
suffix=
if [[ "$paired" == true ]]; then
    suffix=-paired
elif [[ "$abi_status" == fail ]]; then
    suffix=-incompatible
fi
zip="$out/noir-core-android-$commit$suffix.zip"
mv "$stage/noir-core-android.zip" "$zip"
printf 'Wrote %s\n' "$zip"
[[ "$abi_status" == pass || "$paired" == true ]]
