#!/usr/bin/env bash
# Run the signer's tests against the dependency set the merged iOS library builds with.
#
# `crates/noir-mobile` resolves its own `Cargo.lock` for the standalone SDK. The merged library
# resolves the same crates together with the wallet's, so versions differ. This copies the crate to a
# sibling directory (same depth, so the relative path dependencies still resolve), points it at the
# merged lock and toolchain, runs the tests, and reports which packages ended up different from
# `crates/noir-ios-sdk/Cargo.lock`. Tracked files are never modified.
#
# Usage: ./test-signer-with-merged-lock.sh [target-triple]
set -euo pipefail
cd "$(dirname "$0")"

TARGET=${1:-$(RUSTUP_TOOLCHAIN=nightly-2026-10-20 rustc -vV | sed -n 's/^host: //p')}
SOURCE=../noir-mobile
WORK=$SOURCE-merged-test
TOOLCHAIN=nightly-2026-10-20

rm -rf "$WORK"
cp -R "$SOURCE" "$WORK"
trap 'rm -rf "$WORK"' EXIT

# The merged graph adds three patch entries the standalone manifest does not carry; without them the
# merged lock does not resolve.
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
rm -f "$WORK/Cargo.lock.orig"

echo "signer tests with the merged lock and $TOOLCHAIN, target $TARGET"
# The signer's toolchain file pins 1.90.0, which cannot build the merged graph (it needs 1.97), so the
# repository nightly is selected explicitly. `--locked` cannot be used: adding the patch entries makes
# cargo re-resolve a few packages, and the report below is what shows whether that mattered.
RUSTUP_TOOLCHAIN=$TOOLCHAIN cargo test --release --offline --target "$TARGET" --manifest-path "$WORK/Cargo.toml"

python3 - "$WORK/Cargo.lock" Cargo.lock <<'PY'
import re
import sys


def versions(path):
    packages = {}
    name = None
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        match = re.match(r'^name = "(.*)"$', line)
        if match:
            name = match.group(1)
            continue
        match = re.match(r'^version = "(.*)"$', line)
        if match and name:
            packages.setdefault(name, set()).add(match.group(1))
    return packages


actual = versions(sys.argv[1])
merged = versions(sys.argv[2])
# The copy only has the signer's packages; the merged lock also has the wallet's. Compare the
# packages both have, and report the rest as additions rather than as differences.
common = sorted(set(actual) & set(merged))
# A difference matters only when the signer's version is not one the merged lock uses: the merged
# lock also carries the wallet's versions of shared packages, which the signer never resolves.
differences = [(name, ",".join(sorted(actual[name])), ",".join(sorted(merged[name]))) for name in common if not actual[name] <= merged[name]]
extra_versions = [name for name in common if actual[name] < merged[name]]
only_copy = sorted(set(actual) - set(merged))
only_merged = sorted(set(merged) - set(actual))
if not differences:
    print(f"lock comparison: all {len(common)} shared packages match crates/noir-ios-sdk/Cargo.lock")
else:
    print(f"lock comparison: {len(differences)} of {len(common)} shared packages differ from crates/noir-ios-sdk/Cargo.lock")
    print(f"  {'package':40} {'signer copy':16} merged")
    for name, got, want in differences:
        print(f"  {name:40} {got:16} {want}")
print(f"shared packages where the merged lock also carries the wallet's versions: {len(extra_versions)}")
print(f"only in the signer copy: {len(only_copy)}; only in the merged lock: {len(only_merged)}")
PY
