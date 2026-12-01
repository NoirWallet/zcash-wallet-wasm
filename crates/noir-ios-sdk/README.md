# noir-ios-sdk

One iOS static library carrying two ABIs, so the app links one artifact instead of two:

| ABI | Source | Swift side |
| --- | --- | --- |
| UniFFI (FROST signer) | `crates/noir-mobile` (package `noir-core`) | `import noir_coreFFI` + `noir_core.swift`; module `noir_coreFFI` |
| Versioned C ABI (wallet) | repository root (feature `native-sdk`) | `import ZcashWallet`; `zcash_wallet_abi_version` / `zcash_wallet_call` / `zcash_wallet_buffer_free` |

The point is not packaging convenience: two separate static libraries each carried their own copy of the Rust
standard library and of C dependencies (`secp256k1` among them), which the app only linked by hiding symbols.
One library means one copy, per commit.

## Build

```sh
./build-xcframework.sh
```

macOS + Xcode. Writes `dist/NoirWalletCore.xcframework` and `dist/Swift/` from the current commit. It builds into a
temporary directory and only replaces `dist/` after every step succeeded.

Neither artifact is checked in: both are produced by that script.

## Toolchain

`rust-toolchain.toml` pins the version. **1.90.0 cannot build this crate**: the wallet's voting dependencies
declare `rust_version = "1.97"` in their manifests — `cargo metadata --features voting` lists `zcash_voting`
5.2.0, `voting-circuits` 0.14.0, `pir-client` 0.9.0, `zakura-wallet-lib` 0.1.0-rc9.2 and their companions.
The merged library therefore uses the repository's nightly. Both ends of a cross-device ceremony must use the
same commit of the shared crates, otherwise DKG round 2 fails with `unsupported DKG broadcast format`.

## Test

```sh
# macOS
cargo test --release
# Linux CI
cargo test --release --target x86_64-unknown-linux-gnu
```

`cargo test` builds test targets with unwinding no matter what the profile says, so a `catch_unwind` test here
would pass even under `panic = "abort"`. The tests therefore check the two properties that can be checked
without a device: the manifest really spells out `panic = "unwind"`, and both ABIs are linked into one artifact.
The behavioural check — a panic turning into a Swift error — has to run against the release static library.

## Three constraints

1. **`panic = "unwind"`.** UniFFI converts panics into Swift errors by unwinding. `abort` would exit the process.
   Note this also changes how the wallet half behaves: a panic on a tokio task no longer kills the process. The
   entry point removes a session that panicked and returns `SESSION_POISONED`; callers must discard the handle
   and reopen the wallet instead of retrying on it.
2. **One global allocator.** The signer registers a zeroizing allocator; linking it here applies it to the wallet
   half as well. Do not add a second one, and do not put this crate in any wasm dependency graph.
3. **No `build-std`.** A std built with `panic_abort` has no unwinding, which UniFFI needs. Cargo merges the
   `[unstable]` `build-std` array across config files instead of overriding it, so it is not in any config
   file here: the wasm commands pass `-Z build-std=panic_abort,std` themselves (see the Makefile), and this
   crate's `.cargo/config.toml` only overrides the default target to the macOS host.

## Not covered here

WASM, Android and desktop artifacts are unchanged. The wallet's C ABI is still built for Android by
`scripts/build-wallet.py`; only the iOS product is merged.
