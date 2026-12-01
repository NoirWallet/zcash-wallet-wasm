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
declare `rustc 1.97`, so the merged library needs the repository's nightly (see the reply document for the
measured claim). Both ends of a cross-device ceremony must use the same commit of the shared crates, otherwise
DKG round 2 fails with `unsupported DKG broadcast format`.

## Test

```sh
# macOS
cargo test --release
# Linux CI
cargo test --release --target x86_64-unknown-linux-gnu
```

The tests assert the two properties this crate exists to preserve: a panic is catchable (so the profile still
unwinds and UniFFI can report it to Swift), and both ABIs are linked into the same artifact.

## Three constraints

1. **`panic = "unwind"`.** UniFFI converts panics into Swift errors by unwinding. `abort` would exit the process.
   Note this also changes how the wallet half behaves: a panic on a tokio task no longer kills the process, so a
   wallet session that panicked after unwinding must be treated as poisoned — see the reply document.
2. **One global allocator.** The signer registers a zeroizing allocator; linking it here applies it to the wallet
   half as well. Do not add a second one, and do not put this crate in any wasm dependency graph.
3. **No `build-std`.** The root `.cargo/config.toml` enables it for wasm with `panic_abort` and no unwind; this
   crate's `.cargo/config.toml` empties that list and overrides the default target.

## Not covered here

WASM, Android and desktop artifacts are unchanged. The wallet's C ABI is still built for Android by
`scripts/build-wallet.py`; only the iOS product is merged.
