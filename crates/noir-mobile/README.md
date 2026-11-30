# noir-core (mobile binding layer)

The Rust core of the iOS signer, exposed to Swift through UniFFI. **It does not implement the protocol**: the
envelope, DKG rounds, Noise channel, signing session, share backup, transaction gate and review all live in the
shared crates in this repository. What remains here is FFI mapping plus platform concerns (memory hardening,
password-encrypted backup files, UR animated QR).

| Dependency | What it provides |
| --- | --- |
| `../frost-vault-core` | Envelope codec, DKG rounds (round 2 sealed with Noise KK), signing session state, share backup, session markers |
| `../pczt-signer-core` | Gate (V6 / Ironwood-only), sighash recomputation, `rk` checks, real-spend selection, output review |
| `../vault-keyset` | `ak + qsk` -> FVK / address / fingerprint |
| `../../librustzcash/*` | Kept in step with the rest of the repository through `[patch.crates-io]` |

## Build

```sh
# One compile produces both artifacts: the static library (-> xcframework) and the Swift bindings.
./build-xcframework.sh          # writes dist/NoirCore.xcframework and dist/Swift/noir_core.swift
```

macOS + Xcode required. The Rust toolchain is pinned by `rust-toolchain.toml`; **do not** switch this crate to the
repository's nightly. This crate goes through UniFFI's unwinding path and has nothing to do with the wasm build
configuration.

## Test

```sh
# macOS
cargo test --release
# Linux CI (the repository root configures wasm32 as the default target, so name the target explicitly)
cargo test --release --target x86_64-unknown-linux-gnu
```

## Three constraints that must not be relaxed

1. **`panic` must not be `abort`.** UniFFI converts Rust panics into Swift errors by unwinding; `panic = "abort"`
   kills the process instead of raising. See `[profile.release]` in `Cargo.toml`.
2. **The zeroizing allocator belongs only to this crate.** `src/zeroizing_alloc.rs` registers a global
   allocator; if it appeared in a crate the wasm build depends on, the browser package would get it too. This
   crate is not in any wasm dependency graph.
3. **`.cargo/config.toml` overrides `build.target` only.** The repository root defaults to wasm32; this
   directory's override makes a bare command build for Apple targets, and an explicit `--target` still wins.

## Relationship to the shared crates

This crate ships together with the four path dependencies above and with `librustzcash`; both ends of a
cross-device ceremony must be pinned to the same commit, otherwise DKG round 2 fails with `unsupported DKG
broadcast format`. Changing a shared crate means regenerating `Cargo.lock` here.

## Provenance

The sources come from the iOS repository's `noir-core` at `dd5c0e6` and were moved in as-is: no exported
interface was changed. The one behavioural difference is that the shared crates are stricter, which added the
`MaterialError::AlreadySigned` variant and therefore the `already_signed` error code.
