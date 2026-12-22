# noir-core (mobile binding layer)

The Rust core of the iOS and Android signers, exposed to Swift and Kotlin through UniFFI. The shared crates
provide the envelope, DKG rounds, Noise channel, signing session, share backup, transaction gate, and review.
This crate handles FFI mapping, memory hardening, password-encrypted backup files, animated QR codes, and the
Android password verifier, device identity, and recovery handshake.

| Dependency | What it provides |
| --- | --- |
| `../frost-vault-core` | Envelope codec, DKG rounds (round 2 sealed with Noise KK), signing session state, share backup, session markers |
| `../pczt-signer-core` | Transaction review, sighash recomputation, `rk` checks, real-spend selection |
| `../..` | Testnet Bonsai policies, PCZT v3 review and authorization shared with Web |
| `../vault-keyset` | `ak + qsk` -> FVK / address / fingerprint |
| `../../librustzcash/*` | Kept in step with the rest of the repository through `[patch.crates-io]` |

## Build

```sh
# One compile produces both artifacts: the static library (-> xcframework) and the Swift bindings.
./build-xcframework.sh          # writes dist/NoirCore.xcframework and dist/Swift/noir_core.swift
```

macOS + Xcode required. Use the nightly pinned by `rust-toolchain.toml`. The PQ dependencies require Rust 1.97
or later. Apps embedding both the wallet and the signer should build the [merged SDK](../noir-ios-sdk/README.md).

### Android

Build on x86_64 Linux or macOS with Python 3 and NDK 28.2.13676358. The signer uses Android API 31.

```sh
rustup toolchain install nightly-2026-10-20
rustup target add --toolchain nightly-2026-10-20 aarch64-linux-android x86_64-linux-android
sdkmanager 'ndk;28.2.13676358'
ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/28.2.13676358" ./build-android.sh --paired-bindings
```

The script builds both `libnoir_core.so` libraries and uses the locked UniFFI 0.29.5 to generate
`uniffi.noir_core` for JNA (`net.java.dev.jna:jna:5.13.0@aar`). It applies the Kotlin `closeChannel()` and
`NoirException.message` fixes, checks both ELF files and the host UniFFI baseline, and writes a versioned ZIP
under `dist-android/`. The ZIP includes the Kotlin binding, manifest, SHA-256 checksums, and validation results.
For v3 install the `-paired.zip` Kotlin source and both `jniLibs` folders together. The build checks the generated
binding against the host library and records the legacy comparison separately. Without `--paired-bindings`,
a legacy mismatch produces `-incompatible.zip` and exit status 1. Never load a mismatched library with an old binding.

## PCZT v3 integration

Use the same revision on every device. The Web coordinator builds and stages transactions. Mobile devices
review and sign. Enable these calls only for a locally verified NU8 testnet session. Keep existing Ironwood-only
payments and Orchard migrations on `SignerSession.forTransfer`.

1. Exchange `bonsaiExportBatch` results over authenticated channels. Each device calls `BonsaiVault.fromBatches`
   with its own credentials, the threshold, its zero-based slot and all batches in the same roster order.
   Confirm the hash from `info()` independently. Back up the policy, verify it with `BonsaiVault.restore` and
   use the confirmed hash for `address`. Repeat confirmation after `updated`. Keep credentials and key shares local.
2. Insert `initialUsage()` once per fresh `usageKey`. Implement `BonsaiUsageStore.replace` as an atomic, durable
   compare-and-swap of the exact bytes under that key. Return false on any failure. Preserve counters across
   policy updates and device replacement. If the current state is unavailable, stop signing.
3. Use `make build-all-wasm` from the repository root. The browser host exports `VaultDevice` and `IronwoodVault`
   from `vault_host.mjs`. For PQ-only payments use `VaultDevice.prepare` and `stage`. For mixed transfers use
   the same paired roster for both pools. Send the unsigned PCZT over the authenticated session.

```js
// Spend the selected Ironwood notes to one PQ address. nullifiers are lowercase hex strings.
const selection = { inputs: [], nullifiers, targetHeight, pqAddress, pqZats: selectedZats,
  ironwoodReceiver: new Uint8Array(), ironwoodZats: 0n }
const feeZats = await ironwood.quoteMixed(wallet, vault, fingerprint, selection)
const spec = { ...selection, pqZats: selectedZats - feeZats, feeZats }
const { proposal, request } = await ironwood.prepareMixed(wallet, vault, fingerprint, spec)
// After collecting and aggregating FROST shares for this request, no PQ inputs need signing.
await ironwood.stageMixed(wallet, vault, fingerprint, proposal, request, frost, [])
```

Each phone builds a `BonsaiRequest` with the PCZT, confirmed policy hash, original target height, current local
tip and locally verified unspent funding transactions in input order. Each `BonsaiFunding` carries the raw
transaction, transaction-wide output index and address index. Use zats throughout. Choose `Payment` for PQ
with optional change, `Sweep` for a confirmed replacement policy, or `Mixed` for explicit outputs. In `Mixed`,
use the trusted testnet FVK and fingerprint, local 32-byte nullifiers and their 32-byte anchor (absent for no
Ironwood spends). Supply at most one PQ address and one 43-byte raw Ironwood receiver. Omit a destination with
an empty string or byte array and zero amount. Any change must be included explicitly.

Display the verified summary and recheck spendability before approval. In these examples the application
supplies `confirm`, fresh stored counters and the durable store. Send each returned PQ reply to the coordinator.

```swift
let approval = try vault.review(request: request, intent: intent)
let review = approval.summary()
if confirm(review) && review.requiresBonsai {
    let reply = try approval.signPq(credentials: credentials, stored: stored, store: store)
    send(reply)
}
```

```kotlin
val approval = vault.review(request, intent)
val review = approval.summary()
if (confirm(review) && review.requiresBonsai) {
    send(approval.signPq(credentials, stored, store))
}
```

For an approved Ironwood spend (`requiresFrost`), call `approval.frostSigner` with the 16-byte session ID,
selected slots and local key package. Exchange `init`, verify `boundPayload`, then call `approve` and `share`.
Both authorizations can be required on the same approval. Each is single-use. After interruption review again
with fresh state and a new signing session. Stage the transaction durably before broadcast. See the
[browser flows](../../tests/vault_browser.spec.mjs) and [mobile session](src/tests.rs).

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

This crate ships together with the path dependencies above and with `librustzcash`; both ends of a
cross-device ceremony must be pinned to the same commit, otherwise DKG round 2 fails with `unsupported DKG
broadcast format`. Changing a shared crate means regenerating `Cargo.lock` here.

## Provenance

The sources come from the iOS repository's `noir-core` at `dd5c0e6` and were moved in as-is: no exported
interface was changed. The one behavioural difference is that the shared crates are stricter, which added the
`MaterialError::AlreadySigned` variant and therefore the `already_signed` error code.
