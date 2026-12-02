//! One static library, two ABIs.
//!
//! - The FROST signer is exported through UniFFI: Swift imports `noir_coreFFI` and uses `noir_core.swift`.
//! - The wallet is exported through a versioned C ABI: Swift imports `ZcashWallet`.
//!
//! They share one `.a` so that the Rust standard library and the C dependencies underneath it
//! (`secp256k1` among them) appear exactly once. This crate holds no protocol logic: the vault lives in
//! `frost-vault-core` / `pczt-signer-core` / `vault-keyset`, and the wallet in the repository's root package.
//!
//! Three constraints hold this together:
//!
//! 1. **It must never enter a wasm build.** The signer registers a global zeroizing allocator
//!    (`crates/noir-mobile/src/zeroizing_alloc.rs`); linking it here applies it to the whole product.
//! 2. **`panic` must stay `unwind`.** UniFFI turns panics into Swift errors through unwinding; `abort` kills
//!    the process instead.
//! 3. **The wallet must not use its default features.** The default `wasm-parallel` pulls in
//!    `wasm-bindgen-rayon`, which does not build for native targets.

// UniFFI's scaffolding functions are `pub extern "C"`, but a linker may drop them from a static library as
// "unused". This macro emits a back-reference so they survive; it is uniffi's own advice for megazord-style
// libraries that re-export one component's scaffolding through another.
noir_core::uniffi_reexport_scaffolding!();

// The wallet's C entry points need the same treatment: something inside this crate must reference the crate
// for its `#[unsafe(no_mangle)]` functions to be kept.
#[allow(unused_imports)]
use zcash_wallet_wasm as _;

/// Which crate owns the global allocator in this library.
///
/// There can only be one `#[global_allocator]` in a binary; the signer brings it, and the wallet must not add
/// another. Two would fail to link with a duplicate lang item, which is the real enforcement — this constant
/// only records the expectation.
pub const GLOBAL_ALLOCATOR_OWNER: &str = "noir-core::zeroizing_alloc::ZeroizingAlloc";

#[cfg(test)]
mod tests {
    // The wallet's C entry points have no public Rust path (`native` is a private module), so declare the
    // symbol the way a C caller sees it.
    unsafe extern "C" {
        fn zcash_wallet_abi_version() -> u32;
    }

    /// The manifest has to keep unwinding, because UniFFI turns panics into Swift errors by unwinding.
    ///
    /// This checks the *configuration*, not the behaviour: `cargo test` builds test targets with unwinding
    /// regardless of the profile, so a `catch_unwind` test would pass even under `panic = "abort"`. The
    /// behavioural check has to run against the release static library on macOS — call into UniFFI and the
    /// wallet C ABI and confirm a panic comes back as an error instead of exiting. That step is in the
    /// handoff, not here.
    #[test]
    fn the_release_profile_wants_unwinding() {
        let manifest = include_str!("../Cargo.toml");
        let profile = manifest
            .split("[profile.release]")
            .nth(1)
            .expect("the release profile must be spelled out, not inherited");
        assert!(
            profile.lines().any(|line| line.trim() == "panic = \"unwind\""),
            "the release profile must say panic = \"unwind\"; it is required by UniFFI and by the wallet's C ABI"
        );
    }

    /// The harness features exist so a host can prove panic handling on a test build. They must never
    /// be part of what ships, so the default feature set has to stay empty.
    #[test]
    fn the_panic_harness_is_not_part_of_the_default_build() {
        let manifest = include_str!("../Cargo.toml");
        let features = manifest.split("[features]").nth(1).expect("the crate must spell out its features");
        let default = features
            .lines()
            .find(|line| line.trim_start().starts_with("default"))
            .expect("the default feature set must be spelled out");
        assert_eq!(default.trim(), "default = []", "the harness must not be enabled by default");
    }

    #[test]
    fn both_abis_are_linked_in() {
        noir_core::uniffi_reexport_hack();
        let version = unsafe { zcash_wallet_abi_version() };
        assert_eq!(version, 1, "the wallet C ABI version must stay 1");
    }
}
