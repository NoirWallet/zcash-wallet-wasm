build: lint build-wasm

test-native:
	cargo test --package zcash-wallet-wasm --target x86_64-unknown-linux-gnu --features native-sdk

build-wasm:
	wasm-pack build --target web --release --out-dir pkg --features wasm-parallel -Z build-std=panic_abort,std

build-voting-wasm:
	wasm-pack build --target web --release --out-dir pkg --features wasm-parallel,voting -Z build-std=panic_abort,std --locked
	node tests/check_wasm_imports.mjs pkg/zcash_wallet_wasm_bg.wasm

build-bonsai-wasm:
	wasm-pack build --target web --release --out-dir pkg --features wasm-parallel,voting,bonsai -Z build-std=panic_abort,std --locked
	node tests/check_wasm_imports.mjs pkg/zcash_wallet_wasm_bg.wasm

build-verify-wasm:
	CARGO_ENCODED_RUSTFLAGS='' wasm-pack build crates/zcash-verify --target web --release --out-dir ../../pkg-verify --locked
	node tests/check_verify_wasm.mjs

build-voting-sequential:
	wasm-pack build --target web --release --out-dir pkg-sequential --no-default-features --features voting -Z build-std=panic_abort,std
	node tests/check_wasm_imports.mjs pkg-sequential/zcash_wallet_wasm_bg.wasm

build-voting-proof:
	wasm-pack build --target web --release --out-dir pkg-proof --features wasm-parallel,voting-test-fixtures -Z build-std=panic_abort,std
	wasm-pack build --target web --release --out-dir pkg-proof-sequential --no-default-features --features voting-test-fixtures -Z build-std=panic_abort,std

# FROST Secure Vault. Optional feature: without it the package is byte-for-byte the shipping wallet.
# The frontend builds with this target; the module is emitted to `pkg-frost` so `pkg` keeps the
# ordinary build.
build-frost-wasm:
	wasm-pack build --target web --release --out-dir pkg-frost --features wasm-parallel,frost-vault -Z build-std=panic_abort,std
	node tests/check_wasm_imports.mjs pkg-frost/zcash_wallet_wasm_bg.wasm

# Combined wallet with both vault engines.
VAULT_WASM_DIR ?= pkg-all
build-all-wasm:
	wasm-pack build --target web --release --out-dir $(VAULT_WASM_DIR) --features wasm-parallel,voting,frost-vault,bonsai -Z build-std=panic_abort,std --locked
	$(MAKE) package-vault-host

.PHONY: package-vault-host
package-vault-host:
	cp vault_host.mjs vault_storage.mjs $(VAULT_WASM_DIR)/
	npm --prefix $(VAULT_WASM_DIR) pkg set 'files[]=vault_*.mjs'
	node tests/check_wasm_imports.mjs $(VAULT_WASM_DIR)/zcash_wallet_wasm_bg.wasm
	@for n in Dkg Coordinator Signer Keyset ShareBackup Canary Deposit Verification MessageSet SessionMarker EnvelopeCodec PcztTools NoiseXx Sealed RosterManifest BonsaiVault BonsaiVaultPayment BonsaiVaultProposal MixedVaultPayment MixedVaultProposal DeviceBackup VaultTransfer UrEncoder UrDecoder; do \
		grep -q "class $$n" $(VAULT_WASM_DIR)/zcash_wallet_wasm.d.ts || { echo "missing vault export: $$n"; exit 1; }; \
	done
	@echo "vault exports present in $(VAULT_WASM_DIR)"

check-frost:
	cargo check --target wasm32-unknown-unknown -Z build-std=panic_abort,std --features frost-vault

check-all:
	cargo check --target wasm32-unknown-unknown -Z build-std=panic_abort,std --features wasm-parallel,voting,frost-vault,bonsai --locked

# The vault crates plus a real wasm run of the protocol code. This is the gate that catches
# problems the native tests cannot see (32-bit usize, linker flags, missing imports).
# One shared target dir: these crates share almost every dependency, so without it each of the six
# suites rebuilds Halo2 and the browser test suite takes the best part of half an hour.
test-frost:
	CARGO_TARGET_DIR=target/frost-tests cargo test --locked --target x86_64-unknown-linux-gnu --manifest-path crates/vault-backup/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/frost-vault-core/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/pczt-signer-core/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/vault-keyset/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/vault-deposit/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/vault-pczt/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo test --target x86_64-unknown-linux-gnu --manifest-path crates/vault-flow-tests/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests cargo build --release --target wasm32-unknown-unknown -Z build-std=panic_abort,std --manifest-path crates/vault-wasm-smoke/Cargo.toml
	CARGO_TARGET_DIR=target/frost-tests node crates/vault-wasm-smoke/run.mjs

# The vault JS API on its own, as a node package, plus the JS checks that drive it. Fast (~15 s),
# unlike the wallet bundle, so this is the loop to use while working on the vault layer.
build-vault-wasm:
	cd crates/vault-wasm && wasm-pack build --target nodejs --release --out-dir pkg-node --features test-fixtures -Z build-std=panic_abort,std

# The vault smoke and signer suites already run under the merged dependency set; this runs the phone
# side of the cross-device interop script against a copy of the signer crate that uses the merged lock.
# The extension half needs the extension repository (esbuild + its TypeScript), passed via NOIR_WASM_DIR.
test-interop-merged: build-all-wasm
	./crates/noir-ios-sdk/interop-with-merged-lock.sh

test-vault-wasm: build-vault-wasm
	node crates/vault-wasm/test/basic.mjs
	node crates/vault-wasm/test/device-view.mjs

test-voting-browser:
	npm test
	npm run typecheck:voting

.PHONY: test-vault-browser
test-vault-browser: build-all-wasm
	VAULT_WASM_DIR=$(VAULT_WASM_DIR) npm test -- --project=desktop

lint:
	@cargo fmt --all --package zcash-wallet-wasm
	@cargo clippy --fix --allow-dirty --allow-staged --package zcash-wallet-wasm

check:
	cargo check --target wasm32-unknown-unknown -Z build-std=panic_abort,std

# Every Cargo target dir in this tree. `cargo clean` only knows about the root package: the crates
# under `crates/` are standalone packages, not workspace members, so each keeps its own `target/`
# and has to be removed by hand. The shared test dir lives under the root `target/`.
clean-cargo:
	cargo clean
	rm -rf crates/*/target

# Build outputs as well as target dirs: the wasm packages and the release staging directory.
clean: clean-cargo
	rm -rf pkg pkg-* wasm-dist

.PHONY: clean clean-cargo build lint check serve test-native build-wasm build-voting-wasm build-bonsai-wasm build-verify-wasm build-voting-sequential build-voting-proof build-frost-wasm build-all-wasm check-frost check-all test-frost build-vault-wasm test-vault-wasm test-voting-browser
