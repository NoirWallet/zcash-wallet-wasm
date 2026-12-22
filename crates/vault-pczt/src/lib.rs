//! Coordinator-side PCZT construction for the FROST Secure Vault.
//!
//! The coordinator builds and proves the transaction; the signer only verifies and signs. That split
//! is what makes the signer tier small enough to audit: nothing here is linked on the signer side.
//!
//! Three decisions are encoded here, from the review notes:
//!
//! 1. **Proofs are stripped before the request goes out.** A one-action Ironwood proof is 4992
//!    bytes (`Proof::expected_proof_size(n) = 2720 + 2272n`), larger than the rest of the PCZT put
//!    together. The signer verifies displayed amounts against note commitments, which needs no
//!    proof, so the transport copy drops them.
//! 2. **The coordinator keeps its own proven copy.** Signatures are applied to that copy, never to
//!    the stripped transport copy, so the transaction that gets broadcast is the one that was
//!    proven.
//! 3. **Stripping must not change the sighash.** The signature is over the shielded digest; if
//!    removing a proof moved that digest, the signer would be authorizing a different transaction
//!    than the one that gets built. [`Prepared::prepare`] asserts it instead of assuming it.

use ff::PrimeField;
use orchard::circuit::{OrchardCircuitVersion, ProvingKey};
use orchard::keys::FullViewingKey;
use pczt::roles::prover::Prover;
use pczt::roles::redactor::Redactor;
use pczt::roles::signer::Signer;
use pczt::roles::verifier::Verifier;
use pczt::Pczt;

#[derive(Debug)]
pub enum CreateError {
    Review(&'static str, pczt_signer_core::ReviewError),
    AuthorizationMismatch,
    /// The FVK bytes did not parse.
    InvalidViewingKey,
    /// Proving failed (the transaction was not internally consistent).
    Proving,
    /// The Verifier/Signer role could not read the transaction.
    Unreadable,
}

impl core::fmt::Display for CreateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Review(stage, e) => write!(f, "{stage} review failed: {e}"),
            Self::AuthorizationMismatch => f.write_str("authorization changed during preparation"),
            Self::InvalidViewingKey => f.write_str("full viewing key bytes did not parse"),
            Self::Proving => f.write_str("proving failed"),
            Self::Unreadable => f.write_str("the PCZT could not be read by the verifier role"),
        }
    }
}

impl std::error::Error for CreateError {}

/// Everything the coordinator needs to run a signing session, plus the proven copy it keeps.
pub struct Prepared {
    /// Proofless PCZT for transport: bytes, ready to be framed into QR or BLE.
    pub transport: Vec<u8>,
    /// Proven PCZT. Signatures are applied to this one.
    pub kept: Pczt,
    /// The shielded sighash, identical in both copies.
    pub sighash: [u8; 32],
    /// Per-action randomizers, as baked into the transaction.
    pub alphas: Vec<[u8; 32]>,
    /// Sizes, so the caller can log or gate on them.
    pub proven_len: usize,
    pub transport_len: usize,
}

/// The Ironwood proving key. Building it runs the circuit's keygen, so it is done once per process.
pub fn ironwood_proving_key() -> &'static ProvingKey {
    static PK: std::sync::OnceLock<ProvingKey> = std::sync::OnceLock::new();
    PK.get_or_init(|| ProvingKey::build(OrchardCircuitVersion::PostNu6_3))
}

/// Prove every Ironwood action of an unproven PCZT.
pub fn prove_ironwood<R: rand::Rng + rand::CryptoRng>(pczt: Pczt, rng: R) -> Result<Pczt, CreateError> {
    let prover = Prover::new(pczt);
    if !prover.requires_ironwood_proof() {
        return Ok(prover.finish());
    }
    prover
        .create_ironwood_proof(rng, ironwood_proving_key())
        .map(|prover| prover.finish())
        .map_err(|_| CreateError::Proving)
}

pub struct PreparedTransfer {
    pub transport: Vec<u8>,
    pub kept: Pczt,
    pub reviewed: pczt_signer_core::ReviewedTransfer,
}

/// Validate the local intent before proving and validate the exact bytes the devices will receive.
pub fn prepare_transfer<R: rand::Rng + rand::CryptoRng>(
    pczt: Pczt,
    source_fvk: &[u8; 96],
    intent: &pczt_signer_core::TransferIntent,
    mut rng: R,
) -> Result<PreparedTransfer, CreateError> {
    use pczt_signer_core::review_transfer;
    let initial = review_transfer(&pczt, source_fvk, intent).map_err(|e| CreateError::Review("initial", e))?;
    let mut prover = Prover::new(pczt);
    if prover.requires_orchard_proof() {
        prover = prover
            .create_orchard_proof(&mut rng, ironwood_proving_key())
            .map_err(|_| CreateError::Proving)?;
    }
    let kept = prove_ironwood(prover.finish(), rng)?;
    let reviewed = review_transfer(&kept, source_fvk, intent).map_err(|e| CreateError::Review("proven", e))?;
    let transport = strip_proofs(kept.clone()).serialize().map_err(|_| CreateError::Unreadable)?;
    let wire = Pczt::parse(&transport).map_err(|_| CreateError::Unreadable)?;
    let remote = review_transfer(&wire, source_fvk, intent).map_err(|e| CreateError::Review("transport", e))?;
    if initial.authorization() != reviewed.authorization() || remote.authorization() != reviewed.authorization() {
        return Err(CreateError::AuthorizationMismatch);
    }
    Ok(PreparedTransfer { transport, kept, reviewed })
}

/// Drop every zk proof from the transport copy.
pub fn strip_proofs(pczt: Pczt) -> Pczt {
    Redactor::new(pczt)
        .redact_ironwood_with(|mut bundle| bundle.clear_zkproof())
        .redact_orchard_with(|mut bundle| bundle.clear_zkproof())
        .finish()
}

/// Read each Ironwood action's randomizer. This is the coordinator's half of the §8.6 correction:
/// `alpha` is not derived from commitments, it is read from the transaction that was already built.
pub fn extract_alphas(pczt: &Pczt) -> Result<Vec<[u8; 32]>, CreateError> {
    let verifier = Verifier::new(pczt.clone());
    let mut alphas = Vec::new();
    verifier
        .with_ironwood::<(), _>(|bundle| {
            for action in bundle.actions() {
                let alpha = action.spend().alpha().ok_or(pczt::roles::verifier::OrchardError::Custom(()))?;
                // The scalar type belongs to orchard's `pasta_curves`, which is not re-exported;
                // `PrimeField` is in scope so `to_repr` resolves without naming it.
                alphas.push(alpha.to_repr());
            }
            Ok(())
        })
        .map_err(|_| CreateError::Unreadable)?;
    Ok(alphas)
}

/// The shielded sighash of a PCZT, recomputed by the Signer role.
pub fn shielded_sighash(pczt: Pczt) -> Result<[u8; 32], CreateError> {
    Signer::new(pczt).and_then(|signer| signer.shielded_sighash()).map_err(|_| CreateError::Unreadable)
}

/// Turn a proven PCZT into what the coordinator sends and what it keeps.
///
/// Fails if stripping changes the sighash — that would mean the signer authorizes one transaction
/// and the network sees another.
pub fn prepare(proven: Pczt) -> Result<Prepared, CreateError> {
    pczt_signer_core::check(&pczt_signer_core::PcztShape::of(&proven)).map_err(|_| CreateError::Unreadable)?;
    let sighash = shielded_sighash(proven.clone())?;
    let alphas = extract_alphas(&proven)?;
    let proven_len = proven.clone().serialize().map_err(|_| CreateError::Proving)?.len();

    let stripped = strip_proofs(proven.clone());
    let transport = stripped.clone().serialize().map_err(|_| CreateError::Proving)?;

    let stripped_sighash = shielded_sighash(stripped)?;
    if stripped_sighash != sighash {
        return Err(CreateError::Unreadable);
    }

    Ok(Prepared {
        transport_len: transport.len(),
        transport,
        kept: proven,
        sighash,
        alphas,
        proven_len,
    })
}

/// Parse a `ak ‖ nk ‖ rivk` blob into an Orchard FVK.
pub fn fvk_from_bytes(fvk: &[u8; 96]) -> Result<FullViewingKey, CreateError> {
    FullViewingKey::from_bytes(fvk).ok_or(CreateError::InvalidViewingKey)
}

/// How many QR frames a payload needs at a given frame size, rounded up.
pub fn frames(len: usize, frame_size: usize) -> usize {
    if frame_size == 0 {
        return 0;
    }
    len.div_ceil(frame_size)
}

/// Synthetic transaction construction for tests.
///
/// Real note selection, fee calculation and change management belong to the wallet; this exists so
/// that the coordinator and signer tiers can be exercised against a real PCZT without a wallet
/// database.
#[cfg(feature = "test-fixtures")]
pub mod fixture {
    use orchard::keys::{FullViewingKey, Scope};
    use orchard::note::{NoteVersion, RandomSeed, Rho};
    use orchard::tree::{MerkleHashOrchard, MerklePath};
    use orchard::{Note, ValuePool};
    use pczt::roles::creator::Creator;
    use pczt::roles::io_finalizer::IoFinalizer;
    use pczt::Pczt;
    use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
    use zcash_primitives::transaction::fees::zip317;
    use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};
    use zcash_protocol::memo::MemoBytes;
    use zcash_protocol::value::Zatoshis;

    /// One Ironwood spend of `spend_value`, paying `pay_value` back to the same address.
    ///
    /// Uses unpadded bundling so the transaction contains exactly one action, which keeps the
    /// arithmetic in tests obvious.
    pub fn ironwood_pczt<R: rand::Rng + rand::CryptoRng>(fvk_bytes: &[u8; 96], pool: ValuePool, spend_value: u64, pay_value: u64, rng: R) -> Option<Pczt> {
        let network = Network::TestNetwork;
        let target_height = network.activation_height(NetworkUpgrade::Nu6_3)? + 1;
        let recipient = FullViewingKey::from_bytes(fvk_bytes)?.address_at(0u32, Scope::External);
        transfer_pczt(network, target_height, fvk_bytes, pool, recipient, spend_value, pay_value, None, rng).map(|p| p.0)
    }

    pub fn transfer_pczt<P: Parameters, R: rand::Rng + rand::CryptoRng>(
        network: P,
        target_height: zcash_protocol::consensus::BlockHeight,
        fvk_bytes: &[u8; 96],
        pool: ValuePool,
        destination: orchard::Address,
        spend_value: u64,
        pay_value: u64,
        second_spend_as_change: Option<u64>,
        rng: R,
    ) -> Option<(Pczt, Vec<[u8; 32]>)> {
        let fvk = FullViewingKey::from_bytes(fvk_bytes)?;
        let recipient = fvk.address_at(0u32, Scope::External);

        let rho = Rho::from_bytes(&[1u8; 32]).into_option()?;
        let rseed = (0u8..=255).find_map(|byte| RandomSeed::from_bytes([byte; 32], &rho).into_option())?;
        let version = if pool == ValuePool::Orchard { NoteVersion::V2 } else { NoteVersion::V3 };
        let note = Note::from_parts(recipient, orchard::value::NoteValue::from_raw(spend_value), rho, rseed, version).into_option()?;
        let mut nullifiers = vec![note.nullifier(&fvk).to_bytes()];

        let zero = MerkleHashOrchard::from_bytes(&[0; 32]).into_option()?;
        let mut siblings = [zero; 32];
        let second = if let Some(value) = second_spend_as_change {
            let rho = Rho::from_bytes(&[2; 32]).into_option()?;
            let seed = RandomSeed::from_bytes([3; 32], &rho).into_option()?;
            let other = Note::from_parts(recipient, orchard::value::NoteValue::from_raw(value), rho, seed, version).into_option()?;
            nullifiers.push(other.nullifier(&fvk).to_bytes());
            let mut path = [zero; 32];
            path[0] = MerkleHashOrchard::from_cmx(&note.commitment().into());
            siblings[0] = MerkleHashOrchard::from_cmx(&other.commitment().into());
            Some((other, MerklePath::from_parts(1, path), value))
        } else {
            None
        };
        let merkle_path = MerklePath::from_parts(0, siblings);
        let anchor = merkle_path.root(note.commitment().into());

        let v7 = network.is_nu_active(NetworkUpgrade::Nu8, target_height);
        let mut builder = Builder::new(
            network,
            target_height,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: (pool == ValuePool::Orchard).then_some(anchor),
                ironwood_anchor: Some(anchor),
                orchard_padding: BundlePadding {
                    bundle_required: false,
                    pad_to_minimum: Some(1),
                },
                ironwood_padding: BundlePadding {
                    bundle_required: true,
                    pad_to_minimum: Some(1),
                },
            },
        );
        if v7 {
            builder
                .propose_version::<std::convert::Infallible>(zcash_primitives::transaction::TxVersion::V7)
                .ok()?;
        }
        match pool {
            ValuePool::Orchard => {
                builder.add_orchard_spend::<zip317::FeeRule>(fvk.clone(), note, merkle_path).ok()?;
            }
            ValuePool::Ironwood => {
                builder.add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), note, merkle_path).ok()?;
                if let Some((other, path, change)) = second {
                    builder.add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), other, path).ok()?;
                    builder
                        .add_ironwood_output::<zip317::FeeRule>(
                            Some(fvk.to_ovk(Scope::Internal)),
                            fvk.address_at(0u32, Scope::Internal),
                            Zatoshis::const_from_u64(change),
                            MemoBytes::empty(),
                        )
                        .ok()?;
                }
            }
        }
        builder
            .add_ironwood_output::<zip317::FeeRule>(
                Some(fvk.to_ovk(Scope::External)),
                destination,
                Zatoshis::const_from_u64(pay_value),
                MemoBytes::empty(),
            )
            .ok()?;

        let parts = builder.build_for_pczt(rng, &zip317::FeeRule::standard()).ok()?;
        let creator = Creator::build_from_parts(parts.pczt_parts)?;
        Some((IoFinalizer::new(creator).finalize_io(rand::rng()).ok()?, nullifiers))
    }
}
