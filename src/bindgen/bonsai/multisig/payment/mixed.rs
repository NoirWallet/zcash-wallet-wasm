//! Testnet v7 transfers between ZIP 48 and Ironwood. The full PCZT supplies both signers' digests.
use super::*;
use frost_vault_core::session::Authorization;
use pczt_signer_core::MemoReview;
use std::collections::BTreeSet;
use zakura_bonsai_orchard::{
    Address, Anchor, Note,
    keys::FullViewingKey,
    note::{NoteVersion, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use zakura_bonsai_protocol::memo::MemoBytes;

#[wasm_bindgen]
pub struct MixedVaultPayment {
    payment: BonsaiVaultPayment,
    fvk: [u8; 96],
    notes: Vec<(Note, MerklePath)>,
    anchor: Option<Anchor>,
}

#[wasm_bindgen]
pub struct MixedVaultProposal {
    pub(crate) inner: BonsaiVaultProposal,
    pub(crate) authorization: Authorization,
    pub(crate) nullifiers: Vec<[u8; 32]>,
    coordinator: bool,
    coins: Vec<zakura_bonsai_primitives::transaction::v7::PqTxOut>,
}

fn fixed<const N: usize>(value: &[u8]) -> Result<[u8; N], Error> {
    value.try_into().map_err(|_| invalid())
}

#[wasm_bindgen]
impl BonsaiVaultPayment {
    /// Use the FVK and fingerprint from the locally confirmed Ironwood descriptor.
    pub fn with_ironwood(self, fvk: &[u8], fingerprint: &[u8]) -> Result<MixedVaultPayment, Error> {
        let fvk = fixed(fvk)?;
        if vault_keyset::fingerprint_from_fvk(&fvk, zcash_protocol::consensus::Network::TestNetwork) != fingerprint
            || FullViewingKey::from_bytes(&fvk).is_none()
        {
            return Err(invalid());
        }
        Ok(MixedVaultPayment {
            payment: self,
            fvk,
            notes: vec![],
            anchor: None,
        })
    }
}

#[wasm_bindgen]
impl MixedVaultPayment {
    /// Add a locally selected V3 note with a 32-level authentication path, leaf first.
    pub fn add_note(&mut self, address: &[u8], amount: u64, rho: &[u8], seed: &[u8], position: u32, path: &[u8]) -> Result<Vec<u8>, Error> {
        if amount == 0 || self.notes.len() >= frost_vault_core::session::MAX_ACTIONS || path.len() != 32 * 32 {
            return Err(invalid());
        }
        let fvk = FullViewingKey::from_bytes(&self.fvk).ok_or_else(invalid)?;
        let address = Address::from_raw_address_bytes(&fixed(address)?).into_option().ok_or_else(invalid)?;
        fvk.scope_for_address(&address).ok_or_else(invalid)?;
        let rho = Rho::from_bytes(&fixed(rho)?).into_option().ok_or_else(invalid)?;
        let seed = RandomSeed::from_bytes(fixed(seed)?, &rho).into_option().ok_or_else(invalid)?;
        let note = Note::from_parts(address, NoteValue::from_raw(amount), rho, seed, NoteVersion::V3)
            .into_option()
            .ok_or_else(invalid)?;
        let nodes = path
            .chunks_exact(32)
            .map(|node| MerkleHashOrchard::from_bytes(&fixed(node)?).into_option().ok_or_else(invalid))
            .collect::<Result<Vec<_>, _>>()?;
        let path = MerklePath::from_parts(position, nodes.try_into().map_err(|_| invalid())?);
        let root = path.root(note.commitment().into());
        let nf = note.nullifier(&fvk);
        if self.anchor.is_some_and(|a| a != root) || self.notes.iter().any(|(other, _)| other.nullifier(&fvk) == nf) {
            return Err(invalid());
        }
        self.anchor = Some(root);
        self.notes.push((note, path));
        Ok(nf.to_bytes().to_vec())
    }

    /// Specify each output explicitly. An empty destination and zero value omit that pool's output.
    pub fn prepare(self, target: u32, pq_address: &str, pq_amount: u64, ironwood_address: &[u8], ironwood_amount: u64) -> Result<MixedVaultProposal, Error> {
        let intent = Intent::new(target, pq_address, pq_amount, ironwood_address, ironwood_amount)?;
        let mut builder = Builder::new(
            TEST_NETWORK,
            target.into(),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(self.anchor.unwrap_or_else(Anchor::empty_tree)),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(intent.expiry.into());
        for (tx, output, index) in &self.payment.inputs {
            builder
                .add_transparent_pq_threshold_input::<Infallible>(
                    &self.payment.vault.script(index.index())?,
                    OutPoint::new(*tx.txid().as_ref(), *output),
                    spent_output(tx, *output)?,
                )
                .map_err(rejected)?;
        }
        let fvk = FullViewingKey::from_bytes(&self.fvk).ok_or_else(invalid)?;
        for (note, path) in &self.notes {
            builder.add_ironwood_spend::<Infallible>(fvk.clone(), *note, path.clone()).map_err(rejected)?;
        }
        if let Some((address, amount)) = intent.pq {
            builder
                .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &address, amount)
                .map_err(rejected)?;
        }
        if let Some((address, amount)) = intent.ironwood {
            builder
                .add_ironwood_output::<Infallible>(None, address, amount, MemoBytes::empty())
                .map_err(rejected)?;
        }
        let rule = pq_fee_rule(target);
        let fee = u64::from(builder.get_fee(&rule).map_err(rejected)?);
        let parts = builder.build_for_pczt(UnwrapErr(SysRng), &rule).map_err(rejected)?.pczt_parts;
        let mut pczt = Pczt::from_parts(parts, target.into()).map_err(rejected)?;
        pczt.finalize_io().map_err(rejected)?;
        let selected = self.notes.iter().flat_map(|(note, _)| note.nullifier(&fvk).to_bytes()).collect::<Vec<_>>();
        self.check(pczt, intent, &selected, fee, true)
    }

    /// A peer uses local funding transactions, selected nullifiers and destinations, never coordinator-supplied witnesses.
    pub fn review_request(
        self,
        request: &[u8],
        target: u32,
        nullifiers: &[u8],
        pq_address: &str,
        pq_amount: u64,
        ironwood_address: &[u8],
        ironwood_amount: u64,
        fee: u64,
    ) -> Result<MixedVaultProposal, Error> {
        if request.len() > 1 << 20 || !self.notes.is_empty() {
            return Err(invalid());
        }
        let intent = Intent::new(target, pq_address, pq_amount, ironwood_address, ironwood_amount)?;
        let pczt = Pczt::parse(request, &TEST_NETWORK, target.into()).map_err(rejected)?;
        let proposal = self.check(pczt, intent, nullifiers, fee, false)?;
        proposal.inner.check_request(request)?;
        Ok(proposal)
    }
}

struct Intent {
    expiry: u32,
    pq: Option<([u8; 32], Zatoshis)>,
    ironwood: Option<(Address, Zatoshis)>,
}

impl Intent {
    fn new(height: u32, address: &str, amount: u64, receiver: &[u8], value: u64) -> Result<Self, Error> {
        if BranchId::for_height(&TEST_NETWORK, height.into()) != BranchId::Nu8
            || address.is_empty() != (amount == 0)
            || receiver.is_empty() != (value == 0)
            || (amount == 0 && value == 0)
        {
            return Err(invalid());
        }
        let pq = if amount > 0 {
            let recipient = parse_receiver(Network::TestNetwork, address)?.receiver;
            Some((*recipient.commitment(), Zatoshis::from_u64(amount).map_err(rejected)?))
        } else {
            None
        };
        let ironwood = if value > 0 {
            Some((
                Address::from_raw_address_bytes(&fixed(receiver)?).into_option().ok_or_else(invalid)?,
                Zatoshis::from_u64(value).map_err(rejected)?,
            ))
        } else {
            None
        };
        Ok(Self {
            expiry: height.checked_add(NU8_DEFAULT_TX_EXPIRY_DELTA).ok_or_else(invalid)?,
            pq,
            ironwood,
        })
    }
}

impl MixedVaultPayment {
    fn check(self, pczt: Pczt, intent: Intent, selected: &[u8], fee: u64, coordinator: bool) -> Result<MixedVaultProposal, Error> {
        let global = pczt.global();
        let pq = pczt.pq_transparent();
        if global.expiry_height() != intent.expiry
            || global.fee() != fee
            || fee == 0
            || global.zip233_amount() != 0
            || pczt.tx_modifiable() != 0
            || !global.proprietary().is_empty()
            || pczt.lock_time().map_err(rejected)? != 0
            || pczt.has_sapling_or_orchard()
            || !pczt.transparent().inputs().is_empty()
            || !pczt.transparent().outputs().is_empty()
            || pq.inputs().len() != self.payment.inputs.len()
            || pq.outputs().len() != usize::from(intent.pq.is_some())
            || (pq.inputs().is_empty() && selected.is_empty())
            || (selected.is_empty() && intent.ironwood.is_none())
        {
            return Err(invalid());
        }
        pczt.check_value_balance().map_err(rejected)?;
        let mut funding = Vec::new();
        let mut indices = Vec::new();
        for ((tx, n, index), input) in self.payment.inputs.into_iter().zip(pq.inputs()) {
            if tx.txid().as_ref() != input.prevout_txid().as_ref()
                || n != input.prevout_index()
                || !input.partial_signatures().is_empty()
                || input.coin().commitment() != &self.payment.vault.commitment(index.index())?[..]
            {
                return Err(invalid());
            }
            funding.push(tx);
            indices.push(index);
        }
        pczt.verify_spent_coins(&funding).map_err(rejected)?;
        if let Some((address, amount)) = intent.pq {
            let output = pq.outputs()[0].txout();
            if output.commitment() != &address || output.value() != amount || output.parameters() != ParameterSet::Bonsai {
                return Err(invalid());
            }
        }
        let outputs = pczt.ironwood_outputs().map_err(rejected)?;
        if outputs.len() != usize::from(intent.ironwood.is_some()) || intent.ironwood.is_some_and(|(a, v)| outputs[0].recipient != a || outputs[0].value != v) {
            return Err(invalid());
        }
        let mut inner = BonsaiVaultProposal {
            vault: self.payment.vault,
            indices,
            change_index: None,
            pczt,
            ironwood_field: None,
        };
        let encoded = inner.pczt.serialize();
        let prefix = inner.prefix(false)?.bytes;
        let field = encoded.strip_prefix(prefix.as_slice()).ok_or_else(invalid)?;
        let (field, count) = pczt::orchard::Bundle::ironwood_signer_field(field).ok_or_else(invalid)?;
        if count > frost_vault_core::session::MAX_ACTIONS {
            return Err(invalid());
        }
        let digests = (0..count)
            .map(|i| inner.pczt.ironwood_sighash(i).map_err(rejected))
            .collect::<Result<Vec<_>, _>>()?;
        let (spends, outputs, actions) = pczt_signer_core::review::review_ironwood_v3(&field, &self.fvk, &digests).map_err(failed)?;
        if outputs
            .iter()
            .any(|o| o.value > 0 && !matches!(&o.memo, MemoReview::Read(m) if m.first() == Some(&0xf6) && m[1..].iter().all(|&v| v == 0)))
        {
            return Err(invalid());
        }
        let expected = selected.chunks(32).map(fixed::<32>).collect::<Result<BTreeSet<_>, _>>()?;
        if expected.len() * 32 != selected.len()
            || spends.len() != expected.len()
            || spends.iter().map(|s| s.nullifier).collect::<BTreeSet<_>>() != expected
            || actions.len() != spends.len()
        {
            return Err(invalid());
        }
        let header = inner.pczt.global();
        let authorization = Authorization {
            account: self.fvk,
            group: fixed(&self.fvk[..32])?,
            branch: header.consensus_branch_id(),
            coin_type: header.coin_type(),
            version: header.tx_version(),
            actions,
        };
        inner.ironwood_field = Some(field);
        let coins = inner.pczt.pq_transparent().inputs().iter().map(|i| *i.coin()).collect();
        Ok(MixedVaultProposal {
            inner,
            authorization,
            nullifiers: expected.into_iter().collect(),
            coordinator,
            coins,
        })
    }
}

impl MixedVaultProposal {
    pub fn authorization(&self) -> &Authorization {
        &self.authorization
    }
}

#[wasm_bindgen]
impl MixedVaultProposal {
    pub fn pczt_bytes(&self) -> Result<Vec<u8>, Error> {
        self.inner.pczt_bytes()
    }

    pub fn fee(&self) -> u64 {
        self.inner.fee()
    }

    pub fn nullifiers(&self) -> Vec<u8> {
        self.nullifiers.iter().flatten().copied().collect()
    }

    pub fn requires_bonsai(&self) -> bool {
        !self.inner.indices.is_empty()
    }

    pub fn policy_hash(&self) -> Vec<u8> {
        self.inner.vault.policy_hash()
    }

    pub fn own_slot(&self) -> usize {
        self.inner.vault.own_slot()
    }

    pub fn expiry_height(&self) -> u32 {
        self.inner.pczt.global().expiry_height()
    }

    /// Each aggregate signature is checked against the reviewed PCZT before proving.
    pub fn finalize(mut self, request: &[u8], frost: &[u8], first: Option<Vec<u8>>, second: Option<Vec<u8>>, third: Option<Vec<u8>>) -> Result<Vec<u8>, Error> {
        use zakura_bonsai_orchard::circuit::{OrchardCircuitVersion, ProvingKey};
        if !self.coordinator || frost.len() != self.authorization.actions.len() * 64 {
            return Err(invalid());
        }
        self.inner.check_request(request)?;
        let (slots, signatures) = match (self.requires_bonsai(), first, second, third) {
            (true, Some(a), Some(b), c) => self.inner.replies(&a, &b, c.as_deref())?,
            (false, None, None, None) => (vec![], vec![]),
            _ => return Err(invalid()),
        };
        for (action, bytes) in self.authorization.actions.iter().zip(frost.chunks_exact(64)) {
            let i = action.index as usize;
            if self.inner.pczt.ironwood_sighash(i).map_err(rejected)? != action.digest {
                return Err(invalid());
            }
            self.inner.pczt.apply_ironwood_signature(i, fixed(bytes)?).map_err(rejected)?;
        }
        let pk = ProvingKey::build(OrchardCircuitVersion::PostNu6_3).map_err(rejected)?;
        self.inner.pczt.prove(&pk).map_err(rejected)?;
        let raw = self.inner.finalize(&slots, &signatures)?;
        verify_final(&raw, &self.coins, &self.authorization)?;
        Ok(raw)
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
impl MixedVaultProposal {
    pub fn coordinator(&self, session_id: &[u8], signers: &[u8], public: &[u8]) -> Result<vault_wasm::Coordinator, wasm_bindgen::JsError> {
        vault_wasm::Coordinator::from_review(self.config(session_id, signers)?, public, &self.authorization)
    }

    pub fn signer(&self, session_id: &[u8], signers: &[u8], key: &[u8]) -> Result<vault_wasm::Signer, wasm_bindgen::JsError> {
        vault_wasm::Signer::from_review(self.config(session_id, signers)?, self.own_slot() as u8, key, &self.authorization)
    }

    pub async fn sign_pczt_with_store(
        self,
        phrase: &str,
        passphrase: &str,
        request: &[u8],
        fee: u64,
        stored: &[u8],
        persist: js_sys::Function,
    ) -> Result<Vec<u8>, Error> {
        if !self.requires_bonsai() {
            return Err(invalid());
        }
        self.inner.sign_with_checkpoint(phrase, passphrase, request, fee, stored, persist).await
    }
}

#[cfg(target_arch = "wasm32")]
impl MixedVaultProposal {
    fn config(&self, id: &[u8], signers: &[u8]) -> Result<frost_vault_core::session::SessionConfig, wasm_bindgen::JsError> {
        use wasm_bindgen::JsError;
        let id = id.try_into().map_err(|_| JsError::new("invalid session ID"))?;
        frost_vault_core::session::SessionConfig::for_roster(
            id,
            self.inner.vault.participants() as u16,
            self.inner.vault.threshold().into(),
            signers.to_vec(),
        )
        .map_err(|e| JsError::new(&e.to_string()))
    }
}

fn verify_final(raw: &[u8], coins: &[zakura_bonsai_primitives::transaction::v7::PqTxOut], auth: &Authorization) -> Result<(), Error> {
    use zakura_bonsai_orchard::{ValuePool, bundle::BatchValidator, circuit::VerifyingKey};
    use zakura_bonsai_primitives::transaction::{Authorization as TxAuth, Authorized, sighash::V7SignatureHashes, v7::ShieldedBundleType};
    struct Effects;
    impl TxAuth for Effects {
        type TransparentAuth = zakura_bonsai_transparent::bundle::EffectsOnly;
        type SaplingAuth = <Authorized as TxAuth>::SaplingAuth;
        type OrchardAuth = <Authorized as TxAuth>::OrchardAuth;
    }
    let tx = Transaction::read(raw, BranchId::Nu8).map_err(failed)?;
    if tx.transparent_bundle().is_some() {
        return Err(invalid());
    }
    let effects =
        tx.clone()
            .into_data()
            .map_bundles::<Effects>(|_| None, |sapling| sapling, |bundle| bundle, |pq| pq.map(|parts| parts.map_script_sigs(|_| ())));
    let digests = V7SignatureHashes::new(&effects, coins)
        .map_err(rejected)?
        .shielded_sighashes(ShieldedBundleType::Ironwood)
        .map_err(rejected)?;
    if auth
        .actions
        .iter()
        .any(|action| digests.spend_auth().get(action.index as usize) != Some(&action.digest))
    {
        return Err(invalid());
    }
    let bundle = tx.ironwood_bundle().ok_or_else(invalid)?;
    let vk = VerifyingKey::build(bundle.bundle_version().circuit_version());
    let mut validator = BatchValidator::new(&vk);
    validator
        .add_bundle(bundle, digests.into_orchard_digests(ValuePool::Ironwood).map_err(rejected)?)
        .map_err(rejected)?;
    if !validator.validate(UnwrapErr(SysRng)) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::bindgen::bonsai::multisig) fn exercise(alice: &BonsaiVault, carol: &BonsaiVault, raw: &[u8], recipient: &str) {
    use frost_vault_core::threshold;
    let dkg = threshold::run_dkg(2, 2, &mut rand_core::OsRng).unwrap();
    let group = dkg.group_verifying_key().unwrap();
    let (keys, _) = vault_keyset::VaultKeyset::derive_zip2005(&group, &[42; 32], zcash_protocol::consensus::Network::TestNetwork, 0).unwrap();
    let payment = |vault: &BonsaiVault| {
        let mut payment = vault.payment(&vault.policy_hash()).unwrap();
        payment.add_input(raw, 0, 0).unwrap();
        payment.with_ironwood(&keys.fvk, &keys.fingerprint).unwrap()
    };
    let mut builder = payment(alice);
    let nf = builder.add_note(&keys.raw_address, 700_000, &[2; 32], &[1; 32], 0, &[0; 1024]).unwrap();
    let height = 4_726_201;
    let proposal = builder.prepare(height, recipient, 1_378_000, &keys.raw_address, 300_000).unwrap();
    let request = proposal.pczt_bytes().unwrap();
    let fee = proposal.fee();
    let review = |amount, selected: &[u8]| payment(carol).review_request(&request, height, selected, recipient, amount, &keys.raw_address, 300_000, fee);
    assert!(review(1_378_001, &nf).is_err());
    assert!(review(1_378_000, &[3; 32]).is_err());
    let peer = review(1_378_000, &nf).unwrap();
    assert_eq!(peer.authorization.actions.len(), 1);
    assert_eq!(peer.authorization.actions[0].digest, proposal.authorization.actions[0].digest);
    let action = &peer.authorization.actions[0];
    let nonces: Vec<_> = dkg.key_packages.values().map(|key| threshold::commit(key, &mut rand_core::OsRng)).collect();
    let commits = nonces.iter().map(|n| (n.identifier, n.commitments)).collect();
    let shares = nonces
        .iter()
        .map(|n| {
            (
                n.identifier,
                threshold::sign_with_alpha(&n.nonces, &dkg.key_packages[&n.identifier], &commits, &action.digest, &action.alpha).unwrap(),
            )
        })
        .collect();
    let frost = threshold::aggregate_with_alpha(&dkg.pubkeys, &commits, &action.digest, &action.alpha, &shares).unwrap();
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let left = payment(alice)
        .review_request(&request, height, &nf, recipient, 1_378_000, &keys.raw_address, 300_000, fee)
        .unwrap();
    let a = left.inner.sign_pczt(phrase, "a", &request, fee, &[1]).unwrap();
    let c = peer.inner.sign_pczt(phrase, "c", &request, fee, &[1]).unwrap();
    let raw = proposal.finalize(&request, &frost, Some(a), Some(c), None).unwrap();
    assert!(Transaction::read(&raw[..], BranchId::Nu8).unwrap().ironwood_bundle().is_some());
}
