use super::{
    AccountId, Error, NetworkUpgrade, PQ_THRESHOLD_SCRIPT_TYPE, Parameters, PqKeyIndex, PqProfile, PqPublicKey, SecretVec, SeedFingerprint, SeedPqSigner,
    TEST_NETWORK, bonsai, failed, invalid,
};
use secrecy::{ExposeSecret, Zeroize};
use zakura_pq_keys::{
    CONTEXT_STRING, PqKeyPolicy, PqPublicKeyRecord, PqSignRequest, PqSignature, PqSigner, PqSignerCapabilities, PqThresholdSigner, THRESHOLD_ZIP_NUMBER,
};
use zip32::{
    ChildIndex,
    registered::{PathElement, cryptovalue_from_subpath},
};

// The pinned threshold helper predates the external branch in ZIP 48 revision 1.
// Keep the origin we disclose and the path we derive in lockstep.
pub(super) fn path(account: AccountId, index: PqKeyIndex) -> [u32; 5] {
    [1, account.into(), PQ_THRESHOLD_SCRIPT_TYPE, 0, index.index()]
}

pub(super) fn derive(seed: &SecretVec<u8>, account: AccountId, profile: PqProfile, index: PqKeyIndex) -> Result<bonsai::SigningKey, Error> {
    let tag = [1, profile.code()];
    let mut elements = path(account, index).map(|i| PathElement::new(ChildIndex::hardened(i), &[]));
    elements[4] = PathElement::new(ChildIndex::hardened(index.index()), &tag);
    let mut material = cryptovalue_from_subpath(CONTEXT_STRING, seed.expose_secret(), THRESHOLD_ZIP_NUMBER, &elements).map_err(|_| invalid())?;
    let mode = match profile {
        PqProfile::Regular => bonsai::KeyMode::Regular,
        PqProfile::HighVolume => bonsai::KeyMode::Custody,
    };
    let key = bonsai::SigningKey::from_seed(
        mode,
        material[..bonsai::SEED_BYTES].try_into().expect("ZIP 32 cryptovalue covers the Bonsai seed"),
    );
    material.zeroize();
    Ok(key)
}

pub(super) struct VaultSigner<'a> {
    seed: &'a SecretVec<u8>,
    single: SeedPqSigner<'a>,
}

pub(super) fn signer(seed: &SecretVec<u8>) -> Result<VaultSigner<'_>, Error> {
    let height = TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).ok_or(Error::BonsaiActivationUnknown)?;
    let single = SeedPqSigner::new(seed, &TEST_NETWORK, height).map_err(failed)?;
    Ok(VaultSigner { seed, single })
}

impl PqSigner for VaultSigner<'_> {
    type Error = Error;

    fn capabilities(&self) -> PqSignerCapabilities {
        self.single.capabilities()
    }

    fn keygen_public(&mut self, account: AccountId, policy: PqKeyPolicy, indices: std::ops::Range<PqKeyIndex>) -> Result<Vec<PqPublicKeyRecord>, Error> {
        self.single.keygen_public(account, policy, indices).map_err(failed)
    }

    fn sign(&mut self, requests: &[PqSignRequest]) -> Result<Vec<PqSignature>, Error> {
        self.single.sign(requests).map_err(failed)
    }
}

impl PqThresholdSigner for VaultSigner<'_> {
    fn provision_threshold_keys(
        &mut self,
        account: AccountId,
        profile: PqProfile,
        start: PqKeyIndex,
        count: usize,
    ) -> Result<(SeedFingerprint, Vec<PqPublicKey>), Error> {
        if count == 0 || count > SeedPqSigner::MAX_KEYGEN_BATCH.get() || start.index() + count as u32 > 1 << 31 {
            return Err(invalid());
        }
        let fingerprint = SeedFingerprint::from_seed(self.seed.expose_secret()).ok_or_else(invalid)?;
        let keys = (start.index()..start.index() + count as u32)
            .map(|index| derive(self.seed, account, profile, PqKeyIndex::new(index).ok_or_else(invalid)?).map(|key| key.public_key()))
            .collect::<Result<_, _>>()?;
        Ok((fingerprint, keys))
    }
}
