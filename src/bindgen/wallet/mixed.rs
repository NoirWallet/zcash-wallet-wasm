use super::*;
pub(super) use crate::bindgen::bonsai::multisig::payment::mixed::{MixedVaultPayment, MixedVaultProposal};
use zcash_client_backend::data_api::{
    Account, MaxSpendMode, TargetValue, WalletCommitmentTrees,
    locking::{LockFilter, LockedInputPolicy},
};
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

type Db = MemoryWalletDb<Network>;

pub(super) struct Selection {
    account: AccountId,
    fvk: orchard::keys::FullViewingKey,
    policy: ConfirmationsPolicy,
}

struct Selected {
    nf: [u8; 32],
    note: orchard::Note,
    position: u32,
}

impl Selection {
    pub fn new(id: u32, fvk: &[u8], policy: ConfirmationsPolicy) -> Result<Self, Error> {
        let fvk = orchard::keys::FullViewingKey::from_bytes(fvk.try_into().map_err(|_| Error::InvalidAddress)?).ok_or(Error::InvalidAddress)?;
        Ok(Self {
            account: id.into(),
            fvk,
            policy,
        })
    }

    fn notes(&self, db: &Db, height: u32) -> Result<Vec<Selected>, Error> {
        let account = db.get_account(self.account)?.ok_or(Error::BonsaiQuoteChanged)?;
        if account.source().key_source() != Some("frost-zip2005")
            || account
                .ufvk()
                .and_then(|key| key.orchard())
                .is_none_or(|key| key.to_bytes() != self.fvk.to_bytes())
            || db.chain_height()? != Some(height.into())
        {
            return Err(Error::BonsaiQuoteChanged);
        }
        let funds = db.select_spendable_notes(
            self.account,
            TargetValue::AllFunds(MaxSpendMode::MaxSpendable),
            &[ShieldedPool::Ironwood],
            BlockHeight::from_u32(height.checked_add(1).ok_or(Error::BonsaiQuoteChanged)?).into(),
            self.policy,
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )?;
        funds
            .ironwood()
            .iter()
            .map(|entry| {
                let note = *entry.note();
                Ok(Selected {
                    nf: note.nullifier(&self.fvk).to_bytes(),
                    note,
                    position: u32::try_from(u64::from(entry.note_commitment_tree_position())).map_err(|_| Error::BonsaiQuoteChanged)?,
                })
            })
            .collect()
    }

    pub fn available(&self, db: &Db, height: u32) -> Result<BindingValue, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Available {
            nullifier: String,
            value_zats: String,
        }
        let result: Vec<_> = self
            .notes(db, height)?
            .into_iter()
            .map(|s| Available {
                nullifier: hex::encode(s.nf),
                value_zats: s.note.value().inner().to_string(),
            })
            .collect();
        Ok(crate::bindgen::value::to_value(&result)?)
    }

    pub fn add_notes(&self, db: &mut Db, payment: &mut MixedVaultPayment, selected: &[u8]) -> Result<(), Error> {
        let height = db.chain_height()?.ok_or(Error::IronwoodAnchorUnavailable)?;
        let available = self.notes(db, u32::from(height))?;
        let (_, anchor) = db
            .get_target_and_anchor_heights(self.policy.untrusted())?
            .ok_or(Error::IronwoodAnchorUnavailable)?;
        for nf in selected.chunks(32) {
            let input = available.iter().find(|s| s.nf == nf).ok_or(Error::BonsaiQuoteChanged)?;
            let path = db
                .with_ironwood_tree_mut(|tree| tree.witness_at_checkpoint_id_caching(u64::from(input.position).into(), &anchor))
                .map_err(|_| Error::IronwoodAnchorUnavailable)?
                .flatten()
                .ok_or(Error::IronwoodAnchorUnavailable)?;
            let nodes: Vec<_> = path.path_elems().iter().flat_map(|node| node.to_bytes()).collect();
            let n = input.note;
            let added = payment.add_note(
                &n.recipient().to_raw_address_bytes(),
                n.value().inner(),
                &n.rho().to_bytes(),
                n.rseed().as_bytes(),
                input.position,
                &nodes,
            )?;
            if added != nf {
                return Err(Error::BonsaiQuoteChanged);
            }
        }
        Ok(())
    }

    pub fn check(&self, db: &mut Db, height: u32, hash: &str, selected: &[[u8; 32]], anchor: [u8; 32]) -> Result<(), Error> {
        let available = self.notes(db, height)?;
        if db.block_metadata(height.into())?.is_none_or(|block| hex::encode(block.block_hash().0) != hash)
            || selected.iter().any(|nf| !available.iter().any(|s| &s.nf == nf))
        {
            return Err(Error::BonsaiQuoteChanged);
        }
        if selected.is_empty() && anchor == orchard::Anchor::empty_tree().to_bytes() {
            return Ok(());
        }
        for h in (height.saturating_sub(PRUNING_DEPTH as u32 - 1)..=height).rev() {
            let root = db
                .with_ironwood_tree_mut(|tree| tree.root_at_checkpoint_id(&h.into()))
                .map_err(|_| Error::IronwoodAnchorUnavailable)?
                .flatten();
            if root.is_some_and(|root| root.to_bytes() == anchor) {
                return Ok(());
            }
        }
        Err(Error::IronwoodAnchorUnavailable)
    }
}
