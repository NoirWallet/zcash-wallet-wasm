//! The signing session: coordinator and signer entry points.

use super::*;
use pczt_signer_core::{review_transfer, ReviewedTransfer, TransferIntent, TransferKind};

fn fixed<const N: usize>(bytes: &[u8]) -> Result<[u8; N], JsError> {
    bytes.try_into().map_err(|_| JsError::new(&format!("expected {N} bytes")))
}

/// Construct from local selections, never by copying the coordinator's claimed intent.
#[wasm_bindgen]
pub struct VaultIntent {
    intent: TransferIntent,
}

#[wasm_bindgen]
impl VaultIntent {
    #[wasm_bindgen(constructor)]
    pub fn new(
        mainnet: bool,
        tx_version: u32,
        branch_id: u32,
        expiry_height: u32,
        nullifiers: &[u8],
        receiver: &[u8],
        amount: u64,
        fee: u64,
    ) -> Result<Self, JsError> {
        use zcash_protocol::consensus::Network;
        Ok(Self {
            intent: TransferIntent {
                network: if mainnet { Network::MainNetwork } else { Network::TestNetwork },
                tx_version,
                branch_id,
                expiry_height,
                nullifiers: nullifiers.chunks(32).map(fixed).collect::<Result<_, _>>()?,
                receiver: fixed(receiver)?,
                amount,
                fee,
                kind: TransferKind::Payment {
                    memo: Box::new([0; 512]),
                    change: None,
                },
            },
        })
    }

    pub fn review_migration(
        mut self,
        pczt: &[u8],
        source_fvk: &[u8],
        target_fvk: &[u8],
        trusted_fingerprint: &[u8],
        diversifier_index: u32,
    ) -> Result<VaultApproval, JsError> {
        self.intent.kind = TransferKind::Migration {
            target_fvk: fixed(target_fvk)?,
            trusted_fingerprint: fixed(trusted_fingerprint)?,
            diversifier_index,
        };
        self.review(pczt, source_fvk)
    }

    pub fn review_payment(mut self, pczt: &[u8], source_fvk: &[u8], memo: &[u8], change_receiver: &[u8], change_amount: u64) -> Result<VaultApproval, JsError> {
        let change = if change_receiver.is_empty() && change_amount == 0 {
            None
        } else {
            Some((fixed(change_receiver)?, change_amount))
        };
        self.intent.kind = TransferKind::Payment {
            memo: Box::new(fixed(memo)?),
            change,
        };
        self.review(pczt, source_fvk)
    }

    fn review(self, bytes: &[u8], fvk: &[u8]) -> Result<VaultApproval, JsError> {
        let pczt = pczt::Pczt::parse(bytes).map_err(err)?;
        let reviewed = review_transfer(&pczt, &fixed(fvk)?, &self.intent).map_err(err)?;
        Ok(VaultApproval { reviewed })
    }
}

#[wasm_bindgen]
pub struct VaultApproval {
    reviewed: ReviewedTransfer,
}

#[wasm_bindgen]
impl VaultApproval {
    pub fn coordinator(&self, session_id: &[u8], participants: u16, threshold: u16, signers: &[u8], public_key_package: &[u8]) -> Result<Coordinator, JsError> {
        let cfg = SessionConfig::for_roster(fixed(session_id)?, participants, threshold, signers.to_vec()).map_err(err)?;
        Coordinator::from_review(cfg, public_key_package, self.reviewed.authorization())
    }

    pub fn signer(&self, session_id: &[u8], my_slot: u8, participants: u16, threshold: u16, signers: &[u8], key_package: &[u8]) -> Result<Signer, JsError> {
        let cfg = SessionConfig::for_roster(fixed(session_id)?, participants, threshold, signers.to_vec()).map_err(err)?;
        Signer::from_review(cfg, my_slot, key_package, self.reviewed.authorization())
    }

    pub fn apply_signatures(&self, kept: &[u8], signatures: &[u8]) -> Result<js_sys::Uint8Array, JsError> {
        let signatures = signatures.chunks(64).map(fixed).collect::<Result<Vec<_>, _>>()?;
        let signed = self
            .reviewed
            .apply_signatures(pczt::Pczt::parse(kept).map_err(err)?, &signatures)
            .map_err(err)?;
        Ok(to_js_bytes(&signed.serialize().map_err(|_| JsError::new("cannot encode signed PCZT"))?))
    }
}

/// Coordinator side of a signing session.
#[wasm_bindgen]
pub struct Coordinator {
    inner: CoordinatorSession,
}

impl Coordinator {
    pub fn from_review(cfg: SessionConfig, public: &[u8], auth: &frost_vault_core::session::Authorization) -> Result<Self, JsError> {
        let keys = PublicKeyPackage::deserialize(public).map_err(err)?;
        let inner = CoordinatorSession::new_bound(cfg, keys, auth.clone()).map_err(err)?;
        Ok(Self { inner })
    }
}

impl Signer {
    pub fn from_review(cfg: SessionConfig, slot: u8, key: &[u8], auth: &frost_vault_core::session::Authorization) -> Result<Self, JsError> {
        let key_package = KeyPackage::deserialize(key).map_err(err)?;
        let inner = SignerSession::new_bound(cfg, slot, &key_package, auth.clone()).map_err(err)?;
        Ok(Self { inner, key_package })
    }
}

#[wasm_bindgen]
impl Coordinator {
    /// `signers` is the selected roster slots (length must equal the threshold).
    #[wasm_bindgen(constructor)]
    pub fn new(
        session_id: &[u8],
        participants: u16,
        threshold: u16,
        signers: &[u8],
        actions: usize,
        public_key_package: &[u8],
    ) -> Result<Coordinator, JsError> {
        let session_id: [u8; 16] = session_id.try_into().map_err(|_| JsError::new("session_id must be 16 bytes"))?;
        let mut identifiers = BTreeMap::new();
        for slot in 0..participants {
            identifiers.insert(slot as u8, threshold::slot_identifier(slot as u8).map_err(err)?);
        }
        let config = SessionConfig {
            session_id,
            participants,
            threshold,
            signers: signers.to_vec(),
            identifiers,
        };
        let pubkeys = PublicKeyPackage::deserialize(public_key_package).map_err(err)?;
        let inner = CoordinatorSession::new(config, pubkeys, actions).map_err(err)?;
        Ok(Self { inner })
    }

    /// The whole `SIGN_INIT` batch: `[[slot, envelope], ...]`. One call, because the session moves to
    /// `InitSent` as a whole.
    pub fn init_all(&mut self) -> Result<js_sys::Array, JsError> {
        let envelopes = self.inner.init().map_err(err)?;
        Ok(slot_and_bytes(envelopes))
    }

    /// Collect a `SIGN_COMMITMENTS` envelope from a signer.
    pub fn accept_commitments(&mut self, envelope: &[u8]) -> Result<(), JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        self.inner.on_commitments(&env).map_err(err)
    }

    pub fn prepare_bound_payload(&mut self) -> Result<(), JsError> {
        self.inner.prepare_bound_payload().map_err(err)
    }

    /// Hand over the sighash and per-action alphas read from the built transaction.
    pub fn prepare_payload(&mut self, sighash: &[u8], alphas: &[u8]) -> Result<(), JsError> {
        let sighash: [u8; 32] = sighash.try_into().map_err(|_| JsError::new("sighash must be 32 bytes"))?;
        if alphas.len() % 32 != 0 {
            return Err(JsError::new("alphas must be a multiple of 32 bytes"));
        }
        let alphas: Vec<[u8; 32]> = alphas.chunks_exact(32).map(|c| c.try_into().expect("chunk size checked")).collect();
        self.inner.prepare_payload(sighash, alphas).map_err(err)
    }

    /// The whole `SIGN_PAYLOAD` batch: `[[slot, envelope], ...]`.
    pub fn payloads(&mut self) -> Result<js_sys::Array, JsError> {
        let envelopes = self.inner.payloads().map_err(err)?;
        Ok(slot_and_bytes(envelopes))
    }

    /// Collect a `SIGN_SHARE` envelope.
    pub fn accept_share(&mut self, envelope: &[u8]) -> Result<(), JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        self.inner.on_share(&env).map_err(err)
    }

    /// Aggregate once every signer has returned every share. Returns the signatures, 64 bytes each.
    pub fn aggregate(&mut self) -> Result<js_sys::Uint8Array, JsError> {
        let signatures = self.inner.aggregate().map_err(err)?;
        let mut flat = Vec::with_capacity(signatures.len() * 64);
        for signature in &signatures {
            flat.extend_from_slice(signature);
        }
        Ok(to_js_bytes(&flat))
    }

    pub fn phase(&self) -> String {
        format!("{:?}", self.inner.phase())
    }

    pub fn actions(&self) -> usize {
        self.inner.actions()
    }

    /// Accept a signer's refusal. The session ends; one signer out means this selection no longer reaches
    /// the threshold.
    pub fn accept_reject(&mut self, envelope: &[u8]) -> Result<js_sys::Array, JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        let (sender, code, note) = self.inner.on_reject(&env).map_err(err)?;
        let out = js_sys::Array::new();
        out.push(&JsValue::from(sender));
        out.push(&JsValue::from(code.to_byte()));
        out.push(&JsValue::from(note));
        Ok(out)
    }

    /// Report the outcome to every signer after aggregation.
    ///
    /// `status`: 0 = broadcasted (then `txid` is required), 1 = failed. Returns `[[slot, envelope], ...]`.
    pub fn report_result(&mut self, status: u8, txid: Option<Vec<u8>>, note: &str) -> Result<js_sys::Array, JsError> {
        let status = ResultStatus::from_byte(status).ok_or_else(|| JsError::new("status must be 0 (broadcasted) or 1 (failed)"))?;
        let txid = match txid {
            Some(bytes) => Some(<[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| JsError::new("txid must be 32 bytes"))?),
            None => None,
        };
        let envelopes = self.inner.result(status, txid, note).map_err(err)?;
        Ok(slot_and_bytes(envelopes))
    }
}

/// Signer side of a signing session. Holds the key share and the nonces.
#[wasm_bindgen]
pub struct Signer {
    inner: SignerSession,
    key_package: KeyPackage,
}

#[wasm_bindgen]
impl Signer {
    #[wasm_bindgen(constructor)]
    pub fn new(session_id: &[u8], my_slot: u8, participants: u16, key_package: &[u8]) -> Result<Signer, JsError> {
        let session_id: [u8; 16] = session_id.try_into().map_err(|_| JsError::new("session_id must be 16 bytes"))?;
        let mut identifiers = BTreeMap::new();
        for slot in 0..participants {
            identifiers.insert(slot as u8, threshold::slot_identifier(slot as u8).map_err(err)?);
        }
        let key_package = KeyPackage::deserialize(key_package).map_err(err)?;
        Ok(Self {
            inner: SignerSession::new(session_id, my_slot, identifiers),
            key_package,
        })
    }

    /// Consume `SIGN_INIT`, produce the `SIGN_COMMITMENTS` envelope to send back.
    pub fn init(&mut self, envelope: &[u8]) -> Result<js_sys::Uint8Array, JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        let out = self.inner.on_init(&env, &self.key_package, &mut rng()).map_err(err)?;
        Ok(to_js_bytes(&out.encode()))
    }

    /// Consume `SIGN_PAYLOAD`. Returns `[sighash: Uint8Array, alphas: Uint8Array]` for the caller to
    /// verify against the PCZT **before** approving.
    pub fn payload(&mut self, envelope: &[u8]) -> Result<js_sys::Array, JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        let material = self.inner.on_payload(&env).map_err(err)?;
        let mut alphas = Vec::with_capacity(material.alphas.len() * 32);
        for alpha in &material.alphas {
            alphas.extend_from_slice(alpha);
        }
        let out = js_sys::Array::new();
        out.push(&to_js_bytes(&material.sighash));
        out.push(&to_js_bytes(&alphas));
        Ok(out)
    }

    /// Check a payload against the transfer reviewed by this device.
    pub fn bound_payload(&mut self, envelope: &[u8]) -> Result<(), JsError> {
        self.inner.on_bound_payload(&Envelope::decode(envelope).map_err(err)?).map_err(err)
    }

    /// Record that the user approved. Only after this can a share exist.
    pub fn approve(&mut self) -> Result<(), JsError> {
        self.inner.approve().map_err(err)
    }

    /// Produce the `SIGN_SHARE` envelope. Consumes the nonces.
    pub fn share(&mut self) -> Result<js_sys::Uint8Array, JsError> {
        let out = self.inner.share(&self.key_package).map_err(err)?;
        Ok(to_js_bytes(&out.encode()))
    }

    pub fn phase(&self) -> String {
        format!("{:?}", self.inner.phase())
    }

    /// Refuse to sign, and end the session. `code`: 1 = user declined, 2 = verification failed,
    /// 3 = malformed payload, 4 = expired.
    pub fn reject(&mut self, code: u8, note: &str) -> Result<js_sys::Uint8Array, JsError> {
        let code = RejectCode::from_byte(code).ok_or_else(|| JsError::new("code must be 1..=4"))?;
        let envelope = self.inner.reject(code, note).map_err(err)?;
        Ok(to_js_bytes(&envelope.encode()))
    }

    /// Accept the coordinator's outcome report: `[status, txid | null, note]`.
    pub fn on_result(&mut self, envelope: &[u8]) -> Result<js_sys::Array, JsError> {
        let env = Envelope::decode(envelope).map_err(err)?;
        let (status, txid, note) = self.inner.on_result(&env).map_err(err)?;
        let out = js_sys::Array::new();
        out.push(&JsValue::from(status.to_byte()));
        match txid {
            Some(bytes) => {
                out.push(&to_js_bytes(&bytes));
            }
            None => {
                out.push(&JsValue::NULL);
            }
        }
        out.push(&JsValue::from(note));
        Ok(out)
    }

    /// `"committed"` / `"consumed"` per action, so the host can persist the nonce state.
    pub fn nonce_states(&self) -> Vec<u8> {
        self.inner
            .nonce_states()
            .iter()
            .map(|s| match s {
                NonceState::Created => 0,
                NonceState::Committed => 1,
                NonceState::Consumed => 2,
                NonceState::Destroyed => 3,
            })
            .collect()
    }
}

/// Which signing phase a session is in, for logging.
#[wasm_bindgen]
pub fn signing_phases() -> js_sys::Array {
    let out = js_sys::Array::new();
    for phase in [
        SignPhase::Created,
        SignPhase::InitSent,
        SignPhase::CommitmentsCollected,
        SignPhase::PcztReady,
        SignPhase::Verifying,
        SignPhase::Approved,
        SignPhase::SharesCollected,
        SignPhase::Aggregated,
    ] {
        out.push(&JsValue::from(format!("{phase:?}")));
    }
    out
}
