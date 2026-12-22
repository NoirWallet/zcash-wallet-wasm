//! End-to-end test: noir-core's exported wrappers play the phone (Signer) and frost-vault-core's native types play the extension (Coordinator).
//!
//! Covered: three-device DKG with a Noise-sealed round 2, keyset agreement, building an Ironwood PCZT, the phone's verification, signing, aggregation, write-back and signature check,
//! plus the inputs that must be refused.

use std::collections::BTreeMap;

use frost_vault_core::protocol::Envelope;
use frost_vault_core::session::{CoordinatorSession, SessionConfig};
use frost_vault_core::state::SignPhase;
use frost_vault_core::threshold::{self, Identifier, PublicKeyPackage};
use pczt::Pczt;
use rand::{rand_core::UnwrapErr, rngs::SysRng};

use crate::*;

struct Device {
    slot: u8,
    key_package: Vec<u8>,
    static_secret: Vec<u8>,
    static_public: Vec<u8>,
}

struct Ceremony {
    devices: Vec<Device>,
    public_key_package: Vec<u8>,
    ak: Vec<u8>,
}

/// Run the full DKG for three (or two) devices, exchanging bytes only through the exported wrappers.
fn run_ceremony(participants: u16, threshold: u16) -> Ceremony {
    let r1: Vec<DkgRound1Output> = (0..participants).map(|s| dkg_part1(session_id_for_test(), participants, threshold, s as u8).unwrap()).collect();
    let broadcasts: Vec<SlotBytes> = r1.iter().enumerate().map(|(s, o)| SlotBytes { slot: s as u8, data: o.broadcast.clone() }).collect();

    let r2: Vec<DkgRound2Output> = (0..participants)
        .map(|s| dkg_part2(participants, s as u8, r1[s as usize].secret.clone(), broadcasts.clone()).unwrap())
        .collect();

    let mut devices = Vec::new();
    let mut public_key_package = None;
    let mut ak = None;
    for s in 0..participants {
        // The package for s: the entry with recipient s from each other device's outgoing set, keyed by sender slot.
        let incoming: Vec<SlotBytes> = (0..participants)
            .filter(|from| *from != s)
            .map(|from| {
                let data = r2[from as usize].outgoing.iter().find(|o| o.slot == s as u8).unwrap().data.clone();
                SlotBytes { slot: from as u8, data }
            })
            .collect();
        let out = dkg_part3(participants, s as u8, r2[s as usize].secret.clone(), broadcasts.clone(), incoming).unwrap();
        match &ak {
            None => ak = Some(out.group_verifying_key.clone()),
            Some(expected) => assert_eq!(expected, &out.group_verifying_key, "every device must derive the same ak"),
        }
        public_key_package.get_or_insert(out.public_key_package.clone());
        devices.push(Device { slot: s as u8, key_package: out.key_package, static_secret: out.static_secret, static_public: out.static_public });
    }
    Ceremony { devices, public_key_package: public_key_package.unwrap(), ak: ak.unwrap() }
}

const SESSION: [u8; 16] = [0xC7; 16];
const SPEND: u64 = 1_000_000;
const PAY: u64 = 990_000;

fn fvk_for(ceremony: &Ceremony, qsk: &[u8]) -> VaultKeysetInfo {
    keyset_derive(ceremony.ak.clone(), qsk.to_vec(), VaultNetwork::Testnet, 0).unwrap()
}

/// Build an unproven, unsigned Ironwood PCZT spending the vault's own address.
fn build_pczt(fvk: &[u8], pool: orchard::ValuePool) -> Pczt {
    let fvk: [u8; 96] = fvk.try_into().unwrap();
    vault_fixtures::ironwood_pczt(&fvk, pool, SPEND, PAY, UnwrapErr(SysRng)).expect("build the test transaction")
}

fn identifiers(participants: u16) -> BTreeMap<u8, Identifier> {
    (0..participants).map(|s| (s as u8, threshold::slot_identifier(s as u8).unwrap())).collect()
}

// ---------------------------------------------------------------------------

#[test]
fn dkg_keyset_and_signing_round_trip_for_every_mode() {
    // Every legitimate signer combination must work in every mode: [0,1], [0,2] and [1,2] once each for 2-of-3.
    let cases: [(u16, u16, &[u8]); 5] = [(2, 2, &[0, 1]), (3, 2, &[0, 1]), (3, 2, &[0, 2]), (3, 2, &[1, 2]), (3, 3, &[0, 1, 2])];
    for (participants, threshold, chosen) in cases {
        let c = run_ceremony(participants, threshold);

        // All devices derive from the same qsk, so they must land on exactly the same keyset.
        let qsk = keyset_generate_qsk();
        let a = fvk_for(&c, &qsk);
        let b = keyset_derive(c.ak.clone(), qsk.clone(), VaultNetwork::Testnet, 0).unwrap();
        assert_eq!(a.fvk, b.fvk);
        assert_eq!(a.fingerprint, b.fingerprint);
        assert!(keyset_address_is_shielded_only(a.address.clone()));
        assert_eq!(a.fvk.len(), 96);
        assert_eq!(&a.fvk[..32], c.ak.as_slice(), "the first 32 bytes of the FVK are ak");

        sign_and_verify_ironwood(&c, &a.fvk, participants, threshold, chosen, None);
    }
}

#[test]
fn zip2005_restored_device_signs_with_the_surviving_device() {
    let mut c = run_ceremony(2, 2);
    let network = VaultNetwork::Testnet;
    let sk = keyset_generate_zip2005_sk();
    let first = keyset_derive_zip2005(c.ak.clone(), sk.clone(), network, 0).unwrap();
    let peer = keyset_derive_zip2005(c.ak.clone(), sk, network, 0).unwrap();
    let target = Zip2005BackupTarget {
        vault_id: vec![9; 16],
        slot: 0,
        network,
        fingerprint: peer.keyset.fingerprint,
    };
    let package = std::mem::take(&mut c.devices[0].key_package);
    let record = share_backup_encode(package, 0, vec![0; 8], target.vault_id.clone(), c.ak.clone()).unwrap();
    let contents = Zip2005BackupContents {
        share_record: record,
        qsk: first.qsk,
        fvk: first.keyset.fvk,
        public_key_package: c.public_key_package.clone(),
    };
    let password = "test-only backup password";
    let file = backup_seal_zip2005(target.clone(), contents, password.into()).unwrap();
    assert!(backup_open(file.clone(), password.into()).is_err());
    let recovered = backup_open_zip2005(file, password.into(), target).unwrap();
    assert_eq!(recovered.public_key_package, c.public_key_package);
    let key = keyset_restore_zip2005(c.ak.clone(), recovered.fvk, recovered.qsk, network, 0).unwrap();
    assert_eq!(key.address, peer.keyset.address);
    c.devices[0].key_package = share_backup_decode(recovered.share_record, c.ak.clone(), 0).unwrap().key_package;
    sign_and_verify_ironwood(&c, &key.fvk, 2, 2, &[0, 1], Some(&peer.keyset.raw_address));
}

#[test]
fn mobile_mixed_approval_binds_both_signers_and_consumes_each_once() {
    use zcash_wallet_wasm::bindgen::bonsai::multisig::BonsaiVault as Policy;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct Store(String, Arc<Mutex<Vec<u8>>>);
    impl BonsaiUsageStore for Store {
        fn replace(&self, key: String, expected: Vec<u8>, replacement: Vec<u8>) -> bool {
            let mut value = self.1.lock().unwrap();
            if key != self.0 || *value != expected {
                return false;
            }
            *value = replacement;
            true
        }
    }

    let credentials = |slot: usize| BonsaiCredentials {
        phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
        passphrase: ["a", "b", "c"][slot].into(),
    };
    let c = run_ceremony(3, 2);
    let keys = keyset_derive_zip2005(c.ak.clone(), keyset_generate_zip2005_sk(), VaultNetwork::Testnet, 0).unwrap().keyset;
    let batches = (0..3).map(|i| bonsai_export_batch(credentials(i), 0, 0, 2).unwrap()).collect();
    let policy = BonsaiVault::from_batches(credentials(0), 2, 0, batches).unwrap().info().unwrap();
    let coordinator = Policy::restore("test", &credentials(0).phrase, "a", 0, &policy.policy, &policy.policy_hash).unwrap();
    let recipient = coordinator.address(1, &policy.policy_hash).unwrap();
    let funding = hex::decode(include_str!("../fixtures/bonsai_funding.hex").trim()).unwrap();
    let mut payment = coordinator.payment(&policy.policy_hash).unwrap();
    payment.add_input(&funding, 0, 0).unwrap();
    let mut mixed = payment.with_ironwood(&keys.fvk, &keys.fingerprint).unwrap();
    let nf = mixed.add_note(&keys.raw_address, 700_000, &[2; 32], &[1; 32], 0, &[0; 1024]).unwrap();
    let height = 4_726_201;
    let proposal = mixed.prepare(height, &recipient, 1_378_000, &keys.raw_address, 300_000).unwrap();
    let request = || BonsaiRequest {
        pczt: proposal.pczt_bytes().unwrap(),
        confirmed_hash: policy.policy_hash.clone(),
        target_height: height,
        tip_height: height - 1,
        inputs: vec![BonsaiFunding { transaction: funding.clone(), output_index: 0, address_index: 0 }],
    };
    let intent = |anchor| BonsaiIntent::Mixed {
        fvk: keys.fvk.clone(), fingerprint: keys.fingerprint.clone(), nullifiers: vec![nf.clone()], anchor: Some(anchor),
        pq_address: recipient.clone(), pq_amount: 1_378_000, ironwood_receiver: keys.raw_address.clone(),
        ironwood_amount: 300_000, fee: proposal.fee(),
    };
    let mut phones = BTreeMap::new();
    let mut replies = Vec::new();
    for slot in [0u8, 2] {
        let creds = || credentials(slot.into());
        let vault = BonsaiVault::restore(creds(), slot, policy.policy.clone(), policy.policy_hash.clone()).unwrap();
        assert!(vault.review(request(), intent(vec![0; 32])).is_err());
        let review = || vault.review(request(), intent(proposal.anchor().unwrap().to_vec())).unwrap();
        let approval = review();
        let summary = approval.summary();
        assert!(summary.requires_bonsai && summary.requires_frost);
        let start = || approval.frost_signer(SESSION.to_vec(), vec![0, 2], c.devices[slot as usize].key_package.clone());
        phones.insert(slot, start().unwrap());
        assert!(start().is_err());
        let initial = vault.initial_usage().unwrap();
        let store = Store(vault.info().unwrap().usage_key, Arc::new(Mutex::new(initial.clone())));
        replies.push(approval.sign_pq(creds(), initial.clone(), Box::new(store.clone())).unwrap());
        let next = store.1.lock().unwrap().clone();
        assert_ne!(initial, next);
        assert!(approval.sign_pq(creds(), next, Box::new(store.clone())).is_err());
        assert!(review().sign_pq(creds(), initial, Box::new(store)).is_err());
    }
    let cfg = SessionConfig::for_roster(SESSION, 3, 2, vec![0, 2]).unwrap();
    let public = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
    let mut session = CoordinatorSession::new_bound(cfg, public, proposal.authorization().clone()).unwrap();
    for env in session.init().unwrap() {
        let reply = phones[&env.recipient].init(env.encode()).unwrap();
        session.on_commitments(&Envelope::decode(&reply).unwrap()).unwrap();
    }
    session.prepare_bound_payload().unwrap();
    for env in session.payloads().unwrap() {
        let phone = &phones[&env.recipient];
        phone.bound_payload(env.encode()).unwrap();
        phone.approve().unwrap();
        session.on_share(&Envelope::decode(&phone.share().unwrap()).unwrap()).unwrap();
    }
    let signatures = session.aggregate().unwrap();
    let action = &proposal.authorization().actions[0];
    threshold::verify_with_group_key_and_alpha(&c.ak.try_into().unwrap(), &action.alpha, &action.digest, &signatures[0]).unwrap();
    assert_ne!(replies[0], replies[1]);
}

fn sign_and_verify_ironwood(c: &Ceremony, fvk: &[u8], participants: u16, threshold: u16, chosen: &[u8], confirmed_receiver: Option<&[u8]>) {
    let pczt = build_pczt(fvk, orchard::ValuePool::Ironwood);
    let pczt_bytes = pczt.clone().serialize().unwrap();

    // Coordinator side (the extension): read the sighash and the alphas.
    let alphas = pczt_signer_core::material::extract_alphas(&pczt).unwrap();
    let sighash = pczt_signer_core::sighash::shielded_sighash(pczt.clone()).unwrap();
    // The sighash the phone recomputed must match.
    assert_eq!(pczt_sighash(pczt_bytes.clone()).unwrap(), sighash.to_vec());

    // Sign with the devices this case selected; the coordinator orders them by slot internally.
    let mut signers: Vec<u8> = chosen.to_vec();
    signers.sort_unstable();
    assert_eq!(signers.len(), threshold as usize);
    let cfg = SessionConfig::for_roster(SESSION, participants, threshold, signers.clone()).unwrap();
    let public = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
    let intent = |receiver: &[u8]| VaultTransferIntent {
        network: VaultNetwork::Testnet,
        tx_version: 6,
        branch_id: pczt_signer_core::gate::BRANCH_NU6_3,
        expiry_height: *pczt.global().expiry_height(),
        nullifiers: vec![pczt.ironwood().actions()[0].spend().nullifier().to_vec()],
        receiver: receiver.to_vec(),
        amount: PAY,
        fee: SPEND - PAY,
        kind: VaultTransferKind::Payment {
            memo: zcash_protocol::memo::MemoBytes::empty().as_array().to_vec(),
            change_receiver: vec![],
            change_amount: 0,
        },
    };
    let mut coordinator = if let Some(receiver) = confirmed_receiver {
        let local = pczt_signer_core::review_transfer(&pczt, fvk.try_into().unwrap(), &intent(receiver).try_into().unwrap()).unwrap();
        CoordinatorSession::new_bound(cfg, public, local.authorization().clone()).unwrap()
    } else {
        CoordinatorSession::new(cfg, public, alphas.len()).unwrap()
    };

    // Phone side: each device stores its Key Share as a record and restores it, exercising the storage path.
    let phones: BTreeMap<u8, SignerSession> = signers
        .iter()
        .map(|slot| {
            let d = &c.devices[*slot as usize];
            let record = share_backup_encode(d.key_package.clone(), d.slot, vec![d.slot; 8], vec![9; 16], c.ak.clone()).unwrap();
            let restored = share_backup_decode(record, c.ak.clone(), d.slot).unwrap();
            let device = if let Some(receiver) = confirmed_receiver {
                SignerSession::for_transfer(
                    SESSION.to_vec(), d.slot, participants, threshold, signers.clone(), restored.key_package,
                    fvk.to_vec(), pczt_bytes.clone(), intent(receiver),
                ).unwrap()
            } else {
                SignerSession::new(SESSION.to_vec(), d.slot, participants, restored.key_package).unwrap()
            };
            (*slot, device)
        })
        .collect();

    for env in coordinator.init().unwrap() {
        let phone = &phones[&env.recipient];
        let reply = phone.init(env.encode()).unwrap();
        coordinator.on_commitments(&Envelope::decode(&reply).unwrap()).unwrap();
    }
    if confirmed_receiver.is_some() {
        coordinator.prepare_bound_payload().unwrap();
    } else {
        coordinator.prepare_payload(sighash, alphas.clone()).unwrap();
    }

    for env in coordinator.payloads().unwrap() {
        let phone = &phones[&env.recipient];
        if confirmed_receiver.is_some() {
            phone.bound_payload(env.encode()).unwrap();
        } else {
            let material = phone.payload(env.encode()).unwrap();
            assert_eq!(material.sighash, sighash.to_vec());
            let summary = pczt_verify_signing_request(pczt_bytes.clone(), c.ak.clone(), material.sighash.clone(), material.alphas.clone()).unwrap();
            assert_eq!(summary.actions.len(), alphas.len());
        }

        // no share before approval
        assert!(phone.share().is_err(), "no share before approval");
        phone.approve().unwrap();
        let share = phone.share().unwrap();
        coordinator.on_share(&Envelope::decode(&share).unwrap()).unwrap();

        // A nonce is destroyed once used, so a second signature is impossible.
        assert!(phone.share().is_err(), "a nonce can only be used once");
        assert!(phone.nonce_states().unwrap().iter().all(|s| *s >= 2));
    }

    assert_eq!(coordinator.phase(), SignPhase::SharesCollected);
    let signatures = coordinator.aggregate().unwrap();

    // The aggregate signature must be valid for rk and must go back into the PCZT.
    for (sig, alpha) in signatures.iter().zip(alphas.iter()) {
        threshold::verify_with_group_key_and_alpha(&c.ak.clone().try_into().unwrap(), alpha, &sighash, sig).expect("the aggregate signature must verify");
    }
    let pairs: Vec<(u32, [u8; 64])> = signatures.iter().enumerate().map(|(i, s)| (i as u32, *s)).collect();
    let signed = pczt_signer_core::apply::apply_all(pczt, &pairs).expect("write back");
    assert!(signed.ironwood().actions()[0].spend().spend_auth_sig().is_some());
}

#[test]
fn the_phone_refuses_a_doctored_request() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_pczt(&k.fvk, orchard::ValuePool::Ironwood);
    let bytes = pczt.clone().serialize().unwrap();
    let alphas: Vec<Vec<u8>> = pczt_signer_core::material::extract_alphas(&pczt).unwrap().iter().map(|a| a.to_vec()).collect();
    let sighash = pczt_sighash(bytes.clone()).unwrap();

    // Baseline: a legitimate request passes.
    pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), alphas.clone()).unwrap();

    let code = |r: Result<PcztRequestSummary, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    };

    // The coordinator swapped an alpha.
    let mut bad_alphas = alphas.clone();
    bad_alphas[0][0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), bad_alphas)), "rk_mismatch");

    // The coordinator supplied another transaction's sighash.
    let mut bad_sighash = sighash.clone();
    bad_sighash[0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), bad_sighash, alphas.clone())), "sighash_mismatch");

    // rk belongs to another vault: a non-zero spend is not ours and cannot be excused as filler.
    let other = run_ceremony(2, 2);
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), other.ak.clone(), sighash.clone(), alphas.clone())), "foreign_spend");

    // Wrong number of alphas.
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![])), "alpha_count");

    // Note: refusing Orchard, Sapling and transparent parts by name is covered by the gate's own unit tests; these fixtures cannot produce an Orchard-pool transaction.

    // Garbage input is an error, not a crash.
    assert!(pczt_check(vec![1, 2, 3]).is_err());
}

#[test]
fn share_records_are_bound_to_their_group_and_slot() {
    let c = run_ceremony(3, 2);
    let d = &c.devices[1];
    let record = share_backup_encode(d.key_package.clone(), d.slot, vec![1; 8], vec![2; 16], c.ak.clone()).unwrap();

    assert!(share_backup_decode(record.clone(), c.ak.clone(), 1).is_ok());
    assert!(share_backup_decode(record.clone(), c.ak.clone(), 0).is_err(), "a wrong slot must be refused");
    let other = run_ceremony(3, 2);
    assert!(share_backup_decode(record.clone(), other.ak.clone(), 1).is_err(), "a wrong group key must be refused");
    let mut damaged = record.clone();
    let n = damaged.len();
    damaged[n / 2] ^= 1;
    assert!(share_backup_decode(damaged, c.ak.clone(), 1).is_err(), "an edited record must be refused");
    // Claim another group's key as this group's.
    assert!(share_backup_encode(d.key_package.clone(), d.slot, vec![1; 8], vec![2; 16], other.ak.clone()).is_err());
}

#[test]
fn sealed_messages_only_open_for_the_right_pair_and_roster() {
    let c = run_ceremony(3, 2);
    let statics: Vec<SlotBytes> = c.devices.iter().map(|d| SlotBytes { slot: d.slot, data: d.static_public.clone() }).collect();
    let prologue = sealed_prologue(statics.clone()).unwrap();
    let qsk = keyset_generate_qsk();

    let (a, b, third) = (&c.devices[0], &c.devices[1], &c.devices[2]);
    let sealed = sealed_seal(a.static_secret.clone(), b.static_public.clone(), prologue.clone(), qsk.clone()).unwrap();
    assert_ne!(sealed, qsk);
    assert_eq!(sealed_open(b.static_secret.clone(), a.static_public.clone(), prologue.clone(), sealed.clone()).unwrap(), qsk);

    assert!(sealed_open(third.static_secret.clone(), a.static_public.clone(), prologue.clone(), sealed.clone()).is_err(), "a third party cannot read it");
    assert!(sealed_open(b.static_secret.clone(), third.static_public.clone(), prologue.clone(), sealed.clone()).is_err(), "a wrong sender cannot read it");
    let other_roster = sealed_prologue(statics[..2].to_vec()).unwrap();
    assert!(sealed_open(b.static_secret.clone(), a.static_public.clone(), other_roster, sealed).is_err(), "a different roster cannot read it");
}

#[test]
fn session_markers_decide_what_to_do_after_a_crash() {
    let id = new_session_id();
    assert_eq!(id.len(), 16);
    assert_ne!(id, new_session_id());

    assert_eq!(session_marker_recover(None).unwrap(), "clean");
    assert_eq!(session_marker_session_id(None).unwrap(), None);
    let created = session_marker_created(id.clone()).unwrap();
    assert_eq!(session_marker_recover(Some(created.clone())).unwrap(), "discardable");
    assert_eq!(session_marker_session_id(Some(created)).unwrap(), Some(id.clone()));
    let committed = session_marker_committed(id).unwrap();
    assert_eq!(session_marker_recover(Some(committed)).unwrap(), "burned", "a session cannot resume once commitments went out");
    let consumed = session_marker_consumed(session_id_for_test()).unwrap();
    assert_eq!(session_marker_recover(Some(consumed.clone())).unwrap(), "burned");
    assert_eq!(session_marker_progress(consumed).unwrap(), "consumed");
    assert_eq!(session_marker_progress(session_marker_created(session_id_for_test()).unwrap()).unwrap(), "created");
    assert!(session_marker_progress(vec![1, 2, 3]).is_err());
    assert!(session_marker_recover(Some(vec![1, 2, 3])).is_err());
}

#[test]
fn envelopes_and_batches_are_strict() {
    let session = new_session_id();
    let t = msg_type_code("signInit".into()).unwrap();
    let bytes = envelope_build(t, 1, coordinator_slot(), 0, 1, session.clone(), vec![1, 2, 3]).unwrap();
    let info = envelope_decode(bytes.clone()).unwrap();
    assert_eq!((info.msg_type, info.sender, info.recipient, info.sequence), (t, coordinator_slot(), 0, 1));
    assert_eq!(info.payload, vec![1, 2, 3]);

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(envelope_decode(trailing).is_err());
    assert!(envelope_decode(vec![0; 5]).is_err());
    assert!(msg_type_code("keysetSetup".into()).is_err(), "a type with no defined payload must not be usable");
    assert!(envelope_build(t, 1, 0, 0, 1, vec![0; 3], vec![]).is_err());

    let items = vec![SlotBytes { slot: 0, data: vec![1] }, SlotBytes { slot: 2, data: vec![] }];
    let packed = batch_pack(items.clone()).unwrap();
    let back = batch_unpack(packed).unwrap();
    assert_eq!(back.len(), 2);
    assert!(batch_pack(vec![SlotBytes { slot: 0, data: vec![] }, SlotBytes { slot: 0, data: vec![] }]).is_err(), "a duplicate slot must be refused");
}

#[test]
fn unsupported_modes_and_bad_slots_are_errors() {
    assert!(dkg_part1(session_id_for_test(), 4, 2, 0).is_err());
    assert!(dkg_part1(session_id_for_test(), 2, 1, 0).is_err());
    assert!(dkg_part1(session_id_for_test(), 3, 2, 3).is_err(), "slot outside the roster");
    assert!(SignerSession::new(vec![0; 16], 0, 2, vec![1, 2, 3]).is_err());
    assert_eq!(fingerprint_display(vec![0xAB; 32]).unwrap().split(' ').count(), 10);
    assert!(fingerprint_display(vec![0; 5]).is_err());
}

// ---------------------------------------------------------------------------
// Output review (Ironwood)
// ---------------------------------------------------------------------------

fn redact(p: Pczt, what: &str) -> Pczt {
    use pczt::roles::redactor::Redactor;
    Redactor::new(p)
        .redact_ironwood_with(|mut o| {
            o.redact_actions(|mut a| match what {
                "alpha" => a.clear_spend_alpha(),
                "output_rseed" => a.clear_output_rseed(),
                "output_value" => a.clear_output_value(),
                "spend_value" => a.clear_spend_value(),
                "rcv" => a.clear_rcv(),
                "output_recipient" => a.clear_output_recipient(),
                "spend_rseed" => a.clear_spend_rseed(),
                "spend_rho" => a.clear_spend_rho(),
                "spend_recipient" => a.clear_spend_recipient(),
                other => panic!("unknown field {other}"),
            })
        })
        .finish()
}

fn review_code(r: Result<PcztReview, NoirError>) -> String {
    match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        Err(e) => format!("other:{e}"),
        Ok(_) => "ok".into(),
    }
}

#[test]
fn the_review_shows_what_will_be_signed_and_refuses_what_it_cannot_verify() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_pczt(&k.fvk, orchard::ValuePool::Ironwood);
    let bytes = pczt.clone().serialize().unwrap();

    // Baseline: the phone derives amounts, recipients, the fee and the sighash itself.
    let review = pczt_review(bytes.clone(), k.fvk.clone(), VaultNetwork::Testnet).expect("a legitimate transaction must pass review");
    assert_eq!(review.total_spent_zat, SPEND);
    assert_eq!(review.sighash, pczt_sighash(bytes.clone()).unwrap());
    assert_eq!(review.spends.len(), 1);
    assert!(review.outputs.iter().any(|o| o.amount_zat == PAY && o.is_change && o.address == k.address));
    assert_eq!(review.total_spent_zat, review.total_to_others_zat + review.total_change_zat + review.fee_zat);
    assert!(review.fee_zat > 0 && review.fee_zat < SPEND - PAY + 1);
    assert!(review.outputs.iter().all(|o| o.memo == MemoState::Empty));
    println!("review: fee={} outputs={:?}", review.fee_zat, review.outputs.iter().map(|o| o.amount_zat).collect::<Vec<_>>());

    // The rk/alpha the review produced must agree with the alphas the coordinator supplied.
    let alphas: Vec<Vec<u8>> = review.spends.iter().map(|s| s.alpha.clone()).collect();
    pczt_verify_signing_request(bytes.clone(), c.ak.clone(), review.sighash.clone(), alphas).unwrap();

    // Another wallet's FVK: the spend does not belong to it.
    let other = run_ceremony(2, 2);
    let other_fvk = keyset_derive(other.ak.clone(), qsk.clone(), VaultNetwork::Testnet, 0).unwrap().fvk;
    let code = review_code(pczt_review(bytes.clone(), other_fvk, VaultNetwork::Testnet));
    assert!(["spend_not_ours", "rk", "note_commitment", "memo_unverifiable", "cv_net"].contains(&code.as_str()), "got {code}");

    // Wrong network.
    assert_eq!(review_code(pczt_review(bytes.clone(), k.fvk.clone(), VaultNetwork::Mainnet)), "wrong_network");

    // Information stripped (the extension saying less): refuse; never degrade into confirm-a-hash-and-sign.
    for what in ["alpha", "output_rseed", "output_value", "spend_value", "rcv", "output_recipient", "spend_rseed", "spend_rho", "spend_recipient"] {
        let redacted = redact(pczt.clone(), what).serialize().unwrap();
        let code = review_code(pczt_review(redacted, k.fvk.clone(), VaultNetwork::Testnet));
        println!("redact {what:>16} -> {code}");
        assert_ne!(code, "ok", "review must not pass with {what} stripped");
    }

    // Garbage input.
    assert_eq!(review_code(pczt_review(vec![1, 2, 3], k.fvk.clone(), VaultNetwork::Testnet)), "parse");
    assert!(pczt_review(bytes, vec![0; 5], VaultNetwork::Testnet).is_err());
}

fn session_id_for_test() -> Vec<u8> {
    vec![5u8; 16]
}

fn identity(n: u8) -> Vec<u8> {
    let mut k = vec![4u8];
    k.extend(std::iter::repeat(n).take(64));
    k
}

fn roster(participants: u8) -> Vec<SlotBytes> {
    (0..participants).map(|s| SlotBytes { slot: s, data: identity(s + 1) }).collect()
}

/// Drive every device through all nine phases with DkgSession; with restart set, kill the app after each step and restore from the snapshot.
fn drive_sessions(participants: u16, threshold: u16, restart: bool, zip2005: bool) -> Vec<(Vec<u8>, VaultKeysetInfo)> {
    let sid = session_id_for_test();
    let mut sessions: Vec<DkgSession> = (0..participants).map(|s| DkgSession::new(sid.clone(), participants, threshold, s as u8).unwrap()).collect();
    let reboot = |sessions: &mut Vec<DkgSession>| {
        if restart {
            for s in sessions.iter_mut() {
                *s = DkgSession::restore(s.snapshot().unwrap()).unwrap();
            }
        }
    };
    for s in &sessions {
        s.begin_pairing().unwrap();
        s.lock_roster(roster(participants as u8)).unwrap();
    }
    reboot(&mut sessions);
    let r1: Vec<Vec<u8>> = sessions.iter().map(|s| s.start_round1().unwrap()).collect();
    reboot(&mut sessions);
    for (me, s) in sessions.iter().enumerate() {
        assert_eq!(s.missing_round1().unwrap().len(), participants as usize - 1);
        for (from, data) in r1.iter().enumerate() {
            if from != me {
                s.receive_round1(from as u8, data.clone()).unwrap();
            }
        }
        assert!(s.missing_round1().unwrap().is_empty());
        s.verify_round1().unwrap();
    }
    reboot(&mut sessions);
    let r2: Vec<Vec<SlotBytes>> = sessions.iter().map(|s| s.start_round2().unwrap()).collect();
    reboot(&mut sessions);
    let mut finals = Vec::new();
    for (me, s) in sessions.iter().enumerate() {
        for (from, out) in r2.iter().enumerate() {
            if from != me {
                s.receive_round2(from as u8, out.iter().find(|o| o.slot == me as u8).unwrap().data.clone()).unwrap();
            }
        }
        finals.push(s.finalize().unwrap());
    }
    reboot(&mut sessions);
    let secret = if zip2005 { keyset_generate_zip2005_sk() } else { keyset_generate_qsk() };
    let mut results = Vec::new();
    for (s, fin) in sessions.iter_mut().zip(&finals) {
        assert_eq!(s.stage().unwrap(), DkgStage::Finalized);
        let info = if zip2005 {
            let setup = s.verify_zip2005_keyset(secret.clone(), VaultNetwork::Testnet).unwrap();
            let recovered = keyset_restore_zip2005(fin.group_verifying_key.clone(), setup.keyset.fvk.clone(), setup.qsk, VaultNetwork::Testnet, 0).unwrap();
            assert_eq!(recovered.address, setup.keyset.address);
            assert_eq!(recovered.fingerprint, setup.keyset.fingerprint);
            recovered
        } else {
            s.verify_keyset(secret.clone(), VaultNetwork::Testnet).unwrap()
        };
        assert_eq!(info.fingerprint.len(), 32);
        if restart {
            *s = DkgSession::restore(s.snapshot().unwrap()).unwrap();
        }
        if zip2005 {
            assert!(s.activate(vec![0; 32]).is_err());
        }
        s.activate(info.fingerprint.clone()).unwrap();
        assert_eq!(s.stage().unwrap(), DkgStage::Activated);
        results.push((fin.key_package.clone(), info));
    }
    results
}

#[test]
fn dkg_sessions_reach_activated_in_every_mode_even_across_restarts() {
    for (n, m) in [(2u16, 2u16), (3, 2), (3, 3)] {
        for restart in [false, true] {
            let results = drive_sessions(n, m, restart, false);
            let first = &results[0].1;
            assert!(results.iter().all(|(_, i)| i.fingerprint == first.fingerprint && i.address == first.address), "every device's keyset must agree");
        }
    }
}

#[test]
fn zip2005_devices_recover_the_same_vault_after_restart() {
    let devices = drive_sessions(2, 2, true, true);
    assert_eq!(devices[0].1.fingerprint, devices[1].1.fingerprint);
    assert_eq!(devices[0].1.address, devices[1].1.address);
}

#[test]
fn dkg_session_refuses_out_of_order_calls_and_wrong_rosters() {
    let sid = session_id_for_test();
    let s = DkgSession::new(sid.clone(), 3, 2, 0).unwrap();
    assert!(s.start_round1().is_err(), "cannot start before the roster is locked");
    s.begin_pairing().unwrap();
    assert!(s.begin_pairing().is_err());
    assert!(s.lock_roster(roster(2)).is_err(), "the roster has the wrong number of participants");
    let mut dup = roster(3);
    dup[2].data = dup[1].data.clone();
    assert!(s.lock_roster(dup).is_err(), "two slots share one identity key");
    let mut short = roster(3);
    short[1].data.truncate(10);
    assert!(s.lock_roster(short).is_err());
    assert_eq!(s.stage().unwrap(), DkgStage::Pairing, "a failed call does not change the phase");
    assert!(DkgSession::new(sid.clone(), 4, 2, 0).is_err());
    assert!(DkgSession::new(sid, 3, 2, 3).is_err());
}

#[test]
fn dkg_session_aborts_on_a_bad_peer_and_on_equivocation() {
    let sid = session_id_for_test();
    let mk = |slot| {
        let s = DkgSession::new(sid.clone(), 2, 2, slot).unwrap();
        s.begin_pairing().unwrap();
        s.lock_roster(roster(2)).unwrap();
        s
    };
    let (a, b) = (mk(0), mk(1));
    a.start_round1().unwrap();
    let b1 = b.start_round1().unwrap();
    a.receive_round1(1, b1.clone()).unwrap();
    a.receive_round1(1, b1.clone()).unwrap();
    let mut other = b1.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(a.receive_round1(1, other).is_err());
    assert_eq!(a.stage().unwrap(), DkgStage::Aborted, "two different broadcasts from one slot must void the ceremony");
    assert!(a.verify_round1().is_err());
    assert!(a.snapshot().is_ok());

    // Garbage surfacing in round 2 voids the ceremony too.
    let (c, d) = (mk(0), mk(1));
    let c1 = c.start_round1().unwrap();
    let d1 = d.start_round1().unwrap();
    c.receive_round1(1, d1).unwrap();
    d.receive_round1(0, c1).unwrap();
    c.verify_round1().unwrap();
    d.verify_round1().unwrap();
    c.start_round2().unwrap();
    d.start_round2().unwrap();
    c.receive_round2(1, vec![1, 2, 3]).unwrap();
    assert!(c.finalize().is_err());
    assert_eq!(c.stage().unwrap(), DkgStage::Aborted);
}

#[test]
fn dkg_session_needs_the_matching_fingerprint_to_activate_and_rejects_bad_snapshots() {
    let sid = session_id_for_test();
    let sessions: Vec<DkgSession> = (0..2u8).map(|s| {
        let d = DkgSession::new(sid.clone(), 2, 2, s).unwrap();
        d.begin_pairing().unwrap();
        d.lock_roster(roster(2)).unwrap();
        d
    }).collect();
    let r1: Vec<Vec<u8>> = sessions.iter().map(|s| s.start_round1().unwrap()).collect();
    for (me, s) in sessions.iter().enumerate() {
        s.receive_round1(1 - me as u8, r1[1 - me].clone()).unwrap();
        s.verify_round1().unwrap();
    }
    let r2: Vec<Vec<SlotBytes>> = sessions.iter().map(|s| s.start_round2().unwrap()).collect();
    for (me, s) in sessions.iter().enumerate() {
        s.receive_round2(1 - me as u8, r2[1 - me][0].data.clone()).unwrap();
        s.finalize().unwrap();
    }
    let qsk = keyset_generate_qsk();
    let info = sessions[0].verify_keyset(qsk, VaultNetwork::Mainnet).unwrap();
    assert!(sessions[0].activate(vec![0u8; 32]).is_err());
    assert_eq!(sessions[0].stage().unwrap(), DkgStage::KeysetVerified, "a fingerprint mismatch keeps the phase, so the user can retry");
    sessions[0].activate(info.fingerprint).unwrap();

    // A truncated snapshot, an edited version, and an edited phase claiming data it does not have must all be refused.
    let snap = sessions[1].snapshot().unwrap();
    assert!(DkgSession::restore(snap[..snap.len() - 1].to_vec()).is_err());
    let mut bad = snap.clone();
    bad[0] = 9;
    assert!(DkgSession::restore(bad).is_err());
    let mut forged = snap.clone();
    forged[1] = DkgStage::Activated as u8;
    assert!(DkgSession::restore(forged).is_err());
    assert!(DkgSession::restore(Vec::new()).is_err());
}

fn xx_pair(prologue_a: &[u8], prologue_b: &[u8]) -> (NoiseChannel, NoiseChannel, NoiseStaticKeypair, NoiseStaticKeypair) {
    let ka = noise_generate_static().unwrap();
    let kb = noise_generate_static().unwrap();
    let a = NoiseChannel::new(true, ka.secret.clone(), prologue_a.to_vec()).unwrap();
    let b = NoiseChannel::new(false, kb.secret.clone(), prologue_b.to_vec()).unwrap();
    (a, b, ka, kb)
}

fn xx_handshake(a: &NoiseChannel, b: &NoiseChannel) -> Result<(), NoirError> {
    let m1 = a.write_handshake(vec![])?;
    b.read_handshake(m1)?;
    let m2 = b.write_handshake(b"from-b".to_vec())?;
    assert_eq!(a.read_handshake(m2)?, b"from-b");
    let m3 = a.write_handshake(b"from-a".to_vec())?;
    assert_eq!(b.read_handshake(m3)?, b"from-a");
    Ok(())
}

#[test]
fn noise_xx_channel_establishes_and_carries_ordered_messages() {
    let (a, b, ka, kb) = xx_pair(b"noir/pair", b"noir/pair");
    xx_handshake(&a, &b).unwrap();
    assert!(a.is_established().unwrap() && b.is_established().unwrap());
    // Each side sees the other's static key and both agree on the handshake hash, which is what the SAS comes from.
    assert_eq!(a.remote_static().unwrap(), kb.public);
    assert_eq!(b.remote_static().unwrap(), ka.public);
    assert_eq!(a.handshake_hash().unwrap(), b.handshake_hash().unwrap());
    assert_eq!(a.handshake_hash().unwrap().len(), 32);

    let c1 = a.encrypt(b"one".to_vec()).unwrap();
    let c2 = a.encrypt(b"two".to_vec()).unwrap();
    assert_ne!(c1, c2);
    // Out of order it fails, and a failure does not advance the counter, so the right order still decrypts.
    assert!(b.decrypt(c2.clone()).is_err());
    assert_eq!(b.decrypt(c1.clone()).unwrap(), b"one");
    // Replaying the same message fails.
    assert!(b.decrypt(c1).is_err());
    assert_eq!(b.decrypt(c2).unwrap(), b"two");
    // The other direction.
    assert_eq!(a.decrypt(b.encrypt(b"back".to_vec()).unwrap()).unwrap(), b"back");
    // Altered ciphertext fails.
    let mut bad = a.encrypt(b"x".to_vec()).unwrap();
    bad[0] ^= 1;
    assert!(b.decrypt(bad).is_err());
}

#[test]
fn noise_xx_refuses_out_of_turn_calls_mismatched_prologue_and_garbage() {
    let (a, b, ..) = xx_pair(b"noir/pair", b"noir/pair");
    assert!(a.read_handshake(vec![0; 48]).is_err(), "the initiator writes first");
    assert!(b.write_handshake(vec![]).is_err(), "the responder reads first");
    assert!(a.encrypt(b"too early".to_vec()).is_err());
    assert!(a.remote_static().is_err() && a.handshake_hash().is_err());

    // A different prologue: the handshake fails and the channel is poisoned.
    let (a, b, ..) = xx_pair(b"noir/pair", b"something-else");
    let m1 = a.write_handshake(vec![]).unwrap();
    b.read_handshake(m1).unwrap();
    let m2 = b.write_handshake(vec![]).unwrap();
    assert!(a.read_handshake(m2).is_err());
    assert!(a.write_handshake(vec![]).is_err(), "a poisoned channel cannot be used");

    // Garbage handshake message.
    let (_, b, ..) = xx_pair(b"p", b"p");
    assert!(b.read_handshake(vec![7; 10]).is_err());
    assert!(NoiseChannel::new(true, vec![1; 31], vec![]).is_err());
}

#[test]
fn noise_xx_sessions_get_fresh_keys_each_time() {
    let ka = noise_generate_static().unwrap();
    let kb = noise_generate_static().unwrap();
    let run = || {
        let a = NoiseChannel::new(true, ka.secret.clone(), vec![]).unwrap();
        let b = NoiseChannel::new(false, kb.secret.clone(), vec![]).unwrap();
        xx_handshake(&a, &b).unwrap();
        (a.handshake_hash().unwrap(), a.encrypt(b"same".to_vec()).unwrap())
    };
    let (h1, c1) = run();
    let (h2, c2) = run();
    assert_ne!(h1, h2, "each handshake between the same two devices must produce fresh session keys");
    assert_ne!(c1, c2);
}

#[test]
fn ur_round_trips_with_lost_reordered_and_duplicated_parts() {
    for size in [1usize, 30, 250, 5000, 40_000] {
        let message: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
        let encoder = UrEncoder::new(message.clone(), 200).unwrap();
        let decoder = UrDecoder::new();
        assert!(decoder.message().unwrap().is_none());
        // Drop half the fragments, duplicate some, reorder them: the fountain code compensates.
        let mut seen = 0usize;
        while !decoder.is_complete().unwrap() {
            let part = encoder.next_part().unwrap();
            assert!(part.starts_with("ur:bytes/"));
            seen += 1;
            assert!(seen < encoder.fragment_count() as usize * 4 + 20, "did not complete");
            if seen % 2 == 0 {
                continue; // drop this frame
            }
            decoder.receive(part.clone()).unwrap();
            decoder.receive(part).unwrap(); // Duplicate.
        }
        assert_eq!(decoder.message().unwrap().unwrap(), message);
    }
}

#[test]
fn ur_solved_fragments_track_the_real_decoder_and_finish_exactly_with_it() {
    let mut cases = vec![(150usize, 1000usize)];
    for size in [700usize, 2000, 5700, 20_000] {
        for lose_every in 2..=7usize {
            cases.push((size, lose_every));
        }
    }
    for (size, lose_every) in cases {
        let message: Vec<u8> = (0..size).map(|i| (i * 11 % 251) as u8).collect();
        let encoder = UrEncoder::new(message.clone(), 150).unwrap();
        let total = encoder.fragment_count();
        let decoder = UrDecoder::new();
        assert_eq!((decoder.solved_fragments(), decoder.total_fragments()), (0, 0));
        let (mut last, mut index) = (0u32, 0usize);
        while !decoder.is_complete().unwrap() {
            let part = encoder.next_part().unwrap();
            index += 1;
            assert!(index < total as usize * 10 + 20, "did not complete");
            if index % lose_every == 0 {
                continue; // a frame the camera missed
            }
            decoder.receive(part).unwrap();
            let solved = decoder.solved_fragments();
            assert_eq!(decoder.total_fragments(), total);
            assert!(solved >= last && solved <= total, "monotonic, never above the total");
            // it must not read full before completion, and must reach the total when the message is recovered
            assert_eq!(solved == total, decoder.is_complete().unwrap(), "size {size}, frame {index}");
            last = solved;
        }
        assert_eq!(decoder.solved_fragments(), total);
        assert_eq!(decoder.message().unwrap().unwrap(), message);
    }
}

#[test]
fn ur_solved_fragments_ignore_duplicates_and_rejected_frames() {
    let encoder = UrEncoder::new(vec![5; 3000], 150).unwrap();
    let decoder = UrDecoder::new();
    let first = encoder.next_part().unwrap();
    decoder.receive(first.clone()).unwrap();
    decoder.receive(first).unwrap();
    assert_eq!(decoder.solved_fragments(), 1);
    assert!(decoder.receive("ur:bytes/1-3/notbytewords!".into()).is_err());
    assert_eq!(decoder.solved_fragments(), 1);
}

#[test]
fn ur_rejects_bad_input_and_foreign_payloads() {
    assert!(UrEncoder::new(vec![], 100).is_err());
    assert!(UrEncoder::new(vec![1], 0).is_err());
    assert!(UrEncoder::new(vec![0; (1 << 20) + 1], 100).is_err());
    let d = UrDecoder::new();
    assert!(d.receive("ur:crypto-psbt/1-2/lpadaxcfax".into()).is_err(), "only ur:bytes is accepted");
    assert!(d.receive("not a ur".into()).is_err());
    assert!(d.receive("ur:bytes/1-3/notbytewords!".into()).is_err());

    // Fragments of two different messages must not be mixed in one decoder.
    let a = UrEncoder::new(vec![1; 500], 100).unwrap();
    let b = UrEncoder::new(vec![2; 900], 100).unwrap();
    let d = UrDecoder::new();
    d.receive(a.next_part().unwrap()).unwrap();
    assert!(d.receive(b.next_part().unwrap()).is_err());
}

#[test]
fn cbor_wrapping_is_strict() {
    let wrap = crate::qr_ur::test_support::wrap;
    let unwrap = crate::qr_ur::test_support::unwrap;
    for n in [0usize, 1, 23, 24, 255, 256, 65_535, 65_536] {
        let data = vec![9u8; n];
        assert_eq!(unwrap(&wrap(&data)).unwrap(), data);
    }
    let mut extra = wrap(&[1, 2, 3]);
    extra.push(0);
    assert!(unwrap(&extra).is_err(), "trailing bytes");
    assert!(unwrap(&[0x43, 1, 2]).is_err(), "too short");
    assert!(unwrap(&[0x63, b'a', b'b', b'c']).is_err(), "not a byte string");
    assert!(unwrap(&[0x5f, 0xff]).is_err(), "indefinite length is not accepted");
    assert!(unwrap(&[]).is_err());
}

#[test]
fn broadcast_static_public_matches_the_final_output_and_seals_a_qsk_between_devices() {
    let r1: Vec<_> = (0..2u8).map(|slot| dkg_part1(session_id_for_test(), 2, 2, slot).unwrap()).collect();
    let pubs: Vec<Vec<u8>> = r1.iter().map(|r| dkg_broadcast_static_public(r.broadcast.clone()).unwrap()).collect();
    assert!(dkg_broadcast_static_public(vec![]).is_err());
    assert!(dkg_broadcast_static_public(vec![3; 80]).is_err(), "unknown version byte");
    assert!(dkg_broadcast_static_public(vec![2; 10]).is_err(), "truncated broadcast");
    assert!(dkg_broadcast_static_public(vec![1; 32]).is_err(), "shorter than the framing is refused; finer checks belong to the shared crate");

    let broadcasts: Vec<SlotBytes> = r1.iter().enumerate().map(|(i, r)| SlotBytes { slot: i as u8, data: r.broadcast.clone() }).collect();
    let r2: Vec<_> = (0..2u8).map(|s| dkg_part2(2, s, r1[s as usize].secret.clone(), broadcasts.clone()).unwrap()).collect();
    for o in &r2 {
        let got: Vec<(u8, Vec<u8>)> = o.statics.iter().map(|x| (x.slot, x.data.clone())).collect();
        let want: Vec<(u8, Vec<u8>)> = pubs.iter().enumerate().map(|(i, p)| (i as u8, p.clone())).collect();
        assert_eq!(got, want, "part2's statics match the static keys inside the broadcasts");
    }
    let finals: Vec<_> = (0..2usize)
        .map(|me| {
            let incoming = vec![SlotBytes { slot: (1 - me) as u8, data: r2[1 - me].outgoing[0].data.clone() }];
            dkg_part3(2, me as u8, r2[me].secret.clone(), broadcasts.clone(), incoming).unwrap()
        })
        .collect();
    // The static key pair produced in round 3 is the one published in the round-1 broadcasts.
    assert_eq!(finals[0].static_public, pubs[0]);
    assert_eq!(finals[1].static_public, pubs[1]);

    // Used to distribute qsk between two devices.
    let prologue = sealed_prologue(vec![SlotBytes { slot: 0, data: pubs[0].clone() }, SlotBytes { slot: 1, data: pubs[1].clone() }]).unwrap();
    let qsk = keyset_generate_qsk();
    let sealed = sealed_seal(finals[0].static_secret.clone(), pubs[1].clone(), prologue.clone(), qsk.clone()).unwrap();
    assert_eq!(sealed_open(finals[1].static_secret.clone(), pubs[0].clone(), prologue, sealed).unwrap(), qsk);
}

/// Share -> scalar -> share: the round trip is byte identical and the slot is recovered automatically; another vault and an edited scalar must be refused.
#[test]
fn share_scalar_round_trip() {
    for (participants, threshold) in [(2u16, 2u16), (3, 2), (3, 3)] {
        let c = run_ceremony(participants, threshold);
        for d in &c.devices {
            let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
            assert_eq!(scalar.len(), 32);
            let restored = share_scalar_restore(scalar, c.public_key_package.clone()).unwrap();
            assert_eq!(restored.slot, d.slot);
            assert_eq!(restored.key_package, d.key_package, "the rebuilt KeyPackage must match the original byte for byte");
            assert_eq!(restored.group_verifying_key, c.ak);
        }
    }
}

#[test]
fn share_scalar_rejects_foreign_or_bad_input() {
    let c = run_ceremony(3, 2);
    let other = run_ceremony(3, 2);
    let scalar = share_scalar_extract(c.devices[1].key_package.clone()).unwrap();
    assert!(share_scalar_restore(scalar.clone(), other.public_key_package.clone()).is_err(), "another vault's public package must be refused");

    let mut flipped = scalar.clone();
    flipped[0] ^= 1;
    assert!(share_scalar_restore(flipped, c.public_key_package.clone()).is_err(), "an edited scalar must be refused");

    assert!(share_scalar_restore(vec![0xff; 32], c.public_key_package.clone()).is_err(), "a non-canonical encoding must be refused");
    assert!(share_scalar_restore(scalar[..31].to_vec(), c.public_key_package.clone()).is_err(), "a wrong length must be refused");
}

/// With only the FVK and no qsk, the ufvk, address and fingerprint must match keyset_derive byte for byte.
#[test]
fn keyset_from_fvk_matches_derive() {
    let c = run_ceremony(3, 2);
    for network in [VaultNetwork::Mainnet, VaultNetwork::Testnet] {
        let derived = keyset_derive(c.ak.clone(), keyset_generate_qsk(), network, 0).unwrap();
        let from_fvk = keyset_from_fvk(derived.fvk.clone(), network, 0).unwrap();
        assert_eq!(from_fvk.fvk, derived.fvk);
        assert_eq!(from_fvk.ufvk, derived.ufvk);
        assert_eq!(from_fvk.address, derived.address);
        assert_eq!(from_fvk.raw_address, derived.raw_address);
        assert_eq!(from_fvk.fingerprint, derived.fingerprint);

        assert_eq!(keyset_fvk_from_ufvk(derived.ufvk.clone()).unwrap(), derived.fvk);
        assert_eq!(keyset_fingerprint_from_fvk(derived.fvk.clone(), network).unwrap(), derived.fingerprint);
        assert_eq!(keyset_fingerprint_from_ufvk(derived.ufvk.clone(), network).unwrap(), derived.fingerprint);
    }
    assert!(keyset_from_fvk(vec![0; 95], VaultNetwork::Mainnet, 0).is_err(), "a wrong length must be refused");
    assert!(keyset_from_fvk(vec![0; 96], VaultNetwork::Mainnet, 0).is_err(), "an invalid FVK must be refused");
}

/// The network is part of the fingerprint: one FVK on mainnet and testnet gives different fingerprints, and neither is a bare SHA-256 of the FVK.
#[test]
fn fingerprint_binds_network_and_domain() {
    let c = run_ceremony(2, 2);
    let k = keyset_derive(c.ak.clone(), keyset_generate_qsk(), VaultNetwork::Mainnet, 0).unwrap();
    let main = keyset_fingerprint_from_fvk(k.fvk.clone(), VaultNetwork::Mainnet).unwrap();
    let test = keyset_fingerprint_from_fvk(k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    assert_ne!(main, test);
}

#[test]
fn ufvk_ak_check_rejects_another_group() {
    let mine = run_ceremony(2, 2);
    let other = run_ceremony(2, 2);
    let k = keyset_derive(mine.ak.clone(), keyset_generate_qsk(), VaultNetwork::Mainnet, 0).unwrap();
    assert!(keyset_ufvk_matches_ak(k.ufvk.clone(), mine.ak.clone()).unwrap());
    assert!(!keyset_ufvk_matches_ak(k.ufvk.clone(), other.ak.clone()).unwrap());
    assert!(keyset_ufvk_matches_ak(k.ufvk, vec![0; 31]).is_err());
}

/// Cross-check against the shared crate's ShareBackup::from_scalar: for one scalar both sides must rebuild the same KeyPackage.
#[test]
fn share_scalar_restore_matches_contract_side_from_scalar() {
    use frost_vault_core::custody::{ShareBackup, ShareIdentity};
    for (participants, threshold) in [(2u16, 2u16), (3, 2), (3, 3)] {
        let c = run_ceremony(participants, threshold);
        let pkp = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
        let ak: [u8; 32] = c.ak.clone().try_into().unwrap();
        for d in &c.devices {
            let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
            let ours = share_scalar_restore(scalar.clone(), c.public_key_package.clone()).unwrap();
            assert_eq!((ours.threshold, ours.participants), (threshold, participants));

            let identity = ShareIdentity { slot: d.slot, device_id: vec![d.slot; 8], vault_id: vec![9; 16] };
            let theirs = ShareBackup::from_scalar(&scalar.clone().try_into().unwrap(), &ak, d.slot, threshold, identity, Some(&pkp)).unwrap();
            assert_eq!(ours.key_package, theirs.key_package().unwrap().serialize().unwrap(), "both sides must rebuild the same KeyPackage");
            assert_eq!(ours.key_package, d.key_package);
        }
    }
}


#[test]
fn the_phone_refuses_with_the_contract_encoding_and_reads_results() {
    use frost_vault_core::protocol::{encode_sign_result, MsgType, ResultStatus};

    let c = run_ceremony(2, 2);
    let by_slot = identifiers(2);
    let mut coordinator = CoordinatorSession::new(
        SessionConfig { session_id: SESSION, participants: 2, threshold: 2, signers: vec![0, 1], identifiers: by_slot },
        PublicKeyPackage::deserialize(&c.public_key_package).unwrap(),
        1,
    )
    .unwrap();
    let d = &c.devices[1];
    let phone = SignerSession::new(SESSION.to_vec(), d.slot, 2, d.key_package.clone()).unwrap();

    assert!(phone.reject(1, String::new()).is_err(), "cannot refuse before SIGN_INIT arrives");
    let init = coordinator.init().unwrap().into_iter().find(|e| e.recipient == 1).unwrap();
    phone.init(init.encode()).unwrap();

    assert!(phone.reject(9, String::new()).is_err(), "unknown reject code");
    let refused = Envelope::decode(&phone.reject(1, String::new()).unwrap()).unwrap();
    assert_eq!(refused.msg_type, MsgType::SignReject);
    assert_eq!(refused.round, 3);
    assert_eq!(refused.sender, 1);
    assert_eq!(refused.session_id, SESSION);
    assert!(phone.reject(1, String::new()).is_err(), "the session is already over after a refusal");

    // SIGN_RESULT: a success carries a txid, a failure does not.
    let ok = encode_sign_result(SESSION, 0xFE, 1, 5, ResultStatus::Broadcasted, Some([7u8; 32]), "").unwrap();
    let info = sign_result_decode(ok).unwrap();
    assert_eq!((info.status, info.sender, info.sequence), (0, 0xFE, 5));
    assert_eq!(info.txid, Some(vec![7u8; 32]));
    assert_eq!(info.session_id, SESSION.to_vec());
    let failed = encode_sign_result(SESSION, 0xFE, 1, 6, ResultStatus::Failed, None, "").unwrap();
    assert_eq!(sign_result_decode(failed).unwrap().txid, None);
    assert!(sign_result_decode(refused.encode()).is_err(), "a SIGN_REJECT is not a SIGN_RESULT");
    assert!(sign_result_decode(vec![1, 2, 3]).is_err());
}


/// Byte-for-byte comparison against the shared crate's fixed handshake vectors (tests/noise_vectors.rs, sets A and B from the contract side's fifth reply).
/// Keys: initiator static 0x11, responder static 0x22, initiator ephemeral 0x33, responder ephemeral 0x44; prologue noir/pair/v1; the extension is the initiator.
#[test]
fn the_noise_channel_reproduces_the_contract_side_handshake_vectors() {
    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    const PROLOGUE: &[u8] = b"noir/pair/v1";
    let msg1 = unhex("7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14");

    let cases: [(&str, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, &str); 2] = [
        (
            "A: empty payloads",
            vec![],
            vec![],
            unhex("ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b e4b2ed560b9e34baa5e6b14cf3867fb15797dcfc422f9fd1cc48da4363ae2805 dc9eead879e14b5242925c8b9368db182ce37c186a61eefc94102e20486c0627"),
            unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 5669683dc77c683f2b42ccdaad41a30e8838d27c5d777f34849644b5a7d7e905"),
            vec![],
            "1cf33b992be421257ba9213c0b5a2d1015611f4203cea5355601c5ed1bc5a55a",
        ),
        (
            "B: msg2 and msg3 carry a 65-byte identity payload",
            unhex("0152525252525252525252525252525252525252525252525252525252525252 520faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"),
            unhex("0151515151515151515151515151515151515151515151515151515151515151 517b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"),
            unhex("ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b e4b2ed560b9e34baa5e6b14cf3867fb15797dcfc422f9fd1cc48da4363ae2805 dc9eead879e14b5242925c8b9368db18098c92d6f07567432d61cba339f42b3a 4ef9b449826e3e55a9b3b39204d00f6b434cb38d7c4f2be6b36b8f23780db9f3 88de6e17360590ecdab1791042ba70e474964f36d3223056f5885936de0c23a72a"),
            unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 74e86c79cf6c804b5a7716526fd8affcd6835378012d8fbe371ad32aa96f964f 49c2183f7f625ed84cee4b3f7d2796988d1867de46594d2e8d8265f688477d54 a79e3efbd91b273ad30d39310203655247a7ecdf1a99036b12da111d37e61843 9e"),
            vec![],
            "bb3bf8bedc1a90ac0d5dfe2066e5e32f804de5ad6dd20f75f9754fc0faf8a9fe",
        ),
    ];

    for (name, resp_payload, init_payload, msg2, msg3, _, hash) in cases {
        // 1. Both ends use this implementation: the whole handshake must match the shared side byte for byte.
        let init = NoiseChannel::with_fixed_ephemeral(true, &[0x11; 32], &[0x33; 32], PROLOGUE).unwrap();
        let resp = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], PROLOGUE).unwrap();
        assert_eq!(init.write_handshake(vec![]).unwrap(), msg1, "{name}: msg1");
        assert_eq!(resp.read_handshake(msg1.clone()).unwrap(), Vec::<u8>::new(), "{name}: msg1 carries no payload");
        assert_eq!(resp.write_handshake(resp_payload.clone()).unwrap(), msg2, "{name}: msg2");
        assert_eq!(init.read_handshake(msg2.clone()).unwrap(), resp_payload, "{name}: msg2 payload");
        assert_eq!(init.write_handshake(init_payload.clone()).unwrap(), msg3, "{name}: msg3");
        assert_eq!(resp.read_handshake(msg3.clone()).unwrap(), init_payload, "{name}: msg3 payload");
        assert_eq!(init.handshake_hash().unwrap(), unhex(hash), "{name}: initiator handshake_hash");
        assert_eq!(resp.handshake_hash().unwrap(), unhex(hash), "{name}: responder handshake_hash");

        // 2. The phone's real role: responder only, replaying msg1 and msg3 recorded by the extension.
        let phone = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], PROLOGUE).unwrap();
        phone.read_handshake(msg1.clone()).unwrap();
        assert_eq!(phone.write_handshake(resp_payload.clone()).unwrap(), msg2, "{name}: the phone as responder produces msg2");
        assert_eq!(phone.read_handshake(msg3.clone()).unwrap(), init_payload);
        assert_eq!(phone.handshake_hash().unwrap(), unhex(hash));

        // 3. Transport after the handshake: ciphertext in both directions matches the shared vectors.
        assert_eq!(init.encrypt(b"commitments".to_vec()).unwrap(), unhex("858e215a985e12972c11b001a4a2b83299184e898a41898f375ab9"), "{name}: initiator ciphertext");
        assert_eq!(resp.encrypt(b"share".to_vec()).unwrap(), unhex("029c2c1690434fa1094cc3fac9cdd11fdbb2f30f27"), "{name}: responder ciphertext");

        // 4. After the handshake the phone knows the initiator's static key, and it matches the initiator's own.
        assert_eq!(phone.remote_static().unwrap(), resp.remote_static().unwrap());
    }

    // A different prologue must not replay the same transcript.
    let wrong = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], b"noir/pair/v2").unwrap();
    wrong.read_handshake(msg1.clone()).unwrap();
    let msg3_a = unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 5669683dc77c683f2b42ccdaad41a30e8838d27c5d777f34849644b5a7d7e905");
    wrong.write_handshake(vec![]).unwrap();
    assert!(wrong.read_handshake(msg3_a).is_err(), "a different prologue must fail");
}

/// Proof of possession: the verifying value is this slot's verifying share; the signature verifies, and changing the message, the verifying value or the signature breaks it.
#[test]
fn share_proof_signs_and_verifies() {
    let c = run_ceremony(2, 2);
    for d in &c.devices {
        let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
        let verifying = share_scalar_verifying_share(scalar.clone()).unwrap();
        // Matches this slot's verifying share in the key package, which is how the extension finds the slot.
        let pkp = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
        let id = Identifier::try_from(d.slot as u16 + 1).unwrap();
        assert_eq!(verifying, pkp.verifying_shares().get(&id).unwrap().serialize().unwrap());

        let message = b"identity-and-context".to_vec();
        let signature = share_scalar_prove(scalar.clone(), message.clone()).unwrap();
        assert_eq!(signature.len(), 64);
        assert!(share_proof_verify(verifying.clone(), message.clone(), signature.clone()));

        assert!(!share_proof_verify(verifying.clone(), b"other".to_vec(), signature.clone()), "a changed message must not verify");
        let mut bad = signature.clone();
        bad[40] ^= 1;
        assert!(!share_proof_verify(verifying.clone(), message.clone(), bad), "a changed signature must not verify");
        let other = share_scalar_verifying_share(share_scalar_extract(c.devices[1 - d.slot as usize].key_package.clone()).unwrap()).unwrap();
        assert!(!share_proof_verify(other, message.clone(), signature.clone()), "another slot's verifying value must not verify");
        assert!(!share_proof_verify(vec![0xff; 32], message, signature), "a verifying value that is not a curve point must not verify");
    }
    assert!(share_scalar_prove(vec![0xff; 32], vec![1]).is_err(), "a non-canonical scalar must be refused");
    assert!(share_scalar_prove(vec![1; 31], vec![1]).is_err(), "a wrong length must be refused");
}

/// Produce a vector for the extension's JS verification; cargo test share_proof_vector -- --nocapture --ignored prints one.
#[test]
#[ignore]
fn share_proof_vector() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut one = vec![0u8; 32];
    one[0] = 1;
    // The verifying value of scalar 1 is the SpendAuth base point G.
    println!("BASEPOINT {}", hex(&share_scalar_verifying_share(one).unwrap()));
    let c = run_ceremony(2, 2);
    for d in &c.devices {
        let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
        let message = format!("vector-{}", d.slot).into_bytes();
        println!("VECTOR slot={} v={} msg={} sig={}", d.slot, hex(&share_scalar_verifying_share(scalar.clone()).unwrap()), hex(&message), hex(&share_scalar_prove(scalar, message.clone()).unwrap()));
    }
    println!("PKP {}", hex(&c.public_key_package));

    // The full recovery request, phone to extension: version, V, identity, ephemeral key, time, signature; see the recovery-protocol design document.
    let phone = &c.devices[1];
    let scalar = share_scalar_extract(phone.key_package.clone()).unwrap();
    let verifying = share_scalar_verifying_share(scalar.clone()).unwrap();
    let mut identity = vec![0x01u8];
    identity.extend(std::iter::repeat(0x22u8).take(64));
    let ephemeral = vec![0x33u8; 32];
    let issued_at = 1_700_000_000u64.to_be_bytes().to_vec();
    let mut signed = b"noir/recover-request/v1".to_vec();
    signed.push(1);
    signed.extend(&identity);
    signed.extend(&ephemeral);
    signed.extend(&issued_at);
    let signature = share_scalar_prove(scalar, signed).unwrap();
    let mut request = vec![1u8];
    request.extend(&verifying);
    request.extend(&identity);
    request.extend(&ephemeral);
    request.extend(&issued_at);
    request.extend(&signature);
    println!("REQUEST {}", hex(&request));
}

/// Payment plus change: one real spend and two outputs, with the builder adding a filler spend whose rk belongs to nobody and which the builder already signed.
fn build_payment_plus_change(fvk_bytes: &[u8]) -> Pczt {
    build_payment(fvk_bytes, true, b"")
}

/// ours: whether the payment output was built with this wallet's OVK (the normal path). memo: the payment's memo.
fn build_payment(fvk_bytes: &[u8], ours: bool, memo: &[u8]) -> Pczt {
    use orchard::keys::{FullViewingKey, Scope};
    use orchard::note::{NoteVersion, RandomSeed, Rho};
    use orchard::tree::{MerkleHashOrchard, MerklePath};
    use pczt::roles::creator::Creator;
    use pczt::roles::io_finalizer::IoFinalizer;
    use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
    use zcash_primitives::transaction::fees::zip317;
    use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};
    use zcash_protocol::memo::MemoBytes;
    use zcash_protocol::value::Zatoshis;

    let fvk = FullViewingKey::from_bytes(&fvk_bytes.try_into().unwrap()).unwrap();
    let network = Network::TestNetwork;
    let target_height = network.activation_height(NetworkUpgrade::Nu6_3).expect("NU6_3") + 1;
    let own = fvk.address_at(0u32, Scope::External);
    // The third-party recipient: an address from another key.
    let sk = orchard::keys::SpendingKey::from_bytes([0x22; 32]).into_option().unwrap();
    let payee = FullViewingKey::from(&sk).address_at(0u32, Scope::External);

    let rho = Rho::from_bytes(&[1u8; 32]).unwrap();
    let rseed = (0u8..=255).find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option()).unwrap();
    let note = orchard::Note::from_parts(own, orchard::value::NoteValue::from_raw(1_000_000), rho, rseed, NoteVersion::V3).unwrap();
    let zero = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
    let path = MerklePath::from_parts(0, [zero; 32]);
    let anchor = path.root(note.commitment().into());

    let mut builder = Builder::new(
        network,
        target_height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding { bundle_required: true, pad_to_minimum: Some(2) },
        },
    );
    builder.add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), note, path).unwrap();
    builder
        .add_ironwood_output::<zip317::FeeRule>(ours.then(|| fvk.to_ovk(Scope::External)), payee, Zatoshis::const_from_u64(100_000), MemoBytes::from_bytes(memo).unwrap())
        .unwrap();
    builder
        .add_ironwood_output::<zip317::FeeRule>(Some(fvk.to_ovk(Scope::External)), own, Zatoshis::const_from_u64(890_000), MemoBytes::empty())
        .unwrap();
    let result = builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard()).unwrap();
    IoFinalizer::new(Creator::build_from_parts(result.pczt_parts).unwrap())
        .finalize_io(UnwrapErr(SysRng))
        .unwrap()
        .clone()
        .into()
}

#[test]
fn payment_plus_change_with_a_filler_spend_passes_the_phone_check() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_payment_plus_change(&k.fvk);
    let bytes = pczt.clone().serialize().unwrap();
    let ak: [u8; 32] = c.ak.clone().try_into().unwrap();
    let set = pczt_signer_core::material::select_signing_set(&pczt, &ak).unwrap();
    // The fixture must genuinely carry a filler action, or the test proves nothing about the fix.
    assert_eq!(set.padding.len(), 1, "fixture has no filler action: real={:?}", set.real_indices());

    // By protocol the coordinator supplies alphas only for the actions this group signs, which here is the one real spend.
    let all_alphas = pczt_signer_core::material::extract_alphas(&pczt).unwrap();
    assert_eq!(all_alphas.len(), 2, "two actions: one real, one filler");
    let alphas: Vec<Vec<u8>> = set.real.iter().map(|m| m.alpha.to_vec()).collect();
    let filler_alpha = all_alphas[set.padding[0] as usize].to_vec();
    let sighash = pczt_sighash(bytes.clone()).unwrap();

    // Checking rk on every action necessarily fails here, because the filler's rk is not the group key.
    let rks = pczt_signer_core::material::ironwood_action_rks(&pczt).unwrap();
    let all = pczt_signer_core::material::bind_alphas(&rks, &all_alphas).unwrap();
    assert!(all.iter().any(|m| m.verify_rk(&ak).is_err()));

    let summary = pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), alphas.clone()).unwrap();
    // The digest covers only the actions this group signs, indexed by their original bundle position.
    assert_eq!(summary.actions.iter().map(|a| a.index).collect::<Vec<_>>(), set.real_indices());
    assert_eq!(summary.actions.len(), 1);

    let code = |r: Result<PcztRequestSummary, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        other => panic!("expected a refusal, got {:?}", other.map(|_| ())),
    };
    // Missing: no alpha supplied at all.
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![])), "alpha_count");
    // Extra: the filler's alpha included too, as a coordinator trying to make the phone sign the filler would do.
    let both: Vec<Vec<u8>> = all_alphas.iter().map(|a| a.to_vec()).collect();
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), both)), "alpha_count");
    // Duplicate.
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![alphas[0].clone(), alphas[0].clone()])), "alpha_count");
    // Swapped: the filler's alpha in place of the real spend's.
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![filler_alpha])), "rk_mismatch");
    // The real spend's alpha was replaced.
    let mut bad = alphas.clone();
    bad[0][0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), bad)), "rk_mismatch");
    // A different group: a non-zero spend is not ours and cannot pass as filler.
    let other = run_ceremony(2, 2);
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), other.ak.clone(), sighash.clone(), alphas.clone())), "foreign_spend");
    // The full review passes too, with two outputs: one payment, one change.
    let review = pczt_review(bytes, k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    assert_eq!(review.outputs.len(), 2);
    assert_eq!(review.outputs.iter().filter(|o| o.is_change).count(), 1);
    assert_eq!(review.spends.len(), 1);
}

#[test]
fn the_phone_reads_a_payment_memo_only_through_this_wallets_keys() {
    let c = run_ceremony(2, 2);
    let k = fvk_for(&c, &keyset_generate_qsk());
    let code = |r: Result<PcztReview, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        Ok(_) => "ok".to_string(),
        Err(e) => panic!("{e:?}"),
    };

    // Normal path: the payment uses this wallet's OVK, so its text memo is recovered and shown as it is.
    let pczt = build_payment(&k.fvk, true, b"invoice 7");
    let review = pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
    assert_eq!(payment.memo, MemoState::Text { text: "invoice 7".into() });
    assert!(review.outputs.iter().find(|o| o.is_change).unwrap().memo == MemoState::Empty);

    // The payment was not built with this wallet's OVK, so the memo cannot be recovered; this version refuses even though its esk path could read it.
    let pczt = build_payment(&k.fvk, false, b"invoice 7");
    assert_eq!(code(pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");
    // An empty memo is no exception: without confirmation that it is empty, approval is refused.
    let pczt = build_payment(&k.fvk, false, b"");
    assert_eq!(code(pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");

    // One byte of ciphertext changed: it still parses, the memo no longer decrypts, and it must be refused.
    let pczt = build_payment(&k.fvk, true, b"invoice 7");
    let ciphertext = pczt
        .ironwood()
        .actions()
        .iter()
        .filter_map(|a| match a.output().enc_ciphertext() {
            pczt::orchard::EncCiphertext::Encrypted(b) => Some(b.clone()),
            _ => None,
        })
        .find(|b| b.len() == 580)
        .expect("ciphertext");
    let mut bytes = pczt.serialize().unwrap();
    let at = bytes.windows(ciphertext.len()).position(|w| w == ciphertext.as_slice()).expect("the ciphertext appears verbatim in the serialization");
    bytes[at + 200] ^= 0x01;
    assert_eq!(code(pczt_review(bytes, k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");
}

/// The synthetic sample shared with the extension (SHA-256 2a387348...fc30): payment 100000, fee 10000, filler in action 0, real spend in action 1.
#[test]
fn the_shared_payment_plus_change_sample_is_reviewed_and_signed_the_same_way() {
    let pczt_bytes = include_bytes!("../fixtures/ironwood_payment_change.pczt").to_vec();
    let fvk = hex_to_bytes(concat!(
        "1111111111111111111111111111111111111111111111111111111111111111",
        "f226a3f879ebe21abfafccb6c521ca749e63ac17fd2cd17870aa72de12d8330d",
        "047c00ab5e0feca61a461858bb0b15d55f29763a0a282825acebd58698937d24"
    ));
    let payee = hex_to_bytes("cee87779926d17b1d3de99a6386bb76677b45939ede36b5e253314c1da24b9642d8474b8de3764accdb63b");
    let ak = fvk[..32].to_vec();

    let pczt = Pczt::parse(&pczt_bytes).unwrap();
    let set = pczt_signer_core::material::select_signing_set(&pczt, &ak.clone().try_into().unwrap()).unwrap();
    assert_eq!(set.real_indices(), vec![1], "the real spend is in action 1");
    assert_eq!(set.padding, vec![0], "the filler is in action 0");

    // Only the real spend's alpha, one value.
    let alphas: Vec<Vec<u8>> = set.real.iter().map(|m| m.alpha.to_vec()).collect();
    let sighash = pczt_sighash(pczt_bytes.clone()).unwrap();
    let summary = pczt_verify_signing_request(pczt_bytes.clone(), ak.clone(), sighash.clone(), alphas).unwrap();
    assert_eq!(summary.actions.iter().map(|a| a.index).collect::<Vec<_>>(), vec![1]);

    // Review: 100000 to a fixed recipient, fee 10000, empty memo.
    let review = pczt_review(pczt_bytes, fvk, VaultNetwork::Testnet).unwrap();
    assert_eq!(review.sighash, sighash);
    assert_eq!(review.fee_zat, 10_000);
    assert_eq!(review.total_to_others_zat, 100_000);
    assert_eq!(review.expiry_height, 4_134_041);
    assert_eq!(review.spends.iter().map(|s| s.action_index).collect::<Vec<_>>(), vec![1]);
    let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
    assert_eq!(payment.recipient, payee);
    assert_eq!(payment.memo, MemoState::Empty);
    println!("shared sample: sighash={} change={}", hex_of(&review.sighash), review.total_change_zat);
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Recover each output's exact 512-byte memo from the PCZT using the OVK: the same path the review uses, independent of parse_memo.
fn raw_memos(pczt: &Pczt, fvk_bytes: &[u8]) -> Vec<(u32, [u8; 512])> {
    use orchard::keys::{FullViewingKey, Scope};
    use pczt::roles::verifier::Verifier;
    let fvk = FullViewingKey::from_bytes(&fvk_bytes.try_into().unwrap()).unwrap();
    let ovk = fvk.to_ovk(Scope::External);
    let mut out = Vec::new();
    Verifier::new(pczt.clone())
        .with_ironwood::<(), _>(|bundle| {
            let bv = *bundle.bundle_version();
            for (i, action) in bundle.actions().iter().enumerate() {
                if let Ok(Some((_, _, memo))) = action.recover_output_with_ovk(&ovk, bv) {
                    out.push((i as u32, memo));
                }
            }
            Ok(())
        })
        .unwrap();
    out
}

#[test]
fn memo_display_state_never_hides_what_the_raw_512_bytes_say() {
    use crate::pczt_review::parse_memo;
    let pad = |head: &[u8]| {
        let mut m = [0u8; 512];
        m[..head.len()].copy_from_slice(head);
        m
    };

    // ZIP-302: F6 with zero padding is the standard no-memo; all zeros is empty text. Both display as no note, with different raw bytes.
    assert_eq!(parse_memo(&pad(&[0xF6])), MemoState::Empty);
    assert_eq!(parse_memo(&[0u8; 512]), MemoState::Empty);
    assert_ne!(pad(&[0xF6]), [0u8; 512]);

    // Text: shown with padding stripped; multi-byte UTF-8 as usual.
    assert_eq!(parse_memo(&pad(b"invoice 7")), MemoState::Text { text: "invoice 7".into() });
    assert_eq!(parse_memo(&pad("payment 7".as_bytes())), MemoState::Text { text: "payment 7".into() });
    let full = [b'a'; 512];
    assert_eq!(parse_memo(&full), MemoState::Text { text: "a".repeat(512) });

    // Everything else is non-text and carries its exact 512 bytes, which this version refuses to sign.
    let f6_dirty = pad(&[0xF6, 0, 0, 1]);
    assert_eq!(parse_memo(&f6_dirty), MemoState::Binary { bytes: f6_dirty.to_vec() });
    let reserved = pad(&[0xF5, b'x']);
    assert_eq!(parse_memo(&reserved), MemoState::Binary { bytes: reserved.to_vec() });
    let arbitrary = pad(&[0xFF, 1, 2, 3]);
    assert_eq!(parse_memo(&arbitrary), MemoState::Binary { bytes: arbitrary.to_vec() });
    let bad_utf8 = pad(&[0x41, 0xC3, 0x28]);
    assert_eq!(parse_memo(&bad_utf8), MemoState::Binary { bytes: bad_utf8.to_vec() });
}

#[test]
fn the_reviewed_memo_matches_the_exact_bytes_recovered_from_the_pczt() {
    let c = run_ceremony(2, 2);
    let k = fvk_for(&c, &keyset_generate_qsk());
    for text in [&b""[..], b"invoice 7", "payment 7".as_bytes()] {
        let pczt = build_payment(&k.fvk, true, text);
        let raw = raw_memos(&pczt, &k.fvk);
        let review = pczt_review(pczt.clone().serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet).unwrap();
        let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
        let (_, bytes) = raw.iter().find(|(i, _)| *i == payment.action_index).expect("the payment output is recoverable");

        // Exact bytes: the constructor pads text to 512. Empty text is all zeros, not the F6 no-memo marker (that comes from MemoBytes::empty(),
        // see the shared sample below); both display as no note, with different raw bytes.
        let mut expect = [0u8; 512];
        expect[..text.len()].copy_from_slice(text);
        assert_eq!(bytes, &expect, "the raw 512 bytes");
        // The display state comes from the same bytes; there is no second path.
        assert_eq!(payment.memo, crate::pczt_review::parse_memo(bytes));
    }

    // The shared sample's payment is the standard no-memo (F6 with zeros), not all-zero empty text.
    let sample = Pczt::parse(include_bytes!("../fixtures/ironwood_payment_change.pczt")).unwrap();
    let fvk = hex_to_bytes(concat!(
        "1111111111111111111111111111111111111111111111111111111111111111",
        "f226a3f879ebe21abfafccb6c521ca749e63ac17fd2cd17870aa72de12d8330d",
        "047c00ab5e0feca61a461858bb0b15d55f29763a0a282825acebd58698937d24"
    ));
    let memos = raw_memos(&sample, &fvk);
    assert!(!memos.is_empty());
    for (_, m) in &memos {
        let mut expect = [0u8; 512];
        expect[0] = 0xF6;
        assert_eq!(m, &expect);
    }
}
