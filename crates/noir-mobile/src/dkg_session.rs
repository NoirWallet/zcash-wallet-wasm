//! DKG session state machine, with this device as one participant.
//!
//! The phases match `frost-vault-core::state::DkgPhase` on the shared side:
//! `Created → Pairing → RosterLocked → DkgR1 → R1Verified → DkgR2 → Finalized → KeysetVerified → Activated`,
//! Any failure enters `Aborted`, the terminal phase. Each step only reaches the next one; an out-of-order call
//! returns an error without changing state.
//!
//! The session holds the round-1 and round-2 secret state. The app can be killed mid-ceremony, so it offers
//! `snapshot` / `restore`: the snapshot contains secrets, the caller must keep it in the keychain, and it must be
//! deleted as soon as the ceremony ends (Activated or Aborted). Unlike a signing nonce, a DKG round secret can be
//! persisted and resumed safely.

use std::collections::BTreeMap;
use std::sync::Mutex;

use frost_vault_core::state::DkgPhase;
use zeroize::Zeroize;

use crate::ceremony::{dkg_part1, dkg_part2, dkg_part3, DkgFinalOutput};
use crate::{bad_input_msg, keyset_derive, session_id16, NoirError, SlotBytes, VaultKeysetInfo, VaultNetwork};

/// Device identity public key length: an uncompressed P-256 point (`KGDeviceIdentity`).
const IDENTITY_KEY_LEN: usize = 65;
const SNAPSHOT_VERSION: u8 = 1;

/// DKG phase.
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgStage {
    Created,
    Pairing,
    RosterLocked,
    DkgR1,
    R1Verified,
    DkgR2,
    Finalized,
    KeysetVerified,
    Activated,
    Aborted,
}

fn stage_of(phase: DkgPhase) -> DkgStage {
    match phase {
        DkgPhase::Created => DkgStage::Created,
        DkgPhase::Pairing => DkgStage::Pairing,
        DkgPhase::RosterLocked => DkgStage::RosterLocked,
        DkgPhase::DkgR1 => DkgStage::DkgR1,
        DkgPhase::R1Verified => DkgStage::R1Verified,
        DkgPhase::DkgR2 => DkgStage::DkgR2,
        DkgPhase::Finalized => DkgStage::Finalized,
        DkgPhase::KeysetVerified => DkgStage::KeysetVerified,
        DkgPhase::Activated => DkgStage::Activated,
        DkgPhase::Aborted => DkgStage::Aborted,
    }
}

fn phase_code(phase: DkgPhase) -> u8 {
    stage_of(phase) as u8
}

fn phase_from_code(code: u8) -> Option<DkgPhase> {
    use DkgPhase::*;
    Some(match code {
        0 => Created,
        1 => Pairing,
        2 => RosterLocked,
        3 => DkgR1,
        4 => R1Verified,
        5 => DkgR2,
        6 => Finalized,
        7 => KeysetVerified,
        8 => Activated,
        9 => Aborted,
        _ => return None,
    })
}

#[derive(uniffi::Object)]
pub struct DkgSession {
    inner: Mutex<State>,
}

struct State {
    phase: DkgPhase,
    session_id: [u8; 16],
    participants: u16,
    threshold: u16,
    slot: u8,
    /// Roster: slot -> device identity public key.
    roster: BTreeMap<u8, Vec<u8>>,
    /// This device's secret for the current round: round1 after the first, round2 after the second.
    secret: Vec<u8>,
    /// Round-1 broadcasts, this device's included.
    round1: BTreeMap<u8, Vec<u8>>,
    /// Round-2 packages addressed to this device.
    round2_in: BTreeMap<u8, Vec<u8>>,
    /// The group key `ak`; available once Finalized.
    group_key: Vec<u8>,
    /// The keyset fingerprint; available once KeysetVerified.
    fingerprint: Vec<u8>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl State {
    fn require(&self, expected: DkgPhase) -> Result<(), NoirError> {
        if self.phase == DkgPhase::Aborted {
            return Err(bad_input_msg("the DKG session was aborted"));
        }
        if self.phase != expected {
            return Err(bad_input_msg(format!("expected stage {:?}, but the session is at {:?}", stage_of(expected), stage_of(self.phase))));
        }
        Ok(())
    }

    fn peers(&self) -> Vec<u8> {
        (0..self.participants as u8).filter(|s| *s != self.slot).collect()
    }

    fn abort(&mut self) {
        self.phase = DkgPhase::Aborted;
        self.secret.zeroize();
        self.secret.clear();
        self.round1.clear();
        self.round2_in.clear();
    }

    /// An upstream protocol error means a participant sent bad data, and the whole ceremony is void.
    fn abort_on<T>(&mut self, r: Result<T, NoirError>) -> Result<T, NoirError> {
        if r.is_err() {
            self.abort();
        }
        r
    }

    fn slot_data(map: &BTreeMap<u8, Vec<u8>>) -> Vec<SlotBytes> {
        map.iter().map(|(slot, data)| SlotBytes { slot: *slot, data: data.clone() }).collect()
    }
}

#[uniffi::export]
impl DkgSession {
    /// Create a session. Only 2-of-2, 2-of-3 and 3-of-3 are supported; `session_id` is 16 bytes and must be the same
    /// on every device.
    #[uniffi::constructor]
    pub fn new(session_id: Vec<u8>, participants: u16, threshold: u16, slot: u8) -> Result<Self, NoirError> {
        let session_id = session_id16(&session_id)?;
        if !matches!((threshold, participants), (2, 2) | (2, 3) | (3, 3)) {
            return Err(bad_input_msg("only 2-of-2, 2-of-3 and 3-of-3 are supported"));
        }
        if slot as u16 >= participants {
            return Err(bad_input_msg("slot is outside the roster"));
        }
        Ok(Self {
            inner: Mutex::new(State {
                phase: DkgPhase::Created,
                session_id,
                participants,
                threshold,
                slot,
                roster: BTreeMap::new(),
                secret: Vec::new(),
                round1: BTreeMap::new(),
                round2_in: BTreeMap::new(),
                group_key: Vec::new(),
                fingerprint: Vec::new(),
            }),
        })
    }

    /// Restore from a snapshot to continue a ceremony after the app was killed. An untrustworthy snapshot is an error.
    #[uniffi::constructor]
    pub fn restore(snapshot: Vec<u8>) -> Result<Self, NoirError> {
        decode_snapshot(&snapshot).map(|state| Self { inner: Mutex::new(state) })
    }

    /// Serialize the current state. **It contains secrets**: keychain only, and delete it when the ceremony ends.
    pub fn snapshot(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(encode_snapshot(&s))
    }

    pub fn stage(&self) -> Result<DkgStage, NoirError> {
        Ok(stage_of(self.lock()?.phase))
    }

    pub fn session_id(&self) -> Result<Vec<u8>, NoirError> {
        Ok(self.lock()?.session_id.to_vec())
    }

    /// Created -> Pairing: begin pairing with the other devices.
    pub fn begin_pairing(&self) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Created)?;
        s.phase = DkgPhase::Pairing;
        Ok(())
    }

    /// Pairing -> RosterLocked: lock the roster. It must contain exactly one identity key per slot, all distinct.
    pub fn lock_roster(&self, identities: Vec<SlotBytes>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Pairing)?;
        let roster = crate::to_map(&identities)?;
        if roster.len() != s.participants as usize || (0..s.participants as u8).any(|slot| !roster.contains_key(&slot)) {
            return Err(bad_input_msg("the roster must contain exactly one identity key for every slot"));
        }
        if roster.values().any(|k| k.len() != IDENTITY_KEY_LEN) {
            return Err(bad_input_msg("identity keys must be 65-byte uncompressed points"));
        }
        let mut seen: Vec<&Vec<u8>> = roster.values().collect();
        seen.sort();
        seen.dedup();
        if seen.len() != roster.len() {
            return Err(bad_input_msg("two slots share one identity key"));
        }
        s.roster = roster;
        s.phase = DkgPhase::RosterLocked;
        Ok(())
    }

    /// RosterLocked -> DkgR1: produce the round-1 broadcast, including this ceremony's static X25519 public key, to
    /// be sent to every other device.
    pub fn start_round1(&self) -> Result<Vec<u8>, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::RosterLocked)?;
        let out = dkg_part1(s.session_id.to_vec(), s.participants, s.threshold, s.slot);
        let out = s.abort_on(out)?;
        s.secret = out.secret.clone();
        let me = s.slot;
        s.round1.insert(me, out.broadcast.clone());
        s.phase = DkgPhase::DkgR1;
        Ok(out.broadcast)
    }

    /// A round-1 broadcast from `slot` while in DkgR1. Receiving different content twice is treated as misbehaviour
    /// and voids the ceremony.
    pub fn receive_round1(&self, slot: u8, data: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR1)?;
        if slot == s.slot || slot as u16 >= s.participants {
            return Err(bad_input_msg("round-1 message is not from a peer in this roster"));
        }
        if data.is_empty() {
            return Err(bad_input_msg("empty round-1 message"));
        }
        match s.round1.get(&slot) {
            Some(existing) if *existing == data => Ok(()),
            Some(_) => {
                s.abort();
                Err(NoirError::Protocol { message: format!("slot {slot} sent two different round-1 messages") })
            }
            None => {
                s.round1.insert(slot, data);
                Ok(())
            }
        }
    }

    /// Slots whose round-1 broadcast has not arrived yet.
    pub fn missing_round1(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(s.peers().into_iter().filter(|p| !s.round1.contains_key(p)).collect())
    }

    /// DkgR1 -> R1Verified: confirm every broadcast arrived.
    /// Note: the shared side has no Echo/Cert payload yet, so this only confirms completeness; it cannot stop a
    /// coordinator from showing different devices different broadcasts.
    pub fn verify_round1(&self) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR1)?;
        if !s.peers().into_iter().all(|p| s.round1.contains_key(&p)) {
            return Err(bad_input_msg("round-1 messages are still missing"));
        }
        s.phase = DkgPhase::R1Verified;
        Ok(())
    }

    /// R1Verified -> DkgR2: produce the round-2 packages for each peer, sealed to the recipient.
    pub fn start_round2(&self) -> Result<Vec<SlotBytes>, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::R1Verified)?;
        let out = dkg_part2(s.participants, s.slot, s.secret.clone(), State::slot_data(&s.round1));
        let out = s.abort_on(out)?;
        s.secret.zeroize();
        s.secret = out.secret.clone();
        s.phase = DkgPhase::DkgR2;
        Ok(out.outgoing)
    }

    /// A round-2 package from `slot` addressed to this device, while in DkgR2.
    pub fn receive_round2(&self, slot: u8, data: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR2)?;
        if slot == s.slot || slot as u16 >= s.participants {
            return Err(bad_input_msg("round-2 message is not from a peer in this roster"));
        }
        if data.is_empty() {
            return Err(bad_input_msg("empty round-2 message"));
        }
        match s.round2_in.get(&slot) {
            Some(existing) if *existing == data => Ok(()),
            Some(_) => {
                s.abort();
                Err(NoirError::Protocol { message: format!("slot {slot} sent two different round-2 messages") })
            }
            None => {
                s.round2_in.insert(slot, data);
                Ok(())
            }
        }
    }

    pub fn missing_round2(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(s.peers().into_iter().filter(|p| !s.round2_in.contains_key(p)).collect())
    }

    /// DkgR2 -> Finalized: obtain the Key Share and the group key. The secret in the return value must go into secure
    /// storage immediately. A single package that fails verification voids the ceremony.
    pub fn finalize(&self) -> Result<DkgFinalOutput, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR2)?;
        if !s.peers().into_iter().all(|p| s.round2_in.contains_key(&p)) {
            return Err(bad_input_msg("round-2 messages are still missing"));
        }
        let out = dkg_part3(s.participants, s.slot, s.secret.clone(), State::slot_data(&s.round1), State::slot_data(&s.round2_in));
        let out = s.abort_on(out)?;
        s.secret.zeroize();
        s.secret.clear();
        s.round2_in.clear();
        s.group_key = out.group_verifying_key.clone();
        s.phase = DkgPhase::Finalized;
        Ok(out)
    }

    /// Finalized -> KeysetVerified: derive the keyset from the received `qsk` and this ceremony's group key. The
    /// returned fingerprint is compared with the other devices by a person. A failed derivation (a `qsk` that does not
    /// match the group key, say) voids the ceremony.
    pub fn verify_keyset(&self, qsk: Vec<u8>, network: VaultNetwork) -> Result<VaultKeysetInfo, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Finalized)?;
        let info = keyset_derive(s.group_key.clone(), qsk, network, 0);
        let info = s.abort_on(info)?;
        s.fingerprint = info.fingerprint.clone();
        s.phase = DkgPhase::KeysetVerified;
        Ok(info)
    }

    /// Derive with this ceremony's group key. Retain the secret separately from the session snapshot.
    pub fn verify_zip2005_keyset(&self, sk: Vec<u8>, network: VaultNetwork) -> Result<crate::Zip2005KeysetInfo, NoirError> {
        let mut sk = zeroize::Zeroizing::new(sk);
        let mut s = self.lock()?;
        s.require(DkgPhase::Finalized)?;
        let info = crate::keyset_derive_zip2005(s.group_key.clone(), std::mem::take(&mut *sk), network, 0);
        let info = s.abort_on(info)?;
        s.fingerprint = info.keyset.fingerprint.clone();
        s.phase = DkgPhase::KeysetVerified;
        Ok(info)
    }

    /// KeysetVerified -> Activated: the user compared fingerprints with the other devices. `confirmed_fingerprint` must
    /// equal the one derived here, otherwise an error is returned and the phase stays KeysetVerified (the user can
    /// retry or give up).
    pub fn activate(&self, confirmed_fingerprint: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::KeysetVerified)?;
        if confirmed_fingerprint != s.fingerprint {
            return Err(NoirError::Protocol { message: "the confirmed fingerprint does not match this device's keyset".into() });
        }
        s.phase = DkgPhase::Activated;
        Ok(())
    }

    /// Aborting is possible from any phase. It clears the round secret and the session cannot be used again.
    pub fn abort(&self) -> Result<(), NoirError> {
        self.lock()?.abort();
        Ok(())
    }
}

impl DkgSession {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, NoirError> {
        self.inner.lock().map_err(|_| NoirError::Protocol { message: "session state is unavailable".into() })
    }
}

// ---- Snapshot encoding: version || phase || session id || participants || threshold || slot || fields, each
// length-prefixed ----

fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn put_map(out: &mut Vec<u8>, map: &BTreeMap<u8, Vec<u8>>) {
    out.push(map.len() as u8);
    for (slot, data) in map {
        out.push(*slot);
        put_bytes(out, data);
    }
}

fn encode_snapshot(s: &State) -> Vec<u8> {
    let mut out = vec![SNAPSHOT_VERSION, phase_code(s.phase)];
    out.extend_from_slice(&s.session_id);
    out.extend_from_slice(&s.participants.to_le_bytes());
    out.extend_from_slice(&s.threshold.to_le_bytes());
    out.push(s.slot);
    put_map(&mut out, &s.roster);
    put_bytes(&mut out, &s.secret);
    put_map(&mut out, &s.round1);
    put_map(&mut out, &s.round2_in);
    put_bytes(&mut out, &s.group_key);
    put_bytes(&mut out, &s.fingerprint);
    out
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], NoirError> {
        if self.data.len() < n {
            return Err(bad_input_msg("the snapshot is truncated"));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, NoirError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NoirError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, NoirError> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn map(&mut self) -> Result<BTreeMap<u8, Vec<u8>>, NoirError> {
        let count = self.u8()?;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let slot = self.u8()?;
            let data = self.bytes()?;
            if map.insert(slot, data).is_some() {
                return Err(bad_input_msg("the snapshot repeats a slot"));
            }
        }
        Ok(map)
    }
}

fn decode_snapshot(bytes: &[u8]) -> Result<State, NoirError> {
    let mut r = Reader { data: bytes };
    if r.u8()? != SNAPSHOT_VERSION {
        return Err(bad_input_msg("unsupported snapshot version"));
    }
    let phase = phase_from_code(r.u8()?).ok_or_else(|| bad_input_msg("unknown stage in snapshot"))?;
    let session_id: [u8; 16] = r.take(16)?.try_into().unwrap();
    let participants = r.u16()?;
    let threshold = r.u16()?;
    let slot = r.u8()?;
    if !matches!((threshold, participants), (2, 2) | (2, 3) | (3, 3)) || slot as u16 >= participants {
        return Err(bad_input_msg("the snapshot describes an unsupported mode or slot"));
    }
    let state = State {
        phase,
        session_id,
        participants,
        threshold,
        slot,
        roster: r.map()?,
        secret: r.bytes()?,
        round1: r.map()?,
        round2_in: r.map()?,
        group_key: r.bytes()?,
        fingerprint: r.bytes()?,
    };
    if !r.data.is_empty() {
        return Err(bad_input_msg("trailing bytes after the snapshot"));
    }
    // A snapshot can be tampered with, so the data its phase requires must be complete and every slot must be in the
    // roster.
    let in_roster = |m: &BTreeMap<u8, Vec<u8>>| m.keys().all(|k| (*k as u16) < participants);
    if !in_roster(&state.roster) || !in_roster(&state.round1) || !in_roster(&state.round2_in) {
        return Err(bad_input_msg("the snapshot references a slot outside the roster"));
    }
    let needs_secret = matches!(phase, DkgPhase::DkgR1 | DkgPhase::R1Verified | DkgPhase::DkgR2);
    let needs_roster = phase >= DkgPhase::RosterLocked && phase != DkgPhase::Aborted;
    let needs_group = matches!(phase, DkgPhase::Finalized | DkgPhase::KeysetVerified | DkgPhase::Activated);
    let needs_fingerprint = matches!(phase, DkgPhase::KeysetVerified | DkgPhase::Activated);
    if (needs_secret && state.secret.is_empty())
        || (needs_roster && state.roster.len() != participants as usize)
        || (needs_group && state.group_key.len() != 32)
        || (needs_fingerprint && state.fingerprint.len() != 32)
    {
        return Err(bad_input_msg("the snapshot is missing data for its stage"));
    }
    Ok(state)
}
