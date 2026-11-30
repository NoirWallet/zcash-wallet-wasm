//! The "phone side" of the interop test: runs the phone's half of the DKG entirely through noir-core, the same layer
//! iOS calls. `interop/run.mjs` drives it over stdin/stdout against the extension's WASM (the Coordinator).
//!
//! Protocol: one command per line, space-separated arguments, all bytes in hex; the reply is `ok <...>` or
//! `err <reason>`.
//!   start <participants> <threshold> <slot> <session id>   -> ok <DKG_R1 envelope>
//!   bundle <DKG_R1_BUNDLE envelope>    -> ok <all broadcasts as this device sees them (batch_pack)> <DKG_R2_BATCH envelope>
//!   inbox <DKG_R2_INBOX envelope>      -> ok <group key> <static key> <all static keys (batch_pack)>
//!   keyset <sealedQsk from KEYSET_SETUP> <mainnet:1|0> -> ok <fingerprint> <address>
//!   ur-encode <message> <fragment bytes> <fragment count> -> ok <UR texts...> (space separated: the first fragment_count
//!                                                            are the original fragments, then mixes)
//!   ur-decode <UR texts...>            -> ok <reconstructed message>
//!
//! Envelopes are produced the way `KGDkgFlow` produces them: sequence from 0, recipient is the coordinator's reserved
//! slot, and the checks on incoming envelopes match as well.

use std::io::{BufRead, Write};

use noir_core::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}

struct Phone {
    participants: u16,
    slot: u8,
    session: Vec<u8>,
    secret1: Vec<u8>,
    broadcast: Vec<u8>,
    broadcasts: Vec<SlotBytes>,
    secret2: Vec<u8>,
    group_key: Vec<u8>,
    static_secret: Vec<u8>,
    statics: Vec<SlotBytes>,
    last_inbound: Option<u32>,
}

impl Phone {
    fn check_inbound(&mut self, bytes: &[u8], ty: &str, round: u8) -> Result<Vec<u8>, String> {
        let info = envelope_decode(bytes.to_vec()).map_err(|e| format!("decode: {e:?}"))?;
        if info.msg_type != msg_type_code(ty.into()).map_err(|e| format!("{e:?}"))? { return Err("type".into()) }
        if info.session_id != self.session { return Err("session".into()) }
        if info.sender != coordinator_slot() { return Err("sender".into()) }
        if info.recipient != self.slot { return Err("recipient".into()) }
        if info.round != round { return Err("round".into()) }
        if let Some(last) = self.last_inbound { if info.sequence <= last { return Err("sequence".into()) } }
        self.last_inbound = Some(info.sequence);
        Ok(info.payload)
    }

    fn handle(&mut self, line: &str) -> Result<String, String> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["start", n, t, slot, session] => {
                let (n, t, slot): (u16, u16, u8) = (n.parse().unwrap(), t.parse().unwrap(), slot.parse().unwrap());
                let out = dkg_part1(unhex(session), n, t, slot).map_err(|e| format!("{e:?}"))?;
                self.participants = n;
                self.slot = slot;
                self.session = unhex(session);
                self.secret1 = out.secret;
                self.broadcast = out.broadcast.clone();
                let env = envelope_build(msg_type_code("dkgR1".into()).unwrap(), 1, slot, coordinator_slot(), 0, self.session.clone(), out.broadcast)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(hex(&env))
            }
            ["bundle", env] => {
                let payload = self.check_inbound(&unhex(env), "dkgR1Bundle", 1)?;
                let mut items = batch_unpack(payload).map_err(|e| format!("{e:?}"))?;
                // The coordinator may relay but not rewrite: its entry for this device must match what this device sent,
                // byte for byte.
                let mine = items.iter().find(|i| i.slot == self.slot).ok_or("own broadcast missing")?;
                if mine.data != self.broadcast { return Err("own broadcast altered".into()) }
                items.sort_by_key(|i| i.slot);
                if items.len() != self.participants as usize { return Err("incomplete set".into()) }
                let packed = batch_pack(items.clone()).map_err(|e| format!("{e:?}"))?;
                let out = dkg_part2(self.participants, self.slot, self.secret1.clone(), items.clone()).map_err(|e| format!("{e:?}"))?;
                // The static keys the engine collected from the broadcasts must match the statics the caller supplied.
                for i in &items {
                    let from_broadcast = dkg_broadcast_static_public(i.data.clone()).map_err(|e| format!("{e:?}"))?;
                    let upstream = out.statics.iter().find(|s| s.slot == i.slot).ok_or("statics missing slot")?;
                    if upstream.data != from_broadcast { return Err(format!("statics disagree at slot {}", i.slot)) }
                }
                self.broadcasts = items;
                self.secret2 = out.secret;
                let batch = batch_pack(out.outgoing).map_err(|e| format!("{e:?}"))?;
                let env = envelope_build(msg_type_code("dkgR2Batch".into()).unwrap(), 2, self.slot, coordinator_slot(), 1, self.session.clone(), batch)
                    .map_err(|e| format!("{e:?}"))?;
                Ok(format!("{} {}", hex(&packed), hex(&env)))
            }
            ["inbox", env] => {
                let payload = self.check_inbound(&unhex(env), "dkgR2Inbox", 2)?;
                let incoming = batch_unpack(payload).map_err(|e| format!("{e:?}"))?;
                let out = dkg_part3(self.participants, self.slot, self.secret2.clone(), self.broadcasts.clone(), incoming).map_err(|e| format!("{e:?}"))?;
                self.group_key = out.group_verifying_key.clone();
                self.static_secret = out.static_secret;
                self.statics = out.statics.clone();
                let packed = batch_pack(out.statics).map_err(|e| format!("{e:?}"))?;
                Ok(format!("{} {} {}", hex(&out.group_verifying_key), hex(&out.static_public), hex(&packed)))
            }
            ["keyset", sealed, mainnet] => {
                let coordinator_static = self.statics.iter().find(|s| s.slot == 0).ok_or("no coordinator static")?.data.clone();
                let prologue = sealed_prologue(self.statics.clone()).map_err(|e| format!("{e:?}"))?;
                let qsk = sealed_open(self.static_secret.clone(), coordinator_static, prologue, unhex(sealed)).map_err(|e| format!("open: {e:?}"))?;
                let net = if *mainnet == "1" { VaultNetwork::Mainnet } else { VaultNetwork::Testnet };
                let info = keyset_derive(self.group_key.clone(), qsk, net, 0).map_err(|e| format!("{e:?}"))?;
                Ok(format!("{} {}", hex(&info.fingerprint), info.address))
            }
            ["ur-encode", msg, max_len, count] => {
                let enc = UrEncoder::new(unhex(msg), max_len.parse().unwrap()).map_err(|e| format!("{e:?}"))?;
                let n: usize = count.parse().unwrap();
                let mut parts = vec![];
                for _ in 0..n.max(enc.fragment_count() as usize) { parts.push(enc.next_part().map_err(|e| format!("{e:?}"))?) }
                Ok(parts.join(" "))
            }
            ["ur-decode", rest @ ..] => {
                let dec = UrDecoder::new();
                for part in rest {
                    dec.receive(part.to_string()).map_err(|e| format!("{e:?}"))?;
                    if dec.is_complete().map_err(|e| format!("{e:?}"))? { break }
                }
                match dec.message().map_err(|e| format!("{e:?}"))? {
                    Some(m) => Ok(hex(&m)),
                    None => Err("incomplete".into()),
                }
            }
            _ => Err(format!("unknown command: {line}")),
        }
    }
}

fn main() {
    let mut phone = Phone {
        participants: 0, slot: 0, session: vec![], secret1: vec![], broadcast: vec![], broadcasts: vec![],
        secret2: vec![], group_key: vec![], static_secret: vec![], statics: vec![], last_inbound: None,
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        if line.trim().is_empty() { continue }
        let reply = match phone.handle(&line) {
            Ok(r) => format!("ok {r}"),
            Err(e) => format!("err {e}"),
        };
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
    }
}
