//! Animated QR encoding: Blockchain Commons **Multipart UR** (`ur:bytes`) with fountain coding.
//!
//! A message is sealed into a CBOR byte string, split into fragments, and the fountain code turns them into an
//! unbounded sequence of QR texts. A receiver that collects enough **arbitrary** fragments -- dropped, reordered or
//! duplicated -- reconstructs the message without asking for retransmission.
//!
//! Consistent with `ur:bytes`: the payload is a CBOR byte string. Wrapping and unwrapping are done by hand here and
//! are strict about trailing bytes.
//! This layer **only moves bytes**. It provides no confidentiality or authentication: the message must already be
//! encrypted by `NoiseChannel` and authenticated above.

use std::collections::BTreeSet;
use std::sync::Mutex;

use crate::error::bad_input_msg;
use crate::NoirError;

/// Maximum message size, so a hostile or damaged QR cannot make the receiver allocate without bound.
const MAX_MESSAGE: usize = 1 << 20;

fn ur_err(e: impl core::fmt::Display) -> NoirError {
    NoirError::Protocol { message: e.to_string() }
}

/// Wrap bytes as a CBOR byte string (major type 2, definite length).
fn cbor_wrap(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut out = Vec::with_capacity(len + 9);
    match len {
        0..=23 => out.push(0x40 | len as u8),
        24..=0xff => out.extend_from_slice(&[0x58, len as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

/// Strict unwrap: exactly one definite-length byte string, its length matching the bytes present, nothing trailing.
fn cbor_unwrap(bytes: &[u8]) -> Result<Vec<u8>, NoirError> {
    let bad = || bad_input_msg("payload is not exactly one CBOR byte string");
    let first = *bytes.first().ok_or_else(bad)?;
    if first >> 5 != 2 {
        return Err(bad());
    }
    let (len, header) = match first & 0x1f {
        n @ 0..=23 => (n as usize, 1),
        24 => (*bytes.get(1).ok_or_else(bad)? as usize, 2),
        25 => (u16::from_be_bytes(bytes.get(1..3).ok_or_else(bad)?.try_into().unwrap()) as usize, 3),
        26 => (u32::from_be_bytes(bytes.get(1..5).ok_or_else(bad)?.try_into().unwrap()) as usize, 5),
        _ => return Err(bad()),
    };
    if bytes.len() != header + len {
        return Err(bad());
    }
    Ok(bytes[header..].to_vec())
}

/// The producing side of QR texts (what is shown).
#[derive(uniffi::Object)]
pub struct UrEncoder {
    inner: Mutex<ur::Encoder<'static>>,
    fragments: u32,
}

#[uniffi::export]
impl UrEncoder {
    /// `max_fragment_len` is the number of bytes each fragment carries (150-300 is a good range), not the length of the
    /// QR text.
    #[uniffi::constructor]
    pub fn new(message: Vec<u8>, max_fragment_len: u32) -> Result<Self, NoirError> {
        if message.is_empty() || message.len() > MAX_MESSAGE {
            return Err(bad_input_msg("message must be 1..=1 MiB"));
        }
        if max_fragment_len == 0 {
            return Err(bad_input_msg("max_fragment_len must be positive"));
        }
        let encoder = ur::Encoder::bytes(&cbor_wrap(&message), max_fragment_len as usize).map_err(ur_err)?;
        let fragments = encoder.fragment_count() as u32;
        Ok(Self { inner: Mutex::new(encoder), fragments })
    }

    /// The next QR text (`ur:bytes/seq-total/...`). The first `fragment_count` are the original fragments; after that
    /// come fountain-coded mixes, indefinitely.
    pub fn next_part(&self) -> Result<String, NoirError> {
        self.inner.lock().map_err(|_| ur_err("encoder state is unavailable"))?.next_part().map_err(ur_err)
    }

    /// The number of original fragments: collecting a few more than this is very likely enough to reconstruct.
    pub fn fragment_count(&self) -> u32 {
        self.fragments
    }
}

/// A side-channel tally of reconstruction progress. The `ur` library does not expose how many original fragments it
/// has recovered, so this replays its reconstruction step by step; the result matches its internal set and reaches
/// the total exactly when it does. The details have to match too: a mix reduced to a single fragment is only queued,
/// and propagation to other mixes waits for the next original fragment. Propagating more eagerly than the library
/// would show full progress before the message is actually recovered.
#[derive(Default)]
struct Progress {
    total: usize,
    solved: BTreeSet<usize>,
    /// Mixes not yet resolved, keyed by the original fragment indices each still needs.
    pending: BTreeSet<Vec<usize>>,
    /// Recovered fragments waiting to be propagated to mixes.
    queue: Vec<usize>,
    /// Frames already processed, so duplicates are ignored.
    seen: BTreeSet<Vec<usize>>,
}

impl Progress {
    fn add(&mut self, total: usize, indexes: Vec<usize>) {
        if self.total != total {
            *self = Self { total, ..Self::default() };
        }
        if !self.seen.insert(indexes.clone()) {
            return;
        }
        if indexes.len() == 1 {
            self.solved.insert(indexes[0]);
            self.queue.push(indexes[0]);
            self.process_queue();
        } else {
            let remaining: Vec<usize> = indexes.into_iter().filter(|i| !self.solved.contains(i)).collect();
            match remaining.len() {
                0 => {}
                1 => {
                    self.solved.insert(remaining[0]);
                    self.queue.push(remaining[0]);
                }
                _ => {
                    self.pending.insert(remaining);
                }
            }
        }
    }

    fn process_queue(&mut self) {
        while let Some(index) = self.queue.pop() {
            let touched: Vec<Vec<usize>> = self.pending.iter().filter(|key| key.contains(&index)).cloned().collect();
            for key in touched {
                self.pending.remove(&key);
                let reduced: Vec<usize> = key.into_iter().filter(|i| *i != index).collect();
                if reduced.len() == 1 {
                    self.solved.insert(reduced[0]);
                    self.queue.push(reduced[0]);
                } else {
                    self.pending.insert(reduced);
                }
            }
        }
    }
}

/// Read the total and which original fragments a `ur:bytes/seq-total/...` frame is made of.
fn fragment_indexes(part: &str) -> Option<(usize, Vec<usize>)> {
    let total: usize = part.split('/').nth(1)?.split('-').nth(1)?.parse().ok()?;
    let (kind, bytes) = ur::decode(part).ok()?;
    if kind != ur::ur::Kind::MultiPart {
        return None;
    }
    let fragment: ur::fountain::Part = minicbor::decode(&bytes).ok()?;
    Some((total, fragment.indexes()))
}

/// The receiving side of QR texts (the scanner).
#[derive(uniffi::Object)]
pub struct UrDecoder {
    inner: Mutex<ur::Decoder>,
    progress: Mutex<Progress>,
}

#[uniffi::export]
impl UrDecoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(ur::Decoder::default()), progress: Mutex::new(Progress::default()) }
    }

    /// Feed one scanned text. Something that is not `ur:bytes`, is malformed, or contradicts earlier fragments is an
    /// error; the caller should ignore that frame or start over. A duplicate is harmless.
    pub fn receive(&self, part: String) -> Result<(), NoirError> {
        if !part.to_ascii_lowercase().starts_with("ur:bytes/") {
            return Err(bad_input_msg("not a ur:bytes part"));
        }
        self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?.receive(&part).map_err(ur_err)?;
        // Only tally frames the library accepted; a failed tally does not affect reconstruction.
        if let Some((total, indexes)) = fragment_indexes(&part.to_ascii_lowercase()) {
            if let Ok(mut progress) = self.progress.lock() {
                progress.add(total, indexes);
            }
        }
        Ok(())
    }

    /// How many original fragments have been recovered: monotonic, reaching the total when the message is complete. This
    /// is the honest progress figure -- it does not grow with every frame received, and unlike "frames received / total"
    /// it cannot read full before the message is actually recovered.
    pub fn solved_fragments(&self) -> u32 {
        self.progress.lock().map(|p| p.solved.len() as u32).unwrap_or(0)
    }

    /// The number of original fragments the message was split into; zero until the first frame arrives.
    pub fn total_fragments(&self) -> u32 {
        self.progress.lock().map(|p| p.total as u32).unwrap_or(0)
    }

    pub fn is_complete(&self) -> Result<bool, NoirError> {
        Ok(self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?.complete())
    }

    /// The reconstructed message once complete, `None` before that. A payload that is not exactly one CBOR byte string
    /// is an error.
    pub fn message(&self) -> Result<Option<Vec<u8>>, NoirError> {
        let guard = self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?;
        match guard.message().map_err(ur_err)? {
            None => Ok(None),
            Some(bytes) => {
                let message = cbor_unwrap(&bytes)?;
                if message.len() > MAX_MESSAGE {
                    return Err(bad_input_msg("message is too large"));
                }
                Ok(Some(message))
            }
        }
    }
}

/// Exposes the wrapping and unwrapping to tests.
#[cfg(test)]
pub(crate) mod test_support {
    pub fn wrap(data: &[u8]) -> Vec<u8> {
        super::cbor_wrap(data)
    }
    pub fn unwrap(bytes: &[u8]) -> Result<Vec<u8>, crate::NoirError> {
        super::cbor_unwrap(bytes)
    }
}
