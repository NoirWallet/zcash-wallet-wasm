//! Ordered large messages over fresh, authenticated Noise channels.
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const LIMIT: usize = 1 << 20;
const CHUNK: usize = 32 * 1024;
const HEADER: usize = 4 + 16 + 1 + 32 + 4 + 4;
type Result<T> = std::result::Result<T, &'static str>;

pub struct Transfer {
    sending: bool,
    peer: [u8; 32],
    session: [u8; 16],
    kind: u8,
    hash: [u8; 32],
    size: usize,
    data: Zeroizing<Vec<u8>>,
}

impl Transfer {
    pub fn new(peer: &[u8], session: &[u8], kind: u8, outgoing: Option<Vec<u8>>) -> Result<Self> {
        let sending = outgoing.is_some();
        let data = Zeroizing::new(outgoing.unwrap_or_default());
        if data.len() > LIMIT || kind == 0 || (sending && data.is_empty()) {
            return Err("invalid transfer size or message type");
        }
        Ok(Self {
            sending,
            peer: peer.try_into().map_err(|_| "invalid peer")?,
            session: session.try_into().map_err(|_| "invalid session")?,
            kind,
            hash: Sha256::digest(&data).into(),
            size: data.len(),
            data,
        })
    }

    pub fn authenticate(&self, peer: &[u8]) -> Result<()> {
        if self.peer != peer {
            return Err("unexpected transfer peer");
        }
        Ok(())
    }

    pub fn next_index(&self) -> u32 {
        self.data.len().div_ceil(CHUNK) as u32
    }

    pub fn frame(&self, index: u32) -> Result<Vec<u8>> {
        if !self.sending || index >= self.next_index() {
            return Err("unknown transfer frame");
        }
        let start = index as usize * CHUNK;
        let mut frame = Vec::with_capacity(HEADER + CHUNK);
        frame.extend_from_slice(b"NVF1");
        frame.extend_from_slice(&self.session);
        frame.push(self.kind);
        frame.extend_from_slice(&self.hash);
        frame.extend_from_slice(&(self.size as u32).to_be_bytes());
        frame.extend_from_slice(&index.to_be_bytes());
        frame.extend_from_slice(&self.data[start..self.size.min(start + CHUNK)]);
        Ok(frame)
    }

    pub fn receive(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.sending || frame.len() <= HEADER || &frame[..4] != b"NVF1" || frame[4..20] != self.session || frame[20] != self.kind {
            return Err("wrong transfer session or message type");
        }
        let hash: [u8; 32] = frame[21..53].try_into().unwrap();
        let size = u32::from_be_bytes(frame[53..57].try_into().unwrap()) as usize;
        let index = u32::from_be_bytes(frame[57..HEADER].try_into().unwrap());
        if size > LIMIT
            || size <= self.data.len()
            || index != self.next_index()
            || frame.len() - HEADER != CHUNK.min(size - self.data.len())
            || (index != 0 && (self.hash != hash || self.size != size))
        {
            return Err("wrong transfer frame or offset");
        }
        self.hash = hash;
        self.size = size;
        self.data.extend_from_slice(&frame[HEADER..]);
        if self.data.len() < size {
            return Ok(None);
        }
        if Sha256::digest(&self.data)[..] != hash {
            return Err("transfer digest mismatch");
        }
        Ok(Some(self.data.to_vec()))
    }
}
