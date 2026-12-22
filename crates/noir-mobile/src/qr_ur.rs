use crate::NoirError;
use frost_vault_core::qr::{self, QrError};

fn convert(error: QrError) -> NoirError {
    match error {
        QrError::Invalid(message) => NoirError::InvalidInput { message },
        QrError::Protocol(message) => NoirError::Protocol { message },
    }
}

#[derive(uniffi::Object)]
pub struct UrEncoder(qr::UrEncoder);

#[uniffi::export]
impl UrEncoder {
    #[uniffi::constructor]
    pub fn new(message: Vec<u8>, max_fragment_len: u32) -> Result<Self, NoirError> {
        qr::UrEncoder::new(message, max_fragment_len).map(Self).map_err(convert)
    }

    pub fn next_part(&self) -> Result<String, NoirError> {
        self.0.next_part().map_err(convert)
    }

    pub fn fragment_count(&self) -> u32 {
        self.0.fragment_count()
    }
}

#[derive(uniffi::Object)]
pub struct UrDecoder(qr::UrDecoder);

#[uniffi::export]
impl UrDecoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self(qr::UrDecoder::new())
    }

    pub fn receive(&self, part: String) -> Result<(), NoirError> {
        self.0.receive(part).map_err(convert)
    }

    pub fn solved_fragments(&self) -> u32 {
        self.0.solved_fragments()
    }

    pub fn total_fragments(&self) -> u32 {
        self.0.total_fragments()
    }

    pub fn is_complete(&self) -> Result<bool, NoirError> {
        self.0.is_complete().map_err(convert)
    }

    pub fn message(&self) -> Result<Option<Vec<u8>>, NoirError> {
        self.0.message().map_err(convert)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    pub use frost_vault_core::qr::{cbor_unwrap as unwrap, cbor_wrap as wrap};
}
