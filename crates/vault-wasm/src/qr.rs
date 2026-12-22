use frost_vault_core::qr::{self, QrError};
use wasm_bindgen::prelude::*;

fn convert(error: QrError) -> JsError {
    match error {
        QrError::Invalid(msg) | QrError::Protocol(msg) => JsError::new(&msg),
    }
}

#[wasm_bindgen]
pub struct UrEncoder(qr::UrEncoder);

#[wasm_bindgen]
impl UrEncoder {
    #[wasm_bindgen(constructor)]
    pub fn new(message: Vec<u8>, max_fragment_len: u32) -> Result<Self, JsError> {
        qr::UrEncoder::new(message, max_fragment_len).map(Self).map_err(convert)
    }

    pub fn next_part(&self) -> Result<String, JsError> {
        self.0.next_part().map_err(convert)
    }

    pub fn fragment_count(&self) -> u32 {
        self.0.fragment_count()
    }
}

#[wasm_bindgen]
pub struct UrDecoder(qr::UrDecoder);

#[wasm_bindgen]
impl UrDecoder {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self(qr::UrDecoder::new())
    }

    pub fn receive(&self, part: String) -> Result<(), JsError> {
        self.0.receive(part).map_err(convert)
    }

    pub fn solved_fragments(&self) -> u32 {
        self.0.solved_fragments()
    }

    pub fn total_fragments(&self) -> u32 {
        self.0.total_fragments()
    }

    pub fn is_complete(&self) -> Result<bool, JsError> {
        self.0.is_complete().map_err(convert)
    }

    pub fn message(&self) -> Result<Option<Vec<u8>>, JsError> {
        self.0.message().map_err(convert)
    }
}
