/// The error type.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NoirError {
    /// The input bytes do not parse, or a participant index is out of range.
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// A FROST protocol check failed: commitments, proofs or shares did not match.
    #[error("protocol error: {message}")]
    Protocol { message: String },
    /// Wrong password, or the encrypted file was altered. The two are indistinguishable, and should be.
    #[error("authentication failed: wrong password or damaged file")]
    AuthenticationFailed,
    /// The PCZT failed independent verification, so signing must be refused. `code` is a stable machine-readable
    /// reason; `message` explains it.
    #[error("pczt rejected [{code}]: {message}")]
    PcztRejected { code: String, message: String },
}

pub(crate) fn rejected(code: &str, message: impl Into<String>) -> NoirError {
    NoirError::PcztRejected { code: code.into(), message: message.into() }
}

/// Errors from the shared crates are reported as protocol errors; they all implement `Display`.
pub(crate) fn proto(e: impl core::fmt::Display) -> NoirError {
    NoirError::Protocol { message: e.to_string() }
}

/// An input error from a shared crate.
pub(crate) fn bad_input(e: impl core::fmt::Display) -> NoirError {
    NoirError::InvalidInput { message: e.to_string() }
}

/// The caller passed bad input, or called things out of order.
pub(crate) fn bad_input_msg(message: impl Into<String>) -> NoirError {
    NoirError::InvalidInput { message: message.into() }
}
