use crate::NoirError;

/// The display form meant for human comparison: the first 160 bits of the fingerprint, uppercase hex in ten
/// groups of four characters, separated by spaces.
#[uniffi::export]
pub fn fingerprint_display(fingerprint: Vec<u8>) -> Result<String, NoirError> {
    if fingerprint.len() != 32 {
        return Err(NoirError::InvalidInput { message: "fingerprint must be 32 bytes".into() });
    }
    let hex: String = fingerprint[..20].iter().map(|b| format!("{b:02X}")).collect();
    Ok(hex.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" "))
}
