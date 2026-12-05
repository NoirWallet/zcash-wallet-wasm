use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::NoirError;

/// Derive the existing Android password verifier without changing its record format or work factor.
#[uniffi::export]
pub fn android_password_verifier(password: Vec<u8>, salt: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let password = Zeroizing::new(password);
    if password.is_empty() || salt.len() != 16 {
        return Err(NoirError::InvalidInput {
            message: "invalid password verifier input".into(),
        });
    }
    let mut derived = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(&password, &salt, 210_000, derived.as_mut());
    Ok(derived.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_existing_android_record() {
        let actual = android_password_verifier(b"CorrectPassword123!".to_vec(), (0..16).collect()).unwrap();
        assert_eq!(hex::encode(actual), "c9cb2aee6de809cf44ab6daf0138a4bffae9f6be80b215f65f985ff7108a099d");
    }

    #[test]
    fn rejects_empty_password_and_invalid_salt() {
        assert!(android_password_verifier(vec![], vec![0; 16]).is_err());
        assert!(android_password_verifier(b"test".to_vec(), vec![0; 15]).is_err());
    }
}
