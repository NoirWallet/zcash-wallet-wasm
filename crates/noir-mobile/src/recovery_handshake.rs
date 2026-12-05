use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{share_scalar_prove, share_scalar_verifying_share, NoirError};

const REQUEST_PURPOSE: &[u8] = b"noir/recover-request/v1";
const REPLY_INFO: &[u8] = b"noir/recover-reply/v1";

fn invalid(message: &str) -> NoirError {
    NoirError::InvalidInput { message: message.into() }
}

fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; 32], NoirError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).map_err(|_| invalid("HKDF expansion failed"))?;
    Ok(out)
}

fn identity_key_seed(seed: &[u8], info: &[u8]) -> Result<[u8; 32], NoirError> {
    if seed.len() != 32 {
        return Err(invalid("identity seed must be 32 bytes"));
    }
    hkdf_sha256(seed, &[], info)
}

#[uniffi::export]
pub fn identity_public_from_seed(seed: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let ed_seed = identity_key_seed(&seed, b"noir.identity.ed25519.v1")?;
    let x_seed = identity_key_seed(&seed, b"noir.identity.x25519.v1")?;
    let signing = SigningKey::from_bytes(&ed_seed);
    let agreement = StaticSecret::from(x_seed);
    let mut public = Vec::with_capacity(65);
    public.push(1);
    public.extend_from_slice(&signing.verifying_key().to_bytes());
    public.extend_from_slice(PublicKey::from(&agreement).as_bytes());
    Ok(public)
}

#[uniffi::export]
pub fn identity_sign(seed: Vec<u8>, context: String, message: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let ed_seed = identity_key_seed(&seed, b"noir.identity.ed25519.v1")?;
    let key = SigningKey::from_bytes(&ed_seed);
    let mut signed = format!("NoirDeviceSig v1|{context}|").into_bytes();
    signed.extend_from_slice(&message);
    Ok(key.sign(&signed).to_bytes().to_vec())
}

#[uniffi::export]
pub fn identity_verify(public: Vec<u8>, context: String, message: Vec<u8>, signature: Vec<u8>) -> bool {
    if public.len() != 65 || public[0] != 1 {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(&public[1..33].try_into().expect("checked length")) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&signature) else {
        return false;
    };
    let mut signed = format!("NoirDeviceSig v1|{context}|").into_bytes();
    signed.extend_from_slice(&message);
    key.verify(&signed, &signature).is_ok()
}

#[derive(uniffi::Record)]
pub struct RecoverRequestData {
    pub bytes: Vec<u8>,
    pub ephemeral_secret: Vec<u8>,
}

#[uniffi::export]
pub fn recover_request_create(scalar: Vec<u8>, identity_public: Vec<u8>, issued_at: u64) -> Result<RecoverRequestData, NoirError> {
    if identity_public.len() != 65 || identity_public[0] != 1 {
        return Err(invalid("identity public key must be 65 bytes"));
    }
    let verifying_share = share_scalar_verifying_share(scalar.clone())?;
    let mut ephemeral_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut ephemeral_bytes);
    let ephemeral = StaticSecret::from(ephemeral_bytes);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let time = issued_at.to_be_bytes();

    let mut signed = REQUEST_PURPOSE.to_vec();
    signed.push(1);
    signed.extend_from_slice(&identity_public);
    signed.extend_from_slice(ephemeral_public.as_bytes());
    signed.extend_from_slice(&time);
    let proof = share_scalar_prove(scalar, signed)?;

    let mut bytes = Vec::with_capacity(202);
    bytes.push(1);
    bytes.extend_from_slice(&verifying_share);
    bytes.extend_from_slice(&identity_public);
    bytes.extend_from_slice(ephemeral_public.as_bytes());
    bytes.extend_from_slice(&time);
    bytes.extend_from_slice(&proof);
    Ok(RecoverRequestData {
        bytes,
        ephemeral_secret: ephemeral.to_bytes().to_vec(),
    })
}

#[uniffi::export]
pub fn recover_reply_open(request: Vec<u8>, ephemeral_secret: Vec<u8>, reply: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    if request.len() != 202 || request[0] != 1 || ephemeral_secret.len() != 32 || reply.len() < 61 || reply[0] != 1 {
        return Err(invalid("invalid recovery reply"));
    }
    let secret = StaticSecret::from(<[u8; 32]>::try_from(ephemeral_secret.as_slice()).map_err(|_| invalid("invalid ephemeral secret"))?);
    let peer = PublicKey::from(<[u8; 32]>::try_from(&reply[1..33]).map_err(|_| invalid("invalid reply public key"))?);
    let shared = secret.diffie_hellman(&peer);
    let salt = Sha256::digest(&request);
    let key = hkdf_sha256(shared.as_bytes(), &salt, REPLY_INFO)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| invalid("invalid recovery key"))?;
    cipher
        .decrypt(
            Nonce::from_slice(&reply[33..45]),
            Payload {
                msg: &reply[45..],
                aad: &reply[..33],
            },
        )
        .map_err(|_| invalid("invalid recovery reply"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_proof_verify;

    #[test]
    fn derives_and_verifies_device_identity() {
        let seed = vec![0x42; 32];
        let public = identity_public_from_seed(seed.clone()).unwrap();
        assert_eq!(public, identity_public_from_seed(seed.clone()).unwrap());
        assert_eq!((public.len(), public[0]), (65, 1));
        assert_eq!(
            hex::encode(&public),
            "01bcabc32264a90b6b461ebff605b58375ed67fd042deb68610aa66421fba29c347619bf5d35c80562343cbd5ffdf1a68e166b9bfe7e6920e775ec7a4563956929",
        );
        let context = "recover-request".to_owned();
        let message = vec![0, 1, 0xff];
        let signature = identity_sign(seed, context.clone(), message.clone()).unwrap();
        assert_eq!(
            hex::encode(&signature),
            "90aaec15cb927177995f1d3dbdbe16a964b9bdd9532d5981dd6b447e77a7bddc0de0bf560367cd204500961f72ed2500f9a21349db0b8cd60877db329f8faa0d",
        );
        assert!(identity_verify(public.clone(), context.clone(), message.clone(), signature.clone()));
        assert!(!identity_verify(public.clone(), "other".into(), message.clone(), signature.clone()));
        assert!(!identity_verify(public.clone(), context.clone(), vec![0, 1, 0xfe], signature.clone()));
        assert!(!identity_verify(public[..64].to_vec(), context.clone(), message.clone(), signature.clone()));
        let mut tampered = signature;
        tampered[0] ^= 1;
        assert!(!identity_verify(public, context.clone(), message.clone(), tampered));
        assert!(matches!(identity_sign(vec![0; 31], context, message), Err(NoirError::InvalidInput { .. })));
        assert!(matches!(identity_public_from_seed(vec![0; 33]), Err(NoirError::InvalidInput { .. })));
    }

    #[test]
    fn recovery_request_encodes_and_proves_share_possession() {
        let mut scalar = vec![0; 32];
        scalar[0] = 7;
        let verifying_share = share_scalar_verifying_share(scalar.clone()).unwrap();
        let identity = identity_public_from_seed(vec![0x42; 32]).unwrap();
        let request = recover_request_create(scalar, identity.clone(), 0x0102_0304_0506_0708).unwrap();
        let bytes = request.bytes;
        assert_eq!(bytes.len(), 202);
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1..33], verifying_share);
        assert_eq!(bytes[33..98], identity);
        let secret = StaticSecret::from(<[u8; 32]>::try_from(request.ephemeral_secret).unwrap());
        assert_eq!(&bytes[98..130], PublicKey::from(&secret).as_bytes());
        assert_eq!(bytes[130..138], [1, 2, 3, 4, 5, 6, 7, 8]);
        let mut message = b"noir/recover-request/v1\x01".to_vec();
        message.extend_from_slice(&bytes[33..138]);
        assert!(share_proof_verify(verifying_share, message, bytes[138..202].to_vec()));
    }

    #[test]
    fn opens_ios_extension_fixture_and_rejects_tampering() {
        let request = hex::decode("01629208349e50fd3c5f5cc6d24aa7528e4e8b969d0481fcf4f4d5f48e021330000122222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222222ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b000000006553f100ac30e63dfd7085a32f81f6ddb0813a6831bee5b3fcde430c34d913eba54f77996f876f7fc180865589bad9d547a34c0911907f46bb55e89029dad605e0720e1f").unwrap();
        let reply = hex::decode("01fa9c591377d967b184ceeb900eb693c7654623d591409047600239381d72e668d9ae28d1e9336a702501dc9b9512e7219d6ad647e379abdb3530f9c8edd75f3c58c84e308bccbc07e4b79a0073ae2d42e13826f0085c3ae82568497eae63d29a7b1b5f67814466dce46ceb7e76bc814e7c731a0923c6cdba4c4b3cf584acff738467bc18ddb38f376ec9f45a962d98c9ded51a019c09676bc49edb35a0a203e2e9c76452b8ef698b7d4ad0fb3a324110687e3626f67df301a4fb9aff90ae24460a3a713ec05b8abbed5afb7ba277c94cf68a10e72213b9f572295598745c1f581f0f96490c8485f46fef420ed312d85c78bcb6c1bbf903fd443ec5deedde2f46fa22f5f2").unwrap();
        let expected = hex::decode("00070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71").unwrap();
        let secret = vec![0x44; 32];
        assert_eq!(recover_reply_open(request.clone(), secret.clone(), reply.clone()).unwrap(), expected);

        let mut tampered_reply = reply.clone();
        *tampered_reply.last_mut().unwrap() ^= 1;
        let mut tampered_request = request.clone();
        tampered_request[137] ^= 1;
        let mut wrong_version = reply.clone();
        wrong_version[0] = 2;
        for (request, secret, reply) in [
            (request.clone(), secret.clone(), tampered_reply),
            (tampered_request, secret.clone(), reply.clone()),
            (request.clone(), secret.clone(), wrong_version),
            (request.clone(), secret, reply[..60].to_vec()),
            (request, vec![0x54; 32], reply),
        ] {
            assert!(matches!(recover_reply_open(request, secret, reply), Err(NoirError::InvalidInput { .. })));
        }
    }
}
