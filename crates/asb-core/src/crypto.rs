//! Vault encryption: Argon2id over the passphrase, XChaCha20-Poly1305 over the JSON.
//!
//! The KDF parameters and salt travel inside the envelope under the AEAD's
//! associated data, so an attacker cannot weaken the KDF or swap the salt
//! without the tag failing.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{AsbError, Result};

pub const ENVELOPE_VERSION: u32 = 1;
pub const KDF_NAME: &str = "argon2id";
pub const CIPHER_NAME: &str = "xchacha20poly1305";
/// 32 MiB / 2 passes: roughly 50 ms per decrypt on a normal laptop, which is the
/// price of holding no plaintext between daemon requests.
pub const DEFAULT_M_COST_KIB: u32 = 32 * 1024;
pub const DEFAULT_T_COST: u32 = 2;
pub const DEFAULT_P_COST: u32 = 1;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
struct KdfSection {
    name: String,
    salt: String,
    m_kib: u32,
    t: u32,
    p: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct CipherSection {
    name: String,
    nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Envelope {
    version: u32,
    kdf: KdfSection,
    cipher: CipherSection,
    ciphertext: String,
}

fn random_bytes(length: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    getrandom::getrandom(&mut buffer)
        .map_err(|error| AsbError::VaultUnavailable(format!("no system randomness: {error}")))?;
    Ok(buffer)
}

/// `chars` hex characters of system randomness (used for tokens and rotations).
pub fn random_hex(chars: usize) -> Result<String> {
    if chars == 0 {
        return Err(AsbError::Invalid("random length must be positive".into()));
    }
    let bytes = random_bytes(chars.div_ceil(2))?;
    Ok(hex::encode(bytes)[..chars].to_string())
}

/// Additional data binds the envelope header to the ciphertext.
fn associated_data(kdf: &KdfSection) -> Vec<u8> {
    format!(
        "asb-vault|v{ENVELOPE_VERSION}|{}|{}|{}|{}|{}",
        kdf.name, kdf.salt, kdf.m_kib, kdf.t, kdf.p
    )
    .into_bytes()
}

fn derive_key(passphrase: &str, kdf: &KdfSection) -> Result<Zeroizing<Vec<u8>>> {
    let salt = hex::decode(&kdf.salt)
        .map_err(|_| AsbError::VaultUnavailable("vault has an invalid salt".into()))?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(KEY_LEN))
        .map_err(|_| AsbError::VaultUnavailable("vault has invalid KDF parameters".into()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new(vec![0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|_| {
            AsbError::VaultUnavailable("could not derive a key from the passphrase".into())
        })?;
    Ok(key)
}

/// Encrypt plaintext; returns the JSON envelope bytes.
pub fn encrypt(passphrase: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let kdf = KdfSection {
        name: KDF_NAME.to_string(),
        salt: hex::encode(random_bytes(SALT_LEN)?),
        m_kib: DEFAULT_M_COST_KIB,
        t: DEFAULT_T_COST,
        p: DEFAULT_P_COST,
    };
    let nonce = random_bytes(NONCE_LEN)?;
    let key = derive_key(passphrase, &kdf)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &associated_data(&kdf),
            },
        )
        .map_err(|_| AsbError::VaultUnavailable("could not encrypt the vault".into()))?;
    let envelope = Envelope {
        version: ENVELOPE_VERSION,
        kdf,
        cipher: CipherSection {
            name: CIPHER_NAME.to_string(),
            nonce: hex::encode(nonce),
        },
        ciphertext: hex::encode(ciphertext),
    };
    Ok(serde_json::to_vec(&envelope)?)
}

/// Decrypt an envelope. Every failure is the same error: a wrong passphrase, a
/// tampered header and a damaged file must not be distinguishable to a caller.
pub fn decrypt(passphrase: &str, envelope_bytes: &[u8]) -> Result<Vec<u8>> {
    const UNREADABLE: &str = "vault could not be decrypted: wrong passphrase or damaged vault";
    let envelope: Envelope = serde_json::from_slice(envelope_bytes)
        .map_err(|_| AsbError::VaultUnavailable("vault is not a valid envelope".into()))?;
    if envelope.version != ENVELOPE_VERSION
        || envelope.kdf.name != KDF_NAME
        || envelope.cipher.name != CIPHER_NAME
    {
        return Err(AsbError::VaultUnavailable(
            "vault uses an unsupported format".into(),
        ));
    }
    let nonce = hex::decode(&envelope.cipher.nonce)
        .map_err(|_| AsbError::VaultUnavailable(UNREADABLE.into()))?;
    if nonce.len() != NONCE_LEN {
        return Err(AsbError::VaultUnavailable(UNREADABLE.into()));
    }
    let ciphertext = hex::decode(&envelope.ciphertext)
        .map_err(|_| AsbError::VaultUnavailable(UNREADABLE.into()))?;
    let key = derive_key(passphrase, &envelope.kdf)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &associated_data(&envelope.kdf),
            },
        )
        .map_err(|_| AsbError::VaultUnavailable(UNREADABLE.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let sealed = encrypt("a-test-passphrase", b"{\"a\":1}").unwrap();
        assert_eq!(decrypt("a-test-passphrase", &sealed).unwrap(), b"{\"a\":1}");
    }

    #[test]
    fn a_wrong_passphrase_fails() {
        let sealed = encrypt("right", b"payload").unwrap();
        assert!(decrypt("wrong", &sealed).is_err());
    }

    #[test]
    fn tampering_with_the_header_fails() {
        let sealed = encrypt("right", b"payload").unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        envelope["kdf"]["t"] = serde_json::json!(1);
        let tampered = serde_json::to_vec(&envelope).unwrap();
        assert!(
            decrypt("right", &tampered).is_err(),
            "a weakened KDF parameter must break the tag"
        );
    }

    #[test]
    fn tampering_with_the_ciphertext_fails() {
        let sealed = encrypt("right", b"payload").unwrap();
        let mut envelope: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        let mut ciphertext = envelope["ciphertext"].as_str().unwrap().to_string();
        ciphertext.replace_range(
            0..2,
            if ciphertext.starts_with("00") {
                "11"
            } else {
                "00"
            },
        );
        envelope["ciphertext"] = serde_json::json!(ciphertext);
        assert!(decrypt("right", &serde_json::to_vec(&envelope).unwrap()).is_err());
    }

    #[test]
    fn each_encryption_uses_a_fresh_salt_and_nonce() {
        let first = encrypt("pass", b"same").unwrap();
        let second = encrypt("pass", b"same").unwrap();
        assert_ne!(first, second);
    }
}
