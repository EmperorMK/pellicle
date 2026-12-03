use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use pellicle_core::VaultError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct SealedEnvelope {
    version: u8,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub fn generate_master_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *key);
    key
}

pub fn decode_master_key_hex(hex_str: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| VaultError::Crypto(format!("invalid master key hex: {e}")))?;
    if raw.len() != 32 {
        return Err(VaultError::Crypto(format!(
            "expected 32-byte master key, got {} bytes",
            raw.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(key)
}

pub fn seal_bytes(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;
    let env = SealedEnvelope {
        version: 1,
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    };
    serde_json::to_vec_pretty(&env)
        .map_err(|e| VaultError::Crypto(format!("envelope encode failed: {e}")))
}

pub fn unseal_bytes(key: &[u8; 32], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let env: SealedEnvelope = serde_json::from_slice(sealed)
        .map_err(|e| VaultError::Crypto(format!("invalid sealed vault format: {e}")))?;
    if env.version != 1 {
        return Err(VaultError::Crypto(format!(
            "unsupported vault version {}",
            env.version
        )));
    }
    let nonce_bytes = hex::decode(&env.nonce_hex)
        .map_err(|e| VaultError::Crypto(format!("invalid nonce hex: {e}")))?;
    if nonce_bytes.len() != 12 {
        return Err(VaultError::Crypto("invalid nonce length".into()));
    }
    let ciphertext = hex::decode(&env.ciphertext_hex)
        .map_err(|e| VaultError::Crypto(format!("invalid ciphertext hex: {e}")))?;
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|_| VaultError::Crypto("vault decryption failed (wrong key or tampered file)".into()))?;
    Ok(Zeroizing::new(plaintext))
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
