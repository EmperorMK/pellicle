use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use pellicle_core::VaultError;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Sealed vault envelope.
///
/// Version 2 binds the ciphertext to its purpose and generation with
/// AEAD additional data (`pellicle-vault-state:v2:<generation>`), so
/// a ciphertext cannot be transplanted into another context or
/// replayed as a different generation. Version 1 envelopes (no AAD)
/// still open and are upgraded to version 2 on the next write, or
/// immediately when opened read-write.
#[derive(Serialize, Deserialize)]
struct SealedEnvelope {
    version: u8,
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    generation: u64,
    nonce_hex: String,
    ciphertext_hex: String,
}

pub const VAULT_PURPOSE: &str = "pellicle-vault-state";

pub struct Unsealed {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub version: u8,
    pub generation: u64,
}

fn aad(generation: u64) -> Vec<u8> {
    let mut aad = format!("{VAULT_PURPOSE}:v2:").into_bytes();
    aad.extend_from_slice(&generation.to_be_bytes());
    aad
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

pub fn seal_bytes(
    key: &[u8; 32],
    plaintext: &[u8],
    generation: u64,
) -> Result<Vec<u8>, VaultError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("cipher init failed: {e}")))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad(generation),
            },
        )
        .map_err(|e| VaultError::Crypto(format!("encryption failed: {e}")))?;
    let env = SealedEnvelope {
        version: 2,
        purpose: Some(VAULT_PURPOSE.to_string()),
        generation,
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    };
    serde_json::to_vec_pretty(&env)
        .map_err(|e| VaultError::Crypto(format!("envelope encode failed: {e}")))
}

pub fn unseal_bytes(key: &[u8; 32], sealed: &[u8]) -> Result<Unsealed, VaultError> {
    let env: SealedEnvelope = serde_json::from_slice(sealed)
        .map_err(|e| VaultError::Crypto(format!("invalid sealed vault format: {e}")))?;
    if env.version != 1 && env.version != 2 {
        return Err(VaultError::Crypto(format!(
            "unsupported vault version {}",
            env.version
        )));
    }
    if env.version == 2 && env.purpose.as_deref() != Some(VAULT_PURPOSE) {
        return Err(VaultError::Crypto(
            "sealed vault purpose mismatch; refusing to open".into(),
        ));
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
    let plaintext = if env.version == 2 {
        cipher.decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: &aad(env.generation),
            },
        )
    } else {
        cipher.decrypt(nonce, ciphertext.as_ref())
    }
    .map_err(|_| {
        VaultError::Crypto("vault decryption failed (wrong key or tampered file)".into())
    })?;
    Ok(Unsealed {
        plaintext: Zeroizing::new(plaintext),
        version: env.version,
        generation: env.generation,
    })
}

/// Keyed freshness marker for the generation sidecar: proves the
/// sidecar was written by a holder of the master key for exactly
/// this generation and sealed-vault hash, so a rolled-back vault
/// file paired with a newer sidecar is detected.
pub fn generation_marker(key: &[u8; 32], generation: u64, sealed: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(b"pellicle-vault-generation:");
    hasher.update(generation.to_be_bytes());
    hasher.update(Sha256::digest(sealed));
    hex::encode(hasher.finalize())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v2_envelope_binds_purpose_and_generation() {
        let key = generate_master_key();
        let sealed = seal_bytes(&key, b"state", 7).unwrap();
        let opened = unseal_bytes(&key, &sealed).unwrap();
        assert_eq!(opened.version, 2);
        assert_eq!(opened.generation, 7);
        assert_eq!(opened.plaintext.as_slice(), b"state");

        // Rewriting the generation field breaks the AAD check.
        let mut env: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        env["generation"] = serde_json::json!(8);
        let tampered = serde_json::to_vec(&env).unwrap();
        assert!(unseal_bytes(&key, &tampered).is_err());

        // Rewriting the purpose is refused before decryption.
        env["generation"] = serde_json::json!(7);
        env["purpose"] = serde_json::json!("other-purpose");
        let tampered = serde_json::to_vec(&env).unwrap();
        assert!(unseal_bytes(&key, &tampered).is_err());
    }

    #[test]
    fn v1_envelope_still_opens_for_migration() {
        let key = generate_master_key();
        // Hand-build a version 1 envelope the way the old code did.
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let nonce_bytes = [3u8; 12];
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), b"old state".as_ref())
            .unwrap();
        let env = serde_json::json!({
            "version": 1,
            "nonce_hex": hex::encode(nonce_bytes),
            "ciphertext_hex": hex::encode(ciphertext),
        });
        let opened = unseal_bytes(&key, &serde_json::to_vec(&env).unwrap()).unwrap();
        assert_eq!(opened.version, 1);
        assert_eq!(opened.plaintext.as_slice(), b"old state");
    }
}
