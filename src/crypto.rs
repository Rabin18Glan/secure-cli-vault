use argon2::{
    password_hash::rand_core::OsRng,
    Argon2, Params,
};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use zeroize::Zeroizing;
use anyhow::{Result, anyhow};

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12; // Standard for AES-GCM

pub struct Crypto;

impl Crypto {
    /// Derives a key from a master password and a salt using Argon2id
    pub fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        let params = Params::default();
        let argon2 = Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params,
        );

        let mut key = [0u8; 32];
        argon2.hash_password_into(password, salt, &mut key)
            .map_err(|e| anyhow!("Failed to derive key: {}", e))?;
        
        Ok(Zeroizing::new(key))
    }

    /// Generates a random salt
    pub fn generate_salt() -> [u8; SALT_LEN] {
        let mut salt = [0u8; SALT_LEN];
        argon2::password_hash::rand_core::RngCore::fill_bytes(&mut OsRng, &mut salt);
        salt
    }

    /// Generates a random nonce
    pub fn generate_nonce() -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        argon2::password_hash::rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
        nonce
    }

    /// Encrypts data using AES-256-GCM
    pub fn encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| anyhow!("Invalid key length for AES-GCM"))?;
        
        let nonce = Nonce::from_slice(nonce);
        let ciphertext = cipher.encrypt(nonce, plaintext)
            .map_err(|e| anyhow!("Encryption failed: {}", e))?;
        
        Ok(ciphertext)
    }

    /// Decrypts data using AES-256-GCM
    pub fn decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let cipher = Aes256Gcm::new_from_slice(key)
            .map_err(|_| anyhow!("Invalid key length for AES-GCM"))?;
        
        let nonce = Nonce::from_slice(nonce);
        let plaintext = cipher.decrypt(nonce, ciphertext)
            .map_err(|e| anyhow!("Decryption failed: {}", e))?;
        
        Ok(plaintext)
    }
}
