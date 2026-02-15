use crate::crypto::{Crypto, NONCE_LEN, SALT_LEN};
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// Interface for memory-based secret storage
pub trait Store {
    fn add(&mut self, key: String, value: String);
    fn lookup(&self, key: &str) -> Option<&String>;
    fn delete(&mut self, key: &str) -> Option<String>;
    fn keys(&self) -> Vec<&String>;
}

/// Interface for persistent storage media
pub trait Storage {
    fn exists(&self) -> bool;
    fn read(&self) -> Result<Vec<u8>>;
    fn write(&self, data: &[u8]) -> Result<()>;
}

#[derive(Serialize, Deserialize, Default)]
pub struct VaultStore {
    secrets: HashMap<String, String>,
}

impl Store for VaultStore {
    fn add(&mut self, key: String, value: String) {
        self.secrets.insert(key, value);
    }

    fn lookup(&self, key: &str) -> Option<&String> {
        self.secrets.get(key)
    }

    fn delete(&mut self, key: &str) -> Option<String> {
        self.secrets.remove(key)
    }

    fn keys(&self) -> Vec<&String> {
        self.secrets.keys().collect()
    }
}

pub struct FileStorage {
    path: PathBuf,
}

impl FileStorage {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl Storage for FileStorage {
    fn exists(&self) -> bool {
        self.path.exists()
    }

    fn read(&self) -> Result<Vec<u8>> {
        fs::read(&self.path).context("Failed to read from file storage")
    }

    fn write(&self, data: &[u8]) -> Result<()> {
        fs::write(&self.path, data).context("Failed to write to file storage")
    }
}

/// High-level vault coordinator following Dependency Inversion Principle
pub struct SecureVault<S: Storage> {
    storage: S,
}

impl<S: Storage> SecureVault<S> {
    pub fn new(storage: S) -> Self {
        Self { storage }
    }

    pub fn save(&self, password: &[u8], store: &VaultStore) -> Result<()> {
        let salt = Crypto::generate_salt();
        let nonce = Crypto::generate_nonce();

        let key = Crypto::derive_key(password, &salt)?;

        let json_data = serde_json::to_vec(store)?;
        let encrypted_data = Crypto::encrypt(&key, &nonce, &json_data)?;

        // Binary format: [SALT] [NONCE] [CIPHERTEXT]
        let mut final_data = Vec::with_capacity(SALT_LEN + NONCE_LEN + encrypted_data.len());
        final_data.extend_from_slice(&salt);
        final_data.extend_from_slice(&nonce);
        final_data.extend_from_slice(&encrypted_data);

        self.storage.write(&final_data)
    }

    pub fn load(&self, password: &[u8]) -> Result<VaultStore> {
        if !self.storage.exists() {
            return Ok(VaultStore::default());
        }

        let data = self.storage.read()?;

        if data.len() < SALT_LEN + NONCE_LEN {
            return Err(anyhow!("Vault storage is corrupted or too small"));
        }

        let (salt, rest) = data.split_at(SALT_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);

        let key = Crypto::derive_key(password, salt)?;

        let decrypted_data = Crypto::decrypt(&key, nonce.try_into()?, ciphertext)?;

        let store: VaultStore = serde_json::from_slice(&decrypted_data)
            .context("Failed to parse vault data (likely wrong password)")?;

        Ok(store)
    }
}
