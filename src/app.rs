use anyhow::{Context, Result};
use rpassword::read_password;
use std::io::{self, Write};
use zeroize::Zeroizing;

use crate::cli::Commands;
use crate::vault::{FileStorage, SecureVault, Store, VaultStore};

pub struct App {
    vault: SecureVault<FileStorage>,
}

impl App {
    pub fn new(path: &str) -> Self {
        let storage = FileStorage::new(path);
        let vault = SecureVault::new(storage);
        Self { vault }
    }

    pub fn run(&self, command: Commands) -> Result<()> {
        match command {
            Commands::Init => self.init(),
            Commands::Set { key, value } => self.set(key, value),
            Commands::Get { key } => self.get(key),
            Commands::List => self.list(),
            Commands::Remove { key } => self.remove(key),
        }
    }

    fn init(&self) -> Result<()> {
        let password = self.prompt_password("Enter master password to initialize: ")?;
        let store = VaultStore::default();
        self.vault.save(password.as_bytes(), &store)?;
        println!("Vault initialized successfully.");
        Ok(())
    }

    fn set(&self, key: String, value: Option<String>) -> Result<()> {
        let password = self.prompt_password("Enter master password: ")?;
        let mut store = self.vault.load(password.as_bytes())?;

        let secret_value = match value {
            Some(v) => v,
            None => {
                print!("Enter secret for '{}': ", key);
                io::stdout().flush()?;
                read_password().context("Failed to read secret")?
            }
        };

        store.add(key.clone(), secret_value);
        self.vault.save(password.as_bytes(), &store)?;
        println!("Secret '{}' saved.", key);
        Ok(())
    }

    fn get(&self, key: String) -> Result<()> {
        let password = self.prompt_password("Enter master password: ")?;
        let store = self.vault.load(password.as_bytes())?;

        if let Some(value) = store.lookup(&key) {
            println!("{}: {}", key, value);
        } else {
            println!("Key '{}' not found in vault.", key);
        }
        Ok(())
    }

    fn list(&self) -> Result<()> {
        let password = self.prompt_password("Enter master password: ")?;
        let store = self.vault.load(password.as_bytes())?;

        let keys = store.keys();
        if keys.is_empty() {
            println!("Vault is empty.");
        } else {
            println!("Keys in vault:");
            for k in keys {
                println!(" - {}", k);
            }
        }
        Ok(())
    }

    fn remove(&self, key: String) -> Result<()> {
        let password = self.prompt_password("Enter master password: ")?;
        let mut store = self.vault.load(password.as_bytes())?;

        if store.delete(&key).is_some() {
            self.vault.save(password.as_bytes(), &store)?;
            println!("Secret '{}' removed.", key);
        } else {
            println!("Key '{}' not found.", key);
        }
        Ok(())
    }

    fn prompt_password(&self, msg: &str) -> Result<Zeroizing<String>> {
        print!("{}", msg);
        io::stdout().flush()?;          
        let password = read_password().context("Failed to read password")?;
        Ok(Zeroizing::new(password))
    }
}
