#  Secure CLI Vault

A command-line password vault that encrypts secrets locally using industry-standard cryptography.

##  What It Is

A production-grade password manager that stores your secrets in an encrypted file on your local machine. No cloud, no third parties—just you and your master password.

##  Features

- **Master Password Authentication** - Single password to unlock all secrets
- **Argon2id Key Derivation** - Memory-hard algorithm resistant to brute force
- **AES-256-GCM Encryption** - Authenticated encryption with integrity verification
- **Secure File Storage** - Binary format with salt, nonce, and ciphertext
- **Memory Safety** - Automatic zeroing of sensitive data using `Zeroizing`

## 🛠️ Installation

```bash
# Clone the repository
cd /home/rabinglan/rust-practice/rust-zero-to-hero

# Build the project
cargo build --release

# Run the vault
cargo run --release -- --help
```

##  Usage

### Initialize a New Vault
```bash
cargo run -- init
# Enter master password: ********
# Vault initialized at vault.db
```

### Add a Secret
```bash
# With value provided
cargo run -- set github-token ghp_abc123xyz

# Or prompt for value (more secure)
cargo run -- set github-token
# Enter master password: ********
# Enter secret for 'github-token': ********
# Secret 'github-token' saved.
```

### Retrieve a Secret
```bash
cargo run -- get github-token
# Enter master password: ********
# github-token: ghp_abc123xyz
```

### List All Keys
```bash
cargo run -- list
# Enter master password: ********
# Keys in vault:
#  - github-token
#  - aws-secret-key
#  - database-password
```

### Remove a Secret
```bash
cargo run -- remove github-token
# Enter master password: ********
# Secret 'github-token' removed.
```

### Custom Vault Location
```bash
cargo run -- -p /secure/location/my-vault.db init
```

---

<!-- ##  Complete Flow: How It Works

### **Scenario: Saving a Password**

USER COMMAND: cargo run -- set api-key secret123
    ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 1: Command Parsing (main.rs)                          │
│ - Clap parses CLI arguments                                 │
│ - Creates Cli struct with Commands::Set                     │
│ - Creates Vault instance                                    │
└─────────────────────┬───────────────────────────────────────┘
                      ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 2: Authentication (main.rs → crypto.rs)               │
│ - Prompts for master password (hidden input)                │
│ - Converts to bytes: "mypassword" → [109, 121, 112, ...]    │
└─────────────────────┬───────────────────────────────────────┘
                      ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 3: Loading Vault (vault.rs → crypto.rs)               │
│                                                             │
│ 1. Read vault.db file                                       │
│    Structure: [SALT(16)][NONCE(12)][ENCRYPTED_DATA]         │
│                                                             │
│ 2. Extract components:                                      │
│    - salt = first 16 bytes                                  │
│    - nonce = next 12 bytes                                  │
│    - ciphertext = remaining bytes                           │
│                                                             │
│ 3. Derive key using Argon2id:                               │
│    Argon2::hash_password_into(password, salt) → 32-byte key │
│    (Takes ~100ms - intentionally slow for security)         │
│                                                             │
│ 4. Decrypt using AES-256-GCM:                               │
│    - If password WRONG → Authentication fails               │
│    - If password RIGHT → Plaintext JSON                     │
│                                                             │
│ 5. Deserialize JSON → VaultStore HashMap                    │
└─────────────────────┬───────────────────────────────────────┘
                      ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 4: Modify Store (main.rs)                             │
│ - Call store.add("api-key", "secret123")                    │
│ - VaultStore now contains new entry in memory               │
└─────────────────────┬───────────────────────────────────────┘
                      ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 5: Save to Disk (vault.rs → crypto.rs)                │
│                                                             │
│ 1. Generate NEW random salt (16 bytes)                      │
│ 2. Generate NEW random nonce (12 bytes)                     │
│ 3. Derive key AGAIN from password + NEW salt                │
│ 4. Serialize VaultStore → JSON bytes                        │
│ 5. Encrypt JSON using AES-256-GCM                           │
│ 6. Build file: [NEW_SALT][NEW_NONCE][ENCRYPTED_DATA]        │
│ 7. Write to vault.db (atomic overwrite)                     │
└─────────────────────┬───────────────────────────────────────┘
                      ↓
┌─────────────────────────────────────────────────────────────┐
│ PHASE 6: Cleanup                                            │
│ - Zeroizing automatically wipes:                            │
│   • Master password from RAM                                │
│   • Derived encryption key                                  │
│   • Decrypted store contents                                │
│ - Only encrypted vault.db remains on disk                   │
└─────────────────────────────────────────────────────────────┘
```

### **What Happens if Password is Wrong?**

```
Steps 1-3: Same as above (derive key, attempt decrypt)
    ↓
AES-GCM Authentication Tag Mismatch
    ↓
Error: "Decryption failed"
    ↓
Program exits (no data exposed)
``` -->

---

##  Security Guarantees

| Layer                   | Protection                  | Implementation                                    |
|-------------------------|-----------------------------|---------------------------------------------------|
| **Password Storage**    | Never stored anywhere       | Only encrypted vault exists on disk               |
| **Brute Force**         | Computationally expensive   | Argon2id takes ~100ms per attempt                 |
| **Rainbow Tables**      | Unique key per save         | Random salt generated each time                   |
| **Pattern Analysis**    | Ciphertext randomization    | Random nonce prevents identical encryptions       |
| **Tampering Detection** | Authenticated encryption    | AES-GCM fails if vault.db is modified             |
| **Memory Leaks**        | Automatic zeroing           | `Zeroizing` wipes secrets from RAM                |
| **Side Channels**       | Constant-time operations    | Crypto libraries use timing-safe comparisons      |

---

##  Architecture (SOLID Principles)

### **File Structure**
```
src/
├── main.rs       # Entry point, orchestration
├── cli.rs        # Command-line interface (SRP)
├── crypto.rs     # Cryptographic primitives (SRP)
└── vault.rs      # Storage abstraction (SRP + OCP)
```



### **Error Handling**
```rust
// Result type for recoverable errors
pub fn load(&self, password: &[u8]) -> Result<VaultStore>

// ? operator for propagation
let data = fs::read(&self.file_path)?;
```

### **Traits**
```rust
// Define behavior contract
pub trait Store {
    fn add(&mut self, key: String, value: String);
    fn lookup(&self, key: &str) -> Option<&String>;
}

// Implement for concrete type
impl Store for VaultStore { ... }
```

### **Secure Memory Handling**
```rust
// Automatic zeroing when dropped
let password = Zeroizing::new(read_password()?);
let key = Crypto::derive_key(password.as_bytes(), salt)?;
// key is zeroed when it goes out of scope
```

### **Type Safety**
```rust
// Compile-time guarantees
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

// Fixed-size arrays prevent buffer overflows
pub fn derive_key(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>>
```

---

## 🧪 Testing

```bash
# Run all tests
cargo test

# Run with output
cargo test -- --nocapture

# Check for compilation errors
cargo check

# Run clippy for linting
cargo clippy
```

---

##  Dependencies

| Crate       | Purpose                       | Version|
|-------------|-------------------------------|--------|
| `argon2`    | Key derivation (Argon2id)     | Latest |
| `aes-gcm`   | Authenticated encryption      | Latest |
| `clap`      | CLI argument parsing          | Latest |
| `serde`     | Serialization/deserialization | Latest |
| `serde_json`| JSON format support           | Latest |
| `zeroize`   | Secure memory wiping          | Latest |
| `rpassword` | Hidden password input         | Latest |
| `anyhow`    | Error handling                | Latest |
| `rand`      | Random number generation      | Latest |

---


## 🔮 Future Enhancements

- [ ] Add password strength validation
- [ ] Implement clipboard integration (auto-clear after 30s)
- [ ] Add export/import functionality (encrypted)
- [ ] Support for multiple vaults
- [ ] Add password generation utility
- [ ] Implement backup/restore with versioning
- [ ] Add audit logging (who accessed what, when)
- [ ] Support for 2FA/TOTP codes

---

##  License

MIT License - Feel free to use this for learning and personal projects.

---

##  Acknowledgments

Built as part of the "Rust Zero to Hero" learning journey, focusing on clean engineering principles and production-ready security practices.
# secure-cli-vault
# secure-cli-vault
