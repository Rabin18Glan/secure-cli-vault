use clap::{Parser, Subcommand};



#[derive(Parser)]
#[command(name = "vault")]
#[command(about = "A secure CLI password vault", long_about = None)]
pub struct Cli {

    #[command(subcommand)]
   pub command: Commands,

    /// Path to the vault file
    #[arg(short, long, default_value = "vault.db")]
   pub path: String,
}




#[derive(Subcommand)]
pub enum Commands {
    /// Initialize a new vault
    Init,
    /// Set a secret
    Set {
        /// The key/label for the secret
        key: String,
        /// The secret value (if omitted, will prompt)
        value: Option<String>,
    },
    /// Get a secret
    Get {
        /// The key/label to retrieve
        key: String,
    },
    /// List all keys in the vault
    List,
    /// Remove a secret
    Remove {
        /// The key/label to remove
        key: String,
    },
}