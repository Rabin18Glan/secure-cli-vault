mod app;
mod cli;
mod crypto;
mod vault;

use crate::app::App;
use crate::cli::Cli;
use anyhow::Result;
use clap::Parser;

fn main() -> Result<()> {
    let cli = Cli::parse();
    
    let app = App::new(&cli.path);
    app.run(cli.command)
}
