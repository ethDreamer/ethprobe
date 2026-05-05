use anyhow::Result;
use clap::Parser;

mod cli;
mod config;
mod crypto;
mod identity;
mod probes;
mod result;
mod target;

use cli::Cli;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| {
                    // Default to info for ethprobe, but suppress discv5 and libp2p info logs
                    tracing_subscriber::EnvFilter::new("info,discv5=warn,libp2p_swarm=warn")
                }),
        )
        .init();

    let cli = Cli::parse();
    let config = config::ProbeConfig::from_cli(&cli)?;

    let results = probes::run_probes(&config).await?;

    result::display_results(&results, &cli)?;

    Ok(())
}
