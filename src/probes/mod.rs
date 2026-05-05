mod consensus_tcp;
mod consensus_udp;
mod execution_tcp;
mod execution_udp;

use crate::config::{ProbeConfig, ProbeType};
use crate::identity::{EnodeInfo, EnrInfo};
use crate::result::ProbeResult;
use crate::target::Target;
use anyhow::Result;

pub async fn run_probes(config: &ProbeConfig) -> Result<Vec<ProbeResult>> {
    // Print identity information by default (unless quiet or json mode)
    if !config.quiet && !config.json {
        print_identity_info(&config.target)?;
    }

    let target_ip = config.target.resolve().await?;
    let mut results = Vec::new();

    for probe_spec in &config.probes {
        let result = match probe_spec.probe_type {
            ProbeType::ConsensusTcp => {
                consensus_tcp::probe(&config.target, target_ip, probe_spec.port, config.timeout).await
            }
            ProbeType::ConsensusUdp => {
                consensus_udp::probe(&config.target, target_ip, probe_spec.port, config.timeout).await
            }
            ProbeType::ExecutionTcp => {
                execution_tcp::probe(&config.target, target_ip, probe_spec.port, config.timeout).await
            }
            ProbeType::ExecutionUdp => {
                execution_udp::probe(target_ip, probe_spec.port, config.timeout).await
            }
        };

        results.push(result);
    }

    Ok(results)
}

fn print_identity_info(target: &Target) -> Result<()> {
    match target {
        Target::Enr { enr } => {
            let enr_info = EnrInfo::parse(enr)?;
            println!("{}", enr_info.format_verbose());
        }
        Target::Enode { enode } => {
            let enode_info = EnodeInfo::parse(enode)?;
            println!("{}", enode_info.format_verbose());
        }
        _ => {
            // No identity info for IP/hostname targets
        }
    }
    Ok(())
}
