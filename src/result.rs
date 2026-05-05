use crate::cli::Cli;
use crate::config::ProbeType;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProbeStatus {
    BlockedOrClosed,
    TransportOpen,
    ProtocolResponsive,
    ProtocolValidated,
    TimedOut,
    UnexpectedResponse,
    Unsupported,
    Error,
}

impl std::fmt::Display for ProbeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeStatus::BlockedOrClosed => write!(f, "Blocked/Closed"),
            ProbeStatus::TransportOpen => write!(f, "Transport Open"),
            ProbeStatus::ProtocolResponsive => write!(f, "Protocol Responsive"),
            ProbeStatus::ProtocolValidated => write!(f, "Protocol Validated"),
            ProbeStatus::TimedOut => write!(f, "Timed Out"),
            ProbeStatus::UnexpectedResponse => write!(f, "Unexpected Response"),
            ProbeStatus::Unsupported => write!(f, "Unsupported"),
            ProbeStatus::Error => write!(f, "Error"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe_type: String,
    pub target_ip: IpAddr,
    pub port: u16,
    pub status: ProbeStatus,
    pub reason: String,
    pub duration_ms: u64,
}

impl ProbeResult {
    pub fn new(
        probe_type: ProbeType,
        target_ip: IpAddr,
        port: u16,
        status: ProbeStatus,
        reason: String,
        duration_ms: u64,
    ) -> Self {
        let probe_type = format!("{:?}", probe_type)
            .to_lowercase()
            .replace("consensustcp", "consensus-tcp")
            .replace("consensusudp", "consensus-udp")
            .replace("executiontcp", "execution-tcp")
            .replace("executionudp", "execution-udp");

        ProbeResult {
            probe_type,
            target_ip,
            port,
            status,
            reason,
            duration_ms,
        }
    }
}

pub fn display_results(results: &[ProbeResult], cli: &Cli) -> Result<()> {
    if cli.quiet {
        return Ok(());
    }

    if cli.json {
        println!("{}", serde_json::to_string_pretty(results)?);
    } else {
        println!("\nProbe Results:");
        println!("{}", "=".repeat(80));

        for result in results {
            println!("\n{}", result.probe_type);
            println!("  Target:   {}:{}", result.target_ip, result.port);
            println!("  Status:   {}", result.status);
            println!("  Reason:   {}", result.reason);
            println!("  Duration: {}ms", result.duration_ms);
        }

        println!("\n{}", "=".repeat(80));
    }

    Ok(())
}
