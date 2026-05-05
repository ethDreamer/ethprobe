use crate::cli::Cli;
use crate::target::Target;
use anyhow::{anyhow, Result};
use std::collections::HashSet;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeType {
    ConsensusTcp,
    ConsensusUdp,
    ExecutionTcp,
    ExecutionUdp,
}

impl ProbeType {
    pub fn default_port(&self) -> u16 {
        match self {
            ProbeType::ConsensusTcp | ProbeType::ConsensusUdp => 9000,
            ProbeType::ExecutionTcp | ProbeType::ExecutionUdp => 30303,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub target: Target,
    pub probes: Vec<ProbeSpec>,
    pub timeout: Duration,
    #[allow(dead_code)]
    pub verbose: bool,
    pub quiet: bool,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct ProbeSpec {
    pub probe_type: ProbeType,
    pub port: u16,
}

impl ProbeConfig {
    pub fn from_cli(cli: &Cli) -> Result<Self> {
        let target = if let Some(ref target_str) = cli.target {
            Target::from_string(target_str.clone())?
        } else if let Some(ref enr) = cli.enr {
            Target::from_enr(enr.clone())?
        } else if let Some(ref enode) = cli.enode {
            Target::from_enode(enode.clone())?
        } else {
            return Err(anyhow!("Must specify a target, --enr, or --enode"));
        };

        let probe_types = parse_scopes(&cli.scopes, &target)?;
        let probes = build_probe_specs(probe_types, cli, &target)?;

        Ok(ProbeConfig {
            target,
            probes,
            timeout: cli.timeout,
            verbose: cli.verbose,
            quiet: cli.quiet,
            json: cli.json,
        })
    }
}

fn parse_scopes(scopes: &[String], target: &Target) -> Result<HashSet<ProbeType>> {
    let mut probe_types = HashSet::new();

    let scopes = if scopes.is_empty() {
        match target {
            Target::Enr { .. } => vec!["consensus".to_string()],
            Target::Enode { .. } => vec!["execution".to_string()],
            _ => vec!["all".to_string()],
        }
    } else {
        scopes.to_vec()
    };

    for scope in scopes {
        match scope.as_str() {
            "all" => {
                probe_types.insert(ProbeType::ConsensusTcp);
                probe_types.insert(ProbeType::ConsensusUdp);
                probe_types.insert(ProbeType::ExecutionTcp);
                probe_types.insert(ProbeType::ExecutionUdp);
            }
            "consensus" => {
                validate_consensus_scope(target)?;
                probe_types.insert(ProbeType::ConsensusTcp);
                probe_types.insert(ProbeType::ConsensusUdp);
            }
            "execution" => {
                validate_execution_scope(target)?;
                probe_types.insert(ProbeType::ExecutionTcp);
                probe_types.insert(ProbeType::ExecutionUdp);
            }
            "consensus-tcp" => {
                validate_consensus_scope(target)?;
                probe_types.insert(ProbeType::ConsensusTcp);
            }
            "consensus-udp" => {
                validate_consensus_scope(target)?;
                probe_types.insert(ProbeType::ConsensusUdp);
            }
            "execution-tcp" => {
                validate_execution_scope(target)?;
                probe_types.insert(ProbeType::ExecutionTcp);
            }
            "execution-udp" => {
                validate_execution_scope(target)?;
                probe_types.insert(ProbeType::ExecutionUdp);
            }
            _ => return Err(anyhow!("Invalid scope: {}", scope)),
        }
    }

    Ok(probe_types)
}

fn validate_consensus_scope(target: &Target) -> Result<()> {
    if matches!(target, Target::Enode { .. }) {
        return Err(anyhow!(
            "--enode is only valid with execution-related scopes"
        ));
    }
    Ok(())
}

fn validate_execution_scope(target: &Target) -> Result<()> {
    if matches!(target, Target::Enr { .. }) {
        return Err(anyhow!("--enr is only valid with consensus-related scopes"));
    }
    Ok(())
}

fn build_probe_specs(probe_types: HashSet<ProbeType>, cli: &Cli, target: &Target) -> Result<Vec<ProbeSpec>> {
    let mut specs = Vec::new();

    for probe_type in probe_types {
        let port = determine_port(probe_type, cli, target)?;
        specs.push(ProbeSpec { probe_type, port });
    }

    Ok(specs)
}

fn determine_port(probe_type: ProbeType, cli: &Cli, target: &Target) -> Result<u16> {
    use crate::identity::{EnrInfo, EnodeInfo};

    // First check CLI overrides
    let cli_port = match probe_type {
        ProbeType::ConsensusTcp => cli.consensus_tcp_port.or(cli.consensus_port),
        ProbeType::ConsensusUdp => cli.consensus_udp_port.or(cli.consensus_port),
        ProbeType::ExecutionTcp => cli.execution_tcp_port.or(cli.execution_port),
        ProbeType::ExecutionUdp => cli.execution_udp_port.or(cli.execution_port),
    };

    if let Some(port) = cli_port {
        return Ok(port);
    }

    // Then check target for port information
    match target {
        Target::Enr { enr } => {
            let enr_info = EnrInfo::parse(enr)?;
            match probe_type {
                ProbeType::ConsensusTcp => Ok(enr_info.tcp_port.unwrap_or(probe_type.default_port())),
                ProbeType::ConsensusUdp => Ok(enr_info.udp_port.unwrap_or(probe_type.default_port())),
                _ => Ok(probe_type.default_port()),
            }
        }
        Target::Enode { enode } => {
            let enode_info = EnodeInfo::parse(enode)?;
            match probe_type {
                ProbeType::ExecutionTcp => Ok(enode_info.tcp_port),
                ProbeType::ExecutionUdp => Ok(enode_info.udp_port.unwrap_or(probe_type.default_port())),
                _ => Ok(probe_type.default_port()),
            }
        }
        _ => Ok(probe_type.default_port()),
    }
}
