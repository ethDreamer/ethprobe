use clap::Parser;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "ethprobe")]
#[command(about = "Ethereum node reachability probe", long_about = None)]
pub struct Cli {
    /// Target IP address or hostname
    #[arg(value_name = "TARGET")]
    pub target: Option<String>,

    /// ENR (Ethereum Node Record) for consensus layer probing
    #[arg(long, conflicts_with = "target", conflicts_with = "enode")]
    pub enr: Option<String>,

    /// enode URL for execution layer probing
    #[arg(long, conflicts_with = "target", conflicts_with = "enr")]
    pub enode: Option<String>,

    /// Probe scopes: all, consensus, execution, consensus-tcp, consensus-udp, execution-tcp, execution-udp
    #[arg(value_name = "SCOPE")]
    pub scopes: Vec<String>,

    /// Consensus layer port (both TCP and UDP)
    #[arg(long)]
    pub consensus_port: Option<u16>,

    /// Consensus TCP port
    #[arg(long)]
    pub consensus_tcp_port: Option<u16>,

    /// Consensus UDP port
    #[arg(long)]
    pub consensus_udp_port: Option<u16>,

    /// Execution layer port (both TCP and UDP)
    #[arg(long)]
    pub execution_port: Option<u16>,

    /// Execution TCP port
    #[arg(long)]
    pub execution_tcp_port: Option<u16>,

    /// Execution UDP port
    #[arg(long)]
    pub execution_udp_port: Option<u16>,

    /// Timeout duration (e.g., 500ms, 3s, 10s)
    #[arg(long, default_value = "5s", value_parser = parse_duration)]
    pub timeout: Duration,

    /// Output results in JSON format
    #[arg(long)]
    pub json: bool,

    /// Enable verbose output
    #[arg(long, short)]
    pub verbose: bool,

    /// Suppress all non-essential output
    #[arg(long, short, conflicts_with = "verbose")]
    pub quiet: bool,
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();

    if let Some(ms) = s.strip_suffix("ms") {
        let value: u64 = ms.parse().map_err(|e| format!("Invalid duration: {}", e))?;
        Ok(Duration::from_millis(value))
    } else if let Some(sec) = s.strip_suffix('s') {
        let value: u64 = sec.parse().map_err(|e| format!("Invalid duration: {}", e))?;
        Ok(Duration::from_secs(value))
    } else {
        Err(format!("Duration must end with 'ms' or 's': {}", s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration() {
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("3s").unwrap(), Duration::from_secs(3));
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert!(parse_duration("invalid").is_err());
    }
}
