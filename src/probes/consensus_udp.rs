use crate::config::ProbeType;
use crate::identity::EnrInfo;
use crate::result::{ProbeResult, ProbeStatus};
use crate::target::Target;
use std::net::IpAddr;
use std::time::Duration;

pub async fn probe(
    target: &Target,
    target_ip: IpAddr,
    port: u16,
    timeout_duration: Duration,
) -> ProbeResult {
    let start = std::time::Instant::now();

    // Check if we have an ENR
    let enr_info = match target {
        Target::Enr { enr } => match EnrInfo::parse(enr) {
            Ok(info) => info,
            Err(e) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                return ProbeResult::new(
                    ProbeType::ConsensusUdp,
                    target_ip,
                    port,
                    ProbeStatus::Error,
                    format!("Failed to parse ENR: {}", e),
                    duration_ms,
                );
            }
        },
        _ => {
            let duration_ms = start.elapsed().as_millis() as u64;
            return ProbeResult::new(
                ProbeType::ConsensusUdp,
                target_ip,
                port,
                ProbeStatus::Unsupported,
                "discv5 requires node ENR (use --enr flag)".to_string(),
                duration_ms,
            );
        }
    };

    // Try to probe with discv5
    let result = tokio::time::timeout(timeout_duration, try_discv5_ping(enr_info)).await;

    let duration_ms = start.elapsed().as_millis() as u64;

    let (status, reason) = match result {
        Ok(Ok(())) => (
            ProbeStatus::ProtocolValidated,
            "discv5 PONG received".to_string(),
        ),
        Ok(Err(e)) => {
            let err_str = e.to_string();
            if err_str.contains("timeout") || err_str.contains("Elapsed") {
                (
                    ProbeStatus::TimedOut,
                    "No discv5 PONG received (handshake timeout)".to_string(),
                )
            } else {
                (
                    ProbeStatus::UnexpectedResponse,
                    format!("discv5 error: {}", e),
                )
            }
        }
        Err(_) => (
            ProbeStatus::TimedOut,
            "discv5 timeout (handshake may be filtered)".to_string(),
        ),
    };

    ProbeResult::new(
        ProbeType::ConsensusUdp,
        target_ip,
        port,
        status,
        reason,
        duration_ms,
    )
}

async fn try_discv5_ping(enr_info: EnrInfo) -> Result<(), String> {
    use discv5::{enr::CombinedKey, ConfigBuilder, Discv5};

    // Generate a local key for our probe
    let local_key = CombinedKey::generate_secp256k1();

    // Create a local ENR (needed by discv5)
    // Use a random port since we're just probing
    let local_enr = {
        let mut builder = enr::Enr::builder();
        builder.ip4(std::net::Ipv4Addr::UNSPECIFIED);
        builder.udp4(0);
        builder.build(&local_key).map_err(|e| format!("Failed to build local ENR: {:?}", e))?
    };

    // Configure discv5 with default listen config
    let listen_config = discv5::ListenConfig::default();
    let config = ConfigBuilder::new(listen_config).build();

    // Create discv5 instance
    let mut discv5: Discv5 = Discv5::new(local_enr, local_key, config)
        .map_err(|e| format!("Failed to create discv5 instance: {:?}", e))?;

    // Start the service
    discv5.start().await
        .map_err(|e| format!("Failed to start discv5: {:?}", e))?;

    tracing::debug!(
        "Sending discv5 PING to node {}",
        enr_info.node_id
    );

    // Send ping request
    let response = discv5.send_ping(enr_info.enr.clone()).await
        .map_err(|e| format!("PING failed: {:?}", e))?;

    tracing::debug!(
        "Received discv5 PONG from node {}, ENR seq: {}",
        enr_info.node_id,
        response.enr_seq
    );

    Ok(())
}
