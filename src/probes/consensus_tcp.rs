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

    // Try libp2p validation if we have an ENR
    let result = match target {
        Target::Enr { enr } => {
            match EnrInfo::parse(enr) {
                Ok(enr_info) => {
                    tokio::time::timeout(timeout_duration, try_libp2p_dial(target_ip, port, &enr_info)).await
                }
                Err(_e) => {
                    // ENR parse failed, fall back to basic TCP
                    tokio::time::timeout(timeout_duration, try_tcp_connect(target_ip, port)).await
                }
            }
        }
        _ => {
            // No ENR, can only do basic TCP connect
            tokio::time::timeout(timeout_duration, try_tcp_connect(target_ip, port)).await
        }
    };

    let duration_ms = start.elapsed().as_millis() as u64;

    let (status, reason) = match result {
        Ok(Ok(ValidationLevel::ProtocolValidated(msg))) => (
            ProbeStatus::ProtocolValidated,
            msg,
        ),
        Ok(Ok(ValidationLevel::ProtocolResponsive(msg))) => (
            ProbeStatus::ProtocolResponsive,
            msg,
        ),
        Ok(Ok(ValidationLevel::TransportOpen(msg))) => (
            ProbeStatus::TransportOpen,
            msg,
        ),
        Ok(Err(e)) => {
            let err_str = e.to_string().to_lowercase();
            if err_str.contains("connection refused") {
                (
                    ProbeStatus::BlockedOrClosed,
                    "Connection refused (port closed or firewalled)".to_string(),
                )
            } else if err_str.contains("no route") || err_str.contains("unreachable") {
                (
                    ProbeStatus::BlockedOrClosed,
                    "Network unreachable".to_string(),
                )
            } else if err_str.contains("connection reset") {
                (
                    ProbeStatus::UnexpectedResponse,
                    "Connection reset by peer (service rejected connection)".to_string(),
                )
            } else {
                (
                    ProbeStatus::Error,
                    format!("Connection error: {}", e),
                )
            }
        }
        Err(_) => (
            ProbeStatus::TimedOut,
            format!("Connection timeout after {}ms", timeout_duration.as_millis()),
        ),
    };

    ProbeResult::new(
        ProbeType::ConsensusTcp,
        target_ip,
        port,
        status,
        reason,
        duration_ms,
    )
}

enum ValidationLevel {
    ProtocolValidated(String),
    ProtocolResponsive(String),
    TransportOpen(String),
}

async fn try_libp2p_dial(
    target_ip: IpAddr,
    port: u16,
    enr_info: &EnrInfo,
) -> Result<ValidationLevel, Box<dyn std::error::Error>> {
    use libp2p::{
        identity::Keypair,
        noise, yamux,
        swarm::SwarmEvent,
        Multiaddr, PeerId, Transport, Swarm,
    };
    use libp2p::core::transport::upgrade::Version;
    use futures::StreamExt;

    // Generate a local keypair for this probe
    let local_key = Keypair::generate_secp256k1();
    let local_peer_id = PeerId::from(local_key.public());

    tracing::debug!("Local PeerId: {}", local_peer_id);

    // Extract remote PeerId from ENR
    let remote_peer_id = enr_to_peer_id(&enr_info.enr)?;
    tracing::debug!("Remote PeerId from ENR: {}", remote_peer_id);

    // Build the transport with noise + yamux
    let tcp_transport = libp2p::tcp::tokio::Transport::new(libp2p::tcp::Config::default());

    let transport = tcp_transport
        .upgrade(Version::V1)
        .authenticate(noise::Config::new(&local_key)?)
        .multiplex(yamux::Config::default())
        .boxed();

    // Create a minimal behaviour (we just need to establish connection)
    let behaviour = libp2p::identify::Behaviour::new(
        libp2p::identify::Config::new(
            "/ipfs/id/1.0.0".to_string(),
            local_key.public(),
        )
    );

    // Build the swarm
    let mut swarm = Swarm::new(transport, behaviour, local_peer_id, libp2p::swarm::Config::with_tokio_executor());

    // Build the multiaddr for the target
    let addr: Multiaddr = format!("/ip4/{}/tcp/{}", target_ip, port)
        .parse()
        .map_err(|e| format!("Failed to parse multiaddr: {:?}", e))?;

    tracing::debug!("Attempting to dial: {}", addr);

    // Dial the peer
    swarm.dial(addr.clone())?;

    // Wait for connection events
    loop {
        match swarm.select_next_some().await {
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                tracing::debug!("Connection established with {}", peer_id);

                // Check if we connected to the expected peer
                if peer_id == remote_peer_id {
                    return Ok(ValidationLevel::ProtocolValidated(
                        format!("libp2p connection established with expected peer {}", peer_id)
                    ));
                } else {
                    return Ok(ValidationLevel::ProtocolResponsive(
                        format!("libp2p connection established but peer ID mismatch (expected {}, got {})",
                            remote_peer_id, peer_id)
                    ));
                }
            }
            SwarmEvent::OutgoingConnectionError { peer_id: _, error, .. } => {
                tracing::debug!("Connection error: {:?}", error);
                return Err(format!("libp2p dial failed: {:?}", error).into());
            }
            SwarmEvent::IncomingConnection { .. } => {
                // Shouldn't happen for outgoing dial, but continue
                tracing::debug!("Unexpected incoming connection during probe");
                continue;
            }
            event => {
                tracing::debug!("Other swarm event: {:?}", event);
                // Continue waiting for connection events
                continue;
            }
        }
    }
}

async fn try_tcp_connect(
    target_ip: IpAddr,
    port: u16,
) -> Result<ValidationLevel, Box<dyn std::error::Error>> {
    use tokio::net::TcpStream;
    use tokio::io::AsyncReadExt;

    let addr = format!("{}:{}", target_ip, port);
    let mut stream = TcpStream::connect(&addr).await?;

    // Try to read a bit to see if it's responsive
    let read_timeout = Duration::from_millis(500);
    let mut buf = [0u8; 32];

    match tokio::time::timeout(read_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            Ok(ValidationLevel::TransportOpen(
                "TCP connected and received data (no ENR available for protocol validation)".to_string()
            ))
        }
        Ok(Ok(_)) => Err("Connection closed by remote".into()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            // Timeout on read, but connection succeeded
            Ok(ValidationLevel::TransportOpen(
                "TCP connected (no ENR available for protocol validation)".to_string()
            ))
        }
    }
}

fn enr_to_peer_id(enr: &enr::Enr<enr::CombinedKey>) -> Result<libp2p::PeerId, String> {
    use libp2p::identity::PublicKey;

    // Get the public key from the ENR
    let public_key = enr.public_key();

    // Convert to libp2p PublicKey
    match public_key {
        enr::CombinedPublicKey::Secp256k1(key) => {
            // Get the raw bytes from the secp256k1 public key
            let key_bytes = key.to_sec1_bytes();

            // Parse as libp2p secp256k1 public key
            let libp2p_key = libp2p::identity::secp256k1::PublicKey::try_from_bytes(&key_bytes)
                .map_err(|e| format!("Failed to parse secp256k1 public key: {:?}", e))?;

            Ok(PublicKey::from(libp2p_key).to_peer_id())
        }
        _ => Err("Unsupported key type in ENR (only secp256k1 supported)".to_string()),
    }
}
