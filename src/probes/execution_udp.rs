use crate::config::ProbeType;
use crate::result::{ProbeResult, ProbeStatus};
use rlp::RlpStream;
use secp256k1::{Message, Secp256k1, SecretKey};
use sha3::{Digest, Keccak256};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::time::timeout;

pub async fn probe(target_ip: IpAddr, port: u16, timeout_duration: Duration) -> ProbeResult {
    let start = std::time::Instant::now();

    let result = timeout(timeout_duration, try_discv4_ping(target_ip, port)).await;

    let duration_ms = start.elapsed().as_millis() as u64;

    let (status, reason) = match result {
        Ok(Ok(pong_hash)) => (
            ProbeStatus::ProtocolValidated,
            format!("discv4 PONG received (hash: {})", hex::encode(&pong_hash[..8])),
        ),
        Ok(Err(e)) => {
            let err_str = e.to_string();
            if err_str.contains("timeout") || err_str.contains("Elapsed") {
                (
                    ProbeStatus::TimedOut,
                    "No discv4 PONG received (port may be filtered or node ignoring unknown peers)".to_string(),
                )
            } else {
                (
                    ProbeStatus::UnexpectedResponse,
                    format!("discv4 error: {}", e),
                )
            }
        }
        Err(_) => (
            ProbeStatus::TimedOut,
            "discv4 timeout (UDP may be filtered)".to_string(),
        ),
    };

    ProbeResult::new(
        ProbeType::ExecutionUdp,
        target_ip,
        port,
        status,
        reason,
        duration_ms,
    )
}

async fn try_discv4_ping(
    target_ip: IpAddr,
    port: u16,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let local_addr: SocketAddr = match target_ip {
        IpAddr::V4(_) => "0.0.0.0:0".parse()?,
        IpAddr::V6(_) => "[::]:0".parse()?,
    };

    let socket = UdpSocket::bind(local_addr).await?;
    let local_socket = socket.local_addr()?;
    let target = SocketAddr::new(target_ip, port);

    let (ping_packet, ping_hash) = create_discv4_ping_packet(
        local_socket.ip(),
        local_socket.port(),
        target_ip,
        port,
    )?;

    tracing::debug!(
        "Sending discv4 PING: {} bytes, hash: {}, to {}:{}",
        ping_packet.len(),
        hex::encode(&ping_hash[..8]),
        target_ip,
        port
    );

    socket.send_to(&ping_packet, target).await?;

    // Node may send multiple packets: PING (for endpoint proof) and/or PONG
    // Keep reading until we get a PONG or timeout
    let mut buf = [0u8; 1280];
    loop {
        let (n, source) = socket.recv_from(&mut buf).await?;

        tracing::debug!(
            "Received {} bytes from {}",
            n,
            source
        );

        match validate_pong_response(&buf[..n], &ping_hash) {
            Ok(()) => {
                return Ok(ping_hash);
            }
            Err(e) if e.to_string().contains("Expected PONG") => {
                // Got a different packet type (likely PING), keep waiting for PONG
                tracing::debug!("Received non-PONG packet, continuing: {}", e);
                continue;
            }
            Err(e) => {
                // Other validation error, fail
                return Err(e);
            }
        }
    }
}

fn create_discv4_ping_packet(
    local_ip: IpAddr,
    local_port: u16,
    target_ip: IpAddr,
    target_port: u16,
) -> Result<(Vec<u8>, [u8; 32]), Box<dyn std::error::Error>> {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::new(&mut rand::thread_rng());

    let version = 4u32;
    let expiration = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 60;

    let mut rlp = RlpStream::new_list(4);
    rlp.append(&version);

    encode_endpoint(&mut rlp, local_ip, local_port, local_port);
    // NOTE: Spec says tcp-port should be 0, but Nethermind uses the actual port
    // Geth follows spec (uses 0), Nethermind doesn't (uses actual port)
    // Using actual port for broader compatibility
    encode_endpoint(&mut rlp, target_ip, target_port, target_port);

    rlp.append(&expiration);

    let mut payload = Vec::new();
    payload.push(0x01);
    payload.extend_from_slice(rlp.as_raw());

    let msg_hash = Keccak256::digest(&payload);
    let message = Message::from_digest_slice(&msg_hash)?;
    let sig = secp.sign_ecdsa_recoverable(&message, &secret_key);
    let (recovery_id, sig_bytes) = sig.serialize_compact();

    let mut sig_data = Vec::with_capacity(65);
    sig_data.extend_from_slice(&sig_bytes);
    sig_data.push(recovery_id.to_i32() as u8);

    let mut sig_and_payload = Vec::new();
    sig_and_payload.extend_from_slice(&sig_data);
    sig_and_payload.extend_from_slice(&payload);

    let packet_hash = Keccak256::digest(&sig_and_payload);

    let mut final_packet = Vec::new();
    final_packet.extend_from_slice(packet_hash.as_slice());
    final_packet.extend_from_slice(&sig_and_payload);

    let ping_hash: [u8; 32] = packet_hash.into();
    Ok((final_packet, ping_hash))
}

fn encode_endpoint(rlp: &mut RlpStream, ip: IpAddr, udp_port: u16, tcp_port: u16) {
    let mut endpoint = RlpStream::new_list(3);

    match ip {
        IpAddr::V4(ipv4) => {
            endpoint.append(&ipv4.octets().as_ref());
        }
        IpAddr::V6(ipv6) => {
            endpoint.append(&ipv6.octets().as_ref());
        }
    }

    endpoint.append(&udp_port);
    endpoint.append(&tcp_port);

    rlp.append_raw(endpoint.out().as_ref(), 1);
}

fn validate_pong_response(packet: &[u8], expected_ping_hash: &[u8; 32]) -> Result<(), Box<dyn std::error::Error>> {
    if packet.len() < 98 {
        return Err(format!("Packet too short: {} bytes", packet.len()).into());
    }

    let packet_hash = &packet[0..32];
    let computed_hash = Keccak256::digest(&packet[32..]);

    if packet_hash != computed_hash.as_slice() {
        return Err("Packet hash mismatch".into());
    }

    let packet_type = packet[97];
    if packet_type != 0x02 {
        return Err(format!("Expected PONG (0x02), got packet type 0x{:02x}", packet_type).into());
    }

    let payload = &packet[98..];
    let rlp_data = rlp::Rlp::new(payload);

    if !rlp_data.is_list() {
        return Err("PONG payload is not an RLP list".into());
    }

    if rlp_data.item_count()? < 3 {
        return Err(format!("PONG has {} fields, expected at least 3", rlp_data.item_count()?).into());
    }

    let pong_hash: Vec<u8> = rlp_data.val_at(1)?;
    if pong_hash.len() != 32 {
        return Err(format!("ping-hash in PONG is {} bytes, expected 32", pong_hash.len()).into());
    }

    if &pong_hash[..] != expected_ping_hash {
        return Err("ping-hash in PONG does not match our PING hash".into());
    }

    Ok(())
}
