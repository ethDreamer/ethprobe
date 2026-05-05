use crate::config::ProbeType;
use crate::crypto::ecies;
use crate::identity::EnodeInfo;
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

    // Try RLPx handshake if we have an enode
    let result = match target {
        Target::Enode { enode } => {
            match EnodeInfo::parse(enode) {
                Ok(enode_info) => {
                    tokio::time::timeout(timeout_duration, try_rlpx_handshake(target_ip, port, &enode_info)).await
                }
                Err(_e) => {
                    // Enode parse failed, fall back to basic TCP
                    tokio::time::timeout(timeout_duration, try_tcp_connect(target_ip, port)).await
                }
            }
        }
        _ => {
            // No enode, can only do basic TCP connect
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
        Ok(Ok(ValidationLevel::UnexpectedResponse(msg))) => (
            ProbeStatus::UnexpectedResponse,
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
        ProbeType::ExecutionTcp,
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
    UnexpectedResponse(String),
}

async fn try_rlpx_handshake(
    target_ip: IpAddr,
    port: u16,
    enode_info: &EnodeInfo,
) -> Result<ValidationLevel, Box<dyn std::error::Error>> {
    use tokio::net::TcpStream;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let addr = format!("{}:{}", target_ip, port);
    let mut stream = TcpStream::connect(&addr).await?;

    tracing::debug!("Connected to {}, attempting RLPx handshake", addr);

    // Build and send auth message
    let auth_message = build_auth_message(&enode_info.node_id)?;

    tracing::debug!("Sending RLPx auth message ({} bytes)", auth_message.len());
    stream.write_all(&auth_message).await?;

    // Try to read auth-ack response
    // auth-ack format: ack-size (2 bytes) || encrypted-ack-body
    let mut size_buf = [0u8; 2];

    // Set a short timeout for reading response
    let read_timeout = Duration::from_millis(1000);
    match tokio::time::timeout(read_timeout, stream.read_exact(&mut size_buf)).await {
        Ok(Ok(_)) => {
            let ack_size = u16::from_be_bytes(size_buf) as usize;
            tracing::debug!("Received ack-size: {} bytes", ack_size);

            // Sanity check - RLPx ack should be reasonable size (typically ~100-300 bytes)
            if ack_size > 0 && ack_size < 1024 {
                // Try to read some of the ack body to confirm it's there
                let mut ack_buf = vec![0u8; ack_size.min(256)];
                match tokio::time::timeout(read_timeout, stream.read(&mut ack_buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        tracing::debug!("Received {} bytes of ack body", n);
                        Ok(ValidationLevel::ProtocolValidated(
                            format!("RLPx handshake: received auth-ack ({} bytes)", ack_size)
                        ))
                    }
                    Ok(Ok(_)) => {
                        Ok(ValidationLevel::ProtocolResponsive(
                            "RLPx handshake: received ack-size but no ack body".to_string()
                        ))
                    }
                    Ok(Err(e)) => Err(e.into()),
                    Err(_) => {
                        Ok(ValidationLevel::ProtocolResponsive(
                            "RLPx handshake: received ack-size but timeout reading ack body".to_string()
                        ))
                    }
                }
            } else {
                Ok(ValidationLevel::UnexpectedResponse(
                    format!("RLPx handshake: unexpected ack-size {}", ack_size)
                ))
            }
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(ValidationLevel::TransportOpen(
                "TCP connected but connection closed before RLPx ack".to_string()
            ))
        }
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            // Timeout waiting for response
            Ok(ValidationLevel::TransportOpen(
                "TCP connected but no RLPx ack received".to_string()
            ))
        }
    }
}

/// Builds an RLPx auth message for initiating a handshake.
///
/// The auth message contains:
/// - Signature over (static_shared_secret XOR nonce) signed with ephemeral key
/// - Initiator's public key
/// - Nonce
/// - Protocol version (4)
///
/// The message is RLP-encoded, padded, and encrypted with ECIES.
fn build_auth_message(
    remote_pubkey: &[u8; 64],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use secp256k1::{Secp256k1, SecretKey, PublicKey};
    use rlp::RlpStream;

    let secp = Secp256k1::new();

    // Generate our local static keypair (would be persistent in a real client)
    let local_secret = SecretKey::new(&mut rand::thread_rng());
    let local_pubkey = PublicKey::from_secret_key(&secp, &local_secret);

    // Generate ephemeral key for this connection
    let ephemeral_secret = SecretKey::new(&mut rand::thread_rng());

    // Generate nonce
    let mut nonce = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut nonce);

    // Parse remote public key
    let mut remote_pubkey_full = [0u8; 65];
    remote_pubkey_full[0] = 0x04; // uncompressed marker
    remote_pubkey_full[1..].copy_from_slice(remote_pubkey);
    let remote_pk = PublicKey::from_slice(&remote_pubkey_full)?;

    // Compute static shared secret (ECDH): remote_pubkey * local_secret
    let shared_secret_full = secp256k1::ecdh::shared_secret_point(&remote_pk, &local_secret);
    let static_shared_secret = &shared_secret_full[..32]; // x-coordinate

    // Create signature data: static-shared-secret XOR nonce
    let mut sig_data = [0u8; 32];
    for i in 0..32 {
        sig_data[i] = static_shared_secret[i] ^ nonce[i];
    }

    // Sign with ephemeral key
    let message = secp256k1::Message::from_digest(sig_data);
    let signature = secp.sign_ecdsa_recoverable(&message, &ephemeral_secret);
    let (recovery_id, sig_bytes) = signature.serialize_compact();

    // Build 65-byte signature: 64-byte compact + 1-byte recovery ID
    let mut full_sig = Vec::with_capacity(65);
    full_sig.extend_from_slice(&sig_bytes);
    full_sig.push(recovery_id.to_i32() as u8);

    // Build auth-body: [sig, initiator-pubk, initiator-nonce, auth-vsn]
    let mut auth_body = RlpStream::new_list(4);
    auth_body.append(&full_sig.as_slice());
    auth_body.append(&local_pubkey.serialize_uncompressed()[1..].as_ref()); // 64 bytes, skip 0x04 prefix
    auth_body.append(&nonce.as_ref());
    auth_body.append(&4u8); // version 4

    let auth_body_bytes = auth_body.out();

    // Add padding (100-300 bytes of random data as per spec)
    let padding_len = 100 + (rand::random::<u8>() as usize % 201); // 100-300
    let mut padded_body = auth_body_bytes.to_vec();
    padded_body.resize(padded_body.len() + padding_len, 0);
    rand::Rng::fill(&mut rand::thread_rng(), &mut padded_body[auth_body_bytes.len()..]);

    // Encrypt with ECIES
    // The authenticated data is the size of the resulting ciphertext
    let plaintext_len = padded_body.len();
    let ciphertext_size = (65 + 16 + plaintext_len + 32) as u16; // ephemeral_pubkey + iv + plaintext + mac
    let size_bytes = ciphertext_size.to_be_bytes();

    let encrypted = ecies::encrypt(&remote_pk, &padded_body, &size_bytes)?;

    // Build final auth message: auth-size (2 bytes big-endian) || encrypted-body
    let mut auth_message = Vec::new();
    auth_message.extend_from_slice(&size_bytes);
    auth_message.extend_from_slice(&encrypted);

    Ok(auth_message)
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
                "TCP connected and received data (no enode available for protocol validation)".to_string()
            ))
        }
        Ok(Ok(_)) => Err("Connection closed by remote".into()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => {
            // Timeout on read, but connection succeeded
            Ok(ValidationLevel::TransportOpen(
                "TCP connected (no enode available for protocol validation)".to_string()
            ))
        }
    }
}
