use super::kdf::nist_concat_kdf;
use secp256k1::PublicKey;

/// Encrypts plaintext using ECIES (Elliptic Curve Integrated Encryption Scheme)
/// as specified by the RLPx protocol.
///
/// # Algorithm
///
/// 1. Generate ephemeral keypair
/// 2. Compute ECDH shared secret with recipient's public key
/// 3. Derive encryption and MAC keys using NIST KDF
/// 4. Encrypt plaintext with AES-128-CTR
/// 5. Compute HMAC-SHA256 over iv || ciphertext || authenticated_data
/// 6. Return: ephemeral_pubkey || iv || ciphertext || mac
///
/// # Arguments
///
/// * `remote_pubkey` - Recipient's public key
/// * `plaintext` - Data to encrypt
/// * `authenticated_data` - Additional data included in MAC (e.g., message size)
///
/// # Returns
///
/// ECIES ciphertext: 65 bytes (ephemeral pubkey) + 16 bytes (IV) + len(plaintext) + 32 bytes (MAC)
pub fn encrypt(
    remote_pubkey: &PublicKey,
    plaintext: &[u8],
    authenticated_data: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use secp256k1::{Secp256k1, SecretKey};
    use sha2::{Sha256, Digest as Sha2Digest};
    use aes::Aes128;
    use aes::cipher::{KeyIvInit, StreamCipher};
    use aes::cipher::generic_array::GenericArray;
    use hmac::{Hmac, Mac};

    type Aes128Ctr = ctr::Ctr64BE<Aes128>;

    let secp = Secp256k1::new();

    // Generate ephemeral key for ECIES
    let ephemeral_secret = SecretKey::new(&mut rand::thread_rng());
    let ephemeral_pubkey = secp256k1::PublicKey::from_secret_key(&secp, &ephemeral_secret);

    // ECDH: compute shared secret
    let shared_secret_full = secp256k1::ecdh::shared_secret_point(remote_pubkey, &ephemeral_secret);
    let shared_secret = &shared_secret_full[..32]; // x-coordinate

    // KDF: NIST SP 800-56 Concatenation KDF using SHA-256
    // This derives encryption and MAC keys from the shared secret
    let mut key_material = [0u8; 32];
    nist_concat_kdf(shared_secret, &[], &mut key_material);

    let enc_key = &key_material[0..16]; // AES-128 key
    let mac_key_material = &key_material[16..32];

    // Hash mac key material as per RLPx spec
    let mac_key = Sha256::digest(mac_key_material);

    // Generate random IV
    let mut iv = [0u8; 16];
    rand::Rng::fill(&mut rand::thread_rng(), &mut iv);

    // Encrypt plaintext with AES-128-CTR
    let mut ciphertext = plaintext.to_vec();
    let key = GenericArray::from_slice(enc_key);
    let nonce = GenericArray::from_slice(&iv);
    let mut cipher = Aes128Ctr::new(key, nonce);
    cipher.apply_keystream(&mut ciphertext);

    // Compute MAC over iv || ciphertext || authenticated_data
    let mut mac = Hmac::<Sha256>::new_from_slice(&mac_key)?;
    mac.update(&iv);
    mac.update(&ciphertext);
    mac.update(authenticated_data);
    let tag = mac.finalize().into_bytes();

    // Build ECIES ciphertext: R || iv || ciphertext || tag
    // R = ephemeral public key (65 bytes uncompressed)
    let mut result = Vec::new();
    result.extend_from_slice(&ephemeral_pubkey.serialize_uncompressed());
    result.extend_from_slice(&iv);
    result.extend_from_slice(&ciphertext);
    result.extend_from_slice(&tag);

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    #[test]
    fn test_ecies_encrypt_output_format() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut rand::thread_rng());
        let pubkey = secp256k1::PublicKey::from_secret_key(&secp, &secret);

        let plaintext = b"test message";
        let auth_data = b"auth";

        let ciphertext = encrypt(&pubkey, plaintext, auth_data).unwrap();

        // Check output format: 65 (pubkey) + 16 (iv) + len(plaintext) + 32 (mac)
        let expected_len = 65 + 16 + plaintext.len() + 32;
        assert_eq!(ciphertext.len(), expected_len);

        // Check ephemeral pubkey starts with 0x04 (uncompressed)
        assert_eq!(ciphertext[0], 0x04);
    }

    #[test]
    fn test_ecies_encrypt_different_outputs() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut rand::thread_rng());
        let pubkey = secp256k1::PublicKey::from_secret_key(&secp, &secret);

        let plaintext = b"test message";
        let auth_data = b"auth";

        let ciphertext1 = encrypt(&pubkey, plaintext, auth_data).unwrap();
        let ciphertext2 = encrypt(&pubkey, plaintext, auth_data).unwrap();

        // Should produce different ciphertexts due to random ephemeral key and IV
        assert_ne!(ciphertext1, ciphertext2);
    }

    #[test]
    fn test_ecies_encrypt_with_empty_auth_data() {
        let secp = Secp256k1::new();
        let secret = SecretKey::new(&mut rand::thread_rng());
        let pubkey = secp256k1::PublicKey::from_secret_key(&secp, &secret);

        let plaintext = b"test message";

        let ciphertext = encrypt(&pubkey, plaintext, &[]).unwrap();

        // Should still work with empty authenticated data
        let expected_len = 65 + 16 + plaintext.len() + 32;
        assert_eq!(ciphertext.len(), expected_len);
    }
}
