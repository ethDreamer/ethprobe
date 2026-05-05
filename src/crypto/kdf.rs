/// NIST SP 800-56 Concatenation Key Derivation Function using SHA-256
///
/// This KDF is used in ECIES encryption to derive encryption and MAC keys
/// from the shared secret.
pub fn nist_concat_kdf(secret: &[u8], shared_info: &[u8], output: &mut [u8]) {
    use sha2::{Sha256, Digest};

    let mut hasher = Sha256::new();
    let mut counter = 1u32;
    let mut offset = 0;

    while offset < output.len() {
        hasher.update(&counter.to_be_bytes());
        hasher.update(secret);
        hasher.update(shared_info);

        let hash = hasher.finalize_reset();
        let to_copy = (output.len() - offset).min(hash.len());
        output[offset..offset + to_copy].copy_from_slice(&hash[..to_copy]);

        offset += to_copy;
        counter += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kdf_basic() {
        let secret = b"test secret";
        let mut output = [0u8; 32];
        nist_concat_kdf(secret, &[], &mut output);

        // KDF should produce deterministic output
        let mut output2 = [0u8; 32];
        nist_concat_kdf(secret, &[], &mut output2);
        assert_eq!(output, output2);
    }

    #[test]
    fn test_kdf_with_shared_info() {
        let secret = b"test secret";
        let shared = b"shared info";
        let mut output1 = [0u8; 32];
        let mut output2 = [0u8; 32];

        nist_concat_kdf(secret, &[], &mut output1);
        nist_concat_kdf(secret, shared, &mut output2);

        // Different shared info should produce different output
        assert_ne!(output1, output2);
    }
}
