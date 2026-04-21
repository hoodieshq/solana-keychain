//! P-256 request signing for the Fordefi API.
//!
//! Fordefi requires a DER-encoded ECDSA P-256 signature over the payload
//! `"{path}|{timestamp_ms}|{body}"` on all mutating (POST/PUT/DELETE)
//! requests. The signature is conveyed as the `X-Signature` header
//! (standard base64) and the timestamp as `X-Timestamp` (ASCII-decimal
//! milliseconds). GET requests authenticate with the Bearer access token
//! only and do not carry these headers.

use crate::error::SignerError;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use p256::ecdsa::signature::Signer as _;
use p256::pkcs8::DecodePrivateKey as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// Parse a Fordefi API Signer private key from PEM.
///
/// Accepts either PKCS#8 (`-----BEGIN PRIVATE KEY-----`) or SEC1
/// (`-----BEGIN EC PRIVATE KEY-----`) encodings; PKCS#8 is attempted
/// first. Returns a generic [`SignerError::ConfigError`] on any parse
/// failure. The message intentionally does not identify which format was
/// attempted nor the underlying cause, to avoid leaking format-specific
/// diagnostics that could aid an attacker holding a malformed key file.
pub fn parse_signing_key(pem: &str) -> Result<p256::ecdsa::SigningKey, SignerError> {
    if let Ok(key) = p256::ecdsa::SigningKey::from_pkcs8_pem(pem) {
        return Ok(key);
    }
    if let Ok(secret) = p256::SecretKey::from_sec1_pem(pem) {
        return Ok(p256::ecdsa::SigningKey::from(secret));
    }
    Err(SignerError::ConfigError(
        "Invalid Fordefi API Signer PEM".to_string(),
    ))
}

/// Sign a Fordefi API request payload.
///
/// Returns `(signature_b64, timestamp_ms)`. The caller attaches the two
/// values as the `X-Signature` and `X-Timestamp` request headers; the
/// same `timestamp_ms` value must appear in both the header and the
/// signed payload, so this helper returns it rather than recomputing on
/// the header side.
pub fn sign_request(
    signing_key: &p256::ecdsa::SigningKey,
    path: &str,
    body: &str,
) -> (String, String) {
    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before UNIX_EPOCH")
        .as_millis()
        .to_string();
    let payload = format!("{path}|{timestamp_ms}|{body}");
    let signature: p256::ecdsa::Signature = signing_key.sign(payload.as_bytes());
    let der_bytes = signature.to_der().to_bytes();
    (STANDARD.encode(der_bytes), timestamp_ms)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};

    /// P-256 test key in PKCS#8 PEM format. Also used by `fordefi::mod` tests
    /// to construct a valid `FordefiSigner`.
    pub(crate) const TEST_P256_PKCS8_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNVGLQN9VkU26M2JG\n",
        "3hbSFACbGLXkQlB69ZxAhXGqf/mhRANCAATjr6H28PJiFSlRz9kfkzu9Fy6vt1uY\n",
        "9Egu4yP/e2qnDZ+SjpcQo1hpF6Cb1h6S1a2b7qi3IEEnh+d/vzlOHAaf\n",
        "-----END PRIVATE KEY-----"
    );

    /// P-256 test key in SEC1 PEM format.
    /// Generated with: `openssl ecparam -name prime256v1 -genkey -noout`.
    pub(crate) const TEST_P256_SEC1_PEM: &str = concat!(
        "-----BEGIN EC PRIVATE KEY-----\n",
        "MHcCAQEEIGa93+PpxzDlIywW+Al/cpIAGzLKwGwIDWpgwrJ+ht9ZoAoGCCqGSM49\n",
        "AwEHoUQDQgAE0Mi+Kw78tyVMPAGb6a6Nwn/yiz65gKVBS+nT171vqgLzoHwf51iU\n",
        "TLWfftn3ZyCvKLzTN5pd1Up982TKelcbFw==\n",
        "-----END EC PRIVATE KEY-----"
    );

    /// Ed25519 PKCS#8 key — NOT a P-256 key; `parse_signing_key` must reject it.
    const TEST_ED25519_PEM: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikUmifl1yiWd+IiYyoHBD\n",
        "-----END PRIVATE KEY-----"
    );

    #[test]
    fn test_parse_pkcs8_pem() {
        let result = parse_signing_key(TEST_P256_PKCS8_PEM);
        assert!(result.is_ok(), "PKCS#8 should parse");
    }

    #[test]
    fn test_parse_sec1_pem() {
        let result = parse_signing_key(TEST_P256_SEC1_PEM);
        assert!(result.is_ok(), "SEC1 should parse");
    }

    #[test]
    fn test_parse_invalid_pem_returns_config_error() {
        match parse_signing_key("not-a-pem-key") {
            Err(SignerError::ConfigError(_)) => {}
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_rejects_non_p256_pem() {
        match parse_signing_key(TEST_ED25519_PEM) {
            Err(SignerError::ConfigError(_)) => {}
            other => panic!("Ed25519 PEM must be rejected, got {other:?}"),
        }
    }

    #[test]
    fn test_sign_request_produces_verifiable_der_signature() {
        let signing_key = parse_signing_key(TEST_P256_PKCS8_PEM).unwrap();
        let verifying_key = VerifyingKey::from(&signing_key);
        let path = "/api/v1/transactions";
        let body = r#"{"vault_id":"abc","signer_type":"api_signer"}"#;

        let (sig_b64, ts) = sign_request(&signing_key, path, body);

        let sig_der = STANDARD
            .decode(&sig_b64)
            .expect("signature must be valid standard base64");
        assert_eq!(sig_der[0], 0x30, "signature must be DER SEQUENCE");
        let signature = Signature::from_der(&sig_der).expect("valid DER");

        let payload = format!("{path}|{ts}|{body}");
        verifying_key
            .verify(payload.as_bytes(), &signature)
            .expect("signature must verify against the reconstructed payload");
    }

    #[test]
    fn test_sign_request_timestamp_is_ms_since_epoch() {
        let key = parse_signing_key(TEST_P256_PKCS8_PEM).unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let (_, ts_str) = sign_request(&key, "/anywhere", "body");
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis();
        let ts: u128 = ts_str.parse().expect("timestamp must parse as integer");
        assert!(
            ts >= before && ts <= after,
            "timestamp {ts} not within [{before}, {after}]"
        );
    }

    #[test]
    fn test_sign_request_body_binds_into_signature() {
        // Different bodies at the same path must produce different signatures.
        let key = parse_signing_key(TEST_P256_PKCS8_PEM).unwrap();
        let (a, _) = sign_request(&key, "/api/v1/transactions", r#"{"a":1}"#);
        let (b, _) = sign_request(&key, "/api/v1/transactions", r#"{"a":2}"#);
        assert_ne!(a, b);
    }

    #[test]
    fn test_sign_request_path_binds_into_signature() {
        // Different paths with the same body must produce different signatures.
        let key = parse_signing_key(TEST_P256_PKCS8_PEM).unwrap();
        let body = r#"{"x":1}"#;
        let (a, _) = sign_request(&key, "/api/v1/transactions", body);
        let (b, _) = sign_request(&key, "/api/v1/vaults", body);
        assert_ne!(a, b);
    }
}
