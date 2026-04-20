//! Fordefi API signer integration.
//!
//! This commit lands the authentication primitives (`auth.rs`), the
//! populated `FordefiSigner` struct, and the signed-POST helper.
//! `init`, `sign_transaction`, `sign_message`, and `is_available`
//! remain stubs — they return `SignerError::Other` until their
//! respective subsequent commits wire them up.

mod auth;

use crate::error::SignerError;
use crate::http_client_config::HttpClientConfig;
use crate::sdk_adapter::{Pubkey, Signature, Transaction};
use crate::traits::{SignTransactionResult, SolanaSigner};
use std::sync::Arc;
use zeroize::Zeroizing;

/// Default Fordefi API base URL.
const DEFAULT_API_BASE_URL: &str = "https://api.fordefi.com";

/// Default chain used when the caller does not specify one.
const DEFAULT_CHAIN: &str = "solana_mainnet";

/// Default polling cadence (ms) while waiting for Fordefi to reach a
/// terminal state.
const DEFAULT_POLL_INTERVAL_MS: u64 = 2_000;

/// Default polling deadline (ms) before giving up on a pending Fordefi
/// transaction. 5 min matches Fireblocks; callers with longer approval
/// policies should override upwards.
const DEFAULT_POLL_TIMEOUT_MS: u64 = 300_000;

/// Configuration for creating a [`FordefiSigner`].
#[derive(Clone)]
pub struct FordefiSignerConfig {
    /// Fordefi API User access token (Bearer credential).
    pub access_token: String,
    /// API Signer private key in PEM form (PKCS#8 or SEC1).
    ///
    /// The PEM bytes are parsed once inside [`FordefiSigner::new`];
    /// `Zeroizing` scrubs the raw string when `config` is dropped.
    pub private_key_pem: Zeroizing<String>,
    /// Fordefi vault identifier (UUID).
    pub vault_id: String,
    /// Target Fordefi chain. Defaults to `"solana_mainnet"`.
    /// Supported values: `"solana_mainnet"`, `"solana_devnet"`.
    pub chain: Option<String>,
    /// Custom API base URL. Defaults to `"https://api.fordefi.com"`.
    pub api_base_url: Option<String>,
    /// Polling cadence in milliseconds. Defaults to 2000.
    pub poll_interval_ms: Option<u64>,
    /// Overall polling deadline in milliseconds. Defaults to 300000 (5 min).
    pub poll_timeout_ms: Option<u64>,
    /// Optional HTTP client timeout config.
    pub http_client_config: Option<HttpClientConfig>,
}

/// Fordefi-based signer using Fordefi's REST API.
#[derive(Clone)]
pub struct FordefiSigner {
    access_token: String,
    signing_key: Arc<p256::ecdsa::SigningKey>,
    vault_id: String,
    chain: String,
    public_key: Option<Pubkey>,
    api_base_url: String,
    client: reqwest::Client,
    poll_interval_ms: u64,
    poll_timeout_ms: u64,
}

impl std::fmt::Debug for FordefiSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `access_token` is a credential and `signing_key` wraps private
        // key material; neither is printed. Only operational fields are
        // exposed here.
        f.debug_struct("FordefiSigner")
            .field("vault_id", &self.vault_id)
            .field("chain", &self.chain)
            .field("public_key", &self.public_key)
            .field("api_base_url", &self.api_base_url)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("poll_timeout_ms", &self.poll_timeout_ms)
            .finish_non_exhaustive()
    }
}

impl FordefiSigner {
    /// Construct a new [`FordefiSigner`] from a configuration.
    ///
    /// Parses the PEM once, validates the chain, and builds an
    /// HTTPS-only HTTP client with timeouts from `http_client_config`.
    /// Does not issue network calls; call [`FordefiSigner::init`] to
    /// fetch the vault's Solana public key.
    pub fn new(config: FordefiSignerConfig) -> Result<Self, SignerError> {
        let signing_key = auth::parse_signing_key(config.private_key_pem.as_str())?;

        let chain = config.chain.unwrap_or_else(|| DEFAULT_CHAIN.to_string());
        match chain.as_str() {
            "solana_mainnet" | "solana_devnet" => {}
            other => {
                return Err(SignerError::ConfigError(format!(
                    "Unsupported Fordefi chain: {other}. Use solana_mainnet or solana_devnet."
                )));
            }
        }

        let http = config.http_client_config.unwrap_or_default();
        let client = reqwest::Client::builder()
            .timeout(http.resolved_request_timeout())
            .connect_timeout(http.resolved_connect_timeout())
            .https_only(true)
            .build()
            .map_err(|e| SignerError::ConfigError(format!("Failed to build HTTP client: {e}")))?;

        Ok(Self {
            access_token: config.access_token,
            signing_key: Arc::new(signing_key),
            vault_id: config.vault_id,
            chain,
            public_key: None,
            api_base_url: config
                .api_base_url
                .unwrap_or_else(|| DEFAULT_API_BASE_URL.to_string()),
            client,
            poll_interval_ms: config.poll_interval_ms.unwrap_or(DEFAULT_POLL_INTERVAL_MS),
            poll_timeout_ms: config.poll_timeout_ms.unwrap_or(DEFAULT_POLL_TIMEOUT_MS),
        })
    }

    /// Initialize the signer by fetching the vault's Solana public key
    /// from Fordefi.
    ///
    /// Stub — lands in a later commit.
    pub async fn init(&mut self) -> Result<(), SignerError> {
        Err(SignerError::Other(
            "FordefiSigner::init is not yet implemented".to_string(),
        ))
    }

    /// Issue a signed POST request to `{api_base_url}{path}`.
    ///
    /// Attaches `Authorization: Bearer`, `X-Signature` (DER-base64
    /// P-256 over `"{path}|{timestamp_ms}|{body}"`), `X-Timestamp`
    /// (ASCII-decimal milliseconds), and optionally `X-Idempotence-Id`.
    /// Returns the raw response; status-code and payload handling is
    /// the caller's responsibility because different Fordefi endpoints
    /// emit different error envelopes.
    #[allow(dead_code)] // Consumed by sign_transaction / sign_message in later commits.
    async fn signed_post_json(
        &self,
        path: &str,
        body: &str,
        idempotence_id: Option<&str>,
    ) -> Result<reqwest::Response, SignerError> {
        let (signature, timestamp) = auth::sign_request(&self.signing_key, path, body);
        let url = format!("{}{}", self.api_base_url, path);
        let mut request = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.access_token))
            .header("Content-Type", "application/json")
            .header("X-Signature", signature)
            .header("X-Timestamp", timestamp);
        if let Some(id) = idempotence_id {
            request = request.header("X-Idempotence-Id", id);
        }
        // NOTE: `?` on reqwest errors requires the `fordefi` feature to
        // be added to the `From<reqwest::Error>` cfg gate in `error.rs`;
        // per the commit plan that wiring lands in commit 5. Until then,
        // convert reqwest errors to `SignerError` inline.
        request
            .body(body.to_string())
            .send()
            .await
            .map_err(|e| SignerError::HttpError(e.to_string()))
    }
}

#[async_trait::async_trait]
impl SolanaSigner for FordefiSigner {
    fn pubkey(&self) -> Pubkey {
        self.public_key.expect("FordefiSigner not initialized")
    }

    async fn sign_transaction(
        &self,
        _tx: &mut Transaction,
    ) -> Result<SignTransactionResult, SignerError> {
        Err(SignerError::Other(
            "FordefiSigner::sign_transaction is not yet implemented".to_string(),
        ))
    }

    async fn sign_message(&self, _message: &[u8]) -> Result<Signature, SignerError> {
        Err(SignerError::Other(
            "FordefiSigner::sign_message is not yet implemented".to_string(),
        ))
    }

    async fn is_available(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::auth::tests::{TEST_P256_PKCS8_PEM, TEST_P256_SEC1_PEM};
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use p256::ecdsa::signature::Verifier as _;
    use wiremock::{
        matchers::{method, path as mock_path},
        Mock, MockServer, ResponseTemplate,
    };

    fn minimal_config() -> FordefiSignerConfig {
        FordefiSignerConfig {
            access_token: "test-token".to_string(),
            private_key_pem: Zeroizing::new(TEST_P256_PKCS8_PEM.to_string()),
            vault_id: "test-vault".to_string(),
            chain: Some("solana_devnet".to_string()),
            api_base_url: None,
            poll_interval_ms: None,
            poll_timeout_ms: None,
            http_client_config: None,
        }
    }

    /// Build a `FordefiSigner` rewired to talk to `mock_server` over
    /// plain HTTP (wiremock does not serve TLS), matching the
    /// client-swap pattern used by the other remote signer tests.
    fn signer_for(mock_server: &MockServer) -> FordefiSigner {
        let mut signer = FordefiSigner::new(minimal_config()).unwrap();
        signer.client = reqwest::Client::new();
        signer.api_base_url = mock_server.uri();
        signer
    }

    #[test]
    fn test_new_with_pkcs8_pem_succeeds() {
        assert!(FordefiSigner::new(minimal_config()).is_ok());
    }

    #[test]
    fn test_new_with_sec1_pem_succeeds() {
        let config = FordefiSignerConfig {
            private_key_pem: Zeroizing::new(TEST_P256_SEC1_PEM.to_string()),
            ..minimal_config()
        };
        assert!(FordefiSigner::new(config).is_ok());
    }

    #[test]
    fn test_new_with_invalid_pem_fails() {
        let config = FordefiSignerConfig {
            private_key_pem: Zeroizing::new("not-a-pem-key".to_string()),
            ..minimal_config()
        };
        match FordefiSigner::new(config) {
            Err(SignerError::ConfigError(_)) => {}
            other => panic!("expected ConfigError, got {other:?}"),
        }
    }

    #[test]
    fn test_new_with_unsupported_chain_fails() {
        let config = FordefiSignerConfig {
            chain: Some("solana_testnet".to_string()),
            ..minimal_config()
        };
        match FordefiSigner::new(config) {
            Err(SignerError::ConfigError(_)) => {}
            other => panic!("expected ConfigError for unsupported chain, got {other:?}"),
        }
    }

    #[test]
    fn test_new_applies_defaults_when_unset() {
        let config = FordefiSignerConfig {
            chain: None,
            api_base_url: None,
            poll_interval_ms: None,
            poll_timeout_ms: None,
            http_client_config: None,
            ..minimal_config()
        };
        let signer = FordefiSigner::new(config).unwrap();
        assert_eq!(signer.chain, DEFAULT_CHAIN);
        assert_eq!(signer.api_base_url, DEFAULT_API_BASE_URL);
        assert_eq!(signer.poll_interval_ms, DEFAULT_POLL_INTERVAL_MS);
        assert_eq!(signer.poll_timeout_ms, DEFAULT_POLL_TIMEOUT_MS);
        assert!(signer.public_key.is_none(), "init() hasn't run yet");
    }

    #[test]
    fn test_new_respects_explicit_overrides() {
        let config = FordefiSignerConfig {
            chain: Some("solana_mainnet".to_string()),
            api_base_url: Some("https://fordefi.example.com".to_string()),
            poll_interval_ms: Some(500),
            poll_timeout_ms: Some(60_000),
            ..minimal_config()
        };
        let signer = FordefiSigner::new(config).unwrap();
        assert_eq!(signer.chain, "solana_mainnet");
        assert_eq!(signer.api_base_url, "https://fordefi.example.com");
        assert_eq!(signer.poll_interval_ms, 500);
        assert_eq!(signer.poll_timeout_ms, 60_000);
    }

    #[test]
    fn test_debug_redacts_secrets() {
        let signer = FordefiSigner::new(minimal_config()).unwrap();
        let dbg = format!("{signer:?}");
        assert!(!dbg.contains("test-token"), "access_token leaked: {dbg}");
        assert!(!dbg.contains("PRIVATE KEY"), "PEM leaked: {dbg}");
        assert!(dbg.contains("test-vault"), "vault_id should be visible");
    }

    #[tokio::test]
    async fn test_signed_post_json_sends_valid_auth_headers() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(mock_path("/api/v1/hello"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&mock_server)
            .await;

        let signer = signer_for(&mock_server);
        let body = r#"{"ping":true}"#;
        let response = signer
            .signed_post_json("/api/v1/hello", body, None)
            .await
            .expect("signed_post_json should succeed");
        assert_eq!(response.status(), 200);

        let requests = mock_server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];

        // Bearer auth uses the configured access token.
        let auth_header = req.headers.get("authorization").unwrap().to_str().unwrap();
        assert_eq!(auth_header, "Bearer test-token");

        // Timestamp is ms since epoch.
        let ts_header = req
            .headers
            .get("x-timestamp")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let ts: u128 = ts_header
            .parse()
            .expect("X-Timestamp must be decimal milliseconds");
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert!(
            ts + 60_000 >= now_ms && ts <= now_ms,
            "X-Timestamp {ts} must be close to wall clock {now_ms}"
        );

        // X-Signature verifies against the expected payload with the public key
        // derived from the configured PEM.
        let sig_header = req.headers.get("x-signature").unwrap().to_str().unwrap();
        let sig_der = STANDARD
            .decode(sig_header)
            .expect("X-Signature must be standard base64");
        let signature = p256::ecdsa::Signature::from_der(&sig_der).expect("DER signature");

        let signing_key = auth::parse_signing_key(TEST_P256_PKCS8_PEM).unwrap();
        let verifying_key = p256::ecdsa::VerifyingKey::from(&signing_key);
        let payload = format!("/api/v1/hello|{ts_header}|{body}");
        verifying_key
            .verify(payload.as_bytes(), &signature)
            .expect("X-Signature must verify against reconstructed payload");

        // Idempotence header absent when not requested.
        assert!(req.headers.get("x-idempotence-id").is_none());

        // Request body is byte-equal to the signed body.
        assert_eq!(req.body.as_slice(), body.as_bytes());
    }

    #[tokio::test]
    async fn test_signed_post_json_includes_idempotence_id_when_provided() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(mock_path("/api/v1/foo"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&mock_server)
            .await;

        let signer = signer_for(&mock_server);
        signer
            .signed_post_json("/api/v1/foo", "{}", Some("id-1234"))
            .await
            .unwrap();

        let requests = mock_server.received_requests().await.unwrap();
        let id_header = requests[0]
            .headers
            .get("x-idempotence-id")
            .expect("X-Idempotence-Id must be set when provided")
            .to_str()
            .unwrap();
        assert_eq!(id_header, "id-1234");
    }
}
