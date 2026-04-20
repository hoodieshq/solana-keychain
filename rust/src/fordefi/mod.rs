//! Fordefi API signer integration.
//!
//! Scaffold only — concrete implementation of authentication, the HTTP
//! client, `init`, `sign_transaction`, `sign_message`, and `is_available`
//! lands in subsequent commits. `FordefiSigner::new` currently returns an
//! error, so no instance can be constructed yet.

use crate::error::SignerError;
use crate::http_client_config::HttpClientConfig;
use crate::sdk_adapter::{Pubkey, Signature, Transaction};
use crate::traits::{SignTransactionResult, SolanaSigner};

/// Configuration for creating a [`FordefiSigner`].
#[derive(Clone)]
pub struct FordefiSignerConfig {
    /// Fordefi API User access token (Bearer credential).
    pub access_token: String,
    /// API Signer private key in PEM form (PKCS#8 or SEC1).
    pub private_key_pem: String,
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
///
/// Scaffold only — fields and real behaviour land in subsequent commits.
pub struct FordefiSigner;

impl std::fmt::Debug for FordefiSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FordefiSigner").finish_non_exhaustive()
    }
}

impl FordefiSigner {
    /// Construct a new [`FordefiSigner`] from a configuration.
    ///
    /// Scaffold stub — always returns an error. PEM parsing, chain
    /// validation, and HTTP client construction land in the next commit.
    pub fn new(_config: FordefiSignerConfig) -> Result<Self, SignerError> {
        Err(SignerError::Other(
            "FordefiSigner is not yet implemented".to_string(),
        ))
    }

    /// Initialize the signer by fetching the vault's Solana public key
    /// from Fordefi.
    ///
    /// Scaffold stub — always returns an error.
    pub async fn init(&mut self) -> Result<(), SignerError> {
        Err(SignerError::Other(
            "FordefiSigner is not yet implemented".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl SolanaSigner for FordefiSigner {
    fn pubkey(&self) -> Pubkey {
        // Unreachable in practice: `new()` currently always returns `Err`,
        // so no `FordefiSigner` can be constructed outside this module.
        Pubkey::default()
    }

    async fn sign_transaction(
        &self,
        _tx: &mut Transaction,
    ) -> Result<SignTransactionResult, SignerError> {
        Err(SignerError::Other(
            "FordefiSigner is not yet implemented".to_string(),
        ))
    }

    async fn sign_message(&self, _message: &[u8]) -> Result<Signature, SignerError> {
        Err(SignerError::Other(
            "FordefiSigner is not yet implemented".to_string(),
        ))
    }

    async fn is_available(&self) -> bool {
        false
    }
}
