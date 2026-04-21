//! Fordefi API signer integration.

mod auth;
mod types;

use crate::error::SignerError;
use crate::http_client_config::HttpClientConfig;
use crate::sdk_adapter::{
    compute_budget, Message, Pubkey, Signature, Transaction, VersionedMessage, VersionedTransaction,
};
use crate::traits::{SignTransactionResult, SolanaSigner};
use crate::transaction_util::TransactionUtil;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use types::{
    CreateMessageRequest, CreateTransactionRequest, CreateTransactionResponse, MessageResponse,
    MessageState, SolanaMessageDetails, SolanaTransactionDetails, TransactionResponse,
    TransactionState, VaultResponse,
};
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

/// `SetComputeUnitPrice` prepend (micro-lamports per CU).
/// Signature verification alone cannot catch
/// a compromised-remote injecting `SetComputeUnitPrice(u64::MAX)` —
/// Fordefi signs whatever bytes it returns. At Solana's 1.4M CU cap,
/// this bounds per-tx priority fees at ~0.014 SOL, orders of magnitude
/// above typical mainnet priority fees.
const MAX_FORDEFI_CU_PRICE_MICRO_LAMPORTS: u64 = 10_000_000;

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
    chain: &'static str,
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

        let chain: &'static str = match config.chain.as_deref().unwrap_or(DEFAULT_CHAIN) {
            "solana_mainnet" => "solana_mainnet",
            "solana_devnet" => "solana_devnet",
            other => {
                return Err(SignerError::ConfigError(format!(
                    "Unsupported Fordefi chain: {other}. Use solana_mainnet or solana_devnet."
                )));
            }
        };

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
    /// `GET /api/v1/vaults/{vault_id}` with Bearer auth. Validates that the
    /// vault's `type` is `"solana"` and decodes the base58 `address` field
    /// into a [`Pubkey`] stored on `self`. Must be called before
    /// [`SolanaSigner::pubkey`], [`SolanaSigner::sign_transaction`], or
    /// [`SolanaSigner::sign_message`]. [`SolanaSigner::pubkey`] panics if
    /// called first; the signing methods return [`SignerError::ConfigError`]
    /// in that situation instead.
    pub async fn init(&mut self) -> Result<(), SignerError> {
        let path = format!("/api/v1/vaults/{}", self.vault_id);
        let response: VaultResponse = self.get_json(&path).await?;

        if response.type_ != "solana" {
            return Err(SignerError::ConfigError(format!(
                "Fordefi vault {} has type {:?}; expected \"solana\"",
                self.vault_id, response.type_
            )));
        }

        let address = response.address.ok_or_else(|| {
            SignerError::InvalidPublicKey(format!(
                "Fordefi vault {} returned no address field",
                self.vault_id
            ))
        })?;
        let pubkey = Pubkey::from_str(&address).map_err(|_| {
            SignerError::InvalidPublicKey(format!(
                "Fordefi vault {} returned an address that is not valid base58 \
                 or not 32 bytes",
                self.vault_id
            ))
        })?;

        self.public_key = Some(pubkey);
        Ok(())
    }

    /// Return the vault's Solana public key, or a descriptive error if
    /// [`FordefiSigner::init`] has not been called.
    fn require_public_key(&self) -> Result<Pubkey, SignerError> {
        self.public_key.ok_or_else(|| {
            SignerError::ConfigError(
                "FordefiSigner not initialized — call init() to fetch the vault public key"
                    .to_string(),
            )
        })
    }

    /// Issue a signed `POST /api/v1/transactions` with `body_json` and
    /// return the Fordefi transaction id.
    async fn post_transaction(
        &self,
        body_json: &str,
        idempotence_id: &str,
    ) -> Result<String, SignerError> {
        let response = self
            .signed_post_json("/api/v1/transactions", body_json, Some(idempotence_id))
            .await?;
        if !response.status().is_success() {
            return Err(
                remote_error_from_response(response, "Fordefi POST /api/v1/transactions").await,
            );
        }
        let parsed: CreateTransactionResponse = response.json().await.map_err(|e| {
            SignerError::SerializationError(format!(
                "Failed to parse Fordefi create-transaction response: {e}"
            ))
        })?;
        Ok(parsed.id)
    }

    /// GET a JSON resource with Bearer-only auth (no request signing —
    /// Fordefi only requires signatures on mutating verbs).
    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, SignerError> {
        let url = format!("{}{}", self.api_base_url, path);
        let response = self
            .client
            .get(&url)
            .header("Authorization", format!("Bearer {}", self.access_token))
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(remote_error_from_response(response, &format!("Fordefi GET {path}")).await);
        }
        response.json::<T>().await.map_err(|e| {
            SignerError::SerializationError(format!("Failed to parse Fordefi JSON for {path}: {e}"))
        })
    }

    /// Poll `GET /api/v1/transactions/{tx_id}` until the transaction
    /// reaches a terminal state or the deadline expires.
    ///
    /// State machine: pushable transactions use `push_mode: "manual"`, so
    /// the terminal success state is `"signed"`. `"completed"` is treated
    /// as also-success defensively — only auto-push flows reach it but
    /// surfacing it as failure would be wrong if a vault's default push
    /// mode ever changes. [`TransactionState::Unknown`] fails fast with
    /// the observed wire value so a Fordefi schema drift surfaces as an
    /// actionable error rather than a silent 5-minute timeout.
    async fn poll_transaction(&self, tx_id: &str) -> Result<TransactionResponse, SignerError> {
        let deadline = Instant::now() + Duration::from_millis(self.poll_timeout_ms);
        let path = format!("/api/v1/transactions/{tx_id}");
        loop {
            let response: TransactionResponse = self.get_json(&path).await?;
            match &response.state {
                TransactionState::Signed | TransactionState::Completed => return Ok(response),
                state @ (TransactionState::Aborted
                | TransactionState::ErrorSigning
                | TransactionState::Dropped
                | TransactionState::ErrorPushingToBlockchain
                | TransactionState::ErrorSubmittingToProvider
                | TransactionState::Cancelled
                | TransactionState::Accelerated
                | TransactionState::InsufficientFunds
                | TransactionState::MinedReverted
                | TransactionState::CompletedReverted) => {
                    return Err(SignerError::SigningFailed(format!(
                        "Fordefi transaction {tx_id} ended in terminal failure state {state:?} \
                         (see Fordefi dashboard for details)"
                    )));
                }
                TransactionState::WaitingForApproval
                | TransactionState::WaitingForSigningTrigger
                | TransactionState::Approved
                | TransactionState::FinalizedForSigning
                | TransactionState::Queued
                | TransactionState::Accelerating
                | TransactionState::Canceling
                | TransactionState::Aborting
                | TransactionState::Stuck => {
                    if Instant::now() >= deadline {
                        return Err(SignerError::RemoteApiError(format!(
                            "Fordefi polling timeout after {}ms for transaction {tx_id} — \
                             signing request may still complete server-side; \
                             check the Fordefi dashboard or re-poll the transaction id.",
                            self.poll_timeout_ms
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(self.poll_interval_ms)).await;
                }
                TransactionState::Unknown(state) => {
                    return Err(SignerError::SigningFailed(format!(
                        "Fordefi returned unknown transaction state {state:?} for {tx_id} — \
                         this indicates a Fordefi API schema drift; the adapter needs an update"
                    )));
                }
            }
        }
    }

    /// Poll `GET /api/v1/transactions/{tx_id}` until a Fordefi message-signing
    /// request yields a signature or hits a terminal failure.
    ///
    /// Uses the `NonPushableTransactionState` machine (distinct terminal
    /// set from the pushable transaction flow). Exits on `Signed` as soon as
    /// the `signatures` array is populated — per spec `Signed` is
    /// non-terminal here, but the signature is already available, so waiting
    /// for `Completed` would be extra latency for no benefit.
    async fn poll_message(&self, tx_id: &str) -> Result<MessageResponse, SignerError> {
        let deadline = Instant::now() + Duration::from_millis(self.poll_timeout_ms);
        let path = format!("/api/v1/transactions/{tx_id}");
        loop {
            let response: MessageResponse = self.get_json(&path).await?;
            match &response.state {
                MessageState::Signed | MessageState::Completed => return Ok(response),
                state @ (MessageState::Aborted
                | MessageState::ErrorSigning
                | MessageState::Dropped
                | MessageState::ErrorSubmittingToProvider) => {
                    return Err(SignerError::SigningFailed(format!(
                        "Fordefi message {tx_id} ended in terminal failure state {state:?} \
                         (see Fordefi dashboard for details)"
                    )));
                }
                MessageState::WaitingForApproval
                | MessageState::WaitingForSigningTrigger
                | MessageState::Approved
                | MessageState::FinalizedForSigning
                | MessageState::SentToProvider => {
                    if Instant::now() >= deadline {
                        return Err(SignerError::RemoteApiError(format!(
                            "Fordefi polling timeout after {}ms for message {tx_id} — \
                             signing request may still complete server-side; \
                             check the Fordefi dashboard or re-poll the transaction id.",
                            self.poll_timeout_ms
                        )));
                    }
                    tokio::time::sleep(Duration::from_millis(self.poll_interval_ms)).await;
                }
                MessageState::Unknown(state) => {
                    return Err(SignerError::SigningFailed(format!(
                        "Fordefi returned unknown message state {state:?} for {tx_id} — \
                         this indicates a Fordefi API schema drift; the adapter needs an update"
                    )));
                }
            }
        }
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
        Ok(request.body(body.to_string()).send().await?)
    }
}

#[async_trait::async_trait]
impl SolanaSigner for FordefiSigner {
    /// # Panics
    ///
    /// Panics if [`FordefiSigner::init`] has not been called successfully.
    /// The signing methods return [`SignerError::ConfigError`] in that
    /// situation instead.
    fn pubkey(&self) -> Pubkey {
        self.public_key.expect("FordefiSigner not initialized")
    }

    async fn sign_transaction(
        &self,
        tx: &mut Transaction,
    ) -> Result<SignTransactionResult, SignerError> {
        let public_key = self.require_public_key()?;

        // Our request doesn't pass `details.signatures`, so Fordefi will
        // refresh `recent_blockhash` before signing — any pre-attached
        // caller signature would be over the stale blockhash and rejected
        // on-chain. Multi-signer support (via the `details.signatures`
        // field, which makes Fordefi preserve blockhash) is out of scope
        // for now — fail early so callers learn to sign with Fordefi first.
        if tx.signatures.iter().any(|s| *s != Signature::default()) {
            return Err(SignerError::SigningFailed(
                "Fordefi refreshes recent_blockhash when `details.signatures` is not provided; \
                 pre-attached caller signatures would be invalidated. Sign with Fordefi first, \
                 then add other signers."
                    .to_string(),
            ));
        }

        // Snapshot the local message so the integrity check can compare
        // Fordefi's returned shape against the one we actually submitted.
        let local_message = tx.message.clone();
        let local_message_bytes = tx.message.serialize();

        let body = CreateTransactionRequest {
            vault_id: self.vault_id.clone(),
            signer_type: "api_signer",
            type_: "solana_transaction",
            details: SolanaTransactionDetails {
                type_: "solana_serialized_transaction_message",
                chain: self.chain,
                data: STANDARD.encode(&local_message_bytes),
                push_mode: "manual",
            },
        };
        let body_json = serde_json::to_string(&body)?;
        // Fordefi requires a unique X-Idempotence-Id on every POST. Our
        // trait has no caller-provided retry key, so each call generates
        // a fresh id and creates a new Fordefi transaction — caller-side
        // retries are NOT deduplicated server-side by this adapter.
        let idempotence_id = uuid::Uuid::new_v4().to_string();

        let tx_id = self.post_transaction(&body_json, &idempotence_id).await?;
        let response = self.poll_transaction(&tx_id).await?;

        let raw_tx_base64 = response.raw_transaction.ok_or_else(|| {
            SignerError::SigningFailed(
                "Fordefi response missing raw_transaction in terminal state".to_string(),
            )
        })?;
        let bytes = STANDARD.decode(&raw_tx_base64).map_err(|e| {
            SignerError::SerializationError(format!(
                "Fordefi raw_transaction not valid base64 for {tx_id}: {e}"
            ))
        })?;
        // Decode via VersionedTransaction so legacy *and* v0 payloads
        // round-trip through bincode. The adapter only supports legacy
        // (the trait signature takes legacy `Transaction`); v0 is
        // rejected explicitly right below.
        let remote: VersionedTransaction = bincode::deserialize(&bytes).map_err(|e| {
            SignerError::SerializationError(format!(
                "Fordefi raw_transaction not valid bincode for {tx_id}: {e}"
            ))
        })?;
        let remote_legacy = match &remote.message {
            VersionedMessage::Legacy(m) => m,
            VersionedMessage::V0(_) => {
                return Err(SignerError::SigningFailed(
                    "Fordefi returned a v0 transaction; this adapter supports only \
                     legacy transactions"
                        .to_string(),
                ));
            }
        };

        assert_only_documented_mutations(&local_message, remote_legacy)?;

        let signature = extract_signature_for_pubkey(&remote, &public_key)?;

        // Verify against the bytes Fordefi actually signed, BEFORE any
        // mutation of `tx`. A verification failure leaves the caller's
        // input unchanged.
        let remote_message_bytes = remote_legacy.serialize();
        if !signature.verify(&public_key.to_bytes(), &remote_message_bytes) {
            return Err(SignerError::SigningFailed(
                "Fordefi returned an invalid signature for the signed message".to_string(),
            ));
        }

        // Verification passed — safe to mutate. Blockhash is always
        // refreshed. When Fordefi prepended CU ixs, the header,
        // account_keys, and instructions are copied wholesale; the
        // integrity check already bounded the delta (single appended
        // ComputeBudget key, +0 or +1 on num_readonly_unsigned_accounts,
        // tail matches local).
        tx.message.recent_blockhash = remote_legacy.recent_blockhash;
        tx.message.header = remote_legacy.header;
        tx.message.account_keys = remote_legacy.account_keys.clone();
        tx.message.instructions = remote_legacy.instructions.clone();

        TransactionUtil::add_signature_to_transaction(tx, &public_key, signature)?;
        let serialized = TransactionUtil::serialize_transaction(tx)?;
        Ok(TransactionUtil::classify_signed_transaction(
            tx,
            (serialized, signature),
        ))
    }

    async fn sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        let public_key = self.require_public_key()?;

        let body = CreateMessageRequest {
            vault_id: self.vault_id.clone(),
            signer_type: "api_signer",
            type_: "solana_message",
            sign_mode: "auto",
            details: SolanaMessageDetails {
                type_: "personal_message_type",
                chain: self.chain,
                raw_data: STANDARD.encode(message),
            },
        };
        let body_json = serde_json::to_string(&body)?;
        let idempotence_id = uuid::Uuid::new_v4().to_string();

        let tx_id = self.post_transaction(&body_json, &idempotence_id).await?;
        let response = self.poll_message(&tx_id).await?;

        let sig_data = response
            .signatures
            .as_deref()
            .and_then(|s| s.first())
            .ok_or_else(|| {
                SignerError::SigningFailed(format!(
                    "Fordefi message {tx_id} reached terminal state without signatures"
                ))
            })?;
        let decoded = STANDARD.decode(&sig_data.data).map_err(|e| {
            SignerError::SerializationError(format!(
                "Fordefi signature not valid base64 for {tx_id}: {e}"
            ))
        })?;
        let sig_bytes: [u8; 64] = decoded.try_into().map_err(|v: Vec<u8>| {
            SignerError::SigningFailed(format!(
                "Fordefi returned a {}-byte signature for {tx_id}; expected 64",
                v.len()
            ))
        })?;
        let signature = Signature::from(sig_bytes);

        // Verify against the original caller-provided bytes. Fordefi does
        // not mutate message payloads (no blockhash to refresh), so a
        // failing verification means Fordefi returned an invalid signature
        // — reject without surfacing it to the caller.
        if !signature.verify(&public_key.to_bytes(), message) {
            return Err(SignerError::SigningFailed(
                "Fordefi returned an invalid signature for the message".to_string(),
            ));
        }
        Ok(signature)
    }

    async fn is_available(&self) -> bool {
        // Uninitialized signers cannot produce a valid `pubkey()` response;
        // treat that as "not ready" rather than round-tripping to Fordefi.
        if self.public_key.is_none() {
            return false;
        }
        let path = format!("/api/v1/vaults/{}", self.vault_id);
        match self.get_json::<VaultResponse>(&path).await {
            Ok(vault) => vault.type_ == "solana",
            Err(e) => {
                log::error!("Fordefi is_available vault probe failed: {e}");
                false
            }
        }
    }
}

/// Scoped integrity check — accepts exactly the mutations Fordefi is
/// documented to apply and rejects everything else.
///
/// Accepted:
/// - `recent_blockhash` may differ (Fordefi refreshes it to prevent tx
///   expiry).
/// - Zero or more `ComputeBudget` instructions prepended to the head
///   (auto-injection when the caller's tx has no priority fees).
/// - A single `ComputeBudget` program ID appended to `account_keys`,
///   with `num_readonly_unsigned_accounts` incremented by exactly 1 —
///   Solana's message format requires every instruction's program id
///   index to resolve within `account_keys`, so auto-injection must
///   extend the table when the caller's tx had no ComputeBudget key.
///
/// Rejected:
/// - Any change to the signer partition
///   (`num_required_signatures` / `num_readonly_signed_accounts`).
/// - `account_keys` reordering, replacement, or any prefix divergence.
/// - Any appended key other than ComputeBudget.
/// - `num_readonly_unsigned_accounts` deltas outside `{0, +1}`.
/// - Any change to the caller's instruction tail.
/// - Any prepended instruction targeting a program other than
///   ComputeBudget.
fn assert_only_documented_mutations(local: &Message, remote: &Message) -> Result<(), SignerError> {
    let compute_budget_id = compute_budget::id();

    if local.header.num_required_signatures != remote.header.num_required_signatures
        || local.header.num_readonly_signed_accounts != remote.header.num_readonly_signed_accounts
    {
        return Err(SignerError::SigningFailed(
            "Fordefi response changed the signer partition (num_required_signatures or \
             num_readonly_signed_accounts) — refusing. This may indicate a sponsored-fee \
             vault policy or altered signer set; not supported by this adapter."
                .to_string(),
        ));
    }

    let ro_unsigned_delta = i16::from(remote.header.num_readonly_unsigned_accounts)
        - i16::from(local.header.num_readonly_unsigned_accounts);
    if !(0..=1).contains(&ro_unsigned_delta) {
        return Err(SignerError::SigningFailed(format!(
            "Fordefi response changed num_readonly_unsigned_accounts by {ro_unsigned_delta} \
             (expected 0 or +1) — refusing."
        )));
    }
    let appended_keys = ro_unsigned_delta as usize;

    if remote.account_keys.len() != local.account_keys.len() + appended_keys {
        return Err(SignerError::SigningFailed(format!(
            "Fordefi response changed account_keys length unexpectedly \
             (local={}, remote={}) — refusing.",
            local.account_keys.len(),
            remote.account_keys.len()
        )));
    }
    if remote.account_keys[..local.account_keys.len()] != local.account_keys[..] {
        return Err(SignerError::SigningFailed(
            "Fordefi response reordered or replaced account_keys (not a pure append) — \
             refusing. This may indicate sponsored-fee policy or account injection."
                .to_string(),
        ));
    }
    if appended_keys == 1 {
        let appended = &remote.account_keys[local.account_keys.len()];
        if *appended != compute_budget_id {
            return Err(SignerError::SigningFailed(format!(
                "Fordefi response appended account_keys[{}] = {appended} — refusing. \
                 Only the ComputeBudget program ID may be appended by Fordefi's \
                 auto-priority-fee behavior.",
                local.account_keys.len()
            )));
        }
    }

    let remote_len = remote.instructions.len();
    let local_len = local.instructions.len();
    if remote_len < local_len {
        return Err(SignerError::SigningFailed(
            "Fordefi response removed instructions — refusing.".to_string(),
        ));
    }
    let prefix_len = remote_len - local_len;
    for (i, prepended) in remote.instructions.iter().take(prefix_len).enumerate() {
        let program_id_index = prepended.program_id_index as usize;
        let program_id = remote.account_keys.get(program_id_index).ok_or_else(|| {
            SignerError::SigningFailed(format!(
                "Fordefi prepended instruction {i} has invalid program_id_index \
                 {program_id_index} — refusing."
            ))
        })?;
        if *program_id != compute_budget_id {
            return Err(SignerError::SigningFailed(format!(
                "Fordefi prepended instruction {i} targets program {program_id} — refusing. \
                 Only ComputeBudget instructions may be prepended by Fordefi."
            )));
        }
        // SetComputeUnitPrice is the only ComputeBudget
        // opcode that directly affects fees. Cap it so a compromised
        // Fordefi tenant cannot drain the fee payer via priority fees.
        if let Some((&0x03, rest)) = prepended.data.split_first() {
            let bytes: [u8; 8] = rest.try_into().map_err(|_| {
                SignerError::SigningFailed(format!(
                    "Fordefi prepended SetComputeUnitPrice with {}-byte payload \
                     (expected 8) — refusing.",
                    rest.len()
                ))
            })?;
            let price = u64::from_le_bytes(bytes);
            if price > MAX_FORDEFI_CU_PRICE_MICRO_LAMPORTS {
                return Err(SignerError::SigningFailed(format!(
                    "Fordefi prepended SetComputeUnitPrice({price} micro-lamports/CU) \
                     above cap of {MAX_FORDEFI_CU_PRICE_MICRO_LAMPORTS} — refusing."
                )));
            }
        }
    }
    if remote.instructions[prefix_len..] != local.instructions[..] {
        return Err(SignerError::SigningFailed(
            "Fordefi response modified the caller's instruction tail — refusing.".to_string(),
        ));
    }

    Ok(())
}

/// Consume `response` (known to carry a non-2xx status), read its body,
/// and return a [`SignerError::RemoteApiError`] whose message includes
/// the HTTP status and the raw body. `SignerError`'s `Debug` / `Display`
/// impls redact the inner string, so the body is never written to logs
/// by accident.
async fn remote_error_from_response(response: reqwest::Response, ctx: &str) -> SignerError {
    let status = response.status().as_u16();
    let body = response.text().await.unwrap_or_default();
    #[cfg(feature = "unsafe-debug")]
    log::error!("Fordefi {ctx} error - status: {status}, response: {body}");
    #[cfg(not(feature = "unsafe-debug"))]
    log::error!("Fordefi {ctx} error - status: {status}");
    SignerError::RemoteApiError(format!("{ctx} returned HTTP {status}: {body}"))
}

/// Find the signature at our signer's position in Fordefi's returned
/// transaction.
///
/// Operates on `VersionedTransaction` so the same helper can be shared
/// if the trait is later modernized to accept versioned transactions.
fn extract_signature_for_pubkey(
    remote: &VersionedTransaction,
    pubkey: &Pubkey,
) -> Result<Signature, SignerError> {
    let required_signers = usize::from(remote.message.header().num_required_signatures);
    let signer_keys = remote.message.static_account_keys();
    if signer_keys.len() < required_signers {
        return Err(SignerError::SigningFailed(
            "Fordefi transaction: not enough account keys for required signers".to_string(),
        ));
    }
    let position = signer_keys
        .iter()
        .take(required_signers)
        .position(|key| key == pubkey)
        .ok_or_else(|| {
            SignerError::SigningFailed(format!(
                "Fordefi transaction: signer pubkey {pubkey} not found in required-signer set"
            ))
        })?;
    remote
        .signatures
        .get(position)
        .copied()
        .filter(|sig| *sig != Signature::default())
        .ok_or_else(|| {
            SignerError::SigningFailed(
                "Fordefi transaction: no signature present at signer's position".to_string(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::auth::tests::{TEST_P256_PKCS8_PEM, TEST_P256_SEC1_PEM};
    use super::*;
    use base64::engine::general_purpose::STANDARD;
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

    // ---- sign_transaction tests ---------------------------------

    mod sign_transaction_tests {
        use super::super::{
            assert_only_documented_mutations, extract_signature_for_pubkey, FordefiSigner,
        };
        use super::signer_for;
        use crate::error::SignerError;
        use crate::sdk_adapter::{
            compute_budget, keypair_from_seed, keypair_pubkey, keypair_sign_message, AccountMeta,
            CompiledInstruction, Hash, Instruction, Keypair, Message, Pubkey, Signature,
            Transaction, V0Message, VersionedMessage, VersionedTransaction,
        };
        use crate::traits::{SignTransactionResult, SolanaSigner};
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use serde_json::json;
        use std::str::FromStr;
        use wiremock::{
            matchers::{method, path as mock_path, path_regex},
            Mock, MockServer, ResponseTemplate,
        };

        const FORDEFI_TX_ID: &str = "tx-1234";
        const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";

        fn test_vault_keypair() -> Keypair {
            keypair_from_seed(&[42u8; 32]).expect("test keypair")
        }

        /// Build a FordefiSigner wired to `mock_server` with its public
        /// key pre-populated (simulating a completed `init()` call).
        /// Tight polling defaults so tests are fast.
        fn initialized_signer_for(mock_server: &MockServer, pubkey: Pubkey) -> FordefiSigner {
            let mut signer = signer_for(mock_server);
            signer.public_key = Some(pubkey);
            signer.poll_interval_ms = 1;
            signer.poll_timeout_ms = 2_000;
            signer
        }

        /// A single system-program transfer from `fee_payer` to a fresh
        /// recipient. Represents a caller's "plain transfer with no
        /// priority fees" — the case Fordefi auto-injects CU ixs on.
        fn plain_transfer_message(fee_payer: &Pubkey) -> Message {
            let to = Pubkey::new_unique();
            let ix = Instruction {
                program_id: Pubkey::from_str(SYSTEM_PROGRAM_ID).unwrap(),
                accounts: vec![
                    AccountMeta::new(*fee_payer, true),
                    AccountMeta::new(to, false),
                ],
                data: {
                    let mut v = vec![2, 0, 0, 0];
                    v.extend_from_slice(&1_000_000u64.to_le_bytes());
                    v
                },
            };
            let mut msg = Message::new(&[ix], Some(fee_payer));
            msg.recent_blockhash = Hash::default();
            msg
        }

        /// Transfer-with-priority-fees: the caller already attached a
        /// ComputeBudget instruction, so `compute_budget::id()` is in
        /// `account_keys` and no header/account_keys delta is expected
        /// from Fordefi's auto-injection.
        fn transfer_with_cu_limit_message(fee_payer: &Pubkey) -> Message {
            let to = Pubkey::new_unique();
            let cu_ix = Instruction {
                program_id: compute_budget::id(),
                accounts: vec![],
                // SetComputeUnitLimit discriminator (0x02) + u32 limit.
                data: vec![0x02, 0x40, 0x42, 0x0F, 0x00],
            };
            let transfer_ix = Instruction {
                program_id: Pubkey::from_str(SYSTEM_PROGRAM_ID).unwrap(),
                accounts: vec![
                    AccountMeta::new(*fee_payer, true),
                    AccountMeta::new(to, false),
                ],
                data: {
                    let mut v = vec![2, 0, 0, 0];
                    v.extend_from_slice(&1_000_000u64.to_le_bytes());
                    v
                },
            };
            let mut msg = Message::new(&[cu_ix, transfer_ix], Some(fee_payer));
            msg.recent_blockhash = Hash::default();
            msg
        }

        /// Simulate Fordefi applying only a blockhash rewrite. The
        /// signature field is populated by signing `message.serialize()`
        /// with `signer_keypair`.
        fn remote_with_refreshed_blockhash(
            mut message: Message,
            signer_keypair: &Keypair,
        ) -> VersionedTransaction {
            message.recent_blockhash = Hash::new_from_array([7u8; 32]);
            sign_as_remote(message, signer_keypair)
        }

        fn sign_as_remote(message: Message, signer_keypair: &Keypair) -> VersionedTransaction {
            let bytes = message.serialize();
            let sig = keypair_sign_message(signer_keypair, &bytes);
            VersionedTransaction {
                signatures: vec![sig],
                message: VersionedMessage::Legacy(message),
            }
        }

        fn encode_versioned(tx: &VersionedTransaction) -> String {
            STANDARD.encode(bincode::serialize(tx).unwrap())
        }

        /// Wire up the standard POST create-tx → GET poll-tx flow.
        /// `states` drives the state sequence returned by the GET mock;
        /// the final element must be a terminal state. `raw_transaction`
        /// is attached to every response (Fordefi populates it lazily in
        /// practice, but returning it consistently keeps the mock
        /// simpler — the client only decodes it once `state == "signed"`).
        async fn mount_happy_path(
            mock_server: &MockServer,
            remote_tx: &VersionedTransaction,
            states: &[&str],
        ) {
            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(mock_server)
                .await;

            let encoded = encode_versioned(remote_tx);
            for state in states {
                let body = json!({
                    "id": FORDEFI_TX_ID,
                    "state": *state,
                    "raw_transaction": encoded.clone(),
                });
                Mock::given(method("GET"))
                    .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .up_to_n_times(1)
                    .expect(1)
                    .mount(mock_server)
                    .await;
            }
        }

        fn to_legacy_transaction(tx: &VersionedTransaction) -> Transaction {
            match &tx.message {
                VersionedMessage::Legacy(m) => Transaction {
                    signatures: tx.signatures.clone(),
                    message: m.clone(),
                },
                VersionedMessage::V0(_) => unreachable!("test uses legacy only"),
            }
        }

        // ------- Pure-helper tests (no HTTP) --------------------------------

        #[test]
        fn test_integrity_accepts_blockhash_only_change() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            remote.recent_blockhash = Hash::new_from_array([9u8; 32]);

            assert!(assert_only_documented_mutations(&local, &remote).is_ok());
        }

        #[test]
        fn test_integrity_accepts_cu_prepend_with_appended_key() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);

            // Remote: append ComputeBudget key to account_keys, bump
            // num_readonly_unsigned_accounts by 1, prepend a CU ix.
            let mut remote = local.clone();
            remote.recent_blockhash = Hash::new_from_array([5u8; 32]);
            remote.account_keys.push(compute_budget::id());
            remote.header.num_readonly_unsigned_accounts += 1;
            let cb_ix_index = (remote.account_keys.len() - 1) as u8;
            let cu_ix = CompiledInstruction {
                program_id_index: cb_ix_index,
                accounts: vec![],
                data: vec![0x02, 0xE8, 0x03, 0x00, 0x00],
            };
            remote.instructions.insert(0, cu_ix);

            assert!(assert_only_documented_mutations(&local, &remote).is_ok());
        }

        #[test]
        fn test_integrity_accepts_cu_prepend_when_key_already_present() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = transfer_with_cu_limit_message(&fee_payer);

            // Local already has the CB key. Remote prepends another CU
            // ix using the existing key — no header / account_keys delta.
            let cb_index = local
                .account_keys
                .iter()
                .position(|k| *k == compute_budget::id())
                .unwrap() as u8;
            let mut remote = local.clone();
            remote.instructions.insert(
                0,
                CompiledInstruction {
                    program_id_index: cb_index,
                    accounts: vec![],
                    data: vec![0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                },
            );

            assert!(assert_only_documented_mutations(&local, &remote).is_ok());
        }

        #[test]
        fn test_integrity_rejects_signer_partition_change() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            remote.header.num_required_signatures += 1;

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => {
                    panic!("expected SigningFailed for signer partition change, got {other:?}")
                }
            }
        }

        #[test]
        fn test_integrity_rejects_appended_non_compute_budget_key() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            remote.account_keys.push(Pubkey::new_unique());
            remote.header.num_readonly_unsigned_accounts += 1;

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for non-CB appended key, got {other:?}"),
            }
        }

        #[test]
        fn test_integrity_rejects_prepended_non_compute_budget_ix() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            // Prepend an instruction whose program_id is System (already
            // in account_keys at some index). No account_keys delta.
            let system_index = local
                .account_keys
                .iter()
                .position(|k| *k == Pubkey::from_str(SYSTEM_PROGRAM_ID).unwrap())
                .unwrap() as u8;
            let mut remote = local.clone();
            remote.instructions.insert(
                0,
                CompiledInstruction {
                    program_id_index: system_index,
                    accounts: vec![],
                    data: vec![],
                },
            );

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => {
                    panic!("expected SigningFailed for non-CB prepended ix, got {other:?}")
                }
            }
        }

        #[test]
        fn test_integrity_rejects_instruction_tail_change() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            remote.instructions[0].data[4] ^= 0xFF;

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for tail mutation, got {other:?}"),
            }
        }

        #[test]
        fn test_integrity_rejects_readonly_unsigned_delta_out_of_bounds() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            // +2 is outside {0, +1}.
            remote.account_keys.push(compute_budget::id());
            remote.account_keys.push(Pubkey::new_unique());
            remote.header.num_readonly_unsigned_accounts += 2;

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => {
                    panic!(
                        "expected SigningFailed for ro-unsigned delta out of range, got {other:?}"
                    )
                }
            }
        }

        #[test]
        fn test_integrity_rejects_reordered_account_keys() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);
            let mut remote = local.clone();
            let last_index = remote.account_keys.len() - 1;
            remote.account_keys.swap(1, last_index);

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for reordered keys, got {other:?}"),
            }
        }

        #[test]
        fn test_integrity_rejects_excessive_compute_unit_price() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);

            let mut remote = local.clone();
            remote.account_keys.push(compute_budget::id());
            remote.header.num_readonly_unsigned_accounts += 1;
            let cb_index = (remote.account_keys.len() - 1) as u8;
            let mut data = vec![0x03];
            data.extend_from_slice(&u64::MAX.to_le_bytes());
            remote.instructions.insert(
                0,
                CompiledInstruction {
                    program_id_index: cb_index,
                    accounts: vec![],
                    data,
                },
            );

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("SetComputeUnitPrice") && msg.contains("above cap"),
                        "expected cap message, got: {msg}"
                    );
                }
                other => panic!("expected SigningFailed for excessive CU price, got {other:?}"),
            }
        }

        #[test]
        fn test_integrity_rejects_out_of_bounds_prepended_program_id_index() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);

            let mut remote = local.clone();
            remote.account_keys.push(compute_budget::id());
            remote.header.num_readonly_unsigned_accounts += 1;
            // program_id_index past end of account_keys.
            remote.instructions.insert(
                0,
                CompiledInstruction {
                    program_id_index: 255,
                    accounts: vec![],
                    data: vec![0x02, 0xE8, 0x03, 0x00, 0x00],
                },
            );

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("invalid program_id_index"),
                        "expected invalid program_id_index message, got: {msg}"
                    );
                }
                other => panic!(
                    "expected SigningFailed for out-of-bounds program_id_index, got {other:?}"
                ),
            }
        }

        #[test]
        fn test_integrity_rejects_instructions_removal() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);

            let mut remote = local.clone();
            remote.instructions.clear();

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("removed instructions"),
                        "expected removed instructions message, got: {msg}"
                    );
                }
                other => {
                    panic!("expected SigningFailed for instruction removal, got {other:?}")
                }
            }
        }

        #[test]
        fn test_integrity_rejects_account_keys_length_mismatch_within_ro_range() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let local = plain_transfer_message(&fee_payer);

            // ro_unsigned_delta = 0 passes the range check; the extra
            // account_key then trips the length-mismatch branch.
            let mut remote = local.clone();
            remote.account_keys.push(Pubkey::new_unique());

            match assert_only_documented_mutations(&local, &remote) {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("account_keys length"),
                        "expected account_keys length message, got: {msg}"
                    );
                }
                other => {
                    panic!("expected SigningFailed for account_keys length mismatch, got {other:?}")
                }
            }
        }

        #[test]
        fn test_extract_signature_returns_the_correct_slot() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let msg = plain_transfer_message(&fee_payer);
            let remote = sign_as_remote(msg, &keypair);
            let sig = extract_signature_for_pubkey(&remote, &fee_payer).unwrap();
            assert_eq!(sig, remote.signatures[0]);
        }

        #[test]
        fn test_extract_signature_errors_when_pubkey_absent() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let msg = plain_transfer_message(&fee_payer);
            let remote = sign_as_remote(msg, &keypair);

            let result = extract_signature_for_pubkey(&remote, &Pubkey::new_unique());
            match result {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for missing pubkey, got {other:?}"),
            }
        }

        #[test]
        fn test_extract_signature_errors_when_slot_default() {
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let msg = plain_transfer_message(&fee_payer);
            let mut remote = sign_as_remote(msg, &keypair);
            remote.signatures[0] = Signature::default();

            let result = extract_signature_for_pubkey(&remote, &fee_payer);
            match result {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for default sig, got {other:?}"),
            }
        }

        // ------- sign_transaction integration tests (wiremock) --------------

        #[tokio::test]
        async fn test_sign_transaction_errors_when_not_initialized() {
            let mock_server = MockServer::start().await;
            let signer = signer_for(&mock_server);
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };

            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::ConfigError(_)) => {}
                other => {
                    panic!("expected ConfigError when public_key is None, got {other:?}")
                }
            }
            // No HTTP request was made.
            assert!(mock_server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn test_sign_transaction_rejects_prepopulated_signatures() {
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let mut tx = Transaction {
                signatures: vec![Signature::from([1u8; 64])],
                message: plain_transfer_message(&fee_payer),
            };

            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => {
                    panic!("expected SigningFailed for prepopulated sig, got {other:?}")
                }
            }
            // No HTTP request was made — we fail at the trait boundary.
            assert!(mock_server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn test_sign_transaction_happy_path_blockhash_refreshed() {
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            let remote_tx = remote_with_refreshed_blockhash(local_msg.clone(), &keypair);
            let remote_blockhash = match &remote_tx.message {
                VersionedMessage::Legacy(m) => m.recent_blockhash,
                _ => unreachable!(),
            };
            mount_happy_path(&mock_server, &remote_tx, &["signed"]).await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            let result = signer.sign_transaction(&mut tx).await.unwrap();

            assert_eq!(tx.message.recent_blockhash, remote_blockhash);
            match result {
                SignTransactionResult::Complete(_) => {}
                SignTransactionResult::Partial(_) => {
                    panic!("single-signer happy path must be Complete")
                }
            }
            assert_eq!(tx.signatures.len(), 1);
            assert_ne!(tx.signatures[0], Signature::default());
        }

        #[tokio::test]
        async fn test_sign_transaction_preserves_trait_invariant() {
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            let remote_tx = remote_with_refreshed_blockhash(local_msg.clone(), &keypair);
            mount_happy_path(&mock_server, &remote_tx, &["signed"]).await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            let returned = signer.sign_transaction(&mut tx).await.unwrap();

            let (serialized, _) = returned.into_signed_transaction();
            let reserialized =
                crate::transaction_util::TransactionUtil::serialize_transaction(&tx).unwrap();
            assert_eq!(
                serialized, reserialized,
                "trait invariant: returned serialized must equal serialize(&tx) after return"
            );
        }

        #[tokio::test]
        async fn test_sign_transaction_polls_through_waiting_states() {
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            let remote_tx = remote_with_refreshed_blockhash(local_msg.clone(), &keypair);
            mount_happy_path(
                &mock_server,
                &remote_tx,
                &["waiting_for_approval", "approved", "signed"],
            )
            .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            signer
                .sign_transaction(&mut tx)
                .await
                .expect("sign_transaction should eventually succeed");
        }

        #[tokio::test]
        async fn test_sign_transaction_fails_on_terminal_failure_state() {
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "aborted",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for aborted state, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_rejects_invalid_signature_before_mutating_tx() {
            // Fordefi returns a valid-looking response, but we swap the
            // signature for garbage before wrapping. Verification must
            // fail and leave `tx` untouched.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            let original_blockhash = local_msg.recent_blockhash;
            let mut remote_tx = remote_with_refreshed_blockhash(local_msg.clone(), &keypair);
            // Tamper with the returned signature post-sign.
            remote_tx.signatures[0] = Signature::from([0xAAu8; 64]);
            mount_happy_path(&mock_server, &remote_tx, &["signed"]).await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for bad signature, got {other:?}"),
            }
            // Caller's tx is untouched — blockhash, signatures all pristine.
            assert_eq!(tx.message.recent_blockhash, original_blockhash);
            assert!(
                tx.signatures.is_empty()
                    || tx.signatures.iter().all(|s| *s == Signature::default())
            );
        }

        /// Build a minimally-shaped v0 message from a legacy message.
        /// The content doesn't need to be valid on-chain — the adapter
        /// should reject the version before attempting anything else.
        fn make_v0_from_legacy(legacy: &Message) -> V0Message {
            V0Message {
                header: legacy.header,
                account_keys: legacy.account_keys.clone(),
                recent_blockhash: legacy.recent_blockhash,
                instructions: legacy.instructions.clone(),
                address_table_lookups: vec![],
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_rejects_v0_remote() {
            // Construct a v0 VersionedTransaction manually; the adapter
            // must reject it before the integrity check.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            // Build a minimal v0 message. Copy static fields from the
            // legacy message so the bytes round-trip cleanly.
            let legacy = local_msg.clone();
            let v0 = make_v0_from_legacy(&legacy);
            let remote_tx = VersionedTransaction {
                signatures: vec![Signature::from([0u8; 64])],
                message: VersionedMessage::V0(v0),
            };
            let encoded = encode_versioned(&remote_tx);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(path_regex(r"^/api/v1/transactions/.+$"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "signed",
                    "raw_transaction": encoded,
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for v0 remote, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_accepts_auto_cu_injection_end_to_end() {
            // Caller submits a plain transfer (no CU ixs, no CB key).
            // Fordefi's mocked response auto-injects a CU limit + price
            // pair, appends the CB key, bumps ro-unsigned by 1, and
            // rewrites the blockhash. Signature is over the mutated
            // message. The local `tx` must end up matching the remote
            // shape and the signature must verify against it.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);

            let mut remote_msg = local_msg.clone();
            remote_msg.recent_blockhash = Hash::new_from_array([11u8; 32]);
            remote_msg.account_keys.push(compute_budget::id());
            remote_msg.header.num_readonly_unsigned_accounts += 1;
            let cb_index = (remote_msg.account_keys.len() - 1) as u8;
            let cu_ix = CompiledInstruction {
                program_id_index: cb_index,
                accounts: vec![],
                data: vec![0x02, 0x80, 0x84, 0x1E, 0x00],
            };
            let cu_price_ix = CompiledInstruction {
                program_id_index: cb_index,
                accounts: vec![],
                data: vec![0x03, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            };
            remote_msg.instructions.insert(0, cu_price_ix);
            remote_msg.instructions.insert(0, cu_ix);

            let remote_tx = sign_as_remote(remote_msg.clone(), &keypair);
            mount_happy_path(&mock_server, &remote_tx, &["signed"]).await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg,
            };
            signer.sign_transaction(&mut tx).await.unwrap();

            assert_eq!(tx.message.recent_blockhash, remote_msg.recent_blockhash);
            assert_eq!(tx.message.instructions.len(), remote_msg.instructions.len());
            assert!(tx.message.account_keys.contains(&compute_budget::id()));
            // Signature verifies against the updated message bytes.
            assert!(tx.signatures[0].verify(
                &fee_payer.to_bytes(),
                &to_legacy_transaction(&remote_tx).message.serialize()
            ));
        }

        #[tokio::test]
        async fn test_sign_transaction_fails_on_error_signing_terminal() {
            // Complements test_sign_transaction_fails_on_terminal_failure_state
            // (which covers "aborted") by exercising a second variant from
            // the terminal-failure arm.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "error_signing",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for error_signing state, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_rejects_malformed_signed_response() {
            // At the terminal `"signed"` state the adapter must decode
            // `raw_transaction` from base64 then bincode. Each failure
            // mode here would be a silent hang (waiting for a field that
            // never arrives) or a panic without explicit handling.
            enum Expected {
                Signing,
                Serialization,
            }
            let cases: &[(&str, serde_json::Value, Expected)] = &[
                (
                    "missing raw_transaction",
                    json!({ "id": FORDEFI_TX_ID, "state": "signed" }),
                    Expected::Signing,
                ),
                (
                    "raw_transaction not base64",
                    json!({
                        "id": FORDEFI_TX_ID,
                        "state": "signed",
                        "raw_transaction": "!!! not base64 !!!",
                    }),
                    Expected::Serialization,
                ),
                (
                    "raw_transaction base64 but not bincode",
                    json!({
                        "id": FORDEFI_TX_ID,
                        "state": "signed",
                        "raw_transaction": STANDARD.encode(b"not a serialized tx"),
                    }),
                    Expected::Serialization,
                ),
            ];

            for (name, body, expected) in cases {
                let mock_server = MockServer::start().await;
                let keypair = test_vault_keypair();
                let fee_payer = keypair_pubkey(&keypair);
                let signer = initialized_signer_for(&mock_server, fee_payer);

                Mock::given(method("POST"))
                    .and(mock_path("/api/v1/transactions"))
                    .respond_with(
                        ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                    )
                    .expect(1)
                    .mount(&mock_server)
                    .await;
                Mock::given(method("GET"))
                    .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
                    .expect(1)
                    .mount(&mock_server)
                    .await;

                let mut tx = Transaction {
                    signatures: vec![],
                    message: plain_transfer_message(&fee_payer),
                };
                let result = signer.sign_transaction(&mut tx).await;
                match (expected, result) {
                    (Expected::Signing, Err(SignerError::SigningFailed(_))) => {}
                    (Expected::Serialization, Err(SignerError::SerializationError(_))) => {}
                    (_, other) => panic!("case {name:?}: unexpected result {other:?}"),
                }
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_fails_fast_on_unknown_state() {
            // A server-side schema change that adds a new state value
            // must surface as an actionable error, not as a 5-minute
            // silent timeout. The observed state string must flow into
            // the error so operators can see which new state appeared.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "mystery_state_from_the_future",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("mystery_state_from_the_future"),
                        "error message must surface the unknown state: {msg}"
                    );
                }
                other => panic!("expected SigningFailed for unknown state, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_surfaces_polling_timeout() {
            // Caller-visible deadline exhaustion. Using a tight timeout
            // and a responder that never returns a terminal state, we
            // exit the polling loop via the timeout branch. This guards
            // against regressions where the branch is removed or its
            // error type is downgraded to SigningFailed (which would
            // conflate provider failure with caller-side deadline).
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let mut signer = initialized_signer_for(&mock_server, fee_payer);
            signer.poll_interval_ms = 1;
            signer.poll_timeout_ms = 20;

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "waiting_for_approval",
                })))
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::RemoteApiError(msg)) => {
                    assert!(
                        msg.contains("polling timeout"),
                        "timeout error must identify itself: {msg}"
                    );
                    assert!(
                        msg.contains(FORDEFI_TX_ID),
                        "timeout error must include tx_id for operator follow-up: {msg}"
                    );
                }
                other => panic!("expected RemoteApiError on deadline exhaustion, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_surfaces_post_error_body() {
            // Non-2xx responses on POST must include the server's body
            // so operators can distinguish wrong-vault-id from disabled
            // signer from rate-limit. Raw-body surfacing is sufficient —
            // Fordefi's documented envelope is readable as-is.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                    "error": { "message": "signer key not permitted for vault" }
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::RemoteApiError(msg)) => {
                    assert!(msg.contains("400"), "status must be in error: {msg}");
                    assert!(
                        msg.contains("signer key not permitted"),
                        "server body must be in error: {msg}"
                    );
                }
                other => panic!("expected RemoteApiError with body, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_surfaces_poll_error_body() {
            // Same principle for the GET polling path: a 401 during
            // polling (e.g. token revoked mid-flight) must not collapse
            // to an opaque HTTP 401.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            Mock::given(method("POST"))
                .and(mock_path("/api/v1/transactions"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(method("GET"))
                .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                    "error": { "message": "access token expired" }
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut tx = Transaction {
                signatures: vec![],
                message: plain_transfer_message(&fee_payer),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::RemoteApiError(msg)) => {
                    assert!(msg.contains("401"), "status must be in error: {msg}");
                    assert!(
                        msg.contains("access token expired"),
                        "server body must be in error: {msg}"
                    );
                }
                other => panic!("expected RemoteApiError with body, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_transaction_leaves_tx_unchanged_on_integrity_failure() {
            // Decision #21 parity for the integrity-check failure path:
            // pairs with test_sign_transaction_rejects_invalid_signature_before_mutating_tx
            // (verify-failure half). If the remote message fails the
            // integrity check, the caller's `tx` must be unchanged —
            // in particular the blockhash must not have been refreshed,
            // and no signature must have been attached.
            let mock_server = MockServer::start().await;
            let keypair = test_vault_keypair();
            let fee_payer = keypair_pubkey(&keypair);
            let signer = initialized_signer_for(&mock_server, fee_payer);

            let local_msg = plain_transfer_message(&fee_payer);
            let original_blockhash = local_msg.recent_blockhash;

            // Construct a tampered remote that flips an interior
            // account_key — breaks the strict-prefix requirement.
            let mut tampered_remote = local_msg.clone();
            tampered_remote.recent_blockhash = Hash::new_from_array([13u8; 32]);
            let last_index = tampered_remote.account_keys.len() - 1;
            tampered_remote.account_keys.swap(0, last_index);
            // Signature is computed over the tampered bytes so the
            // failure we hit is the integrity check, not signature
            // verification.
            let remote_tx = sign_as_remote(tampered_remote, &keypair);
            mount_happy_path(&mock_server, &remote_tx, &["signed"]).await;

            let mut tx = Transaction {
                signatures: vec![],
                message: local_msg.clone(),
            };
            match signer.sign_transaction(&mut tx).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!("expected SigningFailed for integrity failure, got {other:?}"),
            }
            // `tx` is byte-equivalent to the caller's input.
            assert_eq!(tx.message.recent_blockhash, original_blockhash);
            assert_eq!(tx.message.account_keys, local_msg.account_keys);
            assert_eq!(tx.message.instructions, local_msg.instructions);
            assert!(
                tx.signatures.is_empty()
                    || tx.signatures.iter().all(|s| *s == Signature::default())
            );
        }
    }

    // ---- init tests ---------------------------------------------------

    mod init_tests {
        use super::signer_for;
        use crate::error::SignerError;
        use crate::sdk_adapter::{keypair_from_seed, keypair_pubkey};
        use serde_json::json;
        use wiremock::{
            matchers::{method, path as mock_path},
            Mock, MockServer, ResponseTemplate,
        };

        const VAULT_PATH: &str = "/api/v1/vaults/test-vault";

        #[tokio::test]
        async fn test_init_fetches_pubkey_from_solana_vault() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[3u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);

            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "solana",
                    "address": vault_pubkey.to_string(),
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            signer.init().await.expect("init should succeed");
            assert_eq!(signer.public_key, Some(vault_pubkey));
        }

        #[tokio::test]
        async fn test_init_rejects_non_solana_vault() {
            // A mis-paired vault_id (e.g., an EVM vault) must fail loudly
            // at init time rather than producing a non-Solana `Pubkey`
            // that would fail later in a confusing way.
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "evm",
                    "address": "0x1234567890abcdef1234567890abcdef12345678",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            match signer.init().await {
                Err(SignerError::ConfigError(msg)) => {
                    assert!(
                        msg.contains("evm"),
                        "error must identify the wrong type: {msg}"
                    );
                }
                other => panic!("expected ConfigError for non-solana vault, got {other:?}"),
            }
            assert!(signer.public_key.is_none());
        }

        #[tokio::test]
        async fn test_init_rejects_invalid_address() {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "solana",
                    "address": "not-valid-base58!!!",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            match signer.init().await {
                Err(SignerError::InvalidPublicKey(_)) => {}
                other => panic!("expected InvalidPublicKey, got {other:?}"),
            }
            assert!(signer.public_key.is_none());
        }

        #[tokio::test]
        async fn test_init_rejects_missing_address() {
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "solana",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            match signer.init().await {
                Err(SignerError::InvalidPublicKey(_)) => {}
                other => panic!("expected InvalidPublicKey for missing address, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_init_surfaces_http_error_body() {
            // Operators investigating a failing deploy (e.g. revoked
            // token, wrong vault id) need the server's body to diagnose
            // the failure — same contract as sign_transaction's POST/GET
            // paths.
            let mock_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                    "error": { "message": "vault access denied" }
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            match signer.init().await {
                Err(SignerError::RemoteApiError(msg)) => {
                    assert!(msg.contains("403"), "status must be in error: {msg}");
                    assert!(
                        msg.contains("vault access denied"),
                        "server body must be in error: {msg}"
                    );
                }
                other => panic!("expected RemoteApiError with 403 body, got {other:?}"),
            }
        }
    }

    // ---- sign_message tests -------------------------------------------

    mod sign_message_tests {
        use super::super::FordefiSigner;
        use super::signer_for;
        use crate::error::SignerError;
        use crate::sdk_adapter::{keypair_from_seed, keypair_pubkey, keypair_sign_message, Pubkey};
        use crate::traits::SolanaSigner;
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        use serde_json::json;
        use wiremock::{
            matchers::{method, path as mock_path, path_regex},
            Mock, MockServer, ResponseTemplate,
        };

        const FORDEFI_TX_ID: &str = "msg-abcd";
        const POST_PATH: &str = "/api/v1/transactions";

        fn initialized_signer(mock_server: &MockServer, pubkey: Pubkey) -> FordefiSigner {
            let mut signer = signer_for(mock_server);
            signer.public_key = Some(pubkey);
            signer.poll_interval_ms = 1;
            signer.poll_timeout_ms = 2_000;
            signer
        }

        async fn mount_post(mock_server: &MockServer) {
            Mock::given(method("POST"))
                .and(mock_path(POST_PATH))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"id": FORDEFI_TX_ID})),
                )
                .expect(1)
                .mount(mock_server)
                .await;
        }

        async fn mount_get_sequence(mock_server: &MockServer, bodies: Vec<serde_json::Value>) {
            for body in bodies {
                Mock::given(method("GET"))
                    .and(mock_path(format!("/api/v1/transactions/{FORDEFI_TX_ID}")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .up_to_n_times(1)
                    .expect(1)
                    .mount(mock_server)
                    .await;
            }
        }

        #[tokio::test]
        async fn test_sign_message_happy_path() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[7u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            let message = b"hello fordefi";
            let sig = keypair_sign_message(&vault_key, message);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "signed",
                    "signatures": [{ "data": STANDARD.encode(sig.as_ref()) }],
                })],
            )
            .await;

            let got = signer.sign_message(message).await.expect("sign_message");
            assert_eq!(got, sig);
        }

        #[tokio::test]
        async fn test_sign_message_accepts_completed_terminal_state() {
            // Messages may transition through `signed` to `completed`.
            // Both states carry the same signatures; the adapter accepts
            // either.
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[8u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            let message = b"completed state test";
            let sig = keypair_sign_message(&vault_key, message);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "completed",
                    "signatures": [{ "data": STANDARD.encode(sig.as_ref()) }],
                })],
            )
            .await;

            let got = signer.sign_message(message).await.expect("sign_message");
            assert_eq!(got, sig);
        }

        #[tokio::test]
        async fn test_sign_message_errors_when_not_initialized() {
            let mock_server = MockServer::start().await;
            let signer = signer_for(&mock_server);

            match signer.sign_message(b"payload").await {
                Err(SignerError::ConfigError(_)) => {}
                other => panic!("expected ConfigError when uninitialized, got {other:?}"),
            }
            assert!(mock_server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn test_sign_message_polls_through_waiting_states() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[9u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            let message = b"polling payload";
            let sig = keypair_sign_message(&vault_key, message);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![
                    json!({ "id": FORDEFI_TX_ID, "state": "waiting_for_approval" }),
                    json!({ "id": FORDEFI_TX_ID, "state": "approved" }),
                    json!({ "id": FORDEFI_TX_ID, "state": "sent_to_provider" }),
                    json!({
                        "id": FORDEFI_TX_ID,
                        "state": "signed",
                        "signatures": [{ "data": STANDARD.encode(sig.as_ref()) }],
                    }),
                ],
            )
            .await;

            signer
                .sign_message(message)
                .await
                .expect("sign_message should eventually succeed");
        }

        #[tokio::test]
        async fn test_sign_message_fails_on_terminal_failure_state() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[10u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({ "id": FORDEFI_TX_ID, "state": "aborted" })],
            )
            .await;

            match signer.sign_message(b"payload").await {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("terminal failure"),
                        "error must identify terminal failure: {msg}"
                    );
                }
                other => panic!("expected SigningFailed for aborted state, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_message_fails_on_error_submitting_to_provider() {
            // Complements "aborted": exercises the second NonPushable-only
            // terminal arm that didn't overlap with the pushable set.
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[11u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "error_submitting_to_provider",
                })],
            )
            .await;

            match signer.sign_message(b"payload").await {
                Err(SignerError::SigningFailed(_)) => {}
                other => {
                    panic!("expected SigningFailed for error_submitting_to_provider, got {other:?}")
                }
            }
        }

        #[tokio::test]
        async fn test_sign_message_fails_fast_on_unknown_state() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[12u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "mystery_state",
                })],
            )
            .await;

            match signer.sign_message(b"payload").await {
                Err(SignerError::SigningFailed(msg)) => {
                    assert!(
                        msg.contains("mystery_state"),
                        "error must surface the unknown wire state: {msg}"
                    );
                }
                other => panic!("expected SigningFailed for unknown state, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_message_surfaces_polling_timeout() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[13u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let mut signer = initialized_signer(&mock_server, vault_pubkey);
            signer.poll_interval_ms = 1;
            signer.poll_timeout_ms = 20;

            mount_post(&mock_server).await;
            Mock::given(method("GET"))
                .and(path_regex(r"^/api/v1/transactions/.+$"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": FORDEFI_TX_ID,
                    "state": "waiting_for_approval",
                })))
                .mount(&mock_server)
                .await;

            match signer.sign_message(b"payload").await {
                Err(SignerError::RemoteApiError(msg)) => {
                    assert!(
                        msg.contains("polling timeout"),
                        "timeout error must identify itself: {msg}"
                    );
                    assert!(
                        msg.contains(FORDEFI_TX_ID),
                        "timeout error must include tx_id for follow-up: {msg}"
                    );
                }
                other => panic!("expected RemoteApiError on deadline exhaustion, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn test_sign_message_rejects_signature_not_matching_original_bytes() {
            // A compromised Fordefi tenant returning a signature that
            // doesn't verify against the caller's original bytes must not
            // reach the caller. This is the message-signing analogue of
            // sign_transaction's pre-mutation signature check.
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[14u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            // Sign DIFFERENT bytes than what the caller submits.
            let different_bytes = b"different payload";
            let bad_sig = keypair_sign_message(&vault_key, different_bytes);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "signed",
                    "signatures": [{ "data": STANDARD.encode(bad_sig.as_ref()) }],
                })],
            )
            .await;

            let caller_message = b"original payload";
            match signer.sign_message(caller_message).await {
                Err(SignerError::SigningFailed(_)) => {}
                other => panic!(
                    "expected SigningFailed for signature not matching caller bytes, got {other:?}"
                ),
            }
        }

        #[tokio::test]
        async fn test_sign_message_rejects_malformed_signature_payloads() {
            enum Expected {
                Signing,
                Serialization,
            }
            let cases: &[(&str, serde_json::Value, Expected)] = &[
                (
                    "missing signatures",
                    json!({ "id": FORDEFI_TX_ID, "state": "signed" }),
                    Expected::Signing,
                ),
                (
                    "empty signatures array",
                    json!({ "id": FORDEFI_TX_ID, "state": "signed", "signatures": [] }),
                    Expected::Signing,
                ),
                (
                    "signature data not base64",
                    json!({
                        "id": FORDEFI_TX_ID,
                        "state": "signed",
                        "signatures": [{ "data": "!!! not base64 !!!" }],
                    }),
                    Expected::Serialization,
                ),
                (
                    "signature wrong length",
                    json!({
                        "id": FORDEFI_TX_ID,
                        "state": "signed",
                        "signatures": [{ "data": STANDARD.encode(b"short") }],
                    }),
                    Expected::Signing,
                ),
            ];

            for (name, body, expected) in cases {
                let mock_server = MockServer::start().await;
                let vault_key = keypair_from_seed(&[15u8; 32]).unwrap();
                let vault_pubkey = keypair_pubkey(&vault_key);
                let signer = initialized_signer(&mock_server, vault_pubkey);

                mount_post(&mock_server).await;
                mount_get_sequence(&mock_server, vec![body.clone()]).await;

                let result = signer.sign_message(b"payload").await;
                match (expected, result) {
                    (Expected::Signing, Err(SignerError::SigningFailed(_))) => {}
                    (Expected::Serialization, Err(SignerError::SerializationError(_))) => {}
                    (_, other) => panic!("case {name:?}: unexpected result {other:?}"),
                }
            }
        }

        #[tokio::test]
        async fn test_sign_message_sends_expected_request_shape() {
            // Documents the wire contract: the POST body carries
            // type=solana_message, details.type=personal_message_type,
            // base64-encoded raw_data, and the `sign_mode: auto` field.
            // An accidental rename in types.rs or mod.rs would trip this.
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[16u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);
            let signer = initialized_signer(&mock_server, vault_pubkey);

            let message = b"shape test";
            let sig = keypair_sign_message(&vault_key, message);

            mount_post(&mock_server).await;
            mount_get_sequence(
                &mock_server,
                vec![json!({
                    "id": FORDEFI_TX_ID,
                    "state": "signed",
                    "signatures": [{ "data": STANDARD.encode(sig.as_ref()) }],
                })],
            )
            .await;

            signer.sign_message(message).await.unwrap();

            let requests = mock_server.received_requests().await.unwrap();
            let post = requests
                .iter()
                .find(|r| r.method == wiremock::http::Method::POST)
                .expect("POST request was sent");
            let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
            assert_eq!(body["type"], "solana_message");
            assert_eq!(body["signer_type"], "api_signer");
            assert_eq!(body["sign_mode"], "auto");
            assert_eq!(body["details"]["type"], "personal_message_type");
            assert_eq!(body["details"]["chain"], "solana_devnet");
            assert_eq!(body["details"]["raw_data"], STANDARD.encode(message));
            // Idempotence header must be present and a valid UUID.
            let id_header = post
                .headers
                .get("x-idempotence-id")
                .expect("X-Idempotence-Id must be set")
                .to_str()
                .unwrap();
            uuid::Uuid::parse_str(id_header).expect("X-Idempotence-Id must parse as UUID");
        }
    }

    // ---- is_available tests ------------------------------------------

    mod is_available_tests {
        use super::signer_for;
        use crate::sdk_adapter::{keypair_from_seed, keypair_pubkey};
        use crate::traits::SolanaSigner;
        use serde_json::json;
        use wiremock::{
            matchers::{method, path as mock_path},
            Mock, MockServer, ResponseTemplate,
        };

        const VAULT_PATH: &str = "/api/v1/vaults/test-vault";

        #[tokio::test]
        async fn test_is_available_returns_false_when_uninitialized() {
            let mock_server = MockServer::start().await;
            let signer = signer_for(&mock_server);
            assert!(!signer.is_available().await);
            // No HTTP request was made — uninitialized signers short-circuit
            // before reaching Fordefi.
            assert!(mock_server.received_requests().await.unwrap().is_empty());
        }

        #[tokio::test]
        async fn test_is_available_success() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[17u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);

            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "solana",
                    "address": vault_pubkey.to_string(),
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            signer.public_key = Some(vault_pubkey);
            assert!(signer.is_available().await);
        }

        #[tokio::test]
        async fn test_is_available_returns_false_on_non_solana_type() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[18u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);

            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "test-vault",
                    "type": "evm",
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            signer.public_key = Some(vault_pubkey);
            assert!(!signer.is_available().await);
        }

        #[tokio::test]
        async fn test_is_available_returns_false_on_http_failure() {
            let mock_server = MockServer::start().await;
            let vault_key = keypair_from_seed(&[19u8; 32]).unwrap();
            let vault_pubkey = keypair_pubkey(&vault_key);

            Mock::given(method("GET"))
                .and(mock_path(VAULT_PATH))
                .respond_with(ResponseTemplate::new(500))
                .expect(1)
                .mount(&mock_server)
                .await;

            let mut signer = signer_for(&mock_server);
            signer.public_key = Some(vault_pubkey);
            assert!(!signer.is_available().await);
        }
    }
}
