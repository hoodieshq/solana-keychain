//! Fordefi API types (transaction + message flows).
//!
//! Mirrors the Solana-specific subset of Fordefi's OpenAPI 0.2.0 schema. The
//! server-side types are polymorphic (discriminated on `type`); we flatten to
//! the Solana-only shape this adapter needs. Pushable (transaction) and
//! non-pushable (message) flows share the same `/api/v1/transactions` POST
//! endpoint but follow different state machines on GET, so the response types
//! are separated by `state` variant.

use serde::{Deserialize, Serialize};

/// Fordefi pushable-transaction state machine, enumerated from the
/// `PushableTransactionState` OpenAPI enum. Deserialized via `From<String>`
/// so an unknown state from a server upgrade is captured as
/// [`TransactionState::Unknown`] (preserving the wire value for diagnostics)
/// rather than failing to parse or silently folding into an existing arm.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
pub enum TransactionState {
    // Terminal success.
    Signed,
    Completed,

    // Terminal failure (pushable). `error_submitting_to_provider` is a
    // NonPushableTransactionState value in the OpenAPI spec, but we keep
    // it in the terminal-failure set defensively — it has never been
    // observed on this adapter, and classifying it as "unknown" would
    // be worse than classifying it as a terminal failure.
    Aborted,
    ErrorSigning,
    Dropped,
    ErrorPushingToBlockchain,
    ErrorSubmittingToProvider,
    Cancelled,
    Accelerated,
    InsufficientFunds,
    MinedReverted,
    CompletedReverted,

    // Non-terminal (pushable).
    WaitingForApproval,
    WaitingForSigningTrigger,
    Approved,
    FinalizedForSigning,
    Queued,
    Accelerating,
    Canceling,
    Aborting,
    Stuck,

    /// Any state value not listed above. Wraps the raw wire string so
    /// operators can see which new state Fordefi returned without
    /// re-deploying.
    Unknown(String),
}

impl From<String> for TransactionState {
    fn from(s: String) -> Self {
        match s.as_str() {
            "signed" => Self::Signed,
            "completed" => Self::Completed,
            "aborted" => Self::Aborted,
            "error_signing" => Self::ErrorSigning,
            "dropped" => Self::Dropped,
            "error_pushing_to_blockchain" => Self::ErrorPushingToBlockchain,
            "error_submitting_to_provider" => Self::ErrorSubmittingToProvider,
            "cancelled" => Self::Cancelled,
            "accelerated" => Self::Accelerated,
            "insufficient_funds" => Self::InsufficientFunds,
            "mined_reverted" => Self::MinedReverted,
            "completed_reverted" => Self::CompletedReverted,
            "waiting_for_approval" => Self::WaitingForApproval,
            "waiting_for_signing_trigger" => Self::WaitingForSigningTrigger,
            "approved" => Self::Approved,
            "finalized_for_signing" => Self::FinalizedForSigning,
            "queued" => Self::Queued,
            "accelerating" => Self::Accelerating,
            "canceling" => Self::Canceling,
            "aborting" => Self::Aborting,
            "stuck" => Self::Stuck,
            _ => Self::Unknown(s),
        }
    }
}

/// Fordefi non-pushable-transaction state machine, enumerated from the
/// `NonPushableTransactionState` OpenAPI enum. Used by message signing, which
/// shares the POST/GET endpoints with pushable transactions but follows a
/// different terminal set.
///
/// Semantic note on `Signed`: for messages this is **non-terminal** per
/// spec (state may still advance to `Completed`), but the `signatures` array
/// is already populated. The polling loop treats `Signed` as signature-ready
/// to avoid an unnecessary extra poll waiting for `Completed`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(from = "String")]
pub enum MessageState {
    /// Signature-ready (non-terminal but `signatures` is populated).
    Signed,
    /// Terminal success.
    Completed,

    // Terminal failure.
    Aborted,
    ErrorSigning,
    Dropped,
    ErrorSubmittingToProvider,

    // Non-terminal.
    WaitingForApproval,
    WaitingForSigningTrigger,
    Approved,
    FinalizedForSigning,
    SentToProvider,

    /// Any state value not listed above. Wraps the raw wire string so
    /// operators can see which new state Fordefi returned without
    /// re-deploying.
    Unknown(String),
}

impl From<String> for MessageState {
    fn from(s: String) -> Self {
        match s.as_str() {
            "signed" => Self::Signed,
            "completed" => Self::Completed,
            "aborted" => Self::Aborted,
            "error_signing" => Self::ErrorSigning,
            "dropped" => Self::Dropped,
            "error_submitting_to_provider" => Self::ErrorSubmittingToProvider,
            "waiting_for_approval" => Self::WaitingForApproval,
            "waiting_for_signing_trigger" => Self::WaitingForSigningTrigger,
            "approved" => Self::Approved,
            "finalized_for_signing" => Self::FinalizedForSigning,
            "sent_to_provider" => Self::SentToProvider,
            _ => Self::Unknown(s),
        }
    }
}

/// Request body for `POST /api/v1/transactions` carrying a Solana serialized
/// transaction message.
#[derive(Serialize)]
pub struct CreateTransactionRequest {
    pub vault_id: String,
    pub signer_type: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub details: SolanaTransactionDetails,
}

#[derive(Serialize)]
pub struct SolanaTransactionDetails {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub chain: &'static str,
    pub data: String,
    pub push_mode: &'static str,
}

/// Response from `POST /api/v1/transactions`. Only `id` is read — other fields
/// are inspected via the polling path.
#[derive(Deserialize)]
pub struct CreateTransactionResponse {
    pub id: String,
}

/// Response from `GET /api/v1/transactions/{id}` during pushable (transaction)
/// polling.
///
/// `raw_transaction` is populated once the transaction reaches the terminal
/// `"signed"` state (for `push_mode: "manual"`).
#[derive(Deserialize, Debug)]
pub struct TransactionResponse {
    #[allow(dead_code)]
    pub id: String,
    pub state: TransactionState,
    #[serde(default)]
    pub raw_transaction: Option<String>,
}

/// Request body for `POST /api/v1/transactions` carrying a Solana raw-bytes
/// personal message. Distinct from [`CreateTransactionRequest`] because the
/// message flow uses `sign_mode` instead of `push_mode` and `raw_data`
/// instead of `data`.
#[derive(Serialize)]
pub struct CreateMessageRequest {
    pub vault_id: String,
    pub signer_type: &'static str,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub sign_mode: &'static str,
    pub details: SolanaMessageDetails,
}

#[derive(Serialize)]
pub struct SolanaMessageDetails {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub chain: &'static str,
    pub raw_data: String,
}

/// Response from `GET /api/v1/transactions/{id}` during non-pushable (message)
/// polling. `signatures[0].data` carries the base64-encoded Ed25519 signature
/// once the state reaches `Signed` or `Completed`.
#[derive(Deserialize, Debug)]
pub struct MessageResponse {
    #[allow(dead_code)]
    pub id: String,
    pub state: MessageState,
    #[serde(default)]
    pub signatures: Option<Vec<FordefiSignature>>,
}

#[derive(Deserialize, Debug)]
pub struct FordefiSignature {
    pub data: String,
}

/// Response from `GET /api/v1/vaults/{id}`. Fordefi's `GetVaultResponse` is
/// a polymorphic oneOf over 13 chain-specific vault types; this struct
/// flattens to the two fields we need (`type` to gate on Solana, `address`
/// to recover the base58 public key). Other fields are ignored.
///
/// `address` is `Option` because non-Solana vault variants may omit it; the
/// init flow treats a missing `address` on a `"solana"` vault as an error.
#[derive(Deserialize, Debug)]
pub struct VaultResponse {
    #[serde(rename = "type")]
    pub vault_type: String,
    #[serde(default)]
    pub address: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ensures every known `TransactionState` variant round-trips from its
    /// wire string. If a variant is ever added to the enum without a matching
    /// `From<String>` arm, it would silently fall into `Unknown(_)` — this
    /// table enumerates the expected mapping and fails loudly on drift.
    #[test]
    fn test_transaction_state_from_string_maps_all_known_variants() {
        let cases: &[(&str, TransactionState)] = &[
            ("signed", TransactionState::Signed),
            ("completed", TransactionState::Completed),
            ("aborted", TransactionState::Aborted),
            ("error_signing", TransactionState::ErrorSigning),
            ("dropped", TransactionState::Dropped),
            (
                "error_pushing_to_blockchain",
                TransactionState::ErrorPushingToBlockchain,
            ),
            (
                "error_submitting_to_provider",
                TransactionState::ErrorSubmittingToProvider,
            ),
            ("cancelled", TransactionState::Cancelled),
            ("accelerated", TransactionState::Accelerated),
            ("insufficient_funds", TransactionState::InsufficientFunds),
            ("mined_reverted", TransactionState::MinedReverted),
            ("completed_reverted", TransactionState::CompletedReverted),
            ("waiting_for_approval", TransactionState::WaitingForApproval),
            (
                "waiting_for_signing_trigger",
                TransactionState::WaitingForSigningTrigger,
            ),
            ("approved", TransactionState::Approved),
            (
                "finalized_for_signing",
                TransactionState::FinalizedForSigning,
            ),
            ("queued", TransactionState::Queued),
            ("accelerating", TransactionState::Accelerating),
            ("canceling", TransactionState::Canceling),
            ("aborting", TransactionState::Aborting),
            ("stuck", TransactionState::Stuck),
        ];
        for (wire, expected) in cases {
            let got = TransactionState::from(wire.to_string());
            assert_eq!(&got, expected, "wire value {wire:?} mapped to {got:?}");
        }
    }

    #[test]
    fn test_transaction_state_unknown_preserves_wire_value() {
        let got = TransactionState::from("some_new_state".to_string());
        assert_eq!(got, TransactionState::Unknown("some_new_state".to_string()));
    }

    #[test]
    fn test_message_state_from_string_maps_all_known_variants() {
        let cases: &[(&str, MessageState)] = &[
            ("signed", MessageState::Signed),
            ("completed", MessageState::Completed),
            ("aborted", MessageState::Aborted),
            ("error_signing", MessageState::ErrorSigning),
            ("dropped", MessageState::Dropped),
            (
                "error_submitting_to_provider",
                MessageState::ErrorSubmittingToProvider,
            ),
            ("waiting_for_approval", MessageState::WaitingForApproval),
            (
                "waiting_for_signing_trigger",
                MessageState::WaitingForSigningTrigger,
            ),
            ("approved", MessageState::Approved),
            ("finalized_for_signing", MessageState::FinalizedForSigning),
            ("sent_to_provider", MessageState::SentToProvider),
        ];
        for (wire, expected) in cases {
            let got = MessageState::from(wire.to_string());
            assert_eq!(&got, expected, "wire value {wire:?} mapped to {got:?}");
        }
    }

    #[test]
    fn test_message_state_unknown_preserves_wire_value() {
        let got = MessageState::from("some_new_state".to_string());
        assert_eq!(got, MessageState::Unknown("some_new_state".to_string()));
    }
}
