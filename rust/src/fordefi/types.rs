//! Fordefi API types (transaction flow).
//!
//! Mirrors the Solana-specific subset of Fordefi's OpenAPI 0.2.0 schema. The
//! server-side types are polymorphic (discriminated on `type`); we flatten to
//! the Solana-only shape this adapter needs. Message-signing types land later
//! alongside `sign_message`.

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

/// Request body for `POST /api/v1/transactions` carrying a Solana serialized
/// transaction message.
#[derive(Serialize)]
pub struct CreateTransactionRequest {
    pub vault_id: String,
    pub signer_type: &'static str,
    #[serde(rename = "type")]
    pub type_: &'static str,
    pub details: SolanaTransactionDetails,
}

#[derive(Serialize)]
pub struct SolanaTransactionDetails {
    #[serde(rename = "type")]
    pub type_: &'static str,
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

/// Response from `GET /api/v1/transactions/{id}` during polling.
///
/// `raw_transaction` is populated once the transaction reaches the terminal
/// `"signed"` state (for `push_mode: "manual"`); `signatures` carries the
/// signature bytes for message-signing flows (landed in later).
#[derive(Deserialize, Debug)]
pub struct TransactionResponse {
    #[allow(dead_code)]
    pub id: String,
    pub state: TransactionState,
    #[serde(default)]
    pub raw_transaction: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub signatures: Option<Vec<FordefiSignature>>,
}

#[derive(Deserialize, Debug)]
pub struct FordefiSignature {
    #[allow(dead_code)]
    pub data: String,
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
}
