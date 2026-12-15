use std::fmt;

use chain_gateway::event_subscriber::block_events::BlockContext;
use chain_gateway::transaction_sender::SubmittedTxMetadata;
use mpc_primitives::domain::DomainId;
use near_account_id::AccountId;
use near_contract_transport::BlockHeight;
use near_indexer_primitives::CryptoHash;
use near_mpc_contract_interface::types::{Ed25519PublicKey, Payload, Tweak};
use near_time::Utc;
use serde::{Deserialize, Serialize};

use near_mpc_contract_interface::types as dtos;

use chain_gateway::event_subscriber::recent_blocks_tracker::BlockStatusHandle;

use crate::indexer::handler::{
    CKDRequestFromChain, ChainBlockUpdate, SignatureRequestFromChain,
    VerifyForeignTxRequestFromChain,
};

pub(crate) struct RequestsUpdate {
    pub(crate) requests: Vec<Request>,
    pub(crate) completed_requests: Vec<RequestId>,
    pub(crate) block_height: BlockHeight,
    pub(crate) block_status: BlockStatusHandle,
}

impl RequestsUpdate {
    pub(crate) fn from_chain(
        block_update: ChainBlockUpdate,
        block_status: BlockStatusHandle,
    ) -> RequestsUpdate {
        let ChainBlockUpdate {
            block,
            signature_requests,
            completed_signatures,
            ckd_requests,
            completed_ckds,
            verify_foreign_tx_requests,
            completed_verify_foreign_txs,
        } = block_update;

        let signature_requests = signature_requests
            .into_iter()
            .map(|request_from_chain| SignatureRequest::from_chain(request_from_chain, &block))
            .map(Request::Signature);
        let ckd_requests = ckd_requests
            .into_iter()
            .map(|request_from_chain| CKDRequest::from_chain(request_from_chain, &block))
            .map(Request::CKD);
        let verify_foreign_tx_requests = verify_foreign_tx_requests
            .into_iter()
            .map(|request_from_chain| {
                VerifyForeignTxRequest::from_chain(request_from_chain, &block)
            })
            .map(Request::VerifyForeignTx);

        let completed_signatures = completed_signatures.into_iter().map(RequestId::from);
        let completed_ckds = completed_ckds.into_iter().map(RequestId::from);
        let completed_verify_foreign_txs = completed_verify_foreign_txs
            .into_iter()
            .map(RequestId::from);

        RequestsUpdate {
            requests: signature_requests
                .chain(ckd_requests)
                .chain(verify_foreign_tx_requests)
                .collect(),
            completed_requests: completed_signatures
                .chain(completed_ckds)
                .chain(completed_verify_foreign_txs)
                .collect(),
            block_height: block.height,
            block_status,
        }
    }
}

#[derive(Clone)]
pub enum Request {
    Signature(SignatureRequest),
    CKD(CKDRequest),
    VerifyForeignTx(VerifyForeignTxRequest),
}

impl Request {
    pub fn get_id(&self) -> RequestId {
        match self {
            Request::Signature(request) => request.id.into(),
            Request::CKD(request) => request.id.into(),
            Request::VerifyForeignTx(request) => request.id.into(),
        }
    }

    pub fn get_receipt_id(&self) -> CryptoHash {
        match self {
            Request::Signature(request) => request.receipt_id,
            Request::CKD(request) => request.receipt_id,
            Request::VerifyForeignTx(request) => request.receipt_id,
        }
    }

    pub fn get_domain_id(&self) -> DomainId {
        match self {
            Request::Signature(request) => request.domain,
            Request::CKD(request) => request.domain_id,
            Request::VerifyForeignTx(request) => request.domain_id,
        }
    }

    pub fn get_foreign_chain(&self) -> Option<dtos::ForeignChain> {
        match self {
            Request::Signature(_) | Request::CKD(_) => None,
            Request::VerifyForeignTx(request) => Some(request.request.chain()),
        }
    }

    pub fn get_type(&self) -> RequestType {
        self.get_id().get_type()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestType {
    Signature,
    CKD,
    VerifyForeignTx,
}

impl RequestType {
    pub(crate) const ALL: [RequestType; 3] = [
        RequestType::Signature,
        RequestType::CKD,
        RequestType::VerifyForeignTx,
    ];
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct CKDRequest {
    /// The unique ID that identifies the ckd, and can also uniquely identify the response.
    pub id: CKDId,
    /// The receipt that generated the ckd request, which can be used to look up on chain.
    pub receipt_id: CryptoHash,
    pub app_public_key: dtos::CKDAppPublicKey,
    pub app_id: dtos::CkdAppId,
    pub timestamp_nanosec: u64,
    pub domain_id: DomainId,
}

pub(crate) trait FromChain<T> {
    fn from_chain(chain_value: T, block: &BlockContext) -> Self;
}

impl FromChain<CKDRequestFromChain> for CKDRequest {
    fn from_chain(chain_value: CKDRequestFromChain, block: &BlockContext) -> Self {
        let CKDRequestFromChain {
            ckd_id,
            receipt_id,
            request,
        } = chain_value;
        Self {
            id: ckd_id,
            receipt_id,
            app_public_key: request.app_public_key,
            app_id: request.app_id,
            timestamp_nanosec: block.timestamp_nanosec,
            domain_id: request.domain_id,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SignatureRequest {
    /// The unique ID that identifies the signature, and can also uniquely identify the response.
    pub id: SignatureId,
    /// The receipt that generated the signature request, which can be used to look up on chain.
    pub receipt_id: CryptoHash,
    pub payload: Payload,
    pub tweak: Tweak,
    pub timestamp_nanosec: u64,
    pub domain: DomainId,
}

impl FromChain<SignatureRequestFromChain> for SignatureRequest {
    fn from_chain(chain_value: SignatureRequestFromChain, block: &BlockContext) -> Self {
        let SignatureRequestFromChain {
            signature_id,
            receipt_id,
            request,
        } = chain_value;
        Self {
            id: signature_id,
            receipt_id,
            payload: request.payload,
            tweak: request.tweak,
            timestamp_nanosec: block.timestamp_nanosec,
            domain: request.domain_id,
        }
    }
}

impl fmt::Display for RequestType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            RequestType::Signature => write!(f, "signature"),
            RequestType::CKD => write!(f, "ckd"),
            RequestType::VerifyForeignTx => write!(f, "verify_foreign_tx"),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VerifyForeignTxRequest {
    /// The unique ID that identifies the verify_foreign_tx, and can also uniquely identify the response.
    pub id: VerifyForeignTxId,
    /// The receipt that generated the verify_foreign_tx request, which can be used to look up on chain.
    pub receipt_id: CryptoHash,
    pub request: dtos::ForeignChainRpcRequest,
    pub payload_version: dtos::ForeignTxPayloadVersion,
    pub expected_payload_hash: Option<dtos::Hash256>,
    pub timestamp_nanosec: u64,
    pub domain_id: DomainId,
}

impl FromChain<VerifyForeignTxRequestFromChain> for VerifyForeignTxRequest {
    fn from_chain(chain_value: VerifyForeignTxRequestFromChain, block: &BlockContext) -> Self {
        let VerifyForeignTxRequestFromChain {
            verify_foreign_tx_id,
            receipt_id,
            request,
        } = chain_value;
        VerifyForeignTxRequest {
            id: verify_foreign_tx_id,
            receipt_id,
            domain_id: request.domain_id,
            payload_version: request.payload_version,
            expected_payload_hash: request.expected_payload_hash,
            request: request.request,
            timestamp_nanosec: block.timestamp_nanosec,
        }
    }
}

#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    derive_more::Display,
    derive_more::From,
)]
pub enum RequestId {
    Signature(SignatureId),
    CKD(CKDId),
    VerifyForeignTx(VerifyForeignTxId),
}

impl RequestId {
    pub(crate) fn yield_receipt_id(self) -> CryptoHash {
        match self {
            RequestId::Signature(id) => id.yield_receipt_id(),
            RequestId::CKD(id) => id.yield_receipt_id(),
            RequestId::VerifyForeignTx(id) => id.yield_receipt_id(),
        }
    }

    pub(crate) fn get_type(self) -> RequestType {
        match self {
            RequestId::Signature(_) => RequestType::Signature,
            RequestId::CKD(_) => RequestType::CKD,
            RequestId::VerifyForeignTx(_) => RequestType::VerifyForeignTx,
        }
    }
}

/// The ID of the receipt in which the contract returns the signature.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    Serialize,
    Deserialize,
    derive_more::Display,
    derive_more::From,
)]
pub struct SignatureId(CryptoHash);

impl SignatureId {
    pub(crate) fn yield_receipt_id(self) -> CryptoHash {
        self.0
    }
}

/// The ID of the receipt in which the contract returns the confidential key.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    Serialize,
    Deserialize,
    derive_more::Display,
    derive_more::From,
)]
pub struct CKDId(CryptoHash);

impl CKDId {
    pub(crate) fn yield_receipt_id(self) -> CryptoHash {
        self.0
    }
}

/// The ID of the receipt in which the contract returns the foreign transaction verification.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    Serialize,
    Deserialize,
    derive_more::Display,
    derive_more::From,
)]
pub struct VerifyForeignTxId(CryptoHash);

impl VerifyForeignTxId {
    pub(crate) fn yield_receipt_id(self) -> CryptoHash {
        self.0
    }
}

/// The observed lifecycle outcome of a submitted transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmittedTransactionStatus {
    /// Building, signing, or routing the transaction failed locally; it never
    /// reached the network.
    SubmitFailed,
    /// The transaction's intended effect was observed on chain.
    Executed,
    /// The transaction's intended effect was not observed before the timeout
    /// (it may have been rejected, e.g. for a stale nonce, or simply delayed).
    NotExecuted,
    /// The outcome was not determined from contract state.
    Unknown,
    /// An error occurred while trying to observe the on-chain effect.
    ObserveError,
}

/// A single submitted transaction and its final status.
#[derive(Clone, Debug, PartialEq, Eq, derive_more::Display)]
#[display(
    "  {submitted_at}  {:<12}  method={method:<24}  signer={signer_account_id} key={}  {}",
    format!("{status:?}"),
    String::from(signer_public_key),
    metadata
        .as_ref()
        .map_or_else(|| "(not submitted)".to_string(), |m| m.to_string())
)]
pub struct SubmittedTransaction {
    /// The built-and-signed transaction details (txid, nonce, signature, block
    /// height). Absent if building/signing failed before they were produced;
    /// present otherwise, all together.
    pub metadata: Option<SubmittedTxMetadata>,
    /// The account the transaction was submitted from.
    pub signer_account_id: AccountId,
    /// The access key (public key) the transaction was signed with.
    pub signer_public_key: Ed25519PublicKey,
    /// The contract method invoked (e.g. `respond`, `respond_ckd`).
    pub method: &'static str,
    /// Wall-clock time at which the transaction was routed (or, on the
    /// submit-failed path, at which the failure was recorded). Captured at
    /// submission time, not when the outcome was later observed.
    pub submitted_at: Utc,
    /// The final observed outcome.
    pub status: SubmittedTransactionStatus,
}

/// The signer-specific context for a submission, known before the transaction
/// is built and shared by every record produced for that submission.
pub struct SignerContext {
    pub account_id: AccountId,
    pub public_key: Ed25519PublicKey,
    pub method: &'static str,
}

impl SubmittedTransaction {
    /// A record for a transaction that was successfully built and routed, with
    /// its observed on-chain [`SubmittedTransactionStatus`]. `submitted_at` is
    /// the time the transaction was routed, captured by the caller before it
    /// waited to observe the outcome.
    pub fn submitted(
        signer: SignerContext,
        metadata: SubmittedTxMetadata,
        status: SubmittedTransactionStatus,
        submitted_at: Utc,
    ) -> Self {
        Self::new(signer, Some(metadata), status, submitted_at)
    }

    /// A record for a transaction that could not be built, signed, or routed and
    /// so never reached the network. `submitted_at` is the time the failure was
    /// recorded.
    pub fn submit_failed(signer: SignerContext, submitted_at: Utc) -> Self {
        Self::new(
            signer,
            None,
            SubmittedTransactionStatus::SubmitFailed,
            submitted_at,
        )
    }

    /// Builds a record from the signer context and, when the transaction was
    /// successfully built, its metadata.
    fn new(
        signer: SignerContext,
        metadata: Option<SubmittedTxMetadata>,
        status: SubmittedTransactionStatus,
        submitted_at: Utc,
    ) -> Self {
        Self {
            metadata,
            signer_account_id: signer.account_id,
            signer_public_key: signer.public_key,
            method: signer.method,
            submitted_at,
            status,
        }
    }
}

/// Receives a record of each transaction the indexer submitted (with its
/// outcome), to show on the `/debug/recent_transactions` page. It's a trait so
/// the indexer needn't know where the records go, and `log_transaction` can't
/// fail or block — recording is best-effort and never slows transaction
/// processing.
pub trait LogTransaction: Clone + Send + Sync + 'static {
    fn log_transaction(&self, transaction: SubmittedTransaction);
}

#[cfg(test)]
mod test_utils {
    use super::{CKDRequest, SignatureRequest};
    use mpc_primitives::domain::DomainId;
    use near_indexer_primitives::CryptoHash;
    use near_mpc_contract_interface::types as dtos;
    use rand::RngExt;

    impl SignatureRequest {
        pub fn with_random_ids(rng: &mut impl RngExt) -> Self {
            Self {
                id: CryptoHash(rng.random()).into(),
                receipt_id: CryptoHash(rng.random()),
                payload: dtos::Payload::from_legacy_ecdsa([0; 32]),
                tweak: dtos::Tweak::new([0; 32]),
                timestamp_nanosec: 0,
                domain: DomainId::legacy_ecdsa_id(),
            }
        }
    }

    impl CKDRequest {
        pub fn with_random_ids(rng: &mut impl RngExt) -> Self {
            Self {
                id: CryptoHash(rng.random()).into(),
                receipt_id: CryptoHash(rng.random()),
                app_public_key: dtos::CKDAppPublicKey::AppPublicKey(
                    "bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6"
                        .parse()
                        .unwrap(),
                ),
                app_id: [1u8; 32].into(),
                timestamp_nanosec: 0,
                domain_id: DomainId::legacy_ecdsa_id(),
            }
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use near_crypto::Signature;
    use rstest::rstest;
    use serde::de::DeserializeOwned;
    use std::str::FromStr;

    /// A submitted (Executed) transaction whose hash is fixed
    /// ([`CryptoHash::default()`]). Used by the [`Display`] tests, which pin the
    /// exact rendered txid.
    fn test_transaction(method: &'static str) -> SubmittedTransaction {
        SubmittedTransaction {
            metadata: Some(SubmittedTxMetadata {
                tx_hash: CryptoHash::default(),
                nonce: 7,
                signature: Signature::empty(near_crypto::KeyType::ED25519),
                block_height: 42.into(),
            }),
            signer_account_id: AccountId::from_str("responder.near").unwrap(),
            signer_public_key: Ed25519PublicKey::from([7u8; 32]),
            method,
            submitted_at: Utc::from_unix_timestamp(1_700_000_000).unwrap(),
            status: SubmittedTransactionStatus::Executed,
        }
    }

    #[test]
    fn submitted_transaction_display__should_render_exact_line_with_padding() {
        // Given
        let transaction = test_transaction("respond");

        // When
        let rendered = transaction.to_string();

        // Then
        let expected = "  2023-11-14 22:13:20.0 +00:00:00  Executed      method=respond                   signer=responder.near key=ed25519:US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx  txid=11111111111111111111111111111111  nonce=7  block=42  sig=ed25519:1111111111111111111111111111111111111111111111111111111111111111";
        assert_eq!(rendered, expected);
    }

    #[test]
    fn submitted_transaction_display__should_render_marker_without_metadata() {
        // Given
        let transaction = SubmittedTransaction {
            metadata: None,
            status: SubmittedTransactionStatus::SubmitFailed,
            ..test_transaction("respond")
        };

        // When
        let rendered = transaction.to_string();

        // Then
        let expected = "  2023-11-14 22:13:20.0 +00:00:00  SubmitFailed  method=respond                   signer=responder.near key=ed25519:US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx  (not submitted)";
        assert_eq!(rendered, expected);
    }

    /// Requests as release 3.19.0 stored them in the database, including the
    /// `entropy` key that later releases no longer write.
    const SIGNATURE_REQUEST_STORED_BY_3_19: &str = r#"{
        "id": "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
        "receipt_id": "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR",
        "payload": {"Ecdsa": "0303030303030303030303030303030303030303030303030303030303030303"},
        "tweak": [4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4],
        "entropy": [5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],
        "timestamp_nanosec": 6,
        "domain": 0
    }"#;
    const CKD_REQUEST_STORED_BY_3_19: &str = r#"{
        "id": "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
        "receipt_id": "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR",
        "app_public_key": {"AppPublicKey": "bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6"},
        "app_id": [3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
        "entropy": [5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],
        "timestamp_nanosec": 6,
        "domain_id": 0
    }"#;
    const VERIFY_FOREIGN_TX_REQUEST_STORED_BY_3_19: &str = r#"{
        "id": "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
        "receipt_id": "8qbHbw2BbbTHBW1sbeqakYXVKRQM8Ne7pLK7m6CVfeR",
        "request": {"Bitcoin": {
            "tx_id": "0303030303030303030303030303030303030303030303030303030303030303",
            "confirmations": 2,
            "extractors": ["BlockHash"]
        }},
        "payload_version": 1,
        "expected_payload_hash": "0404040404040404040404040404040404040404040404040404040404040404",
        "entropy": [5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5,5],
        "timestamp_nanosec": 6,
        "domain_id": 0
    }"#;

    #[rstest]
    #[case::signature(SIGNATURE_REQUEST_STORED_BY_3_19, reserialize_as::<SignatureRequest>)]
    #[case::ckd(CKD_REQUEST_STORED_BY_3_19, reserialize_as::<CKDRequest>)]
    #[case::verify_foreign_tx(
        VERIFY_FOREIGN_TX_REQUEST_STORED_BY_3_19,
        reserialize_as::<VerifyForeignTxRequest>
    )]
    fn request_deserialization__should_drop_only_the_entropy_stored_by_3_19(
        #[case] stored: &str,
        #[case] reserialize: fn(&str) -> serde_json::Value,
    ) {
        // Given
        let mut expected: serde_json::Value = serde_json::from_str(stored).unwrap();
        expected.as_object_mut().unwrap().remove("entropy").unwrap();

        // When
        let reserialized = reserialize(stored);

        // Then
        assert_eq!(reserialized, expected);
    }

    fn reserialize_as<T: Serialize + DeserializeOwned>(json: &str) -> serde_json::Value {
        let request: T = serde_json::from_str(json).unwrap();
        serde_json::to_value(request).unwrap()
    }
}
