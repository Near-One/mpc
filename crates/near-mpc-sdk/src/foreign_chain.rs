use crate::sign::NotSet;
use borsh::{BorshDeserialize, BorshSerialize};
use near_mpc_bounded_collections::BoundedVecOutOfBounds;
pub use near_mpc_contract_interface::method_names::VERIFY_FOREIGN_TRANSACTION as VERIFY_FOREIGN_TRANSACTION_METHOD_NAME;

pub mod adi;
pub mod arbitrum;
pub mod avalanche;
pub mod base;
pub mod bitcoin;
pub mod bnb;
pub mod ethereum;
pub mod evm;
pub mod fogo;
pub mod hyper_evm;
pub mod polygon;
pub mod solana;
pub mod starknet;
pub mod svm;
pub mod validation;

#[cfg(test)]
mod test_fixtures;

use near_mpc_contract_interface::types::PublicKey;
// response types
pub use near_mpc_contract_interface::types::{
    Hash256, SignatureResponse, VerifyForeignTransactionResponse,
};

// raw request arg type
pub use near_mpc_contract_interface::types::{
    BlockConfirmations, DomainId, ExtractedValue, ForeignChain, ForeignChainRpcRequest,
    ForeignTxPayloadVersion, ForeignTxSignPayload, ForeignTxSignPayloadV1,
    MAX_EXTRACTORS_PER_REQUEST, VerifyForeignTransactionRequestArgs,
};

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, BorshSerialize, BorshDeserialize)]
pub struct ForeignChainSignatureVerifier {
    expected_extracted_values: Vec<ExtractedValue>,
    request: ForeignChainRpcRequest,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum VerifyForeignChainError {
    #[error("failed to compute the expected payload hash")]
    FailedToComputeMsgHash,
    #[error(
        "the response payload hash {} does not match the expected hash {}",
        hex::encode(got.0),
        hex::encode(expected.0)
    )]
    IncorrectPayloadSigned { got: Hash256, expected: Hash256 },
    #[error("the signature and the public key must both be secp256k1")]
    UnexpectedSignatureScheme,
    #[error("the signature does not verify under the public key")]
    SignatureVerificationFailed,
}

impl ForeignChainSignatureVerifier {
    pub fn verify_signature(
        self,
        response: &VerifyForeignTransactionResponse,
        public_key: &PublicKey,
    ) -> Result<(), VerifyForeignChainError> {
        let expected_payload_hash =
            expected_payload_hash(self.request, self.expected_extracted_values)
                .map_err(|_| VerifyForeignChainError::FailedToComputeMsgHash)?;

        verify_signed_payload_hash(
            expected_payload_hash,
            &response.payload_hash,
            &response.signature,
            public_key,
        )
    }
}

fn verify_signed_payload_hash(
    expected_payload_hash: Hash256,
    response_payload_hash: &Hash256,
    signature: &SignatureResponse,
    public_key: &PublicKey,
) -> Result<(), VerifyForeignChainError> {
    if expected_payload_hash != *response_payload_hash {
        return Err(VerifyForeignChainError::IncorrectPayloadSigned {
            got: response_payload_hash.clone(),
            expected: expected_payload_hash,
        });
    }

    // The contract accepts foreign transaction responses only from secp256k1 domains.
    let (PublicKey::Secp256k1(secp256k1_public_key), SignatureResponse::Secp256k1(k256_signature)) =
        (public_key, signature)
    else {
        return Err(VerifyForeignChainError::UnexpectedSignatureScheme);
    };

    near_mpc_signature_verifier::verify_ecdsa_signature(
        k256_signature,
        &expected_payload_hash,
        secp256k1_public_key,
    )
    .map_err(|_| VerifyForeignChainError::SignatureVerificationFailed)
}

pub const DEFAULT_PAYLOAD_VERSION: ForeignTxPayloadVersion = ForeignTxPayloadVersion::V1;

#[derive(Debug, Clone)]
pub struct ForeignChainRequestBuilder<Request, DomainId> {
    request: Request,
    domain_id: DomainId,
}

impl<Request> ForeignChainRequestBuilder<Request, NotSet>
where
    Request: TryInto<ForeignChainRpcRequestWithExpectations, Error = BoundedVecOutOfBounds>,
{
    pub fn with_domain_id(
        self,
        domain_id: impl Into<DomainId>,
    ) -> ForeignChainRequestBuilder<Request, DomainId> {
        ForeignChainRequestBuilder {
            request: self.request,
            domain_id: domain_id.into(),
        }
    }
}

impl<Request> ForeignChainRequestBuilder<Request, DomainId>
where
    Request: TryInto<ForeignChainRpcRequestWithExpectations, Error = BoundedVecOutOfBounds>,
{
    /// Errors if the request holds more than [`MAX_EXTRACTORS_PER_REQUEST`] extractors, or
    /// if borsh serializing the expected payload for hashing fails.
    pub fn build(
        self,
    ) -> Result<
        (
            ForeignChainSignatureVerifier,
            VerifyForeignTransactionRequestArgs,
        ),
        BuildRequestError,
    > {
        let ForeignChainRpcRequestWithExpectations {
            request,
            expected_values,
        } = self.request.try_into()?;

        let verifier = ForeignChainSignatureVerifier {
            expected_extracted_values: expected_values,
            request: request.clone(),
        };

        let expected_payload_hash = expected_payload_hash(
            verifier.request.clone(),
            verifier.expected_extracted_values.clone(),
        )?;

        let request_args = VerifyForeignTransactionRequestArgs {
            request,
            domain_id: self.domain_id,
            payload_version: DEFAULT_PAYLOAD_VERSION,
            expected_payload_hash: Some(expected_payload_hash),
        };

        Ok((verifier, request_args))
    }
}

fn expected_payload_hash(
    request: ForeignChainRpcRequest,
    expected_values: Vec<ExtractedValue>,
) -> std::io::Result<Hash256> {
    ForeignTxSignPayload::new(DEFAULT_PAYLOAD_VERSION, request, expected_values).compute_msg_hash()
}

pub struct ForeignChainRpcRequestWithExpectations {
    request: ForeignChainRpcRequest,
    expected_values: Vec<ExtractedValue>,
}

#[derive(Debug, derive_more::Display, derive_more::From)]
pub enum BuildRequestError {
    #[display("the request holds too many extractors: {_0}")]
    TooManyExtractors(BoundedVecOutOfBounds),
    #[display("failed to hash the expected payload: {_0}")]
    PayloadHash(std::io::Error),
}

impl std::error::Error for BuildRequestError {}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::foreign_chain::test_fixtures;
    use near_mpc_contract_interface::types::EvmTxId;
    use rstest::rstest;

    fn v1_verifier() -> ForeignChainSignatureVerifier {
        ForeignChainSignatureVerifier {
            expected_extracted_values: test_fixtures::block_hash_values(Hash256([0xef; 32])),
            request: test_fixtures::ethereum_request(EvmTxId([0xab; 32])),
        }
    }

    fn signed_v1_response() -> VerifyForeignTransactionResponse {
        let verifier = v1_verifier();
        let payload_hash =
            expected_payload_hash(verifier.request, verifier.expected_extracted_values).unwrap();
        VerifyForeignTransactionResponse {
            signature: test_fixtures::sign(&payload_hash),
            payload_hash,
        }
    }

    #[rstest]
    #[case::domain_key(test_fixtures::domain_public_key(), Ok(()))]
    #[case::other_key(
        test_fixtures::other_public_key(),
        Err(VerifyForeignChainError::SignatureVerificationFailed)
    )]
    fn verify_signature__should_accept_only_a_v1_response_signed_with_the_domain_key(
        #[case] public_key: PublicKey,
        #[case] expected: Result<(), VerifyForeignChainError>,
    ) {
        // Given
        let response = signed_v1_response();

        // When
        let result = v1_verifier().verify_signature(&response, &public_key);

        // Then
        assert_eq!(result, expected);
    }

    #[test]
    fn verify_signature__should_reject_a_response_with_another_payload_hash() {
        // Given
        let signed_response = signed_v1_response();
        let expected_payload_hash = signed_response.payload_hash.clone();
        let response = VerifyForeignTransactionResponse {
            payload_hash: Hash256([0; 32]),
            ..signed_response
        };

        // When
        let result = v1_verifier().verify_signature(&response, &test_fixtures::domain_public_key());

        // Then
        assert_eq!(
            result,
            Err(VerifyForeignChainError::IncorrectPayloadSigned {
                got: Hash256([0; 32]),
                expected: expected_payload_hash,
            })
        );
    }

    #[rstest]
    #[case::ed25519_signature_for_secp256k1_key(
        test_fixtures::ed25519_signature(),
        test_fixtures::domain_public_key()
    )]
    #[case::secp256k1_signature_for_ed25519_key(
        signed_v1_response().signature,
        test_fixtures::ed25519_public_key()
    )]
    #[case::ed25519_signature_for_ed25519_key(
        test_fixtures::ed25519_signature(),
        test_fixtures::ed25519_public_key()
    )]
    fn verify_signature__should_reject_a_signature_or_key_that_is_not_secp256k1(
        #[case] signature: SignatureResponse,
        #[case] public_key: PublicKey,
    ) {
        // Given
        let response = VerifyForeignTransactionResponse {
            signature,
            ..signed_v1_response()
        };

        // When
        let result = v1_verifier().verify_signature(&response, &public_key);

        // Then
        assert_eq!(
            result,
            Err(VerifyForeignChainError::UnexpectedSignatureScheme)
        );
    }

    #[test]
    fn verify_foreign_chain_error__should_format_payload_hash_mismatch_as_hex() {
        // Given
        let error = VerifyForeignChainError::IncorrectPayloadSigned {
            got: Hash256([0x0a; 32]),
            expected: Hash256([0xff; 32]),
        };

        // When
        let message = error.to_string();

        // Then
        assert_eq!(
            message,
            format!(
                "the response payload hash {} does not match the expected hash {}",
                "0a".repeat(32),
                "ff".repeat(32),
            )
        );
    }
}
