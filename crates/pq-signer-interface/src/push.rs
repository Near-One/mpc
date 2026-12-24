use near_mpc_contract_interface::types::Ed25519PublicKey;
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, hex::Hex, serde_as};

use crate::{RequestId, SignatureDigest, SignatureScheme, SlotId};

pub const PUSH_VERSION: u8 = 1;

/// Header with the hex-encoded Ed25519 signature of [`SignerPush::identity_key`] over
/// [`identity_signature_payload`].
pub const IDENTITY_SIGNATURE_HEADER: &str = "x-signature";

const IDENTITY_SIGNATURE_TAG: &[u8] = b"near-pq-signer/push/v1";

/// The JSON body that a signer posts to the delivery endpoint for every request with
/// [`Delivery::Http`](crate::Delivery::Http).
///
/// The endpoint must check the identity signature over the raw body, and look up the identity key
/// in the governance contract's `active_signers`. It must store the result before it answers with
/// a 2xx status, since the signer does not send it again after that. Until then the signer retries,
/// and serves no other request.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerPush {
    pub version: u8,
    pub identity_key: Ed25519PublicKey,
    pub slot: SlotId,
    pub request_id: RequestId,
    pub scheme: SignatureScheme,
    /// In the encoding of the scheme, like the signatures.
    #[serde_as(as = "Hex")]
    pub public_key: Vec<u8>,
    /// One entry per requested digest, in the same order.
    pub signatures: Vec<DigestSignature>,
}

#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestSignature {
    pub digest: SignatureDigest,
    #[serde_as(as = "Base64")]
    pub signature: Vec<u8>,
}

pub fn identity_signature_payload(body: &[u8]) -> Vec<u8> {
    [IDENTITY_SIGNATURE_TAG, body].concat()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;

    #[test]
    fn signer_push__should_keep_its_wire_format() {
        // Given
        let push = SignerPush {
            version: PUSH_VERSION,
            identity_key: Ed25519PublicKey([0; 32]),
            slot: 1,
            request_id: 7,
            scheme: SignatureScheme::BonsaiZcash,
            public_key: vec![0xab, 0xcd],
            signatures: vec![DigestSignature {
                digest: SignatureDigest::new([2; 32]),
                signature: vec![1, 2, 3],
            }],
        };

        // When
        let json = serde_json::to_value(&push).unwrap();

        // Then
        assert_eq!(
            json,
            serde_json::json!({
                "version": 1,
                "identity_key": "ed25519:11111111111111111111111111111111",
                "slot": 1,
                "request_id": 7,
                "scheme": "bonsai_zcash",
                "public_key": "abcd",
                "signatures": [{ "digest": "02".repeat(32), "signature": "AQID" }],
            })
        );
    }
}
