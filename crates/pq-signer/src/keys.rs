//! All secret key handling of the signer.

use blstrs::{G1Projective, G2Projective, Scalar};
use chain_gateway::transaction_sender::TransactionSigner;
use ed25519_dalek::Signer as _;
use elliptic_curve::{Field as _, Group as _};
use hkdf::Hkdf;
use near_account_id::AccountId;
use near_mpc_contract_interface::types::{
    Bls12381G1PublicKey, Bls12381G2PublicKey, CKDAppPublicKeyPV, Ed25519PublicKey,
};
use pq_signer_interface::{DigestSignature, EncryptedRootSecret, SignatureRequest, SignerKeys};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::schemes::{self, SignError};

const HKDF_SALT: &[u8] = b"near-pq-signer/root/v1";
const HKDF_INFO_TAG: &[u8] = b"near-pq-signer/key/v1";
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("the encrypted root secret is not a pair of valid curve points")]
    InvalidRootSecret,
}

/// Keys that live as long as one registration.
#[derive(ZeroizeOnDrop)]
pub struct SessionKeys {
    ckd_secret: Zeroizing<Scalar>,
    identity: ed25519_dalek::SigningKey,
}

impl SessionKeys {
    pub fn generate() -> Self {
        let mut rng = UnwrapErr(SysRng);
        Self {
            ckd_secret: Zeroizing::new(Scalar::random(&mut rng)),
            identity: ed25519_dalek::SigningKey::generate(&mut rng),
        }
    }

    pub fn public_keys(&self) -> SignerKeys {
        SignerKeys {
            ckd: CKDAppPublicKeyPV {
                pk1: Bls12381G1PublicKey::from(&(G1Projective::generator() * *self.ckd_secret)),
                pk2: Bls12381G2PublicKey::from(&(G2Projective::generator() * *self.ckd_secret)),
            },
            identity: Ed25519PublicKey(self.identity.verifying_key().to_bytes()),
        }
    }

    pub fn sign_with_identity(&self, payload: &[u8]) -> [u8; 64] {
        self.identity.sign(payload).to_bytes()
    }

    /// Signs transactions of `account_id` with the identity key.
    pub fn transaction_signer(&self, account_id: AccountId) -> TransactionSigner {
        TransactionSigner::from_key(account_id, self.identity.clone())
    }

    /// The MPC contract has already verified the secret, and the signer reads it from final
    /// state, so there is no need to verify it again.
    pub fn decrypt_root_secret(
        &self,
        encrypted: &EncryptedRootSecret,
    ) -> Result<RootSecret, KeyError> {
        let big_y =
            G1Projective::try_from(&encrypted.big_y).map_err(|_| KeyError::InvalidRootSecret)?;
        let big_c =
            G1Projective::try_from(&encrypted.big_c).map_err(|_| KeyError::InvalidRootSecret)?;
        Ok(RootSecret(
            (big_c - big_y * *self.ckd_secret).to_compressed(),
        ))
    }
}

/// The secret that all signing keys of a slot are derived from.
#[derive(ZeroizeOnDrop)]
pub struct RootSecret([u8; 48]);

impl RootSecret {
    /// Signs every digest of the request.
    pub fn sign(&self, request: &SignatureRequest) -> Result<SignedRequest, SignError> {
        let key = schemes::derive_key(request.scheme, &KeySeed::new(self, request));
        let signatures = request
            .digests
            .iter()
            .map(|digest| {
                Ok(DigestSignature {
                    digest: *digest,
                    signature: key.sign_digest(digest)?,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(SignedRequest {
            public_key: key.public_key(),
            signatures,
        })
    }
}

/// Key material for one caller and path.
pub struct KeySeed<'a> {
    hkdf: Hkdf<Sha256>,
    caller: &'a AccountId,
    path: &'a str,
}

impl<'a> KeySeed<'a> {
    fn new(root_secret: &RootSecret, request: &'a SignatureRequest) -> Self {
        Self {
            hkdf: Hkdf::new(Some(HKDF_SALT), &root_secret.0),
            caller: &request.caller,
            path: &request.path,
        }
    }

    /// Returns independent key material for every `label`, so each scheme must use its own.
    pub fn expand<const N: usize>(&self, label: &str) -> Zeroizing<[u8; N]> {
        let info = borsh::to_vec(&(HKDF_INFO_TAG, label, self.caller, self.path))
            .expect("borsh serialization to a Vec should be infallible");
        let mut output = Zeroizing::new([0; N]);
        self.hkdf
            .expand(&info, output.as_mut_slice())
            .expect("the key material of a scheme should be shorter than 8160 bytes");
        output
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub public_key: Vec<u8>,
    pub signatures: Vec<DigestSignature>,
}

#[cfg(test)]
pub(crate) mod test_utils {
    use super::*;

    /// Plays the MPC network: encrypts the point `secret * G1` to the signer.
    pub(crate) fn encrypt_root_secret(keys: &SignerKeys, secret: u64) -> EncryptedRootSecret {
        let app_public_key = G1Projective::try_from(&keys.ckd.pk1).unwrap();
        let secret = G1Projective::generator() * Scalar::from(secret);
        let y = Scalar::from(7);
        EncryptedRootSecret {
            big_y: Bls12381G1PublicKey::from(&(G1Projective::generator() * y)),
            big_c: Bls12381G1PublicKey::from(&(secret + app_public_key * y)),
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use pq_signer_interface::{Delivery, SignatureDigest, SignatureScheme};
    use rstest::rstest;

    fn request() -> SignatureRequest {
        SignatureRequest {
            id: 0,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: vec![],
            delivery: Delivery::Http,
        }
    }

    fn public_key(root: u8, request: &SignatureRequest) -> String {
        hex::encode(RootSecret([root; 48]).sign(request).unwrap().public_key)
    }

    #[test]
    fn decrypt_root_secret__should_recover_what_the_mpc_network_encrypted() {
        // Given
        let keys = SessionKeys::generate();
        let encrypted = test_utils::encrypt_root_secret(&keys.public_keys(), 5);

        // When
        let root_secret = keys.decrypt_root_secret(&encrypted).unwrap();

        // Then
        let secret = G1Projective::generator() * Scalar::from(5);
        assert_eq!(root_secret.0, secret.to_compressed());
    }

    /// If this test fails, the change makes every existing key unusable.
    #[test]
    fn sign__should_keep_the_key_derivation_stable() {
        assert_eq!(
            public_key(1, &request()),
            "1e8ef2e217a6125770f02d0a6b5bc6374b4e967dd2a3fb1ac086917afee4261892c37490fd2d3396"
        );
    }

    #[rstest]
    #[case::root_secret(2, request())]
    #[case::caller(1, SignatureRequest { caller: "other.near".parse().unwrap(), ..request() })]
    #[case::path(1, SignatureRequest { path: "other".to_string(), ..request() })]
    #[case::scheme(1, SignatureRequest { scheme: SignatureScheme::BonsaiZcashHighVolume, ..request() })]
    fn sign__should_use_another_key_for_another(
        #[case] root: u8,
        #[case] request_with_other_key: SignatureRequest,
    ) {
        assert_ne!(
            public_key(root, &request_with_other_key),
            public_key(1, &request())
        );
    }

    #[test]
    fn sign__should_return_a_valid_zcash_signature_for_every_digest() {
        // Given
        let digests = vec![SignatureDigest::new([1; 32]), SignatureDigest::new([2; 32])];
        let request = SignatureRequest {
            digests: digests.clone(),
            ..request()
        };

        // When
        let signed = RootSecret([1; 48]).sign(&request).unwrap();

        // Then
        let valid_digests: Vec<_> = signed
            .signatures
            .iter()
            .filter(|signed_digest| {
                zpq_blake2_160::verify(
                    &signed.public_key,
                    signed_digest.digest.as_ref(),
                    b"ZcashT",
                    &signed_digest.signature,
                )
            })
            .map(|signed_digest| signed_digest.digest)
            .collect();
        assert_eq!(valid_digests, digests);
    }
}
