//! All secret key handling of the signer.

use blstrs::{G1Projective, G2Projective, Scalar};
use bonsai_signer_interface::{
    EncryptedRootSecret, InputSignature, KeyMode, SignatureRequest, SignerKeys,
};
use ed25519_dalek::Signer as _;
use elliptic_curve::{Field as _, Group as _};
use hkdf::Hkdf;
use near_mpc_contract_interface::types::{
    Bls12381G1PublicKey, Bls12381G2PublicKey, CKDAppPublicKeyPV, Ed25519PublicKey,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const HKDF_SALT: &[u8] = b"near-bonsai-signer/root/v1";
const HKDF_INFO_TAG: &[u8] = b"near-bonsai-signer/key/v1";
/// Keys of another revision of the scheme must not share a public seed with these.
const BONSAI_REVISION: &str = "zpq-blake2-160/0.4.0";
/// The signature context that Zcash requires for transparent inputs.
const ZCASH_CONTEXT: &[u8] = b"ZcashT";

const BONSAI_SECRET_BYTES: usize = 40;
const BONSAI_PUBLIC_SEED_BYTES: usize = 20;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("the encrypted root secret is not a pair of valid curve points")]
    InvalidRootSecret,
    #[error("Bonsai signing failed: {0:?}")]
    Signing(zpq_blake2_160::Error),
    #[error("the new signature does not verify")]
    FaultySignature,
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

/// The secret that all Bonsai keys of a slot are derived from.
#[derive(ZeroizeOnDrop)]
pub struct RootSecret([u8; 48]);

impl RootSecret {
    /// Signs every digest of the request.
    pub fn sign(&self, request: &SignatureRequest) -> Result<SignedRequest, KeyError> {
        let key = self.derive_key(request);
        let public_key = key.public_key();
        let signatures = request
            .digests
            .iter()
            .map(|digest| {
                let signature = key
                    .sign(digest.as_ref(), ZCASH_CONTEXT)
                    .map_err(KeyError::Signing)?;
                // A signature with a computation fault can reveal the key.
                if !zpq_blake2_160::is_canonical(
                    &public_key,
                    digest.as_ref(),
                    ZCASH_CONTEXT,
                    &signature,
                ) {
                    return Err(KeyError::FaultySignature);
                }
                Ok(InputSignature {
                    digest: *digest,
                    signature: signature.to_vec(),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(SignedRequest {
            public_key: public_key.to_vec(),
            signatures,
        })
    }

    fn derive_key(&self, request: &SignatureRequest) -> zpq_blake2_160::SigningKey {
        let info = borsh::to_vec(&(
            HKDF_INFO_TAG,
            BONSAI_REVISION,
            &request.caller,
            &request.path,
            request.mode,
        ))
        .expect("borsh serialization to a Vec should be infallible");
        let mut output = Zeroizing::new([0; BONSAI_SECRET_BYTES + BONSAI_PUBLIC_SEED_BYTES]);
        Hkdf::<Sha256>::new(Some(HKDF_SALT), &self.0)
            .expand(&info, output.as_mut_slice())
            .expect("60 bytes should be a valid HKDF output length");

        let mut secret = Zeroizing::new([0; BONSAI_SECRET_BYTES]);
        let mut public_seed = [0; BONSAI_PUBLIC_SEED_BYTES];
        let (secret_part, public_seed_part) = output.split_at(BONSAI_SECRET_BYTES);
        secret.copy_from_slice(secret_part);
        public_seed.copy_from_slice(public_seed_part);
        zpq_blake2_160::SigningKey::from_seed(bonsai_mode(request.mode), &mut secret, public_seed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub public_key: Vec<u8>,
    pub signatures: Vec<InputSignature>,
}

fn bonsai_mode(mode: KeyMode) -> zpq_blake2_160::KeyMode {
    match mode {
        KeyMode::Regular => zpq_blake2_160::KeyMode::Regular,
        KeyMode::HighVolume => zpq_blake2_160::KeyMode::Custody,
    }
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
    use bonsai_signer_interface::SignatureDigest;
    use rstest::rstest;

    fn request() -> SignatureRequest {
        SignatureRequest {
            id: 0,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            mode: KeyMode::Regular,
            digests: vec![],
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
            "4b20c178a4ab98ec0e398d2801818ac21177af36deecad1ce8ef40e784345c7fbe0cffe076e4cce4"
        );
    }

    #[rstest]
    #[case::root_secret(2, request())]
    #[case::caller(1, SignatureRequest { caller: "other.near".parse().unwrap(), ..request() })]
    #[case::path(1, SignatureRequest { path: "other".to_string(), ..request() })]
    #[case::mode(1, SignatureRequest { mode: KeyMode::HighVolume, ..request() })]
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
            .filter(|input| {
                zpq_blake2_160::verify(
                    &signed.public_key,
                    input.digest.as_ref(),
                    b"ZcashT",
                    &input.signature,
                )
            })
            .map(|input| input.digest)
            .collect();
        assert_eq!(valid_digests, digests);
    }
}
