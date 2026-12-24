//! The signature schemes that the signer supports.

mod bonsai;

use pq_signer_interface::{SignatureDigest, SignatureScheme};
use thiserror::Error;

use crate::keys::KeySeed;

/// A signing key of one scheme. Implementations must wipe their secrets when dropped.
pub trait SignDigest {
    fn public_key(&self) -> Vec<u8>;

    /// Must be deterministic. Replicas and retries sign the same digest again, and the contract
    /// counts all of that as one signature.
    fn sign_digest(&self, digest: &SignatureDigest) -> Result<Vec<u8>, SignError>;
}

#[derive(Debug, Error)]
pub enum SignError {
    #[error("Bonsai signing failed: {0:?}")]
    Bonsai(zpq_blake2_160::Error),
    #[error("the new signature does not verify")]
    FaultySignature,
}

pub fn derive_key(scheme: SignatureScheme, seed: &KeySeed<'_>) -> Box<dyn SignDigest> {
    match scheme {
        SignatureScheme::BonsaiZcash => Box::new(bonsai::regular_key(seed)),
        SignatureScheme::BonsaiZcashHighVolume => Box::new(bonsai::high_volume_key(seed)),
    }
}
