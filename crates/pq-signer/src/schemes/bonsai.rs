//! Bonsai, the hash-based scheme of Zcash transparent inputs.

use pq_signer_interface::SignatureDigest;
use zeroize::Zeroizing;
use zpq_blake2_160::{KeyMode, SigningKey};

use super::{SignDigest, SignError};
use crate::keys::KeySeed;

/// The signature context that Zcash requires for transparent inputs.
const ZCASH_CONTEXT: &[u8] = b"ZcashT";

// These name the crate version, because keys of another revision of the scheme must not share a
// public seed with these.
const REGULAR_LABEL: &str = "zpq-blake2-160/0.4.0/regular";
const HIGH_VOLUME_LABEL: &str = "zpq-blake2-160/0.4.0/custody";

const SECRET_BYTES: usize = 40;
const PUBLIC_SEED_BYTES: usize = 20;
const SEED_BYTES: usize = SECRET_BYTES + PUBLIC_SEED_BYTES;

pub fn regular_key(seed: &KeySeed<'_>) -> SigningKey {
    key(KeyMode::Regular, seed.expand(REGULAR_LABEL))
}

pub fn high_volume_key(seed: &KeySeed<'_>) -> SigningKey {
    key(KeyMode::Custody, seed.expand(HIGH_VOLUME_LABEL))
}

fn key(mode: KeyMode, seed: Zeroizing<[u8; SEED_BYTES]>) -> SigningKey {
    let mut secret = Zeroizing::new([0; SECRET_BYTES]);
    let mut public_seed = [0; PUBLIC_SEED_BYTES];
    let (secret_part, public_seed_part) = seed.split_at(SECRET_BYTES);
    secret.copy_from_slice(secret_part);
    public_seed.copy_from_slice(public_seed_part);
    SigningKey::from_seed(mode, &mut secret, public_seed)
}

impl SignDigest for SigningKey {
    fn public_key(&self) -> Vec<u8> {
        self.public_key().to_vec()
    }

    fn sign_digest(&self, digest: &SignatureDigest) -> Result<Vec<u8>, SignError> {
        let signature = self
            .sign(digest.as_ref(), ZCASH_CONTEXT)
            .map_err(SignError::Bonsai)?;
        // A signature with a computation fault can reveal the key.
        if !zpq_blake2_160::is_canonical(
            &self.public_key(),
            digest.as_ref(),
            ZCASH_CONTEXT,
            &signature,
        ) {
            return Err(SignError::FaultySignature);
        }
        Ok(signature.to_vec())
    }
}
