use crate::errors::ProtocolError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

use super::constants::{HASH_LEN, NEAR_HASH_LABEL};

/// The output of a generic hash function.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct HashOutput([u8; HASH_LEN]);

impl PartialEq for HashOutput {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}
impl Eq for HashOutput {}

impl AsRef<[u8]> for HashOutput {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<HashOutput> for [u8; HASH_LEN] {
    fn from(hash: HashOutput) -> Self {
        hash.0
    }
}

impl ConstantTimeEq for HashOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

/// Hash some value to produce a short digest as follows
/// `SHA256(HASH_LABEL` || msgpack(value))
pub fn hash<T: Serialize>(val: &T) -> Result<HashOutput, ProtocolError> {
    let encoded = rmp_serde::encode::to_vec(val).map_err(|_| ProtocolError::ErrorEncoding)?;
    let mut hasher = Sha256::new();
    hasher.update(NEAR_HASH_LABEL);
    hasher.update(encoded);
    Ok(HashOutput(hasher.finalize().into()))
}

#[derive(Clone)]
pub struct DomainSeparator(u32);

impl DomainSeparator {
    pub fn new() -> Self {
        Self(0)
    }

    pub fn increment(&mut self) {
        self.0 += 1;
    }

    pub fn to_le_bytes(&self) -> [u8; 4] {
        self.0.to_le_bytes()
    }
}

/// Hashes using a domain separator as follows:
/// `SHA256(HASH_LABEL` || msgpack([`domain_separator`, data])
/// This function internally increments the domain separator
pub fn domain_separate_hash<T: Serialize>(
    domain_separator: &mut DomainSeparator,
    data: &T,
) -> Result<HashOutput, ProtocolError> {
    let preimage = (domain_separator.0, data);
    domain_separator.increment();
    hash(&preimage)
}

#[cfg(test)]
pub mod test {
    use elliptic_curve::{CurveArithmetic, ops::Reduce};
    use subtle::ConstantTimeEq;

    use crate::crypto::hash::DomainSeparator;

    use super::HashOutput;
    use digest::{Digest, FixedOutput};
    use ecdsa::DigestAlgorithm;
    use k256::{FieldBytes, Scalar, Secp256k1};

    #[test]
    fn test_same_inputs_hash() {
        let val = ("abc", 123);
        let hash1 = super::hash(&val).unwrap();
        let hash2 = super::hash(&val).unwrap();
        assert_eq!(hash1.0, hash2.0);
    }

    #[test]
    fn test_same_inputs_domain_separate_hash() {
        let val = ("abc", 123);
        let mut domain_separator = DomainSeparator::new();
        let hash1 = super::domain_separate_hash(&mut domain_separator.clone(), &val).unwrap();
        let hash2 = super::domain_separate_hash(&mut domain_separator, &val).unwrap();
        assert_eq!(hash1.0, hash2.0);
    }

    #[test]
    fn test_different_inputs_hash() {
        let val1 = ("abc", 123);
        let val2 = ("abc", 124);
        let hash1 = super::hash(&val1).unwrap();
        let hash2 = super::hash(&val2).unwrap();
        assert_ne!(hash1.0, hash2.0);
    }

    #[test]
    fn test_different_inputs_domain_separate_hash() {
        let val1 = ("abc", 123);
        let val2 = ("abc", 124);
        let mut domain_separator = DomainSeparator::new();
        let hash1 = super::domain_separate_hash(&mut domain_separator.clone(), &val1).unwrap();
        let hash2 = super::domain_separate_hash(&mut domain_separator, &val2).unwrap();
        assert_ne!(hash1.0, hash2.0);
    }

    #[test]
    fn test_domain_separate_hash_increments_separator() {
        let val = ("abc", 123);
        let mut domain_separator = DomainSeparator::new();
        let hash1 = super::domain_separate_hash(&mut domain_separator, &val).unwrap();
        let hash2 = super::domain_separate_hash(&mut domain_separator, &val).unwrap();
        assert_ne!(hash1.0, hash2.0);
    }

    #[test]
    fn test_ct_eq_equal() {
        let a = HashOutput([1u8; 32]);
        let b = HashOutput([1u8; 32]);
        let result = a.ct_eq(&b);
        assert_eq!(result.unwrap_u8(), 1);
    }

    #[test]
    fn test_ct_eq_not_equal() {
        let a = HashOutput([1u8; 32]);
        let b = HashOutput([2u8; 32]);
        let result = a.ct_eq(&b);
        assert_eq!(result.unwrap_u8(), 0);
    }

    /// Hashes a message string into an arbitrary scalar
    pub fn scalar_hash_secp256k1(msg: &[u8]) -> <Secp256k1 as CurveArithmetic>::Scalar {
        // follows  https://datatracker.ietf.org/doc/html/rfc9591#name-cryptographic-hash-function
        let digest = <Secp256k1 as DigestAlgorithm>::Digest::new_with_prefix(msg);
        let m_bytes: FieldBytes = digest.finalize_fixed();
        <Scalar as Reduce<FieldBytes>>::reduce(&m_bytes)
    }
}
