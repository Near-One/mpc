//! Gives [`blstrs::Scalar`] the [`Reduce`] impl that [`hash2curve::hash_to_field`] requires.

use elliptic_curve::array::Array;
use elliptic_curve::consts::U48;
use elliptic_curve::ops::Reduce;

pub struct ScalarWrapper(pub(crate) blstrs::Scalar);

// Follows https://github.com/zkcrypto/bls12_381/blob/6bb96951d5c2035caf4989b6e4a018435379590f/src/hash_to_curve/map_scalar.rs
// ceil(log2(p)) = 255, m = 1, k = 128, so L = 48.
impl Reduce<Array<u8, U48>> for ScalarWrapper {
    fn reduce(okm: &Array<u8, U48>) -> Self {
        Self(blstrs::Scalar::from_be_bytes_mod_order(okm))
    }
}
