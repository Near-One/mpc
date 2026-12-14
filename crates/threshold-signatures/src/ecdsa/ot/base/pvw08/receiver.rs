use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use subtle::ConditionallySelectable;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{crs::Crs, sender::SenderCiphertext};
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, ProjectivePoint, Scalar, Secp256K1Sha256, ot::bits::BitVector},
};

/// The receiver's choice bits `b` and secret scalars `r`, one of each for
/// every transfer of the batch.
#[derive(ZeroizeOnDrop)]
pub struct ReceiverSecrets {
    b: BitVector,
    r: ScalarVector,
}

impl ReceiverSecrets {
    /// Takes one choice bit per transfer and samples a scalar for each.
    pub fn new(choices: &BitVector, rng: &mut impl CryptoRng) -> Self {
        let r = ScalarVector::random_nonzero(rng);
        Self { b: *choices, r }
    }

    /// Step 1.2 of the receiver: computes the public key of every transfer.
    #[expect(non_snake_case)]
    pub fn public_keys(&self, crs: &Crs) -> Vec<ReceiverPublicKey> {
        self.r
            .iter()
            .zip(self.b.bits())
            .map(|(r_i, b_i)| {
                let (G, H) = crs.branch(b_i);
                ReceiverPublicKey {
                    P: CoefficientCommitment::new(G * r_i),
                    Q: CoefficientCommitment::new(H * r_i),
                }
            })
            .collect()
    }

    /// Step 2.3 of the receiver: recovers the chosen message of every transfer.
    ///
    /// `ciphertexts` is the message received from the sender.
    #[expect(non_snake_case)]
    pub fn decrypt(&self, ciphertexts: &[SenderCiphertext; SECURITY_PARAMETER]) -> ChosenMessages {
        let identity = ProjectivePoint::IDENTITY;
        let mut M = ChosenMessages(vec![identity; SECURITY_PARAMETER].into_boxed_slice());
        let transfers = self.r.iter().zip(self.b.bits()).zip(ciphertexts);
        for (M_i, ((r_i, b_i), ciphertext)) in M.0.iter_mut().zip(transfers) {
            let (U0, U1) = (ciphertext.U0.value(), ciphertext.U1.value());
            let (W0, W1) = (ciphertext.W0.value(), ciphertext.W1.value());
            let U = ProjectivePoint::conditional_select(&U0, &U1, b_i);
            let W = ProjectivePoint::conditional_select(&W0, &W1, b_i);
            // `V` alone unmasks the chosen message.
            let V = Zeroizing::new(U * r_i);
            let V: &ProjectivePoint = &V;
            *M_i = W - V;
        }
        M
    }
}

/// The receiver's output: the chosen message of every transfer.
#[derive(ZeroizeOnDrop)]
pub struct ChosenMessages(Box<[ProjectivePoint]>);

impl_secret_debug!(ChosenMessages);

impl ChosenMessages {
    pub fn as_slice(&self) -> &[ProjectivePoint] {
        &self.0
    }
}

// The batch has one transfer per choice bit.
const _: () = assert!(BitVector::BITS == SECURITY_PARAMETER);

/// A vector of secret scalars, one per bit of a [`BitVector`].
#[derive(ZeroizeOnDrop)]
struct ScalarVector(Box<[Scalar; BitVector::BITS]>);

impl ScalarVector {
    fn random_nonzero(rng: &mut impl CryptoRng) -> Self {
        // Filling the box in place keeps the scalars at one address.
        let mut scalars = Self(Box::new([Scalar::ZERO; BitVector::BITS]));
        for scalar in scalars.0.as_mut_slice() {
            *scalar = frost_core::random_nonzero::<Secp256K1Sha256, _>(rng);
        }
        scalars
    }

    fn iter(&self) -> impl Iterator<Item = &Scalar> {
        self.0.iter()
    }
}

/// The receiver's message `(P, Q)` for one transfer. Deserialization rejects
/// the identity.
#[derive(Serialize, Deserialize)]
#[expect(non_snake_case)]
pub struct ReceiverPublicKey {
    pub(super) P: CoefficientCommitment,
    pub(super) Q: CoefficientCommitment,
}
