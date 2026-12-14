use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use subtle::Choice;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{crs::Crs, receiver::ReceiverPublicKey};
use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{CoefficientCommitment, Field, ProjectivePoint, Scalar, Secp256K1ScalarField},
};

/// The points `[U, V]` of both branches of every transfer. Each `V` masks a
/// message. Moving the box does not copy the points.
#[derive(ZeroizeOnDrop)]
pub struct Masks(Box<[[[ProjectivePoint; 2]; 2]]>);

impl Masks {
    /// Step 1.6 of the sender: samples the points `[U, V]` of both branches of
    /// every transfer, under the receiver's keys.
    #[expect(non_snake_case)]
    pub fn sample(
        crs: &Crs,
        public_keys: &[ReceiverPublicKey; SECURITY_PARAMETER],
        rng: &mut impl CryptoRng,
    ) -> Self {
        let identity = ProjectivePoint::IDENTITY;
        let mut masks = Self(vec![[[identity; 2]; 2]; SECURITY_PARAMETER].into_boxed_slice());
        for (mask, public_key) in masks.0.iter_mut().zip(public_keys) {
            let (P, Q) = (public_key.P.value(), public_key.Q.value());
            let mut branch = |b: u8| {
                let (G, H) = crs.branch(Choice::from(b));
                // Whoever learns `s` and `t` can unmask the message.
                let s = Zeroizing::new(Secp256K1ScalarField::random(rng));
                let t = Zeroizing::new(Secp256K1ScalarField::random(rng));
                // References avoid unwiped copies of the secrets.
                let (s, t): (&Scalar, &Scalar) = (&s, &t);
                [G * s + H * t, P * s + Q * t]
            };
            *mask = [branch(0), branch(1)];
        }
        masks
    }
}

/// Step 1.7 of the sender: masks the two messages of every transfer into the
/// sender's message.
#[expect(non_snake_case)]
pub fn mask_messages(
    masks: &Masks,
    messages: &[[ProjectivePoint; 2]; SECURITY_PARAMETER],
) -> Vec<SenderCiphertext> {
    masks
        .0
        .iter()
        .zip(messages)
        .map(|([[U0, V0], [U1, V1]], [M0, M1])| SenderCiphertext {
            U0: CoefficientCommitment::new(*U0),
            W0: CoefficientCommitment::new(V0 + M0),
            U1: CoefficientCommitment::new(*U1),
            W1: CoefficientCommitment::new(V1 + M1),
        })
        .collect()
}

/// The sender's message `(U_0, W_0, U_1, W_1)` for one transfer.
/// Deserialization rejects the identity.
#[derive(Serialize, Deserialize)]
#[expect(non_snake_case)]
pub struct SenderCiphertext {
    pub(super) U0: CoefficientCommitment,
    pub(super) W0: CoefficientCommitment,
    pub(super) U1: CoefficientCommitment,
    pub(super) W1: CoefficientCommitment,
}
