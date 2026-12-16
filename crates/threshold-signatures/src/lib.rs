#[macro_use]
mod macros;

pub mod confidential_key_derivation;
pub mod ecdsa;
pub mod errors;
pub mod frost;
pub mod participants;
pub mod protocol;
#[cfg(feature = "test-utils")]
pub mod test_utils;

mod crypto;
mod dkg;
mod thresholds;

// TODO: We should probably no expose the full modules, but only the types
// that make sense for our library
pub use blstrs;
pub use frost_core;
pub use frost_ed25519;
pub use frost_secp256k1;

pub use crypto::ciphersuite::Ciphersuite;
pub use crypto::hash::HashOutput;
pub use crypto::session_id::SessionId;
pub use participants::ParticipantList;
// For benchmark
pub use crypto::polynomials::{
    batch_compute_lagrange_coefficients, batch_invert, compute_lagrange_coefficient,
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::errors::InitializationError;
use crate::participants::Participant;
use crate::protocol::Protocol;
use crate::protocol::internal::{self, Comms};
pub use crate::thresholds::{MaxMalicious, ReconstructionThreshold};
use rand_core::CryptoRng;
use std::marker::Send;

use frost_core::serialization::SerializableScalar;
use frost_core::{Group, VerifyingKey, keys::SigningShare};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

pub type Scalar<C> = frost_core::Scalar<C>;
pub type Element<C> = frost_core::Element<C>;

/// Output of the keygen, reshare and refresh protocols.
pub struct DkgOutput<C: Ciphersuite> {
    pub keygen_output: KeygenOutput<C>,
    /// Hash of the session id and of every broadcast commitment and proof.
    /// Callers must check that all participants output the same value.
    /// A mismatch reveals a split view, possible above `MaxFaulty` malicious participants.
    pub transcript_hash: HashOutput,
}

#[derive(Clone, Deserialize, Serialize, ZeroizeOnDrop)]
#[serde(bound = "C: Ciphersuite")]
/// Generic type of key pairs
pub struct KeygenOutput<C: Ciphersuite> {
    pub private_share: SigningShare<C>,
    #[zeroize(skip)]
    pub public_key: VerifyingKey<C>,
}

impl<C: Ciphersuite> PartialEq for KeygenOutput<C>
where
    Scalar<C>: ConstantTimeEq,
{
    fn eq(&self, other: &Self) -> bool {
        self.public_key == other.public_key
            && bool::from(
                self.private_share
                    .to_scalar()
                    .ct_eq(&other.private_share.to_scalar()),
            )
    }
}

impl<C: Ciphersuite> Eq for KeygenOutput<C> where Scalar<C>: ConstantTimeEq {}

impl_secret_debug!({C: Ciphersuite} KeygenOutput<C> { show: [public_key], redact: [private_share] });

/// This is a necessary element to be able to derive different keys
/// from signing shares.
/// We do not bind the user with the way to compute the inner scalar of the tweak
#[derive(Copy, Clone, Deserialize, Serialize, Eq, PartialEq)]
#[serde(bound = "C: Ciphersuite")]
pub struct Tweak<C: Ciphersuite>(SerializableScalar<C>);

impl<C: Ciphersuite> Tweak<C> {
    pub fn new(tweak: Scalar<C>) -> Self {
        Self(SerializableScalar(tweak))
    }

    /// Outputs the inner value of the tweak
    pub fn value(&self) -> Scalar<C> {
        self.0.0
    }

    /// Derives the signing share as x + tweak
    pub fn derive_signing_share(&self, private_share: &SigningShare<C>) -> SigningShare<C> {
        let derived_share = private_share.to_scalar() + self.value();
        SigningShare::new(derived_share)
    }

    /// Derives the verifying key as X + tweak . G
    pub fn derive_verifying_key(&self, public_key: &VerifyingKey<C>) -> VerifyingKey<C> {
        let derived_share = public_key.to_element() + C::Group::generator() * self.value();
        VerifyingKey::new(derived_share)
    }
}

/// Maximum incoming buffer entries for keygen, reshare, and refresh protocols.
pub(crate) const DKG_MAX_INCOMING_BUFFER_ENTRIES: usize = 5;

/// Generic key generation function agnostic of the curve
pub fn keygen<C, T, R>(
    participants: &[Participant],
    me: Participant,
    threshold: T,
    rng: R,
) -> Result<impl Protocol<Output = DkgOutput<C>> + use<C, T, R>, InitializationError>
where
    C: Ciphersuite,
    T: Into<ReconstructionThreshold> + Send + Copy + 'static,
    R: CryptoRng + Send + 'static,
{
    let comms = Comms::with_buffer_capacity(DKG_MAX_INCOMING_BUFFER_ENTRIES);
    let participants = dkg::assert_key_invariants(participants, me, threshold)?;
    let fut = dkg::do_keygen::<C>(comms.shared_channel(), participants, me, threshold, rng);
    Ok(internal::make_protocol(comms, fut))
}

/// Performs the key reshare protocol
#[allow(clippy::too_many_arguments)]
pub fn reshare<C, OT, NT, R>(
    old_participants: &[Participant],
    old_threshold: OT,
    old_signing_key: Option<Zeroizing<SigningShare<C>>>,
    old_public_key: VerifyingKey<C>,
    new_participants: &[Participant],
    new_threshold: NT,
    me: Participant,
    rng: R,
) -> Result<impl Protocol<Output = DkgOutput<C>> + use<C, OT, NT, R>, InitializationError>
where
    C: Ciphersuite,
    OT: Into<ReconstructionThreshold> + Send + 'static,
    NT: Into<ReconstructionThreshold> + Copy + Send + 'static,
    R: CryptoRng + Send + 'static,
{
    let comms = Comms::with_buffer_capacity(DKG_MAX_INCOMING_BUFFER_ENTRIES);
    let threshold = new_threshold;
    let (participants, old_participants) = dkg::assert_reshare_keys_invariants::<C>(
        new_participants,
        me,
        threshold,
        old_signing_key.as_deref(),
        old_threshold,
        old_participants,
    )?;
    let fut = dkg::do_reshare(
        comms.shared_channel(),
        participants,
        me,
        threshold,
        old_signing_key,
        old_public_key,
        old_participants,
        rng,
    );
    Ok(internal::make_protocol(comms, fut))
}

/// Performs the refresh protocol
pub fn refresh<C, T, R>(
    old_signing_key: Option<Zeroizing<SigningShare<C>>>,
    old_public_key: VerifyingKey<C>,
    old_participants: &[Participant],
    old_threshold: T,
    me: Participant,
    rng: R,
) -> Result<impl Protocol<Output = DkgOutput<C>> + use<C, T, R>, InitializationError>
where
    C: Ciphersuite,
    T: Into<ReconstructionThreshold> + Copy + Send + 'static,
    R: CryptoRng + Send + 'static,
{
    if old_signing_key.is_none() {
        return Err(InitializationError::BadParameters(format!(
            "The participant {me:?} is running refresh without an old share",
        )));
    }
    let comms = Comms::with_buffer_capacity(DKG_MAX_INCOMING_BUFFER_ENTRIES);
    // NOTE: this equality must be kept, as changing the threshold during `key refresh`
    // might lead to insecure scenarios. For more information see https://github.com/ZcashFoundation/frost/security/advisories/GHSA-wgq8-vr6r-mqxm
    let threshold = old_threshold;
    let (participants, old_participants) = dkg::assert_reshare_keys_invariants::<C>(
        old_participants,
        me,
        threshold,
        old_signing_key.as_deref(),
        threshold,
        old_participants,
    )?;
    let fut = dkg::do_reshare(
        comms.shared_channel(),
        participants,
        me,
        threshold,
        old_signing_key,
        old_public_key,
        old_participants,
        rng,
    );
    Ok(internal::make_protocol(comms, fut))
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use elliptic_curve::{Field, Group};
    use frost_core::{VerifyingKey, keys::SigningShare};
    use rand::SeedableRng;
    use rmp_serde::config::BytesMode;
    use rstest::rstest;

    use crate::confidential_key_derivation::{BLS12381SHA256, ElementG2, KeygenOutput, Scalar};
    use crate::ecdsa::Secp256K1Sha256;
    use crate::frost::eddsa::Ed25519Sha512;
    use crate::participants::Participant;
    use crate::test_utils::{self, GenOutput, MockCryptoRng};
    use crate::{Ciphersuite, dkg};

    fn bls_keygen_output(private_share: Scalar, public_key: Scalar) -> KeygenOutput {
        KeygenOutput {
            private_share: SigningShare::new(private_share),
            public_key: VerifyingKey::new(ElementG2::generator() * public_key),
        }
    }

    #[test]
    fn keygen_output_eq__should_accept_identical_outputs() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let a = bls_keygen_output(x, x);
        let b = bls_keygen_output(x, x);

        // When
        let is_equal = a == b;

        // Then
        assert!(is_equal);
    }

    #[test]
    fn keygen_output_eq__should_reject_different_private_shares() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let y = Scalar::random(&mut rng);
        let a = bls_keygen_output(x, x);
        let b = bls_keygen_output(y, x);

        // When
        let is_equal = a == b;

        // Then
        assert!(!is_equal);
    }

    #[test]
    fn keygen_output_eq__should_reject_different_public_keys() {
        // Given
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let x = Scalar::random(&mut rng);
        let y = Scalar::random(&mut rng);
        let a = bls_keygen_output(x, x);
        let b = bls_keygen_output(x, y);

        // When
        let is_equal = a == b;

        // Then
        assert!(!is_equal);
    }

    #[rstest]
    #[case::one_node(&[0])]
    #[case::two_nodes(&[0, 2])]
    #[case::all_nodes(&[0, 1, 2, 3])]
    fn keygen__should_produce_the_same_keys_when_some_nodes_use_normal_rmp_serde_bytes_mode<C>(
        #[case] normal_bytes_mode_nodes: &[usize],
        #[values(
            test_utils::run_keygen::<Secp256K1Sha256, _>,
            test_utils::run_keygen::<Ed25519Sha512, _>,
            test_utils::run_keygen::<BLS12381SHA256, _>
        )]
        run_default_keygen: fn(&[Participant], usize, &mut MockCryptoRng) -> GenOutput<C>,
    ) where
        C: Ciphersuite,
        crate::Scalar<C>: super::ConstantTimeEq,
    {
        // Given
        let participants = test_utils::generate_participants(4);
        let normal_bytes_mode_nodes: Vec<Participant> = normal_bytes_mode_nodes
            .iter()
            .map(|&i| participants[i])
            .collect();
        let threshold = 3;
        let expected = run_default_keygen(
            &participants,
            threshold,
            &mut MockCryptoRng::seed_from_u64(42),
        );
        let (protocols, _) = test_utils::build_buffer_test(
            &participants,
            &mut MockCryptoRng::seed_from_u64(42),
            |comms, participant_list, me, rng| {
                let comms = if normal_bytes_mode_nodes.contains(&me) {
                    comms.clone().with_bytes_mode(BytesMode::Normal)
                } else {
                    comms.clone()
                };
                dkg::do_keygen::<C>(comms.shared_channel(), participant_list, me, threshold, rng)
            },
        );

        // When
        let keys: GenOutput<C> = test_utils::run_protocol(protocols)
            .unwrap()
            .into_iter()
            .map(|(p, output)| (p, output.keygen_output))
            .collect();

        // Then
        assert_eq!(keys, expected);
    }
}
