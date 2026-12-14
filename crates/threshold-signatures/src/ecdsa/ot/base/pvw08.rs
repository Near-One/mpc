//! Batched OT from the DDH dual-mode cryptosystem of
//! \[[PVW08](https://eprint.iacr.org/2007/348)\], in messy mode.
//!
//! The protocol is specified in `docs/ecdsa/pvw08.md`.

mod crs;
mod receiver;
mod sender;

pub use crs::Crs;
pub use receiver::{ChosenMessages, ReceiverPublicKey, ReceiverSecrets};
pub use sender::SenderCiphertext;

use rand_core::CryptoRng;
use serde::Deserialize;

use crate::{
    crypto::constants::SECURITY_PARAMETER,
    ecdsa::{ProjectivePoint, ot::bits::BitVector},
    errors::ProtocolError,
    protocol::internal::PrivateChannel,
};

/// A received message: one item per transfer. Deserialization rejects any
/// other number of items.
#[derive(Deserialize)]
#[serde(try_from = "Vec<T>")]
struct Batch<T>(Box<[T; SECURITY_PARAMETER]>);

impl<T> TryFrom<Vec<T>> for Batch<T> {
    type Error = String;

    fn try_from(items: Vec<T>) -> Result<Self, Self::Error> {
        let actual = items.len();
        let items = items
            .try_into()
            .map_err(|_| format!("expected {SECURITY_PARAMETER} items, got {actual}"))?;
        Ok(Self(items))
    }
}

/// Runs the receiver on one choice bit per transfer and returns the chosen
/// message of every transfer.
///
/// `crs` is the string of this pair of parties. It may serve many runs.
pub async fn batch_ot_receiver(
    mut chan: PrivateChannel,
    crs: &Crs,
    choices: &BitVector,
    rng: &mut impl CryptoRng,
) -> Result<ChosenMessages, ProtocolError> {
    // Step 1.1
    let secrets = ReceiverSecrets::new(choices, rng);

    // Step 1.2
    let public_keys = secrets.public_keys(crs);

    // Step 1.3
    let wait0 = chan.next_waitpoint();
    chan.send(wait0, &public_keys)?;

    // Steps 2.1 and 2.2
    let wait1 = chan.next_waitpoint();
    let ciphertexts: Batch<SenderCiphertext> = chan.recv(wait1).await?;

    // Step 2.3
    Ok(secrets.decrypt(&ciphertexts.0))
}

/// Runs the sender on the two messages of every transfer.
///
/// `crs` is the string of this pair of parties. It may serve many runs.
pub async fn batch_ot_sender(
    mut chan: PrivateChannel,
    crs: &Crs,
    messages: &[[ProjectivePoint; 2]; SECURITY_PARAMETER],
    rng: &mut impl CryptoRng,
) -> Result<(), ProtocolError> {
    // Steps 1.4 and 1.5
    // Deserialization rejects the identity.
    let wait0 = chan.next_waitpoint();
    let public_keys: Batch<ReceiverPublicKey> = chan.recv(wait0).await?;

    // Step 1.6
    let masks = sender::Masks::sample(crs, &public_keys.0, rng);

    // Step 1.7
    let ciphertexts = sender::mask_messages(&masks, messages);

    // Step 1.8
    let wait1 = chan.next_waitpoint();
    chan.send(wait1, &ciphertexts)?;
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod test {
    use std::sync::LazyLock;

    use rand::SeedableRng;
    use rstest::rstest;
    use serde::{Serialize, de::DeserializeOwned};
    use subtle::ConditionallySelectable;

    use super::*;
    use crate::{
        crypto::{hash, session_id::SessionId},
        ecdsa::ot::test,
        test_utils::MockCryptoRng,
    };

    const SENDER: u32 = 0;
    const RECEIVER: u32 = 1;

    fn session_id(label: &str) -> SessionId {
        hash::hash(&label).unwrap().into()
    }

    static CRS: LazyLock<Crs> = LazyLock::new(|| {
        Crs::derive(&session_id("session"), SENDER.into(), RECEIVER.into()).unwrap()
    });

    /// The two messages of an honest run: the public keys and the ciphertexts.
    fn wire_messages() -> (Batch<ReceiverPublicKey>, Vec<SenderCiphertext>) {
        let mut rng = MockCryptoRng::seed_from_u64(42);
        let secrets = ReceiverSecrets::new(&BitVector::random(&mut rng), &mut rng);
        let messages = test::random_pvw08_messages(&mut rng);
        let public_keys = Batch::try_from(secrets.public_keys(&CRS)).unwrap();
        let masks = sender::Masks::sample(&CRS, &public_keys.0, &mut rng);
        let ciphertexts = sender::mask_messages(&masks, &messages);
        (public_keys, ciphertexts)
    }

    /// Decodes `batch` after zeroing the first point of its first item.
    fn decode_with_a_malformed_point<T>(batch: &[T]) -> Option<String>
    where
        T: Serialize + DeserializeOwned,
    {
        let bytes = rmp_serde::to_vec(batch).unwrap();
        let mut items: Vec<Vec<Vec<u8>>> = rmp_serde::from_slice(&bytes).unwrap();
        items[0][0].fill(0);
        let bytes = rmp_serde::to_vec(&items).unwrap();
        let result = rmp_serde::from_slice::<Batch<T>>(&bytes);
        result.err().map(|error| error.to_string())
    }

    #[test]
    fn batch_ot__should_output_the_chosen_messages() {
        // Given
        let sid = session_id("session");

        // When
        let (messages, choices, output) = test::run_pvw08_batch_ot(sid, sid).unwrap();

        // Then
        let expected: Vec<_> = messages
            .iter()
            .zip(choices.bits())
            .map(|([m0, m1], choice)| ProjectivePoint::conditional_select(m0, m1, choice))
            .collect();
        assert_eq!(output.as_slice(), expected);
    }

    #[test]
    fn batch_ot__should_output_none_of_the_messages_when_the_sids_differ() {
        // Given
        let sender_sid = session_id("session");
        let receiver_sid = session_id("another session");

        // When
        let (messages, _, output) = test::run_pvw08_batch_ot(sender_sid, receiver_sid).unwrap();

        // Then
        let leaked: Vec<_> = output
            .as_slice()
            .iter()
            .zip(&messages)
            .filter(|(message, pair)| pair.contains(message))
            .collect();
        assert_eq!(leaked, vec![]);
    }

    #[test]
    fn pvw08__should_match_snapshot() {
        // Given
        let (public_keys, ciphertexts) = wire_messages();

        // When
        let digest = hash::hash(&(public_keys.0.as_slice(), ciphertexts)).unwrap();

        // Then
        insta::assert_snapshot!(hex::encode(digest));
    }

    #[test]
    fn batch__should_fail_to_deserialize_with_a_malformed_point() {
        // Given
        let (public_keys, ciphertexts) = wire_messages();

        // When
        let errors = [
            decode_with_a_malformed_point(public_keys.0.as_slice()),
            decode_with_a_malformed_point(&ciphertexts),
        ];

        // Then
        let malformed = Some("Malformed group element encoding.".to_string());
        assert_eq!(errors, [malformed.clone(), malformed]);
    }

    #[rstest]
    #[case::too_short(SECURITY_PARAMETER - 1)]
    #[case::too_long(SECURITY_PARAMETER + 1)]
    fn batch__should_fail_to_deserialize_with_the_wrong_length(#[case] length: usize) {
        // Given
        let bytes = rmp_serde::to_vec(&vec![0u8; length]).unwrap();

        // When
        let result = rmp_serde::from_slice::<Batch<u8>>(&bytes);

        // Then
        let error = result.err().map(|error| error.to_string());
        let expected = format!("expected {SECURITY_PARAMETER} items, got {length}");
        assert_eq!(error, Some(expected));
    }
}
