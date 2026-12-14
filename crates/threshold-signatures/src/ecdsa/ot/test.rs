use std::array;

use rand::SeedableRng;
use rand_core::{CryptoRng, Rng};

use super::base::co15::BatchRandomOTOutputSender;
use super::base::pvw08::{self, ChosenMessages, Crs};
use super::bits::{BitVector, SquareBitMatrix};

use crate::test_utils::MockCryptoRng;

use crate::crypto::{constants::SECURITY_PARAMETER, session_id::SessionId};
use crate::ecdsa::{Field, ProjectivePoint, Secp256K1ScalarField};
use crate::errors::ProtocolError;
use crate::participants::Participant;
use crate::protocol::internal::{self, Comms};
use crate::test_utils;

/// Run the batch random OT protocol between two parties.
pub fn run_batch_random_ot()
-> Result<(BatchRandomOTOutputSender, (BitVector, SquareBitMatrix)), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let s = Participant::from(0u32);
    let r = Participant::from(1u32);
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);

    test_utils::run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s.clone(), {
            let y = super::base::co15::batch_random_ot_sender_helper(&mut rng);
            let chan = comms_s.private_channel(s, r);
            async move { super::base::co15::batch_random_ot_sender(chan, &y).await }
        }),
        &mut internal::make_protocol(comms_r.clone(), {
            let (delta, x) = super::base::co15::batch_random_ot_receiver_random_helper(&mut rng);
            let chan = comms_r.private_channel(r, s);
            async move {
                let k = super::base::co15::batch_random_ot_receiver(chan, &delta, &x).await?;
                Ok((delta, k))
            }
        }),
    )
}

pub type Pvw08Messages = [[ProjectivePoint; 2]; SECURITY_PARAMETER];

/// Samples the sender's two messages of every transfer.
pub fn random_pvw08_messages(rng: &mut impl CryptoRng) -> Pvw08Messages {
    let mut point = || ProjectivePoint::GENERATOR * Secp256K1ScalarField::random(rng);
    array::from_fn(|_| [point(), point()])
}

/// Run the PVW08 batch OT protocol between two parties, each with the string
/// of its own session identifier. Returns the sender's messages, the
/// receiver's choice bits and the receiver's output.
pub fn run_pvw08_batch_ot(
    sender_sid: SessionId,
    receiver_sid: SessionId,
) -> Result<(Pvw08Messages, BitVector, ChosenMessages), ProtocolError> {
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let s = Participant::from(0u32);
    let r = Participant::from(1u32);
    let comms_s = Comms::with_buffer_capacity(usize::MAX);
    let comms_r = Comms::with_buffer_capacity(usize::MAX);

    let messages = random_pvw08_messages(&mut rng);
    let choices = BitVector::random(&mut rng);
    let mut rng_s = MockCryptoRng::seed_from_u64(rng.next_u64());
    let mut rng_r = MockCryptoRng::seed_from_u64(rng.next_u64());

    let crs_s = Crs::derive(&sender_sid, s, r)?;
    let crs_r = Crs::derive(&receiver_sid, s, r)?;
    let chan_s = comms_s.private_channel(s, r);
    let chan_r = comms_r.private_channel(r, s);
    let sender = async move { pvw08::batch_ot_sender(chan_s, &crs_s, &messages, &mut rng_s).await };
    let receiver =
        async move { pvw08::batch_ot_receiver(chan_r, &crs_r, &choices, &mut rng_r).await };

    let ((), output) = test_utils::run_two_party_protocol(
        s,
        r,
        &mut internal::make_protocol(comms_s, sender),
        &mut internal::make_protocol(comms_r, receiver),
    )?;
    Ok((messages, choices, output))
}
