#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::missing_panics_doc
)]

use std::collections::{BTreeMap, HashMap};

use rand::seq::IndexedRandom as _;
use rand_core::{Rng as _, SeedableRng as _};
use zeroize::Zeroizing;

use threshold_signatures::{
    self, Ciphersuite, DkgOutput, Element, KeygenOutput, ReconstructionThreshold, Scalar,
    errors::ProtocolError,
    frost_core::VerifyingKey,
    participants::Participant,
    protocol::{Action, Protocol},
    test_utils::MockCryptoRng,
};

pub type GenProtocol<C> = Vec<(Participant, Box<dyn Protocol<Output = C>>)>;

pub fn generate_participants(number: u32) -> Vec<Participant> {
    (0..number).map(Participant::from).collect::<Vec<_>>()
}

pub fn choose_coordinator_at_random(
    participants: &[Participant],
    rng: &mut MockCryptoRng,
) -> Participant {
    *participants
        .choose(rng)
        .expect("participants list is not empty")
}

/// Run a protocol to completion, synchronously.
///
/// This works by executing each participant in order.
///
/// The reason this function exists is as a convenient testing utility.
/// In practice each protocol participant is likely running on a different machine,
/// and so orchestrating the protocol would happen differently.
pub fn run_protocol<T>(
    mut ps: Vec<(Participant, Box<dyn Protocol<Output = T>>)>,
) -> Result<Vec<(Participant, T)>, ProtocolError> {
    let indices: HashMap<Participant, usize> =
        ps.iter().enumerate().map(|(i, (p, _))| (*p, i)).collect();

    let size = ps.len();
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        for i in 0..size {
            while {
                let action = ps[i].1.poke()?;
                match action {
                    Action::Wait => false,
                    // Keep poking; a yield needs no executor here.
                    Action::Yield => true,
                    Action::SendMany(m) => {
                        for j in 0..size {
                            if i == j {
                                continue;
                            }
                            let from = ps[i].0;
                            ps[j].1.message(from, m.clone())?;
                        }
                        true
                    }
                    Action::SendPrivate(to, m) => {
                        let from = ps[i].0;
                        ps[indices[&to]].1.message(from, m)?;
                        true
                    }
                    Action::Return(r) => {
                        out.push((ps[i].0, r));
                        false
                    }
                }
            } {}
        }
    }

    Ok(out)
}

#[allow(clippy::missing_panics_doc)]
pub fn run_keygen<C: Ciphersuite>(
    participants: &[Participant],
    threshold: ReconstructionThreshold,
    rng: &mut MockCryptoRng,
) -> BTreeMap<Participant, KeygenOutput<C>>
where
    Element<C>: std::marker::Send,
    Scalar<C>: std::marker::Send,
{
    let protocols: GenProtocol<DkgOutput<C>> = participants
        .iter()
        .map(|p| {
            let rng_p = MockCryptoRng::seed_from_u64(rng.next_u64());
            let protocol: Box<dyn Protocol<Output = DkgOutput<C>>> = Box::new(
                threshold_signatures::keygen::<C, _, _>(participants, *p, threshold, rng_p)
                    .unwrap(),
            );
            (*p, protocol)
        })
        .collect();

    run_protocol(protocols)
        .unwrap()
        .into_iter()
        .map(|(p, output)| (p, output.keygen_output))
        .collect()
}

#[allow(clippy::missing_panics_doc)]
pub fn run_reshare<C: Ciphersuite>(
    participants: &[Participant],
    pub_key: &VerifyingKey<C>,
    keys: &[(Participant, KeygenOutput<C>)],
    old_threshold: ReconstructionThreshold,
    new_threshold: ReconstructionThreshold,
    new_participants: &[Participant],
    rng: &mut MockCryptoRng,
) -> BTreeMap<Participant, KeygenOutput<C>>
where
    Element<C>: Send,
    Scalar<C>: Send,
{
    assert_ne!(new_participants, []);
    let mut setup = vec![];

    for new_participant in new_participants {
        let mut is_break = false;
        for (p, k) in keys {
            if p == new_participant {
                setup.push((*p, (Some(k.private_share), k.public_key)));
                is_break = true;
                break;
            }
        }
        if !is_break {
            setup.push((*new_participant, (None, *pub_key)));
        }
    }

    let protocols: GenProtocol<DkgOutput<C>> = setup
        .iter()
        .map(|(p, out)| {
            let protocol: Box<dyn Protocol<Output = DkgOutput<C>>> = Box::new(
                threshold_signatures::reshare(
                    participants,
                    old_threshold,
                    out.0.map(Zeroizing::new),
                    out.1,
                    new_participants,
                    new_threshold,
                    *p,
                    MockCryptoRng::seed_from_u64(rng.next_u64()),
                )
                .unwrap(),
            );
            (*p, protocol)
        })
        .collect();

    run_protocol(protocols)
        .unwrap()
        .into_iter()
        .map(|(p, output)| (p, output.keygen_output))
        .collect()
}
