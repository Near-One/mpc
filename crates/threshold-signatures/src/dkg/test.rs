use super::hash;
use crate::DKG_MAX_INCOMING_BUFFER_ENTRIES;
use crate::crypto::ciphersuite::Ciphersuite;
use crate::crypto::hash::{DomainSeparator, HashOutput};
use crate::crypto::polynomials::Polynomial;
use crate::crypto::session_id::SessionId;
use crate::errors::InitializationError;
use crate::participants::{Participant, ParticipantList, ParticipantMap};
use crate::test_utils::MockCryptoRng;
use crate::test_utils::{self, GenOutput, GenProtocol};
use crate::{DkgOutput, KeygenOutput, ReconstructionThreshold};
use frost_core::keys::VerifiableSecretSharingCommitment;
use frost_core::{Field, Group};
use rand_core::{CryptoRng, SeedableRng};
use rstest::rstest;
use zeroize::Zeroizing;

#[test]
fn test_domain_separate_hash() {
    let mut cnt = DomainSeparator::new();
    let participants_1 = test_utils::generate_participants(3);
    let participants_2 = test_utils::generate_participants(3);
    let hash_1 = hash::domain_separate_hash(&mut cnt.clone(), &participants_1);
    let hash_2 = hash::domain_separate_hash(&mut cnt, &participants_2);
    assert_eq!(hash_1, hash_2);
    // incremented
    let hash_2 = hash::domain_separate_hash(&mut cnt, &participants_2);
    assert_ne!(hash_1, hash_2);
}

fn compute_private_key<C: Ciphersuite>(
    keygen_result: &GenOutput<C>,
) -> <<C::Group as Group>::Field as Field>::Scalar {
    let participants = keygen_result.iter().map(|p| p.0).collect::<Vec<_>>();
    let shares = keygen_result
        .iter()
        .map(|r| r.1.private_share.to_scalar())
        .collect::<Vec<_>>();

    let p_list = ParticipantList::new(&participants).unwrap();
    let mut x = <<C::Group as Group>::Field>::zero();
    for i in 0..participants.len() {
        x = x + p_list.lagrange::<C>(participants[i]).unwrap() * shares[i];
    }
    x
}

pub fn test_keygen<C: Ciphersuite, R: CryptoRng + SeedableRng + Send + 'static>(
    participants: &[Participant],
    threshold: impl Into<ReconstructionThreshold> + Copy + Send + 'static,
    rng: &mut R,
) -> Vec<(Participant, KeygenOutput<C>)>
where
    <C::Group as Group>::Element: std::fmt::Debug,
{
    let result = test_utils::run_keygen::<C, R>(participants, threshold, rng);
    assert_eq!(result.len(), participants.len());
    test_utils::assert_public_key_invariant(&result);

    let pub_key = result[0].1.public_key.to_element();
    let x = compute_private_key(&result);
    assert_eq!(<C::Group as Group>::generator() * x, pub_key);
    result
}

pub fn keygen__should_fail_if_threshold_is_below_limit<
    C: Ciphersuite,
    R: CryptoRng + SeedableRng + Send + 'static,
>(
    rng: &mut R,
) where
    <C::Group as Group>::Element: std::fmt::Debug,
{
    let threshold = 1;
    let participants = test_utils::generate_participants(2);

    let rng_keygen = R::seed_from_u64(rng.next_u64());
    let result = crate::keygen::<C, _, _>(&participants, participants[0], threshold, rng_keygen);

    assert_eq!(
        result.err().unwrap(),
        InitializationError::ThresholdTooSmall { threshold, min: 2 }
    );

    // this threshold should work correctly
    test_keygen::<C, _>(&participants, 2, rng);
}

pub fn test_refresh<C: Ciphersuite, R: CryptoRng + SeedableRng + Send + 'static>(
    participants: &[Participant],
    threshold: impl Into<ReconstructionThreshold> + Copy + Send + 'static,
    rng: &mut R,
) -> Vec<(Participant, KeygenOutput<C>)>
where
    <C::Group as Group>::Element: std::fmt::Debug,
{
    let result0 = test_utils::run_keygen::<C, R>(participants, threshold, rng);
    test_utils::assert_public_key_invariant(&result0);
    let pub_key0 = result0[0].1.public_key.to_element();

    let result1 = test_utils::run_refresh(participants, &result0, threshold, rng);
    test_utils::assert_public_key_invariant(&result1);
    let x1 = compute_private_key(&result1);

    assert_eq!(<C::Group as Group>::generator() * x1, pub_key0);
    result1
}

pub fn test_reshare<C: Ciphersuite, R: CryptoRng + SeedableRng + Send + 'static>(
    participants: &[Participant],
    threshold0: impl Into<ReconstructionThreshold> + Copy + Send + 'static,
    threshold1: impl Into<ReconstructionThreshold> + Copy + Send + 'static,
    rng: &mut R,
) -> Vec<(Participant, KeygenOutput<C>)>
where
    <C::Group as Group>::Element: std::fmt::Debug,
{
    let result0 = test_utils::run_keygen::<C, R>(participants, threshold0, rng);
    test_utils::assert_public_key_invariant(&result0);

    let pub_key0 = result0[0].1.public_key;

    let mut new_participant = participants.to_vec();
    new_participant.push(Participant::from(31u32));
    let result1 = test_utils::run_reshare(
        participants,
        &pub_key0,
        &result0,
        threshold0,
        threshold1,
        &new_participant,
        rng,
    );
    test_utils::assert_public_key_invariant(&result1);

    let x1 = compute_private_key(&result1);

    assert_eq!(<C::Group as Group>::generator() * x1, pub_key0.to_element());
    result1
}

pub fn reshare__should_fail_if_threshold_is_below_limit<
    C: Ciphersuite,
    R: CryptoRng + SeedableRng + Send + 'static,
>(
    rng: &mut R,
) where
    <C::Group as Group>::Element: std::fmt::Debug,
{
    let participants = test_utils::generate_participants(2);
    let threshold0 = 2;
    let threshold1 = 1;

    let mut rng_keygen = R::seed_from_u64(rng.next_u64());
    let result0 = test_utils::run_keygen(&participants, threshold0, &mut rng_keygen);

    let pub_key = result0[0].1.public_key;

    let rng_reshare = R::seed_from_u64(rng.next_u64());
    let result = crate::reshare::<C, _, _, _>(
        &participants,
        threshold0,
        None,
        pub_key,
        &participants,
        threshold1,
        participants[0],
        rng_reshare,
    );

    assert_eq!(
        result.err().unwrap(),
        InitializationError::ThresholdTooSmall {
            threshold: threshold1,
            min: 2
        }
    );

    // These threshold parameters should work correctly
    test_reshare::<C, _>(&participants, 2, 2, rng);
}

type Suite = frost_ed25519::Ed25519Sha512;
type DkgProtocols = GenProtocol<DkgOutput<Suite>>;

const TRANSCRIPT_TEST_THRESHOLD: usize = 3;

fn next_rng<R: CryptoRng + SeedableRng>(rng: &mut R) -> R {
    R::seed_from_u64(rng.next_u64())
}

fn keygen_protocols(rng: &mut MockCryptoRng) -> DkgProtocols {
    let participants = test_utils::generate_participants(4);
    let mut protocols: DkgProtocols = Vec::with_capacity(participants.len());
    for p in &participants {
        let protocol = crate::keygen::<Suite, _, _>(
            &participants,
            *p,
            TRANSCRIPT_TEST_THRESHOLD,
            next_rng(rng),
        )
        .unwrap();
        protocols.push((*p, Box::new(protocol)));
    }
    protocols
}

fn reshare_with_new_joiner_protocols(rng: &mut MockCryptoRng) -> DkgProtocols {
    let old_participants = test_utils::generate_participants(4);
    let keys =
        test_utils::run_keygen::<Suite, _>(&old_participants, TRANSCRIPT_TEST_THRESHOLD, rng);
    let public_key = keys[0].1.public_key;
    let mut new_participants = old_participants.clone();
    new_participants.push(Participant::from(31u32));
    let mut protocols: DkgProtocols = Vec::with_capacity(new_participants.len());
    for p in &new_participants {
        let old_share = keys
            .iter()
            .find(|(old_p, _)| old_p == p)
            .map(|(_, key)| Zeroizing::new(key.private_share));
        let protocol = crate::reshare::<Suite, _, _, _>(
            &old_participants,
            TRANSCRIPT_TEST_THRESHOLD,
            old_share,
            public_key,
            &new_participants,
            TRANSCRIPT_TEST_THRESHOLD,
            *p,
            next_rng(rng),
        )
        .unwrap();
        protocols.push((*p, Box::new(protocol)));
    }
    protocols
}

fn refresh_protocols(rng: &mut MockCryptoRng) -> DkgProtocols {
    let participants = test_utils::generate_participants(4);
    let keys = test_utils::run_keygen::<Suite, _>(&participants, TRANSCRIPT_TEST_THRESHOLD, rng);
    let mut protocols: DkgProtocols = Vec::with_capacity(participants.len());
    for (p, key) in &keys {
        let protocol = crate::refresh::<Suite, _, _>(
            Some(Zeroizing::new(key.private_share)),
            key.public_key,
            &participants,
            TRANSCRIPT_TEST_THRESHOLD,
            *p,
            next_rng(rng),
        )
        .unwrap();
        protocols.push((*p, Box::new(protocol)));
    }
    protocols
}

fn transcript_hashes(protocols: DkgProtocols) -> Vec<HashOutput> {
    test_utils::run_protocol(protocols)
        .unwrap()
        .into_iter()
        .map(|(_, output)| output.transcript_hash)
        .collect()
}

#[rstest]
#[case::keygen(keygen_protocols)]
#[case::reshare_with_new_joiner(reshare_with_new_joiner_protocols)]
#[case::refresh(refresh_protocols)]
fn dkg__should_output_the_same_transcript_hash_for_all_participants(
    #[case] build_protocols: fn(&mut MockCryptoRng) -> DkgProtocols,
) {
    // Given
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let protocols = build_protocols(&mut rng);
    let num_participants = protocols.len();

    // When
    let hashes = transcript_hashes(protocols);

    // Then
    assert_eq!(hashes, vec![hashes[0]; num_participants]);
}

#[test]
fn keygen__should_output_different_transcript_hashes_for_different_runs() {
    // Given
    let first_run = keygen_protocols(&mut MockCryptoRng::seed_from_u64(42));
    let second_run = keygen_protocols(&mut MockCryptoRng::seed_from_u64(43));

    // When
    let first = transcript_hashes(first_run);
    let second = transcript_hashes(second_run);

    // Then
    assert_ne!(first[0], second[0]);
}

fn random_commitment(rng: &mut MockCryptoRng) -> VerifiableSecretSharingCommitment<Suite> {
    let polynomial =
        Polynomial::<Suite>::generate_polynomial(None, TRANSCRIPT_TEST_THRESHOLD - 1, rng).unwrap();
    let commitment = super::generate_coefficient_commitment(&polynomial).unwrap();
    VerifiableSecretSharingCommitment::new(commitment.get_coefficients())
}

#[test]
fn transcript_hash__should_differ_when_one_commitment_differs_in_the_same_session() {
    // Given
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let participants = test_utils::generate_participants(4);
    let participant_list = ParticipantList::new(&participants).unwrap();
    let session_id: SessionId = hash::hash(&"session").unwrap().into();
    let commitments: Vec<_> = participants
        .iter()
        .map(|_| random_commitment(&mut rng))
        .collect();

    let mut honest_view = ParticipantMap::new(&participant_list);
    let mut split_view = ParticipantMap::new(&participant_list);
    for (p, commitment) in participants.iter().zip(&commitments) {
        honest_view.put(*p, (commitment.clone(), None));
        // The last participant shows a different commitment in the split view.
        let seen = if p == participants.last().unwrap() {
            random_commitment(&mut rng)
        } else {
            commitment.clone()
        };
        split_view.put(*p, (seen, None));
    }

    // When
    let honest_hash =
        super::transcript_hash(&mut DomainSeparator::new(), &session_id, &honest_view).unwrap();
    let split_hash =
        super::transcript_hash(&mut DomainSeparator::new(), &session_id, &split_view).unwrap();

    // Then
    assert_ne!(honest_hash, split_hash);
}

#[rstest]
#[case(3, 2)]
#[case(5, 3)]
#[case(10, 4)]
fn test_keygen_buffer_entries(#[case] num_participants: usize, #[case] threshold: usize) {
    // Given
    let participants = test_utils::generate_participants(num_participants);
    let mut rng = MockCryptoRng::seed_from_u64(42);

    // When + Then
    test_utils::assert_buffer_capacity(
        &participants,
        &mut rng,
        |comms, _p_list, p, rng_p| {
            let participant_list =
                super::assert_key_invariants(&participants, p, threshold).unwrap();
            super::do_keygen::<frost_ed25519::Ed25519Sha512>(
                comms.shared_channel(),
                participant_list,
                p,
                threshold,
                rng_p,
            )
        },
        |_| DKG_MAX_INCOMING_BUFFER_ENTRIES,
    );
}

#[rstest]
#[case(5, 2, 3)]
#[case(10, 4, 5)]
fn test_reshare_buffer_entries(
    #[case] num_participants: usize,
    #[case] old_threshold: usize,
    #[case] new_threshold: usize,
) {
    type C = frost_ed25519::Ed25519Sha512;

    // Given
    let participants = test_utils::generate_participants(num_participants);
    let mut rng = MockCryptoRng::seed_from_u64(42);
    let keygen_result =
        test_utils::run_keygen::<C, MockCryptoRng>(&participants, old_threshold, &mut rng);
    let old_public_key = keygen_result[0].1.public_key;

    let mut new_participants = participants.clone();
    new_participants.push(Participant::from(31u32));

    let (protocols, comms_refs) =
        test_utils::build_buffer_test(&new_participants, &mut rng, |comms, _p_list, p, rng_p| {
            let old_signing_key = keygen_result
                .iter()
                .find(|(kp, _)| *kp == p)
                .map(|(_, ko)| ko.private_share);
            let (participant_list, old_participant_list) =
                super::assert_reshare_keys_invariants::<C>(
                    &new_participants,
                    p,
                    new_threshold,
                    old_signing_key.as_ref(),
                    old_threshold,
                    &participants,
                )
                .unwrap();
            super::do_reshare::<C>(
                comms.shared_channel(),
                participant_list,
                p,
                new_threshold,
                old_signing_key.map(Zeroizing::new),
                old_public_key,
                old_participant_list,
                rng_p,
            )
        });
    // When + Then
    test_utils::run_and_assert_buffer_entries(protocols, &comms_refs, |_| {
        DKG_MAX_INCOMING_BUFFER_ENTRIES
    });
}
