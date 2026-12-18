//! Governance votes over the participant set and the domain registry.

use crate::dto_mapping::{IntoInterfaceType, TryIntoContractType};
use crate::errors::{Error, InvalidParameters};
use crate::primitives::thresholds::{GovernanceThreshold, ProposedGovernanceThresholdParameters};
use crate::state::ProtocolContractState;
use crate::tee::tee_state::TeeValidationResult;
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::{env, log, near};
use std::time::Duration;

#[near]
impl MpcContract {
    #[expect(rustdoc::private_intra_doc_links)]
    /// Propose new parameters for the MPC network: participants, governance
    /// threshold, and optional per-domain
    /// [`ReconstructionThreshold`](near_mpc_contract_interface::types::ReconstructionThreshold) updates
    /// (empty map keeps the current ones), applied on resharing completion.
    /// Only current participants vote, including those the proposal would remove; accounts it
    /// would add cannot. Once the governance threshold of current participants voted for the exact
    /// same proposal, this will transition the contract into the Resharing state.
    ///
    /// The epoch_id must be equal to 1 plus the current epoch ID (if Running) or prospective epoch
    /// ID (if Resharing). Otherwise the vote is ignored. This is to prevent late transactions from
    /// accidentally voting on outdated proposals.
    ///
    /// Like the other governance voting methods, this must be called directly from the
    /// participant's own NEAR account: [`assert_caller_is_signer()`](MpcContract::assert_caller_is_signer) requires
    /// `signer_account_id == predecessor_account_id`, so calls forwarded through another
    /// contract are rejected.
    #[handle_result]
    pub fn vote_new_parameters(
        &mut self,
        prospective_epoch_id: dtos::EpochId,
        proposal: dtos::ProposedGovernanceThresholdParameters,
    ) -> Result<(), Error> {
        Self::assert_caller_is_signer();
        let proposal: ProposedGovernanceThresholdParameters = proposal.try_into_contract_type()?;
        log!(
            "vote_new_parameters: signer={}, proposal={:?}",
            env::signer_account_id(),
            proposal,
        );

        let tee_upgrade_deadline_duration =
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds);

        let validation_result = self
            .tee_state
            .reverify_participants(proposal.participants(), tee_upgrade_deadline_duration);

        match validation_result {
            TeeValidationResult::Full => {
                if let Some(new_state) = self.protocol_state.vote_new_parameters(
                    prospective_epoch_id,
                    &proposal,
                    &mut self.parameters_votes,
                )? {
                    self.protocol_state = new_state;
                }
                // Without domains the proposal applies directly; drop votes of dropped participants.
                if let ProtocolContractState::Running(state) = &self.protocol_state {
                    let participants = state.parameters.participants();
                    self.add_domains_votes
                        .retain_votes(|p| participants.is_participant(p));
                }
                Ok(())
            }
            TeeValidationResult::Partial {
                participants_with_invalid_attestation,
            } => Err(InvalidParameters::InvalidTeeRemoteAttestation {
                reason: format!(
                    "The following participants have invalid TEE status: {:?}",
                    participants_with_invalid_attestation
                ),
            }
            .into()),
        }
    }

    /// Propose adding a new set of domains for the MPC network.
    /// Once every participant has voted for the exact same proposal, this will transition
    /// the contract into the Initializing state to generate keys for the new domains.
    ///
    /// The specified list of domains must have increasing and contiguous IDs, and the first ID
    /// must be the same as the `next_domain_id` returned by state().
    #[handle_result]
    pub fn vote_add_domains(&mut self, domains: Vec<dtos::DomainConfig>) -> Result<(), Error> {
        Self::assert_caller_is_signer();
        log!(
            "vote_add_domains: signer={}, domains={:?}",
            env::signer_account_id(),
            domains,
        );

        if let Some(new_state) = self
            .protocol_state
            .vote_add_domains(domains, &mut self.add_domains_votes)?
        {
            self.protocol_state = new_state;
            self.parameters_votes.clear();
        }
        Ok(())
    }

    /// Returns the pending `vote_new_parameters` votes, keyed by proposal hash.
    pub fn parameters_votes(&self) -> dtos::GovernanceThresholdParametersVotes {
        (&self.parameters_votes).into_dto_type()
    }

    pub fn add_domains_votes(&self) -> dtos::AddDomainsVotes {
        (&self.add_domains_votes).into_dto_type()
    }
}

impl MpcContract {
    pub(crate) fn threshold(&self) -> Result<GovernanceThreshold, Error> {
        self.protocol_state.threshold()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::api::test_utils::FORWARDER_ACCOUNT_ID;
    use crate::errors::{DomainError, InvalidCandidateSet, InvalidState, InvalidThreshold};
    use crate::primitives::key_state::{AttemptId, EpochId, KeyEventId};
    use crate::primitives::participants::Participants;
    use crate::primitives::proposal_hash::ToProposalHash;
    use crate::primitives::test_utils;
    use crate::primitives::thresholds::GovernanceThresholdParameters;
    use crate::state::key_event::tests;
    use crate::tee::tee_state::TeeState;
    use crate::tee::test_utils::Environment;
    use dtos::{DomainId, ParticipantCount, Protocol, ReconstructionThreshold};
    use near_mpc_contract_interface::types::DomainPurpose;
    use near_sdk::test_utils::VMContextBuilder;
    use near_sdk::{AccountId, NearToken, testing_env};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::{
        assert_matches,
        collections::{BTreeMap, BTreeSet},
    };

    /// Sets up the voting context and calls [`MpcContract::vote_new_parameters`] with the
    /// given parameters.
    fn setup_voting_context_and_vote(
        contract: &mut MpcContract,
        first_participant_id: &AccountId,
        participants: Participants,
        governance_threshold: GovernanceThreshold,
    ) -> Result<(), Error> {
        let voting_context = VMContextBuilder::new()
            .signer_account_id(first_participant_id.clone())
            .predecessor_account_id(first_participant_id.clone())
            .attached_deposit(NearToken::ZERO)
            .build();
        testing_env!(voting_context);

        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, governance_threshold).unwrap(),
            BTreeMap::new(),
        );
        contract.vote_new_parameters(dtos::EpochId::new(1), (&proposal).into_dto_type())
    }

    /// Test that [`MpcContract::vote_new_parameters`] succeeds when all participants
    /// submit valid TEE attestations. This tests the scenario where all participants successfully
    /// submit valid attestations through [`MpcContract::submit_participant_info`],
    /// resulting in a valid TEE status for all participants.
    #[test]
    fn test_vote_new_parameters_succeeds_when_all_participants_have_valid_tee() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, first_participant_id) =
            api::test_utils::setup_tee_test_contract(3, 2, &mut rng);
        let governance_threshold = GovernanceThreshold::new(2);

        // Submit valid attestations for all participants
        api::test_utils::submit_valid_attestations(&mut contract, &participants, &[0, 1, 2]);

        // This should succeed because all participants now have valid TEE status
        let result = setup_voting_context_and_vote(
            &mut contract,
            &first_participant_id,
            participants,
            governance_threshold,
        );
        assert!(
            result.is_ok(),
            "Should succeed when all participants have valid TEE status"
        );
    }

    /// Test that attempts to submit invalid attestations are rejected by
    /// [`MpcContract::submit_participant_info`]. This test demonstrates that
    /// participants cannot have Invalid TEE status because the contract proactively rejects
    /// invalid attestations at submission time. The 4th participant tries to submit an invalid
    /// attestation but is rejected, keeping the attestation it submitted right after
    /// initialization, which combined with valid participants still allows successful voting.
    #[test]
    fn test_vote_new_parameters_succeeds_after_invalid_attestation_rejected() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, first_participant_id) =
            api::test_utils::setup_tee_test_contract(4, 3, &mut rng);
        let governance_threshold = GovernanceThreshold::new(3);

        // Submit valid attestations for first 3 participants
        api::test_utils::submit_valid_attestations(&mut contract, &participants, &[0, 1, 2]);

        // Try to submit invalid attestation for the 4th participant
        let participant_index = 3;
        let result = api::test_utils::submit_attestation(
            &mut contract,
            &participants,
            participant_index,
            false,
        );
        assert!(
            result.is_err(),
            "Invalid attestation should be rejected by submit_participant_info"
        );

        if let Err(error) = result {
            let error_string = error.to_string();
            assert!(
                error_string.contains("failed verification"),
                "Error should mention attestation verification failure, got: {}",
                error_string
            );
        }

        let result = setup_voting_context_and_vote(
            &mut contract,
            &first_participant_id,
            participants,
            governance_threshold,
        );
        assert!(
            result.is_ok(),
            "Should succeed when the rejected submission leaves the initial attestation in place"
        );
    }

    #[rstest]
    fn vote_new_parameters__should_reject_a_participant_without_its_own_node(
        #[values(api::test_utils::running_state, api::test_utils::resharing_state)]
        gen_protocol_state: fn(&mut StdRng) -> ProtocolContractState,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let protocol_state = gen_protocol_state(&mut rng);
        let mut contract = MpcContract::new_from_protocol_state(protocol_state);
        let parameters = contract
            .protocol_state
            .threshold_parameters_or_panic()
            .clone();
        contract.tee_state =
            TeeState::with_mocked_participant_attestations(parameters.participants(), &mut rng);
        let mut participants = parameters.participants().clone();
        participants.add_random_participants_till_n(participants.len() + 1, &mut rng);
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, parameters.threshold()).unwrap(),
            BTreeMap::new(),
        );
        let voter = parameters.participants().participants()[0].0.clone();
        let state_before = contract.state();

        // When
        let result = api::test_utils::vote_params(&mut contract, &voter, &proposal);

        // Then
        assert_matches!(
            result,
            Err(Error::InvalidParameters(
                InvalidParameters::InvalidTeeRemoteAttestation { .. }
            ))
        );
        assert_eq!(contract.state(), state_before);
    }

    /// Builds a Running contract with `num_participants` participants, the given
    /// governance threshold, and a single CaitSith [`Sign`] domain with the given
    /// reconstruction threshold.
    fn setup_running_contract_with_domain(
        num_participants: usize,
        governance_threshold: GovernanceThreshold,
        reconstruction_threshold: ReconstructionThreshold,
        rng: &mut impl rand::RngExt,
    ) -> (MpcContract, Participants, AccountId, DomainId) {
        let participants = test_utils::gen_participants(num_participants, rng);
        let first_participant_id = participants.participants()[0].0.clone();
        let parameters =
            GovernanceThresholdParameters::new(participants.clone(), governance_threshold).unwrap();
        let domain_id = DomainId::default();
        let mut contract = api::test_utils::init_running_with_domain(
            &parameters,
            dtos::DomainConfig {
                id: domain_id,
                protocol: Protocol::CaitSith,
                reconstruction_threshold,
                purpose: DomainPurpose::Sign,
            },
        );
        api::test_utils::prepay_and_attest_all_participants(&mut contract, rng);
        (contract, participants, first_participant_id, domain_id)
    }

    #[test]
    fn vote_new_parameters__should_reject_when_per_domain_threshold_exceeds_participants() {
        // Given: a Running contract with 3 participants and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal raising that domain's reconstruction threshold to 4.
        let mut per_domain = BTreeMap::new();
        per_domain.insert(domain_id, ReconstructionThreshold::new(4));
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(2)).unwrap(),
            per_domain,
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: 4 > 3 participants, so the guard rejects it.
        assert_eq!(
            result.unwrap_err(),
            Error::DomainError(DomainError::ReconstructionThresholdExceedsParticipants {
                reconstruction_threshold: 4,
                participants: ParticipantCount::new(3),
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_when_shrinking_below_governance_threshold() {
        // Given: a Running contract with 4 participants and a GovernanceThreshold of 3.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            4,
            GovernanceThreshold::new(3),
            ReconstructionThreshold::new(3),
            &mut rng,
        );
        // ...and a proposal that shrinks the participant set to 2 without touching
        // the per-domain thresholds.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(
                participants.subset(0..2),
                GovernanceThreshold::new(2),
            )
            .unwrap(),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the candidate-set guard rejects the proposal first, because only 2
        // old participants remain — fewer than the GovernanceThreshold of 3. (Under
        // the GovernanceThreshold >= max(ReconstructionThreshold) invariant this guard
        // always fires before any per-domain ReconstructionThreshold check could.)
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidCandidateSet(InvalidCandidateSet::InsufficientOldParticipants)
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_when_governance_threshold_exceeds_participants() {
        // Given: a Running contract with 3 participants and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal whose governance threshold (4) exceeds the participant set.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new_unvalidated(
                participants,
                GovernanceThreshold::new(4),
            ),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then
        assert_eq!(
            result.unwrap_err(),
            Error::InvalidThreshold(InvalidThreshold::MaxRequirementFailed {
                max: ParticipantCount::new(3),
                found: 4
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_accept_per_domain_threshold_within_participant_count() {
        // Given: a Running contract with 5 participants (GovernanceThreshold 4) and one domain.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            5,
            GovernanceThreshold::new(4),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        // ...and a proposal raising the domain's reconstruction threshold to 4,
        // which fits the 5 participants and does not exceed the GovernanceThreshold.
        let mut per_domain = BTreeMap::new();
        per_domain.insert(domain_id, ReconstructionThreshold::new(4));
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(4)).unwrap(),
            per_domain,
        );

        // When: a single participant votes (no transition yet).
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the guard passes and the vote is recorded.
        assert_matches!(result, Ok(()));
    }

    #[test]
    fn vote_new_parameters__should_reject_governance_below_max_reconstruction() {
        // Given: a Running contract with 5 participants, GovernanceThreshold 4, and a
        // domain whose reconstruction threshold is 4.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _domain_id) = setup_running_contract_with_domain(
            5,
            GovernanceThreshold::new(4),
            ReconstructionThreshold::new(4),
            &mut rng,
        );
        // ...and a proposal lowering the GovernanceThreshold to 3 (valid on its own)
        // while the domain keeps its reconstruction threshold of 4.
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(3)).unwrap(),
            BTreeMap::new(),
        );

        // When
        let result = api::test_utils::vote_params(&mut contract, &signer, &proposal);

        // Then: the GovernanceThreshold (3) would fall below the domain's
        // reconstruction threshold (4), so the proposal is rejected.
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidThreshold(InvalidThreshold::BelowReconstructionThreshold {
                reconstruction_threshold: 4,
                governance_threshold: 3,
            })
        );
    }

    #[test]
    fn vote_new_parameters__should_reject_a_caller_that_is_not_a_participant() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _, _) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(2)).unwrap(),
            BTreeMap::new(),
        );
        assert_matches!(
            contract.tee_state.reverify_participants(
                proposal.participants(),
                Duration::from_secs(contract.config.tee_upgrade_deadline_duration_seconds),
            ),
            TeeValidationResult::Full
        );
        let outsider: AccountId = "outsider.near".parse().unwrap();

        // When
        let result = api::test_utils::vote_params(&mut contract, &outsider, &proposal);

        // Then
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidState(InvalidState::NotParticipant { account_id }) if account_id == outsider
        );
        // Check that vote was not accepted.
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert!(contract.parameters_votes.is_empty());
    }

    #[test]
    fn vote_add_domains__should_clear_pending_votes_on_transition() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants.clone(), GovernanceThreshold::new(2))
                .unwrap(),
            BTreeMap::new(),
        );
        api::test_utils::vote_params(&mut contract, &signer, &proposal).unwrap();
        assert!(!contract.parameters_votes.is_empty());
        let new_domain = dtos::DomainConfig {
            id: DomainId(domain_id.0 + 1),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        };

        // When
        let mut env = Environment::new(Some(0), None, None, &mut rng);
        for (account_id, _, _) in participants.participants() {
            env.set_signer(account_id);
            contract.vote_add_domains(vec![new_domain.clone()]).unwrap();
        }

        // Then
        assert_matches!(
            &contract.protocol_state,
            ProtocolContractState::Initializing(_)
        );
        assert!(contract.parameters_votes.is_empty());
        assert!(contract.add_domains_votes.is_empty());
    }

    #[test]
    fn vote_reshared__should_retain_add_domains_votes_of_current_participants() {
        // Given: an add-domains vote is pending when a key refresh starts
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let domains = vec![dtos::DomainConfig {
            id: DomainId(domain_id.0 + 1),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        }];
        Environment::new(Some(0), Some(signer.clone()), None, &mut rng);
        contract.vote_add_domains(domains.clone()).unwrap();
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants.clone(), GovernanceThreshold::new(2))
                .unwrap(),
            BTreeMap::new(),
        );
        for (account_id, _, _) in participants.participants().iter().take(2) {
            api::test_utils::vote_params(&mut contract, account_id, &proposal).unwrap();
        }
        let ProtocolContractState::Resharing(resharing) = &contract.protocol_state else {
            panic!("expected Resharing state");
        };
        let (leader, _) = tests::find_leader(&resharing.resharing_key);

        // When: the resharing completes with the same participants
        let key_event_id = KeyEventId {
            attempt_id: AttemptId::new(),
            domain_id,
            epoch_id: EpochId::new(1),
        };
        attested_context(&contract, &participants, &leader, &mut rng);
        contract.start_reshare_instance(key_event_id).unwrap();
        for (account_id, _, _) in participants.participants() {
            attested_context(&contract, &participants, account_id, &mut rng);
            contract.vote_reshared(key_event_id, None).unwrap();
        }

        // Then
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        let voter = test_utils::authenticate_as(&signer, &participants);
        assert_eq!(
            contract.add_domains_votes.all(),
            BTreeMap::from([(domains.to_proposal_hash(), BTreeSet::from([voter]))])
        );
    }

    #[test]
    fn vote_new_parameters__should_drop_add_domains_votes_of_removed_participants_without_domains()
    {
        // Given: a contract without domains, where the participant to remove voted to add one
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _) =
            api::test_utils::setup_tee_test_contract(3, 2, &mut rng);
        let removed = participants.participants()[2].0.clone();
        Environment::new(Some(0), Some(removed), None, &mut rng);
        contract
            .vote_add_domains(vec![dtos::DomainConfig {
                id: DomainId::default(),
                protocol: Protocol::CaitSith,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: DomainPurpose::Sign,
            }])
            .unwrap();
        assert!(!contract.add_domains_votes.is_empty());
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(
                participants.subset(0..2),
                GovernanceThreshold::new(2),
            )
            .unwrap(),
            BTreeMap::new(),
        );

        // When: the governance threshold accepts the new participant set
        for (account_id, _, _) in participants.participants().iter().take(2) {
            api::test_utils::vote_params(&mut contract, account_id, &proposal).unwrap();
        }

        // Then: the proposal applied in place
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert_eq!(contract.protocol_state.active_participants().len(), 2);
        assert!(contract.add_domains_votes.is_empty());
    }

    /// Installs a context where `account_id` calls as an attested participant, signing with the
    /// account key of its attested node.
    fn attested_context(
        contract: &MpcContract,
        participants: &Participants,
        account_id: &AccountId,
        rng: &mut impl rand::RngExt,
    ) {
        let info = participants.info(account_id).unwrap();
        Environment::new(Some(0), Some(account_id.clone()), None, rng).set_pk(
            api::test_utils::must_get_attested_signer_key(contract, &info.tls_public_key),
        );
    }

    /// Drives a 3-participant Running contract with one domain into Resharing: a threshold of
    /// participants votes `proposal`, a key refresh keeping participants and threshold.
    fn resharing_contract_with_domain(
        rng: &mut impl rand::RngExt,
    ) -> (
        MpcContract,
        Participants,
        DomainId,
        ProposedGovernanceThresholdParameters,
    ) {
        let (mut contract, participants, _, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            rng,
        );
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants.clone(), GovernanceThreshold::new(2))
                .unwrap(),
            BTreeMap::new(),
        );
        api::test_utils::vote_into_resharing(&mut contract, &proposal);
        (contract, participants, domain_id, proposal)
    }

    /// The tally for `voters` all voting `proposal`.
    fn expected_tally(
        proposal: &ProposedGovernanceThresholdParameters,
        voters: &[&AccountId],
    ) -> dtos::GovernanceThresholdParametersVotes {
        dtos::GovernanceThresholdParametersVotes(BTreeMap::from([(
            proposal.to_proposal_hash(),
            voters
                .iter()
                .map(|voter| dtos::AuthenticatedAccountId((*voter).clone()))
                .collect(),
        )]))
    }

    #[test]
    fn parameters_votes__should_report_pending_votes_by_proposal_hash() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, _) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(2)).unwrap(),
            BTreeMap::new(),
        );

        // When
        api::test_utils::vote_params(&mut contract, &signer, &proposal).unwrap();

        // Then
        assert_eq!(
            contract.parameters_votes(),
            expected_tally(&proposal, &[&signer])
        );
    }

    #[test]
    fn parameters_votes__should_report_re_proposal_votes_while_resharing() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _, proposal) = resharing_contract_with_domain(&mut rng);
        let (voter, _, _) = &participants.participants()[0];
        Environment::new(Some(0), Some(voter.clone()), None, &mut rng);

        // When
        contract
            .vote_new_parameters(dtos::EpochId::new(2), (&proposal).into_dto_type())
            .unwrap();

        // Then
        assert_eq!(
            contract.parameters_votes(),
            expected_tally(&proposal, &[voter])
        );
    }

    #[test]
    fn add_domains_votes__should_report_pending_votes_by_proposal_hash() {
        // Given: two participants propose the same domain and a third a different one
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let domain = |protocol| {
            vec![dtos::DomainConfig {
                id: DomainId(domain_id.0 + 1),
                protocol,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: DomainPurpose::Sign,
            }]
        };
        let (caitsith, frost) = (domain(Protocol::CaitSith), domain(Protocol::Frost));
        let voters: Vec<_> = participants
            .participants()
            .iter()
            .map(|(account_id, id, _)| (account_id.clone(), *id))
            .collect();

        // When
        let mut env = Environment::new(Some(0), None, None, &mut rng);
        for (account_id, domains) in [
            (&voters[0].0, &caitsith),
            (&voters[1].0, &caitsith),
            (&voters[2].0, &frost),
        ] {
            env.set_signer(account_id);
            contract.vote_add_domains(domains.clone()).unwrap();
        }

        // Then
        let expected = dtos::AddDomainsVotes(BTreeMap::from([
            (
                caitsith.to_proposal_hash(),
                [voters[0].1, voters[1].1]
                    .map(dtos::AuthenticatedParticipantId)
                    .into(),
            ),
            (
                frost.to_proposal_hash(),
                [voters[2].1].map(dtos::AuthenticatedParticipantId).into(),
            ),
        ]));
        assert_eq!(contract.add_domains_votes(), expected);
    }

    #[test]
    fn add_domains_votes__should_report_pending_votes_while_resharing() {
        // Given: an add-domains vote is pending in the Running state
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, signer, domain_id) = setup_running_contract_with_domain(
            3,
            GovernanceThreshold::new(2),
            ReconstructionThreshold::new(2),
            &mut rng,
        );
        let domains = vec![dtos::DomainConfig {
            id: DomainId(domain_id.0 + 1),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(2),
            purpose: DomainPurpose::Sign,
        }];
        let voter_id = participants.participants()[0].1;
        Environment::new(Some(0), Some(signer), None, &mut rng);
        contract.vote_add_domains(domains.clone()).unwrap();
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(2)).unwrap(),
            BTreeMap::new(),
        );

        // When
        api::test_utils::vote_into_resharing(&mut contract, &proposal);

        // Then
        let expected = dtos::AddDomainsVotes(BTreeMap::from([(
            domains.to_proposal_hash(),
            [dtos::AuthenticatedParticipantId(voter_id)].into(),
        )]));
        assert_eq!(contract.add_domains_votes(), expected);
    }

    #[test]
    fn vote_new_parameters__should_record_a_re_proposal_vote_while_resharing() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, _, proposal) = resharing_contract_with_domain(&mut rng);
        let (voter, _, _) = &participants.participants()[0];
        Environment::new(Some(0), Some(voter.clone()), None, &mut rng);

        // When: a participant re-proposes at the next prospective epoch
        let result =
            contract.vote_new_parameters(dtos::EpochId::new(2), (&proposal).into_dto_type());

        // Then
        assert_matches!(result, Ok(()));
        assert_matches!(
            &contract.protocol_state,
            ProtocolContractState::Resharing(_)
        );
        assert!(!contract.parameters_votes.is_empty());
    }

    #[test]
    fn vote_reshared__should_clear_pending_parameter_votes_on_transition() {
        // Given: a Resharing contract holding a pending re-proposal vote
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, domain_id, proposal) =
            resharing_contract_with_domain(&mut rng);
        let voter =
            test_utils::authenticate_account_as(&participants.participants()[0].0, &participants);
        contract.parameters_votes.vote(
            &proposal,
            voter,
            contract.protocol_state.threshold_parameters_or_panic(),
        );
        assert!(!contract.parameters_votes.is_empty());

        // When: the resharing completes
        let ProtocolContractState::Resharing(resharing) = &contract.protocol_state else {
            panic!("expected Resharing state");
        };
        let (leader, _) = tests::find_leader(&resharing.resharing_key);
        let key_event_id = KeyEventId {
            attempt_id: AttemptId::new(),
            domain_id,
            epoch_id: EpochId::new(1),
        };
        attested_context(&contract, &participants, &leader, &mut rng);
        contract.start_reshare_instance(key_event_id).unwrap();
        for (account_id, _, _) in participants.participants() {
            attested_context(&contract, &participants, account_id, &mut rng);
            contract.vote_reshared(key_event_id, None).unwrap();
        }

        // Then
        assert_matches!(&contract.protocol_state, ProtocolContractState::Running(_));
        assert!(contract.parameters_votes.is_empty());
    }

    #[test]
    #[should_panic(expected = "Caller must be the signer account")]
    fn vote_new_parameters__should_panic_when_predecessor_differs_from_signer() {
        // Given: a participant whose vote is forwarded through another contract,
        // so signer_account_id (the participant) != predecessor_account_id (the forwarder).
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, participants, first_participant_id) =
            api::test_utils::setup_tee_test_contract(3, 2, &mut rng);
        let governance_threshold = GovernanceThreshold::new(2);
        let proposal = ProposedGovernanceThresholdParameters::new(
            GovernanceThresholdParameters::new(participants, governance_threshold).unwrap(),
            BTreeMap::new(),
        );

        let ctx = VMContextBuilder::new()
            .signer_account_id(first_participant_id)
            .predecessor_account_id(FORWARDER_ACCOUNT_ID.parse().unwrap())
            .attached_deposit(NearToken::ZERO)
            .build();
        testing_env!(ctx);

        // When / Then: the confused-deputy vote must be rejected before it is recorded.
        contract
            .vote_new_parameters(dtos::EpochId::new(1), (&proposal).into_dto_type())
            .expect("expected panic when predecessor != signer");
    }

    #[test]
    #[should_panic(expected = "Caller must be the signer account")]
    fn vote_add_domains__should_panic_when_predecessor_differs_from_signer() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut contract =
            api::test_utils::running_contract_called_by_participant_via_forwarder(&mut rng);
        contract
            .vote_add_domains(vec![])
            .expect("expected panic when predecessor != signer");
    }
}
