pub mod initializing;
pub mod key_event;
pub mod resharing;
pub mod running;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

mod dto;

use crate::crypto_shared::types::PublicKeyExtended;
use crate::errors::{Error, InvalidState};
use crate::primitives::{
    domain::{AddDomainsVotes, DomainRegistry},
    key_state::{AuthenticatedParticipantId, EpochId, KeyEventId, Keyset},
    participants::Participants,
    threshold_votes::GovernanceThresholdParametersVotes,
    thresholds::{
        GovernanceThreshold, GovernanceThresholdParameters, ProposedGovernanceThresholdParameters,
    },
};
use initializing::InitializingContractState;
use mpc_primitives::hash::DkgTranscriptHash;
use near_account_id::AccountId;
use near_mpc_contract_interface::types::{BlockCount, DomainConfig, DomainId};
use near_sdk::{env, near};
use resharing::ResharingContractState;
use running::RunningContractState;

#[near(serializers=[borsh])]
#[derive(Debug)]
#[cfg_attr(feature = "dev-utils", derive(Clone, PartialEq))]
pub enum ProtocolContractState {
    NotInitialized,
    Initializing(InitializingContractState),
    Running(RunningContractState),
    Resharing(ResharingContractState),
}

impl ProtocolContractState {
    pub fn domain_registry(&self) -> Result<&DomainRegistry, Error> {
        let domain_registry = match self {
            ProtocolContractState::Running(state) => &state.domains,
            ProtocolContractState::Resharing(state) => &state.previous_running_state.domains,
            _ => return Err(InvalidState::ProtocolStateNotRunningNorResharing.into()),
        };

        Ok(domain_registry)
    }
    /// While resharing, the keyset being reshared.
    pub fn current_keyset(&self) -> Option<&Keyset> {
        match self {
            ProtocolContractState::Running(state) => Some(&state.keyset),
            ProtocolContractState::Resharing(state) => Some(state.previous_keyset()),
            ProtocolContractState::NotInitialized | ProtocolContractState::Initializing(_) => None,
        }
    }
    pub fn public_key(&self, domain_id: DomainId) -> Result<PublicKeyExtended, Error> {
        self.current_keyset()
            .ok_or(InvalidState::ProtocolStateNotRunningNorResharing)?
            .public_key(domain_id)
    }
    pub fn threshold(&self) -> Result<GovernanceThreshold, Error> {
        match self {
            ProtocolContractState::Initializing(state) => {
                Ok(state.generating_key.proposed_parameters().threshold())
            }
            ProtocolContractState::Running(state) => Ok(state.parameters.threshold()),
            ProtocolContractState::Resharing(state) => {
                Ok(state.previous_running_state.parameters.threshold())
            }
            ProtocolContractState::NotInitialized => Err(InvalidState::UnexpectedProtocolState {
                state_name: self.name(),
            }
            .into()),
        }
    }
    pub fn start_keygen_instance(
        &mut self,
        key_event_id: KeyEventId,
        key_event_timeout_blocks: BlockCount,
    ) -> Result<(), Error> {
        self.initializing_mut()?
            .start(key_event_id, key_event_timeout_blocks)
    }
    pub fn start_reshare_instance(
        &mut self,
        key_event_id: KeyEventId,
        key_event_timeout_blocks: BlockCount,
    ) -> Result<(), Error> {
        self.resharing_mut()?
            .start(key_event_id, key_event_timeout_blocks)
    }
    pub fn vote_reshared(
        &mut self,
        key_event_id: KeyEventId,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<Option<ProtocolContractState>, Error> {
        self.resharing_mut()?
            .vote_reshared(key_event_id, transcript_hash)
            .map(|x| x.map(ProtocolContractState::Running))
    }

    pub fn vote_cancel_resharing(&mut self) -> Result<Option<ProtocolContractState>, Error> {
        self.resharing_mut()?
            .vote_cancel_resharing()
            .map(|x| x.map(ProtocolContractState::Running))
    }

    /// Casts a vote for `public_key` in `key_event_id` during Initialization.
    /// Fails if the protocol is not in [`Initializing`](ProtocolContractState::Initializing) state.
    /// Returns the new protocol state if enough votes have been submitted.
    pub fn vote_pk(
        &mut self,
        key_event_id: KeyEventId,
        public_key: PublicKeyExtended,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<Option<ProtocolContractState>, Error> {
        self.initializing_mut()?
            .vote_pk(key_event_id, public_key, transcript_hash)
            .map(|x| x.map(ProtocolContractState::Running))
    }

    /// Casts a vote for `proposed_parameters`, returning the new protocol state if the proposal is
    /// accepted. Returns an error if the protocol is not in the Running or Resharing state.
    pub fn vote_new_parameters(
        &mut self,
        prospective_epoch_id: EpochId,
        proposed_parameters: &ProposedGovernanceThresholdParameters,
        votes: &mut GovernanceThresholdParametersVotes,
    ) -> Result<Option<ProtocolContractState>, Error> {
        match self {
            ProtocolContractState::Running(state) => {
                state.vote_new_parameters(prospective_epoch_id, proposed_parameters, votes)
            }
            ProtocolContractState::Resharing(state) => {
                state.vote_new_parameters(prospective_epoch_id, proposed_parameters, votes)
            }
            _ => Err(InvalidState::ProtocolStateNotRunningNorResharing.into()),
        }
        .map(|x| x.map(ProtocolContractState::Resharing))
    }

    pub fn vote_add_domains(
        &self,
        domains: Vec<DomainConfig>,
        votes: &mut AddDomainsVotes,
    ) -> Result<Option<ProtocolContractState>, Error> {
        match self {
            ProtocolContractState::Running(state) => state.vote_add_domains(domains, votes),
            _ => Err(InvalidState::ProtocolStateNotRunning.into()),
        }
        .map(|x| x.map(ProtocolContractState::Initializing))
    }

    pub fn vote_abort_key_event_instance(&mut self, key_event_id: KeyEventId) -> Result<(), Error> {
        match self {
            ProtocolContractState::Resharing(state) => state.vote_abort(key_event_id),
            ProtocolContractState::Initializing(state) => state.vote_abort(key_event_id),
            _ => Err(InvalidState::ProtocolStateNotRunningNorResharing.into()),
        }
    }

    pub fn vote_cancel_keygen(
        &mut self,
        next_domain_id: DomainId,
    ) -> Result<Option<ProtocolContractState>, Error> {
        self.initializing_mut()?
            .vote_cancel(next_domain_id)
            .map(|x| x.map(ProtocolContractState::Running))
    }

    fn initializing_mut(&mut self) -> Result<&mut InitializingContractState, Error> {
        let ProtocolContractState::Initializing(state) = self else {
            return Err(InvalidState::ProtocolStateNotInitializing.into());
        };
        Ok(state)
    }

    fn resharing_mut(&mut self) -> Result<&mut ResharingContractState, Error> {
        let ProtocolContractState::Resharing(state) = self else {
            return Err(InvalidState::ProtocolStateNotResharing.into());
        };
        Ok(state)
    }

    pub(super) fn threshold_parameters(
        &self,
    ) -> Result<&GovernanceThresholdParameters, ContractNotInitialized> {
        match self {
            ProtocolContractState::NotInitialized => Err(ContractNotInitialized),
            ProtocolContractState::Initializing(initializing_contract_state) => {
                Ok(initializing_contract_state
                    .generating_key
                    .proposed_parameters())
            }
            ProtocolContractState::Running(running_contract_state) => {
                Ok(&running_contract_state.parameters)
            }
            ProtocolContractState::Resharing(resharing_contract_state) => {
                Ok(&resharing_contract_state.previous_running_state.parameters)
            }
        }
    }

    /// Active threshold parameters, panicking on [`ContractNotInitialized`].
    pub(super) fn threshold_parameters_or_panic(&self) -> &GovernanceThresholdParameters {
        self.threshold_parameters()
            .unwrap_or_else(|ContractNotInitialized| env::panic_str("contract is not initialized"))
    }
}

impl ProtocolContractState {
    pub fn name(&self) -> &'static str {
        match self {
            ProtocolContractState::NotInitialized => "NotInitialized",
            ProtocolContractState::Initializing(_) => "Initializing",
            ProtocolContractState::Running(_) => "Running",
            ProtocolContractState::Resharing(_) => "Resharing",
        }
    }

    pub fn is_running_or_resharing(&self) -> bool {
        matches!(
            self,
            ProtocolContractState::Running(_) | ProtocolContractState::Resharing(_)
        )
    }

    pub fn authenticate_update_vote(&self) -> Result<(), Error> {
        match &self {
            ProtocolContractState::Initializing(state) => {
                AuthenticatedParticipantId::new(
                    state.generating_key.proposed_parameters().participants(),
                )?;
            }
            ProtocolContractState::Running(state) => {
                AuthenticatedParticipantId::new(state.parameters.participants())?;
            }
            ProtocolContractState::Resharing(state) => {
                AuthenticatedParticipantId::new(
                    state.previous_running_state.parameters.participants(),
                )?;
            }
            ProtocolContractState::NotInitialized => {
                return Err(InvalidState::UnexpectedProtocolState {
                    state_name: self.name(),
                }
                .into());
            }
        };
        Ok(())
    }

    /// Returns a reference to the relevant [`Participants`] list
    /// based on the current protocol phase.
    ///
    /// - [`Initializing`](ProtocolContractState::Initializing) → uses proposed participants from generating_key
    /// - [`Running`](ProtocolContractState::Running) → uses current active participants
    /// - [`Resharing`](ProtocolContractState::Resharing) → uses new participants from resharing proposal
    ///
    /// Panics if called when [`NotInitialized`](ProtocolContractState::NotInitialized).
    pub fn active_participants(&self) -> &Participants {
        match self {
            ProtocolContractState::Initializing(state) => {
                state.generating_key.proposed_parameters().participants()
            }
            ProtocolContractState::Running(state) => state.parameters.participants(),
            ProtocolContractState::Resharing(state) => {
                state.resharing_key.proposed_parameters().participants()
            }
            ProtocolContractState::NotInitialized => {
                panic!(
                    "Protocol must be Initializing, Running, or Resharing to access active participants"
                );
            }
        }
    }

    pub fn is_existing_or_prospective_participant(
        &self,
        account_id: &AccountId,
    ) -> Result<bool, Error> {
        let is_existing_or_prospective_participant = match &self {
            ProtocolContractState::Initializing(state) => state.is_participant(account_id),
            ProtocolContractState::Running(state) => state.is_participant(account_id),
            ProtocolContractState::Resharing(state) => {
                state.is_participant_or_prospective_participant(account_id)
            }
            ProtocolContractState::NotInitialized => {
                return Err(InvalidState::UnexpectedProtocolState {
                    state_name: self.name(),
                }
                .into());
            }
        };
        Ok(is_existing_or_prospective_participant)
    }
}

#[cfg(feature = "bench-contract-methods")]
impl ProtocolContractState {
    /// Returns mutable reference to active participants for benchmarking.
    pub fn active_participants_mut(&mut self) -> &mut Participants {
        match self {
            ProtocolContractState::Running(state) => state.parameters.participants_mut(),
            _ => panic!(
                "bench-contract-methods: active_participants_mut only works in Running state"
            ),
        }
    }
}

#[cfg(feature = "dev-utils")]
impl ProtocolContractState {
    pub fn get_domain_config(&self, domain_id: DomainId) -> Option<DomainConfig> {
        match self {
            ProtocolContractState::Running(state) => state
                .domains
                .domains()
                .iter()
                .find(|domain| domain.id == domain_id)
                .cloned(),
            ProtocolContractState::Resharing(state) => state
                .previous_running_state
                .domains
                .domains()
                .iter()
                .find(|domain| domain.id == domain_id)
                .cloned(),
            ProtocolContractState::Initializing(state) => state
                .domains
                .domains()
                .iter()
                .find(|domain| domain.id == domain_id)
                .cloned(),
            _ => None,
        }
    }

    pub fn next_domain_id(&self) -> DomainId {
        match self {
            ProtocolContractState::Running(state) => state.domains.next_domain_id(),
            ProtocolContractState::Initializing(state) => state.domains.next_domain_id(),
            ProtocolContractState::Resharing(state) => {
                state.previous_running_state.domains.next_domain_id()
            }
            _ => panic!("protocol state must be initialized"),
        }
    }

    pub fn current_epoch(&self) -> EpochId {
        match self {
            ProtocolContractState::Running(state) => state.keyset.epoch_id,
            ProtocolContractState::Initializing(state) => state.epoch_id,
            ProtocolContractState::Resharing(state) => state.previous_running_state.keyset.epoch_id,
            _ => panic!("protocol state must be initialized"),
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ContractNotInitialized;
