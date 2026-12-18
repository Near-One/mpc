use crate::sandbox::utils::{
    self,
    sandbox_mpc_contract::SandboxMpcContract,
    transactions::{self, CallMpcContract},
};
use dtos::{AttemptId, EpochId, KeyEventId};
use mpc_contract::primitives::thresholds::{
    GovernanceThresholdParameters, ProposedGovernanceThresholdParameters,
};
use near_mpc_contract_interface::types::{self as dtos, ProtocolContractState};
use near_workspaces::Account;
use std::collections::BTreeMap;

pub async fn conclude_resharing(
    contract: &SandboxMpcContract,
    all_participants: &[Account],
    prospective_epoch_id: EpochId,
) -> anyhow::Result<()> {
    let ProtocolContractState::Resharing(resharing_state) =
        utils::mpc_contract::get_state(contract).await
    else {
        anyhow::bail!("expected resharing state");
    };
    if resharing_state.resharing_key.epoch_id != prospective_epoch_id {
        anyhow::bail!("epoch id mismatch");
    }
    let domain_configs = resharing_state
        .previous_running_state
        .domains
        .domains
        .clone();
    for domain_config in &domain_configs {
        let key_event_id = KeyEventId {
            epoch_id: prospective_epoch_id,
            domain_id: domain_config.id,
            attempt_id: AttemptId(0),
        };
        let state = utils::mpc_contract::get_state(contract).await;
        if !matches!(state, ProtocolContractState::Resharing(_)) {
            anyhow::bail!("expected resharing state");
        }
        start_reshare_instance(contract, all_participants, key_event_id).await?;

        vote_reshared(contract, all_participants, key_event_id).await?;
    }
    Ok(())
}

pub async fn vote_cancel_reshaing(
    contract: &SandboxMpcContract,
    accounts: &[Account],
) -> anyhow::Result<()> {
    transactions::execute_async_handle_calls(accounts, contract, |handle| async move {
        handle.vote_cancel_resharing().await
    })
    .await
}

/// Votes for `proposal` from the first governance threshold of `current_participants`, the
/// votes that make the contract accept it. A vote past the threshold would fail with
/// `EpochMismatch`, as acceptance moves the contract past `prospective_epoch_id`.
pub async fn vote_new_parameters(
    contract: &SandboxMpcContract,
    prospective_epoch_id: u64,
    proposal: &GovernanceThresholdParameters,
    current_participants: &[Account],
) -> anyhow::Result<()> {
    let threshold = match utils::mpc_contract::get_state(contract).await {
        ProtocolContractState::Running(state) => state.parameters.threshold,
        ProtocolContractState::Resharing(state) => {
            state.previous_running_state.parameters.threshold
        }
        state => anyhow::bail!("cannot vote for new parameters in state {state:?}"),
    };
    let voters = &current_participants[..usize::try_from(threshold.0)?];
    let proposal: dtos::ProposedGovernanceThresholdParameters =
        ProposedGovernanceThresholdParameters::new(proposal.clone(), BTreeMap::new()).into();
    transactions::execute_async_handle_calls(voters, contract, |handle| {
        let proposal = proposal.clone();
        async move {
            handle
                .vote_new_parameters(EpochId::new(prospective_epoch_id), proposal)
                .await
        }
    })
    .await
}

pub async fn start_reshare_instance(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    key_event_id: KeyEventId,
) -> anyhow::Result<()> {
    let state = utils::mpc_contract::get_state(contract).await;
    let active = match &state {
        ProtocolContractState::Initializing(s) => {
            &s.generating_key.parameters.participants.participants
        }
        ProtocolContractState::Running(s) => &s.parameters.participants.participants,
        ProtocolContractState::Resharing(s) => {
            &s.resharing_key.parameters.participants.participants
        }
        ProtocolContractState::NotInitialized => {
            panic!("protocol state must be initialized")
        }
    };
    let leader = accounts
        .iter()
        .min_by_key(|a| {
            active
                .iter()
                .find(|(account_id, _, _)| account_id == a.id())
                .map(|(_, pid, _)| *pid)
                .unwrap()
        })
        .unwrap();
    let result = leader
        .call_mpc(contract.id())
        .start_reshare_instance(key_event_id)
        .await?;
    transactions::all_receipts_successful(result)?;
    Ok(())
}

pub async fn vote_reshared(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    key_event_id: KeyEventId,
) -> anyhow::Result<()> {
    transactions::execute_async_handle_calls(accounts, contract, |handle| async move {
        handle.vote_reshared(key_event_id, None).await
    })
    .await
}

/// Performs a complete resharing operation with the given parameters.
/// This includes voting for new parameters, starting reshare instances for each domain,
/// and voting reshared to complete the transition.
pub async fn do_resharing(
    remaining_accounts: &[Account],
    contract: &SandboxMpcContract,
    new_threshold_parameters: GovernanceThresholdParameters,
    prospective_epoch_id: EpochId,
) -> anyhow::Result<()> {
    vote_new_parameters(
        contract,
        prospective_epoch_id.0,
        &new_threshold_parameters,
        remaining_accounts,
    )
    .await?;
    conclude_resharing(contract, remaining_accounts, prospective_epoch_id).await?;
    Ok(())
}
