//! Node migration: registering a backup service, starting and concluding a
//! migration to new hardware, and updating a participant's URL.

use crate::api::common;
use crate::dto_mapping::{IntoContractType, TryIntoContractType};
use crate::errors::{self, Error, InvalidParameters, InvalidState};
use crate::primitives::key_state::Keyset;
use crate::primitives::participants::{ParticipantInfo, Participants};
use crate::state::ProtocolContractState;
use crate::tee::tee_state::TeeState;
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::deposits::MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR;
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::{AccountId, NearToken, env, log, near};
use std::time::Duration;

#[near]
impl MpcContract {
    pub fn migration_info(&self) -> dtos::MigrationInfo {
        log!("migration_info");
        self.node_migrations.get_all()
    }

    /// Registers or updates the backup service information for the caller account.
    ///
    /// The caller (`signer_account_id`) must be an existing or prospective participant.
    /// Otherwise, the transaction will fail.
    ///
    /// Requires a deposit of at least [`MINIMUM_NODE_MANAGEMENT_DEPOSIT`] (excess is refunded), so
    /// the call must be signed by a full-access key rather than the node's function-call access
    /// key.
    #[payable]
    #[handle_result]
    pub fn register_backup_service(
        &mut self,
        backup_service_info: dtos::BackupServiceInfo,
    ) -> Result<(), Error> {
        let account_id = Self::assert_caller_is_signer();
        log!(
            "register_backup_service: signer={:?}, backup_service_info={:?}",
            account_id,
            backup_service_info
        );
        if !self
            .protocol_state
            .is_existing_or_prospective_participant(&account_id)?
        {
            return Err(InvalidState::NotParticipant {
                account_id: account_id.clone(),
            }
            .into());
        }
        // Checked after the participant/state validation so those errors take precedence.
        common::require_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT, &account_id);
        self.node_migrations
            .set_backup_service_info(account_id, backup_service_info);
        Ok(())
    }

    /// Sets the destination node for the calling account.
    ///
    /// This function can only be called while the protocol is in a [`Running`](ProtocolContractState::Running) state.
    /// The signer must be a current participant of the current epoch, otherwise an error is returned.
    /// The destination node must already be attested: the signer must own the node stored under
    /// the destination TLS public key, and its attestation must be valid.
    /// On success, the provided [`DestinationNodeInfo`](dtos::DestinationNodeInfo) is stored in the contract state
    /// under the signer’s account ID.
    ///
    /// # Errors
    /// - [`InvalidState::ProtocolStateNotRunning`] if the protocol is not in the [`Running`](ProtocolContractState::Running) state.
    /// - [`InvalidState::NotParticipant`] if the signer is not a current participant.
    /// - [`NodeMigrationError::TlsKeyAlreadyClaimed`](crate::errors::NodeMigrationError::TlsKeyAlreadyClaimed) if the destination node's TLS
    ///   public key belongs to another account.
    /// - [`NodeMigrationError::DestinationTlsKeyUnchanged`](crate::errors::NodeMigrationError::DestinationTlsKeyUnchanged) if the destination node reuses the
    ///   signer's current TLS public key. Use [`Self::update_participant_url`] to change only the url.
    /// - [`NodeMigrationError::DestinationNodeNotFound`](crate::errors::NodeMigrationError::DestinationNodeNotFound) if the signer has no node stored under
    ///   the destination TLS public key.
    /// - [`InvalidParameters::InvalidTeeRemoteAttestation`] if the destination node's attestation is
    ///   not valid.
    /// - [`NodeMigrationError::DestinationSignerKeyMismatch`](crate::errors::NodeMigrationError::DestinationSignerKeyMismatch) if the destination signer key
    ///   differs from the one the destination node attested with.
    ///
    /// Requires a deposit of at least [`MINIMUM_NODE_MANAGEMENT_DEPOSIT`] (excess is refunded), so
    /// the call must be signed by a full-access key rather than the node's function-call access
    /// key.
    #[payable]
    #[handle_result]
    pub fn start_node_migration(
        &mut self,
        destination_node_info: dtos::DestinationNodeInfo,
    ) -> Result<(), Error> {
        let account_id = Self::assert_caller_is_signer();

        log!(
            "start_node_migration: signer={:?}, destination_node_info={:?}",
            account_id,
            destination_node_info
        );
        let ProtocolContractState::Running(running_state) = &self.protocol_state else {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        };

        if !running_state.is_participant(&account_id) {
            return Err(InvalidState::NotParticipant {
                account_id: account_id.clone(),
            }
            .into());
        }
        // Checked after the participant/state validation so those errors take precedence.
        common::require_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT, &account_id);
        assert_migration_destination_allowed(
            running_state.participants(),
            &self.tee_state,
            &account_id,
            &destination_node_info,
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds),
        )?;
        self.node_migrations
            .set_destination_node_info(account_id, destination_node_info);
        Ok(())
    }

    /// Cancels a previously started node migration for the calling account.
    ///
    /// Requires a deposit of at least [`MINIMUM_NODE_MANAGEMENT_DEPOSIT`] (excess is refunded), so
    /// the call must be signed by a full-access key rather than the node's function-call access
    /// key.
    #[handle_result]
    #[payable]
    pub fn cancel_node_migration(&mut self) -> Result<(), Error> {
        let account_id = Self::assert_caller_is_signer();
        log!("cancel_node_migration: signer={:?}", account_id);
        common::require_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT, &account_id);
        if self.node_migrations.remove_migration(&account_id).is_none() {
            return Err(errors::NodeMigrationError::MigrationNotFound.into());
        }
        Ok(())
    }

    /// Updates the calling participant's registered URL, keeping the TLS key and participant ID.
    ///
    /// Requires a deposit of at least [`MINIMUM_NODE_MANAGEMENT_DEPOSIT`] (excess is refunded), so
    /// the call must be signed by a full-access key rather than the node's function-call access
    /// key.
    #[payable]
    #[handle_result]
    pub fn update_participant_url(&mut self, url: dtos::ParticipantUrl) -> Result<(), Error> {
        let account_id = Self::assert_caller_is_signer();
        log!(
            "update_participant_url: signer={:?}, url={:?}",
            account_id,
            url
        );

        let ProtocolContractState::Running(running_state) = &mut self.protocol_state else {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        };

        let Some(existing_info) = running_state.participants().info(&account_id) else {
            return Err(InvalidState::NotParticipant { account_id }.into());
        };

        let new_info = ParticipantInfo {
            url,
            tls_public_key: existing_info.tls_public_key.clone(),
        };
        // Checked after the participant/state validation so those errors take precedence.
        common::require_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT, &account_id);
        running_state.update_participant_info(account_id, new_info)
    }

    /// Finalizes a node migration for the calling account.
    ///
    /// This method can only be called while the protocol is in a [`Running`](ProtocolContractState::Running) state
    /// and by an existing participant. On success, the participant’s information is
    /// updated to the new destination node.
    ///
    /// # Errors
    /// Returns the following errors:
    /// - [`InvalidState::ProtocolStateNotRunning`]: if protocol is not in [`Running`](ProtocolContractState::Running) state
    /// - [`InvalidState::NotParticipant`]: if caller is not a current participant
    /// - [`ConversionError::DataConversion`](crate::errors::ConversionError::DataConversion): if the provided keyset contains a malformed public key
    /// - [`NodeMigrationError::KeysetMismatch`](crate::errors::NodeMigrationError::KeysetMismatch): if provided keyset does not match the expected keyset
    /// - [`NodeMigrationError::MigrationNotFound`](crate::errors::NodeMigrationError::MigrationNotFound): if no migration record exists for the caller
    /// - [`NodeMigrationError::AccountPublicKeyMismatch`](crate::errors::NodeMigrationError::AccountPublicKeyMismatch): if caller’s public key does not match the expected destination node
    /// - [`NodeMigrationError::DestinationNodeNotFound`](crate::errors::NodeMigrationError::DestinationNodeNotFound): if the caller has no node stored under
    ///   the destination TLS public key
    /// - [`InvalidParameters::InvalidTeeRemoteAttestation`]: if the destination node's attestation is
    ///   not valid
    /// - [`NodeMigrationError::TlsKeyAlreadyClaimed`](crate::errors::NodeMigrationError::TlsKeyAlreadyClaimed): if the destination node's TLS
    ///   public key belongs to another account
    /// - [`NodeMigrationError::DestinationTlsKeyUnchanged`](crate::errors::NodeMigrationError::DestinationTlsKeyUnchanged): if the destination node reuses the
    ///   caller's current TLS public key
    /// - [`NodeMigrationError::DestinationSignerKeyMismatch`](crate::errors::NodeMigrationError::DestinationSignerKeyMismatch): if the destination signer key
    ///   differs from the one the destination node attested with
    #[handle_result]
    pub fn conclude_node_migration(&mut self, keyset: dtos::Keyset) -> Result<(), Error> {
        let account_id = Self::assert_caller_is_signer();
        let signer_pk = env::signer_account_pk();
        log!(
            "conclude_node_migration: signer={:?}, signer_pk={:?} keyset={:?}",
            account_id,
            signer_pk,
            keyset
        );
        let ProtocolContractState::Running(running_state) = &mut self.protocol_state else {
            return Err(InvalidState::ProtocolStateNotRunning.into());
        };

        if !running_state.is_participant(&account_id) {
            return Err(InvalidState::NotParticipant {
                account_id: account_id.clone(),
            }
            .into());
        }

        // Converted after the participant/state validation so those errors take precedence.
        let keyset: Keyset = keyset.try_into_contract_type()?;
        let expected_keyset = running_state.keyset();
        if *expected_keyset != keyset {
            return Err(errors::NodeMigrationError::KeysetMismatch {
                found: keyset,
                expected: expected_keyset.clone(),
            }
            .into());
        }

        let Some(expected_destination_node) = self.node_migrations.remove_migration(&account_id)
        else {
            return Err(errors::NodeMigrationError::MigrationNotFound.into());
        };
        let expected_signer_pk =
            near_sdk::PublicKey::from(expected_destination_node.signer_account_pk.clone());
        if expected_signer_pk != signer_pk {
            return Err(errors::NodeMigrationError::AccountPublicKeyMismatch {
                found: signer_pk,
                expected: expected_signer_pk,
            }
            .into());
        }
        // Re-checked here, not just in `start_node_migration`: the participant set and the
        // destination node may have changed since the migration was started
        assert_migration_destination_allowed(
            running_state.participants(),
            &self.tee_state,
            &account_id,
            &expected_destination_node,
            Duration::from_secs(self.config.tee_upgrade_deadline_duration_seconds),
        )?;

        let old_tls_key = running_state
            .participants()
            .info(&account_id)
            .map(|info| info.tls_public_key.clone());

        let contract_participant_info = expected_destination_node
            .destination_node_info
            .into_contract_type();
        log!(
            "Moving Account {:?} to {:?}",
            account_id,
            contract_participant_info
        );

        running_state.update_participant_info(account_id, contract_participant_info)?;

        // Safe to drop unconditionally: `assert_migration_destination_allowed` above rejects a
        // destination that reuses `old_key`, so the config removed here is never the new node's.
        if let Some(old_key) = old_tls_key {
            self.foreign_chains
                .get_mut()
                .foreign_chains_configs
                .remove(&old_key);
        }

        self.recompute_available_foreign_chains();
        Ok(())
    }

    /// Drops backup-service and migration data of accounts that are neither participants nor prospective participants; callable by anyone outside [`NotInitialized`](ProtocolContractState::NotInitialized).
    #[handle_result]
    pub fn cleanup_orphaned_node_migrations(&mut self) -> Result<(), Error> {
        log!(
            "cleanup_orphaned_node_migrations signer={:?}",
            env::signer_account_id(),
        );
        let backup_services: Vec<AccountId> = self
            .node_migrations
            .backup_services_info()
            .keys()
            .cloned()
            .collect();

        for account_id in &backup_services {
            if !self
                .protocol_state
                .is_existing_or_prospective_participant(account_id)?
            {
                self.node_migrations.remove_account_data(account_id);
            }
        }
        Ok(())
    }
}

fn assert_migration_destination_allowed(
    participants: &Participants,
    tee_state: &TeeState,
    account_id: &AccountId,
    destination: &dtos::DestinationNodeInfo,
    tee_upgrade_deadline_duration: Duration,
) -> Result<(), Error> {
    let destination_tls_key = &destination.destination_node_info.tls_public_key;
    assert_destination_tls_key_unused(participants, account_id, destination_tls_key)?;
    match tee_state.nodes.get(destination_tls_key) {
        None => Err(errors::NodeMigrationError::DestinationNodeNotFound.into()),
        Some(node) if node.owner != *account_id => {
            Err(errors::NodeMigrationError::TlsKeyAlreadyClaimed {
                tls_public_key: destination_tls_key.clone(),
                account_id: node.owner.clone(),
            }
            .into())
        }
        Some(node) if node.signer_public_key != destination.signer_account_pk => {
            Err(errors::NodeMigrationError::DestinationSignerKeyMismatch {
                found: destination.signer_account_pk.clone(),
                expected: node.signer_public_key.clone(),
            }
            .into())
        }
        Some(node) if tee_state.has_valid_attestation(node, tee_upgrade_deadline_duration) => {
            Ok(())
        }
        Some(_) => Err(InvalidParameters::InvalidTeeRemoteAttestation {
            reason: "destination node has no valid attestation".into(),
        }
        .into()),
    }
}

/// Rejects a destination TLS key that a participant already uses.
///
/// A migration moves a participant onto a different node: the node software only concludes one
/// when the registered destination key differs from its own, and
/// [`MpcContract::conclude_node_migration`] drops the foreign-chain config registered under the
/// key it replaces. [`MpcContract::update_participant_url`] covers changing only the url.
fn assert_destination_tls_key_unused(
    participants: &Participants,
    account_id: &AccountId,
    destination_tls_key: &dtos::Ed25519PublicKey,
) -> Result<(), Error> {
    match participants.account_with_tls_key(destination_tls_key) {
        None => Ok(()),
        Some(holder) if holder == account_id => {
            Err(errors::NodeMigrationError::DestinationTlsKeyUnchanged.into())
        }
        Some(holder) => Err(errors::NodeMigrationError::TlsKeyAlreadyClaimed {
            tls_public_key: destination_tls_key.clone(),
            account_id: holder.clone(),
        }
        .into()),
    }
}

/// Minimum deposit required for the operator-authenticated node-management methods
/// (`register_backup_service`, `start_node_migration`, `update_participant_url`, `cancel_node_migration`).
///
/// A non-zero deposit forces the call to be signed by a full-access key: the node's own key
/// is registered as a function-call access key, which cannot attach a deposit, so a leaked
/// node key cannot invoke these methods.
pub const MINIMUM_NODE_MANAGEMENT_DEPOSIT: NearToken =
    NearToken::from_yoctonear(MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR);

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::api::test_utils::NUM_DOMAINS;
    use crate::dto_mapping::IntoInterfaceType;
    use crate::errors::NodeMigrationError;
    use crate::primitives;
    use crate::primitives::participants::ParticipantId;
    use crate::state;
    use crate::state::key_event::tests::Environment;
    use crate::tee::test_utils::{self, NANOS_PER_SECOND};
    use mpc_attestation::attestation::{
        MOCK_EXPIRATION_DURATION_SECONDS, MockAttestation as MpcMockAttestation,
    };
    use near_mpc_contract_interface::types::{BackupServiceInfo, DestinationNodeInfo};
    use near_sdk::{test_utils::VMContextBuilder, testing_env};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::panic;
    use std::{assert_matches, collections::BTreeMap};

    fn running_contract(rng: &mut impl rand::RngExt) -> (MpcContract, Keyset, Participants) {
        let running_state = state::test_utils::gen_running_state(NUM_DOMAINS, rng);
        let keyset = running_state.keyset().clone();
        let participants = running_state.participants().clone();
        let contract =
            MpcContract::new_from_protocol_state(ProtocolContractState::Running(running_state));
        (contract, keyset, participants)
    }

    pub fn migration_info(
        contract_state: &MpcContract,
        account_id: &AccountId,
    ) -> (
        AccountId,
        Option<BackupServiceInfo>,
        Option<DestinationNodeInfo>,
    ) {
        contract_state.node_migrations.get_for_account(account_id)
    }

    #[test]
    fn test_start_node_migration_failure_not_participant() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, _) = running_contract(&mut rng);

        // sanity check
        assert!(contract.migration_info().is_empty());

        let non_participant = primitives::test_utils::gen_account_id(&mut rng);
        Environment::new(None, Some(non_participant), None, &mut rng);

        let res = contract.start_node_migration(api::test_utils::destination_of(
            &primitives::test_utils::node_for(
                &primitives::test_utils::gen_account_id(&mut rng),
                &mut rng,
            ),
        ));
        let _ = res.expect_err("Non-participants should not start node migrations");
        assert!(contract.migration_info().is_empty());
    }

    #[test]
    fn test_start_node_migration_success() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, _) = running_contract(&mut rng);

        // sanity check
        assert!(contract.migration_info().is_empty());

        let participants = {
            let ProtocolContractState::Running(running) = &contract.protocol_state else {
                panic!("expected running state");
            };
            running.participants().clone()
        };
        let mut expected_migration_state = BTreeMap::new();
        let mut test_env = Environment::new(None, None, None, &mut rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        for (account_id, _, _) in participants.participants() {
            test_env.set_signer(account_id);
            // sanity check
            assert_eq!(
                migration_info(&contract, account_id),
                (account_id.clone(), None, None)
            );
            let destination_node_info = api::test_utils::destination_of(
                &api::test_utils::must_attest_new_node(&mut contract, account_id, &mut rng),
            );
            let res = contract.start_node_migration(destination_node_info.clone());
            res.expect("Participant should be able to start node migration");
            let expected_res = (account_id.clone(), None, Some(destination_node_info));
            assert_eq!(migration_info(&contract, account_id), expected_res);
            expected_migration_state.insert(expected_res.0, (expected_res.1, expected_res.2));
        }

        let result = contract.migration_info();

        assert_eq!(*result, expected_migration_state);
    }

    fn test_start_migration_node_failure_not_running(
        mut contract: MpcContract,
        rng: &mut impl rand::RngExt,
    ) {
        assert!(contract.migration_info().is_empty());
        let res = contract.start_node_migration(api::test_utils::destination_of(
            &primitives::test_utils::node_for(&primitives::test_utils::gen_account_id(rng), rng),
        ));
        assert_matches!(
            res.unwrap_err(),
            Error::InvalidState(InvalidState::ProtocolStateNotRunning)
        );
        assert!(contract.migration_info().is_empty());
    }

    #[test]
    fn test_start_node_migration_failure_initializing() {
        let mut rng = StdRng::seed_from_u64(42);
        let initializing_state = ProtocolContractState::Initializing(
            state::test_utils::gen_initializing_state(NUM_DOMAINS, 0, &mut rng).1,
        );
        let contract = MpcContract::new_from_protocol_state(initializing_state);
        test_start_migration_node_failure_not_running(contract, &mut rng);
    }

    #[test]
    fn test_start_node_migration_failure_resharing() {
        let mut rng = StdRng::seed_from_u64(42);
        let resharing_state = ProtocolContractState::Resharing(
            state::test_utils::gen_resharing_state(NUM_DOMAINS, &mut rng).1,
        );
        let contract = MpcContract::new_from_protocol_state(resharing_state);
        test_start_migration_node_failure_not_running(contract, &mut rng);
    }

    #[test]
    fn cancel_node_migration__should_reject_when_no_migration_info_is_found() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(NearToken::from_yoctonear(1));
        assert!(contract.migration_info().is_empty());
        assert_matches!(
            contract.cancel_node_migration().unwrap_err(),
            Error::NodeMigrationError(NodeMigrationError::MigrationNotFound)
        );
    }

    #[test]
    fn cancel_node_migration__should_cancel_node_migration() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(NearToken::from_yoctonear(2));
        let destination_node_info = api::test_utils::destination_of(
            &api::test_utils::must_attest_new_node(&mut contract, &account_id, &mut rng),
        );
        contract
            .start_node_migration(destination_node_info.clone())
            .expect("participant should be able to start node migration");
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id.clone(), None, Some(destination_node_info))
        );
        contract
            .cancel_node_migration()
            .expect("caller should be able to cancel their pending migration");
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id.clone(), None, None)
        );
        assert!(contract.migration_info().is_empty());
    }

    fn test_register_backup_service_fail_non_participant(
        mut contract: MpcContract,
        rng: &mut impl rand::RngExt,
    ) {
        // sanity check
        assert!(contract.migration_info().is_empty());
        let backup_service_info = BackupServiceInfo {
            public_key: primitives::test_utils::bogus_ed25519_public_key(rng),
        };

        let non_participant = primitives::test_utils::gen_account_id(rng);
        Environment::new(None, Some(non_participant), None, rng);
        let res = contract.register_backup_service(backup_service_info);
        assert_matches!(
            res.unwrap_err(),
            Error::InvalidState(InvalidState::NotParticipant { .. })
        );
        assert!(contract.migration_info().is_empty());
    }

    #[test]
    fn test_register_backup_service_fail_non_participant_running() {
        let mut rng = StdRng::seed_from_u64(42);
        let (contract, _, _) = running_contract(&mut rng);
        test_register_backup_service_fail_non_participant(contract, &mut rng);
    }

    #[test]
    fn test_register_backup_service_fail_non_participant_initializing() {
        let mut rng = StdRng::seed_from_u64(42);
        let initializing_state = ProtocolContractState::Initializing(
            state::test_utils::gen_initializing_state(NUM_DOMAINS, 0, &mut rng).1,
        );
        let contract = MpcContract::new_from_protocol_state(initializing_state);
        test_register_backup_service_fail_non_participant(contract, &mut rng);
    }

    #[test]
    fn test_register_backup_service_fail_non_participant_resharnig() {
        let mut rng = StdRng::seed_from_u64(42);
        let resharing_state = ProtocolContractState::Resharing(
            state::test_utils::gen_resharing_state(NUM_DOMAINS, &mut rng).1,
        );
        let contract = MpcContract::new_from_protocol_state(resharing_state);
        test_register_backup_service_fail_non_participant(contract, &mut rng);
    }

    fn test_register_backup_service_success(
        participants: &Participants,
        mut contract: MpcContract,
        rng: &mut impl rand::RngExt,
    ) {
        // sanity check
        assert!(contract.migration_info().is_empty());
        let mut expected_migration_state = BTreeMap::new();
        let mut test_env = Environment::new(None, None, None, rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        for (account_id, _, _) in participants.participants() {
            test_env.set_signer(account_id);
            // sanity check
            assert_eq!(
                migration_info(&contract, account_id),
                (account_id.clone(), None, None)
            );
            let backup_service_info = BackupServiceInfo {
                public_key: primitives::test_utils::bogus_ed25519_public_key(rng),
            };
            let res = contract.register_backup_service(backup_service_info.clone());
            res.expect("Participant should be able to register backup service");
            let expected_res = (account_id.clone(), Some(backup_service_info), None);
            assert_eq!(migration_info(&contract, account_id), expected_res);
            expected_migration_state.insert(expected_res.0, (expected_res.1, expected_res.2));
        }

        let result = contract.migration_info();

        assert_eq!(*result, expected_migration_state);
    }

    #[test]
    fn test_register_backup_service_success_running() {
        let mut rng = StdRng::seed_from_u64(42);
        let (contract, _, participants) = running_contract(&mut rng);
        test_register_backup_service_success(&participants, contract, &mut rng);
    }

    #[test]
    fn test_register_backup_service_success_resharing() {
        let mut rng = StdRng::seed_from_u64(42);
        let resharing_state = state::test_utils::gen_resharing_state(NUM_DOMAINS, &mut rng).1;
        let participants = resharing_state
            .resharing_key
            .proposed_parameters()
            .participants()
            .clone();
        let resharing_state = ProtocolContractState::Resharing(resharing_state);
        let contract = MpcContract::new_from_protocol_state(resharing_state);
        test_register_backup_service_success(&participants, contract, &mut rng);
    }

    #[test]
    fn test_register_backup_service_success_initializing() {
        let mut rng = StdRng::seed_from_u64(42);
        let initializing_state =
            state::test_utils::gen_initializing_state(NUM_DOMAINS, 0, &mut rng).1;
        let participants = initializing_state
            .generating_key
            .proposed_parameters()
            .participants()
            .clone();
        let initializing_state = ProtocolContractState::Initializing(initializing_state);
        let contract = MpcContract::new_from_protocol_state(initializing_state);
        test_register_backup_service_success(&participants, contract, &mut rng);
    }

    #[test]
    #[should_panic(expected = "Attached deposit is lower than required")]
    fn start_node_migration__should_reject_when_no_deposit_attached() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let account_id = participants.participants()[0].0.clone();
        let mut test_env = Environment::new(None, Some(account_id), None, &mut rng);
        test_env.set_deposit(NearToken::ZERO);

        // panics via `require_deposit` before the migration is stored
        // When, Then
        let _ = contract.start_node_migration(api::test_utils::destination_of(
            &primitives::test_utils::node_for(
                &primitives::test_utils::gen_account_id(&mut rng),
                &mut rng,
            ),
        ));
    }

    #[test]
    #[should_panic(expected = "Attached deposit is lower than required")]
    fn cancel_node_migration__should_reject_when_no_deposit_attached() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let _ = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        let _ = contract.cancel_node_migration();
    }

    #[test]
    #[should_panic(expected = "Attached deposit is lower than required")]
    fn register_backup_service__should_reject_when_no_deposit_attached() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let account_id = participants.participants()[0].0.clone();
        let mut test_env = Environment::new(None, Some(account_id), None, &mut rng);
        test_env.set_deposit(NearToken::ZERO);
        let backup_service_info = BackupServiceInfo {
            public_key: primitives::test_utils::bogus_ed25519_public_key(&mut rng),
        };

        // panics via `require_deposit` before the backup service is stored
        // When, Then
        let _ = contract.register_backup_service(backup_service_info);
    }

    #[test]
    fn test_conclude_node_migration_success() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, participants) = running_contract(&mut rng);
        for (account_id, expected_participant_id, _) in participants.participants() {
            let attested_node = primitives::test_utils::node_for(account_id, &mut rng);
            let expected_info =
                api::test_utils::destination_of(&attested_node).destination_node_info;
            let setup = ConcludeNodeMigrationTestSetup {
                is_migration_started: true,
                attested_node,
                expected_error_check: None,
                expected_post_call_info: Some((
                    *expected_participant_id,
                    expected_info.into_contract_type(),
                )),
            };
            setup.run(&mut contract, &keyset, &mut rng);
        }
        assert!(contract.node_migrations.get_all().is_empty());
    }

    #[test]
    fn test_conclude_node_migration_migration_not_found() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, participants) = running_contract(&mut rng);
        for (account_id, expected_participant_id, expected_participant_info) in
            participants.participants()
        {
            let setup = ConcludeNodeMigrationTestSetup {
                is_migration_started: false,
                attested_node: primitives::test_utils::node_for(account_id, &mut rng),
                expected_error_check: Some(|k| {
                    matches!(
                        k,
                        Error::NodeMigrationError(NodeMigrationError::MigrationNotFound)
                    )
                }),
                expected_post_call_info: Some((
                    *expected_participant_id,
                    expected_participant_info.clone(),
                )),
            };
            setup.run(&mut contract, &keyset, &mut rng);
        }
    }

    #[test]
    fn test_conclude_node_migration_keyset_mismatch() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, mut keyset, participants) = running_contract(&mut rng);
        keyset.epoch_id = keyset.epoch_id.next();
        for (account_id, expected_participant_id, expected_participant_info) in
            participants.participants()
        {
            let setup = ConcludeNodeMigrationTestSetup {
                is_migration_started: true,
                attested_node: primitives::test_utils::node_for(account_id, &mut rng),
                expected_error_check: Some(|k| {
                    matches!(
                        k,
                        Error::NodeMigrationError(NodeMigrationError::KeysetMismatch { .. })
                    )
                }),
                expected_post_call_info: Some((
                    *expected_participant_id,
                    expected_participant_info.clone(),
                )),
            };
            setup.run(&mut contract, &keyset, &mut rng);
        }
    }

    #[test]
    fn test_conclude_node_migration_not_participant() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, _) = running_contract(&mut rng);
        let setup = ConcludeNodeMigrationTestSetup {
            is_migration_started: true,
            attested_node: primitives::test_utils::node_for(
                &primitives::test_utils::gen_account_id(&mut rng),
                &mut rng,
            ),
            expected_error_check: Some(|k| {
                matches!(k, Error::InvalidState(InvalidState::NotParticipant { .. }))
            }),
            expected_post_call_info: None,
        };
        setup.run(&mut contract, &keyset, &mut rng);
    }

    fn test_conclude_node_migration_failure_not_running(
        participants: &Participants,
        contract: &mut MpcContract,
        keyset: &Keyset,
        rng: &mut impl rand::RngExt,
    ) {
        for (account_id, expected_participant_id, expected_participant_info) in
            participants.participants()
        {
            let setup = ConcludeNodeMigrationTestSetup {
                is_migration_started: true,
                attested_node: primitives::test_utils::node_for(account_id, rng),
                expected_error_check: Some(|k| {
                    matches!(
                        k,
                        Error::InvalidState(InvalidState::ProtocolStateNotRunning)
                    )
                }),
                expected_post_call_info: Some((
                    *expected_participant_id,
                    expected_participant_info.clone(),
                )),
            };
            setup.run(contract, keyset, rng);
        }
    }

    #[test]
    fn test_conclude_node_migration_failure_resharing() {
        let mut rng = StdRng::seed_from_u64(42);
        let (_, resharing_state) = state::test_utils::gen_resharing_state(NUM_DOMAINS, &mut rng);

        let keyset = resharing_state.previous_running_state.keyset().clone();
        let participants = resharing_state
            .previous_running_state
            .participants()
            .clone();
        let resharing_state = ProtocolContractState::Resharing(resharing_state);
        let mut contract = MpcContract::new_from_protocol_state(resharing_state);
        test_conclude_node_migration_failure_not_running(
            &participants,
            &mut contract,
            &keyset,
            &mut rng,
        );
    }

    #[test]
    fn test_conclude_node_migration_failure_initializing() {
        let mut rng = StdRng::seed_from_u64(42);
        let (_, initializing) = state::test_utils::gen_initializing_state(NUM_DOMAINS, 0, &mut rng);

        let keyset = Keyset::new(
            initializing.generating_key.epoch_id(),
            initializing.generated_keys.clone(),
        );
        let participants = initializing
            .generating_key
            .proposed_parameters()
            .participants()
            .clone();
        let initializing_state = ProtocolContractState::Initializing(initializing);
        let mut contract = MpcContract::new_from_protocol_state(initializing_state);
        test_conclude_node_migration_failure_not_running(
            &participants,
            &mut contract,
            &keyset,
            &mut rng,
        );
    }

    struct ConcludeNodeMigrationTestSetup {
        is_migration_started: bool,
        attested_node: dtos::NodeInfo,
        expected_error_check: Option<fn(&Error) -> bool>,
        expected_post_call_info: Option<(ParticipantId, ParticipantInfo)>,
    }

    impl ConcludeNodeMigrationTestSetup {
        fn setup(&self, contract: &mut MpcContract) {
            if self.is_migration_started {
                contract.node_migrations.set_destination_node_info(
                    self.attested_node.account_id.clone(),
                    api::test_utils::destination_of(&self.attested_node),
                );
            }
            let insertion_result = contract.tee_state.verify_and_store_mock(
                self.attested_node.clone(),
                MpcMockAttestation::Valid,
                Duration::from_secs(contract.config.tee_upgrade_deadline_duration_seconds),
            );
            assert_eq!(insertion_result, Ok(true));
        }

        pub fn run(
            &self,
            contract: &mut MpcContract,
            keyset: &Keyset,
            rng: &mut impl rand::RngExt,
        ) {
            self.setup(contract);
            let account_id = &self.attested_node.account_id;
            let mut test_env = Environment::new(None, None, None, rng);
            test_env.set_signer(account_id);
            test_env.set_pk(self.attested_node.account_public_key.clone().into());

            let res = contract.conclude_node_migration(keyset.into_dto_type());

            if let Some(check) = &self.expected_error_check {
                let err = res.unwrap_err();
                assert!(check(&err), "Unexpected error kind: {:?}", err);
            } else {
                res.expect("Concluding a valid migration should succeed");
            }
            if let Some((expected_participant_id, expected_participant_info)) =
                &self.expected_post_call_info
            {
                let res_participants = {
                    match &contract.protocol_state {
                        ProtocolContractState::Running(running) => running.participants(),
                        ProtocolContractState::Resharing(resharing) => {
                            resharing.previous_running_state.participants()
                        }
                        ProtocolContractState::Initializing(initializing) => initializing
                            .generating_key
                            .proposed_parameters()
                            .participants(),
                        _ => panic!("expected different state"),
                    }
                };
                let found_info = res_participants.info(account_id).unwrap();
                assert_eq!(found_info, expected_participant_info);
                let found_id = res_participants.id(account_id).unwrap();
                assert_eq!(&found_id, expected_participant_id);
            }
        }
    }

    #[test]
    fn start_node_migration__should_reject_a_tls_key_held_by_another_participant() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let victim_tls_key = participants.participants()[1].2.tls_public_key.clone();
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        let destination = api::test_utils::destination_of(&primitives::test_utils::create_node(
            &account_id,
            &victim_tls_key,
            &mut rng,
        ));

        // When
        let result = contract.start_node_migration(destination);

        // Then
        assert_matches!(
            result.unwrap_err(),
            Error::NodeMigrationError(NodeMigrationError::TlsKeyAlreadyClaimed { .. })
        );
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id.clone(), None, None)
        );
    }

    #[test]
    fn start_node_migration__should_reject_a_destination_reusing_the_callers_current_tls_key() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, own_info) = participants.participants()[0].clone();
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        let destination = api::test_utils::destination_of(&primitives::test_utils::create_node(
            &account_id,
            &own_info.tls_public_key,
            &mut rng,
        ));

        // When
        let result = contract.start_node_migration(destination);

        // Then
        assert_matches!(
            result.unwrap_err(),
            Error::NodeMigrationError(NodeMigrationError::DestinationTlsKeyUnchanged)
        );
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id.clone(), None, None)
        );
    }

    #[test]
    fn conclude_node_migration__should_reject_a_destination_reusing_the_callers_current_tls_key() {
        // Given: a migration whose destination carries the caller's own registered TLS key,
        // stored directly so the `start_node_migration` guard is bypassed.
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, participants) = running_contract(&mut rng);
        let (account_id, participant_id, own_info) = participants.participants()[0].clone();

        // When, Then
        let setup = ConcludeNodeMigrationTestSetup {
            is_migration_started: true,
            attested_node: primitives::test_utils::create_node(
                &account_id,
                &own_info.tls_public_key,
                &mut rng,
            ),
            expected_error_check: Some(|k| {
                matches!(
                    k,
                    Error::NodeMigrationError(NodeMigrationError::DestinationTlsKeyUnchanged)
                )
            }),
            expected_post_call_info: Some((participant_id, own_info)),
        };
        setup.run(&mut contract, &keyset, &mut rng);
    }

    fn unstored_node(_: &mut MpcContract, rng: &mut impl rand::RngExt) -> dtos::NodeInfo {
        primitives::test_utils::node_for(&primitives::test_utils::gen_account_id(rng), rng)
    }

    fn node_of_another_account(
        contract: &mut MpcContract,
        rng: &mut impl rand::RngExt,
    ) -> dtos::NodeInfo {
        api::test_utils::must_attest_new_node(
            contract,
            &primitives::test_utils::gen_account_id(rng),
            rng,
        )
    }

    fn destination_node_not_found(_: &dtos::NodeInfo) -> NodeMigrationError {
        NodeMigrationError::DestinationNodeNotFound
    }

    fn tls_key_already_claimed(node: &dtos::NodeInfo) -> NodeMigrationError {
        NodeMigrationError::TlsKeyAlreadyClaimed {
            tls_public_key: node.tls_public_key.clone(),
            account_id: node.account_id.clone(),
        }
    }

    #[rstest]
    #[case::not_stored(unstored_node, destination_node_not_found)]
    #[case::attested_by_another_account(node_of_another_account, tls_key_already_claimed)]
    fn start_node_migration__should_reject_a_destination_node_the_caller_does_not_own(
        #[case] destination_node: fn(&mut MpcContract, &mut StdRng) -> dtos::NodeInfo,
        #[case] expected_error: fn(&dtos::NodeInfo) -> NodeMigrationError,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let node = destination_node(&mut contract, &mut rng);
        let destination = api::test_utils::destination_of(&node);
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);

        // When
        let result = contract.start_node_migration(destination);

        // Then
        assert_eq!(result, Err(expected_error(&node).into()));
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id, None, None)
        );
    }

    #[test]
    fn start_node_migration__should_reject_a_destination_node_with_an_expired_attestation() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        test_utils::set_block_secs(0);
        let node = api::test_utils::must_attest_new_node(&mut contract, &account_id, &mut rng);
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(account_id.clone())
                .predecessor_account_id(account_id.clone())
                .attached_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT)
                .block_timestamp((MOCK_EXPIRATION_DURATION_SECONDS + 1) * NANOS_PER_SECOND)
                .build()
        );

        // When
        let result = contract.start_node_migration(api::test_utils::destination_of(&node));

        // Then
        assert_matches!(
            result.unwrap_err(),
            Error::InvalidParameters(InvalidParameters::InvalidTeeRemoteAttestation { .. })
        );
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id, None, None)
        );
    }

    #[test]
    fn start_node_migration__should_reject_a_signer_key_other_than_the_attested_one() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let (account_id, _, _) = participants.participants()[0].clone();
        let node = api::test_utils::must_attest_new_node(&mut contract, &account_id, &mut rng);
        let other_signer_key = primitives::test_utils::bogus_ed25519_public_key(&mut rng);
        let destination = DestinationNodeInfo {
            signer_account_pk: other_signer_key.clone(),
            ..api::test_utils::destination_of(&node)
        };
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);

        // When
        let result = contract.start_node_migration(destination);

        // Then
        assert_eq!(
            result,
            Err(NodeMigrationError::DestinationSignerKeyMismatch {
                found: other_signer_key,
                expected: node.account_public_key,
            }
            .into())
        );
        assert_eq!(
            migration_info(&contract, &account_id),
            (account_id, None, None)
        );
    }

    #[test]
    fn conclude_node_migration__should_reject_a_tls_key_held_by_another_participant() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, participants) = running_contract(&mut rng);
        let (account_id, participant_id, own_info) = participants.participants()[0].clone();
        let victim_tls_key = participants.participants()[1].2.tls_public_key.clone();

        // When, Then
        let setup = ConcludeNodeMigrationTestSetup {
            is_migration_started: true,
            attested_node: primitives::test_utils::create_node(
                &account_id,
                &victim_tls_key,
                &mut rng,
            ),
            expected_error_check: Some(|k| {
                matches!(
                    k,
                    Error::NodeMigrationError(NodeMigrationError::TlsKeyAlreadyClaimed { .. })
                )
            }),
            expected_post_call_info: Some((participant_id, own_info)),
        };
        setup.run(&mut contract, &keyset, &mut rng);
    }

    #[rstest]
    #[case::not_stored(unstored_node, destination_node_not_found)]
    #[case::attested_by_another_account(node_of_another_account, tls_key_already_claimed)]
    fn conclude_node_migration__should_reject_a_destination_node_the_caller_does_not_own(
        #[case] destination_node: fn(&mut MpcContract, &mut StdRng) -> dtos::NodeInfo,
        #[case] expected_error: fn(&dtos::NodeInfo) -> NodeMigrationError,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, keyset, participants) = running_contract(&mut rng);
        let (account_id, participant_id, own_info) = participants.participants()[0].clone();
        api::test_utils::must_attest_new_node(&mut contract, &account_id, &mut rng);
        let node = destination_node(&mut contract, &mut rng);
        let destination = api::test_utils::destination_of(&node);
        contract
            .node_migrations
            .set_destination_node_info(account_id.clone(), destination.clone());
        let mut test_env = Environment::new(None, Some(account_id.clone()), None, &mut rng);
        test_env.set_pk(destination.signer_account_pk.into());

        // When
        let result = contract.conclude_node_migration(keyset.into_dto_type());

        // Then
        assert_eq!(result, Err(expected_error(&node).into()));
        let ProtocolContractState::Running(running) = &contract.protocol_state else {
            panic!("expected running state");
        };
        assert_eq!(running.participants().info(&account_id), Some(&own_info));
        assert_eq!(
            running.participants().id(&account_id).unwrap(),
            participant_id
        );
    }

    #[test]
    pub fn test_cleanup_orphaned_node_migrations() {
        let mut rng = StdRng::seed_from_u64(42);
        let (mut contract, _, participants) = running_contract(&mut rng);
        let mut expected_vals = BTreeMap::new();
        for (account_id, _, _) in participants.participants() {
            let destination_node_info = api::test_utils::destination_of(
                &primitives::test_utils::node_for(account_id, &mut rng),
            );

            contract
                .node_migrations
                .set_destination_node_info(account_id.clone(), destination_node_info.clone());
            let backup_service_info = BackupServiceInfo {
                public_key: primitives::test_utils::bogus_ed25519_public_key(&mut rng),
            };
            contract
                .node_migrations
                .set_backup_service_info(account_id.clone(), backup_service_info.clone());
            expected_vals.insert(
                account_id.clone(),
                (Some(backup_service_info), Some(destination_node_info)),
            );
        }
        let destination_node_info =
            api::test_utils::destination_of(&primitives::test_utils::node_for(
                &primitives::test_utils::gen_account_id(&mut rng),
                &mut rng,
            ));

        let non_participant_account_id = primitives::test_utils::gen_account_id(&mut rng);
        contract.node_migrations.set_destination_node_info(
            non_participant_account_id.clone(),
            destination_node_info.clone(),
        );
        let backup_service_info = BackupServiceInfo {
            public_key: primitives::test_utils::bogus_ed25519_public_key(&mut rng),
        };
        contract
            .node_migrations
            .set_backup_service_info(non_participant_account_id.clone(), backup_service_info);

        contract
            .cleanup_orphaned_node_migrations()
            .expect("Cleanup should succeed for valid migrations");

        let result = contract.migration_info();
        assert_eq!(*result, expected_vals);
    }
}
