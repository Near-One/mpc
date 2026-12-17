//! Per-node foreign-chain support reports and the RPC provider policy that together
//! decide which chains are available for verification.

use crate::errors::{Error, InvalidState};
use crate::foreign_chains_metadata;
use crate::primitives::key_state::AuthenticatedParticipantId;
use crate::state::ProtocolContractState;
use crate::{MpcContract, MpcContractExt};
use near_mpc_contract_interface::types::{self as dtos};
use near_sdk::{env, log, near};
use std::collections::BTreeSet;

#[near]
impl MpcContract {
    /// (Re)registers the foreign chains this node currently covers.
    #[handle_result]
    pub fn register_foreign_chains_config(
        &mut self,
        foreign_chains_config: dtos::ForeignChainsConfig,
    ) -> Result<(), Error> {
        let signer_account_id = Self::assert_caller_is_signer();
        let tls_key =
            self.signer_node_tls_key(&signer_account_id)
                .ok_or(InvalidState::NotParticipant {
                    account_id: signer_account_id,
                })?;

        self.foreign_chains
            .get_mut()
            .register(tls_key, foreign_chains_config);
        self.recompute_available_foreign_chains();

        Ok(())
    }

    /// No-op when outside [`ProtocolContractState::Running`] and [`ProtocolContractState::Resharing`].
    pub(crate) fn recompute_available_foreign_chains(&mut self) {
        let Ok(params) = self.protocol_state.threshold_parameters() else {
            return;
        };
        let Some(signing_threshold) = self.protocol_state.domain_registry().ok().and_then(|r| {
            r.domains()
                .iter()
                .filter(|d| d.purpose == dtos::DomainPurpose::ForeignTx)
                .map(|d| d.protocol.signing_threshold(d.reconstruction_threshold))
                .max()
        }) else {
            // No op if contract isn't in Running or Resharing state, or
            // there is no foreign tx domain registered.
            // Not panicking is intentional.
            log!("Skipping available foreign chains recomputation");
            return;
        };
        let active_tls_keys: BTreeSet<_> = params
            .participants()
            .participants()
            .iter()
            .map(|(_, _, info)| info.tls_public_key.clone())
            .collect();
        self.foreign_chains
            .get_mut()
            .update_available_chains_config_cache(&active_tls_keys, signing_threshold);
    }

    /// Vote on per-chain RPC provider whitelist state. The input is keyed by
    /// [`ForeignChain`](dtos::ForeignChain); each [`ChainEntry`](dtos::ChainEntry) value carries the proposed full provider list
    /// and the RPC response quorum for that chain. The chain's stored state is replaced
    /// once the governance threshold of participants has voted the same
    /// `(providers, quorum)` pair. [`NonEmptyBTreeMap`](near_mpc_bounded_collections::NonEmptyBTreeMap) enforces a non-empty batch and
    /// at-most-one entry per chain at deserialize time.
    #[handle_result]
    pub fn vote_update_foreign_chain_providers(
        &mut self,
        votes: near_mpc_bounded_collections::NonEmptyBTreeMap<dtos::ForeignChain, dtos::ChainEntry>,
    ) -> Result<Vec<dtos::ForeignChain>, Error> {
        log!(
            "vote_update_foreign_chain_providers: signer={}, n_votes={}",
            env::signer_account_id(),
            votes.len(),
        );
        self.voter_or_panic();

        let threshold_parameters = self
            .protocol_state
            .threshold_parameters()
            .expect("voter_or_panic() above already errors on NotInitialized");

        let participant = AuthenticatedParticipantId::new(threshold_parameters.participants())?;
        let applied = self.foreign_chains.get_mut().rpc_whitelist.vote(
            participant,
            votes,
            threshold_parameters,
        )?;
        log!(
            "vote_update_foreign_chain_providers: applied chains={:?}",
            applied,
        );
        if !applied.is_empty() {
            self.recompute_available_foreign_chains();
        }
        Ok(applied)
    }

    /// On-chain RPC provider whitelist keyed by [`ForeignChain`](dtos::ForeignChain). Nodes poll it to
    /// check their local config against it and to enforce each chain's RPC quorum.
    pub fn allowed_foreign_chain_providers(
        &self,
    ) -> std::collections::BTreeMap<dtos::ForeignChain, dtos::ChainEntry> {
        log!("allowed_foreign_chain_providers");
        self.foreign_chains.get().rpc_whitelist.entries.snapshot()
    }

    /// Drops non-participants' foreign chain configs and RPC provider votes, keeping participants' migration destination configs; callable by anyone in [`Running`](ProtocolContractState::Running).
    #[handle_result]
    pub fn clean_foreign_chain_data(&mut self) -> Result<(), Error> {
        log!(
            "clean_foreign_chain_data: signer={}",
            env::signer_account_id()
        );

        let participants = match &self.protocol_state {
            ProtocolContractState::Running(state) => state.participants(),
            _ => {
                return Err(InvalidState::ProtocolStateNotRunning.into());
            }
        };

        let active_tls_keys =
            foreign_chains_metadata::tls_keys_in_use(participants, &self.node_migrations);
        self.foreign_chains
            .get_mut()
            .remove_stale_configs(&active_tls_keys);

        self.foreign_chains
            .get_mut()
            .rpc_whitelist
            .votes
            .retain(participants);

        Ok(())
    }

    /// The **available** foreign chains: whitelisted chains that are supported
    /// by at least the signing threshold of active participants.
    pub fn get_available_foreign_chains(&self) -> dtos::AvailableForeignChains {
        self.foreign_chains.get().available_foreign_chains.clone()
    }

    /// Per-participant view of which foreign chains each node currently covers. Feeds the
    /// available-set computation ([`Self::get_available_foreign_chains`]) and coverage alerting.
    pub fn get_foreign_chains_configs(&self) -> dtos::ForeignChainsConfigs {
        self.foreign_chains.get().snapshot_by_node()
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::api;
    use crate::api::foreign_chain;
    use crate::api::node_migration::MINIMUM_NODE_MANAGEMENT_DEPOSIT;
    use crate::dto_mapping::IntoInterfaceType;
    use crate::primitives::key_state::{AttemptId, EpochId, KeyForDomain, Keyset};
    use crate::primitives::participants::ParticipantInfo;
    use crate::primitives::test_utils;
    use crate::primitives::thresholds::{
        GovernanceThreshold, GovernanceThresholdParameters, ProposedGovernanceThresholdParameters,
    };
    use crate::state::key_event::tests::Environment;
    use crate::state::running::RunningContractState;
    use dtos::{Curve, DomainConfig, DomainId, Protocol, ReconstructionThreshold};
    use near_mpc_bounded_collections::NonEmptyBTreeMap;
    use near_sdk::test_utils::VMContextBuilder;
    use near_sdk::{AccountId, NearToken, testing_env};
    use rand::{SeedableRng, rngs::StdRng};
    use rstest::rstest;
    use std::collections::BTreeMap;
    use std::panic;
    use std::str::FromStr;

    #[test]
    fn vote_update_foreign_chain_providers__should_apply_chain_and_return_it_when_threshold_reached()
     {
        // Given: a running contract with 4 participants and governance threshold 3.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let participant_account_ids: Vec<AccountId> = contract
            .protocol_state
            .threshold_parameters()
            .unwrap()
            .participants()
            .participants()
            .iter()
            .map(|(account_id, _, _)| account_id.clone())
            .collect();
        assert_eq!(participant_account_ids.len(), 4);

        let chain = dtos::ForeignChain::Ethereum;
        let entry = dtos::ChainEntry {
            providers: NonEmptyBTreeMap::new(
                dtos::ProviderId("alchemy".to_string()),
                dtos::ProviderConfig {
                    base_url: "https://alchemy.example.com".to_string(),
                    auth_scheme: dtos::AuthScheme::None,
                    chain_routing: dtos::ChainRouting::Embedded,
                },
            ),
            quorum: 1,
        };
        let batch = NonEmptyBTreeMap::new(chain, entry.clone());

        let vote_as = |contract: &mut MpcContract, account_id: &AccountId| {
            testing_env!(
                VMContextBuilder::new()
                    .signer_account_id(account_id.clone())
                    .predecessor_account_id(account_id.clone())
                    .build()
            );
            contract
                .vote_update_foreign_chain_providers(batch.clone())
                .expect("vote should succeed")
        };

        // When: first two participants vote (count = 2, below threshold 3).
        let applied_p0 = vote_as(&mut contract, &participant_account_ids[0]);
        let applied_p1 = vote_as(&mut contract, &participant_account_ids[1]);

        // Then: nothing applied yet.
        assert!(applied_p0.is_empty(), "1st vote should not apply");
        assert!(applied_p1.is_empty(), "2nd vote should not apply");
        assert!(contract.allowed_foreign_chain_providers().is_empty());

        // When: third participant votes (crosses threshold).
        let applied_p2 = vote_as(&mut contract, &participant_account_ids[2]);

        // Then: the chain is reported as applied this call and is now stored.
        assert_eq!(applied_p2, vec![chain]);
        let stored = contract.allowed_foreign_chain_providers();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored.get(&chain), Some(&entry));
    }

    #[test]
    #[should_panic(expected = "not a voter")]
    fn vote_update_foreign_chain_providers__should_panic_when_caller_is_not_a_participant() {
        // Given: a running contract whose participant set does NOT contain `non_participant`.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let non_participant = test_utils::gen_account_id(&mut rng);

        let batch = NonEmptyBTreeMap::new(
            dtos::ForeignChain::Ethereum,
            dtos::ChainEntry {
                providers: NonEmptyBTreeMap::new(
                    dtos::ProviderId("alchemy".to_string()),
                    dtos::ProviderConfig {
                        base_url: "https://alchemy.example.com".to_string(),
                        auth_scheme: dtos::AuthScheme::None,
                        chain_routing: dtos::ChainRouting::Embedded,
                    },
                ),
                quorum: 1,
            },
        );

        // When: a non-participant attempts to vote — voter_or_panic should reject.
        testing_env!(
            VMContextBuilder::new()
                .signer_account_id(non_participant.clone())
                .predecessor_account_id(non_participant)
                .build()
        );
        let _ = contract.vote_update_foreign_chain_providers(batch);
    }

    #[test]
    // Setup with 4 participants, first 3 supporting 4 chains, 4th one supports only 2.
    // Node operator of 4th node spins up new node and declares the migration, and the new node
    // registers config that supports all 4 chains.
    // Available chains should still be 2.
    // Node operator of 4th node migrates node to new node, and new node becomes participant,
    // then all 4 chains should be supported.
    fn get_available_foreign_chains__should_not_count_non_participant_node_config() {
        // Given: 4 participants, threshold 4 (all must agree); 4 chains whitelisted.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let all_chains = [
            dtos::ForeignChain::Bitcoin,
            dtos::ForeignChain::Ethereum,
            dtos::ForeignChain::Solana,
            dtos::ForeignChain::Bnb,
        ];
        let partial_chains = [dtos::ForeignChain::Bitcoin, dtos::ForeignChain::Ethereum];
        for chain in all_chains {
            foreign_chain::test_utils::whitelist_chain(&mut contract, chain);
        }

        // Raise both the governance threshold and ForeignTx domain threshold to 4 so that all
        // participants must cover a chain for it to be available.
        {
            let ProtocolContractState::Running(ref mut state) = contract.protocol_state else {
                panic!("expected Running");
            };
            state.parameters = GovernanceThresholdParameters::new(
                state.parameters.participants().clone(),
                GovernanceThreshold::new(4),
            )
            .unwrap();
            for domain in state.domains.domains_mut() {
                if domain.purpose == dtos::DomainPurpose::ForeignTx {
                    domain.reconstruction_threshold = ReconstructionThreshold::new(4);
                }
            }
        }

        let participants = contract
            .protocol_state
            .threshold_parameters()
            .unwrap()
            .participants()
            .clone();
        let participant_ids = api::test_utils::participant_account_ids(&contract);

        // Nodes 1-3 cover all 4 chains.
        for account_id in participant_ids.iter().take(3) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                all_chains,
                &mut rng,
            );
        }

        // Node 4 (active participant) only covers 2 chains.
        let operator4 = &participant_ids[3];
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            operator4,
            partial_chains,
            &mut rng,
        );

        // Operator 4's new migration node (not yet a participant) covers all 4 chains and registers.
        let new_node = api::test_utils::must_attest_new_node(&mut contract, operator4, &mut rng);
        contract.node_migrations.set_destination_node_info(
            operator4.clone(),
            api::test_utils::destination_of(&new_node),
        );
        let foreign_chains_config: dtos::ForeignChainsConfig =
            all_chains.into_iter().collect::<BTreeSet<_>>().into();
        let mut env = Environment::new(None, Some(operator4.clone()), None, &mut rng);
        env.set_pk(near_sdk::PublicKey::from(new_node.account_public_key));
        contract
            .register_foreign_chains_config(foreign_chains_config)
            .expect("declared migration target should be able to register");

        // Then: only 2 chains available — new node's config doesn't count since it's not a participant.
        let available = contract.get_available_foreign_chains();
        assert_eq!(available.len(), 2);
        assert!(available.contains(&dtos::ForeignChain::Bitcoin));
        assert!(available.contains(&dtos::ForeignChain::Ethereum));

        // When: migration completes — participant 4's TLS key is updated to the new node.
        let old_info = participants.info(operator4).unwrap().clone();
        let new_info = ParticipantInfo {
            tls_public_key: new_node.tls_public_key,
            ..old_info
        };
        {
            let ProtocolContractState::Running(ref mut state) = contract.protocol_state else {
                panic!("expected Running");
            };
            // Reconstruct GovernanceThresholdParameters with the updated participants.
            let mut updated_participants = state.parameters.participants().clone();
            updated_participants
                .update_info(operator4.clone(), new_info)
                .unwrap();
            state.parameters = GovernanceThresholdParameters::new(
                updated_participants,
                GovernanceThreshold::new(4),
            )
            .unwrap();
        }
        contract.recompute_available_foreign_chains();

        // Then: all 4 chains are now available.
        let available = contract.get_available_foreign_chains();
        assert_eq!(available.len(), 4);
    }

    #[test]
    fn conclude_node_migration__should_recompute_available_foreign_chains() {
        // Given: 4 participants, threshold 4; 4 chains whitelisted.
        // Node 4 supports only 2 chains.
        // Node 4's operator migrates to a new node that supports all 4 chains.
        // After conclude_node_migration the cache must reflect 4 chains without a manual recompute.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let all_chains = [
            dtos::ForeignChain::Bitcoin,
            dtos::ForeignChain::Ethereum,
            dtos::ForeignChain::Solana,
            dtos::ForeignChain::Bnb,
        ];
        let partial_chains = [dtos::ForeignChain::Bitcoin, dtos::ForeignChain::Ethereum];
        for chain in all_chains {
            foreign_chain::test_utils::whitelist_chain(&mut contract, chain);
        }
        {
            let ProtocolContractState::Running(ref mut state) = contract.protocol_state else {
                panic!("expected Running");
            };
            state.parameters = GovernanceThresholdParameters::new(
                state.parameters.participants().clone(),
                GovernanceThreshold::new(4),
            )
            .unwrap();
            for domain in state.domains.domains_mut() {
                if domain.purpose == dtos::DomainPurpose::ForeignTx {
                    domain.reconstruction_threshold = ReconstructionThreshold::new(4);
                }
            }
        }
        let participant_ids = api::test_utils::participant_account_ids(&contract);
        for account_id in participant_ids.iter().take(3) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                all_chains,
                &mut rng,
            );
        }
        let operator4 = &participant_ids[3];
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            operator4,
            partial_chains,
            &mut rng,
        );

        let available = contract.get_available_foreign_chains();
        assert_eq!(
            available.len(),
            2,
            "only partial chains available before migration"
        );

        // When: operator 4 migrates to a new node that supports all 4 chains.
        let new_node = api::test_utils::must_attest_new_node(&mut contract, operator4, &mut rng);
        let new_signer_near_pk = near_sdk::PublicKey::from(new_node.account_public_key.clone());
        contract.node_migrations.set_destination_node_info(
            operator4.clone(),
            api::test_utils::destination_of(&new_node),
        );

        // New node pre-registers its config.
        let mut env = Environment::new(None, Some(operator4.clone()), None, &mut rng);
        env.set_pk(new_signer_near_pk.clone());
        let full_config: dtos::ForeignChainsConfig =
            all_chains.into_iter().collect::<BTreeSet<_>>().into();
        contract
            .register_foreign_chains_config(full_config)
            .expect("new node should be able to register");

        let keyset = match &contract.protocol_state {
            ProtocolContractState::Running(s) => s.keyset.clone(),
            _ => panic!("expected Running"),
        };
        let mut env = Environment::new(None, Some(operator4.clone()), None, &mut rng);
        env.set_pk(new_signer_near_pk);
        contract
            .conclude_node_migration((&keyset).into_dto_type())
            .expect("migration should succeed");

        // Then: all 4 chains available — no manual recompute needed.
        let available = contract.get_available_foreign_chains();
        assert_eq!(available.len(), 4);
    }

    #[test]
    fn get_available_foreign_chains__should_include_chain_when_at_least_threshold_participants_cover_it()
     {
        // Given: 4 participants, signing threshold 3; Bitcoin whitelisted.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);

        // When: exactly the threshold (3) of 4 participants cover Bitcoin — one node does not.
        for account_id in participants.iter().take(3) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }

        // Then: Bitcoin is available. A single non-covering node cannot take it down — the
        // regression the legacy intersection rule had.
        let available = contract.get_available_foreign_chains();
        assert!(available.contains(&dtos::ForeignChain::Bitcoin));
        assert_eq!(available.len(), 1);
    }

    #[test]
    fn get_available_foreign_chains__should_exclude_chain_when_fewer_than_threshold_cover_it() {
        // Given: 4 participants, threshold 3; Bitcoin whitelisted.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);

        // When: only 2 of 4 (< threshold) cover Bitcoin.
        for account_id in participants.iter().take(2) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }

        // Then: Bitcoin is not available.
        let available = contract.get_available_foreign_chains();
        assert!(!available.contains(&dtos::ForeignChain::Bitcoin));
        assert!(available.is_empty());
    }

    #[test]
    fn get_available_foreign_chains__should_exclude_chain_that_is_covered_but_not_whitelisted() {
        // Given: 4 participants, threshold 3; Bitcoin is NOT whitelisted.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);

        // When: all 4 participants cover Bitcoin.
        for account_id in &participants {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }

        // Then: Bitcoin is still not available — `available` is a subset of `whitelisted`.
        let available = contract.get_available_foreign_chains();
        assert!(available.is_empty());
    }

    #[test]
    fn get_available_foreign_chains__should_only_include_whitelisted_chains_with_threshold_coverage()
     {
        // Given: 4 participants, threshold 3. Bitcoin and Ethereum are whitelisted; Solana is not.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Ethereum);

        // When (each participant registers its full covered set in one call, since a
        // registration replaces the participant's previously reported set):
        // - Bitcoin: covered by 3 participants (whitelisted + threshold) -> available.
        // - Ethereum: covered by 1 participant (whitelisted but under threshold) -> not available.
        // - Solana: covered by all 4 (threshold met but not whitelisted) -> not available.
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[0],
            [
                dtos::ForeignChain::Bitcoin,
                dtos::ForeignChain::Ethereum,
                dtos::ForeignChain::Solana,
            ],
            &mut rng,
        );
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[1],
            [dtos::ForeignChain::Bitcoin, dtos::ForeignChain::Solana],
            &mut rng,
        );
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[2],
            [dtos::ForeignChain::Bitcoin, dtos::ForeignChain::Solana],
            &mut rng,
        );
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[3],
            [dtos::ForeignChain::Solana],
            &mut rng,
        );

        // Then: only Bitcoin is available.
        let available = contract.get_available_foreign_chains();
        assert!(available.contains(&dtos::ForeignChain::Bitcoin));
        assert!(!available.contains(&dtos::ForeignChain::Ethereum));
        assert!(!available.contains(&dtos::ForeignChain::Solana));
        assert_eq!(available.len(), 1);
    }

    #[test]
    fn vote_update_foreign_chain_providers__should_populate_available_set_when_whitelisting_covered_chain()
     {
        // Given: 4 participants, threshold 3. Bitcoin is NOT yet whitelisted.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);

        // GovernanceThreshold (3) participants already cover Bitcoin — but the chain is not whitelisted,
        // so the cache must be empty.
        for account_id in participants.iter().take(3) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }
        assert!(contract.get_available_foreign_chains().is_empty());

        // When: whitelist Bitcoin (vote_update_foreign_chain_providers triggers a recompute).
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);

        // Then: cache flips from empty to populated.
        let available = contract.get_available_foreign_chains();
        assert!(available.contains(&dtos::ForeignChain::Bitcoin));
        assert_eq!(available.len(), 1);
    }

    #[test]
    fn clean_foreign_chain_data__should_drop_departed_participant_contribution_from_cache() {
        // Given: 4 participants, threshold 3, Bitcoin whitelisted.
        // Exactly 3 participants (0, 1, 2) cover Bitcoin → threshold met → available.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);
        for account_id in participants.iter().take(3) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }
        assert!(
            contract
                .get_available_foreign_chains()
                .contains(&dtos::ForeignChain::Bitcoin)
        );

        // Simulate resharing completion: the new Running state drops participant[2] and keeps
        // participant[3] (who has not registered any chain).  Participant[2]'s registration
        // entry is still in foreign_chains_configs — this is the stale data that
        // clean_foreign_chain_data must remove.
        let (domains, keyset) = {
            let ProtocolContractState::Running(ref state) = contract.protocol_state else {
                panic!("expected Running state");
            };
            (state.domains.clone(), state.keyset.clone())
        };
        let mut new_participants = {
            let ProtocolContractState::Running(ref state) = contract.protocol_state else {
                panic!("expected Running state");
            };
            state.parameters.participants().clone()
        };
        new_participants.remove(&participants[2]);
        // New Running: participants {0, 1, 3}, threshold 3.  Only 0 and 1 cover Bitcoin → 2 < 3.
        let new_params = GovernanceThresholdParameters::new_unvalidated(
            new_participants,
            GovernanceThreshold::new(3),
        );
        contract.protocol_state =
            ProtocolContractState::Running(RunningContractState::new(domains, keyset, new_params));

        // When: vote_reshared recomputes the cache, then clean_foreign_chain_data
        // prunes participant[2]'s stale storage entry.
        contract.recompute_available_foreign_chains();
        contract
            .clean_foreign_chain_data()
            .expect("clean should succeed");

        // Then: 2 participants cover Bitcoin (< threshold 3) → no longer available.
        let available = contract.get_available_foreign_chains();
        assert!(!available.contains(&dtos::ForeignChain::Bitcoin));
        assert!(available.is_empty());
    }

    #[test]
    fn recompute_available_foreign_chains__should_update_cache_during_resharing() {
        // Given: Running contract with Bitcoin whitelisted; threshold 3, only 2 participants
        // registered → Bitcoin not yet available.
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup_with_protocol(
            Protocol::CaitSith,
            dtos::DomainPurpose::ForeignTx,
            &mut rng,
        );
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);
        for account_id in participants.iter().take(2) {
            foreign_chain::test_utils::register_foreign_chains_config_for(
                &mut contract,
                account_id,
                [dtos::ForeignChain::Bitcoin],
                &mut rng,
            );
        }
        assert!(contract.get_available_foreign_chains().is_empty());

        // Transition to Resharing. Use the same participant set so mocked attestations remain valid.
        let ProtocolContractState::Running(ref state) = contract.protocol_state else {
            panic!("expected Running state");
        };
        let proposal =
            ProposedGovernanceThresholdParameters::new(state.parameters.clone(), BTreeMap::new());
        api::test_utils::vote_into_resharing(&mut contract, &proposal);

        // When: the 3rd participant (from the old running set) registers during Resharing.
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[2],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );

        // Then: cache updated using the embedded previous running-state — Bitcoin now available.
        assert!(
            contract
                .get_available_foreign_chains()
                .contains(&dtos::ForeignChain::Bitcoin)
        );
    }

    #[test]
    fn recompute_available_foreign_chains__should_use_domain_threshold_not_governance_threshold() {
        // Given: 4 participants, governance threshold=3, ForeignTx domain reconstruction_threshold=2.
        // Only 2 supporters will register — below governance threshold but meets domain threshold.
        let mut rng = StdRng::seed_from_u64(42);
        let parameters = GovernanceThresholdParameters::new(
            test_utils::gen_participants(4, &mut rng),
            GovernanceThreshold::new(3),
        )
        .unwrap();
        let mut contract = api::test_utils::init_running_with_domain(
            &parameters,
            DomainConfig {
                id: DomainId::default(),
                protocol: Protocol::CaitSith,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: dtos::DomainPurpose::ForeignTx,
            },
        );
        api::test_utils::prepay_and_attest_all_participants(&mut contract, &mut rng);
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);

        // When: exactly 2 participants register Bitcoin (meets domain threshold=2, below governance threshold=3).
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[0],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[1],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );

        // Then: Bitcoin is available — the ForeignTx domain threshold (2) is used, not governance (3).
        assert!(
            contract
                .get_available_foreign_chains()
                .contains(&dtos::ForeignChain::Bitcoin),
            "chain should be available at domain threshold=2 even though governance threshold=3"
        );
    }

    #[test]
    fn recompute_available_foreign_chains__should_use_max_threshold_across_foreign_tx_domains() {
        // Given
        // The lower-threshold domain is listed first so a regression to `.find()` would pick
        // threshold=2, whereas `.max()` across both foreign-tx domains picks threshold=3.
        let contract_account_id = AccountId::from_str("contract_account.near").unwrap();
        testing_env!(
            VMContextBuilder::new()
                .attached_deposit(NearToken::from_yoctonear(1))
                .predecessor_account_id(contract_account_id.clone())
                .current_account_id(contract_account_id)
                .build()
        );
        let foreign_tx_domain = |id: u64, threshold: u64| DomainConfig {
            id: DomainId(id),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(threshold),
            purpose: dtos::DomainPurpose::ForeignTx,
        };
        let domains = vec![foreign_tx_domain(0, 2), foreign_tx_domain(1, 3)];
        let mut rng = StdRng::seed_from_u64(42);
        let keys_for_domains = domains
            .iter()
            .map(|domain| {
                let (pk, _sk) =
                    api::test_utils::make_public_key_for_curve(Curve::Secp256k1, &mut rng);
                KeyForDomain {
                    domain_id: domain.id,
                    key: pk.try_into().unwrap(),
                    attempt: AttemptId::new(),
                }
            })
            .collect();
        let keyset = Keyset::new(EpochId::new(0), keys_for_domains);
        let parameters = GovernanceThresholdParameters::new(
            test_utils::gen_participants(4, &mut rng),
            GovernanceThreshold::new(3),
        )
        .unwrap();
        let mut contract = MpcContract::init_running(
            domains,
            DomainId(2),
            (&keyset).into_dto_type(),
            (&parameters).into_dto_type(),
            test_utils::bogus_tee_verifier_account_id(),
            test_utils::bogus_genesis_hash(),
            None,
        )
        .unwrap();
        api::test_utils::prepay_and_attest_all_participants(&mut contract, &mut rng);
        let participants = api::test_utils::participant_account_ids(&contract);
        foreign_chain::test_utils::whitelist_chain(&mut contract, dtos::ForeignChain::Bitcoin);

        // When
        let bitcoin_available = |contract: &MpcContract| {
            contract
                .get_available_foreign_chains()
                .contains(&dtos::ForeignChain::Bitcoin)
        };
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[0],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[1],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );
        let available_below_threshold = bitcoin_available(&contract);
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &participants[2],
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );
        let available_at_threshold = bitcoin_available(&contract);

        // Then
        assert!(
            !available_below_threshold,
            "2 supporters is below the max foreign-tx threshold (3)"
        );
        assert!(
            available_at_threshold,
            "3 supporters meets the max foreign-tx threshold (3)"
        );
    }

    #[test]
    fn register_foreign_chains_config__should_accept_only_proposed_participants_during_resharing() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let mut all_participants = contract
            .protocol_state
            .threshold_parameters()
            .unwrap()
            .participants()
            .clone();
        let (joining, joining_info) = test_utils::gen_participant(100, &mut rng);
        all_participants
            .insert(joining.clone(), joining_info.clone())
            .expect("new participant should be inserted");
        let (departing, _, departing_info) = all_participants.participants()[0].clone();
        let proposed = GovernanceThresholdParameters::new(
            all_participants.subset(1..5),
            GovernanceThreshold::new(3),
        )
        .unwrap();
        let proposal = ProposedGovernanceThresholdParameters::new(proposed, BTreeMap::new());
        api::test_utils::prepay_and_submit_mock_attestation(
            &mut contract,
            &joining,
            joining_info.tls_public_key.clone(),
            &mut rng,
        )
        .expect("the joining participant's attestation should be accepted");
        api::test_utils::vote_into_resharing(&mut contract, &proposal);
        let joining_pk =
            api::test_utils::must_get_attested_signer_key(&contract, &joining_info.tls_public_key);
        let departing_pk = api::test_utils::must_get_attested_signer_key(
            &contract,
            &departing_info.tls_public_key,
        );

        // When
        let joining_result = register_bitcoin_as(&mut contract, &joining, joining_pk, &mut rng);
        let departing_result =
            register_bitcoin_as(&mut contract, &departing, departing_pk, &mut rng);

        // Then
        assert_eq!(joining_result, Ok(()));
        assert!(has_config(&contract, &joining_info.tls_public_key));
        assert_eq!(departing_result, not_participant(&departing));
        assert!(!has_config(&contract, &departing_info.tls_public_key));
    }

    fn register_bitcoin_as(
        contract: &mut MpcContract,
        account_id: &AccountId,
        signer_pk: near_sdk::PublicKey,
        rng: &mut impl rand::RngExt,
    ) -> Result<(), Error> {
        let mut env = Environment::new(None, Some(account_id.clone()), None, rng);
        env.set_pk(signer_pk);
        contract
            .register_foreign_chains_config(BTreeSet::from([dtos::ForeignChain::Bitcoin]).into())
    }

    fn not_participant(account_id: &AccountId) -> Result<(), Error> {
        Err(InvalidState::NotParticipant {
            account_id: account_id.clone(),
        }
        .into())
    }

    fn has_config(contract: &MpcContract, tls_public_key: &dtos::Ed25519PublicKey) -> bool {
        contract
            .foreign_chains
            .get()
            .foreign_chains_configs
            .contains_key(tls_public_key)
    }

    #[test]
    fn register_foreign_chains_config__should_allow_migration_destination_to_register_alongside_current_node()
     {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let operator = api::test_utils::participant_account_ids(&contract)[0].clone();
        let current_tls_key = contract
            .protocol_state
            .threshold_parameters()
            .unwrap()
            .participants()
            .info(&operator)
            .unwrap()
            .tls_public_key
            .clone();
        foreign_chain::test_utils::register_foreign_chains_config_for(
            &mut contract,
            &operator,
            [dtos::ForeignChain::Bitcoin],
            &mut rng,
        );
        let destination = api::test_utils::must_attest_new_node(&mut contract, &operator, &mut rng);
        let mut env = Environment::new(None, Some(operator.clone()), None, &mut rng);
        env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        contract
            .start_node_migration(api::test_utils::destination_of(&destination))
            .expect("participant should be able to start a node migration");

        // When
        let result = register_bitcoin_as(
            &mut contract,
            &operator,
            near_sdk::PublicKey::from(destination.account_public_key.clone()),
            &mut rng,
        );

        // Then
        assert_eq!(result, Ok(()));
        assert!(has_config(&contract, &current_tls_key));
        assert!(has_config(&contract, &destination.tls_public_key));
    }

    #[test]
    fn register_foreign_chains_config__should_reject_previous_node_after_migration_concludes() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let operator = api::test_utils::participant_account_ids(&contract)[0].clone();
        let previous_tls_key = contract
            .protocol_state
            .threshold_parameters()
            .unwrap()
            .participants()
            .info(&operator)
            .unwrap()
            .tls_public_key
            .clone();
        let previous_node_pk =
            api::test_utils::must_get_attested_signer_key(&contract, &previous_tls_key);
        let destination = api::test_utils::must_attest_new_node(&mut contract, &operator, &mut rng);
        let mut env = Environment::new(None, Some(operator.clone()), None, &mut rng);
        env.set_deposit(MINIMUM_NODE_MANAGEMENT_DEPOSIT);
        contract
            .start_node_migration(api::test_utils::destination_of(&destination))
            .expect("participant should be able to start a node migration");
        let ProtocolContractState::Running(state) = &contract.protocol_state else {
            panic!("expected Running");
        };
        let keyset = state.keyset.clone();
        let mut env = Environment::new(None, Some(operator.clone()), None, &mut rng);
        env.set_pk(near_sdk::PublicKey::from(
            destination.account_public_key.clone(),
        ));
        contract
            .conclude_node_migration((&keyset).into_dto_type())
            .expect("migration should conclude");

        // When
        let result = register_bitcoin_as(&mut contract, &operator, previous_node_pk, &mut rng);

        // Then
        assert_eq!(result, not_participant(&operator));
        assert!(!has_config(&contract, &previous_tls_key));
    }

    #[test]
    fn register_foreign_chains_config__should_reject_attested_node_of_participant_without_migration()
     {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let operator = api::test_utils::participant_account_ids(&contract)[0].clone();
        let second_node = api::test_utils::must_attest_new_node(&mut contract, &operator, &mut rng);

        // When
        let result = register_bitcoin_as(
            &mut contract,
            &operator,
            near_sdk::PublicKey::from(second_node.account_public_key.clone()),
            &mut rng,
        );

        // Then
        assert_eq!(result, not_participant(&operator));
        assert!(!has_config(&contract, &second_node.tls_public_key));
    }

    #[test]
    fn register_foreign_chains_config__should_reject_attested_non_participant_with_declared_migration()
     {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let non_participant = test_utils::gen_account_id(&mut rng);
        let node = api::test_utils::must_attest_new_node(&mut contract, &non_participant, &mut rng);
        contract.node_migrations.set_destination_node_info(
            non_participant.clone(),
            api::test_utils::destination_of(&node),
        );

        // When
        let result = register_bitcoin_as(
            &mut contract,
            &non_participant,
            near_sdk::PublicKey::from(node.account_public_key.clone()),
            &mut rng,
        );

        // Then
        assert_eq!(result, not_participant(&non_participant));
        assert!(!has_config(&contract, &node.tls_public_key));
    }

    #[rstest]
    #[case::operator_key(test_utils::bogus_ed25519_near_public_key)]
    #[case::non_ed25519_key(|_: &mut StdRng| {
        near_sdk::PublicKey::from_parts(near_sdk::CurveType::SECP256K1, vec![1; 64]).unwrap()
    })]
    fn register_foreign_chains_config__should_reject_signer_key_of_neither_current_nor_destination_node(
        #[case] gen_signer_pk: fn(&mut StdRng) -> near_sdk::PublicKey,
    ) {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let operator = api::test_utils::participant_account_ids(&contract)[0].clone();
        let destination = api::test_utils::must_attest_new_node(&mut contract, &operator, &mut rng);
        contract.node_migrations.set_destination_node_info(
            operator.clone(),
            api::test_utils::destination_of(&destination),
        );
        let signer_pk = gen_signer_pk(&mut rng);

        // When
        let result = register_bitcoin_as(&mut contract, &operator, signer_pk, &mut rng);

        // Then
        assert_eq!(result, not_participant(&operator));
    }

    #[test]
    fn clean_foreign_chain_data__should_keep_config_of_ongoing_migration_destination() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let (_context, mut contract, _) = api::test_utils::basic_setup(Curve::Secp256k1, &mut rng);
        let operator = api::test_utils::participant_account_ids(&contract)[0].clone();
        let destination = api::test_utils::must_attest_new_node(&mut contract, &operator, &mut rng);
        contract.node_migrations.set_destination_node_info(
            operator.clone(),
            api::test_utils::destination_of(&destination),
        );
        register_bitcoin_as(
            &mut contract,
            &operator,
            near_sdk::PublicKey::from(destination.account_public_key.clone()),
            &mut rng,
        )
        .expect("migration destination of a participant can register");
        contract.foreign_chains.get_mut().register(
            test_utils::bogus_ed25519_public_key(&mut rng),
            BTreeSet::from([dtos::ForeignChain::Bitcoin]).into(),
        );

        // When
        let result = contract.clean_foreign_chain_data();

        // Then
        assert_eq!(result, Ok(()));
        let config_keys: BTreeSet<dtos::Ed25519PublicKey> = contract
            .foreign_chains
            .get()
            .foreign_chains_configs
            .keys()
            .cloned()
            .collect();
        assert_eq!(config_keys, BTreeSet::from([destination.tls_public_key]));
    }
}
