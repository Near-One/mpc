#![allow(non_snake_case)]

use crate::sandbox::utils;
use crate::sandbox::{
    common::{self, SandboxTestSetup},
    utils::{
        consts::ALL_PROTOCOLS,
        interface::IntoContractType,
        sandbox_mpc_contract::{SandboxMpcContract, SandboxMpcContractExt as _},
        sign_utils::DomainResponseTest,
        transactions::CallMpcContract,
    },
};
use anyhow::Result;
use mpc_contract::primitives::{self, participants::Participants};
use mpc_primitives::hash::{LauncherImageHash, NodeImageHash};
use near_mpc_contract_interface::deposits::STORAGE_BYTE_COST_YOCTONEAR;
use near_mpc_contract_interface::method_names;
use near_mpc_contract_interface::types::{
    self as dtos, Attestation, MockAttestation, Protocol, VerifiedAttestation,
};
use near_workspaces::types::{KeyType, NearToken, SecretKey};
use near_workspaces::{AccessKey, Account};
use rand::{SeedableRng, rngs::StdRng};
use test_utils::attestation;

/// Tests the basic code hash voting mechanism including threshold behavior and vote stability.
/// Validates that votes below threshold don't allow hashes, reaching threshold allows them,
/// and additional votes don't change the allowed state or latest hash.
#[tokio::test]
async fn test_vote_mpc_node_manifest_digest_basic_threshold_and_stability() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let threshold = utils::mpc_contract::assert_running_return_threshold(&contract).await;

    let allowed_mpc_image_digest = attestation::image_digest();

    // Initially, there should be no allowed hashes
    assert_allowed_docker_image_hashes(&contract, &[]).await;

    // First votes - should not be enough
    for account in mpc_signer_accounts.iter().take((threshold.0 - 1) as usize) {
        utils::mpc_contract::vote_for_hash(account, &contract, &allowed_mpc_image_digest).await?;
        assert_allowed_docker_image_hashes(&contract, &[]).await;
    }

    // `threshold`-th vote - should reach threshold
    utils::mpc_contract::vote_for_hash(
        &mpc_signer_accounts[(threshold.0 - 1) as usize],
        &contract,
        &allowed_mpc_image_digest,
    )
    .await?;
    assert_allowed_docker_image_hashes(&contract, &[allowed_mpc_image_digest]).await;

    // Additional votes - should not change the allowed hashes
    const EXTRA_VOTES_TO_TEST_STABILITY: usize = 4;
    for _ in 0..EXTRA_VOTES_TO_TEST_STABILITY {
        utils::mpc_contract::vote_for_hash(
            &mpc_signer_accounts[2],
            &contract,
            &allowed_mpc_image_digest,
        )
        .await?;
        // Should still have exactly one hash
        assert_allowed_docker_image_hashes(&contract, &[allowed_mpc_image_digest]).await;
    }

    Ok(())
}

/// Tests that once a code hash reaches voting threshold and becomes allowed,
/// it remains in the allowed list even when participants change their votes away from it.
#[tokio::test]
async fn test_vote_mpc_node_manifest_digest_approved_hashes_persist_after_vote_changes()
-> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let threshold = utils::mpc_contract::assert_running_return_threshold(&contract).await;
    // This is necessary for some parts of the test below
    assert!((threshold.0 as usize) < mpc_signer_accounts.len());
    let first_hash = attestation::image_digest();

    let arbitrary_bytes = [2; 32];
    let second_hash = NodeImageHash::from(arbitrary_bytes);

    // Initially, there should be no allowed hashes
    assert_allowed_docker_image_hashes(&contract, &[]).await;

    // Initial votes for first hash - reach threshold
    for account in mpc_signer_accounts.iter().take(threshold.0 as usize) {
        utils::mpc_contract::vote_for_hash(account, &contract, &first_hash).await?;
    }

    // Verify first hash is allowed
    assert_allowed_docker_image_hashes(&contract, &[first_hash]).await;

    // Participant 0 changes vote to second hash
    utils::mpc_contract::vote_for_hash(&mpc_signer_accounts[0], &contract, &second_hash).await?;

    // First hash should still be allowed
    // Second hash should not be allowed yet (only 1 vote)
    assert_allowed_docker_image_hashes(&contract, &[first_hash]).await;

    // Participants 2..threshold votes for second hash - should reach threshold
    for account in mpc_signer_accounts
        .iter()
        .skip(2)
        .take(threshold.0 as usize - 1)
    {
        utils::mpc_contract::vote_for_hash(account, &contract, &second_hash).await?;
    }

    // Now both hashes should be allowed
    assert_allowed_docker_image_hashes(&contract, &[second_hash, first_hash]).await;

    // Participant 1 also changes vote to second hash
    utils::mpc_contract::vote_for_hash(&mpc_signer_accounts[1], &contract, &second_hash).await?;

    // Both hashes should still be allowed (once a hash reaches threshold, it stays)
    // Second hash should still be allowed (threshold + 1 votes)
    assert_allowed_docker_image_hashes(&contract, &[second_hash, first_hash]).await;

    Ok(())
}

/// Tests that vote_mpc_node_manifest_digest does not accept votes from a randomly generated
/// account id that is not in the participant list
#[tokio::test]
async fn test_vote_mpc_node_manifest_digest_doesnt_accept_account_id_not_in_participant_list()
-> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker, contract, ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let random_account = &common::gen_accounts(&worker, 1, &mut rng).await.0[0];
    let allowed_mpc_image_digest = attestation::image_digest();

    let res = random_account
        .call_mpc(contract.id())
        .vote_mpc_node_manifest_digest(allowed_mpc_image_digest)
        .await?;
    let Err(err) = res.into_result() else {
        panic!(
            "vote_mpc_node_manifest_digest should not accept votes from a randomly generated account id that is not in the participant list"
        );
    };
    let err_str = format!("{:?}", err);
    assert!(
        err_str.contains("NotParticipant"),
        "Expected NotParticipant error, got: {err_str}"
    );
    Ok(())
}

async fn assert_allowed_docker_image_hashes(
    contract: &SandboxMpcContract,
    expected: &[NodeImageHash],
) {
    let entries = contract
        .allowed_docker_image_hashes()
        .await
        .expect("allowed_docker_image_hashes view should succeed")
        .value;

    let hashes: Vec<NodeImageHash> = entries.iter().map(|entry| entry.image_hash).collect();
    assert_eq!(hashes, expected);

    let Some((newest, superseded)) = entries.split_first() else {
        return;
    };
    assert_eq!(newest.expiry_timestamp_seconds, None);

    let expiries: Vec<u64> = superseded
        .iter()
        .map(|entry| {
            entry
                .expiry_timestamp_seconds
                .expect("superseded hashes have an eviction time")
        })
        .collect();
    assert!(
        expiries.is_sorted_by(|a, b| a >= b),
        "eviction times must be descending, got {expiries:?}"
    );
}

// / **Mock attestation bypass** - Tests that participant info submission succeeds with mock attestation.
// / Different from the dstack attestation tests above, this uses a mock attestation which bypasses complex TEE verification.
/// This demonstrates that the submission mechanism itself works when attestation verification passes.
#[tokio::test]
async fn test_submit_participant_info_succeeds_with_mock_attestation() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let success = utils::mpc_contract::prepay_and_submit_participant_info(
        &mpc_signer_accounts[0],
        &contract,
        &Attestation::Mock(MockAttestation::Valid),
        &attestation::p2p_tls_key().into(),
    )
    .await?
    .is_success();
    assert!(success);
    Ok(())
}

#[tokio::test]
async fn submit_participant_info__should_accept_zero_deposit_via_function_call_key() -> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let account = &mpc_signer_accounts[0];
    let participants = utils::mpc_contract::assert_running_return_participants(&contract).await?;
    let tls_key = participants
        .participants
        .iter()
        .find(|(id, _, _)| id == account.id())
        .map(|(_, _, info)| info.tls_public_key.clone())
        .expect("participant must exist");
    let attestation = Attestation::Mock(MockAttestation::Valid);

    let fc_sk = SecretKey::from_seed(KeyType::ED25519, "function-call-key");
    account
        .batch(account.id())
        .add_key(
            fc_sk.public_key(),
            AccessKey::function_call_access(contract.id(), &[], None),
        )
        .transact()
        .await?
        .into_result()?;
    let fc_account = Account::from_secret_key(account.id().clone(), fc_sk, &worker);

    // When
    let outcome = utils::mpc_contract::submit_participant_info(
        &fc_account,
        &contract,
        &attestation,
        &tls_key,
    )
    .await?;

    // Then
    assert!(
        outcome.is_success(),
        "zero-deposit fc submission must succeed: {outcome:?}"
    );
    Ok(())
}

/// **`clean_tee_status` when called by an external account** — the call succeeds and the
/// endpoint leaves the stored attestations untouched. Attestation pruning is handled by the
/// separate `clean_invalid_attestations` endpoint.
#[tokio::test]
async fn clean_tee_status__should_succeed_for_external_caller_and_leave_attestations_alone()
-> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let participants: Participants =
        (&utils::mpc_contract::assert_running_return_participants(&contract).await?)
            .into_contract_type();
    let participant_nodes = common::build_sandbox_nodes(&participants, &mpc_signer_accounts);

    // Verify current participants have TEE data
    assert_eq!(
        utils::mpc_contract::get_tee_accounts(&contract).await?,
        participant_nodes
    );

    // Create additional accounts (non-participants) and submit TEE info for them
    const NUM_ADDITIONAL_ACCOUNTS: usize = 2;
    let (mut additional_accounts, additional_participants) =
        common::gen_accounts(&worker, NUM_ADDITIONAL_ACCOUNTS, &mut rng).await;
    let additional_nodes =
        common::build_sandbox_nodes(&additional_participants, &additional_accounts);
    common::prepay_and_submit_tee_attestations(
        &contract,
        &mut additional_accounts,
        &additional_nodes,
    )
    .await?;

    // Verify we have TEE data for all accounts before cleanup
    let tee_participants_before = utils::mpc_contract::get_tee_accounts(&contract).await?;
    let expected_union = &additional_nodes | &participant_nodes;
    assert_eq!(tee_participants_before, expected_union);

    // When
    let external_account = worker.dev_create_account().await?;
    let result = external_account
        .call_mpc(contract.id())
        .clean_tee_status()
        .await?;

    assert!(result.is_success());

    // Then: stored attestations are unchanged — vote-only cleanup.
    let tee_participants_after = utils::mpc_contract::get_tee_accounts(&contract).await?;
    assert_eq!(tee_participants_after, expected_union);

    Ok(())
}

/// **`clean_invalid_attestations` end-to-end** — an attestation whose expiry has passed
/// is evicted from storage when the endpoint is invoked. Restores the
/// functional cleanup-path coverage previously asserted via `clean_tee_status`.
#[tokio::test]
async fn clean_invalid_attestations__should_remove_expired_entries() -> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    // `verify()` at insert time rejects attestations that are already expired, so the
    // expiring attestation is submitted with an expiry a few seconds in the future and
    // the test then fast-forwards past it. 100 blocks is enough that the block
    // timestamp reliably advances past a 5-second expiry window.
    const ATTESTATION_EXPIRY_SECONDS: u64 = 5;
    const BLOCKS_TO_FAST_FORWARD: u64 = 100;

    // Given
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let participants: Participants =
        (&utils::mpc_contract::assert_running_return_participants(&contract).await?)
            .into_contract_type();
    let participant_nodes = common::build_sandbox_nodes(&participants, &mpc_signer_accounts);

    // Submit an attestation from a non-participant that will expire shortly.
    let (stale_accounts, _stale_participants) = common::gen_accounts(&worker, 1, &mut rng).await;
    let stale_account = &stale_accounts[0];
    let stale_tls_key: dtos::Ed25519PublicKey = attestation::p2p_tls_key().into();
    let block_info = worker.view_block().await?;
    let expiry_timestamp_seconds =
        block_info.timestamp() / 1_000_000_000 + ATTESTATION_EXPIRY_SECONDS;
    let expiring_attestation =
        Attestation::Mock(attestation::mock_expiring_at(expiry_timestamp_seconds));
    let submit_result = utils::mpc_contract::prepay_and_submit_participant_info(
        stale_account,
        &contract,
        &expiring_attestation,
        &stale_tls_key,
    )
    .await?;
    assert!(submit_result.is_success());

    let before_cleanup = utils::mpc_contract::get_tee_accounts(&contract).await?;
    assert_eq!(before_cleanup.len(), participant_nodes.len() + 1);

    // Advance past the expiry.
    worker.fast_forward(BLOCKS_TO_FAST_FORWARD).await?;

    // When: any account calls `clean_invalid_attestations` with a scan budget large enough
    // to cover every stored entry.
    let scan_budget: u32 = (before_cleanup.len() as u32) + 1;
    let result = contract.clean_invalid_attestations(scan_budget).await?;
    assert!(result.is_success());

    // Then: the expired entry is evicted while the valid participant entries remain.
    let after_cleanup = utils::mpc_contract::get_tee_accounts(&contract).await?;
    assert_eq!(after_cleanup, participant_nodes);

    Ok(())
}

#[tokio::test]
async fn new_hash_and_previous_hashes_under_grace_period_pass_attestation_verification()
-> Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let threshold = utils::mpc_contract::assert_running_return_threshold(&contract).await;
    let hash_1 = [1; 32];
    let hash_2 = [2; 32];
    let hash_3 = [3; 32];

    let participant_account_1 = &mpc_signer_accounts[0];

    // Initially, there should be no allowed hashes
    assert_allowed_docker_image_hashes(&contract, &[]).await;

    let hashes = [hash_1, hash_2, hash_3];

    for (i, current_hash) in hashes.iter().enumerate() {
        let hash = NodeImageHash::from(*current_hash);
        for account in mpc_signer_accounts.iter().take(threshold.0 as usize) {
            utils::mpc_contract::vote_for_hash(account, &contract, &hash).await?;
        }

        let previous_and_current_approved_hashes = &hashes[..=i];

        // One grant covers the whole loop: every iteration re-submits the same TLS key, so only
        // the first stores a new entry.
        let prepayment = utils::mpc_contract::prepay_attestation_grants(
            participant_account_1,
            &contract,
            participant_account_1.id(),
            1,
        )
        .await?;
        assert!(prepayment.is_success(), "prepayment failed: {prepayment:?}");
        for approved_hash in previous_and_current_approved_hashes {
            let mock_attestation = MockAttestation::WithConstraints {
                mpc_docker_image_hash: Some((*approved_hash).into()),
                launcher_docker_compose_hash: None,
                expiry_timestamp_seconds: None,
                expected_measurements: None,
            };
            let attestation = Attestation::Mock(mock_attestation);

            let dummy_tls_key = attestation::p2p_tls_key().into();

            let validation_success = utils::mpc_contract::submit_participant_info(
                participant_account_1,
                &contract,
                &attestation,
                &dummy_tls_key,
            )
            .await?
            .is_success();

            assert!(
                validation_success,
                "Attestation for all previous images must pass"
            );
        }
    }

    Ok(())
}

#[tokio::test]
async fn get_attestation_returns_none_when_tls_key_is_not_associated_with_an_attestation() {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let participant_account_1 = &mpc_signer_accounts[0];
    let tls_key_1 = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    let tls_key_2 = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    let validation_success = utils::mpc_contract::prepay_and_submit_participant_info(
        participant_account_1,
        &contract,
        &Attestation::Mock(MockAttestation::Valid),
        &tls_key_1,
    )
    .await
    .unwrap()
    .is_success();

    assert!(validation_success);

    let attestation_for_tls_key_2 =
        utils::mpc_contract::get_participant_attestation(&contract, &tls_key_2)
            .await
            .unwrap();

    assert_eq!(attestation_for_tls_key_2, None);
}

#[tokio::test]
async fn get_attestation_returns_some_when_tls_key_associated_with_an_attestation() {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let participant_account_1 = &mpc_signer_accounts[0];
    let tls_key_1 = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    let tls_key_2 = primitives::test_utils::bogus_ed25519_public_key(&mut rng);
    let participant_account_2 = &mpc_signer_accounts[1];

    assert_ne!(
        tls_key_1, tls_key_2,
        "Sanity check failed. Participant tls keys can not be equal for this test."
    );

    // Expiries within the default window, so the contract's expiry cap keeps them
    // as-is (a stored mock's expiry is `min(submitted, now + default window)`) and
    // the two attestations stay distinct.
    let now_seconds = worker.view_block().await.unwrap().timestamp() / 1_000_000_000;
    let participant_1_attestation =
        Attestation::Mock(attestation::mock_expiring_at(now_seconds + 1_000));

    let participant_2_mock = attestation::mock_expiring_at(now_seconds + 2_000);
    let participant_2_attestation = Attestation::Mock(participant_2_mock.clone());

    assert_ne!(
        participant_1_attestation, participant_2_attestation,
        "Sanity check failed. Participants can not be equal for this test."
    );

    let validation_success = utils::mpc_contract::prepay_and_submit_participant_info(
        participant_account_1,
        &contract,
        &participant_1_attestation,
        &tls_key_1,
    )
    .await
    .unwrap()
    .is_success();
    assert!(validation_success, "Submitting attestation failed.");

    let validation_success = utils::mpc_contract::prepay_and_submit_participant_info(
        participant_account_2,
        &contract,
        &participant_2_attestation,
        &tls_key_2,
    )
    .await
    .unwrap()
    .is_success();
    assert!(validation_success, "Submitting attestation failed.");

    let attestation_for_tls_key_2 =
        utils::mpc_contract::get_participant_attestation(&contract, &tls_key_2)
            .await
            .unwrap();

    assert_eq!(
        attestation_for_tls_key_2.map(|stored| stored.attestation),
        Some(VerifiedAttestation::Mock(participant_2_mock))
    );
}

#[tokio::test]
async fn get_attestation_overwrites_when_same_tls_key_is_reused() {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    let participant_account = &mpc_signer_accounts[0];
    let tls_key = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    // Expiries within the default window, so the contract's expiry cap keeps them
    // as-is (a stored mock's expiry is `min(submitted, now + default window)`) and
    // the two attestations stay distinct.
    let now_seconds = worker.view_block().await.unwrap().timestamp() / 1_000_000_000;
    let first_attestation = Attestation::Mock(attestation::mock_expiring_at(now_seconds + 1_000));

    let second_mock = attestation::mock_expiring_at(now_seconds + 2_000);
    let second_attestation = Attestation::Mock(second_mock.clone());

    assert_ne!(
        first_attestation, second_attestation,
        "Sanity check failed: attestations must differ for overwrite test"
    );

    // Submit the first attestation
    let validation_success = utils::mpc_contract::prepay_and_submit_participant_info(
        participant_account,
        &contract,
        &first_attestation,
        &tls_key,
    )
    .await
    .unwrap()
    .is_success();
    assert!(validation_success, "First attestation submission failed");

    // Submit the second attestation with the same TLS key (overwrites the first)
    let validation_success = utils::mpc_contract::submit_participant_info(
        participant_account,
        &contract,
        &second_attestation,
        &tls_key,
    )
    .await
    .unwrap()
    .is_success();
    assert!(validation_success, "Second attestation submission failed");

    // Now the latest attestation should be returned
    let attestation_for_tls_key =
        utils::mpc_contract::get_participant_attestation(&contract, &tls_key)
            .await
            .unwrap();

    assert_eq!(
        attestation_for_tls_key.map(|stored| stored.attestation),
        Some(VerifiedAttestation::Mock(second_mock)),
        "Expected the second attestation to overwrite the first for the same TLS key"
    );
}

/// Tests that on a fresh contract, compose hashes are derived when both an MPC image
/// hash and a launcher image hash are voted in.
#[tokio::test]
async fn test_function_allowed_launcher_compose_hashes() -> anyhow::Result<()> {
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker: _worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;

    assert_eq!(
        contract
            .allowed_launcher_compose_hashes()
            .await?
            .value
            .len(),
        0
    );

    // Vote in an MPC image hash — no compose hashes yet (no launcher images)
    let allowed_mpc_image_digest = attestation::image_digest();
    for account in &mpc_signer_accounts {
        utils::mpc_contract::vote_for_hash(account, &contract, &allowed_mpc_image_digest).await?;
    }
    assert_eq!(
        contract
            .allowed_launcher_compose_hashes()
            .await?
            .value
            .len(),
        0,
        "no compose hashes without a launcher image"
    );

    // Vote in a launcher image hash — compose hash derived for the existing MPC image
    let launcher_hash = LauncherImageHash::from([0xAA; 32]);
    for account in &mpc_signer_accounts {
        utils::mpc_contract::vote_add_launcher_hash(account, &contract, &launcher_hash).await?;
    }
    assert_eq!(
        contract
            .allowed_launcher_compose_hashes()
            .await?
            .value
            .len(),
        1,
        "1 compose hash: launcher x MPC image"
    );

    Ok(())
}

#[tokio::test]
async fn verify_tee__should_stop_signing_without_kicking_out_when_an_attestation_expired()
-> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    const PARTICIPANT_COUNT: usize = 3;
    const ATTESTATION_EXPIRY_SECONDS: u64 = 5;
    // 100 blocks reliably advances the block timestamp past the 5-second expiry window.
    const BLOCKS_TO_FAST_FORWARD: u64 = 100;

    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        keys,
    } = SandboxTestSetup::builder()
        .with_protocols(&[Protocol::CaitSith])
        .with_number_of_participants(PARTICIPANT_COUNT)
        .build(&mut rng)
        .await;

    let initial_participants =
        utils::mpc_contract::assert_running_return_participants(&contract).await?;
    let expiry_timestamp =
        worker.view_block().await?.timestamp() / 1_000_000_000 + ATTESTATION_EXPIRY_SECONDS;
    let target_account = &mpc_signer_accounts[PARTICIPANT_COUNT - 1];
    let internal_participants: Participants = (&initial_participants).into_contract_type();
    let target_info = internal_participants
        .info(target_account.id())
        .expect("target participant not found");
    let submit_success = utils::mpc_contract::submit_participant_info(
        target_account,
        &contract,
        &Attestation::Mock(attestation::mock_expiring_at(expiry_timestamp)),
        &target_info.tls_public_key,
    )
    .await?
    .is_success();
    assert!(submit_success, "failed to submit expiring attestation");

    worker.fast_forward(BLOCKS_TO_FAST_FORWARD).await?;
    let current_timestamp = worker.view_block().await?.timestamp() / 1_000_000_000;
    assert!(
        current_timestamp > expiry_timestamp,
        "fast-forwarding {BLOCKS_TO_FAST_FORWARD} blocks was not enough: {current_timestamp} {expiry_timestamp}"
    );

    // When
    let verify_result = mpc_signer_accounts[0]
        .call_mpc(contract.id())
        .verify_tee()
        .await?;

    // Then
    assert!(
        verify_result.is_success(),
        "verify_tee call failed: {verify_result:?}"
    );
    let accepting_requests: bool = verify_result.json()?;
    assert!(!accepting_requests);

    let state_after_verify = utils::mpc_contract::get_state(&contract).await;
    let dtos::ProtocolContractState::Running(running_after) = &state_after_verify else {
        panic!("expected Running state (no resharing), got {state_after_verify:?}");
    };
    assert_eq!(running_after.parameters.participants, initial_participants);

    let requester = &mpc_signer_accounts[0];
    let DomainResponseTest::Sign(sign_request) = DomainResponseTest::new(
        &mut rand::rngs::StdRng::seed_from_u64(42),
        keys.first().expect("CaitSith sign domain exists"),
        requester.id(),
    ) else {
        panic!("CaitSith domain must yield a sign request");
    };
    let sign_result = requester
        .call_mpc(contract.id())
        .sign(sign_request.args)
        .await?;
    let Err(sign_err) = sign_result.into_result() else {
        panic!("sign request must be refused while the contract is not accepting requests");
    };
    let sign_err = format!("{sign_err:?}");
    assert!(
        sign_err.contains("not accepting new requests"),
        "expected TEE-validation-failed rejection, got: {sign_err}"
    );

    Ok(())
}

/// Two grants, not one: consuming a single grant deletes the row, so only the entry would be
/// measured. Charged against the deposit sent rather than the contract's balance growth, which
/// also includes its share of the gas burnt.
///
/// TODO(#4135): the mock carries every constraint but `expected_measurements`, which no sandbox
/// helper can get voted in.
#[tokio::test]
async fn prepay_and_submit_a_constrained_mock__should_use_at_most_half_a_grant_fee_of_storage()
-> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    const GRANTS: u32 = 2;
    const BUFFER: u128 = 2;
    const EXPIRY_SECONDS: u64 = 1_000;
    let SandboxTestSetup {
        worker,
        contract,
        mpc_signer_accounts,
        ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let image_hash = attestation::image_digest();
    for account in &mpc_signer_accounts {
        utils::mpc_contract::vote_for_hash(account, &contract, &image_hash).await?;
        utils::mpc_contract::vote_add_launcher_hash(
            account,
            &contract,
            &LauncherImageHash::from([0xAA; 32]),
        )
        .await?;
    }
    let [compose_hash] = contract.allowed_launcher_compose_hashes().await?.value[..] else {
        panic!("the launcher and image hashes must derive exactly one compose hash");
    };
    let now_seconds = worker.view_block().await?.timestamp() / 1_000_000_000;
    let attestation = Attestation::Mock(MockAttestation::WithConstraints {
        mpc_docker_image_hash: Some(image_hash),
        launcher_docker_compose_hash: Some(compose_hash),
        expiry_timestamp_seconds: Some(now_seconds + EXPIRY_SECONDS),
        expected_measurements: None,
    });
    let node = worker.dev_create_account().await?;
    let tls_key = primitives::test_utils::bogus_ed25519_public_key(&mut rng);
    let config = utils::mpc_contract::get_config(&contract).await?;
    let before = contract.as_account().view_account().await?;

    // When
    let prepayment =
        utils::mpc_contract::prepay_attestation_grants(&node, &contract, node.id(), GRANTS).await?;
    assert!(prepayment.is_success(), "prepayment failed: {prepayment:?}");
    let submission =
        utils::mpc_contract::submit_participant_info(&node, &contract, &attestation, &tls_key)
            .await?;
    assert!(submission.is_success(), "submission failed: {submission:?}");

    // Then
    let remaining = utils::mpc_contract::available_attestation_grants(&contract, node.id()).await?;
    assert_eq!(remaining, GRANTS - 1, "the row must outlive the submission");

    let after = contract.as_account().view_account().await?;
    let grown = after.storage_usage - before.storage_usage;
    let charged = STORAGE_BYTE_COST_YOCTONEAR.saturating_mul(u128::from(grown));
    let fee = NearToken::from_millinear(u128::from(config.attestation_storage_fee_millinear))
        .as_yoctonear();
    let expected_deposit = NearToken::from_yoctonear(fee.saturating_mul(u128::from(GRANTS)));
    let balance_growth = after.balance.saturating_sub(before.balance);
    assert!(
        balance_growth >= expected_deposit,
        "the prepayment must reach the contract's balance: grew {balance_growth}, \
         deposited {expected_deposit}"
    );
    assert!(
        charged.saturating_mul(BUFFER) <= fee,
        "one grant's storage grew to {grown} bytes ({charged} yocto); the fee ({fee} yocto) \
         must stay at least {BUFFER}x that, so growth is caught before it breaches"
    );
    Ok(())
}

/// A new entry is stored by a submission that attaches no deposit, spending a grant prepaid by
/// an earlier call. "Zero deposit" is about the submitting node, whose function-call key cannot
/// attach one, not about the storage being free.
#[tokio::test]
async fn submit_participant_info__should_store_a_new_entry_against_a_prepaid_grant() -> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker, contract, ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let outsider = worker.dev_create_account().await?;
    let fresh_tls_key = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    // When
    let prepayment =
        utils::mpc_contract::prepay_attestation_grants(&outsider, &contract, outsider.id(), 1)
            .await?;
    assert!(prepayment.is_success(), "prepayment failed: {prepayment:?}");

    let result = utils::mpc_contract::submit_participant_info(
        &outsider,
        &contract,
        &Attestation::Mock(MockAttestation::Valid),
        &fresh_tls_key,
    )
    .await?;

    // Then
    assert!(
        result.is_success(),
        "zero-deposit submission must succeed: {result:?}"
    );
    let stored =
        utils::mpc_contract::get_participant_attestation(&contract, &fresh_tls_key).await?;
    assert!(stored.is_some(), "the entry should be stored on-chain");
    let remaining =
        utils::mpc_contract::available_attestation_grants(&contract, outsider.id()).await?;
    assert_eq!(remaining, 0, "storing a new entry should consume the grant");
    Ok(())
}

/// `submit_participant_info` is not payable: an attached deposit is rejected outright rather than
/// accepted and refunded, so a caller following stale guidance fails loudly instead of silently
/// no-opping. Pins the behaviour the removed `#[payable]` marker used to allow.
#[tokio::test]
async fn submit_participant_info__should_reject_an_attached_deposit() -> Result<()> {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let SandboxTestSetup {
        worker, contract, ..
    } = SandboxTestSetup::builder()
        .with_protocols(ALL_PROTOCOLS)
        .build(&mut rng)
        .await;
    let outsider = worker.dev_create_account().await?;
    let fresh_tls_key = primitives::test_utils::bogus_ed25519_public_key(&mut rng);

    // When
    // TODO(#4741): typed call with a deposit override.
    let result = outsider
        .call(contract.id(), method_names::SUBMIT_PARTICIPANT_INFO)
        .args_json((
            Attestation::Mock(MockAttestation::Valid),
            fresh_tls_key.clone(),
        ))
        .deposit(NearToken::from_yoctonear(1))
        .max_gas()
        .transact()
        .await?;

    // Then
    assert!(
        !result.is_success(),
        "a submission attaching a deposit must fail: {result:?}"
    );
    let error_msg = format!("{:?}", result.into_result());
    assert!(
        error_msg.contains("doesn't accept deposit"),
        "expected a non-payable rejection, got: {error_msg}"
    );
    let stored =
        utils::mpc_contract::get_participant_attestation(&contract, &fresh_tls_key).await?;
    assert!(
        stored.is_none(),
        "nothing should be stored when the submission is rejected"
    );
    Ok(())
}
