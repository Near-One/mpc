#![allow(non_snake_case)]

use crate::sandbox::common::{self, SandboxTestSetup};
use crate::sandbox::utils::transactions::CallMpcContract;
use near_mpc_contract_interface::types::{
    self as dtos, ExtractedValue, ForeignChainRpcRequest, ForeignTxPayloadVersion,
    VerifyForeignTransactionRequest, VerifyForeignTransactionResponse,
};
use rand::{SeedableRng, rngs::StdRng};
use rstest::rstest;

const SIGNATURE_TIMEOUT_BLOCKS: u64 = 200;

#[rstest]
#[case::ethereum(
    common::ethereum_evm_request(),
    common::evm_block_hash_extracted_values()
)]
#[case::bitcoin(common::bitcoin_request(), common::bitcoin_extracted_values())]
#[case::starknet(common::starknet_request(), common::starknet_extracted_values())]
#[case::bnb(common::bnb_evm_request(), common::evm_block_hash_extracted_values())]
#[case::base(common::base_evm_request(), common::evm_block_hash_extracted_values())]
#[case::arbitrum(
    common::arbitrum_evm_request(),
    common::evm_block_hash_extracted_values()
)]
#[case::polygon(
    common::polygon_evm_request(),
    common::evm_block_hash_extracted_values()
)]
#[case::hyper_evm(common::hyper_evm_request(), common::evm_block_hash_extracted_values())]
#[case::ton(common::ton_request(), common::bogus_ton_log_extracted_value())]
#[case::aptos(common::aptos_request(), common::aptos_extracted_values())]
#[case::sui(common::sui_request(), common::sui_extracted_values())]
#[case::avalanche(
    common::avalanche_evm_request(),
    common::evm_block_hash_extracted_values()
)]
#[case::adi(common::adi_evm_request(), common::evm_block_hash_extracted_values())]
#[case::solana(common::solana_request(), common::svm_extracted_values())]
#[case::fogo(common::fogo_request(), common::svm_extracted_values())]
#[tokio::test]
async fn verify_foreign_transaction__should_succeed(
    #[case] rpc_request: ForeignChainRpcRequest,
    #[case] extracted_values: Vec<ExtractedValue>,
) {
    let mut rng = StdRng::seed_from_u64(42);
    let chain = rpc_request.chain();
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    common::make_foreign_chain_available(chain, &setup.contract, &setup.mpc_signer_accounts).await;

    let user = setup.worker.dev_create_account().await.unwrap();
    let domain_id = dtos::DomainId(foreign_tx_key.domain_id().0);

    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request.clone(),
    };

    let status = user
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args.clone())
        .await
        .unwrap();

    let verify_request = VerifyForeignTransactionRequest {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request,
    };

    common::await_pending_foreign_tx_request_observed_on_contract(&setup.contract, &verify_request)
        .await;

    let (payload, response) = common::sign_foreign_tx_response(
        &verify_request.request,
        extracted_values,
        foreign_tx_key.as_secp256k1(),
    );

    let respond_result = setup.mpc_signer_accounts[0]
        .call_mpc(setup.contract.id())
        .respond_verify_foreign_tx(verify_request, response)
        .await
        .unwrap()
        .into_result();

    assert!(
        respond_result.is_ok(),
        "respond_verify_foreign_tx should succeed for {chain:?}: {respond_result:?}",
    );

    let execution = status.await.unwrap().into_result().unwrap();
    let returned: VerifyForeignTransactionResponse = execution.json().unwrap();
    assert_eq!(returned.payload_hash, payload.compute_msg_hash().unwrap());
}

#[tokio::test]
async fn verify_foreign_transaction__should_fan_out_response_to_duplicates_from_different_callers()
{
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let rpc_request = common::bitcoin_request();
    let extracted_values = common::bitcoin_extracted_values();
    let chain = rpc_request.chain();
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    common::make_foreign_chain_available(chain, &setup.contract, &setup.mpc_signer_accounts).await;

    let alice = setup.worker.dev_create_account().await.unwrap();
    let bob = setup.worker.dev_create_account().await.unwrap();
    let domain_id = dtos::DomainId(foreign_tx_key.domain_id().0);
    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request.clone(),
    };
    let verify_request = VerifyForeignTransactionRequest {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request,
    };

    // When
    let status_alice = alice
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args.clone())
        .await
        .unwrap();
    let status_bob = bob
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args.clone())
        .await
        .unwrap();
    common::await_pending_foreign_tx_request_observed_on_contract(&setup.contract, &verify_request)
        .await;

    let (payload, response) = common::sign_foreign_tx_response(
        &verify_request.request,
        extracted_values,
        foreign_tx_key.as_secp256k1(),
    );
    let respond_result = setup.mpc_signer_accounts[0]
        .call_mpc(setup.contract.id())
        .respond_verify_foreign_tx(verify_request, response)
        .await
        .unwrap()
        .into_result();

    // Then
    assert!(
        respond_result.is_ok(),
        "single respond_verify_foreign_tx should drain both queued yields: {respond_result:?}",
    );
    let expected_payload_hash = payload.compute_msg_hash().unwrap();

    let exec_alice = status_alice.await.unwrap().into_result().unwrap();
    let returned_alice: VerifyForeignTransactionResponse = exec_alice.json().unwrap();
    assert_eq!(
        returned_alice.payload_hash, expected_payload_hash,
        "alice's tx should receive the fanned-out response",
    );

    let exec_bob = status_bob.await.unwrap().into_result().unwrap();
    let returned_bob: VerifyForeignTransactionResponse = exec_bob.json().unwrap();
    assert_eq!(
        returned_bob.payload_hash, expected_payload_hash,
        "bob's tx should receive the same fanned-out response and not be displaced by alice",
    );
}

#[tokio::test]
async fn respond_verify_foreign_tx__should_reject_response_not_matching_expected_payload_hash() {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let rpc_request = common::bitcoin_request();
    let chain = rpc_request.chain();
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    common::make_foreign_chain_available(chain, &setup.contract, &setup.mpc_signer_accounts).await;

    let user = setup.worker.dev_create_account().await.unwrap();
    let domain_id = dtos::DomainId(foreign_tx_key.domain_id().0);
    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: Some(dtos::Hash256([1u8; 32])),
        request: rpc_request.clone(),
    };
    let verify_request = VerifyForeignTransactionRequest {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: Some(dtos::Hash256([1u8; 32])),
        request: rpc_request,
    };

    let _status = user
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args)
        .await
        .unwrap();
    common::await_pending_foreign_tx_request_observed_on_contract(&setup.contract, &verify_request)
        .await;

    let (_payload, response) = common::sign_foreign_tx_response(
        &verify_request.request,
        common::bitcoin_extracted_values(),
        foreign_tx_key.as_secp256k1(),
    );

    // When
    let respond_result = setup.mpc_signer_accounts[0]
        .call_mpc(setup.contract.id())
        .respond_verify_foreign_tx(verify_request, response)
        .await
        .unwrap()
        .into_result();

    // Then
    let error_message = respond_result.unwrap_err().to_string();
    assert!(
        error_message
            .contains(&mpc_contract::errors::RespondError::UnexpectedPayloadHash.to_string()),
        "respond_verify_foreign_tx must reject with UnexpectedPayloadHash, got: {error_message}",
    );
}

#[tokio::test]
async fn verify_foreign_transaction__should_succeed_when_response_matches_expected_payload_hash() {
    // Given
    let mut rng = StdRng::seed_from_u64(42);
    let rpc_request = common::bitcoin_request();
    let extracted_values = common::bitcoin_extracted_values();
    let chain = rpc_request.chain();
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    common::make_foreign_chain_available(chain, &setup.contract, &setup.mpc_signer_accounts).await;

    let user = setup.worker.dev_create_account().await.unwrap();
    let domain_id = dtos::DomainId(foreign_tx_key.domain_id().0);

    let (payload, response) = common::sign_foreign_tx_response(
        &rpc_request,
        extracted_values,
        foreign_tx_key.as_secp256k1(),
    );
    let expected_payload_hash = payload.compute_msg_hash().unwrap();

    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: Some(expected_payload_hash.clone()),
        request: rpc_request.clone(),
    };
    let verify_request = VerifyForeignTransactionRequest {
        domain_id,
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: Some(expected_payload_hash.clone()),
        request: rpc_request,
    };

    // When
    let status = user
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args)
        .await
        .unwrap();
    common::await_pending_foreign_tx_request_observed_on_contract(&setup.contract, &verify_request)
        .await;

    let respond_result = setup.mpc_signer_accounts[0]
        .call_mpc(setup.contract.id())
        .respond_verify_foreign_tx(verify_request, response)
        .await
        .unwrap()
        .into_result();

    // Then
    assert!(
        respond_result.is_ok(),
        "respond_verify_foreign_tx should accept the matching response: {respond_result:?}",
    );
    let execution = status.await.unwrap().into_result().unwrap();
    let returned: VerifyForeignTransactionResponse = execution.json().unwrap();
    assert_eq!(returned.payload_hash, expected_payload_hash);
}

#[rstest]
#[case::ethereum(common::ethereum_evm_request())]
#[case::bitcoin(common::bitcoin_request())]
#[case::starknet(common::starknet_request())]
#[case::bnb(common::bnb_evm_request())]
#[case::base(common::base_evm_request())]
#[case::arbitrum(common::arbitrum_evm_request())]
#[case::polygon(common::polygon_evm_request())]
#[case::hyper_evm(common::hyper_evm_request())]
#[case::ton(common::ton_request())]
#[case::aptos(common::aptos_request())]
#[case::sui(common::sui_request())]
#[case::avalanche(common::avalanche_evm_request())]
#[case::adi(common::adi_evm_request())]
#[case::solana(common::solana_request())]
#[case::fogo(common::fogo_request())]
#[tokio::test]
async fn verify_foreign_transaction__should_reject_without_policy(
    #[case] rpc_request: ForeignChainRpcRequest,
) {
    let mut rng = StdRng::seed_from_u64(42);
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    let user = setup.worker.dev_create_account().await.unwrap();

    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id: dtos::DomainId(foreign_tx_key.domain_id().0),
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request,
    };

    let result = user
        .call_mpc(setup.contract.id())
        .verify_foreign_transaction(request_args.clone())
        .await
        .unwrap()
        .into_result();

    assert!(
        result.is_err(),
        "verify_foreign_transaction should fail without chain in policy"
    );
}

#[rstest]
#[case::ethereum(common::ethereum_evm_request())]
#[case::bitcoin(common::bitcoin_request())]
#[case::starknet(common::starknet_request())]
#[case::bnb(common::bnb_evm_request())]
#[case::base(common::base_evm_request())]
#[case::arbitrum(common::arbitrum_evm_request())]
#[case::polygon(common::polygon_evm_request())]
#[case::hyper_evm(common::hyper_evm_request())]
#[case::ton(common::ton_request())]
#[case::aptos(common::aptos_request())]
#[case::sui(common::sui_request())]
#[case::avalanche(common::avalanche_evm_request())]
#[case::adi(common::adi_evm_request())]
#[case::solana(common::solana_request())]
#[case::fogo(common::fogo_request())]
#[tokio::test]
async fn verify_foreign_transaction__should_timeout_without_response(
    #[case] rpc_request: ForeignChainRpcRequest,
) {
    let mut rng = StdRng::seed_from_u64(42);
    let chain = rpc_request.chain();
    let setup = SandboxTestSetup::builder()
        .with_foreign_tx_domain()
        .build(&mut rng)
        .await;
    let foreign_tx_key = setup.foreign_tx_key();
    common::make_foreign_chain_available(chain, &setup.contract, &setup.mpc_signer_accounts).await;

    let user = setup.worker.dev_create_account().await.unwrap();

    let request_args = dtos::VerifyForeignTransactionRequestArgs {
        domain_id: dtos::DomainId(foreign_tx_key.domain_id().0),
        payload_version: ForeignTxPayloadVersion::V1,
        expected_payload_hash: None,
        request: rpc_request,
    };

    let status = user
        .call_mpc_async(setup.contract.id())
        .verify_foreign_transaction(request_args.clone())
        .await
        .unwrap();

    setup
        .worker
        .fast_forward(SIGNATURE_TIMEOUT_BLOCKS)
        .await
        .unwrap();
    let execution = status.await.unwrap();
    assert!(
        execution.is_failure(),
        "request should time out without a response"
    );
}
