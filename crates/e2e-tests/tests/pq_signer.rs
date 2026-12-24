mod delivery_endpoint;
mod signer_node;
mod zcash;

use e2e_tests::{MpcCluster, NearBlockchain};
use ed25519_dalek::SigningKey;
use mpc_attestation::attestation::DstackAttestation;
use near_account_id::AccountId;
use near_contract_transport::{
    CallContract as _, FunctionCallArgs, Json, NearGas, NearToken, ViewArgs, ViewContract as _,
};
use near_mpc_contract_interface::types::{
    DomainConfig, DomainId, DomainPurpose, Ed25519PublicKey, Protocol, ReconstructionThreshold,
};
use pq_signer_interface::{
    ImageApproval, InitArgs, MAX_DIGESTS_PER_REQUEST, RequestId, SignatureDigest, SignatureScheme,
    SignerKeys, SignerResponse, SlotId, method_names,
};
use serde_json::json;
use test_utils::attestation;
use tokio::sync::mpsc;

use crate::common;
use delivery_endpoint::DeliveryEndpoint;
use signer_node::SignerNode;
use zcash::Withdrawal;

const CKD_DOMAIN: DomainId = DomainId(0);
const SLOT: SlotId = 0;
const TREASURY_PATH: &str = "zcash-treasury";
const REGISTRATION_GAS: NearGas = NearGas::from_tgas(600);
const CALL_GAS: NearGas = NearGas::from_tgas(100);

#[tokio::test(flavor = "multi_thread")]
#[expect(non_snake_case)]
async fn pq_signer__should_sign_a_zcash_transaction_requested_on_chain() {
    // Given
    let bridge = Bridge::start(common::PQ_SIGNER_PORT_SEED).await;
    let scenario = bridge.with_registered_signer(async |identity| {
        let request_id = bridge.request_signature(&[]).await;
        let treasury_public_key = bridge
            .endpoint
            .wait_for(request_id, &identity)
            .await
            .public_key;
        let withdrawal = Withdrawal::new(&treasury_public_key);

        // When
        let digests = withdrawal.signature_digests();
        let request_id = bridge.request_signature(&digests).await;
        let result = bridge.endpoint.wait_for(request_id, &identity).await;

        let signatures: Vec<_> = result
            .signatures
            .into_iter()
            .map(|signed_digest| signed_digest.signature)
            .collect();
        (withdrawal.sign(&signatures), withdrawal)
    });
    let (transaction, withdrawal) = scenario.await;

    // Then
    withdrawal.assert_valid_spend(&transaction);
}

#[tokio::test(flavor = "multi_thread")]
#[expect(non_snake_case)]
async fn pq_signer__should_return_signatures_to_the_caller() {
    // Given
    let bridge = Bridge::start(common::PQ_SIGNER_ON_CHAIN_PORT_SEED).await;
    let scenario = bridge.with_registered_signer(async |_| {
        let treasury_public_key = bridge.sign(&[]).await.public_key;
        let withdrawal = Withdrawal::new(&treasury_public_key);

        // When
        let response = bridge.sign(&withdrawal.signature_digests()).await;

        (withdrawal.sign(&response.signatures), withdrawal)
    });
    let (transaction, withdrawal) = scenario.await;

    // Then
    withdrawal.assert_valid_spend(&transaction);
}

/// Checks that the gas of the contract and the signer covers the largest request.
#[tokio::test(flavor = "multi_thread")]
#[expect(non_snake_case)]
async fn pq_signer__should_return_the_largest_request_to_the_caller() {
    // Given
    let bridge = Bridge::start(common::PQ_SIGNER_LARGEST_REQUEST_PORT_SEED).await;
    let digests: Vec<_> = (0..MAX_DIGESTS_PER_REQUEST)
        .map(|index| [u8::try_from(index).unwrap(); 32])
        .collect();

    // When
    let response = bridge
        .with_registered_signer(async |_| bridge.sign(&digests).await)
        .await;

    // Then
    let sizes: Vec<_> = response.signatures.iter().map(Vec::len).collect();
    let expected = [SignatureScheme::BonsaiZcash.signature_bytes(); MAX_DIGESTS_PER_REQUEST];
    assert_eq!((response.slot, sizes.as_slice()), (SLOT, &expected[..]));
}

#[tokio::test(flavor = "multi_thread")]
#[expect(non_snake_case)]
async fn pq_signer__should_recover_the_same_key_after_a_tee_is_lost() {
    // Given
    let bridge = Bridge::start(common::PQ_SIGNER_RECOVERY_PORT_SEED).await;
    let request_public_key = async |identity: Ed25519PublicKey| {
        let request_id = bridge.request_signature(&[]).await;
        let result = bridge.endpoint.wait_for(request_id, &identity).await;
        (identity, result.public_key)
    };
    let (lost_identity, original_key) = bridge.with_registered_signer(request_public_key).await;

    // When
    let (new_identity, recovered_key) = bridge.with_registered_signer(request_public_key).await;

    // Then
    assert_ne!(new_identity, lost_identity);
    assert_eq!(recovered_key, original_key);
}

/// The bridge, its DAO and its signer operator, on a sandbox with a running MPC network.
struct Bridge {
    // Stops before the sandbox that it follows.
    signer_node: SignerNode,
    endpoint: DeliveryEndpoint,
    contract_id: AccountId,
    dao: Account,
    requester: Account,
    operator: Account,
    cluster: MpcCluster,
}

struct Account {
    id: AccountId,
    key: SigningKey,
}

impl Bridge {
    async fn start(port_seed: u16) -> Self {
        let (cluster, _) = common::must_setup_cluster(port_seed, |config| {
            config.domains = vec![DomainConfig {
                id: CKD_DOMAIN,
                protocol: Protocol::ConfidentialKeyDerivation,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: DomainPurpose::CKD,
            }];
        })
        .await;
        let blockchain = &cluster.blockchain;
        let dao = Account::create(blockchain, "dao.sandbox", 1).await;
        let requester = Account::create(blockchain, "bridge.sandbox", 2).await;
        let operator = Account::create(blockchain, "operator.sandbox", 3).await;

        let tee_verifier: AccountId = "quote-echo.sandbox".parse().unwrap();
        let quote_echo_wasm =
            wat::parse_str(signer_node::QUOTE_ECHO_WAT).expect("the contract should assemble");
        let contract_id: AccountId = "governance.sandbox".parse().unwrap();
        let governance_wasm = common::must_load_pq_governance_wasm();
        for (account_id, wasm) in [
            (&tee_verifier, &quote_echo_wasm),
            (&contract_id, &governance_wasm),
        ] {
            blockchain
                .create_account_and_deploy(account_id, 50, &dao.key, wasm)
                .await
                .expect("the contract should deploy");
        }

        let genesis_hash = blockchain
            .genesis_hash()
            .await
            .expect("the sandbox should have a genesis hash");
        let signer_node = SignerNode::start(&cluster, &contract_id).await;
        let bridge = Self {
            signer_node,
            endpoint: DeliveryEndpoint::start().await,
            contract_id,
            dao,
            requester,
            operator,
            cluster,
        };
        let _ = bridge
            .call(
                &bridge.dao,
                "init",
                &json!({ "args": InitArgs {
                    owner: bridge.dao.id.clone(),
                    requesters: vec![bridge.requester.id.clone()],
                    slot_operators: vec![bridge.operator.id.clone()],
                    mpc_contract: bridge.cluster.contract_id().clone(),
                    ckd_domain_id: CKD_DOMAIN,
                    tee_verifier,
                    genesis_hash: genesis_hash.0.into(),
                    image_approval_delay_seconds: 0,
                }}),
            )
            .await;
        let _ = bridge
            .call(
                &bridge.dao,
                "approve_image",
                &json!({ "approval": fixture_image() }),
            )
            .await;
        bridge
    }

    /// Boots a signer, submits its registration as the operator, and stops the signer once
    /// `scenario` is done.
    async fn with_registered_signer<T>(
        &self,
        scenario: impl AsyncFnOnce(Ed25519PublicKey) -> T,
    ) -> T {
        let (sender, mut registrations) = mpsc::unbounded_channel();
        let signer =
            self.signer_node
                .run_signer(self.contract_id.clone(), self.endpoint.url(), sender);
        let scenario = async {
            let registration = registrations
                .recv()
                .await
                .expect("the signer should ask for its registration");
            let identity = self.register(registration).await;
            scenario(identity).await
        };
        tokio::select! {
            () = signer => panic!("the signer should stay registered"),
            result = scenario => result,
        }
    }

    async fn register(&self, registration: Vec<u8>) -> Ed25519PublicKey {
        let (_, keys, _): (SlotId, SignerKeys, DstackAttestation) =
            borsh::from_slice(&registration).expect("the registration should decode");
        let _ = self
            .submit(
                &self.operator,
                FunctionCallArgs::new(
                    method_names::REQUEST_ROOT_SECRET,
                    registration,
                    REGISTRATION_GAS,
                    NearToken::from_yoctonear(0),
                ),
            )
            .await;
        self.cluster
            .blockchain
            .add_function_call_key(
                &self.operator.id,
                &self.operator.key,
                near_kit::signer::PublicKey::ed25519_from_bytes(keys.identity.0)
                    .expect("the identity key should be valid"),
                &self.contract_id,
                method_names::RESPOND,
            )
            .await
            .expect("the operator should add the signer's key");
        let active: Vec<Ed25519PublicKey> = self
            .cluster
            .blockchain
            .client_for(&self.operator.id, &self.operator.key)
            .view::<_, Json>(
                self.contract_id.clone(),
                ViewArgs::new(
                    "active_signers",
                    serde_json::to_vec(&json!({ "slot": SLOT })).unwrap(),
                ),
            )
            .await
            .expect("the contract should list its signers")
            .value;
        assert!(active.contains(&keys.identity));
        keys.identity
    }

    async fn request_signature(&self, digests: &[[u8; 32]]) -> RequestId {
        let digests: Vec<_> = digests.iter().copied().map(SignatureDigest::new).collect();
        self.call(
            &self.requester,
            "request_signature",
            &json!({
                "path": TREASURY_PATH,
                "scheme": SignatureScheme::BonsaiZcash,
                "digests": digests,
            }),
        )
        .await
        .json()
        .expect("the contract should return the request id")
    }

    /// Waits for the only slot to respond.
    async fn sign(&self, digests: &[[u8; 32]]) -> SignerResponse {
        let digests: Vec<_> = digests.iter().copied().map(SignatureDigest::new).collect();
        let outcome = self
            .call(
                &self.requester,
                "sign",
                &json!({
                    "path": TREASURY_PATH,
                    "scheme": SignatureScheme::BonsaiZcash,
                    "digests": digests,
                    "min_slots": 1,
                }),
            )
            .await;
        let result = outcome.result().expect("the call should return a result");
        let [response]: [SignerResponse; 1] = borsh::from_slice::<Vec<SignerResponse>>(&result)
            .expect("the result should decode")
            .try_into()
            .expect("one slot should respond");
        response
    }

    async fn call(
        &self,
        account: &Account,
        method: &str,
        args: &serde_json::Value,
    ) -> near_kit::rpc::FinalExecutionOutcome {
        let args = serde_json::to_vec(args).expect("the arguments should serialize");
        self.submit(
            account,
            FunctionCallArgs::no_deposit(method, args, CALL_GAS),
        )
        .await
    }

    /// Panics if the call fails, so callers only need the outcome for its return value.
    async fn submit(
        &self,
        account: &Account,
        call: FunctionCallArgs,
    ) -> near_kit::rpc::FinalExecutionOutcome {
        let method = call.method_name.clone();
        let outcome = self
            .cluster
            .blockchain
            .client_for(&account.id, &account.key)
            .call_contract(&self.contract_id, call)
            .await
            .unwrap_or_else(|err| panic!("{method} should be submitted: {err}"));
        assert!(
            outcome.is_success(),
            "{method} should succeed: {:?}",
            outcome.failure_message()
        );
        tracing::info!(method, gas = %outcome.total_gas_used(), "call succeeded");
        outcome
    }
}

impl Account {
    async fn create(blockchain: &NearBlockchain, id: &str, key_seed: u8) -> Self {
        let account = Self {
            id: id.parse().expect("the account id should be valid"),
            key: SigningKey::from_bytes(&[key_seed; 32]),
        };
        blockchain
            .create_account_with_keys(&account.id, 100, std::slice::from_ref(&account.key))
            .await
            .expect("the account should be created");
        account
    }
}

/// The image that the captured attestation comes from.
fn fixture_image() -> ImageApproval {
    let measurements = attestation::measurements();
    ImageApproval {
        image_hash: attestation::image_digest(),
        launcher_compose_hash: attestation::launcher_compose_digest(),
        mrtd: measurements.rtmrs.mrtd.into(),
        rtmr0: measurements.rtmrs.rtmr0.into(),
        rtmr1: measurements.rtmrs.rtmr1.into(),
        rtmr2: measurements.rtmrs.rtmr2.into(),
        key_provider_event_digest: measurements.key_provider_event_digest.into(),
    }
}
