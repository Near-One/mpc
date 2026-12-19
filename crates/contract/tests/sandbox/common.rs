use crate::sandbox::utils::{
    self,
    consts::PARTICIPANT_LEN,
    initializing_utils,
    sandbox_mpc_contract::{SandboxMpcContract, SandboxMpcContractExt as _},
    shared_key_utils::{self, DomainKey},
    sign_utils::{self, PendingSignRequest},
    transactions::{self, CallMpcContract},
};
use digest::Digest;
use dtos::ProtocolContractState;
use k256::ecdsa::SigningKey;
use mpc_contract::primitives;
use mpc_contract::{
    crypto_shared::types::PublicKeyExtended,
    primitives::{
        key_state::{AttemptId, EpochId},
        participants::{ParticipantInfo, Participants},
        thresholds::{
            GovernanceThreshold, GovernanceThresholdParameters,
            ProposedGovernanceThresholdParameters,
        },
    },
};
use near_account_id::AccountId;
use near_contract_transport::WatchContractState;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::types::{
    self as dtos, AptosAddress, AptosEvent, AptosExtractedValue, AptosExtractor, AptosFinality,
    AptosRpcRequest, AptosTxId, Attestation, BitcoinExtractedValue, BitcoinExtractor,
    BitcoinRpcRequest, BitcoinTxId, BlockConfirmations, Curve, DomainConfig, DomainId,
    DomainPurpose, EvmExtractedValue, EvmExtractor, EvmFinality, EvmRpcRequest, EvmTxId,
    ForeignTxSignPayload, ForeignTxSignPayloadV1, MockAttestation, Protocol,
    ReconstructionThreshold, StarknetExtractedValue, StarknetExtractor, StarknetFelt,
    StarknetFinality, StarknetRpcRequest, StarknetTxId, SuiAddress, SuiEvent, SuiExtractedValue,
    SuiExtractor, SuiFinality, SuiRpcRequest, SuiTxId, SvmAddress, SvmExtractedValue, SvmExtractor,
    SvmFinality, SvmInnerInstruction, SvmRpcRequest, SvmTxId, TonAddress, TonCellBody,
    TonExtractedValue, TonExtractor, TonFinality, TonLog, TonRpcRequest, TonTxId, Update,
    UpdateHash, VerifyForeignTransactionResponse,
};
use near_mpc_sdk::foreign_chain::{ExtractedValue, ForeignChainRpcRequest, Hash256};
use near_workspaces::{Account, Worker, result::Execution};
use near_workspaces::{Contract, network::Sandbox, result::ExecutionSuccess};
use rand_core::CryptoRng;
use signature::hazmat::PrehashSigner;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use test_utils::sandbox::SandboxWorker;

use super::utils::contract_build;

pub async fn create_account_given_id(
    worker: &Worker<Sandbox>,
    account_id: AccountId,
) -> Result<Execution<Account>, near_workspaces::error::Error> {
    let (_, sk) = worker.generate_dev_account_credentials();
    worker.create_root_account_subaccount(account_id, sk).await
}

pub fn gen_participant_info(rng: &mut impl rand::RngExt) -> ParticipantInfo {
    ParticipantInfo {
        url: "127.0.0.1".try_into().unwrap(),
        tls_public_key: primitives::test_utils::bogus_ed25519_public_key(rng),
    }
}

pub fn candidates(names: Option<Vec<AccountId>>, rng: &mut impl rand::RngExt) -> Participants {
    let mut participants: Participants = Participants::new();
    let names = names.unwrap_or_else(|| {
        vec![
            "alice.near".parse().unwrap(),
            "bob.near".parse().unwrap(),
            "caesar.near".parse().unwrap(),
        ]
    });

    for account_id in names {
        let _ = participants.insert(account_id.clone(), gen_participant_info(rng));
    }
    participants
}

pub async fn gen_account(worker: &Worker<Sandbox>) -> (Account, AccountId) {
    let account = worker.dev_create_account().await.unwrap();
    let id = account.id().into();
    (account, id)
}

/// Create `amount` accounts and return them along with the candidate info.
pub async fn gen_accounts(
    worker: &Worker<Sandbox>,
    amount: usize,
    rng: &mut impl rand::RngExt,
) -> (Vec<Account>, Participants) {
    let mut accounts = Vec::with_capacity(amount);
    let mut account_ids = Vec::with_capacity(amount);
    for _ in 0..amount {
        let (account, account_id) = gen_account(worker).await;
        accounts.push(account);
        account_ids.push(account_id);
    }
    let candidates = candidates(Some(account_ids), rng);
    (accounts, candidates)
}

pub async fn init() -> (SandboxWorker, Contract) {
    let worker = test_utils::sandbox::start_sandbox().await.unwrap();
    let contract = worker
        .dev_deploy(utils::contract_build::current_contract())
        .await
        .unwrap();
    (worker, contract)
}

/// Creates threshold parameters with 60% threshold (rounded up).
pub fn make_threshold_params(participants: &Participants) -> GovernanceThresholdParameters {
    let threshold = GovernanceThreshold::new(((participants.len() as f64) * 0.6).ceil() as u64);
    GovernanceThresholdParameters::new(participants.clone(), threshold).unwrap()
}

/// Initialize the contract with the given parameters.
pub async fn init_contract(
    contract: &SandboxMpcContract,
    params: GovernanceThresholdParameters,
    init_config: Option<dtos::InitConfig>,
) -> ExecutionSuccess {
    let result = contract
        .init(
            params.into(),
            primitives::test_utils::bogus_tee_verifier_account_id(),
            primitives::test_utils::bogus_genesis_hash(),
            init_config,
        )
        .await
        .unwrap();
    assert!(result.is_success(), "init failed: {:?}", result);
    result.into_result().unwrap()
}

/// Initialize contract in Running state with domains and keyset.
pub async fn init_contract_running(
    contract: &SandboxMpcContract,
    domains: Vec<DomainConfig>,
    next_domain_id: DomainId,
    keyset: dtos::Keyset,
    params: GovernanceThresholdParameters,
    init_config: Option<dtos::InitConfig>,
) -> ExecutionSuccess {
    let result = contract
        .init_running(
            domains,
            next_domain_id,
            keyset,
            dtos::GovernanceThresholdParameters::from(params),
            primitives::test_utils::bogus_tee_verifier_account_id(),
            primitives::test_utils::bogus_genesis_hash(),
            init_config,
        )
        .await
        .unwrap();
    assert!(result.is_success(), "init_running failed: {:?}", result);
    result.into_result().unwrap()
}

pub struct SandboxTestSetup {
    pub worker: SandboxWorker,
    pub contract: SandboxMpcContract,
    pub mpc_signer_accounts: Vec<Account>,
    pub keys: Vec<DomainKey>,
}

impl SandboxTestSetup {
    pub fn builder() -> SandboxTestSetupBuilder {
        SandboxTestSetupBuilder {
            protocols: Vec::new(),
            foreign_tx: false,
            number_of_participants: PARTICIPANT_LEN,
            init_config: None,
            contract_wasm: utils::contract_build::current_contract,
            protocol_version: None,
        }
    }

    /// Returns the first key with [`ForeignTx`] purpose.
    pub fn foreign_tx_key(&self) -> &DomainKey {
        self.keys
            .iter()
            .find(|k| k.domain_config.purpose == DomainPurpose::ForeignTx)
            .expect("No ForeignTx domain in setup. Did you call .with_foreign_tx_domain() on the builder?")
    }
}

pub struct SandboxTestSetupBuilder {
    protocols: Vec<Protocol>,
    foreign_tx: bool,
    number_of_participants: usize,
    init_config: Option<dtos::InitConfig>,
    contract_wasm: fn() -> &'static [u8],
    protocol_version: Option<u32>,
}

impl SandboxTestSetupBuilder {
    pub fn with_protocols(mut self, protocols: &[Protocol]) -> Self {
        self.protocols = protocols.to_vec();
        self
    }

    pub fn with_number_of_participants(mut self, n: usize) -> Self {
        self.number_of_participants = n;
        self
    }

    pub fn with_init_config(mut self, config: dtos::InitConfig) -> Self {
        self.init_config = Some(config);
        self
    }

    pub fn with_foreign_tx_domain(mut self) -> Self {
        self.foreign_tx = true;
        self
    }

    /// Deploys the wasm built with `--features sandbox-test-methods`, exposing the
    /// introspection view methods in [`crate::sandbox_test_methods`] (e.g. fan-out queue
    /// length).
    pub fn with_sandbox_test_methods(mut self) -> Self {
        self.contract_wasm = contract_build::current_contract_with_sandbox_test_methods;
        self
    }

    /// Runs the sandbox at `protocol_version` instead of its binary's latest.
    pub fn at_protocol_version(mut self, protocol_version: u32) -> Self {
        self.protocol_version = Some(protocol_version);
        self
    }

    /// Deploys [`contract_build::current_contract_with_pinned_clock`].
    pub fn with_pinned_clock(mut self) -> Self {
        self.contract_wasm = contract_build::current_contract_with_pinned_clock;
        self
    }

    pub async fn build(self, rng: &mut impl CryptoRng) -> SandboxTestSetup {
        let worker = match self.protocol_version {
            Some(version) => test_utils::sandbox::start_sandbox_at_protocol(version).await,
            None => test_utils::sandbox::start_sandbox().await,
        }
        .unwrap();
        let contract = worker.dev_deploy((self.contract_wasm)()).await.unwrap();
        let contract = SandboxMpcContract::from_deployed(&worker, contract);
        let (accounts, participants) =
            gen_accounts(&worker, self.number_of_participants, rng).await;
        let threshold_parameters = make_threshold_params(&participants);

        let mut keys = Vec::new();
        let mut domain_configs = Vec::new();
        let mut key_for_domains = Vec::new();

        // Match the per-domain reconstruction threshold to the cluster
        // threshold by default. RobustEcdsa additionally requires
        // `2t - 1 <= n`, so cap t at `n.div_ceil(2)`.
        let n = self.number_of_participants as u64;
        let cluster_threshold = threshold_parameters.threshold().value();

        for protocol in &self.protocols {
            let curve = Curve::from(*protocol);
            let (pk, sk) = shared_key_utils::make_key_for_domain(curve, rng);
            let purpose = primitives::test_utils::infer_purpose_from_protocol(*protocol);
            let domain_id = DomainId(domain_configs.len() as u64);

            let reconstruction_threshold = match *protocol {
                Protocol::RobustEcdsa => {
                    ReconstructionThreshold::new(cluster_threshold.min(n.div_ceil(2)))
                }
                _ => ReconstructionThreshold::new(cluster_threshold),
            };
            let key: PublicKeyExtended = pk.clone().try_into().unwrap();
            let config = DomainConfig {
                id: domain_id,
                protocol: *protocol,
                reconstruction_threshold,
                purpose,
            };
            keys.push(DomainKey {
                domain_config: config.clone(),
                domain_secret_key: sk,
                domain_public_key: key,
            });
            domain_configs.push(config);
            key_for_domains.push(dtos::KeyForDomain {
                attempt: AttemptId::new(),
                domain_id,
                key: pk.into(),
            });
        }

        // Optional ForeignTx domain
        if self.foreign_tx {
            let (pk, sk) = shared_key_utils::make_key_for_domain(Curve::Secp256k1, rng);
            let domain_id = DomainId(domain_configs.len() as u64);

            let key: PublicKeyExtended = pk.clone().try_into().unwrap();
            let config = DomainConfig {
                id: domain_id,
                protocol: Protocol::CaitSith,
                reconstruction_threshold: ReconstructionThreshold::new(cluster_threshold),
                purpose: DomainPurpose::ForeignTx,
            };
            keys.push(DomainKey {
                domain_config: config.clone(),
                domain_secret_key: sk,
                domain_public_key: key,
            });
            domain_configs.push(config);
            key_for_domains.push(dtos::KeyForDomain {
                attempt: AttemptId::new(),
                domain_id,
                key: pk.into(),
            });
        }

        if !domain_configs.is_empty() {
            let next_domain_id = DomainId(domain_configs.len() as u64);
            let keyset = dtos::Keyset::new(EpochId::new(5), key_for_domains);
            init_contract_running(
                &contract,
                domain_configs,
                next_domain_id,
                keyset,
                threshold_parameters,
                self.init_config,
            )
            .await;
        } else {
            init_contract(&contract, threshold_parameters, self.init_config).await;
        }

        prepay_and_submit_attestations(&contract, &accounts, &participants).await;

        SandboxTestSetup {
            worker,
            contract,
            mpc_signer_accounts: accounts,
            keys,
        }
    }
}

pub async fn vote_and_submit_contract_binary(
    accounts: &[Account],
    contract: &SandboxMpcContract,
    new_contract_binary: &[u8],
) {
    let update = Update::Code(new_contract_binary.to_vec());
    approve_contract_update(contract, accounts, near_mpc_sdk::update::hash(&update)).await;

    let execution = accounts[0]
        .call_mpc(contract.id())
        .submit_contract_update(update)
        .await
        .expect("submit update call succeeds");
    assert!(
        execution.failures().is_empty(),
        "submit update failed: {execution:#?}"
    );

    let contract_binary_post_upgrade = contract.view_code().await.unwrap();
    assert_eq!(
        hash(new_contract_binary),
        hash(&contract_binary_post_upgrade),
        "Code hash post upgrade is not matching the submitted binary."
    );
}

pub async fn approve_contract_update(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    update_hash: UpdateHash,
) {
    let threshold = utils::mpc_contract::assert_running_return_threshold(contract)
        .await
        .0 as usize;
    let mut transactions = Vec::with_capacity(threshold);
    for voter in &accounts[..threshold] {
        let transaction = voter
            .call_mpc_async(contract.id())
            .vote_contract_update(update_hash.clone())
            .await
            .expect("vote transaction is sent");
        transactions.push(transaction);
    }
    let mut approvals = Vec::with_capacity(threshold);
    for transaction in transactions {
        let execution = transaction.await.expect("vote transaction completes");
        let approved: bool = execution.json().expect("vote returns the approval flag");
        approvals.push(approved);
    }
    assert_eq!(
        approvals.iter().filter(|approved| **approved).count(),
        1,
        "exactly the threshold vote approves the update: {approvals:?}"
    );
}

/// The node the contract stores when the [`Account`] attests under the given TLS key.
pub fn sandbox_node(account: &Account, tls_public_key: dtos::Ed25519PublicKey) -> dtos::NodeInfo {
    let signer_key: [u8; 32] = account
        .secret_key()
        .public_key()
        .key_data()
        .try_into()
        .expect("sandbox Account key must be Ed25519");
    dtos::NodeInfo {
        account_id: account.id().clone(),
        tls_public_key,
        account_public_key: signer_key.into(),
    }
}

pub fn build_sandbox_nodes(
    participants: &Participants,
    accounts: &[Account],
) -> BTreeSet<dtos::NodeInfo> {
    participants
        .participants()
        .iter()
        .map(|(account_id, _, info)| {
            let account = accounts
                .iter()
                .find(|a| a.id() == account_id)
                .expect("matching Account must exist for each participant");
            sandbox_node(account, info.tls_public_key.clone())
        })
        .collect()
}

pub async fn prepay_and_submit_tee_attestations(
    contract: &SandboxMpcContract,
    env_accounts: &mut [Account],
    nodes: &BTreeSet<dtos::NodeInfo>,
) -> anyhow::Result<()> {
    env_accounts.sort_by(|left, right| left.id().cmp(right.id()));
    for (account, node) in env_accounts.iter().zip(nodes) {
        assert_eq!(*account.id(), node.account_id, "AccountId mismatch");
        let attestation = Attestation::Mock(MockAttestation::Valid);
        let result = utils::mpc_contract::prepay_and_submit_participant_info(
            account,
            contract,
            &attestation,
            &node.tls_public_key,
        )
        .await?;
        assert!(result.is_success());
    }
    Ok(())
}

pub async fn prepay_and_submit_attestations(
    contract: &SandboxMpcContract,
    accounts: &[Account],
    participants: &Participants,
) {
    let fee = utils::mpc_contract::attestation_storage_fee(contract)
        .await
        .unwrap();
    transactions::execute_async_handle_calls(accounts, contract, |handle| async move {
        let account_id = handle.caller().0.id().clone();
        handle.prepay_attestation_storage(account_id, 1, fee).await
    })
    .await
    .unwrap();
    transactions::execute_async_handle_calls(accounts, contract, |handle| async move {
        let participant = participants
            .info(handle.caller().0.id())
            .expect("every account must be a participant");
        handle
            .submit_participant_info(
                Attestation::Mock(MockAttestation::Valid),
                participant.tls_public_key.clone(),
            )
            .await
    })
    .await
    .unwrap();
}

/// This function assumes that the accounts are sorted by participant id.
/// Returns the shared_secret_key in the same order as
/// the corresponding domain configs supplied.
pub async fn call_contract_key_generation<const N: usize>(
    domains_to_add: &[DomainConfig; N],
    accounts: &[Account],
    contract: &SandboxMpcContract,
    expected_epoch_id: u64,
    rng: &mut impl CryptoRng,
) -> [DomainKey; N] {
    let mut domain_keys = vec![];

    let existing_domains = {
        let state: ProtocolContractState = utils::mpc_contract::get_state(contract).await;
        match state {
            ProtocolContractState::Running(state) => state.domains.domains.len(),
            _ => panic!("ProtocolContractState must be Running"),
        }
    };

    initializing_utils::vote_add_domains(contract, accounts, domains_to_add)
        .await
        .unwrap();

    let state: ProtocolContractState = utils::mpc_contract::get_state(contract).await;
    match state {
        ProtocolContractState::Initializing(state) => {
            assert_eq!(
                state.domains.domains.len(),
                existing_domains + domains_to_add.len()
            );
        }
        _ => panic!("should be in initializing state"),
    };

    for domain in domains_to_add.iter() {
        let key_event_id = dtos::KeyEventId {
            epoch_id: dtos::EpochId(expected_epoch_id),
            domain_id: dtos::DomainId(*domain.id),
            attempt_id: dtos::AttemptId(0),
        };
        initializing_utils::start_keygen_instance(contract, accounts, key_event_id)
            .await
            .unwrap();
        let (public_key, shared_secret_key) =
            shared_key_utils::make_key_for_domain(Curve::from(domain.protocol), rng);

        domain_keys.push(DomainKey {
            domain_config: domain.clone(),
            domain_secret_key: shared_secret_key,
            domain_public_key: public_key.clone().try_into().unwrap(),
        });

        initializing_utils::vote_public_key(contract, accounts, key_event_id, public_key)
            .await
            .unwrap();
    }

    let state: ProtocolContractState = utils::mpc_contract::get_state(contract).await;
    match state {
        ProtocolContractState::Running(state) => {
            assert_eq!(state.keyset.epoch_id.0, expected_epoch_id);
            assert_eq!(
                state.domains.domains.len(),
                domains_to_add.len() + existing_domains
            );
        }
        state => panic!("should be in running state. Actual state: {state:#?}"),
    };

    domain_keys.try_into().unwrap()
}

pub struct InjectedContractState {
    pub pending_sign_requests: Vec<PendingSignRequest>,
    pub domain_keys: Vec<DomainKey>,
}

/// Adds dummy state to a contract (threshold proposal, domains, sign requests)
/// so that migration paths are exercised in upgrade tests.
///
/// The pending signature requests can be responded to.
pub async fn execute_key_generation_and_add_random_state(
    accounts: &[Account],
    participants: Participants,
    contract: &SandboxMpcContract,
    worker: &Worker<Sandbox>,
    rng: &mut impl CryptoRng,
) -> InjectedContractState {
    const EPOCH_ID: u64 = 0;
    let threshold = utils::mpc_contract::assert_running_return_threshold(contract).await;

    // 1. Submit a threshold proposal (raise threshold to threshold + 1).
    let dummy_threshold_parameters =
        GovernanceThresholdParameters::new(participants, GovernanceThreshold::new(threshold.0 + 1))
            .unwrap();
    let dummy_proposal =
        ProposedGovernanceThresholdParameters::new(dummy_threshold_parameters, BTreeMap::new());
    accounts[0]
        .call_mpc(contract.id())
        .vote_new_parameters(dtos::EpochId::new(1), dummy_proposal.into())
        .await
        .unwrap()
        .unwrap();

    // 2. Add multiple domains.
    let domains_to_add = [
        DomainConfig {
            id: 0.into(),
            protocol: Protocol::Frost,
            reconstruction_threshold: ReconstructionThreshold::new(6),
            purpose: DomainPurpose::Sign,
        },
        DomainConfig {
            id: 1.into(),
            protocol: Protocol::CaitSith,
            reconstruction_threshold: ReconstructionThreshold::new(6),
            purpose: DomainPurpose::Sign,
        },
        DomainConfig {
            id: 2.into(),
            protocol: Protocol::Frost,
            reconstruction_threshold: ReconstructionThreshold::new(6),
            purpose: DomainPurpose::Sign,
        },
    ];
    let domain_keys =
        call_contract_key_generation(&domains_to_add, accounts, contract, EPOCH_ID, rng).await;

    // 3. Submit pending sign requests.
    let (pending_sign_requests, _) =
        sign_utils::make_and_submit_requests(&domain_keys, contract, worker, rng).await;

    InjectedContractState {
        pending_sign_requests,
        domain_keys: domain_keys.to_vec(),
    }
}

fn hash(code: &[u8]) -> [u8; 32] {
    let mut hasher = sha2::Sha256::new();
    hasher.update(code);
    hasher.finalize().into()
}

/// Whitelists `chain` and registers it as covered by every node, making it available.
pub async fn make_foreign_chain_available(
    chain: dtos::ForeignChain,
    contract: &SandboxMpcContract,
    accounts: &[Account],
) {
    let batch = NonEmptyBTreeMap::new(chain, test_utils::contract_types::dummy_chain_entry());
    let threshold = utils::mpc_contract::assert_running_return_threshold(contract)
        .await
        .0 as usize;
    assert!(
        accounts.len() >= threshold,
        "need at least {threshold} accounts to whitelist a chain, got {}",
        accounts.len()
    );
    transactions::execute_async_handle_calls(&accounts[..threshold], contract, |handle| {
        let batch = batch.clone();
        async move { handle.vote_update_foreign_chain_providers(batch).await }
    })
    .await
    .expect("whitelist vote should succeed");

    transactions::execute_async_handle_calls(accounts, contract, |handle| {
        let foreign_chains_config: dtos::ForeignChainsConfig = BTreeSet::from([chain]).into();
        let foreign_chains_config = foreign_chains_config.clone();
        async move {
            handle
                .register_foreign_chains_config(foreign_chains_config)
                .await
        }
    })
    .await
    .expect("foreign chains config registration should succeed");
}

/// Poll the contract until a pending foreign-tx request appears (or panic after timeout).
pub async fn await_pending_foreign_tx_request_observed_on_contract(
    contract: &SandboxMpcContract,
    request: &dtos::VerifyForeignTransactionRequest,
) {
    const TIMEOUT: Duration = Duration::from_secs(10);

    contract
        .get_pending_verify_foreign_tx_request(request.clone())
        .subscribe()
        .await
        .wait_for(TIMEOUT, Option::is_some)
        .await
        .expect("Timed out waiting for pending foreign-tx request on-chain");
}

/// Sign a foreign-tx payload hash with the root secret key and return the
/// payload and contract-level response DTO.
pub fn sign_foreign_tx_response(
    request: &near_mpc_contract_interface::types::ForeignChainRpcRequest,
    extracted_values: Vec<near_mpc_contract_interface::types::ExtractedValue>,
    sk: &threshold_signatures::ecdsa::KeygenOutput,
) -> (
    near_mpc_contract_interface::types::ForeignTxSignPayload,
    near_mpc_contract_interface::types::VerifyForeignTransactionResponse,
) {
    let payload = ForeignTxSignPayload::V1(ForeignTxSignPayloadV1 {
        request: request.clone(),
        values: extracted_values,
    });
    let payload_hash = payload.compute_msg_hash().unwrap();

    let signing_key = SigningKey::from_bytes(&sk.private_share.to_scalar().into()).unwrap();
    let (signature, recovery_id) = signing_key.sign_prehash(&payload_hash.0).unwrap();
    let signature_response = near_mpc_contract_interface::types::SignatureResponse::Secp256k1(
        near_mpc_contract_interface::types::K256Signature::from_ecdsa_recoverable(
            &signature,
            recovery_id,
        ),
    );

    let response = VerifyForeignTransactionResponse {
        payload_hash,
        signature: signature_response,
    };
    (payload, response)
}

pub async fn generate_participant_and_submit_attestation(
    worker: &Worker<Sandbox>,
    contract: &SandboxMpcContract,
    rng: &mut impl rand::RngExt,
) -> (Account, AccountId, ParticipantInfo) {
    let (new_account, account_id) = gen_account(worker).await;
    let new_participant = gen_participant_info(rng);

    // Submit attestation for the new participant, otherwise
    // the contract will reject the resharing.
    let result = utils::mpc_contract::prepay_and_submit_participant_info(
        &new_account,
        contract,
        &dtos::Attestation::Mock(dtos::MockAttestation::Valid),
        &new_participant.tls_public_key,
    )
    .await
    .expect("Attestation submission for new account must succeed.");
    assert!(result.is_success());
    (new_account, account_id, new_participant)
}

pub fn ethereum_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Ethereum(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn bitcoin_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Bitcoin(BitcoinRpcRequest {
        tx_id: BitcoinTxId([0xdd; 32]),
        confirmations: BlockConfirmations(6),
        extractors: [BitcoinExtractor::BlockHash].into(),
    })
}

pub fn starknet_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Starknet(StarknetRpcRequest {
        tx_id: StarknetTxId(StarknetFelt([0xee; 32])),
        finality: StarknetFinality::AcceptedOnL1,
        extractors: [StarknetExtractor::BlockHash].into(),
    })
}

pub fn evm_block_hash_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::EvmExtractedValue(
        EvmExtractedValue::BlockHash(Hash256([0xaa; 32])),
    )]
}

pub fn bitcoin_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::BitcoinExtractedValue(
        BitcoinExtractedValue::BlockHash(Hash256([0xaa; 32])),
    )]
}

pub fn starknet_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::StarknetExtractedValue(
        StarknetExtractedValue::BlockHash(StarknetFelt([0xaa; 32])),
    )]
}

pub fn bogus_ton_log_extracted_value() -> Vec<ExtractedValue> {
    vec![ExtractedValue::TonExtractedValue(TonExtractedValue::Log(
        TonLog {
            from_address: TonAddress {
                workchain: 0,
                hash: Hash256([1; 32]),
            },
            body: TonCellBody::new(vec![].try_into().unwrap(), 0).unwrap(),
            body_refs: vec![].try_into().unwrap(),
        },
    ))]
}

pub fn aptos_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::AptosExtractedValue(
        AptosExtractedValue::Event(AptosEvent {
            account_address: AptosAddress([1; 32]),
            sequence_number: 0,
            type_tag: "0x1::omni_bridge::InitTransfer".to_string(),
            data: r#"{"amount":"100"}"#.to_string(),
        }),
    )]
}

pub fn sui_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::SuiExtractedValue(SuiExtractedValue::Event(
        SuiEvent {
            package_id: SuiAddress([1; 32]),
            transaction_module: "omni_bridge".to_string(),
            sender: SuiAddress([2; 32]),
            type_tag: format!("0x{}::omni_bridge::InitTransfer", "01".repeat(32)),
            bcs: vec![0xde, 0xad, 0xbe, 0xef],
        },
    ))]
}

pub fn bnb_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Bnb(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn base_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Base(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn arbitrum_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Arbitrum(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn hyper_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::HyperEvm(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn polygon_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Polygon(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn avalanche_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Avalanche(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn adi_evm_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Adi(EvmRpcRequest {
        tx_id: EvmTxId([0xbb; 32]),
        extractors: [EvmExtractor::BlockHash].into(),
        finality: EvmFinality::Finalized,
    })
}

pub fn ton_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Ton(TonRpcRequest {
        tx_id: TonTxId([0xbb; 32]),
        extractors: [TonExtractor::Log { message_index: 0 }].into(),
        finality: TonFinality::MasterchainIncluded,
        account: TonAddress {
            workchain: 0,
            hash: Hash256([1; 32]),
        },
    })
}

pub fn aptos_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Aptos(AptosRpcRequest {
        tx_id: AptosTxId([0xbb; 32]),
        finality: AptosFinality::Committed,
        extractors: [AptosExtractor::Event { event_index: 0 }].into(),
    })
}

pub fn sui_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Sui(SuiRpcRequest {
        tx_id: SuiTxId([0xbb; 32]),
        finality: SuiFinality::Checkpointed,
        extractors: [SuiExtractor::Event { event_index: 0 }].into(),
    })
}

pub fn solana_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Solana(svm_rpc_request())
}

pub fn fogo_request() -> ForeignChainRpcRequest {
    ForeignChainRpcRequest::Fogo(svm_rpc_request())
}

fn svm_rpc_request() -> SvmRpcRequest {
    SvmRpcRequest {
        tx_id: SvmTxId([0xbb; 64]),
        finality: SvmFinality::Finalized,
        extractors: [SvmExtractor::InnerInstruction {
            instruction_index: 0,
            inner_instruction_index: 0,
        }]
        .into(),
    }
}

pub fn svm_extracted_values() -> Vec<ExtractedValue> {
    vec![ExtractedValue::SvmExtractedValue(
        SvmExtractedValue::InnerInstruction(SvmInnerInstruction {
            program_id: SvmAddress([1; 32]),
            accounts: vec![SvmAddress([2; 32]), SvmAddress([3; 32])],
            data: vec![0xde, 0xad, 0xbe, 0xef],
        }),
    )]
}
