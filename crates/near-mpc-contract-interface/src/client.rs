//! Typed client for the NEAR MPC signer contract.
//!
//! [`MpcContractHandle`] is the single source of each method's wire format
//! (method name, argument struct, gas, deposit), generic over a transport
//! backend implementing [`CallContract`]. Backends implementing
//! [`ViewContract`] get the typed view methods.

use near_contract_transport::{
    CallContract, FunctionCallArgs, Json, NearGas, NearToken, ViewArgs, ViewCall, ViewContract,
};
use serde::de::DeserializeOwned;

use crate::call_args::{
    AvailableAttestationGrantsArgs, CKDRespondArgs, CleanInvalidAttestationsArgs,
    DerivedPublicKeyArgs, GetAttestationArgs, GetPendingCKDRequestArgs,
    GetPendingSignatureRequestArgs, GetPendingVerifyForeignTxRequestArgs, InitArgs,
    InitRunningArgs, PrepayAttestationStorageArgs, PublicKeyArgs, RegisterBackupServiceArgs,
    RegisterForeignChainsConfigArgs, RequestAppPrivateKeyArgs, SignArgs, SignatureRespondArgs,
    StartKeygenArgs, StartNodeMigrationArgs, StartReshareArgs, SubmitParticipantInfoArgs,
    UpdateParticipantUrlArgs, VerifyForeignTransactionArgs, VerifyForeignTransactionRespondArgs,
    VoteAddDomainsArgs, VoteAddLauncherHashArgs, VoteAddOsMeasurementArgs, VoteCancelKeygenArgs,
    VoteContractUpdateArgs, VoteMpcNodeManifestDigestArgs, VoteNewParametersArgs, VotePkArgs,
    VoteResharedArgs, VoteTeeVerifierChangeArgs, VoteUpdateForeignChainProvidersArgs,
};
use crate::deposits::{
    MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR, SIGN_DEPOSIT_YOCTONEAR,
    SUBMIT_CONTRACT_UPDATE_DEPOSIT_YOCTONEAR,
};
use crate::method_names::{
    ADD_DOMAINS_VOTES, ALLOWED_DOCKER_IMAGE_HASHES, ALLOWED_FOREIGN_CHAIN_PROVIDERS,
    ALLOWED_LAUNCHER_COMPOSE_HASHES, ALLOWED_LAUNCHER_IMAGE_HASHES, ALLOWED_OS_MEASUREMENTS,
    AVAILABLE_ATTESTATION_GRANTS, CANCEL_NODE_MIGRATION, CLEAN_FOREIGN_CHAIN_DATA,
    CLEAN_INVALID_ATTESTATIONS, CLEAN_TEE_STATUS, CLEANUP_ORPHANED_NODE_MIGRATIONS, CONFIG,
    CONTRACT_UPDATE_VOTES, CURRENT_KEYSET, DERIVED_PUBLIC_KEY, GENESIS_HASH, GET_ATTESTATION,
    GET_AVAILABLE_FOREIGN_CHAINS, GET_FOREIGN_CHAINS_CONFIGS, GET_PENDING_CKD_REQUEST,
    GET_PENDING_REQUEST, GET_PENDING_VERIFY_FOREIGN_TX_REQUEST, GET_TEE_ACCOUNTS, INIT,
    INIT_RUNNING, LAUNCHER_HASH_VOTES, MIGRATE, MIGRATION_INFO, MPC_NODE_MANIFEST_DIGEST_VOTES,
    OS_MEASUREMENT_VOTES, PARAMETERS_VOTES, PREPAY_ATTESTATION_STORAGE, PUBLIC_KEY,
    REGISTER_BACKUP_SERVICE, REGISTER_FOREIGN_CHAINS_CONFIG, REMOVE_CONTRACT_UPDATE_VOTE,
    REMOVE_NON_PARTICIPANT_CONTRACT_UPDATE_VOTES, REMOVE_NON_PARTICIPANT_TEE_VERIFIER_VOTES,
    REQUEST_APP_PRIVATE_KEY, RESPOND, RESPOND_CKD, RESPOND_VERIFY_FOREIGN_TX, SIGN,
    START_KEYGEN_INSTANCE, START_NODE_MIGRATION, START_RESHARE_INSTANCE, STATE,
    SUBMIT_CONTRACT_UPDATE, SUBMIT_PARTICIPANT_INFO, TEE_VERIFIER_ACCOUNT_ID, TEE_VERIFIER_VOTES,
    UPDATE_PARTICIPANT_URL, VERIFY_FOREIGN_TRANSACTION, VERIFY_TEE, VERSION, VOTE_ADD_DOMAINS,
    VOTE_ADD_LAUNCHER_HASH, VOTE_ADD_OS_MEASUREMENT, VOTE_CANCEL_KEYGEN, VOTE_CANCEL_RESHARING,
    VOTE_CONTRACT_UPDATE, VOTE_MPC_NODE_MANIFEST_DIGEST, VOTE_NEW_PARAMETERS, VOTE_PK,
    VOTE_RESHARED, VOTE_TEE_VERIFIER_CHANGE, VOTE_UPDATE_FOREIGN_CHAIN_PROVIDERS,
};
use crate::types::{
    AccountId, AddDomainsVotes, AllowedMpcDockerImageHash, Attestation, AuthenticatedParticipantId,
    AvailableForeignChains, BackupServiceInfo, CKDAppPublicKey, CKDRequest, CKDRequestArgs,
    CKDResponse, ChainEntry, CodeHashesVotes, Config, DestinationNodeInfo, DomainConfig, DomainId,
    Ed25519PublicKey, EpochId, ExpectedMeasurements, ForeignChain, ForeignChainsConfig,
    ForeignChainsConfigs, GenesisHash, GovernanceThresholdParameters,
    GovernanceThresholdParametersVotes, InitConfig, KeyEventId, Keyset, LauncherDockerComposeHash,
    LauncherHashVotes, LauncherImageHash, MeasurementVotes, MigrationInfo, NodeImageHash, NodeInfo,
    ParticipantUrl, ProposalHash, ProposedGovernanceThresholdParameters, ProtocolContractState,
    PublicKey, SignRequestArgs, SignatureRequest, SignatureResponse, StoredAttestation,
    TeeVerifierCodeHash, Update, UpdateHash, VerifyForeignTransactionRequest,
    VerifyForeignTransactionRequestArgs, VerifyForeignTransactionResponse, YieldIndex,
};
use mpc_primitives::hash::DkgTranscriptHash;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use std::collections::{BTreeMap, BTreeSet};

/// Default gas for handle-issued calls without a method-specific amount.
// TODO(#166): 300 Tgas used to be the protocol maximum and higher than most methods
// need; benchmark per method and reduce.
pub const MAX_GAS: NearGas = NearGas::from_gas(300_000_000_000_000);

pub const SIGN_GAS: NearGas = NearGas::from_tgas(15);
// AppPublicKeyPV does an on-chain bls12381_pairing_check (2 pairs) before yielding,
// which costs significantly more than a plain CKD or sign request.
pub const CKD_PV_GAS: NearGas = NearGas::from_tgas(100);

pub const VOTE_FOREIGN_CHAIN_GAS: NearGas = NearGas::from_tgas(30);

pub const VOTE_ADD_DOMAINS_GAS: NearGas = NearGas::from_tgas(22);
pub const VOTE_NEW_PARAMETERS_GAS: NearGas = NearGas::from_tgas(22);
pub const VOTE_CANCEL_KEYGEN_GAS: NearGas = NearGas::from_tgas(5);
pub const VOTE_CANCEL_RESHARING_GAS: NearGas = NearGas::from_tgas(5);
pub const VOTE_TEE_VERIFIER_CHANGE_GAS: NearGas = NearGas::from_tgas(22);
// TODO(#166): not benchmarked, carried over from the callers.
pub const PREPAY_ATTESTATION_STORAGE_GAS: NearGas = NearGas::from_tgas(30);
pub const VOTE_MPC_NODE_MANIFEST_DIGEST_GAS: NearGas = NearGas::from_tgas(300);
// TODO(#166): not benchmarked.
pub const VOTE_CONTRACT_UPDATE_GAS: NearGas = NearGas::from_tgas(22);
pub const REMOVE_CONTRACT_UPDATE_VOTE_GAS: NearGas = NearGas::from_tgas(5);
pub const REMOVE_NON_PARTICIPANT_CONTRACT_UPDATE_VOTES_GAS: NearGas = NearGas::from_tgas(5);

/// Typed interface to the MPC signer contract at a fixed account, generic over
/// the transport backend `C`.
#[derive(Clone)]
pub struct MpcContractHandle<C> {
    caller: C,
    contract_id: AccountId,
}

impl<C> MpcContractHandle<C> {
    pub fn new(caller: C, contract_id: AccountId) -> Self {
        Self {
            caller,
            contract_id,
        }
    }

    pub fn id(&self) -> &AccountId {
        &self.contract_id
    }

    pub fn caller(&self) -> &C {
        &self.caller
    }

    /// This method can be used to swap the caller while keeping the contract account.
    pub fn map_caller<D>(self, f: impl FnOnce(C) -> D) -> MpcContractHandle<D> {
        MpcContractHandle {
            caller: f(self.caller),
            contract_id: self.contract_id,
        }
    }
}

impl<C: CallContract> MpcContractHandle<C> {
    pub async fn init(
        &self,
        parameters: GovernanceThresholdParameters,
        tee_verifier_account_id: AccountId,
        genesis_hash: GenesisHash,
        init_config: Option<InitConfig>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&InitArgs::new(
            parameters,
            tee_verifier_account_id,
            genesis_hash,
            init_config,
        ))?;
        self.call(FunctionCallArgs::no_deposit(INIT, args, MAX_GAS))
            .await
    }

    #[expect(clippy::too_many_arguments)]
    pub async fn init_running(
        &self,
        domains: Vec<DomainConfig>,
        next_domain_id: DomainId,
        keyset: Keyset,
        parameters: GovernanceThresholdParameters,
        tee_verifier_account_id: AccountId,
        genesis_hash: GenesisHash,
        init_config: Option<InitConfig>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&InitRunningArgs::new(
            domains,
            next_domain_id,
            keyset,
            parameters,
            tee_verifier_account_id,
            genesis_hash,
            init_config,
        ))?;
        self.call(FunctionCallArgs::no_deposit(INIT_RUNNING, args, MAX_GAS))
            .await
    }

    pub async fn migrate(&self) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            MIGRATE,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn sign(
        &self,
        request: SignRequestArgs,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&SignArgs::new(request))?;
        self.call(FunctionCallArgs::new(
            SIGN,
            args,
            SIGN_GAS,
            NearToken::from_yoctonear(SIGN_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn respond(
        &self,
        request: SignatureRequest,
        response: SignatureResponse,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&SignatureRespondArgs::new(request, response))?;
        self.call(FunctionCallArgs::no_deposit(RESPOND, args, MAX_GAS))
            .await
    }

    pub async fn request_app_private_key(
        &self,
        request: CKDRequestArgs,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let gas = match request.app_public_key {
            CKDAppPublicKey::AppPublicKey(_) => SIGN_GAS,
            CKDAppPublicKey::AppPublicKeyPV(_) => CKD_PV_GAS,
        };
        let args = serde_json::to_vec(&RequestAppPrivateKeyArgs::new(request))?;
        self.call(FunctionCallArgs::new(
            REQUEST_APP_PRIVATE_KEY,
            args,
            gas,
            NearToken::from_yoctonear(SIGN_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn respond_ckd(
        &self,
        request: CKDRequest,
        response: CKDResponse,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&CKDRespondArgs::new(request, response))?;
        self.call(FunctionCallArgs::no_deposit(RESPOND_CKD, args, MAX_GAS))
            .await
    }

    pub async fn verify_foreign_transaction(
        &self,
        request: VerifyForeignTransactionRequestArgs,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VerifyForeignTransactionArgs::new(request))?;
        self.call(FunctionCallArgs::new(
            VERIFY_FOREIGN_TRANSACTION,
            args,
            SIGN_GAS,
            NearToken::from_yoctonear(SIGN_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn respond_verify_foreign_tx(
        &self,
        request: VerifyForeignTransactionRequest,
        response: VerifyForeignTransactionResponse,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args =
            serde_json::to_vec(&VerifyForeignTransactionRespondArgs::new(request, response))?;
        self.call(FunctionCallArgs::no_deposit(
            RESPOND_VERIFY_FOREIGN_TX,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn submit_contract_update(
        &self,
        update: Update,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let deposit = NearToken::from_yoctonear(SUBMIT_CONTRACT_UPDATE_DEPOSIT_YOCTONEAR);
        let args = borsh::to_vec(&update)?;
        self.call(FunctionCallArgs::new(
            SUBMIT_CONTRACT_UPDATE,
            args,
            MAX_GAS,
            deposit,
        ))
        .await
    }

    pub async fn vote_contract_update(
        &self,
        update_hash: UpdateHash,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteContractUpdateArgs::new(update_hash))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_CONTRACT_UPDATE,
            args,
            VOTE_CONTRACT_UPDATE_GAS,
        ))
        .await
    }

    pub async fn remove_contract_update_vote(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            REMOVE_CONTRACT_UPDATE_VOTE,
            b"{}".to_vec(),
            REMOVE_CONTRACT_UPDATE_VOTE_GAS,
        ))
        .await
    }

    pub async fn remove_non_participant_contract_update_votes(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            REMOVE_NON_PARTICIPANT_CONTRACT_UPDATE_VOTES,
            b"{}".to_vec(),
            REMOVE_NON_PARTICIPANT_CONTRACT_UPDATE_VOTES_GAS,
        ))
        .await
    }

    pub async fn vote_add_domains(
        &self,
        domains: Vec<DomainConfig>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteAddDomainsArgs::new(domains))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_ADD_DOMAINS,
            args,
            VOTE_ADD_DOMAINS_GAS,
        ))
        .await
    }

    pub async fn start_keygen_instance(
        &self,
        key_event_id: KeyEventId,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&StartKeygenArgs::new(key_event_id))?;
        self.call(FunctionCallArgs::no_deposit(
            START_KEYGEN_INSTANCE,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn vote_pk(
        &self,
        key_event_id: KeyEventId,
        public_key: PublicKey,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VotePkArgs::new(key_event_id, public_key, transcript_hash))?;
        self.call(FunctionCallArgs::no_deposit(VOTE_PK, args, MAX_GAS))
            .await
    }

    pub async fn vote_new_parameters(
        &self,
        prospective_epoch_id: EpochId,
        proposal: ProposedGovernanceThresholdParameters,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteNewParametersArgs::new(prospective_epoch_id, proposal))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_NEW_PARAMETERS,
            args,
            VOTE_NEW_PARAMETERS_GAS,
        ))
        .await
    }

    pub async fn start_reshare_instance(
        &self,
        key_event_id: KeyEventId,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&StartReshareArgs::new(key_event_id))?;
        self.call(FunctionCallArgs::no_deposit(
            START_RESHARE_INSTANCE,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn vote_reshared(
        &self,
        key_event_id: KeyEventId,
        transcript_hash: Option<DkgTranscriptHash>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteResharedArgs::new(key_event_id, transcript_hash))?;
        self.call(FunctionCallArgs::no_deposit(VOTE_RESHARED, args, MAX_GAS))
            .await
    }

    pub async fn vote_cancel_keygen(
        &self,
        next_domain_id: DomainId,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteCancelKeygenArgs::new(next_domain_id))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_CANCEL_KEYGEN,
            args,
            VOTE_CANCEL_KEYGEN_GAS,
        ))
        .await
    }

    pub async fn vote_cancel_resharing(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            VOTE_CANCEL_RESHARING,
            b"{}".to_vec(),
            VOTE_CANCEL_RESHARING_GAS,
        ))
        .await
    }

    pub async fn vote_mpc_node_manifest_digest(
        &self,
        mpc_node_manifest_digest: NodeImageHash,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteMpcNodeManifestDigestArgs::new(
            mpc_node_manifest_digest,
        ))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_MPC_NODE_MANIFEST_DIGEST,
            args,
            VOTE_MPC_NODE_MANIFEST_DIGEST_GAS,
        ))
        .await
    }

    pub async fn vote_add_launcher_hash(
        &self,
        launcher_hash: LauncherImageHash,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteAddLauncherHashArgs::new(launcher_hash))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_ADD_LAUNCHER_HASH,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn vote_add_os_measurement(
        &self,
        measurement: ExpectedMeasurements,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteAddOsMeasurementArgs::new(measurement))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_ADD_OS_MEASUREMENT,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn vote_tee_verifier_change(
        &self,
        candidate_account_id: AccountId,
        expected_code_hash: TeeVerifierCodeHash,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteTeeVerifierChangeArgs::new(
            candidate_account_id,
            expected_code_hash,
        ))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_TEE_VERIFIER_CHANGE,
            args,
            VOTE_TEE_VERIFIER_CHANGE_GAS,
        ))
        .await
    }

    pub async fn update_participant_url(
        &self,
        url: ParticipantUrl,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&UpdateParticipantUrlArgs::new(url))?;
        self.call(FunctionCallArgs::new(
            UPDATE_PARTICIPANT_URL,
            args,
            MAX_GAS,
            NearToken::from_yoctonear(MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn register_backup_service(
        &self,
        backup_service_info: BackupServiceInfo,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&RegisterBackupServiceArgs::new(backup_service_info))?;
        self.call(FunctionCallArgs::new(
            REGISTER_BACKUP_SERVICE,
            args,
            MAX_GAS,
            NearToken::from_yoctonear(MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn start_node_migration(
        &self,
        destination_node_info: DestinationNodeInfo,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&StartNodeMigrationArgs::new(destination_node_info))?;
        self.call(FunctionCallArgs::new(
            START_NODE_MIGRATION,
            args,
            MAX_GAS,
            NearToken::from_yoctonear(MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn cancel_node_migration(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::new(
            CANCEL_NODE_MIGRATION,
            b"{}".to_vec(),
            MAX_GAS,
            NearToken::from_yoctonear(MINIMUM_NODE_MANAGEMENT_DEPOSIT_YOCTONEAR),
        ))
        .await
    }

    pub async fn register_foreign_chains_config(
        &self,
        foreign_chains_config: ForeignChainsConfig,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args =
            serde_json::to_vec(&RegisterForeignChainsConfigArgs::new(foreign_chains_config))?;
        self.call(FunctionCallArgs::no_deposit(
            REGISTER_FOREIGN_CHAINS_CONFIG,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn vote_update_foreign_chain_providers(
        &self,
        batch: NonEmptyBTreeMap<ForeignChain, ChainEntry>,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&VoteUpdateForeignChainProvidersArgs::new(batch))?;
        self.call(FunctionCallArgs::no_deposit(
            VOTE_UPDATE_FOREIGN_CHAIN_PROVIDERS,
            args,
            VOTE_FOREIGN_CHAIN_GAS,
        ))
        .await
    }

    async fn call(
        &self,
        call_args: FunctionCallArgs,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.caller
            .call_contract(&self.contract_id, call_args)
            .await
            .map_err(MpcContractHandleError::Call)
    }

    pub async fn prepay_attestation_storage(
        &self,
        account_id: AccountId,
        grants: u32,
        deposit: NearToken,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&PrepayAttestationStorageArgs::new(account_id, grants))?;
        self.call(FunctionCallArgs::new(
            PREPAY_ATTESTATION_STORAGE,
            args,
            PREPAY_ATTESTATION_STORAGE_GAS,
            deposit,
        ))
        .await
    }

    pub async fn submit_participant_info(
        &self,
        proposed_participant_attestation: Attestation,
        tls_public_key: Ed25519PublicKey,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&SubmitParticipantInfoArgs::new(
            proposed_participant_attestation,
            tls_public_key,
        ))?;
        // The node's function-call key cannot attach a deposit; attestation storage is
        // funded by the contract's own balance.
        self.call(FunctionCallArgs::no_deposit(
            SUBMIT_PARTICIPANT_INFO,
            args,
            MAX_GAS,
        ))
        .await
    }

    pub async fn verify_tee(&self) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            VERIFY_TEE,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn clean_tee_status(&self) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            CLEAN_TEE_STATUS,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn clean_foreign_chain_data(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            CLEAN_FOREIGN_CHAIN_DATA,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn cleanup_orphaned_node_migrations(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            CLEANUP_ORPHANED_NODE_MIGRATIONS,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn remove_non_participant_tee_verifier_votes(
        &self,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        self.call(FunctionCallArgs::no_deposit(
            REMOVE_NON_PARTICIPANT_TEE_VERIFIER_VOTES,
            b"{}".to_vec(),
            MAX_GAS,
        ))
        .await
    }

    pub async fn clean_invalid_attestations(
        &self,
        max_scan: u32,
    ) -> Result<C::Output, MpcContractHandleError<C::Error>> {
        let args = serde_json::to_vec(&CleanInvalidAttestationsArgs::new(max_scan))?;
        self.call(FunctionCallArgs::no_deposit(
            CLEAN_INVALID_ATTESTATIONS,
            args,
            MAX_GAS,
        ))
        .await
    }
}

impl<C: ViewContract + Clone> MpcContractHandle<C> {
    pub fn allowed_docker_image_hashes(&self) -> ViewCall<C, Vec<AllowedMpcDockerImageHash>> {
        self.view(ViewArgs::no_args(ALLOWED_DOCKER_IMAGE_HASHES))
    }

    pub fn allowed_launcher_image_hashes(&self) -> ViewCall<C, Vec<LauncherImageHash>> {
        self.view(ViewArgs::no_args(ALLOWED_LAUNCHER_IMAGE_HASHES))
    }

    pub fn allowed_launcher_compose_hashes(&self) -> ViewCall<C, Vec<LauncherDockerComposeHash>> {
        self.view(ViewArgs::no_args(ALLOWED_LAUNCHER_COMPOSE_HASHES))
    }

    pub fn allowed_os_measurements(&self) -> ViewCall<C, Vec<ExpectedMeasurements>> {
        self.view(ViewArgs::no_args(ALLOWED_OS_MEASUREMENTS))
    }

    pub fn mpc_node_manifest_digest_votes(&self) -> ViewCall<C, CodeHashesVotes> {
        self.view(ViewArgs::no_args(MPC_NODE_MANIFEST_DIGEST_VOTES))
    }

    pub fn launcher_hash_votes(&self) -> ViewCall<C, LauncherHashVotes> {
        self.view(ViewArgs::no_args(LAUNCHER_HASH_VOTES))
    }

    pub fn parameters_votes(&self) -> ViewCall<C, GovernanceThresholdParametersVotes> {
        self.view(ViewArgs::no_args(PARAMETERS_VOTES))
    }

    pub fn add_domains_votes(&self) -> ViewCall<C, AddDomainsVotes> {
        self.view(ViewArgs::no_args(ADD_DOMAINS_VOTES))
    }

    pub fn os_measurement_votes(&self) -> ViewCall<C, MeasurementVotes> {
        self.view(ViewArgs::no_args(OS_MEASUREMENT_VOTES))
    }

    pub fn contract_update_votes(
        &self,
    ) -> ViewCall<C, BTreeMap<ProposalHash, BTreeSet<AccountId>>> {
        self.view(ViewArgs::no_args(CONTRACT_UPDATE_VOTES))
    }

    pub fn state(&self) -> ViewCall<C, ProtocolContractState> {
        self.view(ViewArgs::no_args(STATE))
    }

    /// The keyset of the running state, or of the previous running state while resharing;
    /// `None` otherwise. Unlike [`Self::state`], its JSON format stays stable across contract
    /// versions.
    pub fn current_keyset(&self) -> ViewCall<C, Option<Keyset>> {
        self.view(ViewArgs::no_args(CURRENT_KEYSET))
    }

    pub fn config(&self) -> ViewCall<C, Config> {
        self.view(ViewArgs::no_args(CONFIG))
    }

    pub fn genesis_hash(&self) -> ViewCall<C, Option<GenesisHash>> {
        self.view(ViewArgs::no_args(GENESIS_HASH))
    }

    pub fn get_tee_accounts(&self) -> ViewCall<C, Vec<NodeInfo>> {
        self.view(ViewArgs::no_args(GET_TEE_ACCOUNTS))
    }

    pub fn migration_info(&self) -> ViewCall<C, MigrationInfo> {
        self.view(ViewArgs::no_args(MIGRATION_INFO))
    }

    pub fn get_available_foreign_chains(&self) -> ViewCall<C, AvailableForeignChains> {
        self.view(ViewArgs::no_args(GET_AVAILABLE_FOREIGN_CHAINS))
    }

    pub fn get_foreign_chains_configs(&self) -> ViewCall<C, ForeignChainsConfigs> {
        self.view(ViewArgs::no_args(GET_FOREIGN_CHAINS_CONFIGS))
    }

    pub fn allowed_foreign_chain_providers(
        &self,
    ) -> ViewCall<C, BTreeMap<ForeignChain, ChainEntry>> {
        self.view(ViewArgs::no_args(ALLOWED_FOREIGN_CHAIN_PROVIDERS))
    }

    pub fn version(&self) -> ViewCall<C, String> {
        self.view(ViewArgs::no_args(VERSION))
    }

    pub fn tee_verifier_account_id(&self) -> ViewCall<C, AccountId> {
        self.view(ViewArgs::no_args(TEE_VERIFIER_ACCOUNT_ID))
    }

    pub fn tee_verifier_votes(
        &self,
    ) -> ViewCall<C, BTreeMap<ProposalHash, BTreeSet<AuthenticatedParticipantId>>> {
        self.view(ViewArgs::no_args(TEE_VERIFIER_VOTES))
    }

    pub fn public_key(&self, domain_id: Option<DomainId>) -> ViewCall<C, PublicKey> {
        let args = serde_json::to_vec(&PublicKeyArgs::new(domain_id))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(PUBLIC_KEY, args))
    }

    pub fn derived_public_key(
        &self,
        path: String,
        predecessor: AccountId,
        domain_id: Option<DomainId>,
    ) -> ViewCall<C, PublicKey> {
        let args = serde_json::to_vec(&DerivedPublicKeyArgs::new(
            path,
            Some(predecessor),
            domain_id,
        ))
        .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(DERIVED_PUBLIC_KEY, args))
    }

    pub fn available_attestation_grants(&self, account_id: AccountId) -> ViewCall<C, u32> {
        let args = serde_json::to_vec(&AvailableAttestationGrantsArgs::new(account_id))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(AVAILABLE_ATTESTATION_GRANTS, args))
    }

    pub fn get_attestation(
        &self,
        tls_public_key: &Ed25519PublicKey,
    ) -> ViewCall<C, Option<StoredAttestation>> {
        let args = serde_json::to_vec(&GetAttestationArgs::new(tls_public_key))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(GET_ATTESTATION, args))
    }

    pub fn get_pending_request(
        &self,
        request: SignatureRequest,
    ) -> ViewCall<C, Option<YieldIndex>> {
        let args = serde_json::to_vec(&GetPendingSignatureRequestArgs::new(request))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(GET_PENDING_REQUEST, args))
    }

    pub fn get_pending_ckd_request(&self, request: CKDRequest) -> ViewCall<C, Option<YieldIndex>> {
        let args = serde_json::to_vec(&GetPendingCKDRequestArgs::new(request))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(GET_PENDING_CKD_REQUEST, args))
    }

    pub fn get_pending_verify_foreign_tx_request(
        &self,
        request: VerifyForeignTransactionRequest,
    ) -> ViewCall<C, Option<YieldIndex>> {
        let args = serde_json::to_vec(&GetPendingVerifyForeignTxRequestArgs::new(request))
            .expect("plain-data args; JSON serialization cannot fail");
        self.view(ViewArgs::new(GET_PENDING_VERIFY_FOREIGN_TX_REQUEST, args))
    }

    fn view<T: DeserializeOwned>(&self, args: ViewArgs) -> ViewCall<C, T> {
        self.caller.view::<T, Json>(self.contract_id.clone(), args)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MpcContractHandleError<E> {
    #[error("failed to serialize call arguments: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("failed to borsh-encode call arguments: {0}")]
    Encode(#[from] std::io::Error),
    #[error("contract call failed: {0}")]
    Call(E),
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::MpcContractHandle;
    use crate::types::{
        AccountId, AttemptId, Attestation, AuthScheme, BackupServiceInfo, BitcoinExtractor,
        BitcoinRpcRequest, BitcoinTxId, BlockConfirmations, CKDAppPublicKey, CKDAppPublicKeyPV,
        CKDRequest, CKDRequestArgs, CKDResponse, ChainEntry, ChainRouting, DestinationNodeInfo,
        DomainConfig, DomainId, DomainPurpose, Ed25519PublicKey, EpochId, ExpectedMeasurements,
        ForeignChain, ForeignChainRpcRequest, ForeignTxPayloadVersion, GenesisHash,
        GovernanceThreshold, GovernanceThresholdParameters, Hash256, InitConfig, K256AffinePoint,
        K256Scalar, K256Signature, KeyEventId, KeyProviderEventDigest, Keyset, LauncherImageHash,
        MockAttestation, MrtdHash, ParticipantId, ParticipantInfo, Participants, Payload,
        ProposedGovernanceThresholdParameters, Protocol, ProviderConfig, ProviderId, PublicKey,
        ReconstructionThreshold, Rtmr0Hash, Rtmr1Hash, Rtmr2Hash, SignRequestArgs,
        SignatureRequest, SignatureResponse, TeeVerifierCodeHash, Update, UpdateHash,
        VerifyForeignTransactionRequest, VerifyForeignTransactionRequestArgs,
        VerifyForeignTransactionResponse,
    };
    use mpc_primitives::hash::DkgTranscriptHash;
    use near_contract_transport::{
        CallContract, FunctionCallArgs, NearToken, ObservedState, mock::MockViewContract,
    };
    use near_mpc_bounded_collections::NonEmptyBTreeMap;
    use near_mpc_crypto_types::{Bls12381G1PublicKey, Bls12381G2PublicKey};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// A [`CallContract`] that records the calls it is handed, so a test can
    /// assert the exact wire encoding a handle method produced.
    #[derive(Default)]
    struct RecordingCaller {
        calls: Mutex<Vec<(AccountId, FunctionCallArgs)>>,
    }

    impl CallContract for RecordingCaller {
        type Output = ();
        type Error = ();

        async fn call_contract(
            &self,
            contract_id: &AccountId,
            call_args: FunctionCallArgs,
        ) -> Result<(), Self::Error> {
            self.calls
                .lock()
                .unwrap()
                .push((contract_id.clone(), call_args));
            Ok(())
        }
    }

    /// Renders a recorded call as its reviewable wire format
    /// (method, gas, deposit, args).
    fn render(contract_id: &AccountId, call: &FunctionCallArgs) -> String {
        // This is only necessary because our contract takes as input
        // borsh-arguments (e.g. when proposing updates).
        // 1. If the args are json, we print them as a string.
        // 2. if the args are not json, then they are some borsh serialization.
        //    In this case, we print the hex-encoding.
        let args = match std::str::from_utf8(&call.args) {
            Ok(text) if serde_json::from_str::<serde_json::Value>(text).is_ok() => text.to_string(),
            _ => format!("0x{}", hex::encode(&call.args)),
        };
        format!(
            "contract: {contract_id}\nmethod:   {}\ngas:      {}\ndeposit:  {}\nargs:     {args}",
            call.method_name,
            call.gas,
            call.deposit.exact_amount_display(),
        )
    }

    /// One catalog snapshot for the whole handle: every method is called once
    /// and its wire format becomes a section of the snapshot. New handle
    /// methods add a call here.
    #[tokio::test]
    async fn mpc_contract_handle__should_match_the_wire_format_catalog() {
        // Given
        let caller = RecordingCaller::default();
        let handle = MpcContractHandle::new(&caller, "mpc.near".parse().unwrap());

        let governance_threshold_parameters = GovernanceThresholdParameters {
            threshold: GovernanceThreshold(1),
            participants: Participants {
                next_id: ParticipantId(1),
                participants: vec![(
                    "alice.near".parse().unwrap(),
                    ParticipantId(0),
                    ParticipantInfo {
                        url: "http://localhost:7".try_into().unwrap(),
                        tls_public_key: Ed25519PublicKey::from([7u8; 32]),
                    },
                )],
            },
        };
        let genesis_hash = GenesisHash::from([7u8; 32]);
        let key_event_id = KeyEventId::new(EpochId::new(7), DomainId(0), AttemptId(0));
        let signature_response = SignatureResponse::Secp256k1(K256Signature {
            big_r: K256AffinePoint {
                affine_point: [7u8; 33],
            },
            s: K256Scalar { scalar: [7u8; 32] },
            recovery_id: 0,
        });
        let foreign_tx_request = VerifyForeignTransactionRequest {
            request: ForeignChainRpcRequest::Bitcoin(BitcoinRpcRequest {
                tx_id: BitcoinTxId([7u8; 32]),
                confirmations: BlockConfirmations(1),
                extractors: [BitcoinExtractor::BlockHash].into(),
            }),
            domain_id: DomainId(0),
            payload_version: ForeignTxPayloadVersion::V1,
            expected_payload_hash: None,
        };
        // When: every handle method, once, in declaration order
        handle
            .init(
                governance_threshold_parameters.clone(),
                "tee-verifier.near".parse().unwrap(),
                genesis_hash,
                Some(InitConfig::default()),
            )
            .await
            .unwrap();
        handle
            .init_running(
                Vec::new(),
                DomainId(0),
                Keyset::new(EpochId::new(7), Vec::new()),
                governance_threshold_parameters.clone(),
                "tee-verifier.near".parse().unwrap(),
                genesis_hash,
                Some(InitConfig::default()),
            )
            .await
            .unwrap();
        handle.migrate().await.unwrap();
        handle
            .sign(SignRequestArgs::new(
                "test".to_string(),
                Payload::Ecdsa([7u8; 32].into()),
                DomainId(0),
            ))
            .await
            .unwrap();
        handle
            .respond(
                SignatureRequest::new(
                    DomainId(0),
                    Payload::Ecdsa([7u8; 32].into()),
                    &"alice.near".parse().unwrap(),
                    "test",
                ),
                signature_response.clone(),
            )
            .await
            .unwrap();
        handle
            .request_app_private_key(CKDRequestArgs {
                derivation_path: "test".to_string(),
                app_public_key: CKDAppPublicKey::AppPublicKey(Bls12381G1PublicKey([7u8; 48])),
                domain_id: DomainId(0),
            })
            .await
            .unwrap();
        handle
            .request_app_private_key(CKDRequestArgs {
                derivation_path: "test".to_string(),
                app_public_key: CKDAppPublicKey::AppPublicKeyPV(CKDAppPublicKeyPV {
                    pk1: Bls12381G1PublicKey([7u8; 48]),
                    pk2: Bls12381G2PublicKey([7u8; 96]),
                }),
                domain_id: DomainId(0),
            })
            .await
            .unwrap();
        handle
            .respond_ckd(
                CKDRequest::new(
                    CKDAppPublicKey::AppPublicKey(Bls12381G1PublicKey([7u8; 48])),
                    DomainId(0),
                    &"alice.near".parse().unwrap(),
                    "test",
                ),
                CKDResponse {
                    big_y: Bls12381G1PublicKey([7u8; 48]),
                    big_c: Bls12381G1PublicKey([7u8; 48]),
                },
            )
            .await
            .unwrap();
        handle
            .verify_foreign_transaction(VerifyForeignTransactionRequestArgs {
                request: ForeignChainRpcRequest::Bitcoin(BitcoinRpcRequest {
                    tx_id: BitcoinTxId([7u8; 32]),
                    confirmations: BlockConfirmations(1),
                    extractors: [BitcoinExtractor::BlockHash].into(),
                }),
                domain_id: DomainId(0),
                payload_version: ForeignTxPayloadVersion::V1,
                expected_payload_hash: Some(crate::types::Hash256([7u8; 32])),
            })
            .await
            .unwrap();
        // Second call with `expected_payload_hash: None`: pins that an unset field is
        // omitted from the wire entirely.
        handle
            .verify_foreign_transaction(VerifyForeignTransactionRequestArgs {
                request: ForeignChainRpcRequest::Bitcoin(BitcoinRpcRequest {
                    tx_id: BitcoinTxId([7u8; 32]),
                    confirmations: BlockConfirmations(1),
                    extractors: [BitcoinExtractor::BlockHash].into(),
                }),
                domain_id: DomainId(0),
                payload_version: ForeignTxPayloadVersion::V1,
                expected_payload_hash: None,
            })
            .await
            .unwrap();
        handle
            .respond_verify_foreign_tx(
                foreign_tx_request,
                VerifyForeignTransactionResponse {
                    payload_hash: Hash256([7u8; 32]),
                    signature: signature_response,
                },
            )
            .await
            .unwrap();
        handle
            .submit_contract_update(Update::Code(vec![7u8; 4]))
            .await
            .unwrap();
        handle
            .vote_contract_update(UpdateHash::Code(Hash256([7u8; 32])))
            .await
            .unwrap();
        handle.remove_contract_update_vote().await.unwrap();
        handle
            .remove_non_participant_contract_update_votes()
            .await
            .unwrap();
        handle
            .vote_add_domains(vec![DomainConfig {
                id: DomainId(0),
                protocol: Protocol::CaitSith,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: DomainPurpose::Sign,
            }])
            .await
            .unwrap();
        handle.start_keygen_instance(key_event_id).await.unwrap();
        handle
            .vote_pk(
                key_event_id,
                PublicKey::Ed25519(Ed25519PublicKey::from([7u8; 32])),
                Some(DkgTranscriptHash::new([7u8; 32])),
            )
            .await
            .unwrap();
        handle
            .vote_new_parameters(
                EpochId::new(7),
                ProposedGovernanceThresholdParameters {
                    parameters: governance_threshold_parameters,
                    per_domain_thresholds: BTreeMap::new(),
                },
            )
            .await
            .unwrap();
        handle.start_reshare_instance(key_event_id).await.unwrap();
        handle
            .vote_reshared(key_event_id, Some(DkgTranscriptHash::new([7u8; 32])))
            .await
            .unwrap();
        handle.vote_cancel_keygen(DomainId(7)).await.unwrap();
        handle.vote_cancel_resharing().await.unwrap();
        handle
            .vote_add_launcher_hash(LauncherImageHash::from([7u8; 32]))
            .await
            .unwrap();
        handle
            .vote_add_os_measurement(ExpectedMeasurements {
                mrtd: MrtdHash::from([7u8; 48]),
                rtmr0: Rtmr0Hash::from([7u8; 48]),
                rtmr1: Rtmr1Hash::from([7u8; 48]),
                rtmr2: Rtmr2Hash::from([7u8; 48]),
                key_provider_event_digest: KeyProviderEventDigest::from([7u8; 48]),
            })
            .await
            .unwrap();
        handle
            .vote_tee_verifier_change(
                "verifier.near".parse().unwrap(),
                TeeVerifierCodeHash::new([7u8; 32]),
            )
            .await
            .unwrap();
        handle
            .update_participant_url("http://localhost:7".try_into().unwrap())
            .await
            .unwrap();
        handle
            .register_backup_service(BackupServiceInfo {
                public_key: Ed25519PublicKey::from([7u8; 32]),
            })
            .await
            .unwrap();
        handle
            .start_node_migration(DestinationNodeInfo {
                signer_account_pk: Ed25519PublicKey::from([7u8; 32]),
                destination_node_info: ParticipantInfo {
                    url: "http://localhost:7".try_into().unwrap(),
                    tls_public_key: Ed25519PublicKey::from([7u8; 32]),
                },
            })
            .await
            .unwrap();
        handle.cancel_node_migration().await.unwrap();
        handle
            .vote_update_foreign_chain_providers(NonEmptyBTreeMap::new(
                ForeignChain::Bitcoin,
                ChainEntry {
                    providers: NonEmptyBTreeMap::new(
                        ProviderId("alchemy".to_string()),
                        ProviderConfig {
                            base_url: "http://localhost:7".to_string(),
                            auth_scheme: AuthScheme::None,
                            chain_routing: ChainRouting::Embedded,
                        },
                    ),
                    quorum: 1,
                },
            ))
            .await
            .unwrap();
        handle
            .prepay_attestation_storage(
                "node.near".parse().unwrap(),
                2,
                NearToken::from_millinear(14),
            )
            .await
            .unwrap();
        handle
            .submit_participant_info(
                Attestation::Mock(MockAttestation::Valid),
                Ed25519PublicKey::from([7u8; 32]),
            )
            .await
            .unwrap();
        handle.verify_tee().await.unwrap();
        handle.clean_tee_status().await.unwrap();
        handle.clean_invalid_attestations(7).await.unwrap();
        handle.clean_foreign_chain_data().await.unwrap();
        handle.cleanup_orphaned_node_migrations().await.unwrap();
        handle
            .remove_non_participant_tee_verifier_votes()
            .await
            .unwrap();

        // Then
        let calls = caller.calls.lock().unwrap();
        let catalog = calls
            .iter()
            .map(|(contract_id, call)| render(contract_id, call))
            .collect::<Vec<_>>()
            .join("\n\n");
        insta::assert_snapshot!(catalog);
    }

    /// One catalog snapshot for the handle's views: every view is called once
    /// and its wire format becomes a section of the snapshot. New view
    /// methods add a call here.
    #[tokio::test]
    async fn mpc_contract_handle__should_match_the_view_catalog() {
        // Given
        let viewer = MockViewContract::new(Ok(ObservedState {
            observed_at: 0.into(),
            value: Vec::new(),
        }));
        let handle = MpcContractHandle::new(viewer.clone(), "mpc.near".parse().unwrap());

        // When: every view, once, in declaration order; only the recorded
        // calls matter, so the empty mock response is left undecoded
        let _ = handle.allowed_docker_image_hashes().await;
        let _ = handle.allowed_launcher_image_hashes().await;
        let _ = handle.allowed_launcher_compose_hashes().await;
        let _ = handle.allowed_os_measurements().await;
        let _ = handle.mpc_node_manifest_digest_votes().await;
        let _ = handle.launcher_hash_votes().await;
        let _ = handle.parameters_votes().await;
        let _ = handle.add_domains_votes().await;
        let _ = handle.os_measurement_votes().await;
        let _ = handle.contract_update_votes().await;
        let _ = handle.state().await;
        let _ = handle.current_keyset().await;
        let _ = handle.config().await;
        let _ = handle.genesis_hash().await;
        let _ = handle.get_tee_accounts().await;
        let _ = handle.migration_info().await;
        let _ = handle.get_available_foreign_chains().await;
        let _ = handle.get_foreign_chains_configs().await;
        let _ = handle.allowed_foreign_chain_providers().await;
        let _ = handle.version().await;
        let _ = handle.tee_verifier_account_id().await;
        let _ = handle.tee_verifier_votes().await;
        let _ = handle.public_key(Some(DomainId(0))).await;
        let _ = handle
            .derived_public_key(
                "test".to_string(),
                "alice.near".parse().unwrap(),
                Some(DomainId(0)),
            )
            .await;
        let _ = handle
            .available_attestation_grants("alice.near".parse().unwrap())
            .await;
        let _ = handle
            .get_attestation(&Ed25519PublicKey::from([7u8; 32]))
            .await;
        let _ = handle
            .get_pending_request(SignatureRequest::new(
                DomainId(0),
                Payload::Ecdsa([7u8; 32].into()),
                &"alice.near".parse().unwrap(),
                "test",
            ))
            .await;
        let _ = handle
            .get_pending_ckd_request(CKDRequest::new(
                CKDAppPublicKey::AppPublicKey(Bls12381G1PublicKey([7u8; 48])),
                DomainId(0),
                &"alice.near".parse().unwrap(),
                "test",
            ))
            .await;
        let _ = handle
            .get_pending_verify_foreign_tx_request(VerifyForeignTransactionRequest {
                request: ForeignChainRpcRequest::Bitcoin(BitcoinRpcRequest {
                    tx_id: BitcoinTxId([7u8; 32]),
                    confirmations: BlockConfirmations(1),
                    extractors: [BitcoinExtractor::BlockHash].into(),
                }),
                domain_id: DomainId(0),
                payload_version: ForeignTxPayloadVersion::V1,
                expected_payload_hash: None,
            })
            .await;

        // Then
        let catalog = viewer
            .calls()
            .iter()
            .map(|call| {
                format!(
                    "contract: {}\nmethod:   {}\nargs:     {}",
                    call.contract_id,
                    call.method_name,
                    String::from_utf8_lossy(&call.args)
                )
            })
            .collect::<Vec<_>>()
            .join("\n\n");
        insta::assert_snapshot!(catalog);
    }
}
