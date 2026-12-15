use crate::assets::metrics::{ASSET_METRICS_REPORTING_INTERVAL, ClearOwnedAssetGaugesOnDrop};
use crate::indexer::handler::ChainBlockUpdate;
use crate::indexer::tx_sender::TransactionSender;
use crate::indexer::types::{
    ChainRespondArgs, ChainSendTransactionRequest, SignatureRespondArgsExt,
    VerifyForeignTransactionRespondArgsExt,
};
use crate::metrics;
use crate::network::wire_format::{EcdsaTaskId, MpcTaskId, RobustEcdsaTaskId};
use crate::network::{MeshNetworkClient, NetworkTaskChannel};
use crate::providers::ckd::CKDProvider;
use crate::providers::eddsa::EddsaSignatureProvider;
use crate::providers::robust_ecdsa::RobustEcdsaSignatureProvider;
use crate::providers::verify_foreign_tx::VerifyForeignTxProvider;
use crate::providers::{EcdsaSignatureProvider, SignatureProvider};
use crate::requests::leader_selection::LeaderCandidateReader;
use crate::requests::queue::{
    CHECK_EACH_REQUEST_INTERVAL, PendingRequests, REQUEST_EXPIRATION_BLOCKS,
};
use crate::storage::{
    CKDRequestStorage, SignRequestStorage, VerifyForeignTransactionRequestStorage,
};
use crate::tracking::{self, AutoAbortTaskCollection};
use crate::trait_extensions::convert_to_contract_dto::IntoContractInterfaceType;
use crate::types::SignatureRequest;
use crate::types::{CKDRequest, Request, RequestsUpdate, VerifyForeignTxRequest};
use crate::web::DebugRequest;
use chain_gateway::event_subscriber::recent_blocks_tracker::{AddBlockResult, RecentBlocksTracker};
use mpc_node_config::ConfigFile;
use near_mpc_contract_interface::call_args as contract_args;

use mpc_primitives::domain::{DomainId, Protocol};
use near_mpc_contract_interface::types::CKDResponse;
use near_time::Clock;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time;

/// A one-time delay before processing requests on startup. This is to prevent the case
/// where we have not yet connected to all participants, and the signature/ckd request processing code thinks
/// that others are offline, leading to requests having multiple leaders and unnecessarily
/// responded to multiple times. It doesn't affect correctness, but can make tests less flaky and
/// production runs experience fewer redundant signatures/ckds.
const INITIAL_STARTUP_PROCESSING_DELAY: Duration = Duration::from_secs(2);

const TEE_CONTRACT_VERIFICATION_INVOCATION_INTERVAL_DURATION: Duration =
    Duration::from_hours(2 * 24);

#[derive(Clone)]
pub struct MpcClient {
    config: Arc<ConfigFile>,
    network_client: Arc<MeshNetworkClient>,
    leader_candidate_reader: LeaderCandidateReader<Arc<MeshNetworkClient>>,
    sign_request_store: Arc<SignRequestStorage>,
    ckd_request_store: Arc<CKDRequestStorage>,
    verify_foreign_tx_request_store: Arc<VerifyForeignTransactionRequestStorage>,
    ecdsa_signature_provider: Arc<EcdsaSignatureProvider>,
    robust_ecdsa_signature_provider: Arc<RobustEcdsaSignatureProvider>,
    eddsa_signature_provider: Arc<EddsaSignatureProvider>,
    ckd_provider: Arc<CKDProvider>,
    verify_foreign_tx_provider: Arc<VerifyForeignTxProvider>,
    domain_to_protocol: HashMap<DomainId, Protocol>,
    /// Lower-priority runtime for CPU-heavy asset generation.
    gen_runtime_handle: tokio::runtime::Handle,
}

/// Whether a task is CPU-heavy asset generation that should run on the
/// lower-priority gen runtime. Triples qualify; signing,
/// keygen, resharing, CKD, and foreign-tx verification stay on the main MPC
/// runtime. Inner matches are exhaustive so a new task kind forces a decision.
fn is_heavy_generation_task(task_id: &MpcTaskId) -> bool {
    match task_id {
        MpcTaskId::EcdsaTaskId(id) => match id {
            EcdsaTaskId::ManyTriples { .. } => true,
            EcdsaTaskId::KeyGeneration { .. }
            | EcdsaTaskId::KeyResharing { .. }
            | EcdsaTaskId::Signature { .. } => false,
        },
        MpcTaskId::RobustEcdsaTaskId(id) => match id {
            RobustEcdsaTaskId::KeyGeneration { .. }
            | RobustEcdsaTaskId::KeyResharing { .. }
            | RobustEcdsaTaskId::Signature { .. } => false,
        },
        MpcTaskId::EddsaTaskId(_)
        | MpcTaskId::CKDTaskId(_)
        | MpcTaskId::VerifyForeignTxTaskId(_) => false,
    }
}

async fn run_led_computation<T>(
    metric: &prometheus::IntCounterVec,
    deadline: Duration,
    computation: impl Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    let (outcome_label, result) = match time::timeout(deadline, computation).await {
        Ok(Ok(value)) => (metrics::SUCCEEDED_OUTCOME_LABEL, Ok(value)),
        Ok(Err(error)) => (metrics::FAILED_OUTCOME_LABEL, Err(error)),
        Err(elapsed) => (
            metrics::DEADLINE_EXCEEDED_OUTCOME_LABEL,
            Err(elapsed.into()),
        ),
    };
    metric
        .with_label_values(&[metrics::TOTAL_RESULT_LABEL])
        .inc();
    metric.with_label_values(&[outcome_label]).inc();
    result
}

impl MpcClient {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        config: Arc<ConfigFile>,
        network_client: Arc<MeshNetworkClient>,
        leader_candidate_reader: LeaderCandidateReader<Arc<MeshNetworkClient>>,
        sign_request_store: Arc<SignRequestStorage>,
        ckd_request_store: Arc<CKDRequestStorage>,
        verify_foreign_tx_request_store: Arc<VerifyForeignTransactionRequestStorage>,
        ecdsa_signature_provider: Arc<EcdsaSignatureProvider>,
        robust_ecdsa_signature_provider: Arc<RobustEcdsaSignatureProvider>,
        eddsa_signature_provider: Arc<EddsaSignatureProvider>,
        ckd_provider: Arc<CKDProvider>,
        verify_foreign_tx_provider: Arc<VerifyForeignTxProvider>,
        domain_to_protocol: HashMap<DomainId, Protocol>,
        gen_runtime_handle: tokio::runtime::Handle,
    ) -> Self {
        Self {
            config,
            network_client,
            leader_candidate_reader,
            sign_request_store,
            ckd_request_store,
            verify_foreign_tx_request_store,
            ecdsa_signature_provider,
            robust_ecdsa_signature_provider,
            eddsa_signature_provider,
            ckd_provider,
            verify_foreign_tx_provider,
            domain_to_protocol,
            gen_runtime_handle,
        }
    }

    /// Main entry point for the MPC node. Runs all the business logic for doing
    /// multiparty computation.
    pub async fn run(
        self: &Arc<Self>,
        channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
        block_update_receiver: tokio::sync::OwnedMutexGuard<
            mpsc::UnboundedReceiver<ChainBlockUpdate>,
        >,
        chain_txn_sender: impl TransactionSender + 'static,
        debug_receiver: tokio::sync::broadcast::Receiver<DebugRequest>,
    ) -> anyhow::Result<()> {
        // Reads every asset store directly, so the owned-asset gauges do not
        // depend on any generation loop iterating.
        let asset_metrics_reporter = tracking::spawn("report asset metrics", {
            let ecdsa = self.ecdsa_signature_provider.clone();
            async move {
                let _clear_on_drop = ClearOwnedAssetGaugesOnDrop;
                loop {
                    ecdsa.report_asset_metrics();
                    tokio::time::sleep(ASSET_METRICS_REPORTING_INTERVAL).await;
                }
            }
        });

        let monitor_passive_channels = {
            tracking::spawn(
                "monitor passive channels",
                MpcClient::monitor_passive_channels_inner(channel_receiver, self.clone()),
            )
        };

        let monitor_chain = {
            let chain_txn_sender = chain_txn_sender.clone();
            tracking::spawn(
                "monitor chain",
                self.clone().monitor_block_updates(
                    block_update_receiver,
                    chain_txn_sender,
                    debug_receiver,
                ),
            )
        };

        let tee_verification_handle = {
            let chain_txn_sender = chain_txn_sender.clone();
            tracking::spawn("tee_verification", async move {
                loop {
                    if let Err(e) = chain_txn_sender
                        .send(ChainSendTransactionRequest::VerifyTee())
                        .await
                    {
                        tracing::error!(
                            "Receiver dropped, error sending VerifyTee request: {:?}",
                            e
                        );
                        return;
                    }
                    metrics::VERIFY_TEE_REQUESTS_SENT.inc();
                    time::sleep(TEE_CONTRACT_VERIFICATION_INVOCATION_INTERVAL_DURATION).await;
                }
            })
        };

        // Background asset generation runs on the lower-priority gen runtime. The
        // inner `tracking::spawn` calls in each provider inherit it via
        // `Handle::current()`.
        let ecdsa_background_tasks = tracking::spawn_on(
            &self.gen_runtime_handle,
            "ecdsa_background_tasks",
            self.ecdsa_signature_provider
                .clone()
                .spawn_background_tasks(),
        );

        let robust_ecdsa_background_tasks = tracking::spawn_on(
            &self.gen_runtime_handle,
            "robust_ecdsa_background_tasks",
            self.robust_ecdsa_signature_provider
                .clone()
                .spawn_background_tasks(),
        );

        let eddsa_background_tasks = tracking::spawn_on(
            &self.gen_runtime_handle,
            "eddsa_background_tasks",
            self.eddsa_signature_provider
                .clone()
                .spawn_background_tasks(),
        );

        let ckd_background_tasks = tracking::spawn_on(
            &self.gen_runtime_handle,
            "ckd_background_tasks",
            self.ckd_provider.clone().spawn_background_tasks(),
        );

        let _ = monitor_passive_channels.await?;
        asset_metrics_reporter.await?;
        monitor_chain.await?;
        let _ = robust_ecdsa_background_tasks.await?;
        let _ = ecdsa_background_tasks.await?;
        let _ = eddsa_background_tasks.await?;
        let _ = ckd_background_tasks.await?;
        tee_verification_handle.await?;

        Ok(())
    }

    async fn monitor_block_updates(
        self: Arc<Self>,
        mut block_update_receiver: tokio::sync::OwnedMutexGuard<
            mpsc::UnboundedReceiver<ChainBlockUpdate>,
        >,
        chain_txn_sender: impl TransactionSender + 'static,
        mut debug_receiver: tokio::sync::broadcast::Receiver<DebugRequest>,
    ) {
        let mut tasks = AutoAbortTaskCollection::new();
        let mut pending_requests = PendingRequests::new(
            Clock::real(),
            self.network_client.all_participant_ids(),
            self.network_client.my_participant_id(),
            self.leader_candidate_reader.clone(),
            self.network_client.clone(),
        );

        let mut recent_blocks = RecentBlocksTracker::new(REQUEST_EXPIRATION_BLOCKS);
        let start_time = Clock::real().now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(CHECK_EACH_REQUEST_INTERVAL.unsigned_abs()) => {
                }
                block_update = block_update_receiver.recv() => {
                    let Some(block_update) = block_update else {
                        // If this branch hits, it means the channel is closed, meaning the
                        // indexer is being shutdown. So just quit this task.
                        break;
                    };

                    self.network_client.update_indexer_height(block_update.block.height.into());

                    let AddBlockResult{ block_status } = recent_blocks.add_block(&block_update.block);

                    let requests_update = RequestsUpdate::from_chain(block_update, block_status);

                    // TODO(#3031): add batch request and unify stores
                    for request in &requests_update.requests {
                        match request {
                            Request::Signature(request) => {
                                self.sign_request_store.add(request);
                            }
                            Request::CKD(request) => {
                                self.ckd_request_store.add(request);
                            }
                            Request::VerifyForeignTx(request) => {
                                self.verify_foreign_tx_request_store.add(request);
                            }
                        }
                    }

                    // TODO(#3032): remove completed & finalized requests from store
                    pending_requests.notify_new_block(requests_update);
                }
                debug_request = debug_receiver.recv() => {
                    if let Ok(debug_request) = debug_request {
                        debug_request.respond(format!("{:?}", pending_requests));
                    }
                }
            }

            if start_time.elapsed() < INITIAL_STARTUP_PROCESSING_DELAY {
                continue;
            }

            for attempt in pending_requests.get_requests_to_attempt() {
                let this = self.clone();
                let chain_txn_sender = chain_txn_sender.clone();
                tasks.spawn_checked(
                    &format!(
                        "leader for {} request {:?}",
                        attempt.request.get_type(),
                        attempt.request.get_id()
                    ),
                    async move {
                        // Only issue an MPC computation if we haven't computed the response
                        // in a previous attempt.
                        let existing_response = attempt
                            .computation_progress
                            .lock()
                            .unwrap()
                            .computed_response
                            .clone();
                        let response = match existing_response {
                            None => {
                                let response = this.compute_response(&attempt.request).await?;

                                attempt
                                    .computation_progress
                                    .lock()
                                    .unwrap()
                                    .computed_response = Some(response.clone());
                                response
                            }
                            Some(response) => response,
                        };
                        let _ = chain_txn_sender.send(response.into()).await;
                        attempt
                            .computation_progress
                            .lock()
                            .unwrap()
                            .last_response_submission = Some(Clock::real().now());

                        anyhow::Ok(())
                    },
                );
            }
        }
    }

    async fn compute_response(&self, request: &Request) -> anyhow::Result<ChainRespondArgs> {
        match request {
            Request::Signature(request) => run_led_computation(
                &metrics::MPC_NUM_SIGNATURE_COMPUTATIONS_LED,
                Duration::from_secs(self.config.signature.timeout_sec),
                self.compute_signature_response(request),
            )
            .await
            .map(ChainRespondArgs::Signature),
            Request::CKD(request) => run_led_computation(
                &metrics::MPC_NUM_CKD_COMPUTATIONS_LED,
                Duration::from_secs(self.config.ckd.timeout_sec),
                self.compute_ckd_response(request),
            )
            .await
            .map(ChainRespondArgs::Ckd),
            Request::VerifyForeignTx(request) => run_led_computation(
                &metrics::MPC_NUM_VERIFY_FOREIGN_TX_COMPUTATIONS_LED,
                Duration::from_secs(self.config.signature.timeout_sec),
                self.compute_verify_foreign_tx_response(request),
            )
            .await
            .map(ChainRespondArgs::VerifyForeignTx),
        }
    }

    async fn compute_signature_response(
        &self,
        request: &SignatureRequest,
    ) -> anyhow::Result<contract_args::SignatureRespondArgs> {
        macro_rules! make_signature {
            ($provider:expr) => {
                $provider.make_signature(request.id).await?
            };
        }

        match self.domain_to_protocol.get(&request.domain) {
            Some(Protocol::CaitSith) => {
                let (signature, public_key) = make_signature!(self.ecdsa_signature_provider);

                let response = contract_args::SignatureRespondArgs::from_ecdsa(
                    request,
                    &signature,
                    &public_key,
                )?;

                Ok(response)
            }
            Some(Protocol::Frost) => {
                let (signature, _) = make_signature!(self.eddsa_signature_provider);

                let response =
                    contract_args::SignatureRespondArgs::from_eddsa(request, &signature)?;

                Ok(response)
            }
            Some(Protocol::ConfidentialKeyDerivation) => Err(anyhow::anyhow!(
                "Incorrect protocol for domain: {:?}",
                request.domain
            )),
            Some(Protocol::RobustEcdsa) => {
                let (signature, public_key) = make_signature!(self.robust_ecdsa_signature_provider);

                let response = contract_args::SignatureRespondArgs::from_ecdsa(
                    request,
                    &signature,
                    &public_key,
                )?;

                Ok(response)
            }
            None => Err(anyhow::anyhow!(
                "Signature scheme is not found for domain: {:?}",
                request.domain
            )),
        }
    }

    async fn compute_ckd_response(
        &self,
        request: &CKDRequest,
    ) -> anyhow::Result<contract_args::CKDRespondArgs> {
        match self.domain_to_protocol.get(&request.domain_id) {
            Some(Protocol::ConfidentialKeyDerivation) => {
                let response = self.ckd_provider.make_signature(request.id).await?;

                let response = contract_args::CKDRespondArgs::new(
                    request.into_contract_interface_type(),
                    CKDResponse {
                        big_y: (&response.0.0).into(),
                        big_c: (&response.0.1).into(),
                    },
                );

                Ok(response)
            }
            Some(Protocol::CaitSith) | Some(Protocol::RobustEcdsa) | Some(Protocol::Frost) => {
                Err(anyhow::anyhow!(
                    "Signature scheme is not allowed for domain: {:?}",
                    request.domain_id
                ))
            }
            None => Err(anyhow::anyhow!(
                "Signature scheme is not found for domain: {:?}",
                request.domain_id
            )),
        }
    }

    async fn compute_verify_foreign_tx_response(
        &self,
        request: &VerifyForeignTxRequest,
    ) -> anyhow::Result<contract_args::VerifyForeignTransactionRespondArgs> {
        match self.domain_to_protocol.get(&request.domain_id) {
            Some(Protocol::CaitSith) => {
                let response = self
                    .verify_foreign_tx_provider
                    .make_verify_foreign_tx_leader(request.id)
                    .await?;

                let payload_hash = response.0.0.compute_msg_hash()?;
                let response = contract_args::VerifyForeignTransactionRespondArgs::from_signature(
                    request.clone(),
                    payload_hash,
                    response.0.1,
                    response.1,
                )?;

                Ok(response)
            }
            Some(Protocol::ConfidentialKeyDerivation)
            | Some(Protocol::RobustEcdsa)
            | Some(Protocol::Frost) => Err(anyhow::anyhow!(
                "Signature scheme is not allowed for domain: {:?}",
                request.domain_id
            )),
            None => Err(anyhow::anyhow!(
                "Signature scheme is not found for domain: {:?}",
                request.domain_id
            )),
        }
    }

    async fn monitor_passive_channels_inner(
        mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
        mpc_client: Arc<MpcClient>,
    ) -> anyhow::Result<()> {
        let mut tasks = AutoAbortTaskCollection::new();
        while let Some(channel) = channel_receiver.recv().await {
            let mpc_clone = mpc_client.clone();
            let task_id = channel.task_id();
            let description = format!("passive task; task_id: {task_id:?}");
            let task = async move { mpc_clone.process_channel_task(channel).await };
            if is_heavy_generation_task(&task_id) {
                tasks.spawn_checked_on(&mpc_client.gen_runtime_handle, &description, task);
            } else {
                tasks.spawn_checked(&description, task);
            }
        }

        const EXIT_MESSAGE: &str =
            "Network task channel receiver is closed. Exiting monitor_passive_channels_inner.";

        tracing::info!(EXIT_MESSAGE);
        anyhow::bail!(EXIT_MESSAGE)
    }

    async fn process_channel_task(
        self: Arc<Self>,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<()> {
        match channel.task_id() {
            MpcTaskId::EcdsaTaskId(_) => {
                self.ecdsa_signature_provider
                    .clone()
                    .process_channel(channel)
                    .await?
            }
            MpcTaskId::EddsaTaskId(_) => {
                self.eddsa_signature_provider
                    .clone()
                    .process_channel(channel)
                    .await?
            }
            MpcTaskId::CKDTaskId(_) => self.ckd_provider.clone().process_channel(channel).await?,
            MpcTaskId::RobustEcdsaTaskId(_) => {
                self.robust_ecdsa_signature_provider
                    .clone()
                    .process_channel(channel)
                    .await?
            }
            MpcTaskId::VerifyForeignTxTaskId(_) => {
                self.verify_foreign_tx_provider
                    .clone()
                    .process_channel(channel)
                    .await?
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::wire_format::{CKDTaskId, EddsaTaskId, VerifyForeignTxTaskId};
    use crate::primitives::{ParticipantId, UniqueId};
    use mpc_primitives::{AttemptId, EpochId, KeyEventId};
    use near_indexer_primitives::CryptoHash;

    fn uid() -> UniqueId {
        UniqueId::new(ParticipantId::from_raw(0), 1, 0)
    }

    fn key_event() -> KeyEventId {
        KeyEventId::new(EpochId::new(0), DomainId(0), AttemptId(0))
    }

    #[test]
    #[expect(non_snake_case)]
    fn is_heavy_generation_task__should_classify_generation_vs_other_tasks() {
        // Given every task kind paired with whether it is CPU-heavy asset
        // generation that must run on the lower-priority gen runtime.
        let cases: [(MpcTaskId, bool); _] = [
            // ECDSA: triples are heavy generation.
            (
                EcdsaTaskId::ManyTriples {
                    start: uid(),
                    count: 64,
                }
                .into(),
                true,
            ),
            // ECDSA: signing and key events stay on the main runtime.
            (
                EcdsaTaskId::Signature {
                    id: CryptoHash::default(),
                    paired_triple_id: uid(),
                }
                .into(),
                false,
            ),
            (
                EcdsaTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                false,
            ),
            (
                EcdsaTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                false,
            ),
            (
                RobustEcdsaTaskId::Signature {
                    id: CryptoHash::default(),
                }
                .into(),
                false,
            ),
            (
                RobustEcdsaTaskId::KeyGeneration {
                    key_event: key_event(),
                }
                .into(),
                false,
            ),
            (
                RobustEcdsaTaskId::KeyResharing {
                    key_event: key_event(),
                }
                .into(),
                false,
            ),
            // EdDSA, CKD, and foreign-tx verification have no background generation.
            (
                EddsaTaskId::Signature {
                    id: CryptoHash::default(),
                }
                .into(),
                false,
            ),
            (
                CKDTaskId::Ckd {
                    id: CryptoHash::default(),
                }
                .into(),
                false,
            ),
            (
                VerifyForeignTxTaskId::VerifyForeignTx {
                    id: CryptoHash::default(),
                    paired_triple_id: uid(),
                }
                .into(),
                false,
            ),
        ];

        for (task_id, expected) in cases {
            // When / Then
            assert_eq!(
                is_heavy_generation_task(&task_id),
                expected,
                "unexpected classification for {task_id:?}",
            );
        }
    }

    fn led_computations_metric() -> prometheus::IntCounterVec {
        prometheus::IntCounterVec::new(
            prometheus::Opts::new("test_computations_led", "test"),
            &["result"],
        )
        .unwrap()
    }

    fn assert_label_value(metric: &prometheus::IntCounterVec, label: &str, expected: u64) {
        assert_eq!(
            metric.with_label_values(&[label]).get(),
            expected,
            "unexpected count for result label {label:?}",
        );
    }

    #[tokio::test]
    #[expect(non_snake_case)]
    async fn run_led_computation__should_record_succeeded_and_total_on_success() {
        // Given
        let metric = led_computations_metric();

        // When
        let result =
            run_led_computation(&metric, Duration::from_secs(1), async { anyhow::Ok(42) }).await;

        // Then
        assert_eq!(result.unwrap(), 42);
        assert_label_value(&metric, metrics::SUCCEEDED_OUTCOME_LABEL, 1);
        assert_label_value(&metric, metrics::TOTAL_RESULT_LABEL, 1);
        assert_label_value(&metric, metrics::FAILED_OUTCOME_LABEL, 0);
        assert_label_value(&metric, metrics::DEADLINE_EXCEEDED_OUTCOME_LABEL, 0);
    }

    #[tokio::test]
    #[expect(non_snake_case)]
    async fn run_led_computation__should_record_failed_and_total_on_error() {
        // Given
        let metric = led_computations_metric();

        // When
        let result: anyhow::Result<u32> = run_led_computation(&metric, Duration::from_secs(1), {
            async { Err(anyhow::anyhow!("computation failed")) }
        })
        .await;

        // Then
        assert_eq!(result.unwrap_err().to_string(), "computation failed");
        assert_label_value(&metric, metrics::FAILED_OUTCOME_LABEL, 1);
        assert_label_value(&metric, metrics::TOTAL_RESULT_LABEL, 1);
        assert_label_value(&metric, metrics::SUCCEEDED_OUTCOME_LABEL, 0);
        assert_label_value(&metric, metrics::DEADLINE_EXCEEDED_OUTCOME_LABEL, 0);
    }

    #[tokio::test(start_paused = true)]
    #[expect(non_snake_case)]
    async fn run_led_computation__should_record_deadline_exceeded_and_total_on_timeout() {
        // Given
        let metric = led_computations_metric();

        // When
        let result: anyhow::Result<u32> = run_led_computation(
            &metric,
            Duration::ZERO,
            std::future::pending::<anyhow::Result<u32>>(),
        )
        .await;

        // Then
        result.unwrap_err();
        assert_label_value(&metric, metrics::DEADLINE_EXCEEDED_OUTCOME_LABEL, 1);
        assert_label_value(&metric, metrics::TOTAL_RESULT_LABEL, 1);
        assert_label_value(&metric, metrics::SUCCEEDED_OUTCOME_LABEL, 0);
        assert_label_value(&metric, metrics::FAILED_OUTCOME_LABEL, 0);
    }
}
