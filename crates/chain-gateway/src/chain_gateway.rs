use std::cmp;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use near_account_id::AccountId;
use near_async::ActorSystem;
use near_contract_transport::{HasPollInterval, PollInterval, ViewArgs, ViewContract};
use near_indexer::StreamerMessage;
use near_indexer::near_primitives::transaction::SignedTransaction;
use near_indexer_primitives::CryptoHash;
use near_store::db::RocksDB;
use nearcore::{NearConfig, NearNode};
use tokio::sync::mpsc::Receiver;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::errors::{ChainGatewayError, NearClientError, NearRpcError, NearViewClientError};
use crate::event_subscriber;
use crate::event_subscriber::IndexerStats;
use crate::event_subscriber::block_events::BlockUpdate;
use crate::event_subscriber::subscriber::BlockEventSubscriptions;
use crate::home_paths;
use crate::near_data_wipe;
use crate::near_internals_wrapper::{
    NearClientActorHandle, NearRpcActorHandle, NearViewClientActorHandle,
};
use crate::nearcore_workarounds;
use crate::node_config::NodeConfig;
use crate::primitives::{self, FetchLatestFinalBlockInfo, IsSyncing, SubmitSignedTransaction};
use near_contract_transport::SerializedObservation;

#[derive(Clone)]
pub struct ChainGateway {
    /// For querying blockchain state.
    view_client: NearViewClientActorHandle,
    /// For querying blockchain sync status.
    client: NearClientActorHandle,
    /// For sending transactions to the blockchain.
    rpc_handler: NearRpcActorHandle,
    expected_block_time: Duration,
}

impl IsSyncing for ChainGateway {
    type Error = NearClientError;
    async fn is_syncing(&self) -> Result<bool, Self::Error> {
        self.client.is_syncing().await
    }
}

impl ViewContract for ChainGateway {
    type Error = NearViewClientError;

    async fn view_contract(
        &self,
        contract_id: &AccountId,
        view_args: ViewArgs,
    ) -> Result<SerializedObservation, Self::Error> {
        primitives::view_when_synced(self, || self.view_client.view_near(contract_id, view_args))
            .await
    }
}

impl FetchLatestFinalBlockInfo for ChainGateway {
    type Error = NearViewClientError;
    async fn fetch_latest_final_block_info(
        &self,
    ) -> Result<crate::types::LatestFinalBlockInfo, Self::Error> {
        self.view_client.fetch_latest_final_block_info().await
    }
}

impl SubmitSignedTransaction for ChainGateway {
    type Error = NearRpcError;
    async fn submit_signed_transaction(
        &self,
        transaction: SignedTransaction,
    ) -> Result<(), Self::Error> {
        self.rpc_handler
            .submit_signed_transaction(transaction)
            .await
    }
}

/// This is a floor in case we run a localnet with a super short block time.
const MIN_CHAIN_GATEWAY_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_POLLS_PER_BLOCK: u32 = 2;

fn poll_interval(expected_block_time: Duration) -> PollInterval {
    PollInterval::new(cmp::max(
        expected_block_time
            .checked_div(MAX_POLLS_PER_BLOCK)
            .unwrap_or(Duration::ZERO),
        MIN_CHAIN_GATEWAY_POLL_INTERVAL,
    ))
    .expect("at least the 50ms floor")
}

impl HasPollInterval for ChainGateway {
    fn poll_interval(&self) -> PollInterval {
        poll_interval(self.expected_block_time)
    }
}

/// Handle to the background thread running the nearcore node.
///
/// Provides liveness checking via [`is_node_alive`](Self::is_node_alive) and
/// shutdown via [`send_shutdown`](Self::send_shutdown).
pub struct NodeHandle {
    thread_handle: std::thread::JoinHandle<()>,
    shutdown: CancellationToken,
}

impl NodeHandle {
    /// Returns `true` if the nearcore background thread is still running.
    pub fn is_node_alive(&self) -> bool {
        !self.thread_handle.is_finished()
    }

    /// Sends the shutdown signal to the nearcore node.
    /// Returns `true` if the signal was sent, `false` if already sent or node already dead.
    pub fn send_shutdown(&mut self) -> bool {
        let sent = self.is_node_alive() && !self.shutdown.is_cancelled();
        self.shutdown.cancel();
        sent
    }
}

/// Tells the node to stop, then blocks until every [`RocksDB`] instance in the process is closed,
/// not just this node's databases. So if two handles are dropped one by one on the same thread,
/// for example as fields of one struct, the first drop also waits for the second node. If nothing
/// else stops that node, only its own handle's drop would tell it to, and that drop can't start
/// while the first one is waiting, so the first drop waits forever. To avoid this, call
/// [`NodeHandle::send_shutdown`] on every handle before dropping any of them
impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.send_shutdown();
        RocksDB::block_until_all_instances_are_dropped();
    }
}

pub struct BlockEventStream {
    /// At most one update per block with at least one matched event;
    /// dropped when this channel is full.
    pub updates: Receiver<BlockUpdate>,
    /// Progress tracking every block received from nearcore indexer.
    pub progress: watch::Receiver<IndexerStats>,
}

impl ChainGateway {
    pub fn from_near_node(near_node: &NearNode, near_config: &NearConfig) -> Self {
        Self::new(near_node, expected_block_time(near_config))
    }

    fn new(near_node: &NearNode, expected_block_time: Duration) -> Self {
        Self {
            view_client: NearViewClientActorHandle::new(near_node.view_client.clone()),
            client: NearClientActorHandle::new(near_node.client.clone()),
            rpc_handler: NearRpcActorHandle::new(near_node.rpc_handler.clone()),
            expected_block_time,
        }
    }

    /// Spawns a NEAR node with [`NodeConfig`].
    /// Runs the [`near_data_wipe`] with the token of [`NodeConfig::with_wipe_near_data_token`] first.
    /// The [`NodeHandle`] can be used to shut down the actor system for the node and liveness checks.
    /// The node dies if [`NodeHandle`] is dropped.
    /// Returns a [`BlockEventStream`] if `subscriber` is `Some`.
    pub async fn start(
        node_config: NodeConfig,
        subscriber: Option<BlockEventSubscriptions>,
        shutdown: CancellationToken,
    ) -> Result<(ChainGateway, NodeHandle, Option<BlockEventStream>), ChainGatewayError> {
        let NodeConfig {
            indexer_config,
            wipe_near_data_token,
        } = node_config;
        let near_config: NearConfig = indexer_config.load_near_config().map_err(|err| {
            ChainGatewayError::FailureLoadingConfig {
                msg: err.to_string(),
            }
        })?;

        let home_dir = indexer_config.home_dir.clone();
        let streamer_setup = subscriber.map(|subscriber| StreamerSetup {
            subscriber,
            indexer_config,
            near_config: near_config.clone(),
        });

        let (ready_sender, ready_receiver) = tokio::sync::oneshot::channel();
        let shutdown = shutdown.child_token();
        let stop_unless_started = shutdown.clone().drop_guard();

        let thread_handle = std::thread::spawn(move || {
            run_node(
                ready_sender,
                near_config,
                &home_dir,
                wipe_near_data_token,
                shutdown,
                streamer_setup,
            )
        });

        let (chain_gateway, stream) = ready_receiver.await.expect("startup thread died")?;
        let node_handle = NodeHandle {
            thread_handle,
            shutdown: stop_unless_started.disarm(),
        };
        Ok((chain_gateway, node_handle, stream))
    }

    /// Can be removed once <https://github.com/near/nearcore/issues/16004> is resolved.
    pub async fn ensure_head_follows_tip(&self) {
        nearcore_workarounds::ensure_head_follows_tip(&self.client).await
    }

    /// Hash of the genesis block of the chain the node follows.
    pub async fn genesis_hash(&self) -> Result<CryptoHash, NearClientError> {
        self.client.genesis_hash().await
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl ChainGateway {
    /// Whether this node has received the `AccountData` that the validator `account_id`
    /// broadcasts. Until it has, the node drops every transaction it would forward to that
    /// validator, while still reporting the submission as routed.
    pub async fn knows_producer(&self, account_id: &AccountId) -> Result<bool, NearClientError> {
        self.client
            .knows_producer(&crate::account_id_compat::to_near_internal(account_id))
            .await
    }
}

type RunNodeResult = Result<(ChainGateway, Option<BlockEventStream>), ChainGatewayError>;

fn expected_block_time(near_config: &NearConfig) -> Duration {
    near_config
        .config
        .consensus
        .min_block_production_delay
        .try_into()
        .expect("block time must be non-negative")
}

fn run_node(
    ready_sender: tokio::sync::oneshot::Sender<RunNodeResult>,
    near_config: nearcore::NearConfig,
    home_dir: &Path,
    wipe_near_data_token: u64,
    shutdown: CancellationToken,
    streamer_setup: Option<StreamerSetup>,
) {
    let hot_store_path = match near_config.config.store.path.as_deref() {
        Some(path) => home_dir.join(path),
        None => home_paths::near_data_dir(home_dir),
    };
    // Before nearcore opens the store, or nearcore would keep running on the deleted files.
    if let Err(err) = near_data_wipe::wipe_near_data_if_requested(
        home_dir,
        &hot_store_path,
        wipe_near_data_token,
        near_config.client_config.archive,
    ) {
        let _ = ready_sender.send(Err(ChainGatewayError::NearDataWipeFailed {
            msg: err.to_string(),
        }));
        return;
    }

    let block_time = expected_block_time(&near_config);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime must be constructable on startup");

    rt.block_on(async move {
        let actor_system = ActorSystem::new();
        let _stop_actors = StopActorSystemOnDrop(actor_system.clone());
        let near_node =
            match nearcore::start_with_config(home_dir, near_config, actor_system.clone()).await {
                Ok(node) => node,
                Err(err) => {
                    let _ = ready_sender.send(Err(ChainGatewayError::StartupFailed {
                        msg: err.to_string(),
                    }));
                    return;
                }
            };

        let indexer_and_params = streamer_setup.map(|s| {
            let indexer =
                near_indexer::Indexer::from_near_node(s.indexer_config, s.near_config, &near_node);
            (indexer, s.subscriber)
        });

        let chain_gateway = ChainGateway::new(&near_node, block_time);

        let stream = if let Some((indexer, streamer_config)) = indexer_and_params {
            // Don't start the streamer until synced, or its `LatestSynced`
            // cursor pins at genesis. Raced against shutdown to stay responsive.
            tracing::info!(
                "chain-gateway waiting for node to finish syncing before streaming blocks."
            );
            let synced = await_sync_or_shutdown(
                chain_gateway.ensure_head_follows_tip(),
                shutdown.cancelled(),
            )
            .await;
            if !synced {
                tracing::info!("shutdown requested before sync completed; exiting startup.");
                let _ = ready_sender.send(Err(ChainGatewayError::StartupFailed {
                    msg: "shutdown requested before node finished syncing".to_string(),
                }));
                return;
            }

            let raw_stream: Receiver<StreamerMessage> = indexer.streamer();
            match event_subscriber::streamer::start(
                streamer_config,
                raw_stream,
                chain_gateway.view_client.clone(),
            )
            .await
            {
                Ok(stream) => Some(stream),
                Err(err) => {
                    let _ = ready_sender.send(Err(err));
                    return;
                }
            }
        } else {
            None
        };

        let _ = ready_sender.send(Ok((chain_gateway, stream)));

        shutdown.cancelled().await;
    });
}

/// Parameters for optionally starting the block-event streaming pipeline
/// alongside the nearcore node.
struct StreamerSetup {
    subscriber: BlockEventSubscriptions,
    indexer_config: near_indexer::IndexerConfig,
    near_config: NearConfig,
}

struct StopActorSystemOnDrop(ActorSystem);

impl Drop for StopActorSystemOnDrop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

async fn await_sync_or_shutdown(
    sync: impl Future<Output = ()>,
    shutdown: impl Future<Output = ()>,
) -> bool {
    tokio::select! {
        _ = sync => true,
        _ = shutdown => false,
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{MAX_POLLS_PER_BLOCK, MIN_CHAIN_GATEWAY_POLL_INTERVAL};
    use std::future;
    use std::time::Duration;

    #[test]
    fn poll_interval__should_fit_max_polls_within_a_block() {
        // Given
        let block_time = Duration::from_secs(1);

        // When
        let interval = super::poll_interval(block_time);

        // Then
        assert_eq!(Duration::from(interval) * MAX_POLLS_PER_BLOCK, block_time);
    }

    #[test]
    fn poll_interval__should_not_go_below_the_floor() {
        // Given
        let block_time = MIN_CHAIN_GATEWAY_POLL_INTERVAL;

        // When
        let interval = super::poll_interval(block_time);

        // Then
        assert_eq!(Duration::from(interval), MIN_CHAIN_GATEWAY_POLL_INTERVAL);
    }

    #[tokio::test]
    async fn await_sync_or_shutdown__should_return_true_when_sync_completes_first() {
        // Given
        let sync = async {};
        let shutdown = future::pending::<()>();

        // When
        let synced = super::await_sync_or_shutdown(sync, shutdown).await;

        // Then
        assert!(synced);
    }

    /// A shutdown (or abandoned startup) arriving while the node is still
    /// syncing must win the race rather than block on sync.
    #[tokio::test]
    async fn await_sync_or_shutdown__should_return_false_when_shutdown_first() {
        // Given
        let sync = future::pending::<()>();
        let shutdown = async {};

        // When
        let synced = super::await_sync_or_shutdown(sync, shutdown).await;

        // Then
        assert!(!synced);
    }
}
