use crate::{
    config::{
        self, AesKey256, PersistentSecrets, SecretsConfig,
        start::{self, StartConfigExt, TeeAuthorityImpl as _},
    },
    coordinator::Coordinator,
    db::SecretDB,
    home_paths,
    indexer::{IndexerAPI, real, tx_sender::TransactionSender},
    keyshare::{KeyStorageConfig, KeyshareStorage},
    migration_service,
    pq_signer::PqSigner,
    profiler, tracking,
    types::SubmittedTransaction,
    web::{
        self, DebugRequest,
        recent_transactions::{
            self, RECENT_TRANSACTIONS_CHANNEL_SIZE, RecentTransactionsLogger,
            SharedRecentTransactions,
        },
    },
};
use anyhow::{Context, anyhow};
use itertools::Itertools;
use mpc_attestation::report_data::ReportDataV1;
use mpc_node_config::{ConfigFile, ForeignChainsConfig, StartConfig, foreign_chains};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_mpc_contract_interface::types::ProtocolContractState;
use near_time::Clock;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tee_authority::tee_authority::TeeAuthority;
use tokio::signal::unix::{self, SignalKind};
use tokio::sync::{RwLock, broadcast, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;
use tracing::info;
use zeroize::Zeroizing;

use crate::tee::{
    self, AllowedImageHashesFile,
    remote_attestation::{self, AttestationSubmitter},
};

pub const FOREIGN_CHAIN_PROBE_INTERVAL: Duration = Duration::from_hours(1);

fn resolve_foreign_chains(config: &StartConfig) -> anyhow::Result<ForeignChainsConfig> {
    let resolved = foreign_chains::resolve_with_embedded(&config.node.foreign_chains)
        .context("failed to resolve the foreign chain config")?;
    for diagnostic in &resolved.diagnostics {
        if diagnostic.is_warning() {
            tracing::warn!("foreign chain config: {diagnostic}");
        } else {
            tracing::info!("foreign chain config: {diagnostic}");
        }
    }
    Ok(resolved.config)
}

pub async fn run_mpc_node(mut config: StartConfig) -> anyhow::Result<()> {
    crate::tracing::init_logging(&config.log);
    config.node.foreign_chains = resolve_foreign_chains(&config)?;

    // Must run before `spawn_real_indexer` loads/validates the config, and
    // after `init_logging` so its logs are emitted. No-op for the `start` path.
    config.ensure_near_initialized()?;
    if let Some(pq_signer) = &config.node.pq_signer {
        start::track_account(&config.home_dir, &pq_signer.governance_contract_id)?;
    }

    // Log startup info
    tracing::info!("{}", *crate::MPC_VERSION_STRING);
    tracing::info!(
        account_id = %config.node.my_near_account_id,
        contract_id = %config.node.indexer.mpc_contract_id,
        home_dir = %config.home_dir.display(),
        web_ui = %config.node.web_ui,
        "starting MPC node"
    );
    tracing::info!(
        tee_authority = %match &config.tee.authority {
            launcher_interface::types::TeeAuthorityConfig::Dstack { .. } => "dstack",
            launcher_interface::types::TeeAuthorityConfig::Local => "local",
        },
        image_hash = %config.tee.image_hash,
        pccs_endpoints = %config.pccs_endpoints.iter().map(|e| e.url.as_str()).join(", "),
        "TEE config"
    );
    if let Some(ref near_init) = config.near_init {
        tracing::info!(
            chain_id = %near_init.chain_id,
            download_genesis = near_init.download_genesis,
            "NEAR init config"
        );
    }

    let root_runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(1)
        .build()?;

    let _tokio_enter_guard = root_runtime.enter();

    // Install the SIGTERM handler as the first thing after the runtime is
    // built, BEFORE any expensive startup (indexer bootstrap, contract
    // state fetch, attestation generation). A SIGTERM arriving during
    // that window would otherwise hit the process with no handler
    // installed and the OS would terminate us immediately — functionally
    // identical to SIGKILL.
    //
    // If install fails (which would only happen if the host's signal
    // subsystem is fundamentally broken — in which case nothing else
    // about the node is going to work either), we log and degrade to
    // the pre-handler baseline: SIGTERM OS-default-terminates. The rest
    // of the node still runs.
    let mut sigterm_handle = unix::signal(SignalKind::terminate())
        .inspect_err(|e| tracing::error!(error = %e, "failed to install SIGTERM handler — graceful shutdown disabled"))
        .ok();

    // Load configuration and initialize persistent secrets
    let node_config = config.node.clone();
    let persistent_secrets = PersistentSecrets::generate_or_get_existing(&config.home_dir)?;

    profiler::web_server::start_web_server(node_config.pprof_bind_address).await?;
    root_runtime.spawn(crate::metrics::tokio_task_metrics::run_monitor_loop());

    let backup_encryption_key_hex = config.secrets.backup_encryption_key_hex.take();
    let backup_encryption_key = match backup_encryption_key_hex.map(Zeroizing::new) {
        Some(key) => AesKey256::from_hex(&key).context("invalid backup symmetric key hex")?,
        None => config::generate_and_write_backup_encryption_key_to_disk(&config.home_dir)?,
    };

    // Load secrets from configuration and persistent storage
    let secrets = SecretsConfig::from_parts(
        &config.secrets.secret_store_key_hex,
        persistent_secrets.clone(),
        backup_encryption_key,
    )?;

    // Generate attestation
    let tee_authority = config
        .tee
        .clone()
        .into_tee_authority(config.pccs_endpoints.clone())?;
    let pq_signer = node_config
        .pq_signer
        .clone()
        .map(|config| PqSigner::new(config, tee_authority.clone()))
        .transpose()?;
    let tls_public_key = &secrets.persistent_secrets.p2p_private_key.verifying_key();

    let account_public_key = &secrets.persistent_secrets.near_signer_key.verifying_key();

    let report_data = ReportDataV1::new(
        *Ed25519PublicKey::from(tls_public_key).as_bytes(),
        *Ed25519PublicKey::from(account_public_key).as_bytes(),
    )
    .into();

    let attestation = match tee_authority.generate_attestation(report_data).await {
        Ok(att) => {
            crate::metrics::MPC_TEE_ATTESTATION_ATTEMPTS_TOTAL
                .with_label_values(&[crate::metrics::MPC_TEE_ATTESTATION_OUTCOME_SUCCESS])
                .inc();
            tracing::info!("TEE attestation generated successfully");
            Some(att)
        }
        Err(tee_authority::tee_authority::AttestationError::CollateralFetch(e)) => {
            crate::metrics::MPC_TEE_ATTESTATION_ATTEMPTS_TOTAL
                .with_label_values(&[crate::metrics::MPC_TEE_ATTESTATION_OUTCOME_FAILURE])
                .inc();
            tracing::error!(
                error = %e,
                "TEE attestation failed. Node will continue without attestation and retry periodically",
            );
            None
        }
        Err(e) => {
            crate::metrics::MPC_TEE_ATTESTATION_ATTEMPTS_TOTAL
                .with_label_values(&[crate::metrics::MPC_TEE_ATTESTATION_OUTCOME_FAILURE])
                .inc();
            return Err(anyhow::anyhow!(e).context("TEE attestation failed, cannot continue"));
        }
    };

    // Create communication channels and runtime
    let (debug_request_sender, _) = tokio::sync::broadcast::channel(10);
    let root_task_handle = Arc::new(OnceLock::new());

    let (protocol_state_sender, protocol_state_receiver) =
        watch::channel(ProtocolContractState::NotInitialized);

    let (migration_state_sender, migration_state_receiver) =
        watch::channel((0, Default::default()));

    // Buffer behind the recent-transactions debug page. The indexer forwards
    // records over `recent_tx_sender`; the drain task records them into the
    // buffer, which the web server reads for snapshots.
    let (recent_tx_sender, recent_tx_receiver) =
        mpsc::channel::<SubmittedTransaction>(RECENT_TRANSACTIONS_CHANNEL_SIZE);
    let recent_transactions = SharedRecentTransactions::default();
    recent_transactions::spawn_recent_transactions_drain(
        recent_tx_receiver,
        recent_transactions.clone(),
    );

    let web_server = root_runtime
        .block_on(web::start_web_server(
            root_task_handle.clone(),
            debug_request_sender.clone(),
            node_config.web_ui,
            web::static_web_data(&secrets, attestation),
            protocol_state_receiver,
            migration_state_receiver,
            config.node.clone(),
            start::read_near_config_json(&config.home_dir),
            recent_transactions.clone(),
        ))
        .context("Failed to create web server.")?;

    let _web_server_join_handle = root_runtime.spawn(web_server);

    let (probe_whitelist_sender, probe_whitelist_receiver) = watch::channel(None);
    // Detached: the report is diagnostic, nothing downstream waits on it.
    root_runtime.spawn(crate::foreign_chain_probe::run_periodic_probe(
        node_config.foreign_chains.clone(),
        probe_whitelist_receiver,
        tokio::time::interval(FOREIGN_CHAIN_PROBE_INTERVAL),
    ));

    // Create Indexer and wait for indexer to be synced.
    let (indexer_exit_sender, indexer_exit_receiver) = oneshot::channel();
    // Dedicated cancellation token for the indexer thread. Cancelled after
    // the actor system is stopped below so the indexer's terminal `listen_blocks`
    // race exits, its tokio runtime drops, and the Arc<RocksDB> references
    // held by its spawned monitor tasks are released — enabling
    // `RocksDB::block_until_all_instances_are_dropped()` to return.
    let indexer_shutdown_token = CancellationToken::new();
    let actor_system = near_async::ActorSystem::new();
    let indexer_api = real::spawn_real_indexer(
        config.home_dir.clone(),
        node_config.indexer.clone(),
        node_config.my_near_account_id.clone(),
        persistent_secrets.near_signer_key.clone(),
        pq_signer,
        indexer_exit_sender,
        protocol_state_sender,
        migration_state_sender,
        probe_whitelist_sender,
        *tls_public_key,
        RecentTransactionsLogger::new(recent_tx_sender),
        indexer_shutdown_token.clone(),
        actor_system.clone(),
    );

    let cancellation_token = CancellationToken::new();

    let allowed_hashes_in_contract = indexer_api.allowed_docker_images_receiver.clone();
    let image_hash_storage =
        AllowedImageHashesFile::from(config.tee.latest_allowed_hash_file_path.clone());

    // Dedicated shutdown channel for the image-hash watcher. The watcher's
    // Drop fires this on its rare exceptional exits (storage I/O failure
    // or indexer's contract-state channel closed); the main `select!`
    // arm below converts that into a non-zero process exit.
    let (image_hash_shutdown_sender, mut image_hash_shutdown_receiver) = mpsc::channel(1);

    let image_hash_watcher_handle = root_runtime.spawn(tee::monitor_allowed_image_hashes(
        cancellation_token.child_token(),
        *config.tee.image_hash,
        allowed_hashes_in_contract,
        image_hash_storage,
        image_hash_shutdown_sender,
    ));

    let root_future = create_root_future(
        config.home_dir,
        node_config.clone(),
        secrets.clone(),
        indexer_api,
        debug_request_sender,
        root_task_handle,
        tee_authority,
    );

    let root_task = root_runtime.spawn(tracking::start_root_task("root", root_future).0);

    let exit_reason: anyhow::Result<()> = tokio::select! {
        root_task_result = root_task => {
            root_task_result?
        }
        indexer_exit_response = indexer_exit_receiver => {
            indexer_exit_response.context("Indexer thread dropped response channel.")?
        }
        // Race SIGTERM directly. If install above failed, `sigterm_handle`
        // is `None` and this arm is parked on `pending()` forever — i.e.
        // effectively absent — so the other arms still drive the loop.
        _ = async {
            match sigterm_handle.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending().await,
            }
        } => {
            info!(signal = "SIGTERM", "shutdown signal received; exiting cleanly");
            Ok(())
        }
        Some(()) = image_hash_shutdown_receiver.recv() => {
            // The specific `ExitError` (storage I/O failure or indexer's
            // contract-state channel closed) is logged a few lines below via
            // `info!(?exit_result, "Image hash watcher exited.")`.
            Err(anyhow!("TEE allowed-image-hashes watcher exited unexpectedly."))
        }
    };

    // Perform graceful shutdown
    cancellation_token.cancel();

    info!("Waiting for image hash watcher to gracefully exit.");
    let exit_result = image_hash_watcher_handle.await;
    info!(?exit_result, "Image hash watcher exited.");

    // Stop nearcore's actor system so its tasks have a chance to commit any
    // in-flight RocksDB batches before the process exits.
    info!("Stopping nearcore actor system.");
    actor_system.stop();

    // Cancel the indexer's terminal `listen_blocks` race; that lets the
    // indexer thread's `block_on` return, its tokio runtime drop, and every
    // spawned monitor task (each holding handles into neard) be aborted
    // with the runtime.
    info!("Cancelling indexer shutdown token.");
    indexer_shutdown_token.cancel();

    // Now block until every RocksDB instance has actually been dropped —
    // mirroring what neard's standalone binary does on its SIGTERM path.
    // Without the cancellation above this call would hang forever because
    // the indexer thread's monitor tasks keep their Arc<RocksDB> alive.
    info!("Waiting for RocksDB instances to gracefully shut down.");
    near_store::db::RocksDB::block_until_all_instances_are_dropped();
    info!("RocksDB shutdown complete.");

    exit_reason
}

async fn create_root_future<TransactionSenderImpl>(
    home_dir: PathBuf,
    config: ConfigFile,
    secrets: SecretsConfig,
    indexer_api: IndexerAPI<TransactionSenderImpl>,
    debug_request_sender: broadcast::Sender<DebugRequest>,
    // Cloning a OnceLock returns a new cell, which is why we have to wrap it in an arc.
    // Otherwise we would not write to the same cell/lock.
    root_task_handle_once_lock: Arc<OnceLock<Arc<tracking::TaskHandle>>>,
    tee_authority: TeeAuthority,
) -> anyhow::Result<()>
where
    TransactionSenderImpl: TransactionSender + 'static,
{
    let root_task_handle = tracking::current_task();

    root_task_handle_once_lock
        .set(root_task_handle.clone())
        .map_err(|_| anyhow!("Root task handle was already set"))?;

    let tls_public_key =
        Ed25519PublicKey::from(&secrets.persistent_secrets.p2p_private_key.verifying_key());
    let account_public_key =
        Ed25519PublicKey::from(&secrets.persistent_secrets.near_signer_key.verifying_key());

    let secret_db = SecretDB::new(
        &home_paths::assets_dir(&home_dir),
        &secrets.local_storage_aes_key,
    )?;

    let key_storage_config = KeyStorageConfig {
        home_dir: home_dir.clone(),
        local_encryption_key: secrets.local_storage_aes_key.clone(),
    };

    let submitter = AttestationSubmitter {
        tee_authority,
        tx_sender: indexer_api.txn_sender.clone(),
        tls_public_key,
        account_public_key,
        allowed_image_hashes: indexer_api.allowed_docker_images_receiver.clone(),
        allowed_launcher_compose_hashes: indexer_api.allowed_launcher_compose_receiver.clone(),
        allowed_os_measurements: indexer_api.allowed_os_measurements_receiver.clone(),
        stored_attestation: indexer_api.my_attestation_receiver.clone(),
    };
    tokio::spawn(remote_attestation::run_periodic_attestation_submission(
        submitter,
    ));

    let keyshare_storage: Arc<RwLock<KeyshareStorage>> =
        RwLock::new(key_storage_config.create().await?).into();

    migration_service::spawn_recovery_server_and_run_onboarding(
        config.migration_web_ui,
        (&secrets).into(),
        config.my_near_account_id.clone(),
        keyshare_storage.clone(),
        indexer_api.my_migration_info_receiver.clone(),
        indexer_api.contract_state_receiver.clone(),
        indexer_api.txn_sender.clone(),
    )
    .await?;

    let coordinator = Coordinator {
        clock: Clock::real(),
        config_file: config,
        secrets,
        secret_db,
        keyshare_storage,
        indexer: indexer_api,
        currently_running_job_name: Arc::new(Mutex::new(String::new())),
        debug_request_sender,
    };
    coordinator.run().await
}
