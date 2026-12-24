use std::time::Duration;

use anyhow::Context;
use backon::{ConstantBuilder, Retryable};
use blstrs::{G1Projective, Scalar};
use e2e_tests::{CLUSTER_WAIT_TIMEOUT, MpcCluster, MpcClusterConfig, metrics};
use group::Group;
use near_mpc_contract_interface::types::{
    Bls12381G2PublicKey, CKDAppPublicKey, Curve, DomainConfig, DomainId, DomainPurpose, Payload,
    Protocol, ProtocolContractState, PublicKey, PublicKeyExtended, ReconstructionThreshold,
    RunningContractState,
};
use near_mpc_crypto_types::Bls12381G1PublicKey;

pub const POLL_INTERVAL: Duration = Duration::from_millis(500);
pub const INDEXER_SYNC_TIMEOUT: Duration = Duration::from_secs(30);

pub const SIGN_REQUEST_PER_SCHEME_PORT_SEED: u16 = 1;
pub const WEB_ENDPOINTS_PORT_SEED: u16 = 2;
pub const KEY_RESHARING_PORT_SEED: u16 = 3;
pub const REQUEST_DURING_RESHARING_PORT_SEED: u16 = 4;
pub const SUBMIT_PARTICIPANT_INFO_PORT_SEED: u16 = 5;
pub const CANCELLATION_OF_RESHARING_PORT_SEED: u16 = 6;
pub const ROBUST_ECDSA_PORT_SEED: u16 = 7;
pub const PARALLEL_SIGN_CALLS_PORT_SEED: u16 = 8;
pub const CKD_VERIFICATION_PORT_SEED: u16 = 9;
pub const LOST_ASSETS_PORT_SEED: u16 = 10;
pub const CKD_PV_VERIFICATION_PORT_SEED: u16 = 11;
pub const CLEANUP_LAGGING_NODE_PORT_SEED: u16 = 12;
pub const MIGRATION_ENDPOINT_PORT_SEED: u16 = 13;
pub const MIGRATION_SERVICE_PORT_SEED: u16 = 14;
pub const FOREIGN_TX_VALIDATION_PORT_SEED: u16 = 15;
pub const MULTI_DOMAIN_PORT_SEED: u16 = 16;
pub const CONTRACT_UPGRADE_COMPATIBILITY_MAINNET_PORT_SEED: u16 = 17;
pub const CONTRACT_UPGRADE_COMPATIBILITY_TESTNET_PORT_SEED: u16 = 18;
pub const TIMEOUT_METRIC_PORT_SEED: u16 = 19;
pub const MIGRATION_BACK_PORT_SEED: u16 = 20;
pub const SIGTERM_HANDLER_PORT_SEED: u16 = 21;
pub const DISTINCT_RECONSTRUCTION_THRESHOLDS_PORT_SEED: u16 = 22;
pub const UPDATE_PARTICIPANT_URL_PORT_SEED: u16 = 23;
pub const AVAILABLE_FOREIGN_CHAINS_PORT_SEED: u16 = 24;
pub const BACKUP_SERVICE_RUN_PORT_SEED: u16 = 25;
pub const CANCEL_NODE_MIGRATION_PORT_SEED: u16 = 26;
pub const FOREIGN_CHAIN_PROBE_PORT_SEED: u16 = 27;
pub const RPC_PRESET_REGISTRATION_PORT_SEED: u16 = 28;
pub const BACKUP_SERVICE_RUN_EMBEDDED_NODE_PORT_SEED: u16 = 29;
pub const LEADER_FAILOVER_PORT_SEED: u16 = 30;
pub const FOREIGN_TX_DOMAIN_AFTER_REGISTRATION_PORT_SEED: u16 = 31;
pub const MAINNET_PROTOCOL_PORT_SEED: u16 = 32;
pub const PQ_SIGNER_PORT_SEED: u16 = 33;
pub const PQ_SIGNER_RECOVERY_PORT_SEED: u16 = 34;
pub const PQ_SIGNER_LARGEST_REQUEST_PORT_SEED: u16 = 35;
pub const PQ_SIGNER_MULTISIG_PORT_SEED: u16 = 36;

/// Start a cluster, wait for Running state and, if a domain uses [`Protocol::CaitSith`], for
/// triples to buffer.
///
/// Uses `configure` to override defaults (3 nodes, threshold 2, 3 domains).
/// Pass `|_| {}` for defaults.
///
/// Plumbing helper: every caller treats setup failure as fatal, so we panic
/// instead of returning [`Result`].
///
/// ```ignore
/// // Default 3-node cluster:
/// must_setup_cluster(SEED, |_| {}).await;
///
/// // Custom 4-node cluster with 2 initial participants:
/// must_setup_cluster(SEED, |c| {
///     c.num_nodes = 4;
///     c.initial_participant_indices = vec![0, 1];
/// }).await;
/// ```
pub async fn must_setup_cluster(
    port_seed: u16,
    configure: impl FnOnce(&mut MpcClusterConfig),
) -> (MpcCluster, RunningContractState) {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,e2e_tests=debug".parse().unwrap()),
        )
        .try_init()
        .ok();

    let contract_wasm = must_load_contract_wasm();
    let tee_verifier_wasm = must_load_tee_verifier_wasm();
    let mut config =
        MpcClusterConfig::default_for_test(port_seed, contract_wasm, tee_verifier_wasm);
    configure(&mut config);

    let initial_participant_indices = config.participant_indices();
    let triples_to_buffer = config.triples_to_buffer;
    let buffers_triples = config
        .domains
        .iter()
        .any(|domain| domain.protocol == Protocol::CaitSith);
    let whitelist = config.foreign_chains.whitelist.clone();
    let threshold = config.threshold;
    let cluster = MpcCluster::start(config)
        .await
        .expect("failed to start cluster");

    let protocol_state = cluster
        .wait_for_state(CLUSTER_WAIT_TIMEOUT, |s| {
            matches!(s, ProtocolContractState::Running(_))
        })
        .await
        .expect("cluster did not reach Running state");
    let ProtocolContractState::Running(running) = protocol_state else {
        panic!("expected Running state");
    };

    cluster
        .whitelist_foreign_chains(&initial_participant_indices[..threshold], &whitelist)
        .await
        .expect("failed to whitelist foreign chains");

    if buffers_triples {
        wait_for_triples(&cluster, &initial_participant_indices, triples_to_buffer)
            .await
            .expect("triple buffering failed");
    }

    (cluster, running)
}

/// Wait until every node in `participant_indices` has at least
/// `triples_to_buffer` triples available.
/// Non-participant nodes are excluded because they don't generate triples.
pub async fn wait_for_triples(
    cluster: &MpcCluster,
    participant_indices: &[usize],
    triples_to_buffer: usize,
) -> anyhow::Result<()> {
    let expected = i64::try_from(triples_to_buffer).context("triples exceeds i64::MAX")?;
    let deadline = tokio::time::Instant::now() + CLUSTER_WAIT_TIMEOUT;
    loop {
        let values = cluster
            .get_metric_all_nodes(metrics::OWNED_TRIPLES_AVAILABLE)
            .await
            .context("failed to get metrics")?;
        let participant_values: Vec<_> = participant_indices.iter().map(|&i| values[i]).collect();
        if participant_values
            .iter()
            .all(|v| v.is_some_and(|v| v >= expected))
        {
            return Ok(());
        }
        anyhow::ensure!(
            tokio::time::Instant::now() < deadline,
            "participant nodes did not generate triples in time (values: {participant_values:?})"
        );
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// Wait until every node in `indices` reports the given metric satisfying `predicate`.
///
/// Transient metric-scrape failures are retried within `timeout` (previously
/// they aborted the wait immediately); this matches the behavior of every
/// other "wait until X" helper in this module.
pub async fn wait_metric_on_nodes(
    cluster: &e2e_tests::MpcCluster,
    indices: &[usize],
    name: &str,
    predicate: impl Fn(i64) -> bool + Copy,
    timeout: std::time::Duration,
) -> anyhow::Result<()> {
    let max_times = (timeout.as_millis() / POLL_INTERVAL.as_millis()) as usize;
    (|| async {
        let values = cluster
            .get_metric_all_nodes(name)
            .await
            .context("failed to scrape metrics")?;
        for &idx in indices {
            anyhow::ensure!(
                values[idx].is_some_and(predicate),
                "node {idx}: metric {name} not satisfied (value: {:?})",
                values[idx]
            );
        }
        Ok(())
    })
    .retry(
        ConstantBuilder::default()
            .with_delay(POLL_INTERVAL)
            .with_max_times(max_times),
    )
    .await
}

/// Wait until node `idx`'s indexer block-height metric exceeds `min_height`.
/// Stronger readiness check than `wait_for_node_healthy`, which only verifies
/// the web server is up (see #3366).
pub async fn wait_for_node_indexer_height_above(
    cluster: &MpcCluster,
    idx: usize,
    min_height: i64,
    timeout: Duration,
) -> anyhow::Result<()> {
    let max_times = (timeout.as_millis() / POLL_INTERVAL.as_millis()) as usize;
    let start = std::time::Instant::now();
    tracing::info!(
        node = idx,
        min_height,
        timeout_ms = timeout.as_millis() as u64,
        "waiting for indexer to advance past pre-kill height"
    );
    let attempts = std::sync::atomic::AtomicU32::new(0);
    let result = (|| async {
        attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let heights = cluster
            .get_metric_all_nodes(metrics::INDEXER_LATEST_BLOCK_HEIGHT)
            .await
            .context("failed to scrape indexer block-height metric")?;
        let h = heights
            .get(idx)
            .and_then(|h| *h)
            .context("indexer block-height metric not available — node may have exited")?;
        anyhow::ensure!(
            h > min_height,
            "node {idx} indexer height {h} has not advanced past {min_height} yet"
        );
        Ok(h)
    })
    .retry(
        ConstantBuilder::default()
            .with_delay(POLL_INTERVAL)
            .with_max_times(max_times),
    )
    .await
    .with_context(|| {
        format!("node {idx} indexer did not advance past height {min_height} within {timeout:?}")
    })?;
    let elapsed = start.elapsed();
    tracing::info!(
        node = idx,
        min_height,
        reached_height = result,
        attempts = attempts.load(std::sync::atomic::Ordering::Relaxed),
        elapsed_ms = elapsed.as_millis() as u64,
        "indexer advanced past pre-kill height"
    );
    Ok(())
}

/// Read node `idx`'s current indexer block height. Returns `Ok(None)` if
/// the node is not running or the HTTP scrape can't connect (process
/// down); returns `Err` if a metrics body read fails partway through.
pub async fn current_node_indexer_height(
    cluster: &MpcCluster,
    idx: usize,
) -> anyhow::Result<Option<i64>> {
    let heights = cluster
        .get_metric_all_nodes(metrics::INDEXER_LATEST_BLOCK_HEIGHT)
        .await?;
    Ok(heights.get(idx).copied().flatten())
}

/// Wait until every node in `alive_nodes` is at least `min_height_diff` blocks
/// ahead of `faulty_node` according to the indexer block-height metric.
///
/// Transient metric-scrape failures are retried within `timeout` (previously
/// they aborted the wait immediately); this matches the behavior of every
/// other "wait until X" helper in this module.
pub async fn wait_for_indexer_lag(
    cluster: &MpcCluster,
    faulty_node: usize,
    alive_nodes: &[usize],
    min_height_diff: i64,
    timeout: Duration,
) -> anyhow::Result<()> {
    let max_times = (timeout.as_millis() / POLL_INTERVAL.as_millis()) as usize;
    (|| async {
        let heights = cluster
            .get_metric_all_nodes(metrics::INDEXER_LATEST_BLOCK_HEIGHT)
            .await
            .context("failed to get metrics")?;
        let faulty = heights[faulty_node].unwrap_or(0);
        for &idx in alive_nodes {
            anyhow::ensure!(
                heights[idx].unwrap_or(0) >= faulty + min_height_diff,
                "node {idx} not yet {min_height_diff} blocks ahead of faulty node (alive={:?}, faulty={faulty})",
                heights[idx],
            );
        }
        Ok(())
    })
    .retry(
        ConstantBuilder::default()
            .with_delay(POLL_INTERVAL)
            .with_max_times(max_times),
    )
    .await
}

/// Sum a metric across all running nodes (stopped nodes contribute 0).
pub async fn sum_metric(cluster: &MpcCluster, name: &str) -> anyhow::Result<i64> {
    Ok(cluster
        .get_metric_all_nodes(name)
        .await
        .context("failed to scrape metrics")?
        .into_iter()
        .flatten()
        .sum())
}

pub fn must_load_contract_wasm() -> Vec<u8> {
    test_utils::contract_build::must_load_wasm(
        "MPC_CONTRACT_WASM",
        "target/near/contract/mpc_contract.wasm",
        test_utils::contract_build::ContractBuilder::new("crates/contract/Cargo.toml"),
    )
}

pub fn must_load_parallel_contract_wasm() -> Vec<u8> {
    test_utils::contract_build::must_load_wasm(
        "MPC_PARALLEL_CONTRACT_WASM",
        "target/near/test-parallel-contract/test_parallel_contract.wasm",
        test_utils::contract_build::ContractBuilder::new(
            "crates/test-parallel-contract/Cargo.toml",
        ),
    )
}

pub fn must_load_tee_verifier_wasm() -> Vec<u8> {
    test_utils::contract_build::must_load_wasm(
        "MPC_TEE_VERIFIER_WASM",
        "target/near/tee_verifier/tee_verifier.wasm",
        test_utils::contract_build::ContractBuilder::new("crates/tee-verifier/Cargo.toml")
            .out_dir("target/near/tee_verifier"),
    )
}

pub fn must_load_pq_governance_wasm() -> Vec<u8> {
    test_utils::contract_build::must_load_wasm(
        "PQ_GOVERNANCE_WASM",
        "target/near/pq_governance_contract/pq_governance_contract.wasm",
        test_utils::contract_build::ContractBuilder::new(
            "crates/pq-governance-contract/Cargo.toml",
        )
        .out_dir("target/near/pq_governance_contract"),
    )
}

/// Payload matching the signature scheme of `domain`. Panics for
/// non-signing curves.
pub fn must_get_payload_for_domain(domain: &DomainConfig, rng: &mut impl rand::RngExt) -> Payload {
    match Curve::from(domain.protocol) {
        Curve::Secp256k1 => generate_ecdsa_payload(rng),
        Curve::Edwards25519 => generate_eddsa_payload(rng),
        c => panic!("unsupported curve in test: {c:?}"),
    }
}

pub fn generate_ecdsa_payload(rng: &mut impl rand::RngExt) -> Payload {
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes);
    Payload::Ecdsa(bytes.into())
}

pub fn generate_eddsa_payload(rng: &mut impl rand::RngExt) -> Payload {
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes);
    Payload::Eddsa(bytes.into())
}

pub fn generate_ckd_app_public_key(rng: &mut impl rand::RngExt) -> CKDAppPublicKey {
    let point = G1Projective::generator() * Scalar::from(rng.next_u64());
    CKDAppPublicKey::AppPublicKey(Bls12381G1PublicKey::from(&point))
}

/// Extract the BLS12381 G2 public key for a given domain from running contract state.
///
/// Plumbing helper: the calling test has already set up a BLS domain and is
/// extracting its key for further use. A missing domain or wrong key type is
/// a test-setup bug, not a meaningful outcome, so we panic.
pub fn must_get_bls_public_key(
    running: &RunningContractState,
    domain_id: DomainId,
) -> Bls12381G2PublicKey {
    let key_for_domain = running
        .keyset
        .domains
        .iter()
        .find(|k| k.domain_id == domain_id)
        .expect("no key found for BLS12381 domain");
    match &key_for_domain.key {
        PublicKeyExtended::Bls12381 {
            public_key: PublicKey::Bls12381(g2),
        } => g2.clone(),
        other => panic!("expected Bls12381 key, got {other:?}"),
    }
}

/// Builds a [`RobustEcdsa`] signing domain with reconstruction threshold `t`, which needs `2t - 1` signers.
pub fn robust_ecdsa_domain(id: u64, t: u64) -> DomainConfig {
    DomainConfig {
        id: DomainId(id),
        protocol: Protocol::RobustEcdsa,
        reconstruction_threshold: ReconstructionThreshold::new(t),
        purpose: DomainPurpose::Sign,
    }
}

/// Builds a [`ConfidentialKeyDerivation`] (CKD) domain with reconstruction threshold `t`, which needs `t` signers.
pub fn ckd_domain(id: u64, t: u64) -> DomainConfig {
    DomainConfig {
        id: DomainId(id),
        protocol: Protocol::ConfidentialKeyDerivation,
        reconstruction_threshold: ReconstructionThreshold::new(t),
        purpose: DomainPurpose::CKD,
    }
}

/// Returns the first domain running `protocol_type` (the registry allows
/// duplicates), panicking if absent.
pub fn must_get_domain(running: &RunningContractState, protocol_type: Protocol) -> DomainConfig {
    running
        .domains
        .domains
        .iter()
        .find(|d| d.protocol == protocol_type)
        .unwrap_or_else(|| panic!("no domain with protocol {protocol_type:?}"))
        .clone()
}

/// Send a sign request and assert the network produced a successful response.
///
/// Panics if the request can't be submitted to the contract — the test cannot
/// proceed without submission. Returns `Err` if the contract response indicates
/// the network did not produce a valid signature; only the calling test knows
/// whether that outcome is expected.
pub async fn send_sign_request(
    cluster: &e2e_tests::MpcCluster,
    running: &RunningContractState,
    rng: &mut impl rand::RngExt,
    account_id: &near_kit::AccountId,
) -> anyhow::Result<()> {
    let domain = running
        .domains
        .domains
        .iter()
        .find(|d| Curve::from(d.protocol) == Curve::Secp256k1 && d.purpose == DomainPurpose::Sign)
        .expect("no Secp256k1 Sign domain in running state");
    let outcome = cluster
        .send_sign_request(domain.id, generate_ecdsa_payload(rng), account_id)
        .await
        .expect("failed to submit sign request");
    anyhow::ensure!(
        outcome.is_success(),
        "sign request did not produce a successful response: {:?}",
        outcome.failure_message()
    );
    Ok(())
}

/// Sign with every signing domain in `running` (including duplicates), asserting
/// each request succeeds.
pub async fn sign_all_domains(
    cluster: &MpcCluster,
    running: &RunningContractState,
    rng: &mut impl rand::RngExt,
) {
    let sign_domains = running
        .domains
        .domains
        .iter()
        .filter(|d| d.purpose == DomainPurpose::Sign);

    for domain in sign_domains {
        let outcome = cluster
            .send_sign_request(
                domain.id,
                must_get_payload_for_domain(domain, rng),
                cluster.default_user_account(),
            )
            .await
            .expect("sign request failed");
        assert!(
            outcome.is_success(),
            "sign request for domain {:?} (protocol {:?}) failed: {:?}",
            domain.id,
            domain.protocol,
            outcome.failure_message()
        );
    }
}

/// Send a CKD request and assert the network produced a successful response.
///
/// Panics if the request can't be submitted to the contract — the test cannot
/// proceed without submission. Returns `Err` if the contract response indicates
/// the network did not produce a valid CKD response; only the calling test
/// knows whether that outcome is expected.
pub async fn send_ckd_request(
    cluster: &e2e_tests::MpcCluster,
    running: &RunningContractState,
    rng: &mut impl rand::RngExt,
    account_id: &near_account_id::AccountId,
) -> anyhow::Result<()> {
    let domain = running
        .domains
        .domains
        .iter()
        .find(|d| d.purpose == DomainPurpose::CKD)
        .expect("no CKD domain in running state");
    let outcome = cluster
        .send_ckd_request(domain.id, generate_ckd_app_public_key(rng), account_id)
        .await
        .expect("failed to submit ckd request");
    anyhow::ensure!(
        outcome.is_success(),
        "ckd request did not produce a successful response: {:?}",
        outcome.failure_message()
    );
    Ok(())
}

pub fn build_providers_from_urls(
    urls: &[String],
    chain_name: &str,
) -> near_mpc_bounded_collections::NonEmptyBTreeMap<
    mpc_node_config::foreign_chains::RpcProviderName,
    mpc_node_config::ForeignChainProviderConfig,
> {
    let map: std::collections::BTreeMap<_, _> = urls
        .iter()
        .enumerate()
        .map(|(i, url)| {
            let cfg = mpc_node_config::ForeignChainProviderConfig {
                rpc_url: url.clone(),
                auth: Default::default(),
            };
            (format!("mock-{chain_name}-{i}").into(), cfg)
        })
        .collect();
    map.try_into()
        .unwrap_or_else(|_| panic!("at least one {chain_name} provider must be configured"))
}
