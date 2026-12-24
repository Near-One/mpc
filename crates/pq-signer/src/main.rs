use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, bail, ensure};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use chain_gateway::{ChainGateway, NodeConfig, NodeHandle};
use clap::Parser;
use near_indexer::near_primitives::types::Finality;
use near_mpc_contract_interface::types::Ed25519PublicKey;
use pq_signer::{
    config::StartConfig,
    near_home,
    push::HttpPusher,
    requests::{self, RequestQueue},
    session::{Config, PublishRegistration, Session},
};
use pq_signer_interface::method_names;
use rustls::crypto::aws_lc_rs;
use tee_authority::tee_authority::TeeAuthority;
use tokio::{
    runtime::Runtime,
    signal::{self, unix, unix::SignalKind},
    time,
};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

const NODE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

/// The TEE launcher starts this binary the same way as an MPC node.
#[derive(Parser)]
enum Command {
    StartWithConfigFile { config_path: PathBuf },
}

fn main() -> anyhow::Result<()> {
    // Not configurable: the operator needs the registration, which is logged as info.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("info"))
        .init();
    aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("failed to install the TLS provider"))?;

    let Command::StartWithConfigFile { config_path } = Command::parse();
    let config = StartConfig::from_toml_file(&config_path)?;
    let attester = config.tee_authority()?;
    near_home::prepare(&config)?;
    Runtime::new()
        .context("failed to start the async runtime")?
        .block_on(run(config, attester))
}

async fn run(config: StartConfig, attester: TeeAuthority) -> anyhow::Result<()> {
    let contract_id = config.node.indexer.governance_contract_id.clone();
    let (gateway, node, blocks) = ChainGateway::start(
        NodeConfig::new(config.home_dir.clone()).with_finality(Finality::Final),
        Some(requests::subscription(contract_id)),
        CancellationToken::new(),
    )
    .await
    .context("failed to start the NEAR node")?;
    let blocks = blocks.context("the NEAR node should stream blocks")?;
    let queue = RequestQueue::new(blocks.updates);

    tokio::select! {
        result = sign_requests(&gateway, config, attester, queue) => result,
        () = node_stopped(&node) => bail!("the NEAR node stopped"),
        result = shutdown_signal() => result.context("failed to listen for the shutdown signal"),
    }
}

/// The operator can trust the log of a machine it runs, unlike a message from the network.
struct LogRegistration;

impl PublishRegistration for LogRegistration {
    fn publish_registration(&self, identity: &Ed25519PublicKey, args: &[u8]) {
        tracing::info!(
            access_key = String::from(identity),
            method = method_names::RESPOND,
            "add this function-call access key for the governance contract to the slot's operator"
        );
        tracing::info!(
            method = method_names::REQUEST_ROOT_SECRET,
            args_base64 = BASE64_STANDARD.encode(args),
            "submit this call to the governance contract as the slot's operator"
        );
    }
}

async fn sign_requests(
    gateway: &ChainGateway,
    config: StartConfig,
    attester: TeeAuthority,
    mut queue: RequestQueue,
) -> anyhow::Result<()> {
    let contract = config.node.indexer;
    let genesis_hash = gateway
        .genesis_hash()
        .await
        .context("failed to read the genesis hash")?
        .0
        .into();
    ensure!(
        contract.genesis_hash == genesis_hash,
        "the contract runs on the chain with genesis {}, but the NEAR node follows {genesis_hash}",
        contract.genesis_hash
    );
    let config = Config {
        contract_id: contract.governance_contract_id,
        genesis_hash,
        slot: config.slot,
        delivery_url: config.delivery_url,
    };
    let pusher = HttpPusher::new()?;
    loop {
        Session::new(
            &config,
            gateway,
            gateway,
            &attester,
            &LogRegistration,
            &pusher,
            &mut queue,
        )
        .run()
        .await?;
    }
}

async fn node_stopped(node: &NodeHandle) {
    while node.is_node_alive() {
        time::sleep(NODE_CHECK_INTERVAL).await;
    }
}

/// Docker stops a container with SIGTERM.
async fn shutdown_signal() -> std::io::Result<()> {
    let mut terminate = unix::signal(SignalKind::terminate())?;
    tokio::select! {
        result = signal::ctrl_c() => result,
        _ = terminate.recv() => Ok(()),
    }
}
