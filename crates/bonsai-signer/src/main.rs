use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, bail};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use bonsai_signer::{
    push::HttpPusher,
    session::{Config, PublishRegistration, Session},
};
use bonsai_signer_interface::{SlotId, method_names};
use chain_gateway::{ChainGateway, NodeConfig, NodeHandle};
use clap::Parser;
use near_account_id::AccountId;
use reqwest::Url;
use tee_authority::tee_authority::{DstackTeeAuthorityConfig, TeeAuthority};
use tokio::{signal, time};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

const NODE_CHECK_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Parser)]
struct Args {
    /// Home directory of the embedded NEAR node. It must track the governance contract's shard.
    #[arg(long, env = "NEAR_HOME")]
    near_home: PathBuf,
    /// Account id of the governance contract.
    #[arg(long, env = "BONSAI_CONTRACT_ID")]
    contract_id: AccountId,
    #[arg(long, env = "BONSAI_SLOT")]
    slot: SlotId,
    /// Endpoint that receives public keys and signatures.
    #[arg(long, env = "BONSAI_DELIVERY_URL", value_parser = parse_https_url)]
    delivery_url: Url,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let args = Args::parse();

    let (gateway, node, _) = ChainGateway::start(
        NodeConfig::new(args.near_home.clone()),
        None,
        CancellationToken::new(),
    )
    .await
    .context("failed to start the NEAR node")?;

    tokio::select! {
        result = sign_requests(&gateway, args) => result,
        () = node_stopped(&node) => bail!("the NEAR node stopped"),
        result = signal::ctrl_c() => result.context("failed to listen for the shutdown signal"),
    }
}

/// The operator can trust the log of a machine it runs, unlike a message from the network.
struct LogRegistration;

impl PublishRegistration for LogRegistration {
    fn publish_registration(&self, args: &[u8]) {
        tracing::info!(
            method = method_names::REQUEST_ROOT_SECRET,
            args_base64 = BASE64_STANDARD.encode(args),
            "submit this call to the governance contract as the slot's operator"
        );
    }
}

async fn sign_requests(gateway: &ChainGateway, args: Args) -> anyhow::Result<()> {
    let genesis_hash = gateway
        .genesis_hash()
        .await
        .context("failed to read the genesis hash")?;
    let config = Config {
        contract_id: args.contract_id,
        genesis_hash: genesis_hash.0.into(),
        slot: args.slot,
        delivery_url: args.delivery_url,
    };
    let attester = TeeAuthority::from(DstackTeeAuthorityConfig::default());
    let pusher = HttpPusher::new()?;
    loop {
        Session::new(&config, gateway, &attester, &LogRegistration, &pusher)
            .run()
            .await;
    }
}

async fn node_stopped(node: &NodeHandle) {
    while node.is_node_alive() {
        time::sleep(NODE_CHECK_INTERVAL).await;
    }
}

fn parse_https_url(value: &str) -> anyhow::Result<Url> {
    let url: Url = value.parse()?;
    anyhow::ensure!(url.scheme() == "https", "the URL must use https");
    Ok(url)
}
