//! Runs the signer in the test process, with its own NEAR node that follows the sandbox.
//!
//! Everything but the TDX quote is real. A quote can only be produced on TDX hardware, so
//! [`FakeTee`] asks [`QUOTE_ECHO_WAT`] to vouch for the measurements of a captured attestation.

use std::{fs, path::Path};

use chain_gateway::{ChainGateway, NodeConfig, NodeHandle};
use e2e_tests::{E2eTestPorts as _, MpcCluster};
use mpc_attestation::{attestation::DstackAttestation, report_data::ReportData};
use near_account_id::AccountId;
use near_indexer::{InitConfigArgs, near_primitives::types::Finality};
use near_mpc_contract_interface::types::Ed25519PublicKey;
use pq_signer::{
    push::HttpPusher,
    requests::{self, RequestQueue},
    session::{Config, GenerateAttestation, PublishRegistration, Session},
};
use tee_verifier_interface::{
    CollateralDates, QuoteBytes, Report, VerificationResultWithCollateralDates,
};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

/// A TEE verifier that returns the quote bytes as its verdict. The first four bytes of the
/// borsh-encoded input are the length of the quote.
pub const QUOTE_ECHO_WAT: &str = r#"
(module
  (import "env" "input" (func $input (param i64)))
  (import "env" "read_register" (func $read_register (param i64 i64)))
  (import "env" "value_return" (func $value_return (param i64 i64)))
  (memory (export "memory") 16)
  (func (export "verify_quote_with_collateral_dates")
    (call $input (i64.const 0))
    (call $read_register (i64.const 0) (i64.const 0))
    (call $value_return (i64.load32_u (i32.const 0)) (i64.const 4))))
"#;

pub struct SignerNode {
    gateway: ChainGateway,
    queue: Mutex<RequestQueue>,
    _node: NodeHandle,
}

impl SignerNode {
    pub async fn start(cluster: &MpcCluster, contract_id: &AccountId) -> Self {
        let home = cluster.test_dir.path().join("pq-signer");
        init_near_home(&home, cluster, contract_id);
        let (gateway, node, blocks) = ChainGateway::start(
            NodeConfig::new(home).with_finality(Finality::Final),
            Some(requests::subscription(contract_id.clone())),
            CancellationToken::new(),
        )
        .await
        .expect("the signer's NEAR node should start");
        let blocks = blocks.expect("the NEAR node should stream blocks");
        Self {
            gateway,
            queue: Mutex::new(RequestQueue::new(blocks.updates)),
            _node: node,
        }
    }

    /// Runs one signer session, as a freshly booted TEE would.
    pub async fn run_signer(
        &self,
        contract_id: AccountId,
        delivery_url: &str,
        registrations: mpsc::UnboundedSender<Vec<u8>>,
    ) {
        let genesis_hash = self
            .gateway
            .genesis_hash()
            .await
            .expect("the node should know its genesis");
        let config = Config {
            contract_id,
            genesis_hash: genesis_hash.0.into(),
            slot: 0,
            delivery_url: delivery_url.parse().expect("the URL should be valid"),
        };
        let publisher = OperatorInbox(registrations);
        let pusher = HttpPusher::new().expect("the HTTP client should build");
        let mut queue = self.queue.lock().await;
        Session::new(
            &config,
            &self.gateway,
            &self.gateway,
            &FakeTee,
            &publisher,
            &pusher,
            &mut queue,
        )
        .run()
        .await
        .expect("the signer's NEAR node should keep running");
    }
}

struct FakeTee;

impl GenerateAttestation for FakeTee {
    async fn generate_attestation(
        &self,
        report_data: ReportData,
    ) -> anyhow::Result<DstackAttestation> {
        let mut report = test_utils::attestation::verified_report();
        let Report::TD10(td_report) = &mut report.report else {
            anyhow::bail!("the fixture should be a TD10 report");
        };
        td_report.report_data = report_data.to_bytes();
        let verdict = VerificationResultWithCollateralDates::Verified {
            report,
            collateral_dates: CollateralDates {
                earliest_expiration_date: u64::MAX,
                ..test_utils::attestation::collateral_dates()
            },
        };
        Ok(DstackAttestation {
            quote: QuoteBytes(borsh::to_vec(&verdict)?),
            ..test_utils::attestation::mock_dstack_attestation_inner()
        })
    }
}

/// Stands in for the signer's log, which the operator reads registrations from.
struct OperatorInbox(mpsc::UnboundedSender<Vec<u8>>);

impl PublishRegistration for OperatorInbox {
    fn publish_registration(&self, _: &Ed25519PublicKey, args: &[u8]) {
        self.0
            .send(args.to_vec())
            .expect("the operator should be listening");
    }
}

fn init_near_home(home: &Path, cluster: &MpcCluster, contract_id: &AccountId) {
    near_indexer::indexer_init_configs(
        &home.to_path_buf(),
        InitConfigArgs {
            chain_id: Some("localnet".to_string()),
            account_id: None,
            test_seed: None,
            num_shards: 1,
            fast: false,
            genesis: None,
            download_genesis: false,
            download_genesis_url: None,
            download_records_url: None,
            download_config: None,
            download_config_url: None,
            boot_nodes: None,
            max_gas_burnt_view: None,
        },
    )
    .expect("the NEAR home should initialize");
    fs::copy(cluster.sandbox.genesis_path(), home.join("genesis.json"))
        .expect("the sandbox genesis should be copied");
    fs::remove_file(home.join("validator_key.json")).expect("the node should not be a validator");

    let config_path = home.join("config.json");
    let mut config: serde_json::Value = serde_json::from_slice(
        &fs::read(&config_path).expect("the NEAR config should be readable"),
    )
    .expect("the NEAR config should be JSON");
    let ports = &cluster.ports;
    // The first index that no MPC node uses.
    let node_index = cluster.nodes.len();
    let unlimited = serde_json::json!({
        "maximum_size": 1_000_000,
        "refill_rate": 1_000_000,
        "initial_size": 1_000_000,
    });
    config["network"]["addr"] = format!("127.0.0.1:{}", ports.near_network_port(node_index)).into();
    config["rpc"]["addr"] = format!("127.0.0.1:{}", ports.near_rpc_port(node_index)).into();
    config["network"]["boot_nodes"] = cluster
        .sandbox
        .boot_nodes()
        .expect("the sandbox should have a boot node")
        .into();
    // Blocks come faster than nearcore's default rate limits allow.
    config["network"]["experimental"]["network_config_overrides"]["received_messages_rate_limits"] = serde_json::json!({
        "rate_limits": {
            "Block": unlimited,
            "OptimisticBlock": unlimited,
            "BlockRequest": unlimited,
        }
    });
    config["state_sync_enabled"] = false.into();
    config["tracked_shards_config"] = serde_json::json!({ "Accounts": [contract_id] });
    fs::write(&config_path, config.to_string()).expect("the NEAR config should be writable");
}
