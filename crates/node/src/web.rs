use crate::config::SecretsConfig;
use crate::indexer::migrations::ContractMigrationInfo;
use crate::tracking::TaskHandle;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Response, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::{Json, serve};
use futures::FutureExt;
use futures::future::BoxFuture;
use mpc_attestation::attestation::Attestation;
use mpc_node_config::{
    CKDConfig, ConfigFile, ForeignChainsConfig, IndexerConfig, KeygenConfig, SignatureConfig,
    TripleConfig, foreign_chains::RpcPreset,
};
use near_account_id::AccountId;
use near_mpc_contract_interface::types::Ed25519PublicKey;
use near_mpc_contract_interface::types::ProtocolContractState;
use node_types::http_server::StaticWebData;
use prometheus::{Encoder, TextEncoder};
use recent_transactions::SharedRecentTransactions;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};

pub mod recent_transactions;

/// Wrapper to make Axum understand how to convert anyhow::Error into a 500
/// response.
pub(crate) struct AnyhowErrorWrapper(anyhow::Error);

impl From<anyhow::Error> for AnyhowErrorWrapper {
    fn from(e: anyhow::Error) -> Self {
        AnyhowErrorWrapper(e)
    }
}

impl IntoResponse for AnyhowErrorWrapper {
    fn into_response(self) -> Response<Body> {
        Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from(format!("{:?}", self.0)))
            .unwrap()
    }
}

pub(crate) async fn metrics() -> String {
    // Ensure build info metric is always set before gathering metrics
    crate::metrics::init_build_info_metric();
    crate::metrics::init_attestation_freshness_metrics();

    let metric_families = prometheus::default_registry().gather();
    let mut buffer = vec![];
    let encoder = TextEncoder::new();
    encoder.encode(&metric_families, &mut buffer).unwrap();
    String::from_utf8(buffer).unwrap()
}

#[derive(Clone)]
struct WebServerState {
    /// Root task handle for the whole program.
    root_task_handle: Arc<OnceLock<Arc<TaskHandle>>>,
    /// Sender for debug requests that need the MPC client to respond.
    debug_request_sender: broadcast::Sender<DebugRequest>,
    /// Receiver for contract state
    protocol_state_receiver: watch::Receiver<ProtocolContractState>,
    migration_state_receiver: watch::Receiver<(u64, ContractMigrationInfo)>,
    static_web_data: StaticWebData,
    node_config: NodeConfigResponse,
    nearcore_config: serde_json::Value,
    /// In-memory log behind the `/debug/recent_transactions` handler.
    recent_transactions: SharedRecentTransactions,
}

/// API-safe view of [`ConfigFile`] served by `/debug/node_config`.
///
/// Intentionally decoupled from [`ConfigFile`]: new fields are opt-in, so
/// a field added to [`ConfigFile`] is *not* exposed unless it is also
/// added here. When extending the response, prefer omitting any sub-config
/// that could carry sensitive or operationally significant data (RPC
/// providers, auth credentials, third-party integrations) entirely, rather
/// than mirroring it via "API-safe duplicate" types that strip individual
/// fields — those duplicates require keeping two definitions in sync and
/// a missed update silently leaks data.
#[derive(Clone, Serialize)]
struct NodeConfigResponse {
    my_near_account_id: AccountId,
    web_ui: SocketAddr,
    migration_web_ui: SocketAddr,
    pprof_bind_address: SocketAddr,
    indexer: IndexerConfig,
    triple: TripleConfig,
    signature: SignatureConfig,
    ckd: CKDConfig,
    keygen: KeygenConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    foreign_chains_rpc_preset: Option<RpcPreset>,
    foreign_chains_provider_counts: ForeignChainsProviderCounts,
    cores: Option<usize>,
    separate_asset_generation_runtime: bool,
}

impl From<ConfigFile> for NodeConfigResponse {
    fn from(config: ConfigFile) -> Self {
        Self {
            my_near_account_id: config.my_near_account_id,
            web_ui: config.web_ui,
            migration_web_ui: config.migration_web_ui,
            pprof_bind_address: config.pprof_bind_address,
            indexer: config.indexer,
            triple: config.triple,
            signature: config.signature,
            ckd: config.ckd,
            keygen: config.keygen,
            foreign_chains_rpc_preset: config.foreign_chains.rpc_preset,
            foreign_chains_provider_counts: config.foreign_chains.into(),
            cores: config.cores,
            separate_asset_generation_runtime: config.separate_asset_generation_runtime,
        }
    }
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Serialize)]
struct ForeignChainsProviderCounts {
    #[serde(skip_serializing_if = "is_zero")]
    solana: usize,
    #[serde(skip_serializing_if = "is_zero")]
    bitcoin: usize,
    #[serde(skip_serializing_if = "is_zero")]
    ethereum: usize,
    #[serde(rename = "abstract", skip_serializing_if = "is_zero")]
    abstract_chain: usize,
    #[serde(skip_serializing_if = "is_zero")]
    starknet: usize,
    #[serde(skip_serializing_if = "is_zero")]
    bnb: usize,
    #[serde(skip_serializing_if = "is_zero")]
    base: usize,
    #[serde(skip_serializing_if = "is_zero")]
    arbitrum: usize,
    #[serde(skip_serializing_if = "is_zero")]
    hyper_evm: usize,
    #[serde(skip_serializing_if = "is_zero")]
    polygon: usize,
    #[serde(skip_serializing_if = "is_zero")]
    aptos: usize,
    #[serde(skip_serializing_if = "is_zero")]
    sui: usize,
    #[serde(skip_serializing_if = "is_zero")]
    avalanche: usize,
    #[serde(skip_serializing_if = "is_zero")]
    adi: usize,
    #[serde(skip_serializing_if = "is_zero")]
    fogo: usize,
}

impl From<ForeignChainsConfig> for ForeignChainsProviderCounts {
    fn from(config: ForeignChainsConfig) -> Self {
        Self {
            solana: config.solana.map_or(0, |c| c.providers.len()),
            bitcoin: config.bitcoin.map_or(0, |c| c.providers.len()),
            ethereum: config.ethereum.map_or(0, |c| c.providers.len()),
            abstract_chain: config.abstract_chain.map_or(0, |c| c.providers.len()),
            starknet: config.starknet.map_or(0, |c| c.providers.len()),
            bnb: config.bnb.map_or(0, |c| c.providers.len()),
            base: config.base.map_or(0, |c| c.providers.len()),
            arbitrum: config.arbitrum.map_or(0, |c| c.providers.len()),
            hyper_evm: config.hyper_evm.map_or(0, |c| c.providers.len()),
            polygon: config.polygon.map_or(0, |c| c.providers.len()),
            aptos: config.aptos.map_or(0, |c| c.providers.len()),
            sui: config.sui.map_or(0, |c| c.providers.len()),
            avalanche: config.avalanche.map_or(0, |c| c.providers.len()),
            adi: config.adi.map_or(0, |c| c.providers.len()),
            fogo: config.fogo.map_or(0, |c| c.providers.len()),
        }
    }
}

async fn debug_tasks(State(state): State<WebServerState>) -> String {
    match state.root_task_handle.get() {
        Some(root_task_handle) => format!("{:?}", root_task_handle.report()),
        None => "No root task has started yet.".to_string(),
    }
}

async fn debug_node_config(State(state): State<WebServerState>) -> Json<NodeConfigResponse> {
    Json(state.node_config.clone())
}

/// Serves the nearcore `config.json` the embedded indexer runs with.
async fn debug_nearcore_config(State(state): State<WebServerState>) -> Json<serde_json::Value> {
    Json(state.nearcore_config)
}

#[derive(Clone)]
pub struct DebugRequest {
    responder: mpsc::Sender<String>,
}

impl DebugRequest {
    pub fn respond(self, response: String) {
        let _ = self.responder.try_send(response);
    }
}

async fn debug_requests(State(state): State<WebServerState>) -> Result<String, AnyhowErrorWrapper> {
    let (sender, mut receiver) = mpsc::channel(1);
    let request = DebugRequest { responder: sender };
    if state.debug_request_sender.send(request).is_err() {
        return Err(anyhow::anyhow!("Error: node not in the Running state").into());
    }
    let Some(response) = receiver.recv().await else {
        return Err(anyhow::anyhow!("Node dropped the debug request").into());
    };
    Ok(response)
}

async fn migrations(state: State<WebServerState>) -> Json<(u64, ContractMigrationInfo)> {
    Json(state.migration_state_receiver.borrow().clone())
}

async fn contract_state(state: State<WebServerState>) -> String {
    let protocol_state = state
        .protocol_state_receiver
        .borrow()
        // Clone to avoid holding a lock
        .clone();

    near_mpc_contract_interface::types::protocol_state_to_string(&protocol_state)
}

async fn debug_recent_transactions(State(state): State<WebServerState>) -> String {
    let snapshot = state.recent_transactions.snapshot();
    recent_transactions::render(&snapshot)
}

async fn third_party_licenses() -> Html<&'static str> {
    Html(include_str!("../../../third-party-licenses/licenses.html"))
}

struct PublicKeys {
    near_signer_public_key: Ed25519PublicKey,
    near_p2p_public_key: Ed25519PublicKey,
}

fn get_public_keys(secrets_config: &SecretsConfig) -> PublicKeys {
    let near_signer_public_key = Ed25519PublicKey::from(
        &secrets_config
            .persistent_secrets
            .near_signer_key
            .verifying_key(),
    );
    let near_p2p_public_key = Ed25519PublicKey::from(
        &secrets_config
            .persistent_secrets
            .p2p_private_key
            .verifying_key(),
    );
    PublicKeys {
        near_signer_public_key,
        near_p2p_public_key,
    }
}

pub fn static_web_data(
    value: &SecretsConfig,
    tee_participant_info: Option<Attestation>,
) -> StaticWebData {
    let public_keys = get_public_keys(value);

    StaticWebData {
        near_signer_public_key: public_keys.near_signer_public_key,
        near_p2p_public_key: public_keys.near_p2p_public_key,
        tee_participant_info,
    }
}

async fn public_data(state: State<WebServerState>) -> Json<StaticWebData> {
    state.static_web_data.clone().into()
}

/// Starts the web server. This is an async function that returns a future.
/// The function itself will return error if the server cannot be started.
///
/// The returned future is the one that actually serves. It will be
/// long-running, and is typically not expected to return. However, dropping
/// the returned future will stop the web server.
#[expect(clippy::too_many_arguments)]
pub async fn start_web_server(
    root_task_handle: Arc<OnceLock<Arc<TaskHandle>>>,
    debug_request_sender: broadcast::Sender<DebugRequest>,
    bind_address: SocketAddr,
    static_web_data: StaticWebData,
    protocol_state_receiver: watch::Receiver<ProtocolContractState>,
    migration_state_receiver: watch::Receiver<(u64, ContractMigrationInfo)>,
    config: ConfigFile,
    nearcore_config: serde_json::Value,
    recent_transactions: SharedRecentTransactions,
) -> anyhow::Result<BoxFuture<'static, anyhow::Result<()>>> {
    tracing::info!(?bind_address, "attempting to bind web server to address");

    let router = axum::Router::new()
        .route("/metrics", axum::routing::get(metrics))
        .route("/debug/tasks", axum::routing::get(debug_tasks))
        .route("/debug/requests", axum::routing::get(debug_requests))
        .route("/debug/contract", axum::routing::get(contract_state))
        .route(
            "/debug/recent_transactions",
            axum::routing::get(debug_recent_transactions),
        )
        .route("/debug/migrations", axum::routing::get(migrations))
        .route("/debug/node_config", axum::routing::get(debug_node_config))
        .route(
            "/debug/nearcore_config",
            axum::routing::get(debug_nearcore_config),
        )
        .route("/licenses", axum::routing::get(third_party_licenses))
        .route("/health", axum::routing::get(|| async { "OK" }))
        .route("/public_data", axum::routing::get(public_data))
        .with_state(WebServerState {
            root_task_handle,
            debug_request_sender,
            protocol_state_receiver,
            migration_state_receiver,
            static_web_data,
            node_config: NodeConfigResponse::from(config),
            nearcore_config,
            recent_transactions,
        });

    let tcp_listener = TcpListener::bind(&bind_address).await?;

    tracing::info!(address = %bind_address,"Successfully bound to address");

    Ok(async move {
        tracing::info!("Starting to serve requests...");
        serve(tcp_listener, router).await?;
        tracing::info!("Server stopped successfully.");
        anyhow::Ok(())
    }
    .boxed())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use mpc_node_config::foreign_chains::{
        ForeignChainConfig, ForeignChainProviderConfig, ProviderCredentials, RpcProviderName,
    };
    use mpc_node_config::{
        AuthConfig, ForeignChainsConfig, SyncMode, TokenConfig, TripleBatchSize,
    };
    use near_indexer_primitives::types::Finality;
    use near_mpc_bounded_collections::NonEmptyBTreeMap;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::num::NonZeroU64;
    use std::str::FromStr;

    const PROVIDER_ALCHEMY: &str = "alchemy";
    const PROVIDER_ANKR: &str = "ankr";
    const PROVIDER_BLAST: &str = "blast";
    const PROVIDER_PUBLIC: &str = "public";

    const SOLANA_RPC_URL: &str = "https://solana-mainnet.g.alchemy.com/v2/";
    const BITCOIN_RPC_URL: &str = "https://rpc.ankr.com/btc/{api_key}";
    const ETHEREUM_RPC_URL: &str = "https://eth-mainnet.g.alchemy.com/v2/";
    const ABSTRACT_RPC_URL: &str = "https://api.testnet.abs.xyz";
    const BNB_RPC_URL: &str = "https://bsc-rpc.publicnode.com";
    const BASE_RPC_URL: &str = "https://base.publicnode.com";
    const STARKNET_RPC_URL: &str = "https://starknet-mainnet.blastapi.io/";
    const ARBITRUM_RPC_URL: &str = "https://arbitrum.publicnode.com";
    const HYPER_EVM_RPC_URL: &str = "https://rpc.hyperliquid.xyz/evm";
    const POLYGON_RPC_URL: &str = "https://polygon-bor-rpc.publicnode.com";
    const APTOS_RPC_URL: &str = "https://aptos-mainnet.nodereal.io/v1/";
    const SUI_RPC_URL: &str = "https://fullnode.mainnet.sui.io/";
    const AVALANCHE_RPC_URL: &str = "https://api.avax.network/ext/bc/C/rpc";
    const ADI_RPC_URL: &str = "https://rpc.adifoundation.ai";
    const FOGO_RPC_URL: &str = "https://testnet.fogo.io/";

    const SOLANA_BEARER_TOKEN: &str = "sk-SUPER-SECRET-KEY";
    const BITCOIN_PATH_TOKEN: &str = "ankr-secret-token";
    const STARKNET_QUERY_TOKEN: &str = "blast-secret";
    const ETHEREUM_TOKEN_ENV_VAR: &str = "ALCHEMY_API_KEY";
    const CREDENTIALS_PROVIDER: &str = "quicknode";
    const CREDENTIALS_TOKEN: &str = "quicknode-secret";
    const CREDENTIALS_SLUG: &str = "quicknode-endpoint-slug";

    fn test_chain(provider_name: &str, rpc_url: &str, auth: AuthConfig) -> ForeignChainConfig {
        ForeignChainConfig {
            timeout_sec: NonZeroU64::new(30).unwrap(),
            max_retries: NonZeroU64::new(3).unwrap(),
            expected_network_fingerprint: None,
            providers: NonEmptyBTreeMap::new(
                RpcProviderName::from(provider_name.to_string()),
                ForeignChainProviderConfig {
                    rpc_url: rpc_url.to_string(),
                    auth,
                },
            ),
        }
    }

    /// Builds a [`ConfigFile`] with one provider per chain, each exercising a
    /// different [`AuthConfig`] variant. Used to verify that no part of
    /// `foreign_chains` (chain names, provider names, URLs, auth, tokens, or
    /// secret values) ever appears in the serialized debug response.
    fn test_config() -> ConfigFile {
        ConfigFile {
            my_near_account_id: AccountId::from_str("test.near").unwrap(),
            web_ui: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8080),
            migration_web_ui: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8081),
            pprof_bind_address: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 8082),
            indexer: IndexerConfig {
                finality: Finality::Final,
                mpc_contract_id: "mpc.test.near".parse().unwrap(),
                genesis_hash: None,
                port_override: None,
                wipe_near_data_token: 0,
                sync_mode: SyncMode::Latest,
                validate_genesis: false,
            },
            triple: TripleConfig {
                concurrency: 1,
                desired_triples_to_buffer: 10,
                parallel_triple_generation_stagger_time_sec: 1,
                timeout_sec: 120,
                batch_size: TripleBatchSize::default(),
            },
            signature: SignatureConfig { timeout_sec: 60 },
            ckd: CKDConfig { timeout_sec: 60 },
            keygen: KeygenConfig { timeout_sec: 60 },
            foreign_chains: ForeignChainsConfig {
                solana: Some(test_chain(
                    PROVIDER_ALCHEMY,
                    SOLANA_RPC_URL,
                    AuthConfig::Header {
                        name: http::HeaderName::from_static("authorization"),
                        scheme: Some("Bearer".to_string()),
                        token: TokenConfig::Val {
                            val: SOLANA_BEARER_TOKEN.to_string(),
                        },
                    },
                )),
                bitcoin: Some(test_chain(
                    PROVIDER_ANKR,
                    BITCOIN_RPC_URL,
                    AuthConfig::Path {
                        placeholder: "{api_key}".to_string(),
                        token: TokenConfig::Val {
                            val: BITCOIN_PATH_TOKEN.to_string(),
                        },
                    },
                )),
                ethereum: Some(test_chain(
                    PROVIDER_ALCHEMY,
                    ETHEREUM_RPC_URL,
                    AuthConfig::Query {
                        name: "api_key".to_string(),
                        token: TokenConfig::Env {
                            env: ETHEREUM_TOKEN_ENV_VAR.to_string(),
                        },
                    },
                )),
                abstract_chain: Some(test_chain(
                    PROVIDER_PUBLIC,
                    ABSTRACT_RPC_URL,
                    AuthConfig::None,
                )),
                bnb: Some(test_chain(PROVIDER_PUBLIC, BNB_RPC_URL, AuthConfig::None)),
                base: Some(test_chain(PROVIDER_PUBLIC, BASE_RPC_URL, AuthConfig::None)),
                starknet: Some(test_chain(
                    PROVIDER_BLAST,
                    STARKNET_RPC_URL,
                    AuthConfig::Query {
                        name: "api_key".to_string(),
                        token: TokenConfig::Val {
                            val: STARKNET_QUERY_TOKEN.to_string(),
                        },
                    },
                )),
                arbitrum: Some(test_chain(
                    PROVIDER_PUBLIC,
                    ARBITRUM_RPC_URL,
                    AuthConfig::None,
                )),
                hyper_evm: Some(test_chain(
                    PROVIDER_PUBLIC,
                    HYPER_EVM_RPC_URL,
                    AuthConfig::None,
                )),
                polygon: Some(test_chain(
                    PROVIDER_PUBLIC,
                    POLYGON_RPC_URL,
                    AuthConfig::None,
                )),
                aptos: Some(test_chain(PROVIDER_PUBLIC, APTOS_RPC_URL, AuthConfig::None)),
                sui: Some(test_chain(PROVIDER_PUBLIC, SUI_RPC_URL, AuthConfig::None)),
                avalanche: Some(test_chain(
                    PROVIDER_PUBLIC,
                    AVALANCHE_RPC_URL,
                    AuthConfig::None,
                )),
                adi: Some(test_chain(PROVIDER_PUBLIC, ADI_RPC_URL, AuthConfig::None)),
                fogo: Some(test_chain(PROVIDER_PUBLIC, FOGO_RPC_URL, AuthConfig::None)),
                rpc_preset: Some(RpcPreset::Testnet),
                credentials: BTreeMap::from([(
                    CREDENTIALS_PROVIDER.to_string().into(),
                    ProviderCredentials {
                        api_key: TokenConfig::Val {
                            val: CREDENTIALS_TOKEN.to_string(),
                        },
                        slug: Some(CREDENTIALS_SLUG.to_string()),
                    },
                )]),
            },
            cores: Some(4),
            separate_asset_generation_runtime: true,
        }
    }

    #[test]
    fn node_config_response_json____should_expose_provider_counts_but_no_sensitive_info() {
        // Given
        let config = test_config();

        // When
        let json = serde_json::to_string(&NodeConfigResponse::from(config)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let object = value
            .as_object()
            .expect("response must serialize as a JSON object");

        // Then — provider counts are safe to expose; sensitive details are not.
        assert_eq!(
            object.get("foreign_chains_rpc_preset"),
            Some(&serde_json::json!("testnet"))
        );
        let counts = object
            .get("foreign_chains_provider_counts")
            .expect("response must contain `foreign_chains_provider_counts`")
            .as_object()
            .expect("`foreign_chains_provider_counts` must be an object");

        // test_config gives each chain exactly one provider
        for chain in [
            "solana",
            "bitcoin",
            "ethereum",
            "abstract",
            "starknet",
            "bnb",
            "base",
            "arbitrum",
            "hyper_evm",
            "polygon",
            "aptos",
            "sui",
            "avalanche",
            "adi",
            "fogo",
        ] {
            assert_eq!(
                counts.get(chain).and_then(|v| v.as_u64()),
                Some(1),
                "expected 1 provider for chain `{chain}`, got: {counts:?}"
            );
        }

        // Defense in depth: no provider name, URL, auth token, or env-var name
        // must appear anywhere in the serialized response.
        let forbidden = [
            PROVIDER_ALCHEMY,
            PROVIDER_ANKR,
            PROVIDER_BLAST,
            PROVIDER_PUBLIC,
            SOLANA_RPC_URL,
            BITCOIN_RPC_URL,
            ETHEREUM_RPC_URL,
            ABSTRACT_RPC_URL,
            BNB_RPC_URL,
            BASE_RPC_URL,
            STARKNET_RPC_URL,
            ARBITRUM_RPC_URL,
            HYPER_EVM_RPC_URL,
            POLYGON_RPC_URL,
            APTOS_RPC_URL,
            SUI_RPC_URL,
            AVALANCHE_RPC_URL,
            ADI_RPC_URL,
            FOGO_RPC_URL,
            SOLANA_BEARER_TOKEN,
            BITCOIN_PATH_TOKEN,
            STARKNET_QUERY_TOKEN,
            ETHEREUM_TOKEN_ENV_VAR,
            CREDENTIALS_PROVIDER,
            CREDENTIALS_TOKEN,
            CREDENTIALS_SLUG,
        ];
        for needle in forbidden {
            assert!(
                !json.contains(needle),
                "JSON response must not contain `{needle}`, got: {json}"
            );
        }
    }
}
