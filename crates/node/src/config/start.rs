use crate::home_paths;
use anyhow::Context;
use launcher_interface::types::{PccsEndpointConfig, TeeAuthorityConfig, TeeConfig};
use mpc_node_config::{ConfigFile, DownloadConfigType, NearInitConfig, StartConfig};
use near_account_id::AccountId;
use near_mpc_bounded_collections::NonEmptyVec;
use std::path::Path;
use tee_authority::tee_authority::{
    DstackTeeAuthorityConfig, LocalTeeAuthorityConfig, TeeAuthority,
};

pub trait TeeAuthorityImpl {
    fn into_tee_authority(
        self,
        pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
    ) -> anyhow::Result<TeeAuthority>;
}

impl TeeAuthorityImpl for TeeConfig {
    fn into_tee_authority(
        self,
        pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
    ) -> anyhow::Result<TeeAuthority> {
        tee_authority::tee_authority::validate_pccs_endpoints(&pccs_endpoints)?;
        Ok(match self.authority {
            TeeAuthorityConfig::Local => LocalTeeAuthorityConfig::default().into(),
            TeeAuthorityConfig::Dstack { dstack_endpoint } => {
                DstackTeeAuthorityConfig::new(dstack_endpoint, pccs_endpoints).into()
            }
        })
    }
}

pub trait NearInitConfigExt {
    /// Runs [`near_indexer::init_configs`] to create the NEAR data directory.
    fn run_init(&self, home_dir: &Path) -> anyhow::Result<()>;
}

impl NearInitConfigExt for NearInitConfig {
    fn run_init(&self, home_dir: &Path) -> anyhow::Result<()> {
        run_near_init(self, home_dir)
    }
}

pub trait StartConfigExt {
    /// Ensures the NEAR node data directory is initialized.
    fn ensure_near_initialized(&self) -> anyhow::Result<()>;
}

impl StartConfigExt for StartConfig {
    fn ensure_near_initialized(&self) -> anyhow::Result<()> {
        let Some(near_init) = &self.near_init else {
            return Ok(());
        };

        let near_config_path = home_paths::near_config_file(&self.home_dir);
        if near_config_path.exists() {
            tracing::info!("NEAR node already initialized, skipping init");
            return Ok(());
        }

        require_tier3_public_addr(near_init)?;

        tracing::info!(chain_id = %near_init.chain_id, "initializing NEAR node");
        run_near_init(near_init, &self.home_dir)?;

        patch_near_config(&near_config_path, near_init, &self.node)?;

        Ok(())
    }
}

/// Makes the NEAR node follow `account_id`, in addition to the MPC contract. Runs at every start, so
/// that it also takes effect on a node that was initialized without it.
pub fn track_account(home_dir: &Path, account_id: &AccountId) -> anyhow::Result<()> {
    let path = home_paths::near_config_file(home_dir);
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let mut config = serde_json::from_str(&raw).context("failed to parse NEAR config.json")?;
    if add_tracked_account(&mut config, account_id)? {
        write_near_config_atomic(&path, &config)?;
        tracing::info!(%account_id, "NEAR node tracks another account");
    }
    Ok(())
}

/// Returns whether the config was changed.
fn add_tracked_account(
    config: &mut serde_json::Value,
    account_id: &AccountId,
) -> anyhow::Result<bool> {
    let account_id = serde_json::json!(account_id);
    let tracked = object_at(config, &[])?.get_mut("tracked_shards_config");
    if tracked.as_deref() == Some(&serde_json::json!("AllShards")) {
        return Ok(false);
    }
    let accounts = tracked
        .and_then(|tracked| tracked.get_mut("Accounts"))
        .and_then(serde_json::Value::as_array_mut)
        .context("NEAR config.json should track the shards of accounts, or all shards")?;
    if accounts.contains(&account_id) {
        return Ok(false);
    }
    accounts.push(account_id);
    Ok(true)
}

/// Runs [`near_indexer::init_configs`] to create the NEAR data directory.
fn run_near_init(config: &NearInitConfig, home_dir: &Path) -> anyhow::Result<()> {
    let is_localnet = config.chain_id.is_localnet();
    let genesis_arg = config.genesis_path.as_deref().and_then(Path::to_str);
    let chain_id_arg = Some(config.chain_id.to_init_arg()?);
    let boot_nodes = config.boot_nodes.as_deref();
    let download_config = config.download_config.clone().map(convert_download_config);

    near_indexer::init_configs(
        home_dir,
        chain_id_arg,
        None,
        None,
        1,
        false,
        genesis_arg,
        config.download_genesis,
        None,
        None,
        download_config,
        None,
        boot_nodes,
        None,
    )
    .context("failed to initialize NEAR node")?;

    // For localnet, overwrite the genesis file with the original (init
    // modifies it) and remove the unnecessary validator_key.json.
    if is_localnet {
        if let Some(genesis_src) = &config.genesis_path {
            let genesis_dst = home_dir.join("genesis.json");
            std::fs::copy(genesis_src, &genesis_dst).with_context(|| {
                format!(
                    "failed to copy genesis from {} to {}",
                    genesis_src.display(),
                    genesis_dst.display()
                )
            })?;
        }
        let validator_key = home_dir.join("validator_key.json");
        if validator_key.exists() {
            std::fs::remove_file(&validator_key).ok();
        }
    }

    Ok(())
}

fn convert_download_config(dt: DownloadConfigType) -> near_config_utils::DownloadConfigType {
    match dt {
        DownloadConfigType::Validator => near_config_utils::DownloadConfigType::Validator,
        DownloadConfigType::RPC => near_config_utils::DownloadConfigType::RPC,
        DownloadConfigType::Archival => near_config_utils::DownloadConfigType::Archival,
    }
}

/// Decentralized state sync requires the node to advertise a reachable
/// address; without it the node may advertise an unreachable (e.g.
/// NAT/SLIRP-internal) address and state sync stalls silently. Enforced at
/// first init only — existing nodes (whose `config.json` already exists) are
/// grandfathered.
fn require_tier3_public_addr(near_init: &NearInitConfig) -> anyhow::Result<()> {
    if !near_init.chain_id.is_localnet() && near_init.tier3_public_addr.is_none() {
        anyhow::bail!(
            "tier3_public_addr must be set for {} state sync: decentralized state \
             sync needs a reachable advertised IP:24567. Set tier3_public_addr in \
             [mpc_node_config.near_init].",
            near_init.chain_id
        );
    }
    Ok(())
}

/// Applies post-init patches to the NEAR node `config.json`. Overlaps with, but
/// no longer matches, `update_near_node_config()` in `start.sh`: that script runs
/// [`CliCommand::Start`](crate::cli::CliCommand::Start), which sets `near_init: None`, so this never runs there.
fn patch_near_config(
    config_path: &Path,
    near_init: &NearInitConfig,
    node_config: &ConfigFile,
) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read {}", config_path.display()))?;

    // TODO(#2453): Deserialize into the `near_core::Config` type (currently not exported)
    let mut config: serde_json::Value =
        serde_json::from_str(&raw).context("failed to parse NEAR config.json")?;

    let contract_id = node_config.indexer.mpc_contract_id.to_string();
    apply_near_config_patches(&mut config, near_init, &contract_id)?;

    write_near_config_atomic(config_path, &config)?;

    tracing::info!("NEAR node config.json patched successfully");
    Ok(())
}

/// Writes `config` to `config_path` atomically and durably, so a crash mid-write
/// cannot leave a truncated `config.json` that the next start fails to parse.
fn write_near_config_atomic(config_path: &Path, config: &serde_json::Value) -> anyhow::Result<()> {
    let serialized =
        serde_json::to_string_pretty(config).context("failed to re-serialize NEAR config.json")?;
    durable_fs::write_file_durably(config_path, serialized.as_bytes())
        .with_context(|| format!("failed to replace {}", config_path.display()))
}

/// Navigates to the nested object at `path`, creating any missing (or `null`)
/// level as an empty object. Returns an error — rather than panicking like the
/// `[]` operator — if a level exists as a non-object value, so a malformed
/// `config.json` degrades to a clean startup error instead of tearing the node
/// down. An empty `path` returns the root object.
fn object_at<'a>(
    config: &'a mut serde_json::Value,
    path: &[&str],
) -> anyhow::Result<&'a mut serde_json::Map<String, serde_json::Value>> {
    let mut current = config
        .as_object_mut()
        .context("NEAR config.json root is not a JSON object")?;
    for key in path {
        let entry = current
            .entry(*key)
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if entry.is_null() {
            *entry = serde_json::Value::Object(serde_json::Map::new());
        }
        current = entry
            .as_object_mut()
            .with_context(|| format!("NEAR config.json field `{key}` is not an object"))?;
    }
    Ok(current)
}

/// Sets `state_sync.sync` to decentralized (`Peers`), replacing any inherited
/// value. Returns whether the config was changed.
fn set_decentralized_state_sync(config: &mut serde_json::Value) -> anyhow::Result<bool> {
    let peers = serde_json::json!("Peers");
    let state_sync = object_at(config, &["state_sync"])?;
    if state_sync.get("sync") == Some(&peers) {
        return Ok(false);
    }
    state_sync.insert("sync".to_owned(), peers);
    Ok(true)
}

/// Sets the advertised `tier3_public_addr` when `near_init` provides one (it is
/// required for decentralized state sync to be reachable). No-op when unset.
/// Returns whether the config was changed.
fn set_tier3_public_addr(
    config: &mut serde_json::Value,
    near_init: &NearInitConfig,
) -> anyhow::Result<bool> {
    let Some(addr) = &near_init.tier3_public_addr else {
        return Ok(false);
    };
    let tier3 = serde_json::Value::String(addr.to_string());
    let experimental = object_at(config, &["network", "experimental"])?;
    if experimental.get("tier3_public_addr") == Some(&tier3) {
        return Ok(false);
    }
    experimental.insert("tier3_public_addr".to_owned(), tier3);
    Ok(true)
}

/// nearcore's default caps on block-paced messages are sized for mainnet block
/// times, so a sped-up localnet outruns them: a follower drops broadcast blocks
/// and its catch-up crawls at the cap.
fn lift_localnet_block_rate_limits(config: &mut serde_json::Value) -> anyhow::Result<()> {
    const UNLIMITED: u32 = 1_000_000;
    let unlimited = serde_json::json!({
        "maximum_size": UNLIMITED,
        "refill_rate": UNLIMITED,
        "initial_size": UNLIMITED,
    });

    object_at(
        config,
        &["network", "experimental", "network_config_overrides"],
    )?
    .insert(
        "received_messages_rate_limits".to_owned(),
        serde_json::json!({
            "rate_limits": {
                "Block": unlimited,
                "OptimisticBlock": unlimited,
                "BlockRequest": unlimited,
            }
        }),
    );
    Ok(())
}

/// Reads and parses the NEAR node `config.json` under `home_dir`, for serving
/// via the `/debug/nearcore_config` endpoint.
///
/// Panics if the file is missing or malformed: the embedded indexer loads the
/// same file at startup, so it is guaranteed present here.
pub(crate) fn read_near_config_json(home_dir: &Path) -> serde_json::Value {
    let path = home_paths::near_config_file(home_dir);
    let raw = std::fs::read_to_string(&path).expect("NEAR config.json must be readable");
    serde_json::from_str(&raw).expect("NEAR config.json must be valid JSON")
}

/// Pure JSON-manipulation half of [`patch_near_config`], extracted so it can
/// be unit-tested without filesystem I/O or constructing a full [`ConfigFile`].
fn apply_near_config_patches(
    config: &mut serde_json::Value,
    near_init: &NearInitConfig,
    mpc_contract_id: &str,
) -> anyhow::Result<()> {
    object_at(config, &["store"])?.insert(
        "load_mem_tries_for_tracked_shards".to_owned(),
        serde_json::Value::Bool(true),
    );

    if near_init.chain_id.is_localnet() {
        object_at(config, &[])?.insert(
            "state_sync_enabled".to_owned(),
            serde_json::Value::Bool(false),
        );
        lift_localnet_block_rate_limits(config)?;
    } else {
        // Decentralized (peer-to-peer) state sync; replaces any inherited ExternalStorage block.
        set_decentralized_state_sync(config)?;
    }

    // Track the shard that hosts the MPC contract.
    object_at(config, &[])?.insert(
        "tracked_shards_config".to_owned(),
        serde_json::json!({ "Accounts": [mpc_contract_id] }),
    );

    // Override listen addresses when running multiple nodes on one machine.
    if let Some(rpc_addr) = &near_init.rpc_addr {
        object_at(config, &["rpc"])?.insert(
            "addr".to_owned(),
            serde_json::Value::String(rpc_addr.to_string()),
        );
    }
    if let Some(network_addr) = &near_init.network_addr {
        object_at(config, &["network"])?.insert(
            "addr".to_owned(),
            serde_json::Value::String(network_addr.to_string()),
        );
    }
    set_tier3_public_addr(config, near_init)?;
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)] // tests follow `<system_under_test>__should_<assertion>` convention
mod tests {
    use super::*;
    use mpc_node_config::ChainId;
    use rstest::rstest;
    use serde_json::json;

    fn near_init(chain_id: ChainId) -> NearInitConfig {
        NearInitConfig {
            chain_id,
            boot_nodes: None,
            genesis_path: None,
            download_config: None,
            download_genesis: false,
            rpc_addr: None,
            network_addr: None,
            tier3_public_addr: None,
        }
    }

    fn empty_config_json() -> serde_json::Value {
        serde_json::json!({
            "store": {},
            "network": {},
            "rpc": {},
            "state_sync": { "sync": { "ExternalStorage": {} } }
        })
    }

    #[test]
    fn apply_near_config_patches__should_set_load_mem_tries() {
        // Given
        let mut config = empty_config_json();
        let init = near_init(ChainId::Testnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then
        assert_eq!(
            config["store"]["load_mem_tries_for_tracked_shards"],
            serde_json::json!(true)
        );
    }

    #[test]
    fn apply_near_config_patches__should_set_tracked_shards_to_contract_account() {
        // Given
        let mut config = empty_config_json();
        let init = near_init(ChainId::Testnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then
        assert_eq!(
            config["tracked_shards_config"],
            serde_json::json!({ "Accounts": ["v1.signer-prod.testnet"] })
        );
    }

    #[rstest]
    #[case::other_account(json!({ "Accounts": ["v1.signer"] }), Some(true), json!({ "Accounts": ["v1.signer", "governance.near"] }))]
    #[case::tracked_already(json!({ "Accounts": ["governance.near"] }), Some(false), json!({ "Accounts": ["governance.near"] }))]
    #[case::all_shards(json!("AllShards"), Some(false), json!("AllShards"))]
    #[case::no_shards(json!("NoShards"), None, json!("NoShards"))]
    fn add_tracked_account__should_keep_what_the_node_tracks(
        #[case] tracked: serde_json::Value,
        #[case] expected_change: Option<bool>,
        #[case] expected: serde_json::Value,
    ) {
        // Given
        let mut config = json!({ "tracked_shards_config": tracked });

        // When
        let changed = add_tracked_account(&mut config, &"governance.near".parse().unwrap()).ok();

        // Then
        assert_eq!(
            (changed, config),
            (
                expected_change,
                json!({ "tracked_shards_config": expected })
            )
        );
    }

    #[test]
    fn apply_near_config_patches__should_set_network_and_rpc_addr_when_provided() {
        // Given
        let mut config = empty_config_json();
        let mut init = near_init(ChainId::Testnet);
        init.network_addr = Some("51.68.219.13:24567".parse().unwrap());
        init.rpc_addr = Some("0.0.0.0:13030".parse().unwrap());

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then
        assert_eq!(
            config["network"]["addr"],
            serde_json::json!("51.68.219.13:24567")
        );
        assert_eq!(config["rpc"]["addr"], serde_json::json!("0.0.0.0:13030"));
    }

    #[test]
    fn apply_near_config_patches__should_preserve_existing_network_and_rpc_addr_when_unset() {
        // Given — pre-populate network/rpc addr so we can prove the function
        // leaves them alone when the operator hasn't set the override.
        let mut config = empty_config_json();
        config["network"]["addr"] = serde_json::json!("downloaded-network-addr:24567");
        config["rpc"]["addr"] = serde_json::json!("downloaded-rpc-addr:3030");
        let init = near_init(ChainId::Testnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then — sentinels survive (don't-clobber-downloaded-config contract).
        assert_eq!(
            config["network"]["addr"],
            serde_json::json!("downloaded-network-addr:24567")
        );
        assert_eq!(
            config["rpc"]["addr"],
            serde_json::json!("downloaded-rpc-addr:3030")
        );
    }

    #[test]
    fn apply_near_config_patches__should_disable_state_sync_for_localnet() {
        // is_localnet() returns true for both Localnet and Sandbox; cover both
        // so a future split of the variants doesn't silently regress one arm.
        for chain_id in [ChainId::Localnet, ChainId::Sandbox] {
            // Given — pre-populate sync with a sentinel so the negative
            // assertion below is meaningful (otherwise the test passes even if
            // the function does nothing).
            let mut config = empty_config_json();
            config["state_sync"]["sync"] = serde_json::json!("SENTINEL");
            let init = near_init(chain_id);

            // When
            apply_near_config_patches(&mut config, &init, "mpc-contract.test.near").unwrap();

            // Then
            assert_eq!(config["state_sync_enabled"], serde_json::json!(false));
            // Localnet branch must not touch sync — sentinel survives.
            assert_eq!(config["state_sync"]["sync"], serde_json::json!("SENTINEL"));
        }
    }

    #[rstest]
    #[case(ChainId::Localnet)]
    #[case(ChainId::Sandbox)]
    fn apply_near_config_patches__should_lift_block_rate_limits_for_localnet(
        #[case] chain_id: ChainId,
    ) {
        // Given
        let mut config = empty_config_json();
        let init = near_init(chain_id);

        // When
        apply_near_config_patches(&mut config, &init, "mpc-contract.test.near").unwrap();

        // Then
        let limits = &config["network"]["experimental"]["network_config_overrides"]["received_messages_rate_limits"]
            ["rate_limits"];
        for key in ["Block", "BlockRequest", "OptimisticBlock"] {
            let refill = limits[key]["refill_rate"]
                .as_f64()
                .unwrap_or_else(|| panic!("{key} must carry a numeric refill_rate"));
            assert!(
                refill > 10.0,
                "{key} refill_rate {refill} must exceed nearcore's 10/s default"
            );
            // Catch-up exhausts the burst, so a shrunk maximum_size regresses the
            // fix even with a large refill_rate.
            let burst = limits[key]["maximum_size"]
                .as_u64()
                .unwrap_or_else(|| panic!("{key} must carry a numeric maximum_size"));
            assert!(
                burst > 10,
                "{key} maximum_size {burst} must exceed nearcore's default burst"
            );
        }
    }

    #[rstest]
    #[case(ChainId::Mainnet)]
    #[case(ChainId::Testnet)]
    fn apply_near_config_patches__should_not_lift_block_rate_limits_for_non_localnet(
        #[case] chain_id: ChainId,
    ) {
        // Given
        let mut config = empty_config_json();
        let init = near_init(chain_id);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer").unwrap();

        // Then
        assert!(
            config["network"]["experimental"]["network_config_overrides"]
                .get("received_messages_rate_limits")
                .is_none()
        );
    }

    #[test]
    fn lift_localnet_block_rate_limits__should_preserve_sibling_overrides() {
        // Given
        let mut config = empty_config_json();
        config["network"]["experimental"]["network_config_overrides"] =
            serde_json::json!({ "max_send_peers": 7 });

        // When
        lift_localnet_block_rate_limits(&mut config).unwrap();

        // Then
        let overrides = &config["network"]["experimental"]["network_config_overrides"];
        assert_eq!(overrides["max_send_peers"], serde_json::json!(7));
        assert!(overrides["received_messages_rate_limits"]["rate_limits"]["Block"].is_object());
    }

    #[test]
    fn apply_near_config_patches__should_set_sync_to_peers_for_non_localnet() {
        // Given
        let mut config = empty_config_json();
        let init = near_init(ChainId::Testnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then — non-localnet uses decentralized (peer-to-peer) state sync.
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn apply_near_config_patches__should_replace_external_storage_block_with_peers() {
        // Given — a downloaded config that ships an ExternalStorage block.
        let mut config = empty_config_json();
        config["state_sync"]["sync"] = serde_json::json!({
            "ExternalStorage": {
                "location": { "GCS": { "bucket": "near-state-parts" } },
                "external_storage_fallback_threshold": 3
            }
        });
        let init = near_init(ChainId::Mainnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer").unwrap();

        // Then — the whole block is replaced by the `Peers` variant.
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn apply_near_config_patches__should_set_tier3_public_addr_when_provided() {
        // Given
        let mut config = empty_config_json();
        let mut init = near_init(ChainId::Testnet);
        init.tier3_public_addr = Some("46.105.87.136:24567".parse().unwrap());

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then
        assert_eq!(
            config["network"]["experimental"]["tier3_public_addr"],
            serde_json::json!("46.105.87.136:24567")
        );
    }

    #[test]
    fn apply_near_config_patches__should_omit_tier3_public_addr_when_unset() {
        // Given
        let mut config = empty_config_json();
        let init = near_init(ChainId::Testnet);

        // When
        apply_near_config_patches(&mut config, &init, "v1.signer-prod.testnet").unwrap();

        // Then
        assert!(
            config["network"]["experimental"]
                .get("tier3_public_addr")
                .is_none()
        );
    }

    #[test]
    fn require_tier3_public_addr__should_err_for_non_localnet_when_unset() {
        // Given
        let init = near_init(ChainId::Testnet);

        // When
        let result = require_tier3_public_addr(&init);

        // Then
        let err = result.expect_err("non-localnet without tier3_public_addr must fail");
        assert!(err.to_string().contains("tier3_public_addr"));
    }

    #[test]
    fn require_tier3_public_addr__should_ok_for_non_localnet_when_set() {
        // Given
        let mut init = near_init(ChainId::Mainnet);
        init.tier3_public_addr = Some("203.0.113.10:24567".parse().unwrap());

        // When / Then
        require_tier3_public_addr(&init).expect("set tier3_public_addr must pass");
    }

    #[test]
    fn require_tier3_public_addr__should_ok_for_localnet_when_unset() {
        // Given — localnet disables state sync, so tier3 is irrelevant.
        for chain_id in [ChainId::Localnet, ChainId::Sandbox] {
            let init = near_init(chain_id);

            // When / Then
            require_tier3_public_addr(&init).expect("localnet must not require tier3_public_addr");
        }
    }

    #[test]
    fn set_decentralized_state_sync__should_replace_external_storage_block() {
        // Given
        let mut config = serde_json::json!({
            "state_sync": { "sync": { "ExternalStorage": { "external_storage_fallback_threshold": 0 } } }
        });

        // When
        let changed = set_decentralized_state_sync(&mut config).unwrap();

        // Then
        assert!(changed);
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn set_decentralized_state_sync__should_report_no_change_when_already_peers() {
        // Given
        let mut config = serde_json::json!({ "state_sync": { "sync": "Peers" } });

        // When
        let changed = set_decentralized_state_sync(&mut config).unwrap();

        // Then
        assert!(!changed);
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn set_decentralized_state_sync__should_preserve_sibling_fields() {
        // Given
        let mut config = serde_json::json!({
            "state_sync": {
                "sync": {
                    "ExternalStorage": {
                        "location": { "GCS": { "bucket": "state-parts" } },
                        "num_concurrent_requests": 25
                    }
                },
                "parts_compression_lvl": 1
            }
        });

        // When
        let changed = set_decentralized_state_sync(&mut config).unwrap();

        // Then
        assert!(changed);
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
        assert_eq!(
            config["state_sync"]["parts_compression_lvl"],
            serde_json::json!(1)
        );
    }

    #[test]
    fn set_decentralized_state_sync__should_set_peers_when_state_sync_is_null() {
        // Given — state_sync present but null (defensive edge case).
        let mut config = serde_json::json!({ "state_sync": serde_json::Value::Null });

        // When
        let changed = set_decentralized_state_sync(&mut config).unwrap();

        // Then
        assert!(changed);
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn set_decentralized_state_sync__should_set_peers_when_state_sync_absent() {
        // Given — no state_sync block at all (current downloaded-config default).
        let mut config = serde_json::json!({});

        // When
        let changed = set_decentralized_state_sync(&mut config).unwrap();

        // Then
        assert!(changed);
        assert_eq!(config["state_sync"]["sync"], serde_json::json!("Peers"));
    }

    #[test]
    fn set_tier3_public_addr__should_set_and_report_change_when_provided() {
        // Given
        let mut config = serde_json::json!({ "network": {} });
        let mut init = near_init(ChainId::Mainnet);
        init.tier3_public_addr = Some("203.0.113.10:24567".parse().unwrap());

        // When
        let changed = set_tier3_public_addr(&mut config, &init).unwrap();

        // Then
        assert!(changed);
        assert_eq!(
            config["network"]["experimental"]["tier3_public_addr"],
            serde_json::json!("203.0.113.10:24567")
        );
    }

    #[test]
    fn set_decentralized_state_sync__should_error_not_panic_on_non_object_field() {
        // Given — a malformed config where `state_sync` is a scalar, not an object.
        let mut config = serde_json::json!({ "state_sync": "unexpected" });

        // When / Then — clean error instead of an `[]`-index panic.
        let err =
            set_decentralized_state_sync(&mut config).expect_err("scalar state_sync must error");
        assert!(err.to_string().contains("state_sync"));
    }

    #[test]
    fn apply_near_config_patches__should_error_not_panic_when_root_is_not_object() {
        // Given — a config.json whose root isn't a JSON object.
        let mut config = serde_json::json!("not an object");
        let init = near_init(ChainId::Testnet);

        // When / Then
        let err = apply_near_config_patches(&mut config, &init, "v1.signer")
            .expect_err("non-object root must error");
        assert!(err.to_string().contains("not a JSON object"));
    }

    #[test]
    fn set_tier3_public_addr__should_report_no_change_when_unset() {
        // Given — no tier3 configured (e.g. a node initialized before #3533).
        let mut config = serde_json::json!({ "network": {} });
        let init = near_init(ChainId::Mainnet);

        // When
        let changed = set_tier3_public_addr(&mut config, &init).unwrap();

        // Then
        assert!(!changed);
        assert!(
            config["network"]["experimental"]
                .get("tier3_public_addr")
                .is_none()
        );
    }

    #[test]
    fn read_near_config_json__should_return_parsed_config_when_present() {
        // Given
        let home_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            home_paths::near_config_file(home_dir.path()),
            r#"{ "genesis_file": "genesis.json" }"#,
        )
        .unwrap();

        // When
        let config = read_near_config_json(home_dir.path());

        // Then
        assert_eq!(
            config,
            serde_json::json!({ "genesis_file": "genesis.json" })
        );
    }
}
