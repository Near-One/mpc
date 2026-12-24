//! Creates the home directory of the signer's NEAR node.
//!
//! nearcore trusts the content of this directory, including the chain state and compiled contracts.
//! It must therefore never come from the host. The launcher keeps it on the encrypted disk of the
//! TEE, and only this module and nearcore write to it.

use std::path::Path;

use anyhow::Context as _;
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;
use near_config_utils::DownloadConfigType;
use near_indexer::InitConfigArgs;
use serde_json::{Map, Value, json};

use crate::config::{NearNetworkConfig, StartConfig};

const CONFIG_FILE: &str = "config.json";

/// Must not be called from an async context, because nearcore starts its own runtime to download
/// its config.
pub fn prepare(config: &StartConfig) -> anyhow::Result<()> {
    let contract = &config.node.indexer;
    if !config.home_dir.join(CONFIG_FILE).exists() {
        tracing::info!("creating the home directory of the NEAR node");
        create(
            &config.home_dir,
            chain_id(contract.genesis_hash)?,
            Some(DownloadConfigType::RPC),
        )?;
    }
    patch_config(
        &config.home_dir,
        &contract.governance_contract_id,
        &config.near,
    )
}

fn chain_id(genesis_hash: GenesisHash) -> anyhow::Result<&'static str> {
    if genesis_hash == GenesisHash::MAINNET {
        Ok("mainnet")
    } else if genesis_hash == GenesisHash::TESTNET {
        Ok("testnet")
    } else {
        anyhow::bail!("unknown chain with genesis {genesis_hash}")
    }
}

fn create(
    home_dir: &Path,
    chain_id: &str,
    download_config: Option<DownloadConfigType>,
) -> anyhow::Result<()> {
    near_indexer::indexer_init_configs(
        &home_dir.to_path_buf(),
        InitConfigArgs {
            chain_id: Some(chain_id.to_string()),
            account_id: None,
            test_seed: None,
            num_shards: 1,
            fast: false,
            genesis: None,
            download_genesis: true,
            download_genesis_url: None,
            download_records_url: None,
            download_config,
            download_config_url: None,
            boot_nodes: None,
            max_gas_burnt_view: None,
        },
    )
    .context("failed to create the home directory of the NEAR node")
}

/// Runs at every start. The signer needs no RPC server, but nearcore opens one on every interface
/// if the config has no `rpc` entry, and it leaves that entry out whenever it rewrites the config.
fn patch_config(
    home_dir: &Path,
    contract_id: &AccountId,
    network: &NearNetworkConfig,
) -> anyhow::Result<()> {
    let path = home_dir.join(CONFIG_FILE);
    let content = std::fs::read(&path).context("failed to read the NEAR config")?;
    let mut config: Map<String, Value> =
        serde_json::from_slice(&content).context("failed to parse the NEAR config")?;

    config.insert("rpc".to_string(), Value::Null);
    config.insert(
        "tracked_shards_config".to_string(),
        json!({ "Accounts": [contract_id] }),
    );
    set(
        &mut config,
        &["store", "load_mem_tries_for_tracked_shards"],
        json!(true),
    )?;
    set(&mut config, &["state_sync", "sync"], json!("Peers"))?;
    set(
        &mut config,
        &["network", "boot_nodes"],
        json!(network.boot_nodes),
    )?;
    set(
        &mut config,
        &["network", "experimental", "tier3_public_addr"],
        json!(network.tier3_public_addr),
    )?;

    let content = serde_json::to_vec_pretty(&config).context("failed to encode the NEAR config")?;
    durable_fs::write_file_durably(&path, &content).context("failed to write the NEAR config")
}

/// Sets a nested field, creating the objects around it.
fn set(config: &mut Map<String, Value>, path: &[&str], value: Value) -> anyhow::Result<()> {
    match path {
        [] => anyhow::bail!("the path should not be empty"),
        [key] => {
            config.insert(key.to_string(), value);
            Ok(())
        }
        [key, rest @ ..] => {
            let object = config
                .entry(key.to_string())
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .with_context(|| format!("`{key}` in the NEAR config should be an object"))?;
            set(object, rest, value)
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use near_indexer::{
        AwaitForNodeSyncedEnum, IndexerConfig, SyncModeEnum, near_primitives::types::Finality,
    };

    #[test]
    fn patch_config__should_give_nearcore_a_config_without_an_rpc_server() {
        // Given
        let home = tempfile::tempdir().unwrap();
        create(home.path(), "mainnet", None).unwrap();
        let load = || {
            IndexerConfig {
                home_dir: home.path().to_path_buf(),
                sync_mode: SyncModeEnum::LatestSynced,
                await_for_node_synced: AwaitForNodeSyncedEnum::WaitForFullSync,
                finality: Finality::Final,
                validate_genesis: false,
                skip_broken_blocks: false,
            }
            .load_near_config()
            .unwrap()
        };
        assert!(load().rpc_config.is_some());

        // When
        patch_config(
            home.path(),
            &"governance.near".parse().unwrap(),
            &NearNetworkConfig {
                boot_nodes: String::new(),
                tier3_public_addr: "203.0.113.5:24567".parse().unwrap(),
            },
        )
        .unwrap();

        // Then
        assert!(load().rpc_config.is_none());
    }

    #[test]
    fn chain_id__should_reject_an_unknown_genesis() {
        // Given
        let genesis_hash = GenesisHash::from([7; 32]);

        // When
        let error = chain_id(genesis_hash).unwrap_err();

        // Then
        assert_eq!(
            error.to_string(),
            format!("unknown chain with genesis {genesis_hash}")
        );
    }
}
