//! The config file that the TEE launcher writes for the signer.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use launcher_interface::types::{PccsEndpointConfig, TeeAuthorityConfig, TeeConfig};
use mpc_primitives::hash::GenesisHash;
use near_account_id::AccountId;
use near_mpc_bounded_collections::NonEmptyVec;
use pq_signer_interface::SlotId;
use reqwest::Url;
use serde::{Deserialize, Deserializer, de::Error as _};
use tee_authority::tee_authority::{DstackTeeAuthorityConfig, TeeAuthority};

/// The launcher sets `home_dir`, `tee` and `node`, and rejects an operator config that sets them to
/// anything else. The DAO approves those values as part of the launcher's compose file. The slot's
/// operator chooses the other fields, so none of them may affect which requests are authentic.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartConfig {
    /// On the encrypted disk of the TEE, so its content always comes from an earlier boot.
    pub home_dir: PathBuf,
    pub tee: TeeConfig,
    pub node: ChainConfig,

    pub slot: SlotId,
    /// Endpoint that receives public keys and signatures.
    #[serde(deserialize_with = "deserialize_https_url")]
    pub delivery_url: Url,
    pub near: NearNetworkConfig,
    /// Where to fetch the collateral of TDX quotes. Tried in order.
    pub pccs_endpoints: NonEmptyVec<PccsEndpointConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainConfig {
    pub indexer: ContractConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractConfig {
    /// The governance contract. The launcher names it after the contract of an MPC node.
    #[serde(rename = "mpc_contract_id")]
    pub governance_contract_id: AccountId,
    pub genesis_hash: GenesisHash,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NearNetworkConfig {
    /// Comma-separated.
    pub boot_nodes: String,
    /// Public address that peers use to send state to the node. Without a reachable address, the
    /// node never finishes its first sync.
    pub tier3_public_addr: SocketAddr,
}

impl StartConfig {
    pub fn from_toml_file(path: &Path) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        toml::from_str(&content).with_context(|| format!("failed to parse {}", path.display()))
    }

    pub fn tee_authority(&self) -> anyhow::Result<TeeAuthority> {
        tee_authority::tee_authority::validate_pccs_endpoints(&self.pccs_endpoints)?;
        match &self.tee.authority {
            TeeAuthorityConfig::Dstack { dstack_endpoint } => Ok(DstackTeeAuthorityConfig::new(
                dstack_endpoint.clone(),
                self.pccs_endpoints.clone(),
            )
            .into()),
            TeeAuthorityConfig::Local => anyhow::bail!("the signer only runs in a TEE"),
        }
    }
}

fn deserialize_https_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Url, D::Error> {
    let url = Url::deserialize(deserializer)?;
    if url.scheme() != "https" {
        return Err(D::Error::custom("the URL must use https"));
    }
    Ok(url)
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use rstest::rstest;
    use tee_launcher::{config, constants::MPC_HOME_DIR, types::Config as LauncherInput};

    /// The example for operators, with its placeholder address filled in.
    fn operator_config() -> String {
        include_str!("../../../deployment/pq-signer/user-config.toml")
            .replace("REPLACE_WITH_PUBLIC_IP", "203.0.113.5")
    }

    fn tee_config(authority: TeeAuthorityConfig) -> TeeConfig {
        TeeConfig {
            authority,
            image_hash: format!("sha256:{}", "ab".repeat(32)).parse().unwrap(),
            latest_allowed_hash_file_path: "/mnt/shared/image-digest.bin".into(),
        }
    }

    fn dstack() -> TeeAuthorityConfig {
        TeeAuthorityConfig::Dstack {
            dstack_endpoint: "/var/run/dstack.sock".into(),
        }
    }

    /// Runs an operator's config through the real launcher code.
    fn launch(operator_config: &str, authority: TeeAuthorityConfig) -> anyhow::Result<StartConfig> {
        let input: LauncherInput = toml::from_str(operator_config)?;
        let config = config::intercept_node_config(
            input.mpc_node_config,
            &tee_config(authority),
            &"governance.near".parse()?,
            &GenesisHash::MAINNET,
        )?;
        Ok(toml::from_str(&toml::to_string(&config)?)?)
    }

    #[test]
    fn start_config__should_take_the_chain_and_home_from_the_launcher() {
        // Given
        let operator_config = operator_config();

        // When
        let config = launch(&operator_config, dstack()).unwrap();

        // Then
        assert_eq!(
            (
                config.home_dir.to_str().unwrap(),
                config.node.indexer.governance_contract_id.as_str(),
                config.node.indexer.genesis_hash,
            ),
            (MPC_HOME_DIR, "governance.near", GenesisHash::MAINNET)
        );
    }

    #[rstest]
    #[case::home_dir("home_dir = '/tapp/forged'", "home_dir")]
    #[case::contract(
        "node.indexer.mpc_contract_id = 'forged.near'",
        "node.indexer.mpc_contract_id"
    )]
    #[case::unknown_field("near_home = '/tapp/forged'", "unknown field `near_home`")]
    fn start_config__should_reject_an_operator_config_with(
        #[case] setting: &str,
        #[case] reason: &str,
    ) {
        // Given
        let operator_config = operator_config().replace(
            "[mpc_node_config]",
            &format!("[mpc_node_config]\n{setting}"),
        );
        assert!(operator_config.contains(setting));

        // When
        let error = launch(&operator_config, dstack()).unwrap_err();

        // Then
        assert!(error.to_string().contains(reason), "{error}");
    }

    #[test]
    fn start_config__should_reject_a_delivery_url_without_tls() {
        // Given
        let operator_config = operator_config().replace("https://signatures", "http://signatures");
        assert!(operator_config.contains("http://signatures"));

        // When
        let error = launch(&operator_config, dstack()).unwrap_err();

        // Then
        assert!(
            error.to_string().contains("the URL must use https"),
            "{error}"
        );
    }

    #[test]
    fn tee_authority__should_refuse_to_run_outside_a_tee() {
        // Given
        let config = launch(&operator_config(), TeeAuthorityConfig::Local).unwrap();

        // When
        let error = config.tee_authority().err().unwrap();

        // Then
        assert_eq!(error.to_string(), "the signer only runs in a TEE");
    }
}
