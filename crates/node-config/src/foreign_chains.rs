use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use anyhow::Context as _;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use near_mpc_contract_interface::types as dtos;
use serde::{Deserialize, Serialize};

pub use auth::{AuthConfig, PathAuthError, TokenConfig, substitute_path_token};
pub use embedded::RpcPreset;
pub use resolve::{
    PairSource, ResolutionDiagnostic, ResolveError, ResolvedForeignChains, SkipReason,
    resolve_with_embedded,
};

pub mod provider_identity;

mod auth;
mod embedded;
mod resolve;

/// Substituted in an `rpc_url` by the provider's [`ProviderCredentials::slug`].
const SLUG_PLACEHOLDER: &str = "{slug}";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForeignChainsConfig {
    /// Selects the embedded provider preset config that [`Self::credentials`] enable.
    /// Unset means node won't use embedded config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_preset: Option<RpcPreset>,
    /// Per provider credentials used for embedded configs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<RpcProviderName, ProviderCredentials>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solana: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bitcoin: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethereum: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starknet: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bnb: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arbitrum: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hyper_evm: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub polygon: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aptos: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sui: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avalanche: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adi: Option<ForeignChainConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fogo: Option<ForeignChainConfig>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderCredentials {
    #[serde(flatten)]
    pub api_key: TokenConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForeignChainConfig {
    pub timeout_sec: NonZeroU64,
    /// Total attempts per provider, not additional ones: `1` means a single try. Read by the
    /// network fingerprint probe; transaction verification does not retry a provider at all currently.
    pub max_retries: NonZeroU64,
    /// The network fingerprint the operator expects every provider of this chain to report, in the
    /// chain's canonical text form. A chain id for chains that have one, a genesis hash or digest
    /// for those that don't. Declarative: nothing reads it during config loading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_network_fingerprint: Option<String>,
    pub providers: NonEmptyBTreeMap<RpcProviderName, ForeignChainProviderConfig>,
}

impl ForeignChainConfig {
    pub fn timeout_duration(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.timeout_sec.get())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForeignChainProviderConfig {
    pub rpc_url: String,
    #[serde(default)]
    pub auth: auth::AuthConfig,
}

#[derive(
    Clone,
    Debug,
    Serialize,
    Deserialize,
    PartialEq,
    Eq,
    Hash,
    Ord,
    PartialOrd,
    derive_more::Into,
    derive_more::From,
    derive_more::Deref,
)]
pub struct RpcProviderName(String);

impl ForeignChainProviderConfig {
    fn validate_auth_config(&self, chain: dtos::ForeignChain) -> anyhow::Result<()> {
        auth::validate_auth_config(&self.auth, &self.rpc_url)?;

        // Sui is reached over gRPC, which carries credentials in request metadata; a token
        // substituted into the URL path or query would never be sent.
        if chain == dtos::ForeignChain::Sui {
            anyhow::ensure!(
                matches!(self.auth, AuthConfig::None | AuthConfig::Header { .. }),
                "path or query auth is not supported: gRPC providers support only header auth",
            );
        }
        Ok(())
    }
}

impl ForeignChainsConfig {
    pub fn is_empty(&self) -> bool {
        self.into_iter().next().is_none()
    }

    /// Every chain this config has a key for, configured or not, in a fixed order.
    pub fn chain_slots(
        &self,
    ) -> impl Iterator<Item = (dtos::ForeignChain, Option<&ForeignChainConfig>)> + '_ {
        [
            (dtos::ForeignChain::Solana, self.solana.as_ref()),
            (dtos::ForeignChain::Bitcoin, self.bitcoin.as_ref()),
            (dtos::ForeignChain::Ethereum, self.ethereum.as_ref()),
            (dtos::ForeignChain::Starknet, self.starknet.as_ref()),
            (dtos::ForeignChain::Bnb, self.bnb.as_ref()),
            (dtos::ForeignChain::Base, self.base.as_ref()),
            (dtos::ForeignChain::Arbitrum, self.arbitrum.as_ref()),
            (dtos::ForeignChain::HyperEvm, self.hyper_evm.as_ref()),
            (dtos::ForeignChain::Polygon, self.polygon.as_ref()),
            (dtos::ForeignChain::Aptos, self.aptos.as_ref()),
            (dtos::ForeignChain::Sui, self.sui.as_ref()),
            (dtos::ForeignChain::Avalanche, self.avalanche.as_ref()),
            (dtos::ForeignChain::Adi, self.adi.as_ref()),
            (dtos::ForeignChain::Fogo, self.fogo.as_ref()),
        ]
        .into_iter()
    }

    /// [`None`] for a chain this config has no key for.
    fn chain_slot_mut(
        &mut self,
        chain: dtos::ForeignChain,
    ) -> Option<&mut Option<ForeignChainConfig>> {
        match chain {
            dtos::ForeignChain::Solana => Some(&mut self.solana),
            dtos::ForeignChain::Bitcoin => Some(&mut self.bitcoin),
            dtos::ForeignChain::Ethereum => Some(&mut self.ethereum),
            dtos::ForeignChain::Starknet => Some(&mut self.starknet),
            dtos::ForeignChain::Bnb => Some(&mut self.bnb),
            dtos::ForeignChain::Base => Some(&mut self.base),
            dtos::ForeignChain::Arbitrum => Some(&mut self.arbitrum),
            dtos::ForeignChain::HyperEvm => Some(&mut self.hyper_evm),
            dtos::ForeignChain::Polygon => Some(&mut self.polygon),
            dtos::ForeignChain::Aptos => Some(&mut self.aptos),
            dtos::ForeignChain::Sui => Some(&mut self.sui),
            dtos::ForeignChain::Avalanche => Some(&mut self.avalanche),
            dtos::ForeignChain::Adi => Some(&mut self.adi),
            dtos::ForeignChain::Fogo => Some(&mut self.fogo),
            _ => None,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let mut seen_rpc_urls = BTreeSet::new();

        for (identifier, foreign_chain_config) in self {
            for (provider_name, provider) in foreign_chain_config.providers.iter() {
                let rpc_url = &provider.rpc_url;

                // is a valid URL
                url::Url::parse(rpc_url)
                    .with_context(|| format!("provided RPC URL is invalid: `{rpc_url}`"))?;

                // no duplication
                anyhow::ensure!(
                    seen_rpc_urls.insert(provider.rpc_url.clone()),
                    "found a duplicate URL entry for an RPC provider. RPC provider URLs must be unique across configuration of all chains. {:?}",
                    rpc_url
                );

                // valid auth configuration for the chain's transport
                provider.validate_auth_config(identifier).with_context(|| {
                    format!("provider `{}` has invalid auth", provider_name.as_str())
                })?;
            }
        }

        for (provider, credentials) in &self.credentials {
            if let Some(slug) = &credentials.slug {
                validate_slug(slug).with_context(|| {
                    format!(
                        "credentials for provider `{}` have an invalid slug",
                        provider.as_str()
                    )
                })?;
            }
        }

        Ok(())
    }
}

impl<'a> IntoIterator for &'a ForeignChainsConfig {
    type Item = (dtos::ForeignChain, &'a ForeignChainConfig);
    type IntoIter = std::vec::IntoIter<Self::Item>;

    /// Every chain that has a local config, in [`ForeignChainsConfig::chain_slots`] order.
    fn into_iter(self) -> Self::IntoIter {
        self.chain_slots()
            .filter_map(|(chain, config)| Some((chain, config?)))
            .collect::<Vec<_>>()
            .into_iter()
    }
}

/// A slug fills exactly one host label, the same span [`provider_identity`] matches `{}` against.
fn validate_slug(slug: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !slug.is_empty() && slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
        "slug must be a single host label of ASCII letters, digits and `-`, got `{slug}`"
    );
    Ok(())
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::assert_matches;

    use super::*;
    use crate::ConfigFile;

    /// Every section a [`ConfigFile`] requires except `foreign_chains`.
    const CONFIG_WITHOUT_FOREIGN_CHAINS: &str = r#"
my_near_account_id: test.near
web_ui:
  host: localhost
  port: 8080
migration_web_ui:
  host: localhost
  port: 8081
pprof_bind_address: 127.0.0.1:34001
indexer:
  validate_genesis: false
  sync_mode: Latest
  finality: optimistic
  mpc_contract_id: mpc-contract.test.near
triple:
  concurrency: 1
  desired_triples_to_buffer: 1
  timeout_sec: 60
  parallel_triple_generation_stagger_time_sec: 1
signature:
  timeout_sec: 60
ckd:
  timeout_sec: 60
"#;

    /// A valid config whose `foreign_chains` section holds `chains`, indented two spaces.
    fn config_with_chains(chains: &str) -> String {
        format!("{CONFIG_WITHOUT_FOREIGN_CHAINS}foreign_chains:{chains}")
    }

    #[test]
    fn config_parsing__should_leave_expected_network_fingerprint_unset_when_absent() {
        // Given: a chain section written before the field existed.
        let yaml = config_with_chains(
            r#"
  starknet:
    timeout_sec: 30
    max_retries: 3
    providers:
      blast:
        rpc_url: "https://starknet-mainnet.blastapi.io/"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config without an expected network fingerprint should still be valid");
        let starknet = config
            .foreign_chains
            .starknet
            .expect("starknet section should be present");
        assert_eq!(starknet.expected_network_fingerprint, None);
    }

    #[test]
    fn config_parsing__should_succeed_when_foreign_chains_are_unset() {
        // Given
        let yaml = CONFIG_WITHOUT_FOREIGN_CHAINS;

        // When
        let config: ConfigFile =
            serde_yaml::from_str(yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config without foreign_chains should be valid");
        assert!(config.foreign_chains.is_empty());
    }

    #[test]
    fn config_parsing__should_succeed_when_foreign_chains_are_set() {
        // Given
        let yaml = config_with_chains(
            r#"
  solana:
    timeout_sec: 30
    max_retries: 3
    providers:
      alchemy:
        rpc_url: "https://solana-mainnet.g.alchemy.com/v2/"
        auth:
          kind: header
          name: Authorization
          scheme: Bearer
          token:
            env: ALCHEMY_API_KEY
      quicknode:
        rpc_url: "https://your-endpoint.solana-mainnet.quiknode.pro/"
        auth:
          kind: header
          name: x-api-key
          token:
            val: "local"
      ankr:
        rpc_url: "https://rpc.ankr.com/near/{api_key}"
        auth:
          kind: path
          placeholder: "{api_key}"
          token:
            env: ANKR_API_KEY
      public:
        rpc_url: "https://rpc.public.example.com"
        auth:
          kind: none
      query:
        rpc_url: "https://rpc.example.com"
        auth:
          kind: query
          name: api_key
          token:
            val: "local"
  bitcoin:
    timeout_sec: 30
    max_retries: 3
    providers:
      public:
        rpc_url: "https://blockstream.info/api"
        auth:
          kind: none
  ethereum:
    timeout_sec: 30
    max_retries: 3
    providers:
      alchemy:
        rpc_url: "https://eth-mainnet.g.alchemy.com/v2/"
        auth:
          kind: header
          name: Authorization
          scheme: Bearer
          token:
            env: ALCHEMY_API_KEY
  starknet:
    timeout_sec: 30
    max_retries: 3
    expected_network_fingerprint: "0x534e5f4d41494e"
    providers:
      blast:
        rpc_url: "https://starknet-mainnet.blastapi.io/"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with foreign_chains should be valid");
        assert!(config.foreign_chains.solana.is_some());
        assert!(config.foreign_chains.bitcoin.is_some());
        assert!(config.foreign_chains.ethereum.is_some());
        let starknet = config
            .foreign_chains
            .starknet
            .expect("starknet section should be present");
        assert_eq!(
            starknet.expected_network_fingerprint.as_deref(),
            Some("0x534e5f4d41494e")
        );
    }

    #[test]
    fn config_parsing__should_succeed_when_foreign_chain_key_is_unknown() {
        // Given
        let yaml = config_with_chains(
            r#"
  solana:
    timeout_sec: 30
    max_retries: 3
    providers:
      alchemy:
        rpc_url: "https://solana-mainnet.g.alchemy.com/v2/"
        auth:
          kind: header
          name: Authorization
          scheme: Bearer
          token:
            env: ALCHEMY_API_KEY
  not_a_real_chain:
    timeout_sec: 30
    max_retries: 3
    providers:
      public:
        rpc_url: "https://rpc.public.example.com"
        auth:
          kind: none
"#,
        );

        // When
        let result: Result<ConfigFile, _> = serde_yaml::from_str(&yaml);

        // Then
        result.expect("unknown foreign chain keys should be silently ignored");
    }

    #[test]
    fn config_parsing__should_succeed_with_starknet_section() {
        // Given
        let yaml = config_with_chains(
            r#"
  starknet:
    timeout_sec: 30
    max_retries: 3
    providers:
      blast:
        rpc_url: "https://starknet-mainnet.blastapi.io/"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with starknet section should be valid");
        assert!(config.foreign_chains.starknet.is_some());
    }

    #[test]
    fn config_parsing__should_succeed_with_legacy_field__api_variant() {
        // Given
        let yaml = config_with_chains(
            r#"
  starknet:
    timeout_sec: 30
    max_retries: 3
    providers:
      blast:
        api_variant: "THIS IS A LEGACY FIELD BEING TESTED"
        rpc_url: "https://starknet-mainnet.blastapi.io/"
        auth:
          kind: none
"#,
        );

        // When/then
        let _config: ConfigFile = serde_yaml::from_str(&yaml)
            .expect("yaml serialization passes with `api_variant_field`");
    }

    #[test]
    fn config_parsing__should_succeed_with_aptos_section() {
        // Given
        let yaml = config_with_chains(
            r#"
  aptos:
    timeout_sec: 30
    max_retries: 3
    providers:
      nodereal:
        rpc_url: "https://aptos-mainnet.nodereal.io/v1/"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with aptos section should be valid");
        assert!(config.foreign_chains.aptos.is_some());
    }

    #[test]
    fn config_parsing__should_succeed_with_aptos_auth_providers() {
        // Given — one provider with the API key in the URL path (Alchemy-style) and one
        // with a header token (NOWNodes-style).
        let yaml = config_with_chains(
            r#"
  aptos:
    timeout_sec: 30
    max_retries: 3
    providers:
      alchemy:
        rpc_url: "https://aptos-mainnet.g.alchemy.com/v2/{api_key}/v1"
        auth:
          kind: path
          placeholder: "{api_key}"
          token:
            val: "alchemy-secret"
      nownodes:
        rpc_url: "https://aptos.nownodes.io/v1"
        auth:
          kind: header
          name: api-key
          token:
            val: "nownodes-secret"
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with authenticated aptos providers should be valid");
        let aptos = config
            .foreign_chains
            .aptos
            .as_ref()
            .expect("aptos config should be present");
        assert_eq!(aptos.providers.len(), 2);
    }

    #[test]
    fn config_parsing__should_succeed_with_sui_section() {
        // Given
        let yaml = config_with_chains(
            r#"
  sui:
    timeout_sec: 30
    max_retries: 3
    providers:
      public:
        rpc_url: "https://fullnode.mainnet.sui.io"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with sui section should be valid");
        assert!(config.foreign_chains.sui.is_some());
    }

    #[test]
    fn config_parsing__should_succeed_with_fogo_section() {
        // Given
        let yaml = config_with_chains(
            r#"
  fogo:
    timeout_sec: 30
    max_retries: 3
    providers:
      public:
        rpc_url: "https://testnet.fogo.io"
        auth:
          kind: none
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with fogo section should be valid");
        assert!(config.foreign_chains.fogo.is_some());
    }

    #[test]
    fn config_parsing__should_succeed_with_sui_auth_providers() {
        // Given — gRPC providers authenticate via headers; one bearer token and one API key.
        let yaml = config_with_chains(
            r#"
  sui:
    timeout_sec: 30
    max_retries: 3
    providers:
      blockdaemon:
        rpc_url: "https://svc.blockdaemon.com"
        auth:
          kind: header
          name: Authorization
          scheme: Bearer
          token:
            val: "blockdaemon-secret"
      nownodes:
        rpc_url: "https://sui.nownodes.io"
        auth:
          kind: header
          name: api-key
          token:
            val: "nownodes-secret"
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config
            .validate()
            .expect("config with authenticated sui providers should be valid");
        let sui = config
            .foreign_chains
            .sui
            .as_ref()
            .expect("sui config should be present");
        assert_eq!(sui.providers.len(), 2);
    }

    #[test]
    fn config_validation__should_reject_sui_provider_with_path_auth() {
        // Given — path auth substitutes the token into the URL, which gRPC never sends.
        let yaml = config_with_chains(
            r#"
  sui:
    timeout_sec: 30
    max_retries: 3
    providers:
      keyinpath:
        rpc_url: "https://sui.example.com/{api_key}"
        auth:
          kind: path
          placeholder: "{api_key}"
          token:
            val: "secret"
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");
        let result = config.validate();

        // Then — the full error chain names the offending provider and the transport rule.
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("provider `keyinpath`"), "{error}");
        assert!(error.contains("support only header auth"), "{error}");
    }

    #[test]
    fn config_parsing__should_read_credentials_from_yaml() {
        // Given
        let yaml = config_with_chains(
            r#"
  credentials:
    alchemy:
      env: ALCHEMY_API_KEY
    quicknode:
      val: "quicknode-key"
      slug: "my-endpoint"
"#,
        );

        // When
        let config: ConfigFile =
            serde_yaml::from_str(&yaml).expect("yaml fixture should be correct");

        // Then
        config.validate().expect("credentials should be valid");
        let expected = BTreeMap::from([
            (
                "alchemy".to_string().into(),
                ProviderCredentials {
                    api_key: TokenConfig::Env {
                        env: "ALCHEMY_API_KEY".to_string(),
                    },
                    slug: None,
                },
            ),
            (
                "quicknode".to_string().into(),
                ProviderCredentials {
                    api_key: TokenConfig::Val {
                        val: "quicknode-key".to_string(),
                    },
                    slug: Some("my-endpoint".to_string()),
                },
            ),
        ]);
        assert_eq!(config.foreign_chains.credentials, expected);
    }

    #[test]
    fn config_parsing__should_round_trip_credentials_through_toml() {
        // Given
        let toml_input = r#"
rpc_preset = "testnet"

[credentials]
alchemy = { val = "alchemy-key" }
quicknode = { env = "QUICKNODE_API_KEY", slug = "my-endpoint" }
"#;

        // When
        let config: ForeignChainsConfig =
            toml::from_str(toml_input).expect("toml fixture should be correct");
        let parsed: ForeignChainsConfig =
            toml::from_str(&toml::to_string(&config).expect("config should serialize"))
                .expect("serialized config should parse");

        // Then
        assert_eq!(config.rpc_preset, Some(RpcPreset::Testnet));
        assert_eq!(config.credentials.len(), 2);
        assert_eq!(parsed, config);
    }

    #[test]
    fn config_parsing__should_reject_unknown_rpc_preset() {
        // Given
        let toml_input = "rpc_preset = \"not-a-preset\"\n";

        // When
        let result: Result<ForeignChainsConfig, _> = toml::from_str(toml_input);

        // Then
        assert_matches!(result, Err(_));
    }

    #[test]
    fn config_validation__should_reject_slug_that_is_not_a_host_label() {
        // Given
        let config = ForeignChainsConfig {
            credentials: BTreeMap::from([(
                "quicknode".to_string().into(),
                ProviderCredentials {
                    api_key: TokenConfig::Val {
                        val: "quicknode-key".to_string(),
                    },
                    slug: Some("evil.example.com/path".to_string()),
                },
            )]),
            ..Default::default()
        };

        // When
        let result = config.validate();

        // Then
        assert_matches!(result, Err(_));
    }

    #[test]
    fn chain_slot_mut__should_address_the_same_field_as_chain_slots() {
        // Given
        let chains: Vec<_> = ForeignChainsConfig::default()
            .chain_slots()
            .map(|(chain, _)| chain)
            .collect();

        for chain in chains {
            let mut config = ForeignChainsConfig::default();

            // When
            *config
                .chain_slot_mut(chain)
                .expect("every chain slot should be addressable") = Some(ForeignChainConfig {
                timeout_sec: NonZeroU64::new(30).unwrap(),
                max_retries: NonZeroU64::new(1).unwrap(),
                expected_network_fingerprint: None,
                providers: NonEmptyBTreeMap::new(
                    "only".to_string().into(),
                    ForeignChainProviderConfig {
                        rpc_url: "https://rpc.example.com".to_string(),
                        auth: AuthConfig::None,
                    },
                ),
            });

            // Then
            let configured: Vec<_> = config.into_iter().map(|(c, _)| c).collect();
            assert_eq!(configured, vec![chain]);
        }
    }

    /// Every chain is set, so a chain added later has to be listed here too.
    #[test]
    fn foreign_chains_config__should_key_every_chain_by_its_label() {
        // Given
        let section = || ForeignChainConfig {
            timeout_sec: NonZeroU64::new(30).unwrap(),
            max_retries: NonZeroU64::new(1).unwrap(),
            expected_network_fingerprint: None,
            providers: NonEmptyBTreeMap::new(
                "only".to_string().into(),
                ForeignChainProviderConfig {
                    rpc_url: "https://rpc.example.com".to_string(),
                    auth: AuthConfig::None,
                },
            ),
        };
        let config = ForeignChainsConfig {
            solana: Some(section()),
            bitcoin: Some(section()),
            ethereum: Some(section()),
            starknet: Some(section()),
            bnb: Some(section()),
            base: Some(section()),
            arbitrum: Some(section()),
            hyper_evm: Some(section()),
            polygon: Some(section()),
            aptos: Some(section()),
            sui: Some(section()),
            avalanche: Some(section()),
            adi: Some(section()),
            fogo: Some(section()),
            rpc_preset: None,
            credentials: BTreeMap::new(),
        };

        // When
        let serialized = serde_yaml::to_value(&config).expect("config should serialize");

        // Then
        let written_keys: BTreeSet<&str> = serialized
            .as_mapping()
            .expect("a chain map")
            .keys()
            .map(|key| key.as_str().expect("a chain key"))
            .collect();
        let labels: BTreeSet<&str> = config.into_iter().map(|(chain, _)| chain.label()).collect();
        assert_eq!(written_keys, labels);
    }

    #[test]
    fn chain_slots__should_pair_every_chain_with_its_section() {
        // Given
        let config = ForeignChainsConfig {
            bitcoin: Some(ForeignChainConfig {
                timeout_sec: NonZeroU64::new(30).unwrap(),
                max_retries: NonZeroU64::new(1).unwrap(),
                expected_network_fingerprint: None,
                providers: NonEmptyBTreeMap::new(
                    "only".to_string().into(),
                    ForeignChainProviderConfig {
                        rpc_url: "https://rpc.example.com".to_string(),
                        auth: AuthConfig::None,
                    },
                ),
            }),
            ..Default::default()
        };

        // When
        let slots: Vec<_> = config.chain_slots().collect();

        // Then
        let slots_when_empty = ForeignChainsConfig::default().chain_slots().count();
        assert_eq!(slots.len(), slots_when_empty);
        let distinct: BTreeSet<_> = slots.iter().map(|(chain, _)| *chain).collect();
        assert_eq!(distinct.len(), slots.len());
        let configured: Vec<_> = slots
            .iter()
            .filter_map(|(chain, section)| section.map(|_| *chain))
            .collect();
        assert_eq!(configured, vec![dtos::ForeignChain::Bitcoin]);
    }
}
