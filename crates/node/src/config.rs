use crate::home_paths;
use crate::primitives::ParticipantId;
use mpc_node_config::ConfigFile;

use anyhow::Context;
use ed25519_dalek::{SigningKey, VerifyingKey};
use near_account_id::AccountId;
use rand::CryptoRng;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs, os::unix::fs::PermissionsExt, path::Path};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub(crate) mod start;

/// AES key that is zeroized on drop.
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(
    transparent,
    bound(
        serialize = "[u8; N]: Serialize",
        deserialize = "[u8; N]: Deserialize<'de>"
    )
)]
pub struct AesKey<const N: usize>([u8; N]);

pub type AesKey256 = AesKey<32>;
pub type AesKey128 = AesKey<16>;

impl<const N: usize> AesKey<N> {
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut key = Self([0; N]);
        rng.fill_bytes(&mut key.0);
        key
    }

    pub fn from_hex(hex_key: &str) -> anyhow::Result<Self> {
        let mut key = Self([0; N]);
        hex::decode_to_slice(hex_key, &mut key.0)
            .with_context(|| format!("Encryption key must be {N} hex-encoded bytes"))?;
        Ok(key)
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> From<[u8; N]> for AesKey<N> {
    fn from(key: [u8; N]) -> Self {
        Self(key)
    }
}

// Constant-time, so comparing keys does not leak through timing.
impl<const N: usize> PartialEq for AesKey<N> {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl<const N: usize> Eq for AesKey<N> {}

impl<const N: usize> std::fmt::Debug for AesKey<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AesKey(<redacted>)")
    }
}

/// Configuration about the MPC protocol. It can come from either the contract
/// on chain, or static offline config file.
#[derive(Debug, Clone)]
pub struct MpcConfig {
    pub my_participant_id: ParticipantId,
    pub participants: ParticipantsConfig,
}

impl MpcConfig {
    /// Finds the participant ID of the local node from the participants config
    /// and constructs the MpcConfig. Returns None if the local node is not
    /// found in the participants config.
    pub fn from_participants_with_near_account_id(
        participants: ParticipantsConfig,
        my_near_account_id: &AccountId,
        my_p2p_public_key: &ed25519_dalek::VerifyingKey,
    ) -> Option<Self> {
        let my_participant_id =
            participants.get_participant_id_by_node_id(my_near_account_id, my_p2p_public_key)?;
        Some(Self {
            my_participant_id,
            participants,
        })
    }

    /// When performing a key generation or key resharing protocol, someone has to create a channel.
    /// Don't confuse with Leader Centric Computations.
    pub fn is_leader_for_key_event(&self) -> bool {
        let my_participant_id = self.my_participant_id;
        let participant_with_lowest_id = self
            .participants
            .participants
            .iter()
            .map(|p| p.id)
            .min()
            .expect("Participants list should not be empty");
        my_participant_id == participant_with_lowest_id
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParticipantsConfig {
    /// The threshold for the MPC protocol.
    pub threshold: u64,
    pub participants: Vec<ParticipantInfo>,
}

#[cfg(test)]
impl ParticipantsConfig {
    pub fn change_participant_pk(
        &mut self,
        account_id: &AccountId,
        new_p2p_public_key: VerifyingKey,
    ) -> anyhow::Result<()> {
        if let Some(p_info) = self
            .participants
            .iter_mut()
            .find(|p_info| p_info.near_account_id == *account_id)
        {
            p_info.p2p_public_key = new_p2p_public_key;
        } else {
            anyhow::bail!("expected participant");
        }
        Ok(())
    }
}

/// Indicates whether a registered node is currently active or idle.
#[derive(PartialEq, Debug)]
pub enum NodeStatus {
    Active,
    Idle,
}

#[derive(Debug)]
/// Describes whether a participant is part of the contract and, if so, specifies a node status.
pub enum ParticipantStatus {
    Inactive,
    Active(NodeStatus),
}

impl ParticipantsConfig {
    /// Returns the participation status for the node of matching account_id and p2p public key.
    ///
    /// If the account_id exists in the participant list, returns
    /// [`ParticipantStatus::Active`] with either [`NodeStatus::Active`] if the
    /// stored P2P public key matches, or [`NodeStatus::Idle`] otherwise.
    /// Returns [`ParticipantStatus::Inactive`] if the account is not found.
    pub fn participant_status(
        &self,
        account_id: &AccountId,
        p2p_public_key: &VerifyingKey,
    ) -> ParticipantStatus {
        if let Some(participant_info) = self.get_info_by_account_id(account_id) {
            let status = if &participant_info.p2p_public_key == p2p_public_key {
                NodeStatus::Active
            } else {
                NodeStatus::Idle
            };
            ParticipantStatus::Active(status)
        } else {
            ParticipantStatus::Inactive
        }
    }

    pub fn get_info_by_account_id(&self, account_id: &AccountId) -> Option<&ParticipantInfo> {
        self.participants
            .iter()
            .find(|participant_info| participant_info.near_account_id == *account_id)
    }

    pub fn get_info(&self, id: ParticipantId) -> Option<&ParticipantInfo> {
        self.participants
            .iter()
            .find(|participant_info| participant_info.id == id)
    }

    pub fn get_participant_id(&self, account_id: &AccountId) -> Option<ParticipantId> {
        self.get_info_by_account_id(account_id)
            .map(|participant_info| participant_info.id)
    }

    pub fn get_participant_id_by_node_id(
        &self,
        account_id: &AccountId,
        p2p_public_key: &VerifyingKey,
    ) -> Option<ParticipantId> {
        if let Some(participant_info) = self.get_info_by_account_id(account_id)
            && &participant_info.p2p_public_key == p2p_public_key
        {
            return Some(participant_info.id);
        };
        None
    }

    pub fn participant_id_set(&self) -> BTreeSet<ParticipantId> {
        self.participants.iter().map(|p| p.id).collect()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParticipantInfo {
    pub id: ParticipantId,
    /// Address and port that this participant can be directly reached at.
    /// Used for the P2P communication. Communication happens over TCP.
    pub address: String,
    pub port: u16,
    /// Public key that corresponds to this P2P peer's private key.
    pub p2p_public_key: ed25519_dalek::VerifyingKey,
    pub near_account_id: AccountId,
}

#[derive(Clone)]
pub struct SecretsConfig {
    // Ed25519 keys. `near_crypto` API too rigid to store this exact enum type.
    // e.g. you can not call `public_key` on the `ED25519SecretKey` type.
    pub persistent_secrets: PersistentSecrets,
    pub local_storage_aes_key: AesKey128,
    pub backup_encryption_key: AesKey256,
}

/// Writes data to a file with owner-only permissions (0o600), even if the file
/// already exists with different permissions.
fn write_secret_file(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    durable_fs::write_file_durably_with_permissions(path, data, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to write secret file {}", path.display()))
}

pub fn generate_and_write_backup_encryption_key_to_disk(
    home_dir: &Path,
) -> anyhow::Result<AesKey256> {
    tracing::info!("generating encryption key");
    let key = AesKey256::generate(&mut rand::rng());
    let key_path = home_paths::backup_encryption_key_file(home_dir);
    let key_hex = Zeroizing::new(hex::encode(key.as_bytes()));
    write_secret_file(&key_path, key_hex.as_bytes())?;
    tracing::info!("wrote encryption key to disk {:?}", key_path);
    Ok(key)
}

impl SecretsConfig {
    pub fn from_parts(
        local_storage_aes_key_hex: &str,
        persistent_secrets: PersistentSecrets,
        backup_encryption_key: AesKey256,
    ) -> anyhow::Result<Self> {
        let local_storage_aes_key = AesKey::from_hex(local_storage_aes_key_hex)
            .context("invalid local storage aes key hex")?;
        Ok(Self {
            persistent_secrets,
            local_storage_aes_key,
            backup_encryption_key,
        })
    }
}

/// Secrets that are stored on disk. They are generated on the first run.
/// The idea is when using a TEE, it's safer to generate them inside enclave, rather than provide it
/// from outside.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct PersistentSecrets {
    #[serde(
        serialize_with = "serialize_signing_key",
        deserialize_with = "deserialize_signing_key"
    )]
    pub p2p_private_key: SigningKey,
    #[serde(
        serialize_with = "serialize_signing_key",
        deserialize_with = "deserialize_signing_key"
    )]
    pub near_signer_key: SigningKey,
}

impl PersistentSecrets {
    fn maybe_get_existing(home_dir: &Path) -> anyhow::Result<Option<PersistentSecrets>> {
        let file_path = home_paths::secrets_file(home_dir);
        let secrets = if file_path.exists() {
            let str = std::fs::read_to_string(&file_path)?;
            let secrets_file: PersistentSecrets = serde_json::from_str(&str)?;
            Some(secrets_file)
        } else {
            None
        };
        Ok(secrets)
    }

    fn gen_secrets_and_write_to_disk(home_dir: &Path) -> anyhow::Result<PersistentSecrets> {
        if !home_dir.exists() {
            std::fs::create_dir_all(home_dir)?;
        }

        let mut os_rng = UnwrapErr(SysRng);
        let p2p_secret = SigningKey::generate(&mut os_rng);
        let near_signer_key = SigningKey::generate(&mut os_rng);

        let secrets = PersistentSecrets {
            p2p_private_key: p2p_secret,
            near_signer_key,
        };
        let mut secrets_json = serde_json::to_value(&secrets)?;
        // TODO(#4911): stop writing this once rollback to a version that requires the field is no longer supported.
        secrets_json["near_responder_keys"] = serde_json::json!([]);

        let path = home_paths::secrets_file(home_dir);
        if path.exists() {
            anyhow::bail!("secrets.json already exists. Refusing to overwrite.");
        }
        write_secret_file(&path, &serde_json::to_vec(&secrets_json)?)?;
        tracing::debug!("p2p and near account key generated in {}", path.display());

        Ok(secrets)
    }

    pub fn generate_or_get_existing(home_dir: &Path) -> anyhow::Result<PersistentSecrets> {
        let secrets = match Self::maybe_get_existing(home_dir)? {
            Some(secrets) => {
                tracing::debug!("p2p and near account secret key already exists. Using existing.");
                secrets
            }
            _ => {
                tracing::debug!("p2p and near account secret key not found. Generating...");
                Self::gen_secrets_and_write_to_disk(home_dir)?
            }
        };

        Ok(secrets)
    }
}

const ED25519_PREFIX: &str = "ed25519";

fn serialize_signing_key<S>(key: &SigningKey, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let bytes = key.to_keypair_bytes(); // e.g., &[u8]
    let str = [ED25519_PREFIX, ":", &bs58::encode(bytes).into_string()].concat();
    serializer.serialize_str(&str)
}

fn deserialize_signing_key<'de, D>(deserializer: D) -> Result<SigningKey, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let str: String = serde::Deserialize::deserialize(deserializer)?;
    let Some((ED25519_PREFIX, encoded_key)) = &str.split_once(":") else {
        return Err(serde::de::Error::custom(format!(
            "Key must start with '{ED25519_PREFIX}:' prefix"
        )));
    };

    let bytes: [u8; 64] = bs58::decode(encoded_key)
        .into_vec()
        .map_err(serde::de::Error::custom)?
        .try_into()
        .map_err(|_| serde::de::Error::custom("Key pair bytes must be 64 bytes."))?;

    SigningKey::from_keypair_bytes(&bytes).map_err(serde::de::Error::custom)
}

pub(crate) fn load_config_file(home_dir: &Path) -> anyhow::Result<ConfigFile> {
    let config_path = home_dir.join("config.yaml");
    let config_string = fs::read_to_string(&config_path).context("failed to read config.yaml")?;
    ConfigFile::from_yaml(&config_string).context("failed to parse config.yaml")
}

#[cfg(feature = "network-hardship-simulation")]
pub fn load_listening_blocks_file(home_dir: &Path) -> anyhow::Result<bool> {
    let listen_blocks_file = home_dir.join("listen_blocks.flag");
    match fs::read_to_string(&listen_blocks_file) {
        Ok(content) => {
            let new_val = content.trim().eq_ignore_ascii_case("true");
            tracing::info!("flag file found, setting to {}", new_val);
            Ok(new_val)
        }
        Err(err) => Err(anyhow::anyhow!(
            "Could not find file {:?}: {}",
            listen_blocks_file,
            err
        )),
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
pub mod tests {
    use mpc_contract::primitives::test_utils;
    use rand::{
        Rng, RngExt, SeedableRng as _,
        distr::{Alphanumeric, Uniform},
        rngs::StdRng,
    };
    use rstest::rstest;
    use std::{
        assert_matches,
        net::{Ipv4Addr, SocketAddr},
    };

    use crate::providers::PublicKeyConversion;
    use tempfile::TempDir;

    use super::*;
    use mpc_node_config::ConfigFile;

    #[test]
    fn test_secret_gen() -> anyhow::Result<()> {
        let temp_dir = TempDir::new()?;
        let temp_dir_path = temp_dir.path();

        assert!(PersistentSecrets::maybe_get_existing(temp_dir_path)?.is_none());

        let expected_secrets = PersistentSecrets::generate_or_get_existing(temp_dir_path)?;

        let actual_secrets = PersistentSecrets::generate_or_get_existing(temp_dir_path)?;

        assert_eq!(
            actual_secrets.p2p_private_key,
            expected_secrets.p2p_private_key
        );
        assert_eq!(
            actual_secrets.near_signer_key,
            expected_secrets.near_signer_key
        );

        Ok(())
    }

    pub fn gen_account_id(rng: &mut impl RngExt) -> AccountId {
        let lower_case = Uniform::new_inclusive(b'a', b'z').unwrap();
        let random_string: String = rng
            .sample_iter(&lower_case)
            .take(12)
            .map(char::from)
            .collect();
        let account_id: String = format!("dummy.account.{}", random_string);
        account_id.parse().unwrap()
    }

    pub fn gen_participant(rng: &mut impl RngExt) -> ParticipantInfo {
        let near_account_id = gen_account_id(rng);
        let participant_id: u32 = rng.next_u32();
        let address: String = (0..16)
            .map(|_| char::from(rng.sample(Alphanumeric)))
            .collect();
        let p2p_public_key =
            VerifyingKey::from_near_sdk_public_key(&test_utils::bogus_ed25519_near_public_key(rng))
                .unwrap();
        let port: u16 = rng.random();
        ParticipantInfo {
            id: ParticipantId::from_raw(participant_id),
            address,
            port,
            p2p_public_key,
            near_account_id,
        }
    }

    #[test]
    fn test_participant_status() {
        let mut rng = StdRng::seed_from_u64(42);
        let participant = gen_participant(&mut rng);
        let non_participant = gen_participant(&mut rng);
        let bogus_config = ParticipantsConfig {
            threshold: 3,
            participants: vec![participant.clone()],
        };
        assert_matches!(
            bogus_config.participant_status(
                &non_participant.near_account_id,
                &participant.p2p_public_key
            ),
            ParticipantStatus::Inactive
        );
        assert_matches!(
            bogus_config
                .participant_status(&participant.near_account_id, &participant.p2p_public_key),
            ParticipantStatus::Active(NodeStatus::Active)
        );
        assert_matches!(
            bogus_config.participant_status(
                &participant.near_account_id,
                &non_participant.p2p_public_key
            ),
            ParticipantStatus::Active(NodeStatus::Idle)
        );
    }

    #[test]
    fn test_permanent_secrets_serialization() {
        let mut rng = StdRng::seed_from_u64(42);
        let secrets = PersistentSecrets {
            p2p_private_key: SigningKey::generate(&mut rng),
            near_signer_key: SigningKey::generate(&mut rng),
        };
        let secrets_str = serde_json::to_string(&secrets).unwrap();

        let secrets_copy = serde_json::from_str(&secrets_str).unwrap();

        assert_eq!(secrets, secrets_copy);
    }

    #[test]
    fn generate_or_get_existing__should_load_secrets_with_legacy_responder_keys() {
        // Given
        let temp_dir = TempDir::new().unwrap();
        let mut rng = StdRng::from_seed([1u8; 32]);
        let expected_secrets = PersistentSecrets {
            p2p_private_key: SigningKey::generate(&mut rng),
            near_signer_key: SigningKey::generate(&mut rng),
        };
        let mut legacy_secrets = serde_json::to_value(&expected_secrets).unwrap();
        legacy_secrets["near_responder_keys"] =
            serde_json::json!([legacy_secrets["near_signer_key"].clone()]);
        std::fs::write(
            home_paths::secrets_file(temp_dir.path()),
            serde_json::to_vec(&legacy_secrets).unwrap(),
        )
        .unwrap();

        // When
        let secrets = PersistentSecrets::generate_or_get_existing(temp_dir.path()).unwrap();

        // Then
        assert_eq!(secrets, expected_secrets);
    }

    #[test]
    fn generate_or_get_existing__should_write_empty_responder_keys_for_rollback_compatibility() {
        // Given
        let temp_dir = TempDir::new().unwrap();

        // When
        PersistentSecrets::generate_or_get_existing(temp_dir.path()).unwrap();

        // Then
        let written: serde_json::Value = serde_json::from_slice(
            &std::fs::read(home_paths::secrets_file(temp_dir.path())).unwrap(),
        )
        .unwrap();
        assert_eq!(written["near_responder_keys"], serde_json::json!([]));
    }

    #[test]
    fn config_file__should_ignore_legacy_responder_fields() {
        // Given
        let legacy_config = format!(
            "near_responder_account_id: sam.test.near\nnumber_of_responder_keys: 50{CONFIG_EXAMPLE}"
        );

        // When
        let config = ConfigFile::from_yaml(&legacy_config);

        // Then
        assert_eq!(
            config.unwrap(),
            ConfigFile::from_yaml(CONFIG_EXAMPLE).unwrap()
        );
    }

    /// A minimal valid ConfigFile YAML string using the current SocketAddr format.
    const CONFIG_EXAMPLE: &str = r#"
my_near_account_id: sam.test.near
web_ui: 127.0.0.1:8082
migration_web_ui: 127.0.0.1:8078
pprof_bind_address: 127.0.0.1:34002
triple:
  concurrency: 2
  desired_triples_to_buffer: 128
  timeout_sec: 120
  parallel_triple_generation_stagger_time_sec: 1
signature:
  timeout_sec: 60
indexer:
  validate_genesis: false
  sync_mode: Latest
  mpc_contract_id: mpc-contract.test.near
  finality: optimistic
ckd:
  timeout_sec: 60
cores: 4
"#;

    #[test]
    fn config_example_is_deserializable() {
        // given
        let config_string = CONFIG_EXAMPLE;

        // when
        let serialized_config = ConfigFile::from_yaml(config_string);

        // then
        assert_matches!(serialized_config, Ok(_));
    }

    #[test]
    fn old_web_ui_config_format_deserializes_to_socket_addr() {
        // given: config with old WebUIConfig format
        let old_format_config = CONFIG_EXAMPLE.replace(
            "web_ui: 127.0.0.1:8082",
            "web_ui:\n  host: 127.0.0.1\n  port: 8082",
        );

        // when
        let config = ConfigFile::from_yaml(&old_format_config).unwrap();

        // then
        assert_eq!(config.web_ui, SocketAddr::from((Ipv4Addr::LOCALHOST, 8082)));
    }

    #[test]
    fn socket_addr_fields_parse_correctly() {
        // given
        let config = ConfigFile::from_yaml(CONFIG_EXAMPLE).unwrap();

        // then
        assert_eq!(config.web_ui, SocketAddr::from((Ipv4Addr::LOCALHOST, 8082)));
        assert_eq!(
            config.migration_web_ui,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 8078))
        );
        assert_eq!(
            config.pprof_bind_address,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 34002))
        );
    }

    #[test]
    fn socket_addr_with_ipv4_unspecified() {
        // given: config using 0.0.0.0 addresses
        let config_str = CONFIG_EXAMPLE
            .replace("127.0.0.1:8082", "0.0.0.0:3000")
            .replace("127.0.0.1:8078", "0.0.0.0:3001")
            .replace("127.0.0.1:34002", "0.0.0.0:34002");

        // when
        let config = ConfigFile::from_yaml(&config_str).unwrap();

        // then
        assert_eq!(
            config.web_ui,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 3000))
        );
        assert_eq!(
            config.migration_web_ui,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 3001))
        );
    }

    #[test]
    fn mixed_old_and_new_format_deserializes() {
        // given: web_ui in new format, migration_web_ui in old format
        let mixed_config = r#"
my_near_account_id: sam.test.near
web_ui: 127.0.0.1:8082
migration_web_ui:
  host: 0.0.0.0
  port: 9090
pprof_bind_address: 127.0.0.1:34002
triple:
  concurrency: 2
  desired_triples_to_buffer: 128
  timeout_sec: 120
  parallel_triple_generation_stagger_time_sec: 1
signature:
  timeout_sec: 60
indexer:
  validate_genesis: false
  sync_mode: Latest
  mpc_contract_id: mpc-contract.test.near
  finality: optimistic
ckd:
  timeout_sec: 60
cores: 4
"#;

        // when
        let config = ConfigFile::from_yaml(mixed_config).unwrap();

        // then
        assert_eq!(config.web_ui, SocketAddr::from((Ipv4Addr::LOCALHOST, 8082)));
        assert_eq!(
            config.migration_web_ui,
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 9090))
        );
    }

    #[rstest]
    #[case::old_web_ui_format(CONFIG_EXAMPLE.replace(
        "web_ui: 127.0.0.1:8082",
        "web_ui:\n  host: 127.0.0.1\n  port: 8082",
    ))]
    #[case::legacy_indexer_concurrency(
        CONFIG_EXAMPLE.replace("indexer:\n", "indexer:\n  concurrency: 1\n")
    )]
    fn load_config_file__should_leave_the_file_unchanged(#[case] config_yaml: String) {
        // Given
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, &config_yaml).unwrap();

        // When
        load_config_file(dir.path()).unwrap();

        // Then
        assert_eq!(fs::read_to_string(&path).unwrap(), config_yaml);
    }

    #[test]
    fn aes_gcm_ciphers__should_zeroize_on_drop() {
        // Given
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

        // When / Then
        assert_zeroize_on_drop::<aes_gcm::Aes128Gcm>();
        assert_zeroize_on_drop::<aes_gcm::Aes256Gcm>();
    }

    #[test]
    fn aes_key__should_redact_debug_output() {
        // Given
        let key = AesKey256::from([0xAB; 32]);

        // When
        let debug = format!("{key:?}");

        // Then
        assert_eq!(debug, "AesKey(<redacted>)");
    }

    #[test]
    fn aes_key_generate__should_fill_key_from_rng() {
        // Given
        let seed = [7u8; 32];
        let mut expected = [0u8; 16];
        rand::rngs::StdRng::from_seed(seed).fill_bytes(&mut expected);

        // When
        let key = AesKey128::generate(&mut rand::rngs::StdRng::from_seed(seed));

        // Then
        assert_eq!(key.as_bytes(), &expected);
    }

    #[rstest]
    #[case::expected_length("ab".repeat(32), Some([0xAB; 32]))]
    #[case::too_short("ab".repeat(16), None)]
    #[case::too_long("ab".repeat(33), None)]
    #[case::not_hex("zz".repeat(32), None)]
    fn aes_key_from_hex__should_decode_only_keys_of_expected_length(
        #[case] hex_key: String,
        #[case] expected: Option<[u8; 32]>,
    ) {
        // When
        let key = AesKey256::from_hex(&hex_key).ok();

        // Then
        assert_eq!(key.map(|key| *key.as_bytes()), expected);
    }

    #[test]
    fn aes_key__should_serialize_like_a_byte_array() {
        // Given
        let bytes = [0xAB; 32];
        let key = AesKey256::from(bytes);

        // When
        let json = serde_json::to_string(&key).unwrap();

        // Then
        assert_eq!(json, serde_json::to_string(&bytes).unwrap());
        assert_eq!(serde_json::from_str::<AesKey256>(&json).unwrap(), key);
    }

    #[test]
    fn aes_key__should_reject_deserializing_wrong_length() {
        // Given
        let json = serde_json::to_string(&[0xAB_u8; 16]).unwrap();

        // When
        let result = serde_json::from_str::<AesKey256>(&json);

        // Then
        assert_matches!(result, Err(_));
    }
}
