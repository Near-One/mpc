mod key_generation;
mod key_resharing;
mod sign;

use crate::config::{MpcConfig, ParticipantsConfig};
use crate::metrics::tokio_task_metrics::EDDSA_TASK_MONITORS;
use crate::network::wire_format::{EddsaTaskId, MpcTaskId};
use crate::network::{MeshNetworkClient, NetworkTaskChannel};
use crate::providers::DomainKeyshare;
#[cfg(test)]
use crate::providers::PublicKeyConversion;
use crate::providers::SignatureProvider;
use crate::storage::SignRequestStorage;
use crate::types::SignatureId;
#[cfg(test)]
use anyhow::Context;
use mpc_node_config::ConfigFile;
use mpc_primitives::domain::DomainId;
#[cfg(test)]
use near_mpc_contract_interface::types::Ed25519PublicKey;
use std::collections::HashMap;
use std::sync::Arc;
use threshold_signatures::DkgOutput;
use threshold_signatures::ReconstructionThreshold as TSReconstructionThreshold;
use threshold_signatures::frost::eddsa::Ed25519Sha512;
use threshold_signatures::frost_ed25519::keys::SigningShare;
use threshold_signatures::frost_ed25519::{Signature, VerifyingKey};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct EddsaSignatureProvider {
    config: Arc<ConfigFile>,
    mpc_config: Arc<MpcConfig>,
    client: Arc<MeshNetworkClient>,
    sign_request_store: Arc<SignRequestStorage>,
    keyshares: HashMap<DomainId, EddsaKeyshare>,
}

pub(super) type EddsaKeyshare = DomainKeyshare<Ed25519Sha512>;

impl EddsaSignatureProvider {
    pub fn new(
        config: Arc<ConfigFile>,
        mpc_config: Arc<MpcConfig>,
        client: Arc<MeshNetworkClient>,
        sign_request_store: Arc<SignRequestStorage>,
        keyshares: HashMap<DomainId, EddsaKeyshare>,
    ) -> Self {
        Self {
            config,
            mpc_config,
            client,
            sign_request_store,
            keyshares,
        }
    }

    pub(super) fn keyshare(&self, domain_id: DomainId) -> anyhow::Result<EddsaKeyshare> {
        self.keyshares
            .get(&domain_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No keyshare for domain {:?}", domain_id))
    }
}

impl SignatureProvider for EddsaSignatureProvider {
    type PublicKey = VerifyingKey;
    type SecretShare = SigningShare;
    type DkgOutput = DkgOutput<Ed25519Sha512>;
    type Signature = Signature;
    type TaskId = EddsaTaskId;
    type RequestId = SignatureId;

    async fn make_signature(
        &self,
        id: SignatureId,
    ) -> anyhow::Result<(Self::Signature, Self::PublicKey)> {
        EDDSA_TASK_MONITORS
            .make_signature_leader
            .instrument(self.make_signature_leader(id))
            .await
    }

    async fn run_key_generation_client(
        reconstruction_threshold: TSReconstructionThreshold,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<Self::DkgOutput> {
        Self::run_key_generation_client_internal(reconstruction_threshold, channel).await
    }

    async fn run_key_resharing_client(
        new_reconstruction_threshold: TSReconstructionThreshold,
        old_reconstruction_threshold: TSReconstructionThreshold,
        key_share: Option<Zeroizing<SigningShare>>,
        public_key: VerifyingKey,
        old_participants: &ParticipantsConfig,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<Self::DkgOutput> {
        Self::run_key_resharing_client_internal(
            new_reconstruction_threshold,
            old_reconstruction_threshold,
            key_share,
            public_key,
            old_participants,
            channel,
        )
        .await
    }

    async fn process_channel(&self, channel: NetworkTaskChannel) -> anyhow::Result<()> {
        match channel.task_id() {
            MpcTaskId::EddsaTaskId(task) => match task {
                EddsaTaskId::KeyGeneration { .. } => {
                    anyhow::bail!("Key generation rejected in normal node operation");
                }
                EddsaTaskId::KeyResharing { .. } => {
                    anyhow::bail!("Key resharing rejected in normal node operation");
                }
                EddsaTaskId::Signature { id } => {
                    EDDSA_TASK_MONITORS
                        .make_signature_follower
                        .instrument(self.make_signature_follower(channel, id.into()))
                        .await?;
                }
            },
            _ => anyhow::bail!(
                "eddsa task handler: received unexpected task id: {:?}",
                channel.task_id()
            ),
        }

        Ok(())
    }

    async fn spawn_background_tasks(self: Arc<Self>) -> anyhow::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
impl PublicKeyConversion for VerifyingKey {
    fn to_near_sdk_public_key(&self) -> anyhow::Result<near_sdk::PublicKey> {
        let data = self.serialize()?;
        let data: [u8; 32] = data
            .try_into()
            .or_else(|_| anyhow::bail!("Serialized public key is not 32 bytes."))?;
        Ok(near_sdk::PublicKey::from(Ed25519PublicKey::from(data)))
    }

    fn from_near_sdk_public_key(public_key: &near_sdk::PublicKey) -> anyhow::Result<Self> {
        let ed25519_pk = Ed25519PublicKey::try_from(public_key)
            .map_err(|_| anyhow::anyhow!("Not an ed25519 public key"))?;
        VerifyingKey::deserialize(ed25519_pk.as_ref())
            .context("Failed to convert SDK public key to frost_ed25519::VerifyingKey")
    }
}

#[cfg(test)]
impl PublicKeyConversion for ed25519_dalek::VerifyingKey {
    fn to_near_sdk_public_key(&self) -> anyhow::Result<near_sdk::PublicKey> {
        Ok(near_sdk::PublicKey::from(Ed25519PublicKey::from(self)))
    }

    fn from_near_sdk_public_key(public_key: &near_sdk::PublicKey) -> anyhow::Result<Self> {
        let ed25519_pk = Ed25519PublicKey::try_from(public_key)
            .map_err(|_| anyhow::anyhow!("Not an ed25519 public key"))?;
        ed25519_dalek::VerifyingKey::try_from(&ed25519_pk)
            .map_err(|_| anyhow::anyhow!("Failed to convert to ed25519_dalek::VerifyingKey"))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use rand::SeedableRng as _;
    use threshold_signatures::frost_ed25519::{Ed25519Sha512, VerifyingKey};
    use threshold_signatures::test_utils;

    use crate::providers::PublicKeyConversion;
    #[test]
    fn check_pubkey_conversion_to_sdk() -> anyhow::Result<()> {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let x = test_utils::run_keygen::<Ed25519Sha512, _>(
            &test_utils::generate_participants_with_random_ids(4, &mut rng),
            3,
            &mut rng,
        )
        .into_iter()
        .next()
        .unwrap()
        .1;
        let _ = x.public_key.to_near_sdk_public_key().unwrap();
        Ok(())
    }

    #[test]
    fn check_pubkey_conversion_from_sdk() -> anyhow::Result<()> {
        let near_sdk =
            near_sdk::PublicKey::from_str("ed25519:6E8sCci9badyRkXb3JoRpBj5p8C6Tw41ELDZoiihKEtp")?;
        let _ = VerifyingKey::from_near_sdk_public_key(&near_sdk)?;
        Ok(())
    }
}
