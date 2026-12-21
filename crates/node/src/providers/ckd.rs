mod key_generation;
mod key_resharing;
mod sign;

use crate::network::wire_format::{CKDTaskId, MpcTaskId};
use std::{collections::HashMap, sync::Arc};

use mpc_primitives::domain::DomainId;
use threshold_signatures::DkgOutput;
use threshold_signatures::confidential_key_derivation::{
    BLS12381SHA256, ElementG1, SigningShare, VerifyingKey,
};

use threshold_signatures::ReconstructionThreshold as TSReconstructionThreshold;

use mpc_node_config::ConfigFile;
use zeroize::Zeroizing;

use crate::{
    config::{MpcConfig, ParticipantsConfig},
    network::{MeshNetworkClient, NetworkTaskChannel},
    providers::{DomainKeyshare, SignatureProvider},
    storage::CKDRequestStorage,
    types::CKDId,
};

#[derive(Clone)]
pub struct CKDProvider {
    config: Arc<ConfigFile>,
    mpc_config: Arc<MpcConfig>,
    client: Arc<MeshNetworkClient>,
    ckd_request_store: Arc<CKDRequestStorage>,
    keyshares: HashMap<DomainId, CkdKeyshare>,
}

pub(super) type CkdKeyshare = DomainKeyshare<BLS12381SHA256>;

impl CKDProvider {
    pub fn new(
        config: Arc<ConfigFile>,
        mpc_config: Arc<MpcConfig>,
        client: Arc<MeshNetworkClient>,
        ckd_request_store: Arc<CKDRequestStorage>,
        keyshares: HashMap<DomainId, CkdKeyshare>,
    ) -> Self {
        Self {
            config,
            mpc_config,
            client,
            ckd_request_store,
            keyshares,
        }
    }

    pub(super) fn keyshare(&self, domain_id: DomainId) -> anyhow::Result<CkdKeyshare> {
        self.keyshares
            .get(&domain_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No keyshare for domain {:?}", domain_id))
    }
}

impl SignatureProvider for CKDProvider {
    type PublicKey = VerifyingKey;
    type SecretShare = SigningShare;
    type DkgOutput = DkgOutput<BLS12381SHA256>;
    type Signature = (ElementG1, ElementG1);
    type TaskId = CKDTaskId;
    type RequestId = CKDId;

    async fn make_signature(
        &self,
        id: CKDId,
    ) -> anyhow::Result<(Self::Signature, Self::PublicKey)> {
        self.make_ckd_leader(id).await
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
            MpcTaskId::CKDTaskId(task) => match task {
                CKDTaskId::KeyGeneration { .. } => {
                    anyhow::bail!("Key generation rejected in normal node operation");
                }
                CKDTaskId::KeyResharing { .. } => {
                    anyhow::bail!("Key resharing rejected in normal node operation");
                }
                CKDTaskId::Ckd { id } => {
                    self.make_ckd_follower(channel, id.into()).await?;
                }
            },
            _ => anyhow::bail!(
                "ckd task handler: received unexpected task id: {:?}",
                channel.task_id()
            ),
        }

        Ok(())
    }

    async fn spawn_background_tasks(self: Arc<Self>) -> anyhow::Result<()> {
        Ok(())
    }
}
