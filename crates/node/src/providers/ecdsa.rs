pub mod key_generation;
pub mod key_resharing;
pub mod triple;

mod sign;

use crate::network::wire_format::{EcdsaTaskId, MpcTaskId};
use std::collections::HashMap;

pub use triple::TripleStorage;

use crate::assets::metrics::{self, TRIPLE_GAUGES};
use crate::config::{MpcConfig, ParticipantsConfig};
use crate::db::SecretDB;
use crate::metrics::tokio_task_metrics::ECDSA_TASK_MONITORS;
use crate::network::{MeshNetworkClient, NetworkTaskChannel};
use crate::primitives::ParticipantId;
use crate::providers::{DomainKeyshare, SignatureProvider};
use crate::storage::SignRequestStorage;
use crate::tracking;
use mpc_node_config::ConfigFile;

use crate::types::SignatureId;
use mpc_primitives::ReconstructionThreshold;
use mpc_primitives::domain::DomainId;
use near_time::Clock;
use std::sync::Arc;
use threshold_signatures::DkgOutput;
use threshold_signatures::ReconstructionThreshold as TSReconstructionThreshold;
use threshold_signatures::ecdsa::{KeygenOutput, Secp256K1Sha256, Signature};
use threshold_signatures::frost_secp256k1::VerifyingKey;
use threshold_signatures::frost_secp256k1::keys::SigningShare;
use zeroize::Zeroizing;

pub struct EcdsaSignatureProvider {
    config: Arc<ConfigFile>,
    mpc_config: Arc<MpcConfig>,
    client: Arc<MeshNetworkClient>,
    /// Triple stores indexed by signer-set size `t`. Populated at construction
    /// from the set of thresholds this node needs to serve — cait-sith triple
    /// generation always runs with exactly `t` parties, so the full set of
    /// `t`s is known up front and no on-demand creation is needed.
    triple_stores: HashMap<ReconstructionThreshold, Arc<TripleStorage>>,
    sign_request_store: Arc<SignRequestStorage>,
    keyshares: HashMap<DomainId, EcdsaKeyshare>,
}

pub(super) type EcdsaKeyshare = DomainKeyshare<Secp256K1Sha256>;

impl EcdsaSignatureProvider {
    pub fn new(
        config: Arc<ConfigFile>,
        mpc_config: Arc<MpcConfig>,
        client: Arc<MeshNetworkClient>,
        clock: Clock,
        db: Arc<SecretDB>,
        sign_request_store: Arc<SignRequestStorage>,
        keyshares: HashMap<DomainId, EcdsaKeyshare>,
    ) -> anyhow::Result<Self> {
        // cait-sith triple generation runs with exactly `t` parties, so keep one store per distinct reconstruction threshold.
        let mut triple_stores = HashMap::new();
        for t in triple::distinct_thresholds(keyshares.values().map(|d| d.reconstruction_threshold))
        {
            triple_stores.insert(
                t,
                Arc::new(TripleStorage::new(
                    clock.clone(),
                    db.clone(),
                    client.clone(),
                    t,
                )?),
            );
        }

        Ok(Self {
            config,
            mpc_config,
            client,
            triple_stores,
            sign_request_store,
            keyshares,
        })
    }

    pub(super) fn keyshare(&self, domain_id: DomainId) -> anyhow::Result<EcdsaKeyshare> {
        self.keyshares
            .get(&domain_id)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No keyshare for domain {:?}", domain_id))
    }

    /// Reports the owned-asset gauges of every triple store of this provider,
    /// labelled by their `t`.
    pub fn report_asset_metrics(&self) {
        for (t, store) in &self.triple_stores {
            metrics::report_store(&TRIPLE_GAUGES, t.value(), store);
        }
    }

    /// Returns the triple store for `t`, or an error if no store was
    /// configured for that threshold at construction (e.g., a peer initiated a
    /// follower protocol with an unexpected `t`).
    pub(super) fn triple_store_for_t(
        &self,
        reconstruction_threshold: ReconstructionThreshold,
    ) -> anyhow::Result<Arc<TripleStorage>> {
        self.triple_stores
            .get(&reconstruction_threshold)
            .cloned()
            .ok_or_else(|| {
                let mut configured: Vec<u64> =
                    self.triple_stores.keys().map(|t| t.value()).collect();
                configured.sort();
                anyhow::anyhow!(
                    "No triple store configured for t = {} (configured: {:?})",
                    reconstruction_threshold.value(),
                    configured,
                )
            })
    }

    pub(super) fn new_channel_for_task(
        &self,
        task_id: impl Into<MpcTaskId>,
        participants: Vec<ParticipantId>,
    ) -> anyhow::Result<NetworkTaskChannel> {
        self.client.new_channel_for_task(task_id, participants)
    }

    pub(super) fn my_participant_id(&self) -> ParticipantId {
        self.client.my_participant_id()
    }
}

impl SignatureProvider for EcdsaSignatureProvider {
    type PublicKey = VerifyingKey;
    type SecretShare = SigningShare;
    type DkgOutput = DkgOutput<Secp256K1Sha256>;
    type Signature = Signature;
    type TaskId = EcdsaTaskId;
    type RequestId = SignatureId;

    async fn make_signature(
        &self,
        id: SignatureId,
    ) -> anyhow::Result<(Self::Signature, Self::PublicKey)> {
        ECDSA_TASK_MONITORS
            .make_signature_leader
            .instrument(self.make_signature_leader(id))
            .await
    }

    async fn run_key_generation_client(
        reconstruction_threshold: TSReconstructionThreshold,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<Self::DkgOutput> {
        EcdsaSignatureProvider::run_key_generation_client_internal(
            reconstruction_threshold,
            channel,
        )
        .await
    }

    async fn run_key_resharing_client(
        new_reconstruction_threshold: TSReconstructionThreshold,
        old_reconstruction_threshold: TSReconstructionThreshold,
        my_share: Option<Zeroizing<SigningShare>>,
        public_key: VerifyingKey,
        old_participants: &ParticipantsConfig,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<Self::DkgOutput> {
        EcdsaSignatureProvider::run_key_resharing_client_internal(
            new_reconstruction_threshold,
            old_reconstruction_threshold,
            my_share,
            public_key,
            old_participants,
            channel,
        )
        .await
    }

    async fn process_channel(&self, channel: NetworkTaskChannel) -> anyhow::Result<()> {
        match channel.task_id() {
            MpcTaskId::EcdsaTaskId(task) => match task {
                EcdsaTaskId::KeyGeneration { .. } => {
                    anyhow::bail!("Key generation rejected in normal node operation");
                }
                EcdsaTaskId::KeyResharing { .. } => {
                    anyhow::bail!("Key resharing rejected in normal node operation");
                }
                EcdsaTaskId::ManyTriples { start, count } => {
                    ECDSA_TASK_MONITORS
                        .triple_generation_follower
                        .instrument(self.run_triple_generation_follower(channel, start, count))
                        .await?;
                }
                EcdsaTaskId::Signature {
                    id,
                    paired_triple_id,
                } => {
                    ECDSA_TASK_MONITORS
                        .make_signature_follower
                        .instrument(self.make_signature_follower(
                            channel,
                            id.into(),
                            paired_triple_id,
                        ))
                        .await?;
                }
            },

            _ => anyhow::bail!(
                "ecdsa task handler: received unexpected task id: {:?}",
                channel.task_id()
            ),
        }
        Ok(())
    }

    async fn spawn_background_tasks(self: Arc<Self>) -> anyhow::Result<()> {
        // One triple generator per distinct `t` this node serves; cait-sith
        // triples are generated with exactly `t` parties, so each store is fed
        // by a generator running at its own threshold.
        let mut generate_triples = Vec::new();
        for (&t, triple_store) in &self.triple_stores {
            let reconstruction_threshold_usize: usize = t.value().try_into()?;
            let reconstruction_threshold_bound =
                TSReconstructionThreshold::from(reconstruction_threshold_usize);
            generate_triples.push(tracking::spawn(
                &format!("generate triples for t={}", t.value()),
                Self::run_background_triple_generation(
                    self.client.clone(),
                    self.mpc_config.clone(),
                    self.config.triple.clone().into(),
                    triple_store.clone(),
                    reconstruction_threshold_bound,
                ),
            ));
        }

        for Err(join_error) in futures::future::join_all(generate_triples).await {
            tracing::error!(
                "ecdsa background triple generation task ended unexpectedly: {join_error}"
            );
        }

        Ok(())
    }
}
