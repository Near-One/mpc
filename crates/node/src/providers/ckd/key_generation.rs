use crate::network::NetworkTaskChannel;
use crate::network::computation::MpcLeaderCentricComputation;
use crate::protocol::NamedProtocol;
use crate::providers::ckd::CKDProvider;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use threshold_signatures::DkgOutput;
use threshold_signatures::ReconstructionThreshold;
use threshold_signatures::confidential_key_derivation::BLS12381SHA256;
use threshold_signatures::participants::Participant;

impl CKDProvider {
    pub(super) async fn run_key_generation_client_internal(
        reconstruction_threshold: ReconstructionThreshold,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<DkgOutput<BLS12381SHA256>> {
        let key = KeyGenerationComputation {
            reconstruction_threshold,
        }
        .perform_leader_centric_computation(channel, std::time::Duration::from_mins(1))
        .await?;
        tracing::info!("CKD key generation completed");

        Ok(key)
    }
}

/// Runs the key generation protocol, returning the generated key and the DKG transcript hash.
/// This protocol is identical for the leader and the followers.
pub struct KeyGenerationComputation {
    reconstruction_threshold: ReconstructionThreshold,
}

impl NamedProtocol for KeyGenerationComputation {
    const NAME: &'static str = "CKD key generation";
}

#[async_trait::async_trait]
impl MpcLeaderCentricComputation<DkgOutput<BLS12381SHA256>> for KeyGenerationComputation {
    async fn compute(
        self,
        channel: &mut NetworkTaskChannel,
    ) -> anyhow::Result<DkgOutput<BLS12381SHA256>> {
        let cs_participants = channel
            .participants()
            .iter()
            .copied()
            .map(Participant::from)
            .collect::<Vec<_>>();
        let me = channel.my_participant_id();
        let protocol = threshold_signatures::keygen::<BLS12381SHA256, _, _>(
            &cs_participants,
            me.into(),
            self.reconstruction_threshold,
            UnwrapErr(SysRng),
        )?;
        Self::run(channel, protocol).await
    }

    fn leader_waits_for_success(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use crate::network;
    use crate::network::computation::MpcLeaderCentricComputation;
    use crate::network::wire_format::CKDTaskId;
    use crate::network::{MeshNetworkClient, NetworkTaskChannel};
    use crate::providers::ckd::key_generation::KeyGenerationComputation;
    use crate::tests;
    use crate::tracking::testing;
    use mpc_primitives::domain::DomainId;
    use near_mpc_contract_interface::types::{AttemptId, EpochId, KeyEventId};
    use std::sync::Arc;
    use threshold_signatures::DkgOutput;
    use threshold_signatures::ReconstructionThreshold;
    use threshold_signatures::frost_core::Group;
    use threshold_signatures::participants::Participant;
    use threshold_signatures::test_utils;
    use threshold_signatures::{ParticipantList, confidential_key_derivation as ckd};
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn ckd_test_key_generation() {
        testing::start_root_task_with_periodic_dump(async move {
            let participants_ids = tests::into_participant_ids(&test_utils::generate_participants(4));
            let results = network::testing::run_test_clients(
                participants_ids.clone(),
                run_keygen_client,
            )
            .await
            .unwrap();
            let hashes: Vec<_> = results.iter().map(|output| output.transcript_hash).collect();
            assert_eq!(hashes, vec![hashes[0]; hashes.len()]);
            let results: Vec<_> = results.into_iter().map(|output| output.keygen_output).collect();
            let mut msk = ckd::Scalar::from(0);
            let pk = results[0].public_key.to_element();
            let participants = participants_ids.clone().iter().map(|p|Participant::from(*p)).collect::<Vec<_>>();
            let participants_list = ParticipantList::new(&participants).unwrap();
            for (key, participant) in results.iter().zip(participants) {
                msk += key.private_share.to_scalar() * participants_list.lagrange::<ckd::BLS12381SHA256>(participant).unwrap();
                assert_eq!(pk, key.public_key.to_element());
            }
            assert_eq!(<ckd::BLS12381SHA256 as threshold_signatures::frost_core::Ciphersuite>::Group::generator() * msk, pk);
        })
        .await;
    }

    async fn run_keygen_client(
        client: Arc<MeshNetworkClient>,
        mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
    ) -> anyhow::Result<DkgOutput<ckd::BLS12381SHA256>> {
        let participant_id = client.my_participant_id();
        let all_participant_ids = client.all_participant_ids();
        // We'll have the first participant be the leader.
        let channel = if participant_id == all_participant_ids[0] {
            client.new_channel_for_task(
                CKDTaskId::KeyGeneration {
                    key_event: KeyEventId {
                        epoch_id: EpochId(42),
                        domain_id: DomainId::default(),
                        attempt_id: AttemptId(0),
                    },
                },
                client.all_participant_ids(),
            )?
        } else {
            channel_receiver
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("No channel"))?
        };
        let key = KeyGenerationComputation {
            reconstruction_threshold: ReconstructionThreshold::from(3),
        }
        .perform_leader_centric_computation(channel, std::time::Duration::from_mins(1))
        .await?;

        Ok(key)
    }
}
