use crate::config::ParticipantsConfig;
use crate::network::NetworkTaskChannel;
use crate::network::computation::MpcLeaderCentricComputation;
use crate::primitives::ParticipantId;
use crate::protocol::NamedProtocol;
use crate::providers::ckd::CKDProvider;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use threshold_signatures::DkgOutput;
use threshold_signatures::ReconstructionThreshold;
use threshold_signatures::confidential_key_derivation::SigningShare;
use threshold_signatures::confidential_key_derivation::{BLS12381SHA256, VerifyingKey};
use threshold_signatures::participants::Participant;
use zeroize::Zeroizing;

impl CKDProvider {
    pub(super) async fn run_key_resharing_client_internal(
        new_reconstruction_threshold: ReconstructionThreshold,
        old_reconstruction_threshold: ReconstructionThreshold,
        my_share: Option<Zeroizing<SigningShare>>,
        public_key: VerifyingKey,
        old_participants: &ParticipantsConfig,
        channel: NetworkTaskChannel,
    ) -> anyhow::Result<DkgOutput<BLS12381SHA256>> {
        let new_keyshare = KeyResharingComputation {
            reconstruction_threshold: new_reconstruction_threshold,
            old_participants: old_participants.participants.iter().map(|p| p.id).collect(),
            old_reconstruction_threshold,
            my_share,
            public_key,
        }
        .perform_leader_centric_computation(channel, std::time::Duration::from_mins(1))
        .await?;
        tracing::info!("Key resharing completed");

        anyhow::ensure!(
            new_keyshare.keygen_output.public_key == public_key,
            "Public key should not change after key resharing"
        );

        Ok(new_keyshare)
    }
}

/// Runs the key resharing protocol.
/// This protocol is identical for the leader and the followers.
/// When the set of old participants is the same as the set of new participants
/// then this is equivalent to "key refreshing".
/// This function would not succeed if:
///     - the number of participants common between old and new is smaller than
///       the old threshold; or
///     - the threshold is larger than the number of participants.
pub struct KeyResharingComputation {
    reconstruction_threshold: ReconstructionThreshold,
    old_participants: Vec<ParticipantId>,
    old_reconstruction_threshold: ReconstructionThreshold,
    my_share: Option<Zeroizing<SigningShare>>,
    public_key: VerifyingKey,
}

impl NamedProtocol for KeyResharingComputation {
    const NAME: &'static str = "CKD key resharing";
}

#[async_trait::async_trait]
impl MpcLeaderCentricComputation<DkgOutput<BLS12381SHA256>> for KeyResharingComputation {
    async fn compute(
        self,
        channel: &mut NetworkTaskChannel,
    ) -> anyhow::Result<DkgOutput<BLS12381SHA256>> {
        let me = channel.my_participant_id();
        let new_participants = channel
            .participants()
            .iter()
            .copied()
            .map(Participant::from)
            .collect::<Vec<_>>();

        let old_participants = self
            .old_participants
            .into_iter()
            .map(Participant::from)
            .collect::<Vec<_>>();

        let protocol = threshold_signatures::reshare::<BLS12381SHA256, _, _, _>(
            &old_participants,
            self.old_reconstruction_threshold,
            self.my_share,
            self.public_key,
            &new_participants,
            self.reconstruction_threshold,
            me.into(),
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
    use crate::primitives::ParticipantId;
    use crate::providers::ckd::key_resharing::KeyResharingComputation;
    use crate::tests;
    use crate::tracking::testing;
    use mpc_primitives::domain::DomainId;
    use near_mpc_contract_interface::types::{AttemptId, EpochId, KeyEventId};
    use rand::{RngExt as _, SeedableRng as _};
    use std::sync::Arc;
    use threshold_signatures::ReconstructionThreshold;
    use threshold_signatures::confidential_key_derivation::BLS12381SHA256;
    use threshold_signatures::frost_core::Group;
    use threshold_signatures::participants::Participant;
    use threshold_signatures::test_utils;
    use threshold_signatures::{ParticipantList, confidential_key_derivation as ckd};
    use tokio::sync::mpsc;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn test_key_resharing() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        const NUM_PARTICIPANTS: usize = 4;
        const RECONSTRUCTION_THRESHOLD: usize = 3;
        let reconstruction_threshold = ReconstructionThreshold::from(RECONSTRUCTION_THRESHOLD);
        let participants =
            test_utils::generate_participants_with_random_ids(NUM_PARTICIPANTS, &mut rng);
        let keygens: std::collections::HashMap<_, _> = test_utils::run_keygen::<BLS12381SHA256, _>(
            &participants,
            reconstruction_threshold,
            &mut rng,
        )
        .into_iter()
        .collect();
        let old_participants = tests::into_participant_ids(&participants);
        let mut new_participants = tests::into_participant_ids(&participants);
        new_participants.push(ParticipantId::from_raw(rng.random()));

        let key_resharing_client_runner =
            move |client: Arc<MeshNetworkClient>,
                  mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>| {
                let client = client.clone();
                let participant_id = client.my_participant_id();
                let all_participant_ids = client.all_participant_ids();
                let keyshare = keygens.get(&participant_id.into()).map(|k| k.private_share);
                let pubkey = keygens.iter().next().unwrap().1.clone().public_key;
                let old_participants = old_participants.clone();
                let key_id = KeyEventId {
                    epoch_id: EpochId(42),
                    domain_id: DomainId(0),
                    attempt_id: AttemptId(0),
                };
                async move {
                    // We'll have the first participant be the leader.
                    let channel = if participant_id == all_participant_ids[0] {
                        client.new_channel_for_task(
                            CKDTaskId::KeyResharing { key_event: key_id },
                            client.all_participant_ids(),
                        )?
                    } else {
                        channel_receiver
                            .recv()
                            .await
                            .ok_or_else(|| anyhow::anyhow!("No channel"))?
                    };
                    let key = KeyResharingComputation {
                        reconstruction_threshold,
                        old_participants,
                        old_reconstruction_threshold: reconstruction_threshold,
                        my_share: keyshare.map(Zeroizing::new),
                        public_key: pubkey,
                    }
                    .perform_leader_centric_computation(channel, std::time::Duration::from_mins(1))
                    .await?;
                    anyhow::Ok(key.keygen_output)
                }
            };

        testing::start_root_task_with_periodic_dump(async move {
            let results = network::testing::run_test_clients(new_participants.clone(), key_resharing_client_runner)
                .await
                .unwrap();
            let mut msk = ckd::Scalar::from(0);
            let pk = results[0].public_key.to_element();
            let participants = new_participants.clone().iter().map(|p|Participant::from(*p)).collect::<Vec<_>>();
            let participants_list = ParticipantList::new(&participants).unwrap();
            for (key, participant) in results.iter().zip(participants) {
                msk += key.private_share.to_scalar() * participants_list.lagrange::<ckd::BLS12381SHA256>(participant).unwrap();
                assert_eq!(pk, key.public_key.to_element());
            }
            assert_eq!(<ckd::BLS12381SHA256 as threshold_signatures::frost_core::Ciphersuite>::Group::generator() * msk, pk);
        })
        .await;
    }
}
