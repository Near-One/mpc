use crate::foreign_chain_policy::SupportersByForeignChain;
use crate::primitives::ParticipantId;
use crate::requests::queue::FilterLeaderCandidatesForRequest;
use crate::types::Request;
use near_mpc_contract_interface::types as dtos;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug)]
pub(crate) struct LeaderCandidates {
    pub(super) leader_candidates: HashSet<ParticipantId>,
    pub(super) supporters_by_foreign_chain: SupportersByForeignChain,
    pub(super) signing_thresholds: BTreeMap<dtos::DomainId, dtos::SigningThreshold>,
}

impl FilterLeaderCandidatesForRequest for LeaderCandidates {
    fn filter_leader_candidates_for_request(&self, request: &Request) -> HashSet<ParticipantId> {
        match request.get_foreign_chain() {
            Some(chain) => self.leader_candidates_for(chain, request.get_domain_id()),
            None => self.leader_candidates.clone(),
        }
    }
}

impl LeaderCandidates {
    /// Returns an empty set if fewer of [`Self::leader_candidates`] support `chain` than the
    /// signing threshold of `domain_id`: an attempt would find no chain-compatible triple pair.
    fn leader_candidates_for(
        &self,
        chain: dtos::ForeignChain,
        domain_id: dtos::DomainId,
    ) -> HashSet<ParticipantId> {
        let leader_candidates_for_chain = match self.supporters_by_foreign_chain.get(&chain) {
            Some(supporters) => supporters & &self.leader_candidates,
            None => return HashSet::new(),
        };
        match self.signing_thresholds.get(&domain_id) {
            None => {
                tracing::error!(
                    ?chain,
                    ?domain_id,
                    "request for a domain that is not in the running state, this should never happen"
                );
                HashSet::new()
            }
            Some(signing_threshold) => {
                let leader_candidate_count =
                    dtos::ParticipantCount::from_len(leader_candidates_for_chain.len());
                if signing_threshold.is_met_by(leader_candidate_count) {
                    leader_candidates_for_chain
                } else {
                    HashSet::new()
                }
            }
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::foreign_chain_policy::SupportersByForeignChain;
    use crate::network::liveness::testing::MockLivenessReader;
    use crate::requests::leader_selection::LeaderCandidateReader;
    use crate::requests::leader_selection::test_utils::{
        self, ALL_PARTICIPANTS, DOMAIN_ID, ME, PEERS,
    };
    use crate::requests::queue::{FilterLeaderCandidatesForRequest, ReadLeaderCandidates};
    use crate::types::{Request, VerifyForeignTxRequest};
    use near_mpc_contract_interface::types as dtos;
    use rstest::rstest;
    use std::collections::BTreeMap;
    use tokio::sync::watch;

    #[rstest]
    #[case::chain_without_supporters(SupportersByForeignChain::new(), 1, &[1], &[])]
    #[case::supporters_partly_eligible(bitcoin_supporters(&[1, 2]), 1, &[1], &[1])]
    #[case::eligible_supporters_below_quorum(bitcoin_supporters(&[1, 2, 3]), 2, &[1], &[])]
    #[case::eligible_supporters_reach_quorum(bitcoin_supporters(&[1, 2, 3]), 2, &[1, 2], &[1, 2])]
    fn filter_leader_candidates_for_request__should_return_eligible_supporters_only_if_they_reach_quorum(
        #[case] supporters: SupportersByForeignChain,
        #[case] quorum: u64,
        #[case] connected_peers: &[u32],
        #[case] expected: &[u32],
    ) {
        // Given
        let (_supporters_sender, supporters) = watch::channel(supporters);
        let reader = test_utils::reader_connected_to(connected_peers, supporters, quorum);

        // When
        let leader_candidates = reader
            .read_leader_candidates()
            .filter_leader_candidates_for_request(&bitcoin_verify_foreign_tx_request(DOMAIN_ID));

        // Then
        assert_eq!(leader_candidates, test_utils::participant_set(expected));
    }

    #[rstest]
    #[case::domain_requiring_two_signers(DOMAIN_ID, &[1, 2])]
    #[case::domain_requiring_three_signers(dtos::DomainId(1), &[])]
    #[case::domain_without_signing_threshold(dtos::DomainId(2), &[])]
    fn filter_leader_candidates_for_request__should_apply_the_signing_threshold_of_the_request_domain(
        #[case] domain_id: dtos::DomainId,
        #[case] expected: &[u32],
    ) {
        // Given
        let (_supporters_sender, supporters) = watch::channel(bitcoin_supporters(&[1, 2, 3]));
        let reader = LeaderCandidateReader::new(
            ALL_PARTICIPANTS.to_vec(),
            MockLivenessReader::new(ME, &[PEERS[0], PEERS[1]]),
            supporters,
            BTreeMap::from([
                (DOMAIN_ID, dtos::SigningThreshold::new(2)),
                (dtos::DomainId(1), dtos::SigningThreshold::new(3)),
            ]),
        );
        let request = bitcoin_verify_foreign_tx_request(domain_id);

        // When
        let leader_candidates = reader
            .read_leader_candidates()
            .filter_leader_candidates_for_request(&request);

        // Then
        assert_eq!(leader_candidates, test_utils::participant_set(expected));
    }

    #[test]
    fn filter_leader_candidates_for_request__should_pick_up_republished_supporters() {
        // Given
        let (supporters_sender, supporters) = watch::channel(SupportersByForeignChain::new());
        let reader = test_utils::reader_connected_to(&[1], supporters, 1);
        assert!(
            reader
                .read_leader_candidates()
                .filter_leader_candidates_for_request(&bitcoin_verify_foreign_tx_request(DOMAIN_ID))
                .is_empty()
        );

        // When
        supporters_sender.send(bitcoin_supporters(&[0])).unwrap();
        let leader_candidates = reader
            .read_leader_candidates()
            .filter_leader_candidates_for_request(&bitcoin_verify_foreign_tx_request(DOMAIN_ID));

        // Then
        assert_eq!(leader_candidates, test_utils::participant_set(&[0]));
    }

    fn bitcoin_supporters(ids: &[u32]) -> SupportersByForeignChain {
        SupportersByForeignChain::from([(
            dtos::ForeignChain::Bitcoin,
            test_utils::participant_set(ids),
        )])
    }

    fn bitcoin_verify_foreign_tx_request(domain_id: dtos::DomainId) -> Request {
        Request::VerifyForeignTx(VerifyForeignTxRequest {
            id: near_indexer_primitives::CryptoHash([1; 32]).into(),
            receipt_id: near_indexer_primitives::CryptoHash([2; 32]),
            request: dtos::ForeignChainRpcRequest::Bitcoin(dtos::BitcoinRpcRequest {
                tx_id: dtos::BitcoinTxId([3; 32]),
                confirmations: 2.into(),
                extractors: [dtos::BitcoinExtractor::BlockHash].into(),
            }),
            payload_version: dtos::ForeignTxPayloadVersion::V1,
            expected_payload_hash: None,
            timestamp_nanosec: 0,
            domain_id,
        })
    }
}
