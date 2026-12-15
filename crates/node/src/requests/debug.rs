use super::queue::{
    ComputationProgress, FilterLeaderCandidatesForRequest, PendingRequests, QueuedRequest,
    ReadLeaderCandidates,
};
use crate::primitives::ParticipantId;
use crate::types::Request;
use near_contract_transport::{BlockCount, BlockHeight};
use std::collections::{BinaryHeap, HashSet};
use std::fmt::Debug;
use std::fmt::Write;
use std::sync::{Arc, Mutex};

const NUM_COMPLETED_REQUESTS_TO_KEEP: usize = 100;

/// A completed request, kept for surfacing on the queue's debug
/// endpoint (`/debug/requests`).
pub(super) struct CompletedRequest {
    pub request: Request,
    pub progress: Arc<Mutex<ComputationProgress>>,
    pub indexed_block_height: BlockHeight,
    /// The block height at which the request was responded to successfully,
    /// as well as the delay in wall time observed from the indexer.
    pub completion_delay: Option<(BlockCount, near_time::Duration)>,
}

/// A buffer of completed requests, surfaced on the queue's debug
/// endpoint (`/debug/requests`). Keeps the most
/// recent [`NUM_COMPLETED_REQUESTS_TO_KEEP`] requests.
#[derive(Default)]
pub(super) struct CompletedRequests {
    /// Min-heap, so that the oldest requests are at the front to be removed.
    requests: BinaryHeap<CompletedRequest>,
}

impl PartialEq for CompletedRequest {
    fn eq(&self, other: &Self) -> bool {
        self.indexed_block_height == other.indexed_block_height
            && self.request.get_id() == other.request.get_id()
    }
}

impl Eq for CompletedRequest {}

impl PartialOrd for CompletedRequest {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CompletedRequest {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.indexed_block_height, self.request.get_id())
            .cmp(&(other.indexed_block_height, other.request.get_id()))
            // Reverse to invert max heap to min heap.
            .reverse()
    }
}

impl CompletedRequests {
    pub fn add_completed_request(&mut self, request: CompletedRequest) {
        self.requests.push(request);
        if self.requests.len() > NUM_COMPLETED_REQUESTS_TO_KEEP {
            self.requests.pop();
        }
    }
}

impl Debug for CompletedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (leader, attempts) = {
            let progress = self.progress.lock().unwrap();
            (progress.presumed_leader, progress.attempts)
        };
        write!(
            f,
            "  [completed] {:<17} blk {:>10} -> {:<24} id: {} rx: {:<44} tries: {:<2} leader: {:<2}",
            self.request.get_type(),
            self.indexed_block_height,
            self.completion_delay
                .map(|(delay_blocks, delay_time)| {
                    let duration_rounded_to_ms =
                        near_time::Duration::milliseconds(delay_time.whole_milliseconds() as i64);
                    format!(
                        "{:>10} (+{}, {})",
                        self.indexed_block_height + delay_blocks,
                        delay_blocks,
                        duration_rounded_to_ms,
                    )
                })
                .unwrap_or("?".to_string()),
            &self.request.get_id().to_string()[0..6],
            format!("{:?}", self.request.get_receipt_id()),
            attempts,
            leader.map(|x| x.to_string()).unwrap_or("?".to_string()),
        )
    }
}

impl QueuedRequest {
    fn debug_print(
        &self,
        clock: &near_time::Clock,
        me: ParticipantId,
        leader_candidates: &HashSet<ParticipantId>,
    ) -> String {
        let mut output = String::new();
        let current_leader = self.current_leader(leader_candidates);
        let presumed_leader = self.computation_progress.lock().unwrap().presumed_leader;
        write!(
            &mut output,
            "  {:>11} {:<17} blk {:>10} -> {:<24} id: {} rx: {:<44} tries: {:<2}",
            if current_leader == Some(me) || presumed_leader == Some(me) {
                "[leader]"
            } else {
                ""
            },
            self.request.get_type(),
            self.block_height,
            "?",
            &self.request.get_id().to_string()[0..6],
            format!("{:?}", self.request.get_receipt_id()),
            self.computation_progress.lock().unwrap().attempts,
        )
        .unwrap();
        if self.active_attempt.strong_count() > 0 {
            write!(&mut output, " computing").unwrap();
        } else {
            let last_response_submission = self
                .computation_progress
                .lock()
                .unwrap()
                .last_response_submission;
            if let Some(time) = last_response_submission {
                write!(
                    &mut output,
                    " responded: {}s",
                    clock.now().duration_since(time).as_secs()
                )
                .unwrap();
            }
        }
        write!(&mut output, " elect:").unwrap();
        for participant in self.leader_selection_order.iter() {
            if Some(*participant) == current_leader {
                write!(&mut output, " 🗸{}", participant).unwrap();
            } else {
                write!(&mut output, " ✗{}", participant).unwrap();
            }
        }
        output
    }
}

impl<LeaderReader, IndexerHeightReader> Debug for PendingRequests<LeaderReader, IndexerHeightReader>
where
    LeaderReader: ReadLeaderCandidates + Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut request_lines = Vec::new();

        let leader_candidates = self.leader_reader.read_leader_candidates();
        for request in self.requests.values() {
            let leader_candidates_for_request =
                leader_candidates.filter_leader_candidates_for_request(&request.request);
            let debug_line = request.debug_print(
                &self.clock,
                self.my_participant_id,
                &leader_candidates_for_request,
            );
            request_lines.push((request.block_height, request.request.get_id(), debug_line));
        }

        for completed in &self.recently_completed_requests.requests {
            let debug_line = format!("{:?}", completed);
            request_lines.push((
                completed.indexed_block_height,
                completed.request.get_id(),
                debug_line,
            ));
        }

        request_lines.sort_unstable_by_key(|(block_height, id, _)| (*block_height, *id));
        request_lines.reverse();

        write!(f, "{:?}", self.leader_reader)?;

        writeln!(f, "Recent requests:")?;
        for (_, _, debug_line) in request_lines {
            writeln!(f, "{}", debug_line)?;
        }

        Ok(())
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{BlockCount, BlockHeight, CompletedRequest, CompletedRequests};
    use crate::types::{CKDRequest, Request, SignatureRequest};
    use rand::{RngExt, SeedableRng, rngs::StdRng, seq::SliceRandom};

    #[test]
    fn completed_requests__should_keep_the_latest_ckd_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut completed = CompletedRequests::default();
        let mut indices = (0..200).collect::<Vec<_>>();
        indices.shuffle(&mut rng);

        // When
        for i in indices {
            completed.add_completed_request(CompletedRequest {
                request: Request::CKD(CKDRequest::with_random_ids(&mut rng)),
                progress: Default::default(),
                indexed_block_height: BlockHeight::new(i),
                completion_delay: if rng.random::<bool>() {
                    None
                } else {
                    Some((
                        BlockCount::new(rng.random::<u64>() % 100),
                        near_time::Duration::milliseconds(100),
                    ))
                },
            });
        }

        // Then
        let mut kept_indices = completed
            .requests
            .iter()
            .map(|r| r.indexed_block_height)
            .collect::<Vec<_>>();
        kept_indices.sort_unstable();
        assert_eq!(
            kept_indices,
            (100..200).map(BlockHeight::new).collect::<Vec<_>>()
        );
    }

    #[test]
    fn completed_requests__should_keep_the_latest_signature_requests() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut completed = CompletedRequests::default();
        let mut indices = (0..200).collect::<Vec<_>>();
        indices.shuffle(&mut rng);

        // When
        for i in indices {
            completed.add_completed_request(CompletedRequest {
                request: Request::Signature(SignatureRequest::with_random_ids(&mut rng)),
                progress: Default::default(),
                indexed_block_height: BlockHeight::new(i),
                completion_delay: if rng.random::<bool>() {
                    None
                } else {
                    Some((
                        BlockCount::new(rng.random::<u64>() % 100),
                        near_time::Duration::milliseconds(100),
                    ))
                },
            });
        }

        // Then
        let mut kept_indices = completed
            .requests
            .iter()
            .map(|r| r.indexed_block_height)
            .collect::<Vec<_>>();
        kept_indices.sort_unstable();
        assert_eq!(
            kept_indices,
            (100..200).map(BlockHeight::new).collect::<Vec<_>>()
        );
    }

    #[test]
    fn completed_requests__should_keep_the_latest_requests_across_request_types() {
        // Given
        let mut rng = StdRng::seed_from_u64(42);
        let mut completed = CompletedRequests::default();
        completed.add_completed_request(CompletedRequest {
            request: Request::CKD(CKDRequest::with_random_ids(&mut rng)),
            progress: Default::default(),
            indexed_block_height: BlockHeight::new(0),
            completion_delay: None,
        });

        // When
        for i in 1..=200 {
            completed.add_completed_request(CompletedRequest {
                request: Request::Signature(SignatureRequest::with_random_ids(&mut rng)),
                progress: Default::default(),
                indexed_block_height: BlockHeight::new(i),
                completion_delay: None,
            });
        }

        // Then
        let mut kept_heights = completed
            .requests
            .iter()
            .map(|r| r.indexed_block_height)
            .collect::<Vec<_>>();
        kept_heights.sort_unstable();
        assert_eq!(
            kept_heights,
            (101..=200).map(BlockHeight::new).collect::<Vec<_>>()
        );
    }
}
