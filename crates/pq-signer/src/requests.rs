//! Finds signature requests in the blocks of the signer's NEAR node, like the MPC nodes do.

use std::collections::VecDeque;

use anyhow::Context as _;
use chain_gateway::event_subscriber::{
    block_events::{BlockUpdate, EventData},
    subscriber::{BlockEventSubscription, BlockEventSubscriptions},
};
use near_account_id::AccountId;
use near_contract_transport::{BlockCount, BlockHeight};
use pq_signer_interface::SignatureRequest;
use tokio::{
    sync::mpsc::{Receiver, error::TryRecvError},
    time::{Duration, Instant},
};

/// Requests expire after as many blocks as in the MPC network. Their callers may repeat them then.
const REQUEST_EXPIRATION_BLOCKS: BlockCount = BlockCount::new(200);
const RETRY_INTERVAL: Duration = Duration::from_secs(10);
/// How many blocks with requests can wait for the signer. Larger than the expiration, so that only
/// expired requests can fill it up.
const BUFFERED_BLOCKS: usize = 1024;

/// Must be passed to the NEAR node whose updates [`RequestQueue`] reads. The node must stream final
/// blocks only.
pub fn subscription(contract_id: AccountId) -> BlockEventSubscriptions {
    let mut subscriptions = BlockEventSubscriptions::new(BUFFERED_BLOCKS);
    subscriptions.subscribe(BlockEventSubscription::ExecutorLogs {
        executor_id: contract_id,
    });
    subscriptions
}

pub struct RequestQueue {
    updates: Receiver<BlockUpdate>,
    pending: VecDeque<PendingRequest>,
}

struct PendingRequest {
    request: SignatureRequest,
    height: BlockHeight,
    next_attempt: Instant,
}

impl RequestQueue {
    pub fn new(updates: Receiver<BlockUpdate>) -> Self {
        Self {
            updates,
            pending: VecDeque::new(),
        }
    }

    /// Takes in the requests of new blocks. Fails if the node has stopped streaming blocks.
    pub fn receive(&mut self) -> anyhow::Result<()> {
        loop {
            match self.updates.try_recv() {
                Ok(update) => self.add_block(update),
                Err(TryRecvError::Empty) => return Ok(()),
                Err(err @ TryRecvError::Disconnected) => {
                    return Err(err).context("the NEAR node stopped streaming blocks");
                }
            }
        }
    }

    fn add_block(&mut self, update: BlockUpdate) {
        let height = update.context.height;
        let logs = update
            .events
            .into_iter()
            .filter_map(|event| match event.event_data {
                EventData::ExecutorLogs(data) => Some(data.logs),
                _ => None,
            })
            .flatten();
        for log in logs {
            match SignatureRequest::from_log(&log) {
                Ok(Some(request)) => {
                    tracing::info!(request_id = request.id, %height, "found a request");
                    self.pending.push_back(PendingRequest {
                        request,
                        height,
                        next_attempt: Instant::now(),
                    });
                }
                Ok(None) => {}
                Err(err) => tracing::error!(%height, "skipping an unknown kind of request: {err}"),
            }
        }
    }

    pub fn remove_expired(&mut self, current_height: BlockHeight) {
        self.pending.retain(|pending| {
            let is_open = pending.height + REQUEST_EXPIRATION_BLOCKS > current_height;
            if !is_open {
                tracing::warn!(request_id = pending.request.id, "a request has expired");
            }
            is_open
        });
    }

    /// Drops all requests, so that none from before a pause is signed after it.
    pub fn clear(&mut self) {
        if !self.pending.is_empty() {
            tracing::warn!(count = self.pending.len(), "dropping requests");
            self.pending.clear();
        }
    }

    /// Takes the oldest request that is due.
    pub fn take_next(&mut self) -> Option<QueuedRequest> {
        let now = Instant::now();
        let position = self
            .pending
            .iter()
            .position(|pending| pending.next_attempt <= now)?;
        self.pending.remove(position).map(QueuedRequest)
    }

    /// Takes up the request again later. Other requests go first until then.
    pub fn retry(&mut self, QueuedRequest(mut pending): QueuedRequest) {
        pending.next_attempt = Instant::now() + RETRY_INTERVAL;
        self.pending.push_back(pending);
    }
}

/// A request that was taken out of the queue.
pub struct QueuedRequest(PendingRequest);

impl QueuedRequest {
    pub fn request(&self) -> &SignatureRequest {
        &self.0.request
    }
}

#[cfg(test)]
pub(crate) mod test_utils {
    use super::*;
    use chain_gateway::event_subscriber::{
        block_events::{BlockContext, BlockEventId, ExecutorLogsData, MatchedEvent},
        recent_blocks_tracker::RecentBlocksTracker,
    };
    use near_indexer::near_primitives::hash::CryptoHash;
    use tokio::sync::mpsc::{self, Sender};

    /// A queue, and the NEAR node that feeds it.
    pub(crate) fn queue() -> (Sender<BlockUpdate>, RequestQueue) {
        let (sender, receiver) = mpsc::channel(BUFFERED_BLOCKS);
        (sender, RequestQueue::new(receiver))
    }

    pub(crate) fn block(height: u64, logs: Vec<String>) -> BlockUpdate {
        let context = BlockContext {
            hash: CryptoHash::hash_bytes(&height.to_be_bytes()),
            height: height.into(),
            prev_hash: CryptoHash::default(),
            last_final_block: CryptoHash::default(),
            timestamp_nanosec: 0,
        };
        let status = RecentBlocksTracker::new(REQUEST_EXPIRATION_BLOCKS)
            .add_block(&context)
            .block_status;
        BlockUpdate {
            context,
            status,
            events: vec![MatchedEvent {
                id: BlockEventId(0),
                event_data: EventData::ExecutorLogs(ExecutorLogsData {
                    receipt_id: CryptoHash::default(),
                    logs,
                }),
            }],
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{
        test_utils::{block, queue},
        *,
    };
    use pq_signer_interface::{Delivery, RequestId, SignatureScheme};
    use rstest::rstest;
    use tokio::time;

    fn log(id: RequestId) -> String {
        SignatureRequest {
            id,
            caller: "bridge.near".parse().unwrap(),
            path: "treasury".to_string(),
            scheme: SignatureScheme::BonsaiZcash,
            digests: vec![],
            delivery: Delivery::Http,
        }
        .to_log()
    }

    fn take_all(queue: &mut RequestQueue) -> Vec<RequestId> {
        std::iter::from_fn(|| queue.take_next())
            .map(|queued| queued.request().id)
            .collect()
    }

    #[tokio::test]
    async fn receive__should_queue_the_requests_of_all_blocks_in_order() {
        // Given
        let (node, mut queue) = queue();
        let unknown = log(9).replace("bonsai_zcash", "future_scheme");
        node.try_send(block(
            10,
            vec!["other log".to_string(), log(0), unknown, log(1)],
        ))
        .unwrap();
        node.try_send(block(11, vec![log(2)])).unwrap();

        // When
        queue.receive().unwrap();

        // Then
        assert_eq!(take_all(&mut queue), [0, 1, 2]);
    }

    #[tokio::test]
    async fn receive__should_fail_once_the_node_stops() {
        // Given
        let (node, mut queue) = queue();

        // When
        drop(node);

        // Then
        queue.receive().unwrap_err();
    }

    #[rstest]
    #[case::last_open_block(209, vec![0, 1])]
    #[case::first_expired_block(210, vec![1])]
    #[tokio::test]
    async fn remove_expired__should_drop_requests_after_200_blocks(
        #[case] current_height: u64,
        #[case] expected: Vec<RequestId>,
    ) {
        // Given
        let (node, mut queue) = queue();
        node.try_send(block(10, vec![log(0)])).unwrap();
        node.try_send(block(11, vec![log(1)])).unwrap();
        queue.receive().unwrap();

        // When
        queue.remove_expired(current_height.into());

        // Then
        assert_eq!(take_all(&mut queue), expected);
    }

    #[tokio::test(start_paused = true)]
    async fn retry__should_let_other_requests_go_first() {
        // Given
        let (node, mut queue) = queue();
        node.try_send(block(10, vec![log(0), log(1)])).unwrap();
        queue.receive().unwrap();
        let failed = queue.take_next().unwrap();

        // When
        queue.retry(failed);

        // Then
        let before_the_interval = take_all(&mut queue);
        time::advance(RETRY_INTERVAL).await;
        let after_the_interval = take_all(&mut queue);
        assert_eq!(
            (before_the_interval, after_the_interval),
            (vec![1], vec![0])
        );
    }
}
