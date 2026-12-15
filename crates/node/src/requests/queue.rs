use super::debug::{CompletedRequest, CompletedRequests};
use crate::indexer::types::ChainRespondArgs;
use crate::network::liveness::ReadFirstHandIndexerHeights;
use crate::primitives::ParticipantId;
use crate::requests::metrics;
use crate::types::{Request, RequestId, RequestType, RequestsUpdate};
use chain_gateway::event_subscriber::recent_blocks_tracker::BlockStatusHandle;
use k256::sha2::Sha256;
use near_contract_transport::{BlockCount, BlockHeight};
use near_indexer_primitives::CryptoHash;
use near_time::Duration;
use sha3::Digest;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::Debug;
use std::iter;
use std::sync::{Arc, Mutex, Weak};
use time::ext::InstantExt as _;

pub trait ReadLeaderCandidates {
    type LeaderCandidates: FilterLeaderCandidatesForRequest + Debug;

    fn read_leader_candidates(&self) -> Self::LeaderCandidates;
}

pub trait FilterLeaderCandidatesForRequest {
    /// Returns an empty set if no participant can lead `request` at the moment.
    fn filter_leader_candidates_for_request(&self, request: &Request) -> HashSet<ParticipantId>;
}

/// The minimum time that must elapse before we'll consider each request for another attempt.
pub const CHECK_EACH_REQUEST_INTERVAL: Duration = Duration::seconds(1);
/// The number of blocks after which a request is assumed to have timed out.
/// This is equal to the yield-resume timeout on the blockchain.
pub const REQUEST_EXPIRATION_BLOCKS: BlockCount = BlockCount::new(200);
/// The maximum time we'll wait, after a transaction is submitted to the chain, before we decide
/// that the transaction is lost and that we should retry.
const MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE: Duration = Duration::seconds(10);
/// Maximum attempts we should make for each request when we are the leader.
const MAX_ATTEMPTS_PER_REQUEST_AS_LEADER: u64 = 10;
/// Maximum attempts we should make for each request when we lead it as a failover
/// leader. Smaller than the primary's budget to bound the extra assets failover can
/// burn on a request that keeps failing cluster-wide.
const MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER: u64 = 5;
/// How long each backup leader waits after its predecessor before taking over a
/// still-unresolved request.
pub const LEADER_FAILOVER_INTERVAL: Duration = Duration::seconds(10);
/// The max number of participants that act as leaders for one request. Purely a cap on
/// assets burnt on a cluster-wide-failing request.
const MAX_LEADER_FAILOVER_DEPTH: usize = 4;

/// Manages the queue of requests that still need to be handled.
/// The inputs to this queue are:
///  - Every block that comes from the indexer. For each block, we need the list of
///    requests as well as the list of completed requests (i.e. responses).
///  - The leader candidates of each request.
///  - Our own indexer height, to expire old requests.
///
/// What this queue then provides, via `get_requests_to_attempt`, is a list of requests
/// that we should attempt to generate a request for. The list will be generated based on the
/// following goals:
///  - Assuming the network state is stable and nodes have consistent views of the connectivity and
///    indexer heights, each request will be attempted first by exactly one node ("leader"). If no
///    response lands on chain, the subsequent eligible participants in the request's leader
///    selection order join in as backup leaders, staggered by [`LEADER_FAILOVER_INTERVAL`].
///  - Each request will be retried (by each acting leader) if it has not been
///    successfully responded to on chain.
///  - If network state fluctuates (nodes going down or back up, or indexers falling behind),
///    the queue will adapt to the new state and attempt to find new leaders for the requests.
///  - If a request is too old so that it would have timed out on chain, it will be
///    discarded.
pub struct PendingRequests<LeaderReader, IndexerHeightReader> {
    pub(super) clock: near_time::Clock,

    /// All participants in the network, regardless of whether they are online.
    pub(super) all_participants: Vec<ParticipantId>,
    pub(super) my_participant_id: ParticipantId,

    /// Map from request ID to the request. Successful and expired requests are removed
    /// from this map. This is the "queue".
    pub(super) requests: HashMap<RequestId, QueuedRequest>,
    request_count_per_type: HashMap<RequestType, u64>,

    pub(super) leader_reader: LeaderReader,
    pub(super) indexer_height_reader: IndexerHeightReader,

    /// Recently completed requests, for debugging purposes only.
    pub(super) recently_completed_requests: CompletedRequests,
}

/// All [`IndexedRespondTx`]s observed for one queued request, across the chain's forks.
#[derive(derive_more::Constructor)]
struct IndexedRespondTxs(Vec<IndexedRespondTx>);

/// An on-chain `respond` transaction observed in an indexed block.
#[derive(Clone)]
struct IndexedRespondTx {
    /// Live view of the finality status of the block this transaction was observed in.
    block_status: BlockStatusHandle,
    /// Wall-clock time at which our node observed the block containing the response.
    received_at: near_time::Instant,
    // TODO(#3318): We could share the `block_height` through the same guard as
    // `block_status`, however, that's a larger refactor and this change will only truly make sense
    // once we start improving the metrics with #3318, so we defer it to later and accept to hold a
    // `BlockHeight` for each response.
    block_height: BlockHeight,
}

impl Default for IndexedRespondTxs {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl IndexedRespondTxs {
    fn status(&self) -> AggregateResponseStatus {
        for respond_tx in &self.0 {
            match respond_tx.block_status.is_final() {
                // the block this response was included in was dropped by the tracker
                None => continue,
                Some(true) => {
                    return AggregateResponseStatus::Resolved {
                        received_at: respond_tx.received_at,
                        block_height: respond_tx.block_height,
                    };
                }
                Some(false) => {}
            }
            if respond_tx.block_status.is_canonical() == Some(true) {
                // We return early if the response is on the canonical chain.
                // This is appropriate, because it is not possible to have, simultaneously:
                // - a response that is final
                // - and a response that is not final, but canonical
                // for the same request.
                //
                // Reason for this is that we track `return_signature_and_clean_state_on_success`,
                // which is a private method on the MPC contract, which gets called
                // _exactly once_ per signature.
                //
                // BFT rules thus guarantee that there won't be a different final transaction response,
                // which makes this early return ok.
                return AggregateResponseStatus::MayBeResolved;
            }
        }
        AggregateResponseStatus::None
    }

    fn add(&mut self, indexed_respond_tx: IndexedRespondTx) {
        self.0.push(indexed_respond_tx);
    }
}

/// Aggregates block status of all blocks in IndexedRespondTxs
enum AggregateResponseStatus {
    /// Either there exists no response for this transaction, or the tracker has discarded the
    /// response, or the response sits on a non-canonical chain
    None,
    /// A response sits on the canonical chain. Likely to be resolved.
    MayBeResolved,
    /// Indicates that one of the responses is included in a block that was finalized on chain.
    Resolved {
        received_at: near_time::Instant,
        block_height: BlockHeight,
    },
}

/// The state of a single request in the queue.
pub(super) struct QueuedRequest {
    pub request: Request,

    /// Finality status of the block the request was included in.
    status: BlockStatusHandle,
    /// Respond transactions for this request observed in indexed blocks.
    indexed_respond_txs: IndexedRespondTxs,

    pub block_height: BlockHeight,

    /// A pre-computed order of participants that we consider for leader selection.
    /// The leader for the request would be the first in this list that is eligible
    /// (online and indexer not stale); subsequent eligible participants act as backup
    /// leaders, staggered by [`LEADER_FAILOVER_INTERVAL`].
    pub leader_selection_order: Vec<ParticipantId>,

    /// A throttling mechanism to prevent doing too much computation on each request.
    /// This allows `get_requests_to_attempt` to be called as frequently as desired.
    next_check_due: near_time::Instant,

    /// Progress of the computation of the request. Serves multiple purposes:
    ///  - As a way to allow multiple attempts to keep some persistent state to prevent unnecessary
    ///    recomputations;
    ///  - To determine when to retry after the response is submitted to chain;
    ///  - For debugging and monitoring.
    pub computation_progress: Arc<Mutex<ComputationProgress>>,

    /// The current attempt to generate the request. This is weak to detect if the attempt has
    /// completed.
    pub active_attempt: Weak<GenerationAttempt>,

    /// The time that the request was indexed.
    pub time_indexed: near_time::Instant,
}

/// Struct given to the response generation code.
pub struct GenerationAttempt {
    /// The request we should attempt to generate for.
    pub request: Request,
    /// The progress of the computation. Writable and survives multiple attempts.
    pub computation_progress: Arc<Mutex<ComputationProgress>>,
}

/// Progress that persists across attempts.
#[derive(Default)]
pub struct ComputationProgress {
    /// Number of attempts that have been made to generate the request.
    /// This is used to abort after too many attempts.
    pub attempts: u64,
    /// The computed response, if any. This is used to prevent unnecessary recomputation,
    /// if all that's needed is to submit the response to chain.
    pub computed_response: Option<ChainRespondArgs>,
    /// The participant we most recently presumed to be leading the request (ourselves once
    /// we lead, possibly as a backup). Kept for debugging.
    pub presumed_leader: Option<ParticipantId>,
    /// The time and when the last response was submitted to chain.
    /// This is used to delay the next retry as well as debugging.
    pub last_response_submission: Option<near_time::Instant>,
}

enum ComputationProgressStatus {
    NewAttempt,
    Pending,
    MaxAttemptsExceeded,
}

impl ComputationProgress {
    /// If [`Self::attempts`] is less than `max_attempts`, then increments
    /// [`Self::attempts`] by one and returns [`ComputationProgressStatus::NewAttempt`].
    /// Otherwise returns [`ComputationProgressStatus::MaxAttemptsExceeded`] or
    /// [`ComputationProgressStatus::Pending`].
    fn update_computation_progress(
        &mut self,
        now: near_time::Instant,
        max_attempts: u64,
    ) -> ComputationProgressStatus {
        if self.attempts >= max_attempts {
            ComputationProgressStatus::MaxAttemptsExceeded
        } else if self
            .last_response_submission
            .is_some_and(|t| now < t + MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE)
        {
            ComputationProgressStatus::Pending
        } else {
            self.attempts += 1;
            ComputationProgressStatus::NewAttempt
        }
    }
}

impl QueuedRequest {
    pub fn new(
        clock: &near_time::Clock,
        request: Request,
        block_height: BlockHeight,
        status: BlockStatusHandle,
        all_participants: &[ParticipantId],
        time_indexed: near_time::Instant,
    ) -> Self {
        let leader_selection_order =
            Self::leader_selection_order(all_participants, request.get_id());
        tracing::debug!(target: "request", "Leader selection order for request {:?} from block {}: {:?}", request.get_id(), block_height, leader_selection_order);

        Self {
            request,
            block_height,
            status,
            indexed_respond_txs: IndexedRespondTxs::default(),
            leader_selection_order,
            computation_progress: Arc::new(Mutex::new(ComputationProgress::default())),
            next_check_due: clock.now(),
            active_attempt: Weak::new(),
            time_indexed,
        }
    }

    /// Computes the leader selection order for a given request.
    /// This will be a different pseudorandom order for each request.
    fn leader_selection_order(
        participants: &[ParticipantId],
        request_id: RequestId,
    ) -> Vec<ParticipantId> {
        let yield_receipt_id = request_id.yield_receipt_id();
        let mut leader_selection_hashes = participants
            .iter()
            .map(|p| (Self::leader_selection_hash(p, yield_receipt_id), *p))
            .collect::<Vec<_>>();
        leader_selection_hashes.sort();
        leader_selection_hashes
            .into_iter()
            .map(|(_, p)| p)
            .collect()
    }

    fn leader_selection_hash(participant_id: &ParticipantId, request_id: CryptoHash) -> u64 {
        let mut h = Sha256::new();
        h.update(participant_id.raw().to_le_bytes());
        h.update(request_id.0);
        let hash: [u8; 32] = h.finalize().into();
        u64::from_le_bytes(hash[0..8].try_into().unwrap())
    }

    /// Decides whether we should lead this request now, and who we currently consider its
    /// leader (ourselves when we lead), kept in [`ComputationProgress::presumed_leader`]
    /// for debugging. `None` when no leader candidate exists.
    fn leader_decision(
        &self,
        leader_candidates: &HashSet<ParticipantId>,
        my_participant_id: ParticipantId,
        now: near_time::Instant,
    ) -> Option<(ParticipantId, LeaderDecision)> {
        let leader = self.current_leader(leader_candidates)?;
        let Some(rank) = self.my_leader_rank(leader_candidates, my_participant_id) else {
            return Some((
                leader,
                LeaderDecision::Wait("we are not a leader candidate"),
            ));
        };
        if rank >= MAX_LEADER_FAILOVER_DEPTH {
            return Some((
                leader,
                LeaderDecision::Wait("past maximum leader failover depth"),
            ));
        }
        let failover_slot_delay =
            LEADER_FAILOVER_INTERVAL.saturating_mul(i32::try_from(rank).unwrap_or(i32::MAX));
        if now.signed_duration_since(self.time_indexed) < failover_slot_delay {
            return Some((
                leader,
                LeaderDecision::Wait("waiting for our leader failover slot"),
            ));
        }
        Some((my_participant_id, LeaderDecision::Lead { rank }))
    }

    /// The first eligible participant in the leader selection order, or `None` when no
    /// participant is eligible.
    pub fn current_leader(
        &self,
        leader_candidates: &HashSet<ParticipantId>,
    ) -> Option<ParticipantId> {
        self.leader_selection_order
            .iter()
            .find(|p| leader_candidates.contains(p))
            .copied()
    }

    /// Our position among the eligible participants in the leader selection order, or `None`
    /// if we are not eligible. Rank 0 is the current leader; rank k acts as the k-th backup.
    fn my_leader_rank(
        &self,
        leader_candidates: &HashSet<ParticipantId>,
        my_participant_id: ParticipantId,
    ) -> Option<usize> {
        self.leader_selection_order
            .iter()
            .filter(|p| leader_candidates.contains(p))
            .position(|p| *p == my_participant_id)
    }

    /// Returns true if this request is due for another check (i.e. [`Self::next_check_due`] is
    /// at or before `now`), and in that case bumps [`Self::next_check_due`] by
    /// [`CHECK_EACH_REQUEST_INTERVAL`].
    fn update_next_check_due(&mut self, now: near_time::Instant) -> bool {
        if self.next_check_due <= now {
            self.next_check_due = now + CHECK_EACH_REQUEST_INTERVAL;
            true
        } else {
            false
        }
    }

    fn has_active_attempt(&self) -> bool {
        self.active_attempt.strong_count() > 0
    }

    fn is_older_than(&self, cutoff_block: BlockHeight) -> bool {
        cutoff_block > self.block_height
    }

    fn add_indexed_respond_tx(&mut self, indexed_respond_tx: IndexedRespondTx) {
        self.indexed_respond_txs.add(indexed_respond_tx)
    }

    fn process(
        &mut self,
        my_participant_id: ParticipantId,
        leader_candidates: &HashSet<ParticipantId>,
        cutoff_block: BlockHeight,
        now: near_time::Instant,
    ) -> RequestStatus {
        if !self.update_next_check_due(now) {
            return RequestStatus::Wait("check not due");
        }
        if self.has_active_attempt() {
            return RequestStatus::Wait("active attempt ongoing");
        }
        // Classify any observed respond txs before doing other timeout/leader work below.
        match self.indexed_respond_txs.status() {
            AggregateResponseStatus::None => {
                // Note that a response on the non-canonical chain is treated the same as no
                // response at all. We continue with the loop below and check whether or not the
                // request is still relevant.
            }
            AggregateResponseStatus::MayBeResolved => {
                return RequestStatus::Wait("response submitted, waiting to finalize");
            }
            AggregateResponseStatus::Resolved {
                received_at,
                block_height,
            } => {
                return RequestStatus::Resolve {
                    received_at,
                    block_height,
                };
            }
        }
        // check it against the network height
        if self.is_older_than(cutoff_block) {
            // This request is definitely not useful anymore, so discard it.
            return RequestStatus::Drop(DropReason::RequestTimedOut);
        }
        let Some(is_canonical) = self.status.is_canonical() else {
            return RequestStatus::Drop(DropReason::BlockNotFound);
        };
        if !is_canonical {
            return RequestStatus::Wait("request is not on canonical chain");
        }
        let Some((presumed_leader, decision)) =
            self.leader_decision(leader_candidates, my_participant_id, now)
        else {
            return RequestStatus::Wait("no leader candidates for this request");
        };
        let mut progress = self.computation_progress.lock().unwrap();
        progress.presumed_leader = Some(presumed_leader);
        match decision {
            LeaderDecision::Wait(reason) => RequestStatus::Wait(reason),
            LeaderDecision::Lead { rank } => {
                let max_attempts = if rank == 0 {
                    MAX_ATTEMPTS_PER_REQUEST_AS_LEADER
                } else {
                    MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER
                };
                match progress.update_computation_progress(now, max_attempts) {
                    ComputationProgressStatus::MaxAttemptsExceeded if rank > 0 => {
                        // A failover leader must not drop the request: it stays queued so
                        // this node can still step up should it later become the primary.
                        RequestStatus::Wait("failover attempt budget exhausted")
                    }
                    ComputationProgressStatus::MaxAttemptsExceeded => {
                        RequestStatus::Drop(DropReason::MaxAttemptsExceeded)
                    }
                    ComputationProgressStatus::Pending => {
                        RequestStatus::Wait("pending computation")
                    }
                    ComputationProgressStatus::NewAttempt => {
                        if rank > 0 {
                            tracing::info!(target: "request", rank, "attempting request as failover leader");
                            metrics::MPC_FAILOVER_LEADER_ATTEMPTS_TOTAL
                                .with_label_values(&[
                                    &self.request.get_type().to_string(),
                                    &rank.to_string(),
                                ])
                                .inc();
                        }
                        let attempt = Arc::new(GenerationAttempt {
                            request: self.request.clone(),
                            computation_progress: self.computation_progress.clone(),
                        });
                        self.active_attempt = Arc::downgrade(&attempt);
                        RequestStatus::Attempt(attempt)
                    }
                }
            }
        }
    }
}

enum LeaderDecision {
    Lead { rank: usize },
    Wait(&'static str),
}

enum RequestStatus {
    Drop(DropReason),
    Wait(&'static str),
    Attempt(Arc<GenerationAttempt>),
    Resolve {
        received_at: near_time::Instant,
        block_height: BlockHeight,
    },
}

#[derive(derive_more::Display)]
enum DropReason {
    #[display("max attempts exceeded")]
    MaxAttemptsExceeded,
    #[display("tracker does not have block")]
    BlockNotFound,
    #[display("request timed out for at least one participant")]
    RequestTimedOut,
}

impl DropReason {
    /// Label used for the `MPC_CLUSTER_FAILED_SIGNATURES_COUNT` metric.
    fn metric_label(&self) -> &'static str {
        match self {
            DropReason::MaxAttemptsExceeded => "max_tries_exceeded",
            DropReason::BlockNotFound => "block_not_found",
            DropReason::RequestTimedOut => "timeout",
        }
    }
}

impl<LeaderReader, IndexerHeightReader> PendingRequests<LeaderReader, IndexerHeightReader> {
    pub fn new(
        clock: near_time::Clock,
        all_participants: Vec<ParticipantId>,
        my_participant_id: ParticipantId,
        leader_reader: LeaderReader,
        indexer_height_reader: IndexerHeightReader,
    ) -> Self {
        Self {
            clock,
            all_participants,
            my_participant_id,
            requests: HashMap::new(),
            request_count_per_type: count_per_type(iter::empty()),
            leader_reader,
            indexer_height_reader,
            recently_completed_requests: CompletedRequests::default(),
        }
    }
}

impl<LeaderReader, IndexerHeightReader> PendingRequests<LeaderReader, IndexerHeightReader>
where
    LeaderReader: ReadLeaderCandidates,
    IndexerHeightReader: ReadFirstHandIndexerHeights,
{
    /// This must be called for every block that comes from the indexer.
    /// These are the requests successfully submitted in the block, and the
    /// completed_requests are the requests whose responses are included in the block.
    pub(crate) fn notify_new_block(&mut self, update: RequestsUpdate) {
        let RequestsUpdate {
            requests,
            completed_requests,
            block_status,
            block_height,
        } = update;

        for (request_type, requests_indexed) in
            count_per_type(requests.iter().map(Request::get_type))
        {
            metrics::MPC_PENDING_REQUESTS_QUEUE_REQUESTS_INDEXED_TOTAL
                .with_label_values(&[request_type.to_string().as_str()])
                .inc_by(requests_indexed);
        }
        for (request_type, responses_indexed) in count_per_type(
            completed_requests
                .iter()
                .map(|request_id| request_id.get_type()),
        ) {
            metrics::MPC_PENDING_REQUESTS_QUEUE_RESPONSES_INDEXED_TOTAL
                .with_label_values(&[request_type.to_string().as_str()])
                .inc_by(responses_indexed);
        }
        let now = self.clock.now();
        for request in requests {
            let Entry::Vacant(vacant_entry) = self.requests.entry(request.get_id()) else {
                continue;
            };
            vacant_entry.insert(QueuedRequest::new(
                &self.clock,
                request.clone(),
                block_height,
                block_status.clone(),
                &self.all_participants,
                now,
            ));
            let request_count = self
                .request_count_per_type
                .entry(request.get_type())
                .or_default();
            *request_count = request_count.saturating_add(1);
        }
        let indexed_respond_tx = IndexedRespondTx {
            block_status: block_status.clone(),
            received_at: now,
            block_height,
        };
        for request_id in completed_requests {
            self.requests
                .entry(request_id)
                .and_modify(|queued_request| {
                    queued_request.add_indexed_respond_tx(indexed_respond_tx.clone());
                    metrics::MPC_PENDING_REQUESTS_QUEUE_MATCHING_RESPONSES_INDEXED_TOTAL
                        .with_label_values(&[request_id.get_type().to_string().as_str()])
                        .inc();
                });
        }
    }

    /// Returns the list of requests that we should attempt to generate a response for,
    /// right now, as the leader.
    ///
    /// The returned objects should only be dropped if:
    ///  - The generation has failed. A retry can be issued immediately after that,
    ///    subject to a throttle of once per CHECK_EACH_REQUEST_INTERVAL.
    ///  - The generation is successful, and the time that the response is submitted to
    ///    the chain has been written to the [`ComputationProgress`].
    pub fn get_requests_to_attempt(&mut self) -> Vec<Arc<GenerationAttempt>> {
        let now = self.clock.now();

        let my_indexer_height = self
            .indexer_height_reader
            .read_first_hand_indexer_heights()
            .get(&self.my_participant_id)
            .copied()
            .unwrap_or(BlockHeight::new(0));

        let mut result = Vec::new();

        // Tag each removal so the post-loop knows whether to record a `completion_delay`
        // for the corresponding `CompletedRequest`. Previously the Resolve arm both
        // added a delay row inside the loop AND let the post-loop add a `None`-delay
        // row, double-counting every resolved request in `recently_completed_requests`.
        enum Removal {
            Dropped,
            Resolved {
                latency_blocks: BlockCount,
                latency_duration: near_time::Duration,
            },
        }
        let mut requests_to_remove: Vec<(RequestId, Removal)> = Vec::new();

        // Any request strictly older than `cutoff_block` is considered expired. This is measured
        // against our own indexer height to prevent spurious timeouts for old requests
        let cutoff_block =
            my_indexer_height.saturating_sub(REQUEST_EXPIRATION_BLOCKS) + BlockCount::new(1);

        let leader_candidates = self.leader_reader.read_leader_candidates();
        tracing::debug!(target: "request", "Leader candidates: {:?}", leader_candidates);
        for (id, request) in &mut self.requests {
            let request_type = request.request.get_type();
            let _span = tracing::debug_span!(
                target: "request",
                "process_request",
                request_type = %request_type,
                request_id = %request.request.get_id(),
                block_height = %request.block_height,
            )
            .entered();
            let leader_candidates_for_request =
                leader_candidates.filter_leader_candidates_for_request(&request.request);
            if leader_candidates_for_request.is_empty()
                && let Some(chain) = request.request.get_foreign_chain()
            {
                metrics::MPC_NUM_REQUESTS_WITHOUT_REFINED_LEADER_TOTAL
                    .with_label_values(&[request_type.to_string().as_str(), chain.label()])
                    .inc();
            }
            match request.process(
                self.my_participant_id,
                &leader_candidates_for_request,
                cutoff_block,
                now,
            ) {
                RequestStatus::Drop(reason) => {
                    tracing::debug!(target: "request", reason = %reason, "removing request");
                    if request_type == RequestType::Signature {
                        metrics::MPC_CLUSTER_FAILED_SIGNATURES_COUNT
                            .with_label_values(&[reason.metric_label()])
                            .inc();
                    }
                    requests_to_remove.push((*id, Removal::Dropped));
                }
                RequestStatus::Wait(reason) => {
                    tracing::debug!(target: "request", reason, "skipping request");
                }
                RequestStatus::Attempt(attempt) => {
                    result.push(attempt);
                }
                RequestStatus::Resolve {
                    received_at,
                    block_height,
                } => {
                    let request_type_label = request_type.to_string();
                    let queue_finalized_responses_indexed =
                        metrics::MPC_PENDING_REQUESTS_QUEUE_FINALIZED_RESPONSES_INDEXED_TOTAL
                            .with_label_values(&[request_type_label.as_str()]);
                    let request_response_latency_blocks =
                        metrics::MPC_REQUEST_RESPONSE_LATENCY_BLOCKS
                            .with_label_values(&[request_type_label.as_str()]);
                    let request_response_latency_seconds =
                        metrics::MPC_REQUEST_RESPONSE_LATENCY_SECONDS
                            .with_label_values(&[request_type_label.as_str()]);
                    queue_finalized_responses_indexed.inc();
                    // Response block ≥ request block by construction; `None` means a reorg or a bug.
                    let latency_blocks = block_height
                        .blocks_since(request.block_height)
                        .unwrap_or_else(|| {
                            tracing::warn!(
                                target: "request",
                                "response block {block_height} precedes request block {}",
                                request.block_height
                            );
                            BlockCount::new(0)
                        });
                    let latency_duration = received_at.signed_duration_since(request.time_indexed);

                    request_response_latency_blocks.observe(u64::from(latency_blocks) as f64);
                    request_response_latency_seconds.observe(latency_duration.as_seconds_f64());

                    requests_to_remove.push((
                        *id,
                        Removal::Resolved {
                            latency_blocks,
                            latency_duration,
                        },
                    ));
                }
            }
        }
        for (id, removal) in requests_to_remove {
            if let Some(request) = self.requests.remove(&id) {
                let request_count = self
                    .request_count_per_type
                    .entry(request.request.get_type())
                    .or_default();
                *request_count = request_count.saturating_sub(1);
                let completion_delay = match removal {
                    Removal::Dropped => None,
                    Removal::Resolved {
                        latency_blocks,
                        latency_duration,
                    } => Some((latency_blocks, latency_duration)),
                };
                self.recently_completed_requests
                    .add_completed_request(CompletedRequest {
                        indexed_block_height: request.block_height,
                        request: request.request,
                        progress: request.computation_progress,
                        completion_delay,
                    });
            }
        }
        for (request_type, request_count) in &self.request_count_per_type {
            metrics::MPC_PENDING_REQUESTS_QUEUE_SIZE
                .with_label_values(&[request_type.to_string().as_str()])
                .set(i64::try_from(*request_count).unwrap_or(i64::MAX));
        }
        for (request_type, attempts_generated) in
            count_per_type(result.iter().map(|attempt| attempt.request.get_type()))
        {
            metrics::MPC_PENDING_REQUESTS_QUEUE_ATTEMPTS_GENERATED_TOTAL
                .with_label_values(&[request_type.to_string().as_str()])
                .inc_by(attempts_generated);
        }
        result
    }
}

fn count_per_type(request_types: impl Iterator<Item = RequestType>) -> HashMap<RequestType, u64> {
    let mut type_counts: HashMap<RequestType, u64> = RequestType::ALL
        .map(|request_type| (request_type, 0))
        .into();
    for request_type in request_types {
        let type_count = type_counts.entry(request_type).or_default();
        *type_count = type_count.saturating_add(1);
    }
    type_counts
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::{
        BlockCount, BlockHeight, FilterLeaderCandidatesForRequest, PendingRequests, QueuedRequest,
        ReadLeaderCandidates,
    };
    use crate::foreign_chain_policy::SupportersByForeignChain;
    use crate::network::liveness::testing::MockLivenessReader;
    use crate::primitives::ParticipantId;
    use crate::requests::leader_selection::LeaderCandidateReader;
    use crate::requests::metrics;
    use crate::requests::queue::{
        CHECK_EACH_REQUEST_INTERVAL, LEADER_FAILOVER_INTERVAL,
        MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER, MAX_ATTEMPTS_PER_REQUEST_AS_LEADER,
        MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE, REQUEST_EXPIRATION_BLOCKS,
    };
    use crate::tests;
    use crate::types::{
        CKDRequest, Request, RequestId, RequestType, RequestsUpdate, SignatureRequest,
        VerifyForeignTxRequest,
    };
    use chain_gateway::event_subscriber::recent_blocks_tracker::RecentBlocksTracker;
    use chain_gateway::event_subscriber::recent_blocks_tracker::test_utils::{
        TestBlock, TestBlockMaker,
    };
    use mpc_primitives::domain::DomainId;
    use near_indexer_primitives::CryptoHash;
    use near_mpc_contract_interface::types as dtos;
    use near_time::{Duration, FakeClock};
    use std::collections::{BTreeMap, HashSet};
    use std::sync::{Arc, Mutex};
    use threshold_signatures::test_utils;
    use tokio::sync::watch;

    /// Generates a signature request for testing, brute-forcing the signature ID until the leader
    /// selection order starts with the given.
    fn make_request(
        participants: &[ParticipantId],
        desired_leader_order: &[usize],
        rng: &mut impl rand::RngExt,
    ) -> Request {
        let desired_leader_order = desired_leader_order
            .iter()
            .map(|i| participants[*i])
            .collect::<Vec<_>>();
        loop {
            let request = Request::Signature(SignatureRequest::with_random_ids(rng));
            let leader_selection_order =
                QueuedRequest::leader_selection_order(participants, request.get_id());
            if leader_selection_order.starts_with(&desired_leader_order) {
                return request;
            }
        }
    }

    fn set_equals<T: Clone + Eq + Ord>(a: &[T], b: &[T]) -> bool {
        let mut a = a.to_vec();
        let mut b = b.to_vec();
        a.sort();
        b.sort();
        a == b
    }

    type TestPendingRequests<L = LeaderCandidateReader<Arc<MockLivenessReader>>> =
        PendingRequests<L, Arc<MockLivenessReader>>;

    struct TestSetup {
        clock: FakeClock,
        participant_ids: Vec<ParticipantId>,
        network_api: Arc<MockLivenessReader>,
        head: Arc<TestBlock>,
        fork: Option<Arc<TestBlock>>,
        requests_to_submit: Vec<Request>,
        responses_to_submit: Vec<RequestId>,
        rng: rand::rngs::StdRng,
        /// Test-side counterpart to the shared tracker that mpc_client owns in production.
        /// Each `update*` adds a block to it; the resulting [`BlockStatusHandle`] ends up
        /// inside the returned [`RequestsUpdate`].
        tracker: RecentBlocksTracker,
    }

    impl TestSetup {
        const MY_INDEX: usize = 1;
        fn new() -> (TestPendingRequests, Self) {
            Self::with_participant_count(4)
        }

        fn with_participant_count(count: usize) -> (TestPendingRequests, Self) {
            let setup = Self::without_pending_requests(count);
            let (_supporters_sender, supporters_by_foreign_chain) =
                watch::channel(SupportersByForeignChain::new());
            let leader_reader = LeaderCandidateReader::new(
                setup.participant_ids.clone(),
                setup.network_api.clone(),
                supporters_by_foreign_chain,
                BTreeMap::new(),
            );
            (setup.pending_requests(leader_reader), setup)
        }

        fn with_leader_reader<L>(leader_reader: L) -> (TestPendingRequests<L>, Self) {
            let setup = Self::without_pending_requests(4);
            (setup.pending_requests(leader_reader), setup)
        }

        fn without_pending_requests(count: usize) -> Self {
            let clock = FakeClock::default();
            let participants =
                tests::into_participant_ids(&test_utils::generate_participants(count));
            let my_participant_id = participants[Self::MY_INDEX];
            let connected_participants: Vec<_> = participants
                .iter()
                .copied()
                .filter(|participant| *participant != my_participant_id)
                .collect();
            let network_api = Arc::new(MockLivenessReader::new(
                my_participant_id,
                &connected_participants,
            ));
            for participant in &participants {
                network_api.set_height(*participant, BlockHeight::from(100));
            }

            let t = TestBlockMaker::new();
            let genesis = t.block(100);

            Self {
                clock,
                participant_ids: participants,
                network_api,
                head: genesis,
                fork: None,
                responses_to_submit: Vec::new(),
                requests_to_submit: Vec::new(),
                rng: <rand::rngs::StdRng as rand::SeedableRng>::seed_from_u64(0),
                tracker: RecentBlocksTracker::new(REQUEST_EXPIRATION_BLOCKS),
            }
        }

        fn pending_requests<L>(&self, leader_reader: L) -> TestPendingRequests<L> {
            PendingRequests::new(
                self.clock.clock(),
                self.participant_ids.clone(),
                self.participant_ids[Self::MY_INDEX],
                leader_reader,
                self.network_api.clone(),
            )
        }

        fn set_participant_network_height(&mut self, height: BlockHeight) {
            for participant in &self.participant_ids {
                self.network_api.set_height(*participant, height);
            }
        }

        fn add_request_leader(&mut self) -> Request {
            let request =
                make_request(&self.participant_ids, &[TestSetup::MY_INDEX], &mut self.rng);
            self.requests_to_submit.push(request.clone());
            request
        }

        fn add_request_follower(&mut self) -> Request {
            let n = self.participant_ids.len();
            let r = <rand::rngs::StdRng as rand::RngExt>::random_range(&mut self.rng, 0..n - 1);
            let leader_idx = if r >= TestSetup::MY_INDEX { r + 1 } else { r };
            let request = make_request(&self.participant_ids, &[leader_idx], &mut self.rng);
            self.requests_to_submit.push(request.clone());
            request
        }

        fn add_request_leader_order(&mut self, leader_order: &[usize]) -> Request {
            let request = make_request(&self.participant_ids, leader_order, &mut self.rng);
            self.requests_to_submit.push(request.clone());
            request
        }

        fn add_indexed_respond_tx(&mut self, request_id: RequestId) {
            self.responses_to_submit.push(request_id);
        }

        /// Highest block height across all known heads. Each new block (canonical or fork)
        /// is built strictly above this so that the most-recently-added block always wins
        /// the canonical-chain tie-break inside [`RecentBlocksTracker`].
        fn max_known_height(&self) -> u64 {
            let fork_height = self
                .fork
                .as_ref()
                .map(|fork_head| fork_head.height())
                .unwrap_or(0);
            self.head.height().max(fork_height)
        }

        /// Builds the next canonical block, adds it to the shared tracker, and delivers
        /// the resulting update to `pending`. Returns the new block height.
        fn update<L: ReadLeaderCandidates>(
            &mut self,
            pending: &mut TestPendingRequests<L>,
        ) -> BlockHeight {
            let new_height = self.max_known_height() + 1;
            let new_block = self.head.descendant(new_height);
            let block_status = self
                .tracker
                .add_block(&new_block.to_block_view())
                .block_status;
            let update = RequestsUpdate {
                requests: self.requests_to_submit.clone(),
                completed_requests: self.responses_to_submit.clone(),
                block_height: new_height.into(),
                block_status,
            };
            self.requests_to_submit = Vec::new();
            self.responses_to_submit = Vec::new();
            self.head = new_block;
            pending.notify_new_block(update);
            new_height.into()
        }

        /// Like [`update`] but forks the current head, making a new canonical chain.
        fn update_canonical_fork<L: ReadLeaderCandidates>(
            &mut self,
            pending: &mut TestPendingRequests<L>,
        ) -> BlockHeight {
            let new_height = self.max_known_height() + 1;
            if self.fork.is_none() {
                self.fork = self.head.parent.clone();
            }
            let new_block = self.fork.as_ref().unwrap().descendant(new_height);
            let block_status = self
                .tracker
                .add_block(&new_block.to_block_view())
                .block_status;
            let update = RequestsUpdate {
                requests: self.requests_to_submit.clone(),
                completed_requests: self.responses_to_submit.clone(),
                block_height: new_height.into(),
                block_status,
            };
            self.requests_to_submit = Vec::new();
            self.responses_to_submit = Vec::new();
            self.fork = Some(new_block);
            pending.notify_new_block(update);
            new_height.into()
        }

        fn advance_clock(&self, duration: Duration) {
            self.clock.advance(duration);
        }
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__requests_leader_should_retry() {
        // Given: a request queue
        let (mut pending_requests, mut setup) = TestSetup::new();

        // When: a request is added for which we are a follower
        let _req1 = setup.add_request_follower();
        // and a request is added for which we are a leader
        let req2 = setup.add_request_leader();
        setup.update(&mut pending_requests);

        // Then: req1 is not attempted because we're not the leader. req2 is attempted.
        let to_attempt1 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt1.len(), 1);
        assert_eq!(to_attempt1[0].request.get_id(), req2.get_id());

        // Then: `get_requests_to_attempt()` does not return the same request again
        // Another attempt should not be issued while the first one is still ongoing.
        setup.advance_clock(2 * CHECK_EACH_REQUEST_INTERVAL);
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);

        // When: a new request is issues for which we are a leader
        let req3 = setup.add_request_leader();
        let _req4 = setup.add_request_follower();
        setup.update(&mut pending_requests);

        // Then: req3 should be attempted, while request 4 should be ignored, as we're not leader.
        let to_attempt2 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt2.len(), 1);
        assert_eq!(to_attempt2[0].request.get_id(), req3.get_id());

        // Then: `get_requests_to_attempt()` does not return the same request again
        // Another attempt should not be issued while the first one is still ongoing.
        setup.advance_clock(2 * CHECK_EACH_REQUEST_INTERVAL);
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);

        // When: we drop the attempt for req2
        drop(to_attempt1);
        // Then: It should not immediately retry, because we need to wait
        // for at least a second before retrying anything.
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);
        // Then: we should retry after the interval passed
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let to_attempt3 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt3.len(), 1);
        assert_eq!(to_attempt3[0].request.get_id(), req2.get_id());
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_wait_for_response_to_finalize() {
        // Given: a leader request that has been attempted once and dropped.
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader();
        setup.update(&mut pending_requests);
        let to_attempt1 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt1.len(), 1);
        assert_eq!(to_attempt1[0].request.get_id(), req.get_id());

        // When: the attempt records that a response has been submitted to the chain,
        // but the chain has not yet acknowledged it.
        to_attempt1[0]
            .computation_progress
            .lock()
            .unwrap()
            .last_response_submission = Some(setup.clock.now());
        drop(to_attempt1);

        // Then: no retry within `MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE`,
        // because we're still waiting for the chain to ack the submission.
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);
        // Then: retry once that window elapses, because the chain still doesn't show our response.
        setup.advance_clock(MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE);
        let to_attempt2 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt2.len(), 1);
        assert_eq!(to_attempt2[0].request.get_id(), req.get_id());

        // When: the response now lands on the canonical chain, but is not yet final.
        drop(to_attempt2);
        setup.add_indexed_respond_tx(req.get_id());
        setup.update(&mut pending_requests);

        // Then: we do NOT re-attempt — the response is on the canonical chain, so we wait for
        // it to finalize.
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);

        // When: enough subsequent blocks arrive to finalize the response.
        setup.update(&mut pending_requests);
        setup.update(&mut pending_requests);

        // Then: we still don't re-attempt — the request is resolved.
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_reattempt_when_response_is_non_canonical() {
        // Given: a request queue with one leader request, attempted once and dropped.
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader();
        setup.update(&mut pending_requests);
        let to_attempt1 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt1.len(), 1);
        assert_eq!(to_attempt1[0].request.get_id(), req.get_id());
        drop(to_attempt1);

        // When: a response lands in a canonical block.
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        setup.add_indexed_respond_tx(req.get_id());
        setup.update(&mut pending_requests);

        // And: the chain forks and the new fork becomes canonical, leaving the response block
        // (and the response it carries) on the non-canonical branch.
        setup.update_canonical_fork(&mut pending_requests);

        // Then: the queue should re-attempt the request — a non-canonical response does NOT
        // short-circuit `process()`, so the request flows through the normal leader path.
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let to_attempt2 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt2.len(), 1);
        assert_eq!(to_attempt2[0].request.get_id(), req.get_id());
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_abort_after_maximum_attempts() {
        // Given: a request queue
        let (mut pending_requests, mut setup) = TestSetup::new();

        // When: we have a request as leader
        let req1 = setup.add_request_leader();
        setup.update(&mut pending_requests);
        // then: attempt exactly `MAX_ATTEMPTS_PER_REQUEST_AS_LEADER
        for i in 0..MAX_ATTEMPTS_PER_REQUEST_AS_LEADER {
            let to_attempt = pending_requests.get_requests_to_attempt();
            assert_eq!(to_attempt.len(), 1);
            assert_eq!(to_attempt[0].request.get_id(), req1.get_id());
            assert_eq!(
                to_attempt[0].computation_progress.lock().unwrap().attempts,
                i + 1
            );
            drop(to_attempt);
            setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        }
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_discard_old_and_non_canonical_requests() {
        // Given: a request queue with two request from two different blocks
        let (mut pending_requests, mut setup) = TestSetup::new();
        let _req1 = setup.add_request_leader();
        let block_height_req_1 = setup.update(&mut pending_requests);
        let req2 = setup.add_request_leader();
        let block_height_req_2 = setup.update(&mut pending_requests);

        // When: we set the network height past the expiry of the first, but before expiry of the
        // second signature
        setup.set_participant_network_height(block_height_req_1 + REQUEST_EXPIRATION_BLOCKS);

        // Then: The first request expired, so only the second one is returned.
        let to_attempt1 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt1.len(), 1);
        assert_eq!(to_attempt1[0].request.get_id(), req2.get_id());

        // When: we set participants to a newer height, expiring the second request as well;
        drop(to_attempt1);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        setup.set_participant_network_height(block_height_req_2 + REQUEST_EXPIRATION_BLOCKS);
        // Then: it should not retry.
        assert_eq!(pending_requests.get_requests_to_attempt().len(), 0);

        // When: we get a third request that is now recent enough
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let req3 = setup.add_request_leader();
        setup.update(&mut pending_requests);

        // Then: we should attempt it
        let to_attempt2 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt2.len(), 1);
        assert_eq!(to_attempt2[0].request.get_id(), req3.get_id());

        // When: we drop the attempt and have a fork in the chain
        // When: Add a new request in a different fork that becomes the canonical chain.
        drop(to_attempt2);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let req4 = setup.add_request_leader();
        setup.update_canonical_fork(&mut pending_requests);

        // Then: Req3 is now on a non-canonical fork so should not be attempted.
        let to_attempt3 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt3.len(), 1);
        assert_eq!(to_attempt3[0].request.get_id(), req4.get_id());

        // When: Bring req3's block back to canonical;
        drop(to_attempt3);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let req5 = setup.add_request_leader();
        setup.update(&mut pending_requests);

        // Then: we should attempt that instead.
        let to_attempt4 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt4.len(), 2);
        assert!(set_equals(
            &to_attempt4
                .iter()
                .map(|a| a.request.get_id())
                .collect::<Vec<_>>(),
            &[req3.get_id(), req5.get_id()]
        ));
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_fallback_leader() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();

        // Indexer 0 is offline; indexer 2 is stale.
        setup.network_api.bring_down(setup.participant_ids[0]);
        setup
            .network_api
            .set_height(setup.participant_ids[0], BlockHeight::from(100));
        setup
            .network_api
            .set_height(setup.participant_ids[1], BlockHeight::from(100));
        setup
            .network_api
            .set_height(setup.participant_ids[2], BlockHeight::from(80)); // stale
        setup
            .network_api
            .set_height(setup.participant_ids[3], BlockHeight::from(100));

        let req1 = setup.add_request_leader_order(&[0, 1]);
        let req2 = setup.add_request_leader_order(&[2, 0, 1]);
        let _req3 = setup.add_request_leader_order(&[3, 1]);
        setup.update(&mut pending_requests);

        // Then
        // Since 0 and 2 are unavailable, and we are the first available leader for req1 and req2,
        // we should attempt these.
        let to_attempt1 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt1.len(), 2);
        assert!(set_equals(
            &to_attempt1
                .iter()
                .map(|a| a.request.get_id())
                .collect::<Vec<_>>(),
            &[req1.get_id(), req2.get_id()]
        ));

        drop(to_attempt1);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);

        // Bring up node 0. It is again the first available leader for req1 and req2, so node 1
        // should only attempt req4, for which it is the preferred leader.
        setup.network_api.bring_up(setup.participant_ids[0]);
        let req4 = setup.add_request_leader_order(&[1]);
        setup.update(&mut pending_requests);
        let to_attempt2 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt2.len(), 1);
        assert_eq!(to_attempt2[0].request.get_id(), req4.get_id());

        drop(to_attempt2);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);

        // Bring down node 0 again. Now, node 1 should retry req1, req2 again, as well as req4.
        setup.network_api.bring_down(setup.participant_ids[0]);
        let to_attempt3 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt3.len(), 3);
        assert!(set_equals(
            &to_attempt3
                .iter()
                .map(|a| a.request.get_id())
                .collect::<Vec<_>>(),
            &[req1.get_id(), req2.get_id(), req4.get_id()]
        ));

        // Node 0 actually manages to complete req1 and req4 somehow. Node 1 should not retry
        // these anymore.
        drop(to_attempt3);
        setup.add_indexed_respond_tx(req1.get_id());
        setup.add_indexed_respond_tx(req4.get_id());
        setup.update(&mut pending_requests);
        setup.update(&mut pending_requests);
        setup.update(&mut pending_requests);
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);

        let to_attempt4 = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt4.len(), 1);
        assert_eq!(to_attempt4[0].request.get_id(), req2.get_id());
    }

    #[test]
    fn get_requests_to_attempt__should_not_attempt_as_preferred_leader_when_a_majority_is_ahead() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let me = setup.participant_ids[TestSetup::MY_INDEX];
        let req = setup.add_request_leader();
        setup.update(&mut pending_requests);
        let peers = setup.participant_ids.iter().filter(|p| **p != me);
        for peer in peers.clone() {
            setup.network_api.set_height(*peer, BlockHeight::from(120));
        }

        // When
        let to_attempt = pending_requests.get_requests_to_attempt();

        // Then
        assert!(to_attempt.is_empty());
        assert_eq!(
            pending_requests
                .leader_reader
                .read_leader_candidates()
                .filter_leader_candidates_for_request(&req),
            peers.copied().collect()
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_attempt_as_secondary_after_failover_interval() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader_order(&[0, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        let attempts_initially = pending_requests.get_requests_to_attempt();
        setup.advance_clock(LEADER_FAILOVER_INTERVAL - CHECK_EACH_REQUEST_INTERVAL);
        let attempts_before_slot = pending_requests.get_requests_to_attempt();
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let attempts_at_slot = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(attempts_initially.len(), 0);
        assert_eq!(attempts_before_slot.len(), 0);
        assert_eq!(attempts_at_slot.len(), 1);
        assert_eq!(attempts_at_slot[0].request.get_id(), req.get_id());
        assert_eq!(
            attempts_at_slot[0]
                .computation_progress
                .lock()
                .unwrap()
                .presumed_leader,
            Some(setup.participant_ids[TestSetup::MY_INDEX])
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_attempt_as_tertiary_after_two_failover_intervals() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader_order(&[0, 2, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        setup.advance_clock(LEADER_FAILOVER_INTERVAL);
        let attempts_after_one_interval = pending_requests.get_requests_to_attempt();
        setup.advance_clock(LEADER_FAILOVER_INTERVAL);
        let attempts_after_two_intervals = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(attempts_after_one_interval.len(), 0);
        assert_eq!(attempts_after_two_intervals.len(), 1);
        assert_eq!(
            attempts_after_two_intervals[0].request.get_id(),
            req.get_id()
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_shift_failover_slot_when_prior_leader_offline() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        setup.network_api.bring_down(setup.participant_ids[2]);
        let req = setup.add_request_leader_order(&[0, 2, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        setup.advance_clock(LEADER_FAILOVER_INTERVAL);
        let attempts_at_secondary_slot = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(attempts_at_secondary_slot.len(), 1);
        assert_eq!(attempts_at_secondary_slot[0].request.get_id(), req.get_id());
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_not_attempt_beyond_failover_depth() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::with_participant_count(5);
        let _req = setup.add_request_leader_order(&[0, 2, 3, 4, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        setup.advance_clock(10 * LEADER_FAILOVER_INTERVAL);
        let attempts = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(attempts.len(), 0);
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__failover_leader_should_stop_after_attempt_budget_without_dropping() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader_order(&[0, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);
        setup.advance_clock(LEADER_FAILOVER_INTERVAL);

        // When
        let mut attempts_made = 0;
        for _ in 0..2 * MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER {
            attempts_made += pending_requests.get_requests_to_attempt().len() as u64;
            setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        }
        let still_queued = pending_requests.requests.contains_key(&req.get_id());

        // Then
        assert_eq!(attempts_made, MAX_ATTEMPTS_PER_REQUEST_AS_FAILOVER_LEADER);
        assert!(still_queued);
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_pending_requests__should_not_attempt_as_secondary_after_response_indexed() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_leader_order(&[0, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        setup.advance_clock(LEADER_FAILOVER_INTERVAL / 2);
        setup.add_indexed_respond_tx(req.get_id());
        setup.update(&mut pending_requests);
        setup.advance_clock(LEADER_FAILOVER_INTERVAL);
        let attempts_past_slot = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(attempts_past_slot.len(), 0);
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn test_request__latency_debug_should_display_time() {
        // Given: a request queue with a request as leader
        let (mut pending_requests, mut setup) = TestSetup::new();
        setup.advance_clock(Duration::seconds(1));
        let req1 = setup.add_request_leader();
        setup.update(&mut pending_requests);
        // When: we are lagging behind
        setup.advance_clock(Duration::microseconds(2432123));
        // When: we have a response in the subsequent block
        setup.add_indexed_respond_tx(req1.get_id());
        setup.update(&mut pending_requests);
        setup.advance_clock(Duration::seconds(1));
        // When: we finalize request and response
        setup.update(&mut pending_requests);
        setup.update(&mut pending_requests);
        setup.advance_clock(Duration::seconds(1));
        // Poll so the queue notices the response is final and records latency into
        // `recently_completed_requests` via the `Resolve` arm.
        let _ = pending_requests.get_requests_to_attempt();

        // Then: we expect to see the time delay reflected in the debug message
        let debug = format!("{:?}", pending_requests);
        assert!(
            debug.contains("blk        101 ->        102 (+1, 2s432ms)"),
            "{}",
            debug
        );
        // And: the resolved request appears exactly once in `recently_completed_requests`
        // (regression guard — the Resolve arm used to double-record by both adding a
        // delay row inside the loop and letting the post-loop add a `None`-delay row.)
        assert_eq!(
            debug.matches("[completed]").count(),
            1,
            "expected exactly one completed-request row, got duplicates:\n{}",
            debug
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_not_expire_request_at_expiration_boundary() {
        // Given: one leader request at block height H
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req1 = setup.add_request_leader();
        let block_height = setup.update(&mut pending_requests);

        // When: set network height to H + REQUEST_EXPIRATION_BLOCKS - 1
        setup.set_participant_network_height(
            (block_height + REQUEST_EXPIRATION_BLOCKS).saturating_sub(BlockCount::from(1)),
        );

        // Then: request is NOT expired (returned by get_requests_to_attempt)
        let to_attempt = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt.len(), 1);
        assert_eq!(to_attempt[0].request.get_id(), req1.get_id());
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_expire_request_past_expiration_boundary() {
        // Given: one leader request at block height H
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req1 = setup.add_request_leader();
        let block_height = setup.update(&mut pending_requests);
        assert!(
            pending_requests.requests.contains_key(&req1.get_id()),
            "request should be in the queue"
        );

        // When: set network height to H + REQUEST_EXPIRATION_BLOCKS
        setup.set_participant_network_height(block_height + REQUEST_EXPIRATION_BLOCKS);

        // Then: request IS expired, not returned by get_requests_to_attempt and removed from
        // queue.
        let to_attempt = pending_requests.get_requests_to_attempt();
        assert_eq!(to_attempt.len(), 0);
        assert!(
            !pending_requests.requests.contains_key(&req1.get_id()),
            "expired request should be removed from the queue"
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_not_time_out_request_when_own_indexer_is_behind() {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_follower();
        let block_height = setup.update(&mut pending_requests);
        let me = setup.participant_ids[TestSetup::MY_INDEX];

        // When
        setup.network_api.set_height(me, block_height);
        for (i, p) in setup.participant_ids.iter().enumerate() {
            if i != TestSetup::MY_INDEX {
                setup
                    .network_api
                    .set_height(*p, block_height + REQUEST_EXPIRATION_BLOCKS);
            }
        }

        // Then
        assert!(pending_requests.get_requests_to_attempt().is_empty());
        assert!(
            pending_requests.requests.contains_key(&req.get_id()),
            "request must not be dropped as timed out while our own indexer is behind"
        );
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_time_out_request_when_own_indexer_advanced_past_expiration()
    {
        // Given
        let (mut pending_requests, mut setup) = TestSetup::new();
        let req = setup.add_request_follower();
        let block_height = setup.update(&mut pending_requests);
        let me = setup.participant_ids[TestSetup::MY_INDEX];

        // When
        setup
            .network_api
            .set_height(me, block_height + REQUEST_EXPIRATION_BLOCKS);
        for (i, p) in setup.participant_ids.iter().enumerate() {
            if i != TestSetup::MY_INDEX {
                setup.network_api.set_height(*p, block_height);
            }
        }

        // Then
        assert!(pending_requests.get_requests_to_attempt().is_empty());
        assert!(!pending_requests.requests.contains_key(&req.get_id()));
    }

    #[derive(Debug)]
    struct TestLeaderCandidates {
        leader_candidates: Arc<Mutex<HashSet<ParticipantId>>>,
    }

    impl ReadLeaderCandidates for TestLeaderCandidates {
        type LeaderCandidates = Self;

        fn read_leader_candidates(&self) -> Self {
            Self {
                leader_candidates: self.leader_candidates.clone(),
            }
        }
    }

    impl FilterLeaderCandidatesForRequest for TestLeaderCandidates {
        fn filter_leader_candidates_for_request(
            &self,
            _request: &Request,
        ) -> HashSet<ParticipantId> {
            self.leader_candidates.lock().unwrap().clone()
        }
    }

    impl TestLeaderCandidates {
        fn new(leader_candidates: HashSet<ParticipantId>) -> Self {
            Self {
                leader_candidates: Arc::new(Mutex::new(leader_candidates)),
            }
        }
    }

    /// A request's leader order starts with participant 0 and then us; participant 0 is not
    /// eligible, so leadership falls to us and we attempt the request.
    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_reroute_leadership_when_first_leader_is_not_eligible() {
        // Given
        let leader_reader = TestLeaderCandidates::new(HashSet::new());
        let leader_candidates = leader_reader.leader_candidates.clone();
        let (mut pending_requests, mut setup) = TestSetup::with_leader_reader(leader_reader);
        *leader_candidates.lock().unwrap() = setup.participant_ids[1..].iter().copied().collect();
        let req = setup.add_request_leader_order(&[0, TestSetup::MY_INDEX]);
        setup.update(&mut pending_requests);

        // When
        let to_attempt = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(to_attempt.len(), 1);
        assert_eq!(to_attempt[0].request.get_id(), req.get_id());
    }

    #[test_log::test]
    #[expect(non_snake_case)]
    fn get_requests_to_attempt__should_park_request_until_a_leader_is_eligible() {
        // Given
        let leader_reader = TestLeaderCandidates::new(HashSet::new());
        let leader_candidates = leader_reader.leader_candidates.clone();
        let (mut pending_requests, mut setup) = TestSetup::with_leader_reader(leader_reader);
        let req = setup.add_request_leader();
        setup.update(&mut pending_requests);

        // When
        let to_attempt = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(to_attempt.len(), 0);
        assert!(pending_requests.requests.contains_key(&req.get_id()));

        // When
        *leader_candidates.lock().unwrap() = setup.participant_ids.iter().copied().collect();
        setup.advance_clock(CHECK_EACH_REQUEST_INTERVAL);
        let to_attempt = pending_requests.get_requests_to_attempt();

        // Then
        assert_eq!(to_attempt.len(), 1);
        assert_eq!(to_attempt[0].request.get_id(), req.get_id());
    }

    #[test]
    fn get_requests_to_attempt__should_attempt_requests_of_all_types() {
        // Given
        let (mut pending_requests, _setup, requests) =
            pending_requests_with_one_request_of_each_type();

        // When
        let to_attempt = pending_requests.get_requests_to_attempt();

        // Then
        let attempted_ids: HashSet<RequestId> = to_attempt
            .iter()
            .map(|attempt| attempt.request.get_id())
            .collect();
        let expected_ids: HashSet<RequestId> = requests.iter().map(Request::get_id).collect();
        assert_eq!(attempted_ids, expected_ids);
    }

    #[test]
    fn pending_requests_debug__should_list_the_requests_of_all_types() {
        // Given
        let (pending_requests, _setup, requests) = pending_requests_with_one_request_of_each_type();

        // When
        let debug = format!("{:?}", pending_requests);

        // Then
        let listed_types_and_id_prefixes: HashSet<(String, String)> = debug
            .lines()
            .filter_map(|line| {
                let (before_block, _) = line.split_once(" blk ")?;
                let (_, after_id) = line.split_once(" id: ")?;
                let request_type = before_block.split_whitespace().last()?;
                Some((request_type.to_string(), after_id[..6].to_string()))
            })
            .collect();
        let expected_types_and_id_prefixes: HashSet<(String, String)> = requests
            .iter()
            .map(|request| {
                (
                    request.get_type().to_string(),
                    request.get_id().to_string()[..6].to_string(),
                )
            })
            .collect();
        assert_eq!(listed_types_and_id_prefixes, expected_types_and_id_prefixes);
    }

    #[test]
    fn pending_requests_debug__should_print_the_heading_after_the_leader_reader() {
        // Given
        let (pending_requests, _setup) =
            TestSetup::with_leader_reader(TestLeaderCandidates::new(HashSet::new()));

        // When
        let debug = format!("{:?}", pending_requests);

        // Then
        assert_eq!(
            debug,
            format!("{:?}Recent requests:\n", pending_requests.leader_reader)
        );
    }

    #[test]
    fn pending_requests__should_report_the_requests_of_each_type_in_its_metrics() {
        // Given
        let (mut pending_requests, mut setup, _requests) =
            pending_requests_with_one_request_of_each_type();
        setup.add_request_leader();
        setup.add_request_leader();

        // When
        setup.update(&mut pending_requests);
        pending_requests.get_requests_to_attempt();

        // Then
        let reported = |request_type: RequestType| {
            let request_type_label = request_type.to_string();
            (
                metrics::MPC_PENDING_REQUESTS_QUEUE_REQUESTS_INDEXED_TOTAL
                    .with_label_values(&[request_type_label.as_str()])
                    .get(),
                metrics::MPC_PENDING_REQUESTS_QUEUE_SIZE
                    .with_label_values(&[request_type_label.as_str()])
                    .get(),
                metrics::MPC_PENDING_REQUESTS_QUEUE_ATTEMPTS_GENERATED_TOTAL
                    .with_label_values(&[request_type_label.as_str()])
                    .get(),
            )
        };
        // The metrics are process global: the counts are exact because nextest runs each test
        // in its own process.
        assert_eq!(
            [
                reported(RequestType::Signature),
                reported(RequestType::CKD),
                reported(RequestType::VerifyForeignTx),
            ],
            [(3, 3, 3), (1, 1, 1), (1, 1, 1)]
        );
    }

    fn pending_requests_with_one_request_of_each_type() -> (
        TestPendingRequests<TestLeaderCandidates>,
        TestSetup,
        [Request; 3],
    ) {
        let leader_reader = TestLeaderCandidates::new(HashSet::new());
        let leader_candidates = leader_reader.leader_candidates.clone();
        let (mut pending_requests, mut setup) = TestSetup::with_leader_reader(leader_reader);
        *leader_candidates.lock().unwrap() =
            HashSet::from([setup.participant_ids[TestSetup::MY_INDEX]]);
        let requests = [
            make_request(&setup.participant_ids, &[], &mut setup.rng),
            Request::CKD(CKDRequest {
                id: CryptoHash([1; 32]).into(),
                receipt_id: CryptoHash([0; 32]),
                app_public_key: dtos::CKDAppPublicKey::AppPublicKey(
                    "bls12381g1:6KtVVcAAGacrjNGePN8bp3KV6fYGrw1rFsyc7cVJCqR16Zc2ZFg3HX3hSZxSfv1oH6"
                        .parse()
                        .unwrap(),
                ),
                app_id: [0; 32].into(),
                timestamp_nanosec: 0,
                domain_id: DomainId::legacy_ecdsa_id(),
            }),
            Request::VerifyForeignTx(VerifyForeignTxRequest {
                id: CryptoHash([2; 32]).into(),
                receipt_id: CryptoHash([0; 32]),
                request: dtos::ForeignChainRpcRequest::Bitcoin(dtos::BitcoinRpcRequest {
                    tx_id: dtos::BitcoinTxId([0; 32]),
                    confirmations: 2.into(),
                    extractors: [dtos::BitcoinExtractor::BlockHash].into(),
                }),
                payload_version: dtos::ForeignTxPayloadVersion::V1,
                expected_payload_hash: None,
                timestamp_nanosec: 0,
                domain_id: DomainId::legacy_ecdsa_id(),
            }),
        ];
        setup.requests_to_submit = requests.to_vec();
        setup.update(&mut pending_requests);
        (pending_requests, setup, requests)
    }
}
