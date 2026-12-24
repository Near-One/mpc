use near_contract_transport::BlockCount;
use near_indexer::IndexerExecutionOutcomeWithReceipt;
use near_indexer_primitives::{
    CryptoHash,
    types::FunctionArgs,
    views::{ActionView, ExecutionStatusView, ReceiptEnumView, ReceiptView},
};

use crate::{
    account_id_compat,
    errors::ChainGatewayError,
    event_subscriber::{
        block_events::{
            BlockContext, BlockUpdate, EventData, ExecutorFunctionCallSuccessWithPromiseData,
            ExecutorLogsData, MatchedEvent, ReceiverFunctionCallData,
        },
        metrics::{
            MPC_BLOCK_UPDATES_DROPPED, MPC_BLOCKS_RECEIVED_FROM_INDEXER,
            MPC_INDEXER_LATEST_BLOCK_HEIGHT, MPC_INDEXER_LATEST_BLOCK_TIMESTAMP_SECONDS,
            MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES,
            MPC_INDEXER_NUM_UNCONVERTIBLE_PREDECESSOR_IDS,
        },
        recent_blocks_tracker::{AddBlockResult, RecentBlocksTracker},
        stats::IndexerStats,
    },
};

use super::config::{BlockEvents, ReceiptExecutorEventIdsByMethodNames};

pub(super) async fn listen_blocks(
    mut stream: tokio::sync::mpsc::Receiver<near_indexer_primitives::StreamerMessage>,
    block_events: BlockEvents,
    stats_tx: tokio::sync::watch::Sender<IndexerStats>,
    block_update_sender: tokio::sync::mpsc::Sender<BlockUpdate>,
    number_of_tracked_blocks: u64,
) -> Result<(), ChainGatewayError> {
    let mut blocks_processed_count: u64 = 0;
    let mut recent_blocks_tracker =
        RecentBlocksTracker::new(BlockCount::new(number_of_tracked_blocks));
    loop {
        let streamer_message = stream
            .recv()
            .await
            .ok_or(ChainGatewayError::BlockEventIndexerDropped)?;
        MPC_BLOCKS_RECEIVED_FROM_INDEXER.inc();
        let context = make_context(&streamer_message);
        record_streamed_block(&context);
        let AddBlockResult { block_status } = recent_blocks_tracker.add_block(&context);
        let matched_events = match_block_events(streamer_message, &block_events);
        blocks_processed_count = blocks_processed_count.saturating_add(1);
        stats_tx.send_modify(|s| {
            s.blocks_processed_count = blocks_processed_count;
            s.last_processed_block_height = context.height;
        });

        // TODO(#2626): skip the work below for blocks older than the node's
        // request-expiration horizon, once chain-gateway is integrated.
        if !matched_events.is_empty() {
            let permit = match block_update_sender.try_reserve() {
                Ok(permit) => permit,
                Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                    tracing::warn!(
                        block_context = ?context,
                        "dropping block update because channel is full",
                    );
                    MPC_BLOCK_UPDATES_DROPPED.inc();
                    continue;
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return Err(ChainGatewayError::BlockEventReceiverDropped);
                }
            };
            permit.send(BlockUpdate {
                context,
                status: block_status,
                events: matched_events,
            });
        }
    }
}

fn record_streamed_block(context: &BlockContext) {
    MPC_INDEXER_LATEST_BLOCK_HEIGHT
        .set(i64::try_from(u64::from(context.height)).unwrap_or(i64::MAX));
    MPC_INDEXER_LATEST_BLOCK_TIMESTAMP_SECONDS
        .set(i64::try_from(context.timestamp_nanosec / 1_000_000_000).unwrap_or(i64::MAX));
}

fn make_context(streamer_message: &near_indexer_primitives::StreamerMessage) -> BlockContext {
    BlockContext {
        hash: streamer_message.block.header.hash,
        height: streamer_message.block.header.height.into(),
        prev_hash: streamer_message.block.header.prev_hash,
        timestamp_nanosec: streamer_message.block.header.timestamp_nanosec,
        last_final_block: streamer_message.block.header.last_final_block,
    }
}

fn match_block_events(
    streamer_message: near_indexer_primitives::StreamerMessage,
    block_events: &BlockEvents,
) -> Vec<MatchedEvent> {
    let mut processed_events = vec![];
    for shard in streamer_message.shards {
        for outcome in &shard.receipt_execution_outcomes {
            MPC_INDEXER_NUM_RECEIPT_EXECUTION_OUTCOMES.inc();
            // TODO(#2639): This matches the current behavior in the mpc-node.
            // But we should investigate if receiver_id and executor_id are always a
            // match. If so, we can simplify and gain a minor performance improvement.
            block_events.process_receipt(&mut processed_events, outcome);
        }
    }
    processed_events
}

impl BlockEvents {
    fn process_logs(
        &self,
        processed_events: &mut Vec<MatchedEvent>,
        outcome: &IndexerExecutionOutcomeWithReceipt,
    ) {
        let execution = &outcome.execution_outcome.outcome;
        let Some(event_ids) = self.executor_logs_events.get(&execution.executor_id) else {
            return;
        };
        // A failed receipt keeps its logs, but has no effect on the contract.
        if execution.logs.is_empty() || !is_success(&execution.status) {
            return;
        }
        for event_id in event_ids {
            processed_events.push(MatchedEvent {
                id: *event_id,
                event_data: EventData::ExecutorLogs(ExecutorLogsData {
                    receipt_id: outcome.receipt.receipt_id,
                    logs: execution.logs.clone(),
                }),
            });
        }
    }

    // Constructs and appends all events matching this receipt to processed_events.
    fn process_receipt(
        &self,
        processed_events: &mut Vec<MatchedEvent>,
        outcome: &IndexerExecutionOutcomeWithReceipt,
    ) {
        self.process_logs(processed_events, outcome);

        // First, check if the executor or receiver of this receipt matches one of the events we
        // are monitoring.
        let execution_outcome = &outcome.execution_outcome;
        let receipt = &outcome.receipt;

        let executor_event_candidates: Option<(
            &ReceiptExecutorEventIdsByMethodNames,
            &CryptoHash,
        )> = {
            if let ExecutionStatusView::SuccessReceiptId(next_receipt_id) =
                &execution_outcome.outcome.status
            {
                let executor_id = &execution_outcome.outcome.executor_id;
                self.receipt_executor_events
                    .get(executor_id)
                    .map(|methods| (methods, next_receipt_id))
            } else {
                None
            }
        };

        let receiver_event_candidates = self.receipt_receiver_events.get(&receipt.receiver_id);

        if executor_event_candidates.is_none() && receiver_event_candidates.is_none() {
            // This receipt does not match any of our executor or receipt receiver filters.
            // We return early and avoid extracting function call args.
            return;
        }

        // It does match one of our events, so now, we extract the function call args and match on
        // the method name.
        // Note: readability would be better if we extracted the methods earlier, but performance
        // would suffer, as we would be extracting function call args for receipts that are of no
        // interest to us.
        let Some((args, contract_method_name)) = try_extract_function_call_args(receipt) else {
            return;
        };

        // Extract ids of receiver events that match this receipt.
        let receiver_event_ids =
            receiver_event_candidates.and_then(|candidates| candidates.get(contract_method_name));

        if let Some(receiver_event_ids) = receiver_event_ids {
            let is_success = is_success(&execution_outcome.outcome.status);

            for event_id in receiver_event_ids {
                processed_events.push(MatchedEvent {
                    id: *event_id,
                    event_data: EventData::ReceiverFunctionCall(ReceiverFunctionCallData {
                        receipt_id: receipt.receipt_id,
                        is_success,
                    }),
                });
            }
        }

        // Extract ids of executor events that match this receipt. If we don't have any, we can
        // return here, as our work is done.
        let Some((executor_event_ids, next_receipt_id)) = executor_event_candidates else {
            return;
        };
        let Some(executor_event_ids) = executor_event_ids.get(contract_method_name) else {
            return;
        };

        let predecessor_id = match account_id_compat::from_near_internal(&receipt.predecessor_id) {
            Ok(predecessor_id) => predecessor_id,
            Err(err) => {
                tracing::error!(
                    %err,
                    receipt_id = %receipt.receipt_id,
                    predecessor_id = %receipt.predecessor_id,
                    "skipping executor event: predecessor is not a valid account ID for this \
                     workspace's `near-account-id`",
                );
                MPC_INDEXER_NUM_UNCONVERTIBLE_PREDECESSOR_IDS.inc();
                return;
            }
        };

        for event_id in executor_event_ids {
            processed_events.push(MatchedEvent {
                id: *event_id,
                event_data: EventData::ExecutorFunctionCallSuccessWithPromise(
                    ExecutorFunctionCallSuccessWithPromiseData {
                        receipt_id: receipt.receipt_id,
                        predecessor_id: predecessor_id.clone(),
                        next_receipt_id: *next_receipt_id,
                        args_raw: args.to_vec(),
                    },
                ),
            });
        }
    }
}

fn is_success(status: &ExecutionStatusView) -> bool {
    matches!(
        status,
        ExecutionStatusView::SuccessValue(_) | ExecutionStatusView::SuccessReceiptId(_)
    )
}

fn try_extract_function_call_args(receipt: &ReceiptView) -> Option<(&FunctionArgs, &String)> {
    let ReceiptEnumView::Action { ref actions, .. } = receipt.receipt else {
        return None;
    };
    if actions.len() != 1 {
        return None;
    }
    let ActionView::FunctionCall {
        ref method_name,
        ref args,
        ..
    } = actions[0]
    else {
        return None;
    };

    tracing::debug!(target: "chain indexer", "found `{}` function call", method_name);

    Some((args, method_name))
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::event_subscriber::{
        block_events::BlockEventId,
        streamer::config::StreamerConfig,
        subscriber::{BlockEventSubscription, BlockEventSubscriptions},
    };
    use rstest::rstest;
    use serde_json::json;

    fn outcome(executor: &str, status: serde_json::Value) -> IndexerExecutionOutcomeWithReceipt {
        let hash = CryptoHash::default();
        serde_json::from_value(json!({
            "execution_outcome": {
                "proof": [],
                "block_hash": hash,
                "id": hash,
                "outcome": {
                    "logs": ["first", "second"],
                    "receipt_ids": [],
                    "gas_burnt": 0,
                    "tokens_burnt": "0",
                    "executor_id": executor,
                    "status": status,
                },
            },
            "receipt": {
                "predecessor_id": "caller.near",
                "receiver_id": executor,
                "receipt_id": hash,
                "receipt": { "Data": { "data_id": hash, "data": null, "is_promise_resume": false } },
            },
        }))
        .unwrap()
    }

    #[rstest]
    #[case::value("contract.near", json!({ "SuccessValue": "" }), true)]
    #[case::promise("contract.near", json!({ "SuccessReceiptId": CryptoHash::default() }), true)]
    #[case::failed("contract.near", json!({ "Failure": { "InvalidTxError": "Expired" } }), false)]
    #[case::other_contract("other.near", json!({ "SuccessValue": "" }), false)]
    fn process_receipt__should_only_emit_logs_of_successful_receipts_on_the_contract(
        #[case] executor: &str,
        #[case] status: serde_json::Value,
        #[case] is_emitted: bool,
    ) {
        // Given
        let mut subscriptions = BlockEventSubscriptions::new(1);
        let id = subscriptions.subscribe(BlockEventSubscription::ExecutorLogs {
            executor_id: "contract.near".parse().unwrap(),
        });
        let StreamerConfig { block_events, .. } = subscriptions.into();
        let mut events = vec![];

        // When
        block_events.process_receipt(&mut events, &outcome(executor, status));

        // Then
        let logs: Vec<(BlockEventId, EventData)> = events
            .into_iter()
            .map(|event| (event.id, event.event_data))
            .collect();
        let expected = is_emitted.then(|| {
            let data = ExecutorLogsData {
                receipt_id: CryptoHash::default(),
                logs: vec!["first".to_string(), "second".to_string()],
            };
            (id, EventData::ExecutorLogs(data))
        });
        assert_eq!(logs, Vec::from_iter(expected));
    }
}
