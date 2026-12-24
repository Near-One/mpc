use std::collections::BTreeMap;

use derive_more::{Deref, DerefMut};
use near_indexer_primitives::types::AccountId;

use crate::{
    account_id_compat,
    event_subscriber::{
        block_events::BlockEventId,
        subscriber::{BlockEventSubscription, BlockEventSubscriptions},
    },
};

pub(super) struct StreamerConfig {
    pub(super) block_events: BlockEvents,
    pub(super) buffer_size: usize,
}

// helper struct for efficient access
pub(super) struct BlockEvents {
    pub(super) receipt_executor_events: ReceiptExecutorEventIdsByContractIds,
    pub(super) receipt_receiver_events: ReceiptReceiverEventIdsByContractIds,
    pub(super) executor_logs_events: BTreeMap<AccountId, Vec<BlockEventId>>,
}

#[derive(Default, Deref, DerefMut)]
pub(super) struct ReceiptReceiverEventIdsByContractIds(
    BTreeMap<AccountId, ReceiptReceiverEventIdsByMethodNames>,
);

#[derive(Default, Deref, DerefMut)]
pub(super) struct ReceiptReceiverEventIdsByMethodNames(BTreeMap<String, Vec<BlockEventId>>);

#[derive(Default, Deref, DerefMut)]
pub(super) struct ReceiptExecutorEventIdsByContractIds(
    BTreeMap<AccountId, ReceiptExecutorEventIdsByMethodNames>,
);

#[derive(Default, Deref, DerefMut)]
pub(super) struct ReceiptExecutorEventIdsByMethodNames(BTreeMap<String, Vec<BlockEventId>>);

impl From<BlockEventSubscriptions> for StreamerConfig {
    fn from(value: BlockEventSubscriptions) -> Self {
        let mut receipt_executor_events = ReceiptExecutorEventIdsByContractIds::default();
        let mut receipt_receiver_events = ReceiptReceiverEventIdsByContractIds::default();
        let mut executor_logs_events = BTreeMap::<AccountId, Vec<BlockEventId>>::new();
        for (id, filter) in value.subscriptions {
            match filter {
                BlockEventSubscription::ExecutorFunctionCallSuccessWithPromise {
                    transaction_outcome_executor_id,
                    method_name,
                } => {
                    receipt_executor_events
                        .entry(account_id_compat::to_near_internal(
                            &transaction_outcome_executor_id,
                        ))
                        .or_default()
                        .entry(method_name)
                        .or_default()
                        .push(id);
                }
                BlockEventSubscription::ReceiverFunctionCall {
                    receipt_receiver_id,
                    method_name,
                } => {
                    receipt_receiver_events
                        .entry(account_id_compat::to_near_internal(&receipt_receiver_id))
                        .or_default()
                        .entry(method_name)
                        .or_default()
                        .push(id);
                }
                BlockEventSubscription::ExecutorLogs { executor_id } => {
                    executor_logs_events
                        .entry(account_id_compat::to_near_internal(&executor_id))
                        .or_default()
                        .push(id);
                }
            }
        }

        let block_events = BlockEvents {
            receipt_executor_events,
            receipt_receiver_events,
            executor_logs_events,
        };

        let buffer_size = value.buffer_size;
        StreamerConfig {
            block_events,
            buffer_size,
        }
    }
}
