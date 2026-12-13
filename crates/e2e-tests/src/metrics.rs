/// Metric names and series scraped from the `/metrics` endpoint of mpc-node.
/// Centralised here so it's easy to see which metrics the e2e tests depend on.
pub const OWNED_TRIPLES_AVAILABLE: &str = "mpc_owned_num_triples_available";
pub const OWNED_TRIPLES_ONLINE: &str = "mpc_owned_num_triples_online";
pub const OWNED_TRIPLES_OFFLINE: &str = "mpc_owned_num_triples_with_offline_participant";

pub const SIGNATURES_QUEUE_SIZE: &str =
    r#"mpc_pending_requests_queue_size{request_type="signature"}"#;
pub const SIGNATURES_QUEUE_REQUESTS_INDEXED: &str =
    r#"mpc_pending_requests_queue_requests_indexed_total{request_type="signature"}"#;
pub const SIGNATURES_QUEUE_RESPONSES_INDEXED: &str =
    r#"mpc_pending_requests_queue_responses_indexed_total{request_type="signature"}"#;
pub const SIGNATURES_QUEUE_MATCHING_RESPONSES: &str =
    r#"mpc_pending_requests_queue_matching_responses_indexed_total{request_type="signature"}"#;
pub const SIGNATURES_QUEUE_ATTEMPTS: &str =
    r#"mpc_pending_requests_queue_attempts_generated_total{request_type="signature"}"#;

pub const CKDS_QUEUE_SIZE: &str = r#"mpc_pending_requests_queue_size{request_type="ckd"}"#;
pub const CKDS_QUEUE_REQUESTS_INDEXED: &str =
    r#"mpc_pending_requests_queue_requests_indexed_total{request_type="ckd"}"#;
pub const CKDS_QUEUE_RESPONSES_INDEXED: &str =
    r#"mpc_pending_requests_queue_responses_indexed_total{request_type="ckd"}"#;
pub const CKDS_QUEUE_MATCHING_RESPONSES: &str =
    r#"mpc_pending_requests_queue_matching_responses_indexed_total{request_type="ckd"}"#;
pub const CKDS_QUEUE_ATTEMPTS: &str =
    r#"mpc_pending_requests_queue_attempts_generated_total{request_type="ckd"}"#;

pub const FAILOVER_LEADER_ATTEMPTS: &str = "mpc_failover_leader_attempts_total";

pub const INDEXER_LATEST_BLOCK_HEIGHT: &str = "mpc_indexer_latest_block_height";

pub const TIMEOUTS_INDEXED: &str = "mpc_num_fail_on_timeout_indexed";

pub const LAST_BACKUP_SERVED_EPOCH: &str = "mpc_last_backup_served_epoch";

pub const FOREIGN_CHAIN_RPC_PROVIDERS_CONFIGURED: &str =
    "mpc_foreign_chain_rpc_providers_configured";
pub const FOREIGN_CHAIN_RPC_PROVIDERS_HEALTHY: &str = "mpc_foreign_chain_rpc_providers_healthy";
