use std::path::PathBuf;

use near_indexer::{
    AwaitForNodeSyncedEnum, IndexerConfig, SyncModeEnum, near_primitives::types::Finality,
};

pub struct NodeConfig {
    pub(crate) indexer_config: IndexerConfig,
    pub(crate) wipe_near_data_token: u64,
}

impl NodeConfig {
    pub fn new(home_dir: PathBuf) -> Self {
        Self {
            indexer_config: IndexerConfig {
                home_dir,
                validate_genesis: false,
                // TODO(#4827): take streamer settings only together with block subscriptions
                sync_mode: SyncModeEnum::LatestSynced,
                await_for_node_synced: AwaitForNodeSyncedEnum::WaitForFullSync,
                finality: Finality::None,
                skip_broken_blocks: false,
            },
            wipe_near_data_token: 0,
        }
    }

    pub fn with_validate_genesis(mut self, validate_genesis: bool) -> Self {
        self.indexer_config.validate_genesis = validate_genesis;
        self
    }

    pub fn with_sync_mode(mut self, sync_mode: SyncModeEnum) -> Self {
        self.indexer_config.sync_mode = sync_mode;
        self
    }

    pub fn with_await_for_node_synced(
        mut self,
        await_for_node_synced: AwaitForNodeSyncedEnum,
    ) -> Self {
        self.indexer_config.await_for_node_synced = await_for_node_synced;
        self
    }

    pub fn with_finality(mut self, finality: Finality) -> Self {
        self.indexer_config.finality = finality;
        self
    }

    pub fn with_wipe_near_data_token(mut self, wipe_near_data_token: u64) -> Self {
        self.wipe_near_data_token = wipe_near_data_token;
        self
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use std::path::PathBuf;

    use near_indexer::{
        AwaitForNodeSyncedEnum, IndexerConfig, SyncModeEnum, near_primitives::types::Finality,
    };

    use super::NodeConfig;

    #[test]
    fn node_config__should_apply_every_override() {
        // Given
        let home_dir = PathBuf::from("near-home");
        let preset = NodeConfig::new(home_dir.clone()).indexer_config;
        let expected_indexer_config = IndexerConfig {
            validate_genesis: true,
            sync_mode: SyncModeEnum::BlockHeight(42),
            await_for_node_synced: AwaitForNodeSyncedEnum::StreamWhileSyncing,
            finality: Finality::Final,
            ..preset
        };
        let expected_wipe_near_data_token = 7;

        // When
        let config = NodeConfig::new(home_dir)
            .with_validate_genesis(expected_indexer_config.validate_genesis)
            .with_sync_mode(expected_indexer_config.sync_mode.clone())
            .with_await_for_node_synced(expected_indexer_config.await_for_node_synced.clone())
            .with_finality(expected_indexer_config.finality.clone())
            .with_wipe_near_data_token(expected_wipe_near_data_token);

        // Then
        assert_eq!(
            (
                format!("{:?}", config.indexer_config),
                config.wipe_near_data_token
            ),
            (
                format!("{expected_indexer_config:?}"),
                expected_wipe_near_data_token
            )
        );
    }

    #[test]
    fn node_config__should_not_request_a_near_data_wipe_by_default() {
        // Given
        let home_dir = PathBuf::from("near-home");

        // When
        let config = NodeConfig::new(home_dir);

        // Then
        assert_eq!(config.wipe_near_data_token, 0);
    }
}
