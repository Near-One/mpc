#![expect(non_snake_case)]
use chain_gateway::errors::ChainGatewayError;
use chain_gateway::{ChainGateway, NodeConfig};
use rstest::rstest;
use tokio_util::sync::CancellationToken;

use crate::common::node::{LocalNode, LocalNodeBuilder};

#[rstest]
#[case(None, Some(1), true)]
#[case(Some(1), Some(2), true)]
#[case(Some(1), None, false)]
#[case(Some(1), Some(0), false)]
#[case(Some(1), Some(1), false)]
#[tokio::test]
async fn chain_gateway_start__should_wipe_near_data_when_the_wipe_token_is_set(
    #[case] existing_wipe_token: Option<u64>,
    #[case] wipe_token: Option<u64>,
    #[case] should_wipe: bool,
) {
    // Given
    let home_dir = tempfile::tempdir().unwrap();
    if let Some(existing_wipe_token) = existing_wipe_token {
        let token_path = home_dir.path().join(".near_data_wipe_token");
        durable_fs::write_file_durably(
            token_path.as_path(),
            existing_wipe_token.to_string().as_bytes(),
        )
        .unwrap();
    }
    let near_data_dir = chain_gateway::near_data_dir(home_dir.path());
    let stale_file = near_data_dir.join("stale");
    std::fs::create_dir_all(&near_data_dir).unwrap();
    std::fs::write(&stale_file, b"stale").unwrap();
    let mut node_builder = LocalNodeBuilder::new("validator", home_dir);
    if let Some(wipe_token) = wipe_token {
        node_builder = node_builder.with_wipe_near_data_token(wipe_token);
    }

    // When
    let LocalNode {
        home_dir: _home_dir,
        node_handle: _node_handle,
        ..
    } = node_builder.start(None, CancellationToken::new()).await;

    // Then
    assert_eq!(
        (stale_file.exists(), near_data_dir.exists()),
        (!should_wipe, true)
    );
}

#[tokio::test]
async fn chain_gateway_start__should_return_an_error_when_the_wipe_target_is_outside_the_home_dir()
{
    // Given
    let home_dir = tempfile::tempdir().unwrap();
    let home_path = home_dir.path().to_path_buf();
    let store_path = "../escape";
    let _node_builder = LocalNodeBuilder::new("validator", home_dir).with_store_path(store_path);
    let node_config = NodeConfig::new(home_path.clone()).with_wipe_near_data_token(1);

    // When
    let result = ChainGateway::start(node_config, None, CancellationToken::new()).await;

    // Then
    let wipe_target = home_path.join(store_path);
    assert_eq!(
        result.err(),
        Some(ChainGatewayError::NearDataWipeFailed {
            msg: format!("refusing to wipe {wipe_target:?}: not a subdirectory of {home_path:?}"),
        })
    );
}
