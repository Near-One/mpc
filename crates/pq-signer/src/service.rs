//! Runs the signer on a NEAR node that is already started.

use anyhow::Context as _;
use base64::{Engine as _, prelude::BASE64_STANDARD};
use chain_gateway::ChainGateway;
use near_account_id::AccountId;
use near_mpc_contract_interface::types::Ed25519PublicKey;
use pq_signer_interface::{SlotId, method_names};

use crate::session::{Config, GenerateAttestation, PublishRegistration, Session};

/// Serves the slot, and registers again whenever a registration ends. Returns only on errors.
///
/// The chain data of the NEAR node must not come from the host, because the signer signs whatever
/// the governance contract requests there.
pub async fn run(
    gateway: &ChainGateway,
    contract_id: AccountId,
    slot: SlotId,
    attester: &impl GenerateAttestation,
) -> anyhow::Result<()> {
    let genesis_hash = gateway
        .genesis_hash()
        .await
        .context("failed to read the genesis hash")?
        .0
        .into();
    let config = Config {
        contract_id,
        genesis_hash,
        slot,
    };
    gateway.ensure_head_follows_tip().await;
    loop {
        Session::new(&config, gateway, gateway, attester, &LogRegistration)
            .run()
            .await;
    }
}

/// The operator can trust the log of a machine it runs, unlike a message from the network.
struct LogRegistration;

impl PublishRegistration for LogRegistration {
    fn publish_registration(&self, identity: &Ed25519PublicKey, args: &[u8]) {
        tracing::info!(
            access_key = String::from(identity),
            method = method_names::RESPOND,
            "add this function-call access key for the governance contract to the slot's operator"
        );
        tracing::info!(
            method = method_names::REQUEST_ROOT_SECRET,
            args_base64 = BASE64_STANDARD.encode(args),
            "submit this call to the governance contract as the slot's operator"
        );
    }
}
