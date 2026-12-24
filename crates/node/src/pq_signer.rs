//! Runs a PQ signer inside the node, on the node's own NEAR node and TEE.

use chain_gateway::ChainGateway;
use mpc_node_config::PqSignerConfig;
use tee_authority::tee_authority::TeeAuthority;

pub struct PqSigner {
    config: PqSignerConfig,
    tee_authority: TeeAuthority,
}

impl PqSigner {
    pub fn new(config: PqSignerConfig, tee_authority: TeeAuthority) -> anyhow::Result<Self> {
        anyhow::ensure!(
            matches!(tee_authority, TeeAuthority::Dstack(_)),
            "the PQ signer only runs in a TEE"
        );
        Ok(Self {
            config,
            tee_authority,
        })
    }

    /// The MPC node keeps running if the signer stops.
    pub async fn run(self, gateway: ChainGateway) {
        let PqSignerConfig {
            slot,
            governance_contract_id,
        } = self.config;
        tracing::info!(slot, %governance_contract_id, "starting the PQ signer");
        if let Err(err) =
            pq_signer::service::run(&gateway, governance_contract_id, slot, &self.tee_authority)
                .await
        {
            tracing::error!("the PQ signer stopped: {err:#}");
        }
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use tee_authority::tee_authority::LocalTeeAuthorityConfig;

    #[test]
    fn new__should_refuse_to_run_outside_a_tee() {
        // Given
        let config = PqSignerConfig {
            slot: 0,
            governance_contract_id: "governance.near".parse().unwrap(),
        };

        // When
        let result = PqSigner::new(config, LocalTeeAuthorityConfig::default().into());

        // Then
        assert_eq!(
            result.err().unwrap().to_string(),
            "the PQ signer only runs in a TEE"
        );
    }
}
