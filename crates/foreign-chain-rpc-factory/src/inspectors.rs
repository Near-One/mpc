use std::time::Duration;

use foreign_chain_inspector::BuildInspectors;
use foreign_chain_inspector::aptos::inspector::AptosInspector;
use foreign_chain_inspector::bitcoin::inspector::BitcoinInspector;
use foreign_chain_inspector::evm::inspector::EvmInspector;
use foreign_chain_inspector::rpc_inspector::RpcInspector;
use foreign_chain_inspector::starknet::inspector::StarknetInspector;
use foreign_chain_inspector::sui::inspector::SuiInspector;
use foreign_chain_inspector::svm::inspector::SvmInspector;
use foreign_chain_rpc_interfaces::aptos::ReqwestAptosClient;
use foreign_chain_rpc_interfaces::sui::GrpcSuiClient;
use mpc_node_config::ForeignChainProviderConfig;
use near_mpc_contract_interface::types::ForeignChain;

#[derive(Clone, Copy)]
pub struct InspectorFactory;

impl BuildInspectors for InspectorFactory {
    type Inspector = RpcInspector;

    fn build(
        &self,
        chain: ForeignChain,
        provider: &ForeignChainProviderConfig,
        timeout: Duration,
    ) -> anyhow::Result<Option<Self::Inspector>> {
        let http_client = || crate::build_http_client(provider, timeout);
        Ok(Some(match chain {
            ForeignChain::Adi => RpcInspector::Adi(EvmInspector::new(http_client()?)),
            ForeignChain::Aptos => {
                let (url, auth_header) = crate::resolve_provider_auth(provider)?;
                RpcInspector::Aptos(AptosInspector::new(ReqwestAptosClient::new(
                    url,
                    auth_header,
                    timeout,
                )))
            }
            ForeignChain::Arbitrum => RpcInspector::Arbitrum(EvmInspector::new(http_client()?)),
            ForeignChain::Avalanche => RpcInspector::Avalanche(EvmInspector::new(http_client()?)),
            ForeignChain::Base => RpcInspector::Base(EvmInspector::new(http_client()?)),
            ForeignChain::Bitcoin => RpcInspector::Bitcoin(BitcoinInspector::new(http_client()?)),
            ForeignChain::Bnb => RpcInspector::Bnb(EvmInspector::new(http_client()?)),
            ForeignChain::Ethereum => RpcInspector::Ethereum(EvmInspector::new(http_client()?)),
            ForeignChain::Fogo => RpcInspector::Fogo(SvmInspector::new(http_client()?)),
            ForeignChain::HyperEvm => RpcInspector::HyperEvm(EvmInspector::new(http_client()?)),
            ForeignChain::Polygon => RpcInspector::Polygon(EvmInspector::new(http_client()?)),
            ForeignChain::Solana => RpcInspector::Solana(SvmInspector::new(http_client()?)),
            ForeignChain::Starknet => {
                RpcInspector::Starknet(StarknetInspector::new(http_client()?))
            }
            ForeignChain::Sui => {
                let (url, auth_header) = crate::resolve_provider_auth(provider)?;
                RpcInspector::Sui(SuiInspector::new(
                    GrpcSuiClient::new(url, auth_header, timeout)
                        .map_err(|e| anyhow::anyhow!("failed to build the Sui gRPC client: {e}"))?,
                ))
            }
            // `ForeignChain` is `non_exhaustive`, so the chains left without an inspector cannot
            // be listed here.
            _ => return Ok(None),
        }))
    }
}
