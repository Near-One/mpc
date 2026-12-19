use anyhow::Context;
use foreign_chain_inspector::contract_interface_conversions::ConversionError;
use foreign_chain_inspector::http_client::HttpClient;
use foreign_chain_inspector::inspection_request::InspectionRequest;
use foreign_chain_inspector::{ForeignChainInspector, RpcQuorum, Verdict};
use near_mpc_contract_interface::types as dtos;
use std::fmt::Debug;
use std::hash::Hash;
use std::time::Duration;

use crate::providers::verify_foreign_tx::{ForeignChainInspectors, MeasuredFanOut};

pub(crate) const FOREIGN_CHAIN_INSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) async fn inspect_request(
    inspectors: &ForeignChainInspectors<HttpClient>,
    quorum: &RpcQuorum,
    request: &dtos::ForeignChainRpcRequest,
) -> anyhow::Result<Vec<dtos::ExtractedValue>> {
    match request {
        dtos::ForeignChainRpcRequest::Ethereum(request) => {
            extract_values(inspectors.ethereum.as_ref(), "Ethereum", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Solana(request) => {
            extract_values(inspectors.solana.as_ref(), "Solana", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Fogo(request) => {
            extract_values(inspectors.fogo.as_ref(), "Fogo", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Bitcoin(request) => {
            extract_values(inspectors.bitcoin.as_ref(), "bitcoin", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Bnb(request) => {
            extract_values(inspectors.bnb.as_ref(), "BNB", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Base(request) => {
            extract_values(inspectors.base.as_ref(), "Base", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Arbitrum(request) => {
            extract_values(inspectors.arbitrum.as_ref(), "Arbitrum", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::HyperEvm(request) => {
            extract_values(inspectors.hyper_evm.as_ref(), "HyperEVM", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Polygon(request) => {
            extract_values(inspectors.polygon.as_ref(), "Polygon", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Avalanche(request) => {
            extract_values(inspectors.avalanche.as_ref(), "Avalanche", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Adi(request) => {
            extract_values(inspectors.adi.as_ref(), "ADI", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Starknet(request) => {
            extract_values(inspectors.starknet.as_ref(), "Starknet", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Ton(_request) => {
            anyhow::bail!("ForeignChainRpcRequest::Ton is unsupported")
        }
        dtos::ForeignChainRpcRequest::Aptos(request) => {
            extract_values(inspectors.aptos.as_ref(), "Aptos", quorum, request).await
        }
        dtos::ForeignChainRpcRequest::Sui(request) => {
            extract_values(inspectors.sui.as_ref(), "Sui", quorum, request).await
        }
        _ => anyhow::bail!("unsupported foreign chain request"),
    }
}

async fn extract_values<'request, Inspector, Request>(
    fan_out: Option<&MeasuredFanOut<Inspector>>,
    chain: &str,
    quorum: &RpcQuorum,
    request: &'request Request,
) -> anyhow::Result<Vec<dtos::ExtractedValue>>
where
    Inspector: ForeignChainInspector + Clone + Send + Sync + 'static,
    Inspector::TransactionId: Clone + Send + 'static,
    Inspector::Finality: Clone + Send + 'static,
    Inspector::Extractor: Clone + Send + 'static,
    Inspector::ExtractedValue:
        Into<dtos::ExtractedValue> + Clone + PartialEq + Eq + Hash + Debug + Send + 'static,
    InspectionRequest<Inspector::TransactionId, Inspector::Finality, Inspector::Extractor>:
        TryFrom<&'request Request, Error = ConversionError>,
{
    let fan_out = fan_out.with_context(|| format!("no inspector configured for {chain}"))?;
    let InspectionRequest {
        tx_id,
        finality,
        extractors,
    } = InspectionRequest::try_from(request)?;
    let verdict = fan_out
        .extract_with_quorum(
            quorum,
            FOREIGN_CHAIN_INSPECTION_TIMEOUT,
            tx_id,
            finality,
            extractors,
        )
        .await?;
    Ok(require_extracted(verdict)?
        .into_iter()
        .map(Into::into)
        .collect())
}

fn require_extracted<V>(verdict: Verdict<V>) -> anyhow::Result<Vec<V>> {
    verdict
        .into_extracted()
        .map_err(|failing| anyhow::anyhow!("the transaction failed verification: {failing}"))
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::providers::verify_foreign_tx;
    use dtos::ForeignChainRpcRequest as Request;
    use mpc_node_config::ForeignChainsConfig as Config;
    use rstest::rstest;
    use std::collections::BTreeSet;
    use std::num::NonZeroUsize;

    fn evm() -> dtos::EvmRpcRequest {
        dtos::EvmRpcRequest {
            tx_id: dtos::EvmTxId([0; 32]),
            extractors: [].into(),
            finality: dtos::EvmFinality::Finalized,
        }
    }

    fn svm() -> dtos::SvmRpcRequest {
        dtos::SvmRpcRequest {
            tx_id: dtos::SvmTxId([0; 64]),
            finality: dtos::SvmFinality::Finalized,
            extractors: [].into(),
        }
    }

    fn starknet() -> dtos::StarknetRpcRequest {
        dtos::StarknetRpcRequest {
            tx_id: dtos::StarknetTxId(dtos::StarknetFelt([0; 32])),
            finality: dtos::StarknetFinality::AcceptedOnL1,
            extractors: [].into(),
        }
    }

    fn aptos() -> dtos::AptosRpcRequest {
        dtos::AptosRpcRequest {
            tx_id: dtos::AptosTxId([0; 32]),
            finality: dtos::AptosFinality::Committed,
            extractors: [].into(),
        }
    }

    fn sui() -> dtos::SuiRpcRequest {
        dtos::SuiRpcRequest {
            tx_id: dtos::SuiTxId([0; 32]),
            finality: dtos::SuiFinality::Checkpointed,
            extractors: [].into(),
        }
    }

    #[rstest]
    #[case::ethereum(Request::Ethereum(evm()), |c: &mut Config| c.ethereum = None, "Ethereum")]
    #[case::bnb(Request::Bnb(evm()), |c: &mut Config| c.bnb = None, "BNB")]
    #[case::base(Request::Base(evm()), |c: &mut Config| c.base = None, "Base")]
    #[case::arbitrum(Request::Arbitrum(evm()), |c: &mut Config| c.arbitrum = None, "Arbitrum")]
    #[case::hyper_evm(Request::HyperEvm(evm()), |c: &mut Config| c.hyper_evm = None, "HyperEVM")]
    #[case::polygon(Request::Polygon(evm()), |c: &mut Config| c.polygon = None, "Polygon")]
    #[case::avalanche(Request::Avalanche(evm()), |c: &mut Config| c.avalanche = None, "Avalanche")]
    #[case::adi(Request::Adi(evm()), |c: &mut Config| c.adi = None, "ADI")]
    #[case::solana(Request::Solana(svm()), |c: &mut Config| c.solana = None, "Solana")]
    #[case::fogo(Request::Fogo(svm()), |c: &mut Config| c.fogo = None, "Fogo")]
    #[case::starknet(Request::Starknet(starknet()), |c: &mut Config| c.starknet = None, "Starknet")]
    #[case::aptos(Request::Aptos(aptos()), |c: &mut Config| c.aptos = None, "Aptos")]
    #[case::sui(Request::Sui(sui()), |c: &mut Config| c.sui = None, "Sui")]
    #[tokio::test]
    async fn inspect_request__should_name_the_chain_when_only_its_inspector_is_missing(
        #[case] request: Request,
        #[case] remove_inspector: fn(&mut Config),
        #[case] chain: &str,
    ) {
        // Given
        let mut config = verify_foreign_tx::tests::every_chain_config();
        remove_inspector(&mut config);
        let inspectors = ForeignChainInspectors::build(&config).unwrap();
        let quorum = RpcQuorum {
            required: NonZeroUsize::MIN,
            whitelisted: BTreeSet::new(),
        };

        // When
        let error = inspect_request(&inspectors, &quorum, &request)
            .await
            .unwrap_err();

        // Then
        assert_eq!(
            error.to_string(),
            format!("no inspector configured for {chain}")
        );
    }
}
