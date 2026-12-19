use foreign_chain_rpc_interfaces::evm::Log;
use near_mpc_contract_interface::types as dtos;

use crate::BlockConfirmations;
use crate::EthereumFinality;
use crate::aptos::AptosExtractedValue;
use crate::aptos::inspector::{AptosExtractor, AptosFinality};
use crate::bitcoin::BitcoinExtractedValue;
use crate::bitcoin::inspector::BitcoinExtractor;
use crate::evm::inspector::{EvmChain, EvmExtractedValue, EvmExtractor};
use crate::starknet::StarknetExtractedValue;
use crate::starknet::inspector::{StarknetExtractor, StarknetFinality};
use crate::sui::SuiExtractedValue;
use crate::sui::inspector::{SuiExtractor, SuiFinality};
use crate::svm::SvmExtractedValue;
use crate::svm::inspector::{SvmExtractor, SvmFinality};

#[derive(Debug, thiserror::Error)]
pub enum ConversionError {
    #[error("unsupported variant for conversion: {context} ({value})")]
    UnsupportedVariant {
        context: &'static str,
        value: String,
    },
    #[error("integer overflow during conversion: {context}")]
    IntegerOverflow { context: &'static str },
}

impl From<dtos::BlockConfirmations> for BlockConfirmations {
    fn from(value: dtos::BlockConfirmations) -> Self {
        BlockConfirmations::from(value.0)
    }
}

impl From<BlockConfirmations> for dtos::BlockConfirmations {
    fn from(value: BlockConfirmations) -> Self {
        dtos::BlockConfirmations(*value)
    }
}

impl From<EthereumFinality> for dtos::EvmFinality {
    fn from(value: EthereumFinality) -> Self {
        match value {
            EthereumFinality::Finalized => dtos::EvmFinality::Finalized,
            EthereumFinality::Safe => dtos::EvmFinality::Safe,
            EthereumFinality::Latest => dtos::EvmFinality::Latest,
        }
    }
}

impl TryFrom<dtos::EvmFinality> for EthereumFinality {
    type Error = ConversionError;
    fn try_from(value: dtos::EvmFinality) -> Result<Self, Self::Error> {
        match value {
            dtos::EvmFinality::Finalized => Ok(EthereumFinality::Finalized),
            dtos::EvmFinality::Safe => Ok(EthereumFinality::Safe),
            dtos::EvmFinality::Latest => Ok(EthereumFinality::Latest),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "EvmFinality",
            }),
        }
    }
}

fn log_to_evm_log(value: Log) -> dtos::EvmLog {
    dtos::EvmLog {
        removed: value.removed,
        log_index: value.log_index.as_u64(),
        transaction_index: value.transaction_index.as_u64(),
        transaction_hash: dtos::Hash256(value.transaction_hash.0),
        block_hash: dtos::Hash256(value.block_hash.0),
        block_number: value.block_number.as_u64(),
        address: dtos::Hash160(value.address.0),
        data: value.data,
        topics: value
            .topics
            .into_iter()
            .map(|t| dtos::Hash256(t.0))
            .collect(),
    }
}

fn evm_log_to_log(value: dtos::EvmLog) -> Log {
    Log {
        removed: value.removed,
        log_index: ethereum_types::U64::from(value.log_index),
        transaction_index: ethereum_types::U64::from(value.transaction_index),
        transaction_hash: ethereum_types::H256(value.transaction_hash.0),
        block_hash: ethereum_types::H256(value.block_hash.0),
        block_number: ethereum_types::U64::from(value.block_number),
        address: ethereum_types::H160(value.address.0),
        data: value.data,
        topics: value
            .topics
            .into_iter()
            .map(|t| ethereum_types::H256(t.0))
            .collect(),
    }
}

impl From<BitcoinExtractor> for dtos::BitcoinExtractor {
    fn from(value: BitcoinExtractor) -> Self {
        match value {
            BitcoinExtractor::BlockHash => dtos::BitcoinExtractor::BlockHash,
        }
    }
}

impl TryFrom<dtos::BitcoinExtractor> for BitcoinExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::BitcoinExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::BitcoinExtractor::BlockHash => Ok(BitcoinExtractor::BlockHash),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "BitcoinExtractor",
            }),
        }
    }
}

impl From<BitcoinExtractedValue> for dtos::BitcoinExtractedValue {
    fn from(value: BitcoinExtractedValue) -> Self {
        match value {
            BitcoinExtractedValue::BlockHash(hash) => {
                dtos::BitcoinExtractedValue::BlockHash(dtos::Hash256(hash.into()))
            }
        }
    }
}

impl TryFrom<dtos::BitcoinExtractedValue> for BitcoinExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::BitcoinExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::BitcoinExtractedValue::BlockHash(hash) => {
                Ok(BitcoinExtractedValue::BlockHash(hash.0.into()))
            }
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "BitcoinExtractedValue",
            }),
        }
    }
}

impl From<EvmExtractor> for dtos::EvmExtractor {
    fn from(value: EvmExtractor) -> Self {
        match value {
            EvmExtractor::BlockHash => dtos::EvmExtractor::BlockHash,
            EvmExtractor::Log { log_index } => dtos::EvmExtractor::Log { log_index },
        }
    }
}

impl TryFrom<dtos::EvmExtractor> for EvmExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::EvmExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::EvmExtractor::BlockHash => Ok(EvmExtractor::BlockHash),
            dtos::EvmExtractor::Log { log_index } => Ok(EvmExtractor::Log { log_index }),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "EvmExtractor",
            }),
        }
    }
}

impl<Chain: EvmChain> From<EvmExtractedValue<Chain>> for dtos::EvmExtractedValue {
    fn from(value: EvmExtractedValue<Chain>) -> Self {
        match value {
            EvmExtractedValue::BlockHash(hash) => {
                dtos::EvmExtractedValue::BlockHash(dtos::Hash256(hash.into()))
            }
            EvmExtractedValue::Log(log) => dtos::EvmExtractedValue::Log(log_to_evm_log(log)),
        }
    }
}

impl<Chain: EvmChain> TryFrom<dtos::EvmExtractedValue> for EvmExtractedValue<Chain> {
    type Error = ConversionError;
    fn try_from(value: dtos::EvmExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::EvmExtractedValue::BlockHash(hash) => {
                Ok(EvmExtractedValue::BlockHash(hash.0.into()))
            }
            dtos::EvmExtractedValue::Log(log) => Ok(EvmExtractedValue::Log(evm_log_to_log(log))),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "EvmExtractedValue",
            }),
        }
    }
}

impl From<BitcoinExtractedValue> for dtos::ExtractedValue {
    fn from(value: BitcoinExtractedValue) -> Self {
        dtos::ExtractedValue::BitcoinExtractedValue(value.into())
    }
}

impl<Chain: EvmChain> From<EvmExtractedValue<Chain>> for dtos::ExtractedValue {
    fn from(value: EvmExtractedValue<Chain>) -> Self {
        dtos::ExtractedValue::EvmExtractedValue(value.into())
    }
}

impl From<StarknetFinality> for dtos::StarknetFinality {
    fn from(value: StarknetFinality) -> Self {
        match value {
            StarknetFinality::AcceptedOnL2 => dtos::StarknetFinality::AcceptedOnL2,
            StarknetFinality::AcceptedOnL1 => dtos::StarknetFinality::AcceptedOnL1,
        }
    }
}

impl TryFrom<dtos::StarknetFinality> for StarknetFinality {
    type Error = ConversionError;
    fn try_from(value: dtos::StarknetFinality) -> Result<Self, Self::Error> {
        match value {
            dtos::StarknetFinality::AcceptedOnL2 => Ok(StarknetFinality::AcceptedOnL2),
            dtos::StarknetFinality::AcceptedOnL1 => Ok(StarknetFinality::AcceptedOnL1),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "StarknetFinality",
            }),
        }
    }
}

impl TryFrom<StarknetExtractor> for dtos::StarknetExtractor {
    type Error = ConversionError;
    fn try_from(value: StarknetExtractor) -> Result<Self, Self::Error> {
        match value {
            StarknetExtractor::BlockHash => Ok(dtos::StarknetExtractor::BlockHash),
            StarknetExtractor::Log { log_index } => Ok(dtos::StarknetExtractor::Log {
                log_index: u64::try_from(log_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "StarknetExtractor::Log log_index exceeds u64",
                    }
                })?,
            }),
        }
    }
}

impl TryFrom<dtos::StarknetExtractor> for StarknetExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::StarknetExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::StarknetExtractor::BlockHash => Ok(StarknetExtractor::BlockHash),
            dtos::StarknetExtractor::Log { log_index } => Ok(StarknetExtractor::Log {
                log_index: usize::try_from(log_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "StarknetExtractor::Log log_index exceeds platform usize",
                    }
                })?,
            }),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "StarknetExtractor",
            }),
        }
    }
}

impl From<StarknetExtractedValue> for dtos::StarknetExtractedValue {
    fn from(value: StarknetExtractedValue) -> Self {
        match value {
            StarknetExtractedValue::BlockHash(hash) => {
                dtos::StarknetExtractedValue::BlockHash(dtos::StarknetFelt(hash.into()))
            }
            StarknetExtractedValue::Log(log) => dtos::StarknetExtractedValue::Log(log),
        }
    }
}

impl TryFrom<dtos::StarknetExtractedValue> for StarknetExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::StarknetExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::StarknetExtractedValue::BlockHash(felt) => {
                Ok(StarknetExtractedValue::BlockHash(felt.0.into()))
            }
            dtos::StarknetExtractedValue::Log(log) => Ok(StarknetExtractedValue::Log(log)),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "StarknetExtractedValue",
            }),
        }
    }
}

impl From<StarknetExtractedValue> for dtos::ExtractedValue {
    fn from(value: StarknetExtractedValue) -> Self {
        dtos::ExtractedValue::StarknetExtractedValue(value.into())
    }
}

impl From<AptosFinality> for dtos::AptosFinality {
    fn from(value: AptosFinality) -> Self {
        match value {
            AptosFinality::Committed => dtos::AptosFinality::Committed,
        }
    }
}

impl TryFrom<dtos::AptosFinality> for AptosFinality {
    type Error = ConversionError;
    fn try_from(value: dtos::AptosFinality) -> Result<Self, Self::Error> {
        match value {
            dtos::AptosFinality::Committed => Ok(AptosFinality::Committed),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "AptosFinality",
            }),
        }
    }
}

impl TryFrom<AptosExtractor> for dtos::AptosExtractor {
    type Error = ConversionError;
    fn try_from(value: AptosExtractor) -> Result<Self, Self::Error> {
        match value {
            AptosExtractor::Event { event_index } => Ok(dtos::AptosExtractor::Event {
                event_index: u64::try_from(event_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "AptosExtractor::Event event_index exceeds u64",
                    }
                })?,
            }),
        }
    }
}

impl TryFrom<dtos::AptosExtractor> for AptosExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::AptosExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::AptosExtractor::Event { event_index } => Ok(AptosExtractor::Event {
                event_index: usize::try_from(event_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "AptosExtractor::Event event_index exceeds platform usize",
                    }
                })?,
            }),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "AptosExtractor",
            }),
        }
    }
}

impl From<AptosExtractedValue> for dtos::AptosExtractedValue {
    fn from(value: AptosExtractedValue) -> Self {
        match value {
            AptosExtractedValue::Event(event) => dtos::AptosExtractedValue::Event(event),
        }
    }
}

impl TryFrom<dtos::AptosExtractedValue> for AptosExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::AptosExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::AptosExtractedValue::Event(event) => Ok(AptosExtractedValue::Event(event)),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "AptosExtractedValue",
            }),
        }
    }
}

impl From<AptosExtractedValue> for dtos::ExtractedValue {
    fn from(value: AptosExtractedValue) -> Self {
        dtos::ExtractedValue::AptosExtractedValue(value.into())
    }
}

impl From<SuiFinality> for dtos::SuiFinality {
    fn from(value: SuiFinality) -> Self {
        match value {
            SuiFinality::Checkpointed => dtos::SuiFinality::Checkpointed,
        }
    }
}

impl TryFrom<dtos::SuiFinality> for SuiFinality {
    type Error = ConversionError;
    fn try_from(value: dtos::SuiFinality) -> Result<Self, Self::Error> {
        match value {
            dtos::SuiFinality::Checkpointed => Ok(SuiFinality::Checkpointed),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SuiFinality",
            }),
        }
    }
}

impl TryFrom<SuiExtractor> for dtos::SuiExtractor {
    type Error = ConversionError;
    fn try_from(value: SuiExtractor) -> Result<Self, Self::Error> {
        match value {
            SuiExtractor::Event { event_index } => Ok(dtos::SuiExtractor::Event {
                event_index: u64::try_from(event_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "SuiExtractor::Event event_index exceeds u64",
                    }
                })?,
            }),
        }
    }
}

impl TryFrom<dtos::SuiExtractor> for SuiExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::SuiExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::SuiExtractor::Event { event_index } => Ok(SuiExtractor::Event {
                event_index: usize::try_from(event_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "SuiExtractor::Event event_index exceeds platform usize",
                    }
                })?,
            }),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SuiExtractor",
            }),
        }
    }
}

impl From<SuiExtractedValue> for dtos::SuiExtractedValue {
    fn from(value: SuiExtractedValue) -> Self {
        match value {
            SuiExtractedValue::Event(event) => dtos::SuiExtractedValue::Event(event),
        }
    }
}

impl TryFrom<dtos::SuiExtractedValue> for SuiExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::SuiExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::SuiExtractedValue::Event(event) => Ok(SuiExtractedValue::Event(event)),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SuiExtractedValue",
            }),
        }
    }
}

impl From<SuiExtractedValue> for dtos::ExtractedValue {
    fn from(value: SuiExtractedValue) -> Self {
        dtos::ExtractedValue::SuiExtractedValue(value.into())
    }
}

impl From<SvmFinality> for dtos::SvmFinality {
    fn from(value: SvmFinality) -> Self {
        match value {
            SvmFinality::Confirmed => dtos::SvmFinality::Confirmed,
            SvmFinality::Finalized => dtos::SvmFinality::Finalized,
        }
    }
}

impl TryFrom<dtos::SvmFinality> for SvmFinality {
    type Error = ConversionError;
    fn try_from(value: dtos::SvmFinality) -> Result<Self, Self::Error> {
        match value {
            dtos::SvmFinality::Confirmed => Ok(SvmFinality::Confirmed),
            dtos::SvmFinality::Finalized => Ok(SvmFinality::Finalized),
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SvmFinality",
            }),
        }
    }
}

impl TryFrom<SvmExtractor> for dtos::SvmExtractor {
    type Error = ConversionError;
    fn try_from(value: SvmExtractor) -> Result<Self, Self::Error> {
        match value {
            SvmExtractor::InnerInstruction {
                instruction_index,
                inner_instruction_index,
            } => Ok(dtos::SvmExtractor::InnerInstruction {
                instruction_index: u64::try_from(instruction_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context: "SvmExtractor::InnerInstruction instruction_index exceeds u64",
                    }
                })?,
                inner_instruction_index: u64::try_from(inner_instruction_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context:
                            "SvmExtractor::InnerInstruction inner_instruction_index exceeds u64",
                    }
                })?,
            }),
            SvmExtractor::AccountState { pubkey } => {
                Ok(dtos::SvmExtractor::AccountState { pubkey })
            }
        }
    }
}

impl TryFrom<dtos::SvmExtractor> for SvmExtractor {
    type Error = ConversionError;
    fn try_from(value: dtos::SvmExtractor) -> Result<Self, Self::Error> {
        match value {
            dtos::SvmExtractor::InnerInstruction {
                instruction_index,
                inner_instruction_index,
            } => Ok(SvmExtractor::InnerInstruction {
                instruction_index: usize::try_from(instruction_index).map_err(|_| {
                    ConversionError::IntegerOverflow {
                        context:
                            "SvmExtractor::InnerInstruction instruction_index exceeds platform usize",
                    }
                })?,
                inner_instruction_index: usize::try_from(inner_instruction_index).map_err(
                    |_| ConversionError::IntegerOverflow {
                        context: "SvmExtractor::InnerInstruction inner_instruction_index exceeds platform usize",
                    },
                )?,
            }),
            dtos::SvmExtractor::AccountState { pubkey } => {
                Ok(SvmExtractor::AccountState { pubkey })
            }
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SvmExtractor",
            }),
        }
    }
}

impl From<SvmExtractedValue> for dtos::SvmExtractedValue {
    fn from(value: SvmExtractedValue) -> Self {
        match value {
            SvmExtractedValue::InnerInstruction(instruction) => {
                dtos::SvmExtractedValue::InnerInstruction(instruction)
            }
            SvmExtractedValue::AccountState(account) => {
                dtos::SvmExtractedValue::AccountState(account)
            }
        }
    }
}

impl TryFrom<dtos::SvmExtractedValue> for SvmExtractedValue {
    type Error = ConversionError;
    fn try_from(value: dtos::SvmExtractedValue) -> Result<Self, Self::Error> {
        match value {
            dtos::SvmExtractedValue::InnerInstruction(instruction) => {
                Ok(SvmExtractedValue::InnerInstruction(instruction))
            }
            dtos::SvmExtractedValue::AccountState(account) => {
                Ok(SvmExtractedValue::AccountState(account))
            }
            other => Err(ConversionError::UnsupportedVariant {
                value: format!("{other:?}"),
                context: "SvmExtractedValue",
            }),
        }
    }
}

impl From<SvmExtractedValue> for dtos::ExtractedValue {
    fn from(value: SvmExtractedValue) -> Self {
        dtos::ExtractedValue::SvmExtractedValue(value.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitcoin::BitcoinBlockHash;
    use crate::bnb::BnbBlockHash;
    use crate::bnb::inspector::{BnbExtractedValue, BnbExtractor};
    use crate::starknet::StarknetBlockHash;
    use foreign_chain_rpc_interfaces::evm::Log;
    use near_mpc_contract_interface::types::{AptosAddress, AptosEvent, SuiAddress, SuiEvent};
    use std::assert_matches;

    #[test]
    fn block_confirmations_roundtrip() {
        let contract = dtos::BlockConfirmations(42);
        let inspector = BlockConfirmations::from(contract.clone());
        let back = dtos::BlockConfirmations::from(inspector);
        assert_eq!(contract, back);
    }

    #[test]
    fn ethereum_finality_to_evm_finality() {
        assert_eq!(
            dtos::EvmFinality::Finalized,
            dtos::EvmFinality::from(EthereumFinality::Finalized)
        );
        assert_eq!(
            dtos::EvmFinality::Safe,
            dtos::EvmFinality::from(EthereumFinality::Safe)
        );
        assert_eq!(
            dtos::EvmFinality::Latest,
            dtos::EvmFinality::from(EthereumFinality::Latest)
        );
    }

    #[test]
    fn evm_finality_to_ethereum_finality() {
        assert_eq!(
            EthereumFinality::Finalized,
            EthereumFinality::try_from(dtos::EvmFinality::Finalized).unwrap()
        );
        assert_eq!(
            EthereumFinality::Safe,
            EthereumFinality::try_from(dtos::EvmFinality::Safe).unwrap()
        );
        assert_eq!(
            EthereumFinality::Latest,
            EthereumFinality::try_from(dtos::EvmFinality::Latest).unwrap()
        );
    }

    #[test]
    fn bitcoin_extractor_roundtrip() {
        let inspector = BitcoinExtractor::BlockHash;
        let contract = dtos::BitcoinExtractor::from(inspector.clone());
        let back = BitcoinExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn bitcoin_extracted_value_roundtrip() {
        let hash = BitcoinBlockHash::from([0xab; 32]);
        let inspector = BitcoinExtractedValue::BlockHash(hash);
        let contract = dtos::BitcoinExtractedValue::from(inspector.clone());
        let back = BitcoinExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn log_to_evm_log_roundtrip() {
        let log = Log {
            removed: false,
            log_index: ethereum_types::U64::from(3),
            transaction_index: ethereum_types::U64::from(1),
            transaction_hash: ethereum_types::H256([0xaa; 32]),
            block_hash: ethereum_types::H256([0xbb; 32]),
            block_number: ethereum_types::U64::from(100),
            address: ethereum_types::H160([0xcc; 20]),
            data: "0xdeadbeef".to_string(),
            topics: vec![ethereum_types::H256([0xdd; 32])],
        };
        let evm_log = log_to_evm_log(log.clone());
        assert_eq!(evm_log.log_index, 3);
        assert_eq!(evm_log.address.0, [0xcc; 20]);
        let back = evm_log_to_log(evm_log);
        assert_eq!(log, back);
    }

    #[test]
    fn bnb_extractor_block_hash_roundtrip() {
        let inspector = BnbExtractor::BlockHash;
        let contract = dtos::EvmExtractor::from(inspector.clone());
        let back = BnbExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn bnb_extractor_log_roundtrip() {
        let inspector = BnbExtractor::Log { log_index: 5 };
        let contract = dtos::EvmExtractor::from(inspector.clone());
        assert_matches!(contract, dtos::EvmExtractor::Log { log_index: 5 });
        let back = BnbExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn bnb_extracted_value_block_hash_roundtrip() {
        let hash = BnbBlockHash::from([0xef; 32]);
        let inspector = BnbExtractedValue::BlockHash(hash);
        let contract = dtos::EvmExtractedValue::from(inspector.clone());
        let back = BnbExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn bnb_extracted_value_log_roundtrip() {
        let log = Log {
            removed: false,
            log_index: ethereum_types::U64::from(0),
            transaction_index: ethereum_types::U64::from(0),
            transaction_hash: ethereum_types::H256([0xaa; 32]),
            block_hash: ethereum_types::H256([0xbb; 32]),
            block_number: ethereum_types::U64::from(42),
            address: ethereum_types::H160([0xcc; 20]),
            data: String::new(),
            topics: vec![],
        };
        let inspector = BnbExtractedValue::Log(log);
        let contract = dtos::EvmExtractedValue::from(inspector.clone());
        assert_matches!(contract, dtos::EvmExtractedValue::Log(_));
        let back = BnbExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn starknet_finality_roundtrip() {
        assert_eq!(
            dtos::StarknetFinality::AcceptedOnL2,
            dtos::StarknetFinality::from(StarknetFinality::AcceptedOnL2)
        );
        assert_eq!(
            dtos::StarknetFinality::AcceptedOnL1,
            dtos::StarknetFinality::from(StarknetFinality::AcceptedOnL1)
        );
        assert_eq!(
            StarknetFinality::AcceptedOnL2,
            StarknetFinality::try_from(dtos::StarknetFinality::AcceptedOnL2).unwrap()
        );
        assert_eq!(
            StarknetFinality::AcceptedOnL1,
            StarknetFinality::try_from(dtos::StarknetFinality::AcceptedOnL1).unwrap()
        );
    }

    #[test]
    fn starknet_extractor_roundtrip() {
        let inspector = StarknetExtractor::BlockHash;
        let contract = dtos::StarknetExtractor::try_from(inspector.clone()).unwrap();
        let back = StarknetExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn starknet_extracted_value_roundtrip() {
        let hash = StarknetBlockHash::from([0xab; 32]);
        let inspector = StarknetExtractedValue::BlockHash(hash);
        let contract = dtos::StarknetExtractedValue::from(inspector.clone());
        let back = StarknetExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn aptos_finality_roundtrip() {
        assert_eq!(
            dtos::AptosFinality::Committed,
            dtos::AptosFinality::from(AptosFinality::Committed)
        );
        assert_eq!(
            AptosFinality::Committed,
            AptosFinality::try_from(dtos::AptosFinality::Committed).unwrap()
        );
    }

    #[test]
    fn aptos_extractor_roundtrip() {
        let inspector = AptosExtractor::Event { event_index: 3 };
        let contract = dtos::AptosExtractor::try_from(inspector.clone()).unwrap();
        assert_matches!(contract, dtos::AptosExtractor::Event { event_index: 3 });
        let back = AptosExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn aptos_extracted_value_roundtrip() {
        let inspector = AptosExtractedValue::Event(AptosEvent {
            account_address: AptosAddress([0x01; 32]),
            sequence_number: 5,
            type_tag: "0x1::bridge::Transfer".to_string(),
            data: "{\"amount\":\"42\"}".to_string(),
        });
        let contract = dtos::AptosExtractedValue::from(inspector.clone());
        let back = AptosExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn sui_finality_roundtrip() {
        assert_eq!(
            dtos::SuiFinality::Checkpointed,
            dtos::SuiFinality::from(SuiFinality::Checkpointed)
        );
        assert_eq!(
            SuiFinality::Checkpointed,
            SuiFinality::try_from(dtos::SuiFinality::Checkpointed).unwrap()
        );
    }

    #[test]
    fn sui_extractor_roundtrip() {
        let inspector = SuiExtractor::Event { event_index: 3 };
        let contract = dtos::SuiExtractor::try_from(inspector.clone()).unwrap();
        assert_matches!(contract, dtos::SuiExtractor::Event { event_index: 3 });
        let back = SuiExtractor::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn sui_extracted_value_roundtrip() {
        let inspector = SuiExtractedValue::Event(SuiEvent {
            package_id: SuiAddress([0x01; 32]),
            transaction_module: "omni_bridge".to_string(),
            sender: SuiAddress([0x02; 32]),
            type_tag: format!("0x{}::omni_bridge::InitTransfer", "01".repeat(32)),
            bcs: vec![0xde, 0xad, 0xbe, 0xef],
        });
        let contract = dtos::SuiExtractedValue::from(inspector.clone());
        let back = SuiExtractedValue::try_from(contract).unwrap();
        assert_eq!(inspector, back);
    }

    #[test]
    fn svm_finality_roundtrip() {
        for (inspector, contract) in [
            (SvmFinality::Confirmed, dtos::SvmFinality::Confirmed),
            (SvmFinality::Finalized, dtos::SvmFinality::Finalized),
        ] {
            assert_eq!(contract, dtos::SvmFinality::from(inspector.clone()));
            assert_eq!(inspector, SvmFinality::try_from(contract).unwrap());
        }
    }

    #[test]
    fn svm_extractor_roundtrip() {
        let extractors = [
            SvmExtractor::InnerInstruction {
                instruction_index: 3,
                inner_instruction_index: 1,
            },
            SvmExtractor::AccountState {
                pubkey: dtos::SvmAddress([0x0a; 32]),
            },
        ];
        for inspector in extractors {
            let contract = dtos::SvmExtractor::try_from(inspector.clone()).unwrap();
            let back = SvmExtractor::try_from(contract).unwrap();
            assert_eq!(inspector, back);
        }
    }

    #[test]
    fn svm_extracted_value_roundtrip() {
        let values = [
            SvmExtractedValue::InnerInstruction(dtos::SvmInnerInstruction {
                program_id: dtos::SvmAddress([0x01; 32]),
                accounts: vec![dtos::SvmAddress([0x02; 32])],
                data: vec![0xde, 0xad, 0xbe, 0xef],
            }),
            SvmExtractedValue::AccountState(dtos::SvmAccount {
                owner: dtos::SvmAddress([0x03; 32]),
                data: vec![0xca, 0xfe],
            }),
        ];
        for inspector in values {
            let contract = dtos::SvmExtractedValue::from(inspector.clone());
            let back = SvmExtractedValue::try_from(contract).unwrap();
            assert_eq!(inspector, back);
        }
    }
}
