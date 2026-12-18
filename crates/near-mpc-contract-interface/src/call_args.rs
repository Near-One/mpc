//! Argument types for the NEAR MPC signer contract function calls.

use crate::types::{
    AccountId, Attestation, BackupServiceInfo, CKDRequest, CKDRequestArgs, CKDResponse, ChainEntry,
    DestinationNodeInfo, DomainConfig, DomainId, Ed25519PublicKey, EpochId, ExpectedMeasurements,
    ForeignChain, GenesisHash, GovernanceThresholdParameters, InitConfig, KeyEventId, Keyset,
    LauncherImageHash, NodeImageHash, ParticipantUrl, ProposedGovernanceThresholdParameters,
    PublicKey, SignRequestArgs, SignatureRequest, SignatureResponse, TeeVerifierCodeHash,
    UpdateHash, VerifyForeignTransactionRequest, VerifyForeignTransactionRequestArgs,
    VerifyForeignTransactionResponse,
};
use mpc_primitives::hash::DkgTranscriptHash;
use near_mpc_bounded_collections::NonEmptyBTreeMap;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct InitArgs {
    pub parameters: GovernanceThresholdParameters,
    pub tee_verifier_account_id: AccountId,
    pub genesis_hash: GenesisHash,
    pub init_config: Option<InitConfig>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct InitRunningArgs {
    pub domains: Vec<DomainConfig>,
    pub next_domain_id: DomainId,
    pub keyset: Keyset,
    pub parameters: GovernanceThresholdParameters,
    pub tee_verifier_account_id: AccountId,
    pub genesis_hash: GenesisHash,
    pub init_config: Option<InitConfig>,
}

#[derive(Serialize, Deserialize, Debug, derive_more::Constructor)]
pub struct SignArgs {
    pub request: SignRequestArgs,
}

#[derive(Serialize, Deserialize, Debug, derive_more::Constructor)]
pub struct RequestAppPrivateKeyArgs {
    pub request: CKDRequestArgs,
}

#[derive(Serialize, Deserialize, Debug, derive_more::Constructor)]
pub struct VerifyForeignTransactionArgs {
    pub request: VerifyForeignTransactionRequestArgs,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteAddDomainsArgs {
    pub domains: Vec<DomainConfig>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteNewParametersArgs {
    pub prospective_epoch_id: EpochId,
    pub proposal: ProposedGovernanceThresholdParameters,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteCancelKeygenArgs {
    pub next_domain_id: DomainId,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteMpcNodeManifestDigestArgs {
    pub mpc_node_manifest_digest: NodeImageHash,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteAddLauncherHashArgs {
    pub launcher_hash: LauncherImageHash,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteAddOsMeasurementArgs {
    pub measurement: ExpectedMeasurements,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteTeeVerifierChangeArgs {
    pub candidate_account_id: AccountId,
    pub expected_code_hash: TeeVerifierCodeHash,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct UpdateParticipantUrlArgs {
    pub url: ParticipantUrl,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct RegisterBackupServiceArgs {
    pub backup_service_info: BackupServiceInfo,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct StartNodeMigrationArgs {
    pub destination_node_info: DestinationNodeInfo,
}

#[derive(Serialize, Debug, Deserialize, Clone, derive_more::Constructor)]
pub struct SignatureRespondArgs {
    pub request: SignatureRequest,
    pub response: SignatureResponse,
}

#[derive(Serialize, Debug, Deserialize, Clone, derive_more::Constructor)]
pub struct CKDRespondArgs {
    pub request: CKDRequest,
    pub response: CKDResponse,
}

#[derive(Serialize, Debug, Deserialize, Clone, derive_more::Constructor)]
pub struct VerifyForeignTransactionRespondArgs {
    pub request: VerifyForeignTransactionRequest,
    pub response: VerifyForeignTransactionResponse,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct GetPendingSignatureRequestArgs {
    pub request: SignatureRequest,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct GetPendingCKDRequestArgs {
    pub request: CKDRequest,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct GetPendingVerifyForeignTxRequestArgs {
    pub request: VerifyForeignTransactionRequest,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct GetAttestationArgs<'a> {
    pub tls_public_key: &'a Ed25519PublicKey,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VotePkArgs {
    pub key_event_id: KeyEventId,
    pub public_key: PublicKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript_hash: Option<DkgTranscriptHash>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteResharedArgs {
    pub key_event_id: KeyEventId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transcript_hash: Option<DkgTranscriptHash>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteContractUpdateArgs {
    pub update_hash: UpdateHash,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct RegisterForeignChainsConfigArgs {
    pub foreign_chains_config: crate::types::ForeignChainsConfig,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteUpdateForeignChainProvidersArgs {
    pub votes: NonEmptyBTreeMap<ForeignChain, ChainEntry>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct StartReshareArgs {
    pub key_event_id: KeyEventId,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct StartKeygenArgs {
    pub key_event_id: KeyEventId,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct PrepayAttestationStorageArgs {
    pub account_id: AccountId,
    pub grants: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, derive_more::Constructor)]
pub struct SubmitParticipantInfoArgs {
    pub proposed_participant_attestation: Attestation,
    pub tls_public_key: Ed25519PublicKey,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct VoteAbortKeyEventInstanceArgs {
    pub key_event_id: KeyEventId,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct ConcludeNodeMigrationArgs {
    pub keyset: Keyset,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct CleanInvalidAttestationsArgs {
    pub max_scan: u32,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct PublicKeyArgs {
    pub domain_id: Option<DomainId>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct DerivedPublicKeyArgs {
    pub path: String,
    pub predecessor: Option<AccountId>,
    pub domain_id: Option<DomainId>,
}

#[derive(Serialize, Debug, derive_more::Constructor)]
pub struct AvailableAttestationGrantsArgs {
    pub account_id: AccountId,
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::types::AttemptId;
    use rstest::rstest;

    #[rstest]
    #[case::as_hex_when_present(
        Some(DkgTranscriptHash::new([0xab; 32])),
        Some(serde_json::json!("ab".repeat(32)))
    )]
    #[case::as_an_omitted_field_when_missing(None, None)]
    fn vote_reshared_args__should_serialize_the_transcript_hash(
        #[case] transcript_hash: Option<DkgTranscriptHash>,
        #[case] expected: Option<serde_json::Value>,
    ) {
        // Given
        let key_event_id = KeyEventId {
            epoch_id: EpochId(42),
            domain_id: DomainId(0),
            attempt_id: AttemptId(0),
        };
        let args = VoteResharedArgs::new(key_event_id, transcript_hash);

        // When
        let json = serde_json::to_value(&args).unwrap();

        // Then
        assert_eq!(json.get("transcript_hash"), expected.as_ref());
    }
}
