use crate::indexer::participants::KeyEventIdComparisonResult;
use crate::indexer::tx_sender::TransactionSender;
use crate::network::MeshNetworkClient;
use crate::network::wire_format::{EcdsaTaskId, EddsaTaskId, MpcTaskId};
use crate::primitives::ParticipantId;
use crate::providers::eddsa::EddsaSignatureProvider;
use crate::tracking::AutoAbortTaskCollection;
use crate::{
    config::ParticipantsConfig,
    indexer::{participants::ContractKeyEventInstance, types::ChainSendTransactionRequest},
    keyshare::{Keyshare, KeyshareData, KeyshareStorage},
    network::NetworkTaskChannel,
    providers::{
        CKDProvider, EcdsaSignatureProvider, RobustEcdsaSignatureProvider, SignatureProvider,
    },
};
use mpc_primitives::KeyEventId;
use mpc_primitives::ReconstructionThreshold;
use mpc_primitives::domain::{DomainId, Protocol};
use mpc_primitives::hash::DkgTranscriptHash;
use near_mpc_contract_interface::call_args as contract_args;
use near_mpc_contract_interface::types as dtos;
use near_mpc_contract_interface::types::DomainConfig;
use near_mpc_crypto_types::{KeyForDomain, Keyset};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use threshold_signatures::{
    ReconstructionThreshold as TSReconstructionThreshold, confidential_key_derivation as ckd,
    frost_ed25519, frost_secp256k1,
};
use tokio::sync::{RwLock, mpsc, watch};
use tokio::time;
use tracing::{error, info};
use zeroize::Zeroizing;

/// The key generation computation (same for both leader and follower) for a single key generation
/// attempt:
/// - reserves the key_id in keyshare_storage and performs sanity checks
/// - runs the distributed computation with other participants
/// - commits the new keyshare to storage.
/// - votes for the generated public key and the DKG transcript hash.
pub async fn keygen_computation_inner(
    channel: NetworkTaskChannel,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    chain_txn_sender: impl TransactionSender,
    generated_keys: Vec<KeyForDomain>,
    key_id: KeyEventId,
    domain: DomainConfig,
) -> anyhow::Result<()> {
    anyhow::ensure!(key_id.domain_id == domain.id, "Domain mismatch");
    // The reconstruction threshold `t` is the per-domain source of truth. For
    // every protocol (including robust-ECDSA, whose reconstruction lower bound
    // equals `t`) the keygen runs with lower bound `t`.
    let reconstruction_threshold =
        TSReconstructionThreshold::from(usize::try_from(domain.reconstruction_threshold.value())?);
    let keyshare_handle = keyshare_storage
        .write()
        .await
        .start_generating_key(&generated_keys, key_id)
        .await?;
    tracing::info!(
        "Key generation attempt {:?}: starting key generation.",
        key_id
    );

    let (keyshare, public_key, transcript_hash) = match domain.protocol {
        Protocol::CaitSith => {
            let output = EcdsaSignatureProvider::run_key_generation_client(
                reconstruction_threshold,
                channel,
            )
            .await?;
            let keyshare = output.keygen_output;
            let public_key = dtos::PublicKey::Secp256k1(dtos::Secp256k1PublicKey::try_from(
                keyshare.public_key.to_element().to_affine(),
            )?);
            (
                KeyshareData::Secp256k1(keyshare),
                public_key,
                output.transcript_hash,
            )
        }
        Protocol::RobustEcdsa => {
            let output = RobustEcdsaSignatureProvider::run_key_generation_client(
                reconstruction_threshold,
                channel,
            )
            .await?;
            let keyshare = output.keygen_output;
            let public_key = dtos::PublicKey::Secp256k1(dtos::Secp256k1PublicKey::try_from(
                keyshare.public_key.to_element().to_affine(),
            )?);
            (
                KeyshareData::Secp256k1(keyshare),
                public_key,
                output.transcript_hash,
            )
        }
        Protocol::Frost => {
            let output = EddsaSignatureProvider::run_key_generation_client(
                reconstruction_threshold,
                channel,
            )
            .await?;
            let keyshare = output.keygen_output;
            let public_key = dtos::PublicKey::Ed25519(dtos::Ed25519PublicKey::from(
                keyshare.public_key.to_element().compress(),
            ));
            (
                KeyshareData::Ed25519(keyshare),
                public_key,
                output.transcript_hash,
            )
        }
        Protocol::ConfidentialKeyDerivation => {
            let output =
                CKDProvider::run_key_generation_client(reconstruction_threshold, channel).await?;
            let keyshare = output.keygen_output;
            let public_key = dtos::PublicKey::Bls12381(dtos::Bls12381G2PublicKey::from(
                &keyshare.public_key.to_element(),
            ));
            (
                KeyshareData::Bls12381(keyshare),
                public_key,
                output.transcript_hash,
            )
        }
    };

    tracing::info!("Key generation attempt {:?}: committing keyshare.", key_id);
    keyshare_handle
        .commit_keyshare(Keyshare {
            key_id,
            data: keyshare,
        })
        .await?;
    tracing::info!(
        "Key generation attempt {:?}: sending vote_pk transaction.",
        key_id
    );
    chain_txn_sender
        .send(ChainSendTransactionRequest::VotePk(
            contract_args::VotePkArgs::new(
                key_id,
                public_key,
                Some(DkgTranscriptHash::new(transcript_hash.into())),
            ),
        ))
        .await?;
    Ok(())
}

/// Wrapper around `keygen_computation_inner` which
///  - Rejects the computation if the [`NetworkTaskChannel`] participants differ from the
///    expected participant ids.
///  - Waits for the key event to start.
///  - Interrupts the inner computation if the key event expires.
///  - Sends a `vote_abort_key_event_instance` transaction if the inner computation fails.
async fn keygen_computation(
    mut contract_key_event_id: watch::Receiver<ContractKeyEventInstance>,
    channel: NetworkTaskChannel,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    chain_txn_sender: impl TransactionSender,
    key_id: KeyEventId,
    expected_participant_ids: BTreeSet<ParticipantId>,
) -> anyhow::Result<()> {
    validate_key_event_participants(channel.participants(), &expected_participant_ids)
        .inspect_err(|err| {
            tracing::warn!(
                leader = %channel.leader(),
                "Refusing to take part in key generation attempt {:?}: {}", key_id, err
            )
        })?;
    let key_event = wait_for_contract_catchup(&mut contract_key_event_id, key_id).await;
    let inner = keygen_computation_inner(
        channel,
        keyshare_storage,
        chain_txn_sender.clone(),
        key_event.completed_domains,
        key_id,
        key_event.domain,
    );
    let expiration = key_event_id_expiration(contract_key_event_id, key_id);
    tokio::select! {
        res = inner => {
            match res {
                Ok(()) => {
                    tracing::info!("Key generation attempt {:?} completed successfully.", key_id);
                },
                Err(err) => {
                    tracing::error!("Key generation attempt {:?} failed: {:?}; sending vote_abort_key_event_instance", key_id, err);
                    chain_txn_sender.send(ChainSendTransactionRequest::VoteAbortKeyEventInstance(contract_args::VoteAbortKeyEventInstanceArgs::new(key_id))).await?;
                },
            }
        },
        _ = expiration => anyhow::bail!("Key event expired before computation completed."),
    }
    Ok(())
}

#[derive(Clone)]
pub struct ResharingArgs {
    pub previous_keyset: Keyset,
    pub existing_keyshares: Option<Vec<Keyshare>>,
    /// The previous epoch's per-domain reconstruction thresholds, passed to the
    /// resharing protocol as the old-side `t` for each key.
    pub old_reconstruction_thresholds: HashMap<DomainId, ReconstructionThreshold>,
    pub old_participants: ParticipantsConfig,
    /// The participant set the resharing is towards, as read from the contract.
    pub new_participant_ids: BTreeSet<ParticipantId>,
}

/// The key resharing computation (same for both leader and follower) for a single key resharing
/// attempt:
/// - reserves the key_id in keyshare_storage and performs sanity checks
/// - runs the key resharing distributed computation with other participants
/// - commits the new keyshare to storage
/// - votes on the contract with the DKG transcript hash to conclude the resharing.
///
/// If existing keyshares in [`ResharingArgs`] is not None, then they must contain a matching keyshare
/// of same domain as `key_id`.
async fn resharing_computation_inner(
    channel: NetworkTaskChannel,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    chain_txn_sender: impl TransactionSender,
    reshared_keys: Vec<KeyForDomain>,
    key_id: KeyEventId,
    domain: DomainConfig,
    args: Arc<ResharingArgs>,
) -> anyhow::Result<()> {
    anyhow::ensure!(key_id.domain_id == domain.id, "Domain mismatch");

    let new_reconstruction_threshold =
        TSReconstructionThreshold::from(usize::try_from(domain.reconstruction_threshold.value())?);
    let old_reconstruction_threshold = TSReconstructionThreshold::from(usize::try_from(
        args.old_reconstruction_thresholds
            .get(&key_id.domain_id)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "No previous reconstruction threshold for domain {:?}",
                    key_id.domain_id
                )
            })?
            .value(),
    )?);

    let keyshare_handle = keyshare_storage
        .write()
        .await
        .start_resharing_key(&reshared_keys, key_id)
        .await?;
    tracing::info!(
        "Key resharing attempt {:?}: starting key resharing.",
        key_id
    );
    let existing_keyshare = match &args.existing_keyshares {
        Some(existing_keyshares) => Some(
            existing_keyshares
                .iter()
                .find(|keyshare| keyshare.key_id.domain_id == key_id.domain_id)
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("Expected existing keyshare for {:?} not found", key_id)
                })?,
        ),
        None => None,
    };

    let previous_public_key = args
        .previous_keyset
        .public_key(key_id.domain_id)
        .ok_or_else(|| anyhow::anyhow!("Previous keyset does not contain key for {:?}", key_id))?;

    let public_key = dtos::PublicKey::try_from(&previous_public_key)?;

    let (keyshare_data, transcript_hash) = match (public_key, domain.protocol) {
        (
            near_mpc_contract_interface::types::PublicKey::Secp256k1(inner_public_key),
            Protocol::CaitSith,
        ) => {
            let pk = k256::PublicKey::try_from(&inner_public_key)?;
            let public_key = frost_secp256k1::VerifyingKey::new(pk.to_projective());
            let my_share = existing_keyshare
                .map(|keyshare| match keyshare.data {
                    KeyshareData::Secp256k1(data) => Ok(Zeroizing::new(data.private_share)),
                    _ => Err(anyhow::anyhow!("Expected ecdsa keyshare!")),
                })
                .transpose()?;
            let res = EcdsaSignatureProvider::run_key_resharing_client(
                new_reconstruction_threshold,
                old_reconstruction_threshold,
                my_share,
                public_key,
                &args.old_participants,
                channel,
            )
            .await?;
            (
                KeyshareData::Secp256k1(res.keygen_output),
                res.transcript_hash,
            )
        }
        (
            near_mpc_contract_interface::types::PublicKey::Secp256k1(inner_public_key),
            Protocol::RobustEcdsa,
        ) => {
            let pk = k256::PublicKey::try_from(&inner_public_key)?;
            let public_key = frost_secp256k1::VerifyingKey::new(pk.to_projective());
            let my_share = existing_keyshare
                .map(|keyshare| match keyshare.data {
                    KeyshareData::Secp256k1(data) => Ok(Zeroizing::new(data.private_share)),
                    _ => Err(anyhow::anyhow!("Expected ecdsa keyshare!")),
                })
                .transpose()?;
            let res = RobustEcdsaSignatureProvider::run_key_resharing_client(
                new_reconstruction_threshold,
                old_reconstruction_threshold,
                my_share,
                public_key,
                &args.old_participants,
                channel,
            )
            .await?;
            (
                KeyshareData::Secp256k1(res.keygen_output),
                res.transcript_hash,
            )
        }
        (
            near_mpc_contract_interface::types::PublicKey::Ed25519(inner_public_key),
            Protocol::Frost,
        ) => {
            let public_key = frost_ed25519::VerifyingKey::deserialize(inner_public_key.as_ref())?;
            let my_share = existing_keyshare
                .map(|keyshare| match keyshare.data {
                    KeyshareData::Ed25519(data) => Ok(Zeroizing::new(data.private_share)),
                    _ => Err(anyhow::anyhow!("Expected eddsa keyshare!")),
                })
                .transpose()?;
            let res = EddsaSignatureProvider::run_key_resharing_client(
                new_reconstruction_threshold,
                old_reconstruction_threshold,
                my_share,
                public_key,
                &args.old_participants,
                channel,
            )
            .await?;
            (
                KeyshareData::Ed25519(res.keygen_output),
                res.transcript_hash,
            )
        }
        (dtos::PublicKey::Bls12381(inner_public_key), Protocol::ConfidentialKeyDerivation) => {
            let public_key = ckd::VerifyingKey::new(ckd::ElementG2::try_from(&inner_public_key)?);
            let my_share = existing_keyshare
                .map(|keyshare| match keyshare.data {
                    KeyshareData::Bls12381(data) => Ok(Zeroizing::new(data.private_share)),
                    _ => Err(anyhow::anyhow!("Expected ckd keyshare!")),
                })
                .transpose()?;
            let res = CKDProvider::run_key_resharing_client(
                new_reconstruction_threshold,
                old_reconstruction_threshold,
                my_share,
                public_key,
                &args.old_participants,
                channel,
            )
            .await?;
            (
                KeyshareData::Bls12381(res.keygen_output),
                res.transcript_hash,
            )
        }
        (public_key, protocol) => {
            return Err(anyhow::anyhow!(
                "Unexpected pair of ({:?}, {:?})",
                public_key,
                protocol
            ));
        }
    };
    tracing::info!("Key resharing attempt {:?}: committing keyshare.", key_id);
    keyshare_handle
        .commit_keyshare(Keyshare {
            key_id,
            data: keyshare_data,
        })
        .await?;
    tracing::info!(
        "Key resharing attempt {:?}: sending vote_reshared transaction.",
        key_id
    );
    chain_txn_sender
        .send(ChainSendTransactionRequest::VoteReshared(
            contract_args::VoteResharedArgs::new(
                key_id,
                Some(DkgTranscriptHash::new(transcript_hash.into())),
            ),
        ))
        .await?;
    Ok(())
}

/// Wrapper around `resharing_computation_inner` which
///  - Rejects the computation if the [`NetworkTaskChannel`] participants differ from the
///    expected participant ids.
///  - Waits for the key event to start.
///  - Interrupts the inner computation if the key event expires.
///  - Sends a `vote_abort_key_event_instance` transaction if the inner computation fails.
async fn resharing_computation(
    mut contract_key_event_id: watch::Receiver<ContractKeyEventInstance>,
    channel: NetworkTaskChannel,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    chain_txn_sender: impl TransactionSender,
    key_id: KeyEventId,
    args: Arc<ResharingArgs>,
) -> anyhow::Result<()> {
    validate_key_event_participants(channel.participants(), &args.new_participant_ids)
        .inspect_err(|err| {
            tracing::warn!(
                leader = %channel.leader(),
                "Refusing to take part in key resharing attempt {:?}: {}", key_id, err
            )
        })?;
    let key_event = wait_for_contract_catchup(&mut contract_key_event_id, key_id).await;
    let inner = resharing_computation_inner(
        channel,
        keyshare_storage,
        chain_txn_sender.clone(),
        key_event.completed_domains,
        key_id,
        key_event.domain,
        args,
    );
    let expiration = key_event_id_expiration(contract_key_event_id, key_id);
    tokio::select! {
        res = inner => {
            match res {
                Ok(()) => {
                    tracing::info!("Key resharing attempt {:?} completed successfully.", key_id);
                },
                Err(err) => {
                    tracing::error!("Key resharing attempt {:?} failed: {:?}; sending vote_abort_key_event_instance", key_id, err);
                    chain_txn_sender.send(ChainSendTransactionRequest::VoteAbortKeyEventInstance(contract_args::VoteAbortKeyEventInstanceArgs::new(key_id))).await?;
                },
            }
        },
        _ = expiration => anyhow::bail!("Key event expired before computation completed."),
    }
    Ok(())
}

fn validate_key_event_participants(
    channel_participants: &[ParticipantId],
    expected_participant_ids: &BTreeSet<ParticipantId>,
) -> Result<(), InvalidKeyEventParticipants> {
    let actual: BTreeSet<ParticipantId> = channel_participants.iter().copied().collect();
    if actual == *expected_participant_ids {
        return Ok(());
    }
    Err(InvalidKeyEventParticipants {
        missing: expected_participant_ids
            .difference(&actual)
            .copied()
            .collect(),
        unexpected: actual
            .difference(expected_participant_ids)
            .copied()
            .collect(),
    })
}

#[derive(Debug, thiserror::Error)]
#[error(
    "key event participants do not match the contract's participant set; missing {missing:?}, unexpected {unexpected:?}"
)]
struct InvalidKeyEventParticipants {
    missing: Vec<ParticipantId>,
    unexpected: Vec<ParticipantId>,
}

/// Waits until the contract is no longer behind the key event ID.
///
/// By the time this function exits, it's possible the contract is already ahead of the key event
/// ID; that is fine.
async fn wait_for_contract_catchup(
    key_event_receiver: &mut watch::Receiver<ContractKeyEventInstance>,
    key_event_id: KeyEventId,
) -> ContractKeyEventInstance {
    key_event_receiver
        .wait_for(|contract_event| {
            !matches!(
                contract_event.compare_to_expected_key_event_id(&key_event_id),
                KeyEventIdComparisonResult::RemoteBehind
            )
        })
        .await
        .expect("Should not fail since closure does not panic")
        .clone()
}

/// Resolves as soon as the contract has moved past the key event ID.
async fn key_event_id_expiration(
    mut key_event_receiver: watch::Receiver<ContractKeyEventInstance>,
    key_event_id: KeyEventId,
) {
    key_event_receiver
        .wait_for(|contract_event| {
            matches!(
                contract_event.compare_to_expected_key_event_id(&key_event_id),
                KeyEventIdComparisonResult::RemoteAhead
            )
        })
        .await
        .expect("Should not fail since closure does not panic");
}

/// The leader waits for at most this amount of time for the start transaction to materialize,
/// before retrying.
const MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE: Duration = Duration::from_secs(20);

/// The leader logic for an entire key generation (initializing) state.
/// Handles multiple domains and attempts. It does not return, except in case of catastrophic
/// failure (node shutting down). The coordinator is expected to interrupt this when the
/// contract state transitions out of the key generation state.
pub async fn keygen_leader(
    client: impl KeyEventLeaderClient,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    mut key_event_receiver: watch::Receiver<ContractKeyEventInstance>,
    chain_txn_sender: impl TransactionSender,
    expected_participant_ids: BTreeSet<ParticipantId>,
) -> anyhow::Result<()> {
    loop {
        // Wait for all participants to be connected. Otherwise, computations are most likely going
        // to fail so don't waste the effort.
        client.wait_for_all_participants_connected().await?;

        // Wait for the contract to have no active key event instance.
        let key_event_id = key_event_receiver
            .wait_for(|contract_event| !contract_event.started)
            .await?
            .id;
        // Send txn to start the keygen instance. This may or may not end up in the chain; we'll
        // wait for it. If it doesn't happen after some time, we try again.
        chain_txn_sender
            .send(ChainSendTransactionRequest::StartKeygen(
                contract_args::StartKeygenArgs::new(key_event_id),
            ))
            .await?;

        match time::timeout(
            MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE,
            key_event_receiver.wait_for(|contract_event| contract_event.started),
        )
        .await
        {
            Ok(res) => {
                let contract_key_event_id = res?.id;
                if contract_key_event_id != key_event_id {
                    tracing::warn!(
                        "Activated key event {:?} does not match expected {:?}; retrying.",
                        contract_key_event_id,
                        key_event_id
                    );
                    continue;
                }
            }
            Err(_) => {
                tracing::warn!(
                    "Key event {:?} did not activate in time; retrying.",
                    key_event_id
                );
                continue;
            }
        }

        // Start the keygen computation.
        let Ok(channel) = client.new_channel_for_task(
            EcdsaTaskId::KeyGeneration {
                key_event: key_event_id,
            },
            client.all_participant_ids(),
        ) else {
            tracing::warn!("Failed to create channel for keygen computation; retrying.");
            continue;
        };

        if let Err(e) = keygen_computation(
            key_event_receiver.clone(),
            channel,
            keyshare_storage.clone(),
            chain_txn_sender.clone(),
            key_event_id,
            expected_participant_ids.clone(),
        )
        .await
        {
            tracing::warn!(
                "Leader keygen computation {:?} failed, retrying: {:?}",
                key_event_id,
                e
            );
        }
    }
}

/// The follower logic for an entire key generation (initializing) state.
/// See `keygen_leader` for more details that are in common.
pub async fn keygen_follower(
    mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    key_event_receiver: watch::Receiver<ContractKeyEventInstance>,
    chain_txn_sender: impl TransactionSender + 'static,
    expected_participant_ids: BTreeSet<ParticipantId>,
) -> anyhow::Result<()> {
    let mut tasks = AutoAbortTaskCollection::new();
    loop {
        let channel = channel_receiver
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("Channel receiver closed unexpectedly; exiting."))?;
        let key_event_id = match channel.task_id() {
            crate::network::wire_format::MpcTaskId::EcdsaTaskId(EcdsaTaskId::KeyGeneration {
                key_event,
            }) => key_event,
            crate::network::wire_format::MpcTaskId::EddsaTaskId(EddsaTaskId::KeyGeneration {
                key_event,
            }) => key_event,
            _ => {
                tracing::info!("Ignoring non-keygen task {:?}", channel.task_id());
                continue;
            }
        };

        tasks.spawn_checked(
            &format!("key generation follower for {:?}", key_event_id),
            keygen_computation(
                key_event_receiver.clone(),
                channel,
                keyshare_storage.clone(),
                chain_txn_sender.clone(),
                key_event_id,
                expected_participant_ids.clone(),
            ),
        );
    }
}

/// The leader logic for an entire key resharing state.
/// See `keygen_leader` for more details that are in common.
pub async fn resharing_leader(
    client: impl KeyEventLeaderClient,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    mut key_event_receiver: watch::Receiver<ContractKeyEventInstance>,
    chain_txn_sender: impl TransactionSender,
    args: Arc<ResharingArgs>,
) -> anyhow::Result<()> {
    loop {
        info!("Waiting for a connection to all participants.");
        // Wait for all participants to be connected. Otherwise, computations are most likely going
        // to fail so don't waste the effort.
        client
            .wait_for_all_participants_connected()
            .await
            .inspect_err(|e| error!("Could not connect to all participants: {:?}", e))?;

        info!("Wait for the contract to have no active key event instance.");
        let key_event_id = key_event_receiver
            .wait_for(|contract_event| !contract_event.started)
            .await?
            .id;
        // Send txn to start the resharing instance. This may or may not end up in the chain; we'll
        // wait for it. If it doesn't happen after some time, we try again.
        info!("Sending StartReshare to contract.");

        chain_txn_sender
            .send(ChainSendTransactionRequest::StartReshare(
                contract_args::StartReshareArgs::new(key_event_id),
            ))
            .await
            .inspect_err(|e| {
                error!(
                    "Failed to send start resharing transaction to contract: {:?}",
                    e
                )
            })?;

        match time::timeout(
            MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE,
            key_event_receiver.wait_for(|contract_event| contract_event.started),
        )
        .await
        {
            Ok(res) => {
                let contract_key_event_id = res?.id;
                if contract_key_event_id != key_event_id {
                    tracing::warn!(
                        "Activated key event {:?} does not match expected {:?}; retrying.",
                        contract_key_event_id,
                        key_event_id
                    );
                    continue;
                }
            }
            Err(_) => {
                tracing::warn!(
                    "Key event {:?} did not activate in time; retrying.",
                    key_event_id
                );
                continue;
            }
        }

        // Start the resharing computation.
        info!("Starting resharing computation.");
        let participants = client.all_participant_ids();
        let channel = match client.new_channel_for_task(
            EcdsaTaskId::KeyResharing {
                key_event: key_event_id,
            },
            participants,
        ) {
            Ok(channel) => channel,
            Err(err) => {
                tracing::warn!(error =%err, "Failed to create channel for resharing computation; retrying.");
                continue;
            }
        };

        if let Err(e) = resharing_computation(
            key_event_receiver.clone(),
            channel,
            keyshare_storage.clone(),
            chain_txn_sender.clone(),
            key_event_id,
            args.clone(),
        )
        .await
        {
            tracing::warn!(
                "Leader resharing computation {:?} failed, retrying: {:?}",
                key_event_id,
                e
            );
        }
    }
}

/// The follower logic for an entire key resharing state.
/// See `keygen_leader` for more details that are in common.
pub async fn resharing_follower(
    mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
    keyshare_storage: Arc<RwLock<KeyshareStorage>>,
    key_event_receiver: watch::Receiver<ContractKeyEventInstance>,
    chain_txn_sender: impl TransactionSender + 'static,
    args: Arc<ResharingArgs>,
) -> anyhow::Result<()> {
    let mut tasks = AutoAbortTaskCollection::new();
    loop {
        let channel = channel_receiver
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("Channel receiver closed unexpectedly; exiting."))?;
        let key_event_id = match channel.task_id() {
            crate::network::wire_format::MpcTaskId::EcdsaTaskId(EcdsaTaskId::KeyResharing {
                key_event,
            }) => key_event,
            crate::network::wire_format::MpcTaskId::EddsaTaskId(EddsaTaskId::KeyResharing {
                key_event,
            }) => key_event,
            _ => {
                tracing::info!("Ignoring non-resharing task {:?}", channel.task_id());
                continue;
            }
        };

        tasks.spawn_checked(
            &format!("key resharing follower for {:?}", key_event_id),
            resharing_computation(
                key_event_receiver.clone(),
                channel,
                keyshare_storage.clone(),
                chain_txn_sender.clone(),
                key_event_id,
                args.clone(),
            ),
        );
    }
}

/// Network interface used by key event leaders (`keygen_leader` and `resharing_leader`).
///
/// This trait abstracts the network operations needed by leader functions, making them
/// testable without a real mesh network.
pub trait KeyEventLeaderClient: Send + Sync {
    /// Waits until all participants in the network are connected.
    fn wait_for_all_participants_connected(
        &self,
    ) -> impl std::future::Future<Output = anyhow::Result<()>> + Send;

    /// Creates a new network channel for the given MPC task.
    fn new_channel_for_task(
        &self,
        task_id: impl Into<MpcTaskId>,
        participants: Vec<ParticipantId>,
    ) -> anyhow::Result<NetworkTaskChannel>;

    /// Returns the participant IDs of all nodes in the network.
    fn all_participant_ids(&self) -> Vec<ParticipantId>;
}

impl KeyEventLeaderClient for Arc<MeshNetworkClient> {
    async fn wait_for_all_participants_connected(&self) -> anyhow::Result<()> {
        self.leader_wait_for_all_connected().await
    }

    fn new_channel_for_task(
        &self,
        task_id: impl Into<MpcTaskId>,
        participants: Vec<ParticipantId>,
    ) -> anyhow::Result<NetworkTaskChannel> {
        MeshNetworkClient::new_channel_for_task(self, task_id, participants)
    }

    fn all_participant_ids(&self) -> Vec<ParticipantId> {
        MeshNetworkClient::all_participant_ids(self)
    }
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::config;
    use crate::indexer::participants::{ContractKeyEventInstance, KeyEventIdComparisonResult};
    use crate::indexer::tx_sender::TransactionProcessorError;
    use crate::keyshare;
    use crate::network::testing;
    use crate::tests::common;
    use crate::tracking;
    use mpc_primitives::domain::DomainId;
    use mpc_primitives::{AttemptId, EpochId, KeyEventId};
    use near_mpc_contract_interface::types::{
        DomainConfig, DomainPurpose, Protocol, ReconstructionThreshold,
    };
    use rand::SeedableRng as _;
    use rand::rngs::StdRng;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::{assert_matches, collections::BTreeSet};
    use threshold_signatures::frost_secp256k1::Secp256K1Sha256;
    use threshold_signatures::participants::Participant;
    use threshold_signatures::test_utils;

    #[rstest::rstest]
    #[tokio::test(start_paused = true)]
    #[timeout(Duration::from_millis(100))]
    #[expect(non_snake_case)]
    async fn resharing_leader__should_retry_after_timeout_if_computation_is_not_started() {
        // Given
        // Simulate the expired/idle contract state: started=false but ID already
        // matches the next attempt (this is what next_attempt_id() produces).
        // This matches the state of a production incident - see [#2298](https://github.com/near/mpc/issues/2298)
        // for more context.
        let key_event_id = make_key_event_id(6, 1, 1);
        let instance = make_key_event_instance(key_event_id, false);
        let (_tx, rx) = watch::channel(instance);

        let txn_sender = CountingTransactionSender::new();
        let txn_sender_handle = txn_sender.clone();

        let (keyshare_storage, _tempdir) = keyshare::generate_key_storage().await;

        // When
        let leader_handle = tokio::spawn(resharing_leader(
            MockKeyEventLeaderClient,
            Arc::new(RwLock::new(keyshare_storage)),
            rx,
            txn_sender,
            make_test_resharing_args(),
        ));

        // Advance past two full timeout cycles.
        // Note that tokio will auto-advance the clock here since we're running with paused time.
        // See https://docs.rs/tokio/latest/tokio/time/fn.advance.html#auto-advance.
        let wait_time =
            MAX_LATENCY_BEFORE_EXPECTING_TRANSACTION_TO_FINALIZE * 2 + Duration::from_secs(5);
        tokio::time::sleep(wait_time).await;

        // Then
        let send_count = txn_sender_handle.count();
        assert!(
            send_count >= 2,
            "Expected at least 2 StartReshare attempts (retries after timeout), got {send_count}"
        );

        leader_handle.abort();
    }

    #[test]
    fn compare_to_expected_key_event_id__should_return_remote_behind_when_ids_match_but_not_started()
     {
        // Given
        let key_event_id = make_key_event_id(6, 1, 1);
        let instance = make_key_event_instance(key_event_id, false);

        // When
        let result = instance.compare_to_expected_key_event_id(&key_event_id);

        // Then
        assert_matches!(result, KeyEventIdComparisonResult::RemoteBehind);
    }

    #[test]
    fn compare_to_expected_key_event_id__should_return_remote_matches_when_ids_match_and_started() {
        // Given
        let key_event_id = make_key_event_id(6, 1, 1);
        let instance = make_key_event_instance(key_event_id, true);

        // When
        let result = instance.compare_to_expected_key_event_id(&key_event_id);

        // Then
        assert_matches!(result, KeyEventIdComparisonResult::RemoteMatches);
    }

    #[test]
    fn validate_key_event_participants__should_accept_the_contract_participant_set() {
        // Given
        let expected_participant_ids = make_participant_id_set(&[1, 2, 3, 4]);
        let channel_participants = make_participant_ids(&[4, 1, 3, 2]);

        // When
        let result =
            validate_key_event_participants(&channel_participants, &expected_participant_ids);

        // Then
        assert_matches!(result, Ok(()));
    }

    #[test]
    fn validate_key_event_participants__should_reject_a_subset_of_the_contract_participant_set() {
        // Given
        let expected_participant_ids = make_participant_id_set(&[1, 2, 3, 4]);
        let channel_participants = make_participant_ids(&[1, 2, 3]);

        // When
        let result =
            validate_key_event_participants(&channel_participants, &expected_participant_ids);

        // Then
        let err = result.unwrap_err();
        assert_eq!(err.missing, make_participant_ids(&[4]));
        assert!(err.unexpected.is_empty());
    }

    #[test]
    fn validate_key_event_participants__should_reject_a_participant_outside_the_contract_participant_set()
     {
        // Given
        let expected_participant_ids = make_participant_id_set(&[1, 2, 3, 4]);
        let channel_participants = make_participant_ids(&[1, 2, 3, 4, 5]);

        // When
        let result =
            validate_key_event_participants(&channel_participants, &expected_participant_ids);

        // Then
        let err = result.unwrap_err();
        assert!(err.missing.is_empty());
        assert_eq!(err.unexpected, make_participant_ids(&[5]));
    }

    /// A leader-chosen subset must be refused without any contract interaction, in particular
    /// without voting to abort the key event instance.
    #[tokio::test]
    async fn keygen_computation__should_reject_a_channel_that_omits_a_contract_participant() {
        // Given
        let key_event_id = make_key_event_id(6, 1, 1);
        let (_tx, rx) = watch::channel(make_key_event_instance(key_event_id, true));
        let txn_sender = CountingTransactionSender::new();
        let txn_sender_handle = txn_sender.clone();
        let (keyshare_storage, _tempdir) = keyshare::generate_key_storage().await;
        let (channel, _raw_sender) = testing::new_task_channel_for_test(
            MpcTaskId::EcdsaTaskId(EcdsaTaskId::KeyGeneration {
                key_event: key_event_id,
            }),
            ParticipantId::from_raw(1),
            ParticipantId::from_raw(2),
            make_participant_ids(&[1, 2, 3]),
        );

        // When
        let result = keygen_computation(
            rx,
            channel,
            Arc::new(RwLock::new(keyshare_storage)),
            txn_sender,
            key_event_id,
            make_participant_id_set(&[1, 2, 3, 4]),
        )
        .await;

        // Then
        assert_matches!(
            result
                .unwrap_err()
                .downcast::<InvalidKeyEventParticipants>(),
            Ok(_)
        );
        assert_eq!(txn_sender_handle.count(), 0);
    }

    /// A leader-chosen subset must be refused without any contract interaction, in particular
    /// without voting to abort the key event instance.
    #[tokio::test]
    async fn resharing_computation__should_reject_a_channel_that_omits_a_contract_participant() {
        // Given
        let args = make_test_resharing_args();
        let key_event_id = make_key_event_id(6, 1, 1);
        let (_tx, rx) = watch::channel(make_key_event_instance(key_event_id, true));
        let txn_sender = CountingTransactionSender::new();
        let txn_sender_handle = txn_sender.clone();
        let (keyshare_storage, _tempdir) = keyshare::generate_key_storage().await;
        let (channel, _raw_sender) = testing::new_task_channel_for_test(
            MpcTaskId::EcdsaTaskId(EcdsaTaskId::KeyResharing {
                key_event: key_event_id,
            }),
            ParticipantId::from_raw(1),
            ParticipantId::from_raw(2),
            make_participant_ids(&[1, 2, 3]),
        );

        // When
        let result = resharing_computation(
            rx,
            channel,
            Arc::new(RwLock::new(keyshare_storage)),
            txn_sender,
            key_event_id,
            args,
        )
        .await;

        // Then
        assert_matches!(
            result
                .unwrap_err()
                .downcast::<InvalidKeyEventParticipants>(),
            Ok(_)
        );
        assert_eq!(txn_sender_handle.count(), 0);
    }

    /// The contract accepts a vote without a hash, so only this test catches a missing one.
    #[rstest::rstest]
    #[case::keygen(None)]
    #[case::resharing(Some(make_resharing_args_by_participant()))]
    #[tokio::test]
    async fn key_event_computation__should_vote_with_the_same_transcript_hash_on_every_participant(
        #[case] resharing_args: Option<HashMap<ParticipantId, ResharingArgs>>,
    ) {
        // Given
        let key_event_id = make_key_event_id(6, 1, 0);
        let domain = common::sign_domain(1, Protocol::CaitSith, 3);
        let participants = make_participant_ids(&PARTICIPANT_IDS);

        // When
        let hashes = tracking::testing::start_root_task_with_periodic_dump(async move {
            testing::run_test_clients(participants, move |client, channel_receiver| {
                let resharing_args = resharing_args
                    .as_ref()
                    .map(|args| args[&client.my_participant_id()].clone());
                run_key_event_and_return_voted_hash(
                    client,
                    channel_receiver,
                    key_event_id,
                    domain.clone(),
                    resharing_args,
                )
            })
            .await
            .unwrap()
        })
        .await;

        // Then
        assert_matches!(hashes[0], Some(_));
        assert_eq!(hashes, vec![hashes[0]; hashes.len()]);
    }

    // -- Mocks and helpers --

    const PARTICIPANT_IDS: [u32; 4] = [1, 2, 3, 4];

    struct MockKeyEventLeaderClient;

    impl KeyEventLeaderClient for MockKeyEventLeaderClient {
        async fn wait_for_all_participants_connected(&self) -> anyhow::Result<()> {
            Ok(())
        }

        fn new_channel_for_task(
            &self,
            _task_id: impl Into<MpcTaskId>,
            _participants: Vec<ParticipantId>,
        ) -> anyhow::Result<NetworkTaskChannel> {
            anyhow::bail!("mock: should not reach channel creation during retry test")
        }

        fn all_participant_ids(&self) -> Vec<ParticipantId> {
            vec![]
        }
    }

    #[derive(Clone)]
    struct CountingTransactionSender {
        count: Arc<AtomicUsize>,
    }

    impl CountingTransactionSender {
        fn new() -> Self {
            Self {
                count: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    impl TransactionSender for CountingTransactionSender {
        async fn send(
            &self,
            _transaction: ChainSendTransactionRequest,
        ) -> Result<(), TransactionProcessorError> {
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn make_key_event_id(epoch: u64, domain: u64, attempt: u64) -> KeyEventId {
        KeyEventId::new(EpochId::new(epoch), DomainId(domain), {
            let mut id = AttemptId::new();
            for _ in 0..attempt {
                id = id.next();
            }
            id
        })
    }

    fn make_key_event_instance(
        key_event_id: KeyEventId,
        started: bool,
    ) -> ContractKeyEventInstance {
        ContractKeyEventInstance {
            id: key_event_id,
            domain: DomainConfig {
                id: key_event_id.domain_id,
                protocol: Protocol::CaitSith,
                reconstruction_threshold: ReconstructionThreshold::new(2),
                purpose: DomainPurpose::Sign,
            },
            started,
            completed: BTreeSet::new(),
            completed_domains: vec![],
        }
    }

    fn make_test_resharing_args() -> Arc<ResharingArgs> {
        Arc::new(ResharingArgs {
            previous_keyset: Keyset::new(EpochId::new(5), vec![]),
            existing_keyshares: None,
            old_reconstruction_thresholds: HashMap::from([(
                DomainId(1),
                ReconstructionThreshold::new(3),
            )]),
            old_participants: ParticipantsConfig {
                threshold: 3,
                participants: vec![],
            },
            new_participant_ids: make_participant_id_set(&[1, 2, 3, 4]),
        })
    }

    fn make_participant_ids(ids: &[u32]) -> Vec<ParticipantId> {
        ids.iter().copied().map(ParticipantId::from_raw).collect()
    }

    fn make_participant_id_set(ids: &[u32]) -> BTreeSet<ParticipantId> {
        ids.iter().copied().map(ParticipantId::from_raw).collect()
    }

    /// Opens the task channel as the first participant and receives it otherwise.
    async fn open_or_receive_channel(
        client: &MeshNetworkClient,
        channel_receiver: &mut mpsc::UnboundedReceiver<NetworkTaskChannel>,
        task_id: EcdsaTaskId,
    ) -> anyhow::Result<NetworkTaskChannel> {
        let all_participant_ids = client.all_participant_ids();
        if client.my_participant_id() == all_participant_ids[0] {
            client.new_channel_for_task(task_id, all_participant_ids)
        } else {
            channel_receiver
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("No channel"))
        }
    }

    /// Builds each participant's resharing arguments for a key they generated together.
    fn make_resharing_args_by_participant() -> HashMap<ParticipantId, ResharingArgs> {
        let mut rng = StdRng::from_seed([1; 32]);
        let previous_key_id = make_key_event_id(5, 1, 0);
        let participants = make_participant_ids(&PARTICIPANT_IDS);
        let cs_participants: Vec<Participant> = participants
            .iter()
            .copied()
            .map(Participant::from)
            .collect();
        let keyshares: Vec<(ParticipantId, Keyshare)> =
            test_utils::run_keygen::<Secp256K1Sha256, _>(
                &cs_participants,
                TSReconstructionThreshold::from(3),
                &mut rng,
            )
            .into_iter()
            .map(|(participant, keygen_output)| {
                let keyshare = Keyshare {
                    key_id: previous_key_id,
                    data: KeyshareData::Secp256k1(keygen_output),
                };
                (participant.into(), keyshare)
            })
            .collect();
        let previous_key = KeyForDomain {
            domain_id: previous_key_id.domain_id,
            key: keyshares[0].1.public_key().unwrap().into(),
            attempt: previous_key_id.attempt_id,
        };
        let old_participants = participants
            .iter()
            .map(|id| config::ParticipantInfo {
                id: *id,
                ..config::tests::gen_participant(&mut rng)
            })
            .collect();
        let shared_args = ResharingArgs {
            previous_keyset: Keyset::new(previous_key_id.epoch_id, vec![previous_key]),
            existing_keyshares: None,
            old_reconstruction_thresholds: HashMap::from([(
                DomainId(1),
                ReconstructionThreshold::new(3),
            )]),
            old_participants: ParticipantsConfig {
                threshold: 3,
                participants: old_participants,
            },
            new_participant_ids: participants.iter().copied().collect(),
        };
        keyshares
            .into_iter()
            .map(|(participant_id, keyshare)| {
                let args = ResharingArgs {
                    existing_keyshares: Some(vec![keyshare]),
                    ..shared_args.clone()
                };
                (participant_id, args)
            })
            .collect()
    }

    /// Runs resharing when given its arguments and keygen otherwise, then returns the voted hash.
    async fn run_key_event_and_return_voted_hash(
        client: Arc<MeshNetworkClient>,
        mut channel_receiver: mpsc::UnboundedReceiver<NetworkTaskChannel>,
        key_event_id: KeyEventId,
        domain: DomainConfig,
        resharing_args: Option<ResharingArgs>,
    ) -> anyhow::Result<Option<DkgTranscriptHash>> {
        let (keyshare_storage, _tempdir) = keyshare::generate_key_storage().await;
        let keyshare_storage = Arc::new(RwLock::new(keyshare_storage));
        let (transaction_sender, mut transactions) = mpsc::channel(1);
        let chain_txn_sender = common::MockTransactionSender { transaction_sender };
        match resharing_args {
            None => {
                let task_id = EcdsaTaskId::KeyGeneration {
                    key_event: key_event_id,
                };
                let channel =
                    open_or_receive_channel(&client, &mut channel_receiver, task_id).await?;
                keygen_computation_inner(
                    channel,
                    keyshare_storage,
                    chain_txn_sender,
                    vec![],
                    key_event_id,
                    domain,
                )
                .await?;
            }
            Some(args) => {
                let task_id = EcdsaTaskId::KeyResharing {
                    key_event: key_event_id,
                };
                let channel =
                    open_or_receive_channel(&client, &mut channel_receiver, task_id).await?;
                resharing_computation_inner(
                    channel,
                    keyshare_storage,
                    chain_txn_sender,
                    vec![],
                    key_event_id,
                    domain,
                    Arc::new(args),
                )
                .await?;
            }
        }
        match transactions.recv().await {
            Some(ChainSendTransactionRequest::VotePk(vote)) => Ok(vote.transcript_hash),
            Some(ChainSendTransactionRequest::VoteReshared(vote)) => Ok(vote.transcript_hash),
            other => anyhow::bail!("Expected a vote_pk or vote_reshared request, got {other:?}"),
        }
    }
}
