use std::collections::{BTreeMap, BTreeSet, HashSet};

use anyhow::Context;
use near_mpc_contract_interface::types as dtos;
use near_mpc_crypto_types::Ed25519PublicKey;
use tokio::sync::watch;

use crate::config::ParticipantsConfig;
use crate::indexer::foreign_chain::ForeignChainSupporters;
use crate::primitives::ParticipantId;
use crate::tracking::{self, AutoAbortTask};

/// Participants supporting each available foreign chain.
pub(crate) type SupportersByForeignChain = BTreeMap<dtos::ForeignChain, HashSet<ParticipantId>>;

/// Resolves the indexer's TLS-key supporters channel against the current
/// participant set. Must be called from a tracked task; dropping the returned
/// [`AutoAbortTask`] stops the resolver.
pub(crate) fn spawn_supporters_by_foreign_chain(
    mut upstream: watch::Receiver<ForeignChainSupporters>,
    participants_config: ParticipantsConfig,
) -> (watch::Receiver<SupportersByForeignChain>, AutoAbortTask<()>) {
    let init_value =
        resolve_supporters_by_foreign_chain(&upstream.borrow_and_update(), &participants_config);
    let (sender, receiver) = watch::channel(init_value);

    let task = tracking::spawn("foreign-chain supporters resolver", async move {
        loop {
            let new_value = tokio::select! {
                res = await_updated_supporters(&mut upstream, &participants_config) => match res {
                    Ok(value) => value,
                    Err(e) => {
                        tracing::info!("stopping foreign-chain supporters monitor: {e:#}");
                        break;
                    }
                },
                _ = sender.closed() => {
                    tracing::debug!("all receivers dropped, stopping foreign-chain supporters monitor");
                    break;
                }
            };
            sender.send_if_modified(|existing| {
                if *existing != new_value {
                    *existing = new_value;
                    true
                } else {
                    false
                }
            });
        }
    });
    (receiver, task)
}

async fn await_updated_supporters(
    upstream: &mut watch::Receiver<ForeignChainSupporters>,
    participants_config: &ParticipantsConfig,
) -> anyhow::Result<SupportersByForeignChain> {
    upstream
        .changed()
        .await
        .context("foreign-chain supporters sender dropped")?;
    let supporters = upstream.borrow_and_update().clone();
    Ok(resolve_supporters_by_foreign_chain(
        &supporters,
        participants_config,
    ))
}

fn resolve_supporters_by_foreign_chain(
    supporters_by_tls_key: &ForeignChainSupporters,
    participants_config: &ParticipantsConfig,
) -> SupportersByForeignChain {
    supporters_by_tls_key
        .iter()
        .map(|(chain, tls_keys)| {
            let supporters = resolve_participant_ids(tls_keys, participants_config);
            (*chain, supporters)
        })
        .collect()
}

/// Resolves TLS keys to the matching participants' ids; keys not belonging to a
/// participant are dropped.
fn resolve_participant_ids(
    tls_keys: &BTreeSet<dtos::Ed25519PublicKey>,
    participants_config: &ParticipantsConfig,
) -> HashSet<ParticipantId> {
    participants_config
        .participants
        .iter()
        .filter(|info| tls_keys.contains(&Ed25519PublicKey::from(&info.p2p_public_key)))
        .map(|info| info.id)
        .collect()
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use super::*;
    use crate::config::{ParticipantInfo, ParticipantsConfig};
    use ed25519_dalek::SigningKey;
    use std::time::Duration;

    fn make_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_participant_info(id: u32, key: &SigningKey) -> ParticipantInfo {
        ParticipantInfo {
            id: ParticipantId::from_raw(id),
            address: "127.0.0.1".to_string(),
            port: 3000,
            p2p_public_key: key.verifying_key(),
            near_account_id: format!("node{id}.near").parse().unwrap(),
        }
    }

    fn tls_key_for(signing_key: &SigningKey) -> Ed25519PublicKey {
        Ed25519PublicKey::from(&signing_key.verifying_key())
    }

    fn participants(threshold: u64, infos: Vec<ParticipantInfo>) -> ParticipantsConfig {
        ParticipantsConfig {
            threshold,
            participants: infos,
        }
    }

    #[test]
    fn resolve_participant_ids__should_ignore_tls_key_of_non_participant() {
        // Given: one participant plus a TLS key belonging to no participant.
        let participant_key = make_signing_key(1);
        let stranger_key = make_signing_key(9);
        let participants_config = participants(1, vec![make_participant_info(1, &participant_key)]);
        let tls_keys = BTreeSet::from([tls_key_for(&participant_key), tls_key_for(&stranger_key)]);

        // When
        let ids = resolve_participant_ids(&tls_keys, &participants_config);

        // Then
        assert_eq!(ids, HashSet::from([ParticipantId::from_raw(1)]));
    }

    #[test]
    fn resolve_supporters_by_foreign_chain__should_map_chain_to_all_supporting_participants() {
        // Given: three participants, all supporting Bitcoin.
        let keys: Vec<SigningKey> = (1..=3u8).map(make_signing_key).collect();
        let participants_config = participants(
            2,
            vec![
                make_participant_info(1, &keys[0]),
                make_participant_info(2, &keys[1]),
                make_participant_info(3, &keys[2]),
            ],
        );
        let supporters_by_tls_key = BTreeMap::from([(
            dtos::ForeignChain::Bitcoin,
            keys.iter().map(tls_key_for).collect::<BTreeSet<_>>(),
        )]);

        // When
        let supporters =
            resolve_supporters_by_foreign_chain(&supporters_by_tls_key, &participants_config);

        // Then
        assert_eq!(
            supporters,
            BTreeMap::from([(
                dtos::ForeignChain::Bitcoin,
                HashSet::from([
                    ParticipantId::from_raw(1),
                    ParticipantId::from_raw(2),
                    ParticipantId::from_raw(3),
                ]),
            )])
        );
    }

    #[test]
    fn resolve_supporters_by_foreign_chain__should_keep_chain_regardless_of_supporter_count() {
        // Given
        let keys: Vec<SigningKey> = (1..=3u8).map(make_signing_key).collect();
        let stranger_key = make_signing_key(9);
        let participants_config = participants(
            3,
            keys.iter()
                .zip(1..)
                .map(|(key, id)| make_participant_info(id, key))
                .collect(),
        );
        let supporters_by_tls_key = BTreeMap::from([
            (
                dtos::ForeignChain::Bitcoin,
                BTreeSet::from([tls_key_for(&keys[0])]),
            ),
            (
                dtos::ForeignChain::Ethereum,
                BTreeSet::from([tls_key_for(&stranger_key)]),
            ),
        ]);

        // When
        let supporters =
            resolve_supporters_by_foreign_chain(&supporters_by_tls_key, &participants_config);

        // Then
        assert_eq!(
            supporters,
            BTreeMap::from([
                (
                    dtos::ForeignChain::Bitcoin,
                    HashSet::from([ParticipantId::from_raw(1)]),
                ),
                (dtos::ForeignChain::Ethereum, HashSet::new()),
            ])
        );
    }

    #[tokio::test]
    async fn spawn_supporters_by_foreign_chain__should_republish_on_upstream_change() {
        let (root, _root_handle) = tracking::start_root_task("test-root", async move {
            // Given: Bitcoin resolved as available from the first snapshot.
            let key1 = make_signing_key(1);
            let participants_config = participants(1, vec![make_participant_info(1, &key1)]);
            let (upstream_sender, upstream_receiver) = watch::channel(BTreeMap::from([(
                dtos::ForeignChain::Bitcoin,
                BTreeSet::from([tls_key_for(&key1)]),
            )]));
            let (mut supporters, _resolver_task) =
                spawn_supporters_by_foreign_chain(upstream_receiver, participants_config);
            assert!(
                supporters
                    .borrow()
                    .contains_key(&dtos::ForeignChain::Bitcoin)
            );

            // When: the chain loses its registration upstream.
            upstream_sender.send(BTreeMap::new()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), supporters.changed())
                .await
                .unwrap()
                .unwrap();

            // Then
            assert_eq!(*supporters.borrow(), SupportersByForeignChain::new());
        });
        root.await;
    }
}
