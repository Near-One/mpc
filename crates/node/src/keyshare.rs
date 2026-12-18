pub mod local;
pub mod permanent;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

mod secret_json;
mod temporary;

use crate::config::AesKey128;
use anyhow::Context;
use mpc_primitives::{EpochId, KeyEventId};
use near_mpc_contract_interface::types::{
    Bls12381G2PublicKey, Ed25519PublicKey, PublicKey, Secp256k1PublicKey,
};
use near_mpc_crypto_types::{KeyForDomain, Keyset};
use permanent::{PermanentKeyStorage, PermanentKeyshareData};
pub(crate) use secret_json::to_json_zeroizing;
use serde::{Deserialize, Serialize};
use temporary::{PendingKeyshareStorageHandle, TemporaryKeyStorage};

use near_mpc_contract_interface::types as dtos;

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub enum KeyshareData {
    Secp256k1(threshold_signatures::ecdsa::KeygenOutput),
    Ed25519(threshold_signatures::frost::eddsa::KeygenOutput),
    Bls12381(threshold_signatures::confidential_key_derivation::KeygenOutput),
}

/// A single keyshare, corresponding to one epoch, one domain, one attempt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Keyshare {
    pub key_id: KeyEventId,
    pub data: KeyshareData,
}

impl Keyshare {
    pub fn public_key(&self) -> anyhow::Result<PublicKey> {
        match &self.data {
            KeyshareData::Secp256k1(data) => Ok(PublicKey::Secp256k1(
                Secp256k1PublicKey::try_from(data.public_key.to_element().to_affine())?,
            )),
            KeyshareData::Ed25519(data) => Ok(PublicKey::Ed25519(Ed25519PublicKey::from(
                data.public_key.to_element().compress(),
            ))),
            KeyshareData::Bls12381(data) => Ok(PublicKey::Bls12381(Bls12381G2PublicKey::from(
                &data.public_key.to_element(),
            ))),
        }
    }

    pub fn check_consistency(&self, epoch_id: EpochId, key: &KeyForDomain) -> anyhow::Result<()> {
        let key_id = KeyEventId::new(epoch_id, key.domain_id, key.attempt);
        if self.key_id != key_id {
            anyhow::bail!(
                "Keyshare has incorrect key ID {:?}, should be {:?}",
                self.key_id,
                key_id
            );
        }
        let public_key: dtos::PublicKey = (&key.key).try_into()?;
        if self.public_key()? != public_key {
            anyhow::bail!(
                "Keyshare has incorrect public key {:?}, should be {:?}",
                self.public_key()?,
                key.key
            );
        }
        Ok(())
    }
}

/// Abstracts away the storage of the keyshares.
///
/// The keyshares are stored in "permanent key storage" and "temporary key storage":
///  - Permanent key storage is a single object that lives locally.
///  - Temporary key storage is a collection of keyshares that are persisted as individual files.
///    Each keyshare is identified by (epoch ID, domain ID, attempt ID).
///
/// Important: although "temporary key storage" uses the word "temporary", files must still be
/// strongly persisted and it is not acceptable to delete the local files. The persistence
/// requirements of the temporary and permanent key storages are the same (i.e. node operators
/// must not lose them, for doing so is the same as permanently leaving the MPC network).
///
/// Keyshares persisted into temporary key storage are not guaranteed to be used; rather, the
/// voting mechanism (vote_pk and vote_reshared) on the contract ultimately decides which
/// keyshare to use for each domain (in case multiple attempts were made to generate or reshare
/// the key).
///
/// Whenever the contract transitions into the Running state (which certifies the exact key to
/// use for each domain), the keyshares are promoted from temporary key storage to permanent key
/// storage. This is done by calling [`Self::update_permanent_keyshares`] when handling the
/// Running state.
///
/// A subtle detail is that we may miss the Running state if it quickly transitions into
/// another state (Initializing or Resharing). For the initializing state we do not actually need
/// the existing keyshares, but for the resharing state we do. And that's not a problem:
/// in the resharing state we also need to call [`Self::update_permanent_keyshares`], and that
/// will promote the keys into permanent storage if needed.
pub struct KeyshareStorage {
    temporary: TemporaryKeyStorage,
    permanent: PermanentKeyStorage<local::LocalPermanentKeyStorageBackend>,
}

enum LoadedKeyset {
    Permanent(Vec<Keyshare>),
    PermanentAndTemporary(Vec<Keyshare>),
}

impl KeyshareStorage {
    /// Before generating a key, we must call `ensure_can_generate_key` to check that we are able
    /// to generate that key and use it afterward. This requires:
    ///  - The already generated keys exist either in permanent or temporary storage.
    ///  - The current permanent key storage is either
    ///    - In the same epoch as the key generation attempt, and whose keys match (by domain_id)
    ///      a subset of the already generated keys.
    ///    - In an older epoch. This can happen if we missed the previous transition from Resharing
    ///      to Running before it transitions again into Initializing. This is fine.
    ///  - We did not previously start generating the same key.
    ///
    /// Returns a handle to the keyshare storage, which must be used to commit the keyshare before
    /// the corresponding vote_pk call is made on the contract.
    pub async fn start_generating_key(
        &mut self,
        already_generated_keys: &[KeyForDomain],
        key_id_to_generate: KeyEventId,
    ) -> anyhow::Result<PendingKeyshareStorageHandle> {
        let permanent = self.permanent.load().await?;
        let epoch_id = key_id_to_generate.epoch_id;
        let permanent_same_epoch = if let Some(permanent) = permanent {
            if permanent.epoch_id() == epoch_id {
                Self::verify_existing_keyshares_are_subset_of_expected_keys(
                    permanent.keyshares().values(),
                    epoch_id,
                    already_generated_keys,
                )?;
                Some(permanent)
            } else if permanent.epoch_id().get() > epoch_id.get() {
                anyhow::bail!(
                    "Permanent key storage has epoch ID {} which is newer than {}",
                    permanent.epoch_id().get(),
                    epoch_id.get()
                );
            } else {
                None
            }
        } else {
            None
        };
        for domain in already_generated_keys {
            // Skip domains that exist in permanent storage
            if let Some(ref p) = permanent_same_epoch
                && p.keyshare_by_domain_id(domain.domain_id).is_some()
            {
                continue;
            }
            self.load_keyshare_from_temporary(epoch_id, domain).await?;
        }
        self.temporary
            .start_generating_keyshare(key_id_to_generate)
            .await
    }

    /// Before resharing a key, we must call this to ensure that we're able to reshare the key
    /// and use it afterwards. This requires:
    ///   - The already reshared keys exist in temporary storage.
    ///   - The current permanent key storage has an older epoch.
    ///   - We did not previously start resharing for the same key ID.
    ///
    /// Returns a handle to the keyshare storage, which must be used to commit the keyshare before
    /// the corresponding vote_reshared call is made on the contract.
    pub async fn start_resharing_key(
        &mut self,
        already_reshared_keys: &[KeyForDomain],
        key_id_to_generate: KeyEventId,
    ) -> anyhow::Result<PendingKeyshareStorageHandle> {
        let permanent = self.permanent.load().await?;
        let epoch_id = key_id_to_generate.epoch_id;
        if let Some(permanent) = permanent
            && permanent.epoch_id().get() >= epoch_id.get()
        {
            anyhow::bail!(
                "Permanent key storage has epoch ID {} which is not older than {}",
                permanent.epoch_id().get(),
                epoch_id.get()
            );
        }
        for domain in already_reshared_keys {
            self.load_keyshare_from_temporary(epoch_id, domain).await?;
        }
        self.temporary
            .start_generating_keyshare(key_id_to_generate)
            .await
    }

    /// Loads permanent keyshares that match the given keyset by domain_id.
    async fn _load_matching_from_permanent(
        &self,
        keyset: &Keyset,
    ) -> anyhow::Result<Option<PermanentKeyshareData>> {
        let permanent = self.permanent.load().await?;
        let Some(permanent) = permanent else {
            return Ok(None);
        };
        if permanent.epoch_id() != keyset.epoch_id {
            return Ok(None);
        }
        Self::verify_existing_keyshares_are_subset_of_expected_keys(
            permanent.keyshares().values(),
            keyset.epoch_id,
            &keyset.domains,
        )?;
        Ok(Some(permanent))
    }

    async fn _store_new_permanent_keyset_data_delete_temporary(
        &mut self,
        epoch_id: EpochId,
        keyshares: Vec<Keyshare>,
    ) -> anyhow::Result<()> {
        let new_permanent_keyshare = PermanentKeyshareData::new(epoch_id, keyshares)?;
        self.permanent.store(&new_permanent_keyshare).await?;
        self.temporary
            .delete_keyshares_prior_to_epoch_id(epoch_id)
            .await?;
        Ok(())
    }

    async fn _load_keyshares_from_permanent_or_temporary(
        &self,
        keyset: &Keyset,
    ) -> anyhow::Result<LoadedKeyset> {
        let mut domains: Vec<_> = keyset.domains.iter().collect();
        domains.sort_by_key(|d| d.domain_id);

        let permanent = self._load_matching_from_permanent(keyset).await?;
        let mut keyshares = Vec::with_capacity(domains.len());
        let mut has_temporary = false;

        for domain in domains {
            if let Some(p) = &permanent
                && let Some(keyshare) = p.keyshare_by_domain_id(domain.domain_id)
            {
                keyshares.push(keyshare.clone());
                continue;
            }

            let keyshare = self
                .load_keyshare_from_temporary(keyset.epoch_id, domain)
                .await?;

            keyshares.push(keyshare);
            has_temporary = true;
        }

        if has_temporary {
            Ok(LoadedKeyset::PermanentAndTemporary(keyshares))
        } else {
            Ok(LoadedKeyset::Permanent(keyshares))
        }
    }

    /// Ensures that the given keyset is in permanent key storage, and then returns them.
    /// The returned keys are in increasing order of DomainId.
    ///
    /// Since this is only expected to be called when we already know which attempt to use, this
    /// function also deletes keyshares in temporary storage that are below the keyset's epoch ID,
    /// and the permanent keysets that [`PermanentKeyStorage`] no longer keeps.
    /// (We could also delete attempts in the same epoch ID but this is not necessary from a
    /// security perspective, since the same epoch ID corresponds to the same set of participants
    /// and the threshold value.)
    pub async fn update_permanent_keyshares(
        &mut self,
        keyset: &Keyset,
    ) -> anyhow::Result<Vec<Keyshare>> {
        match self
            ._load_keyshares_from_permanent_or_temporary(keyset)
            .await?
        {
            LoadedKeyset::Permanent(keyshares) => {
                // Storing prunes the keysets, but earlier versions kept them all, and a failed
                // deletion leaves some behind.
                if let Err(err) = self.permanent.prune().await {
                    tracing::error!(?err, "failed to delete outdated permanent keyshares");
                }
                Ok(keyshares)
            }
            LoadedKeyset::PermanentAndTemporary(keyshares) => {
                self._store_new_permanent_keyset_data_delete_temporary(
                    keyset.epoch_id,
                    keyshares.clone(),
                )
                .await?;
                Ok(keyshares)
            }
        }
    }

    /// Given a keyset, get the corresponding Keyshares
    pub async fn get_keyshares(&self, keyset: &Keyset) -> anyhow::Result<Vec<Keyshare>> {
        match self
            ._load_keyshares_from_permanent_or_temporary(keyset)
            .await?
        {
            LoadedKeyset::Permanent(keyshares) => Ok(keyshares),
            LoadedKeyset::PermanentAndTemporary(keyshares) => Ok(keyshares),
        }
    }

    /// Helper function to verify that each existing keyshare matches a corresponding entry
    /// in the expected keyset by `domain_id` (order-independent).
    fn verify_existing_keyshares_are_subset_of_expected_keys<'a>(
        existing_keyshares: impl IntoIterator<Item = &'a Keyshare>,
        epoch_id: EpochId,
        expected_keys: &[KeyForDomain],
    ) -> anyhow::Result<()> {
        for existing_keyshare in existing_keyshares {
            let domain_id = existing_keyshare.key_id.domain_id;
            let domain = expected_keys
                .iter()
                .find(|k| k.domain_id == domain_id)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "Existing permanent keyshare for epoch {:?} has domain {:?} not found in expected keyset",
                        epoch_id,
                        domain_id
                    )
                })?;
            existing_keyshare
                .check_consistency(epoch_id, domain)
                .with_context(|| {
                    format!(
                        "Existing permanent keyshare epoch {:?} domain {:?}",
                        epoch_id, domain_id
                    )
                })?;
        }
        Ok(())
    }

    /// Loads a keyshare from temporary storage and verifies that it is consistent with the given
    /// key's key ID and public key.
    async fn load_keyshare_from_temporary(
        &self,
        epoch_id: EpochId,
        key: &KeyForDomain,
    ) -> anyhow::Result<Keyshare> {
        let key_id = KeyEventId::new(epoch_id, key.domain_id, key.attempt);
        let keyshare = self
            .temporary
            .load_keyshare(key_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("Missing temporary keyshare {:?}", key_id))?;
        keyshare
            .check_consistency(epoch_id, key)
            .with_context(|| format!("Keyshare loaded from temporary storage for {:?}", key_id))?;
        Ok(keyshare)
    }

    /// Imports keyshares from the provided backup into permanent storages.
    ///
    /// The following validation is performed:
    /// - the provided backup shares [`Keyshare`] must be an exact match for the provided contract_keyset [`Keyset`]
    /// - if the **permanent** KeyshareStorage contains keyshares of the same epoch, then they must be a prefix of the provided backup shares.
    /// - if the **temporary** KeyshareStorage contains any keyshares of matching [`KeyEventId`],
    ///   then they must be an exact match for the keyshares provided in the backup.
    ///
    /// Any keyshares missing in the temporary or permanent storage are drawn from the
    /// provided backup.
    ///
    /// If the validation passes, then the constructed keyset is stored to permanent
    /// KeyshareStorage and any temporary keyshares of younger epoch ids are permanently deleted.
    ///
    /// # Errors
    /// Returns an error if:
    /// - The backup does not match the contract keyset’s epoch or domains,
    /// - A required keyshare is missing in both temporary storage and backup,
    /// - The reconstructed keyshares differ from the backup (indicating corruption),
    /// - Or storing to permanent storage fails.
    ///
    /// # Returns
    /// * `Ok(())` if the backup was successfully imported and stored permanently.
    /// * `Err(anyhow::Error)` if any validation or storage step fails.
    pub async fn import_backup(
        // while technically not required to be mut, we must not call write functions in parallel
        &mut self,
        backup: Vec<Keyshare>,
        contract_keyset: &Keyset,
    ) -> anyhow::Result<()> {
        // Ensure that the backup is a perfect match for the contract keyset
        Self::verify_existing_keyshares_are_subset_of_expected_keys(
            &backup,
            contract_keyset.epoch_id,
            &contract_keyset.domains,
        )?;
        if backup.len() != contract_keyset.domains.len() {
            anyhow::bail!("backup keyshares is not an exact match for the contract keyset")
        }

        // We load all keys we have stored in permanent or temporary storage and only draw from
        // backup in case we are missing shares.
        let mut domains: Vec<_> = contract_keyset.domains.iter().collect();
        domains.sort_by_key(|d| d.domain_id);
        let permanent = self._load_matching_from_permanent(contract_keyset).await?;
        let mut new_keyshares = Vec::with_capacity(domains.len());
        for domain in domains {
            if let Some(p) = &permanent
                && let Some(keyshare) = p.keyshare_by_domain_id(domain.domain_id)
            {
                new_keyshares.push(keyshare.clone());
                continue;
            }

            let key_id =
                KeyEventId::new(contract_keyset.epoch_id, domain.domain_id, domain.attempt);

            let keyshare = self
                .temporary
                .load_keyshare(key_id)
                .await?
                .or_else(|| backup.iter().find(|share| share.key_id == key_id).cloned())
                .ok_or_else(|| anyhow::anyhow!("missing keyshare {:?}", key_id))?;

            new_keyshares.push(keyshare);
        }

        // finally, we check that the constructed keyset matches the backup
        // Sort backup by domain_id to align with new_keyshares for comparison
        let mut sorted_backup = backup;
        sorted_backup.sort_by_key(|k| k.key_id.domain_id);
        let consistent_keyset = new_keyshares
            .iter()
            .zip(&sorted_backup)
            .all(|(constructed_share, backup_share)| constructed_share == backup_share);
        if !consistent_keyset {
            let inconsistent_shares: Vec<KeyEventId> = new_keyshares
                .iter()
                .zip(&sorted_backup)
                .filter_map(|(constructed_share, backup_share)| {
                    if constructed_share != backup_share {
                        Some(constructed_share.key_id)
                    } else {
                        None
                    }
                })
                .collect();
            anyhow::bail!(
                "corrupted backup or corrupted keystore: found a mismatch between secret shares for key_ids: {:?}.",
                inconsistent_shares
            );
        }

        self._store_new_permanent_keyset_data_delete_temporary(
            contract_keyset.epoch_id,
            new_keyshares.clone(),
        )
        .await?;

        Ok(())
    }
}

/// Config for how to construct a KeyshareStorage.
pub struct KeyStorageConfig {
    pub home_dir: std::path::PathBuf,
    pub local_encryption_key: AesKey128,
}

impl KeyStorageConfig {
    pub async fn create(&self) -> anyhow::Result<KeyshareStorage> {
        let backend = local::LocalPermanentKeyStorageBackend::new(
            self.home_dir.clone(),
            &self.local_encryption_key,
        )
        .await?;
        let permanent = PermanentKeyStorage::new(backend).await?;
        let temporary =
            TemporaryKeyStorage::new(self.home_dir.clone(), &self.local_encryption_key)?;
        Ok(KeyshareStorage {
            temporary,
            permanent,
        })
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub fn generate_key_storage_config() -> (KeyStorageConfig, tempfile::TempDir) {
    let tempdir = tempfile::tempdir().unwrap();
    let home_dir = tempdir.path().to_path_buf();
    let local_encryption_key = test_utils::test_local_encryption_key();
    (
        KeyStorageConfig {
            home_dir,
            local_encryption_key,
        },
        tempdir,
    )
}

// When using this function, tempdir must not be dropped, else the folder is erased
#[cfg(any(test, feature = "test-utils"))]
pub async fn generate_key_storage() -> (KeyshareStorage, tempfile::TempDir) {
    let (storage_config, tempdir) = generate_key_storage_config();
    (storage_config.create().await.unwrap(), tempdir)
}

#[cfg(test)]
#[expect(
    clippy::cloned_ref_to_slice_refs,
    reason = "tests build single-element keyshare slices; clarity beats `slice::from_ref` here."
)]
#[expect(non_snake_case)]
pub mod tests {
    use mpc_primitives::domain::DomainId;
    use mpc_primitives::{AttemptId, EpochId, KeyEventId};
    use rand::SeedableRng as _;

    use super::KeyshareStorage;
    use crate::keyshare::permanent::PermanentKeyshareData;
    use crate::keyshare::test_utils;
    use crate::keyshare::{Keyshare, test_utils::KeysetBuilder};

    #[tokio::test]
    async fn test_key_storage() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let (mut storage, _tempdir) = super::generate_key_storage().await;

        let mut keyset = KeysetBuilder::new(0);

        // Load an empty keyset; this should succeed.
        let loaded0 = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert!(&loaded0.is_empty());

        // Store some keyshares.
        let key_1_epoch_0_non_final = test_utils::generate_dummy_keyshare(0, 1, 1, &mut rng);
        let (key_1_epoch_0, key_1_epoch_0_alternate) =
            test_utils::generate_dummy_keyshares(0, 1, 2, &mut rng);
        let (key_2_epoch_0, key_2_epoch_0_alternate) =
            test_utils::generate_dummy_keyshares(0, 2, 1, &mut rng);
        let key_2_epoch_0_final = test_utils::generate_dummy_keyshare(0, 2, 2, &mut rng);

        {
            // Before starting the good path, let's test that start_generating_key fails if called
            // when already-generated keys don't exist.
            let bad_keyset = KeysetBuilder::from_keyshares(0, &[key_1_epoch_0_non_final.clone()]);
            assert!(
                storage
                    .start_generating_key(&bad_keyset.generated(), key_1_epoch_0_non_final.key_id)
                    .await
                    .is_err()
            );
        }

        storage
            .start_generating_key(&keyset.generated(), key_1_epoch_0_non_final.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1_epoch_0_non_final.clone())
            .await
            .unwrap();
        storage
            .start_generating_key(&keyset.generated(), key_1_epoch_0.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1_epoch_0.clone())
            .await
            .unwrap();
        keyset.add_keyshare(key_1_epoch_0.clone());
        storage
            .start_generating_key(&keyset.generated(), key_2_epoch_0.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_2_epoch_0.clone())
            .await
            .unwrap();
        keyset.add_keyshare(key_2_epoch_0.clone());
        storage
            .start_generating_key(&keyset.generated(), key_2_epoch_0_final.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_2_epoch_0_final.clone())
            .await
            .unwrap();

        {
            // Check that we cannot start generating the same key again.
            assert!(
                storage
                    .start_generating_key(&keyset.generated(), key_2_epoch_0_final.key_id)
                    .await
                    .is_err()
            );
        }

        // Finalize two keys from epoch 0.
        let loaded1 = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded1, &keyset.keyshares());

        // Load a conflicting keyset; this should fail.
        let conflicting_keyset = KeysetBuilder::from_keyshares(
            0,
            &[key_1_epoch_0_non_final.clone(), key_2_epoch_0_final.clone()],
        );
        let _ = storage
            .update_permanent_keyshares(&conflicting_keyset.keyset())
            .await
            .unwrap_err();

        // Load the same keyset again; this should succeed.
        let loaded1 = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded1, &keyset.keyshares());

        // Store some more keyshares as part of resharing, for epoch 1.
        let key_1_epoch_1 = Keyshare {
            key_id: KeyEventId::new(EpochId::new(1), DomainId(1), AttemptId::new().next()),
            data: key_1_epoch_0_alternate.data.clone(),
        };
        let key_1_epoch_1_invalid = test_utils::generate_dummy_keyshare(1, 1, 2, &mut rng);
        let key_2_epoch_1_invalid = test_utils::generate_dummy_keyshare(1, 2, 1, &mut rng);
        let key_2_epoch_1 = Keyshare {
            key_id: KeyEventId::new(EpochId::new(1), DomainId(2), AttemptId::new().next().next()),
            data: key_2_epoch_0_alternate.data.clone(),
        };

        let old_keyset = keyset;

        {
            // Before starting the good path, let's test that start_resharing fails if called
            // when already-reshared keys don't exist.
            let bad_keyset = KeysetBuilder::from_keyshares(1, &[key_1_epoch_1.clone()]);
            assert!(
                storage
                    .start_resharing_key(&bad_keyset.generated(), key_1_epoch_1.key_id)
                    .await
                    .is_err()
            );
        }

        let mut keyset = KeysetBuilder::from_keyshares(1, &[]);
        storage
            .start_resharing_key(&keyset.generated(), key_1_epoch_1.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1_epoch_1.clone())
            .await
            .unwrap();
        keyset.add_keyshare(key_1_epoch_1.clone());
        storage
            .start_resharing_key(&keyset.generated(), key_1_epoch_1_invalid.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1_epoch_1_invalid.clone())
            .await
            .unwrap();
        storage
            .start_resharing_key(&keyset.generated(), key_2_epoch_1_invalid.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_2_epoch_1_invalid.clone())
            .await
            .unwrap();
        storage
            .start_resharing_key(&keyset.generated(), key_2_epoch_1.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_2_epoch_1.clone())
            .await
            .unwrap();

        {
            // Check that we cannot start resharing the same key again.
            assert!(
                storage
                    .start_resharing_key(&keyset.generated(), key_2_epoch_1.key_id)
                    .await
                    .is_err()
            );
        }

        {
            // Check that finalizing an invalid key is not possible
            let mut invalid_keyset = keyset.clone();
            invalid_keyset.add_keyshare(key_2_epoch_1_invalid);
            let _ = storage
                .update_permanent_keyshares(&keyset.keyset())
                .await
                .unwrap_err();
        }
        keyset.add_keyshare(key_2_epoch_1.clone());

        // Finalize two keys from epoch 1.
        let loaded3 = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded3, &keyset.keyshares());

        // Cannot load the old keyset anymore.
        let _ = storage
            .update_permanent_keyshares(&old_keyset.keyset())
            .await
            .unwrap_err();

        // Add another key to the same epoch via key generation; this is fine.
        let key_3_epoch_1 = test_utils::generate_dummy_keyshare(1, 3, 1, &mut rng);
        storage
            .start_generating_key(&keyset.generated(), key_3_epoch_1.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_3_epoch_1.clone())
            .await
            .unwrap();
        keyset.add_keyshare(key_3_epoch_1.clone());
        let loaded4 = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded4, &keyset.keyshares());
    }

    pub async fn populate_permanent_keystore(
        keyshare: Keyshare,
        keyset: &mut KeysetBuilder,
        storage: &mut KeyshareStorage,
    ) {
        storage
            .start_generating_key(&keyset.generated(), keyshare.key_id)
            .await
            .unwrap()
            .commit_keyshare(keyshare.clone())
            .await
            .unwrap();
        keyset.add_keyshare(keyshare.clone());
        let loaded = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &keyset.keyshares());
    }

    /// Import keyshares into an empty KeyshareStorage.
    #[tokio::test]
    async fn test_import_backup_success_empty() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1, key_2]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .import_backup(keyset.keyshares().to_vec(), &keyset.keyset())
            .await
            .expect("Backup import should succeed for empty storage");

        let loaded = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &keyset.keyshares());
    }

    /// Import keyshares into KeyshareStorage with an existing, matching share in permanent storage.
    /// Ensure we import the missing share from backup.
    #[tokio::test]
    async fn test_import_backup_success_existing_shares_permanent() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let full_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1.clone(), key_2]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        {
            // populate the permanent keystore with the first key, but not the second
            let mut partial_keyset = KeysetBuilder::from_keyshares(epoch_id, &[]);
            populate_permanent_keystore(key_1, &mut partial_keyset, &mut storage).await;
        }
        let res = storage
            .import_backup(full_keyset.keyshares().to_vec(), &full_keyset.keyset())
            .await;
        res.expect("Backup import should succeed with matching permanent shares");

        let loaded = storage
            .update_permanent_keyshares(&full_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &full_keyset.keyshares());
    }

    /// Import keyshares into KeyshareStorage with an existing share in permanent storage.
    /// Ensure import fails if the existing keyshare is different from the backup keyshare.
    /// Ensure we don't change the KeyshareStorage
    #[tokio::test]
    async fn test_import_backup_failure_existing_shares_permanent() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let (keyshare, alternate_keyshare) =
            test_utils::generate_dummy_keyshares(epoch_id, 1, 0, &mut rng);
        // ensure that the keyshares are different
        assert!(alternate_keyshare.data != keyshare.data);
        // ensure that the keyshares are for the same public key
        assert_eq!(
            alternate_keyshare.public_key().unwrap(),
            keyshare.public_key().unwrap()
        );
        let keyset = KeysetBuilder::from_keyshares(epoch_id, &[keyshare.clone()]);

        // populate the key storage with the alternate keyshare
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        let mut expected = KeysetBuilder::from_keyshares(epoch_id, &[]);
        populate_permanent_keystore(alternate_keyshare, &mut expected, &mut storage).await;

        let res = storage
            .import_backup(keyset.keyshares().to_vec(), &keyset.keyset())
            .await;
        let _ = res.expect_err("Backup import should fail with mismatched permanent share");

        let loaded = storage
            .update_permanent_keyshares(&expected.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &expected.keyshares());
    }

    /// Import keyshares into KeyshareStorage with an existing, matching share in temporary storage.
    /// Ensure we import the missing share from backup.
    #[tokio::test]
    async fn test_import_backup_success_existing_shares_temporary() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);

        let expected = KeysetBuilder::from_keyshares(epoch_id, &[key_1.clone(), key_2]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .start_generating_key(&[], key_1.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1.clone())
            .await
            .unwrap();

        storage
            .import_backup(expected.keyshares().to_vec(), &expected.keyset())
            .await
            .expect("Backup import should succeed with matching temporary shares");

        let loaded = storage
            .update_permanent_keyshares(&expected.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &expected.keyshares());
    }

    /// Import keyshares into KeyshareStorage with an existing share in temporary storage.
    /// Ensure import fails if the existing keyshare is different from the backup keyshare.
    /// Ensure we don't change the KeyshareStorage.
    #[tokio::test]
    async fn test_import_backup_failure_existing_shares_temporary() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let (key_1, key_1_alternate) =
            test_utils::generate_dummy_keyshares(epoch_id, 1, 0, &mut rng);
        // ensure that the keyshares are different
        assert!(key_1_alternate.data != key_1.data);
        // ensure that the keyshares are for the same public key
        assert_eq!(
            key_1_alternate.public_key().unwrap(),
            key_1.public_key().unwrap()
        );
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let keyset_1 = KeysetBuilder::from_keyshares(epoch_id, &[key_1, key_2]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .start_generating_key(&[], key_1_alternate.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1_alternate.clone())
            .await
            .unwrap();
        let expected_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1_alternate]);

        let _ = storage
            .import_backup(keyset_1.keyshares().to_vec(), &keyset_1.keyset())
            .await
            .expect_err("Backup import should fail with mismatched temporary share");

        let _ = storage
            .update_permanent_keyshares(&keyset_1.keyset())
            .await
            .expect_err("Permanent update should fail for mismatched backup");

        let loaded = storage
            .update_permanent_keyshares(&expected_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &expected_keyset.keyshares());
    }

    /// Import keyshares into KeyshareStorage that has an existing share from a previous epoch.
    #[tokio::test]
    async fn test_import_backup_success_basic_previous_epoch() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let previous_epoch = 0;
        let epoch_id = 1;
        let (current_key_1, previous_key_1) =
            test_utils::generate_dummy_keyshares(epoch_id, 1, 0, &mut rng);
        // ensure that the keyshares are different
        assert!(previous_key_1.data != current_key_1.data);
        // ensure that the keyshares are for the same public key
        assert_eq!(
            previous_key_1.public_key().unwrap(),
            current_key_1.public_key().unwrap()
        );

        let previous_key_1 = Keyshare {
            key_id: KeyEventId::new(
                EpochId::new(previous_epoch),
                DomainId(1),
                AttemptId::new().next(),
            ),
            data: previous_key_1.data,
        };

        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let current_keyset = KeysetBuilder::from_keyshares(epoch_id, &[current_key_1, key_2]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;

        // Populate a valid keyshare for previous epoch in permanent storage.
        let mut previous_keyset = KeysetBuilder::from_keyshares(previous_epoch, &[]);
        populate_permanent_keystore(previous_key_1, &mut previous_keyset, &mut storage).await;

        storage
            .import_backup(
                current_keyset.keyshares().to_vec(),
                &current_keyset.keyset(),
            )
            .await
            .expect("Backup import should succeed with valid previous-epoch data");

        let loaded = storage
            .update_permanent_keyshares(&current_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &current_keyset.keyshares());
    }

    /// Import keyshares into KeyshareStorage that has an existing share from a previous epoch.
    /// Ensure import fails if the public key of the previous epoch is different.
    #[tokio::test]
    async fn test_import_backup_failure_basic_previous_epoch() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let previous_epoch = 0;

        // Populate share for a different public key for the previous epoch in permanent storage.
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        let mut previous_keyset = KeysetBuilder::from_keyshares(previous_epoch, &[]);
        let prevous_key = test_utils::generate_dummy_keyshare(previous_epoch, 1, 8, &mut rng);
        populate_permanent_keystore(prevous_key, &mut previous_keyset, &mut storage).await;

        let epoch_id = 1;
        let dummy_key = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let dummy_keyset = KeysetBuilder::from_keyshares(epoch_id, &[dummy_key.clone()]);

        let _ = storage
            .import_backup(dummy_keyset.keyshares().to_vec(), &dummy_keyset.keyset())
            .await
            .expect_err("Backup import should fail with mismatched previous-epoch key");

        let _ = storage
            .update_permanent_keyshares(&dummy_keyset.keyset())
            .await
            .expect_err("Permanent update should fail for mismatched previous-epoch key");
        let loaded = storage
            .update_permanent_keyshares(&previous_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &previous_keyset.keyshares());
    }

    async fn assert_no_keyshares_for_epoch(epoch_id: u64, keyshare_storage: &KeyshareStorage) {
        let empty_keyset = KeysetBuilder::from_keyshares(epoch_id, &[]);
        let loaded = keyshare_storage
            .get_keyshares(&empty_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &empty_keyset.keyshares());
    }

    /// Ensure import fails if there is a mismatch between the proposed keyset and keyshares
    /// case: same key id, different public keys
    #[tokio::test]
    async fn test_import_backup_failure_inconsistent_backup_public_keys() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let keyset = KeysetBuilder::from_keyshares(epoch_id, &[key]);

        let dummy_key = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let dummy_keyset = KeysetBuilder::from_keyshares(epoch_id, &[dummy_key]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        let _ = storage
            .import_backup(keyset.keyshares().to_vec(), &dummy_keyset.keyset())
            .await
            .expect_err("Backup import should fail with inconsistent public keys");
        let _ = storage
            .update_permanent_keyshares(&keyset.keyset())
            .await
            .expect_err("Permanent update should fail after inconsistent backup");

        assert_no_keyshares_for_epoch(epoch_id, &storage).await;
    }

    /// Ensure import fails if there is a mismatch between the proposed keyset and keyshares
    /// case: backup is missing a keyshare
    #[tokio::test]
    async fn test_import_backup_failure_inconsistent_backup_missing_keyshare() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_1_epoch_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let partial_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1_epoch_1.clone()]);

        let key_2_epoch_1 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let full_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1_epoch_1, key_2_epoch_1]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;

        let _ = storage
            .import_backup(partial_keyset.keyshares().to_vec(), &full_keyset.keyset())
            .await
            .expect_err("Backup import should fail when a keyshare is missing");

        let _ = storage
            .update_permanent_keyshares(&partial_keyset.keyset())
            .await
            .expect_err("Permanent update should fail after missing-keyshare backup");

        assert_no_keyshares_for_epoch(epoch_id, &storage).await;
    }

    /// Ensure import fails if there is a mismatch between the proposed keyset and keyshares
    /// case: backup has an extra keyshare
    #[tokio::test]
    async fn test_import_backup_failure_inconsistent_backup_extra_keyshare() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;

        let key_1_epoch_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let partial_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1_epoch_1.clone()]);

        let key_2_epoch_1 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let full_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key_1_epoch_1, key_2_epoch_1]);

        let (mut storage, _tempdir) = super::generate_key_storage().await;
        let _ = storage
            .import_backup(full_keyset.keyshares().to_vec(), &partial_keyset.keyset())
            .await
            .expect_err("Backup import should fail when an extra keyshare is present");

        let _ = storage
            .update_permanent_keyshares(&partial_keyset.keyset())
            .await
            .expect_err("Permanent update should fail after extra-keyshare backup");
        assert_no_keyshares_for_epoch(epoch_id, &storage).await;
    }

    /// Ensure import fails if it has less keys than wat is stored in the KeyshareStorage.
    #[tokio::test]
    async fn test_import_backup_failure_inconsistent_backup_missing_shares() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;

        let mut expected_keyset = KeysetBuilder::from_keyshares(epoch_id, &[]);
        let (mut storage_2, _tempdir) = super::generate_key_storage().await;

        let key = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        populate_permanent_keystore(key.clone(), &mut expected_keyset, &mut storage_2).await;
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        populate_permanent_keystore(key_2, &mut expected_keyset, &mut storage_2).await;

        let partial_keyset = KeysetBuilder::from_keyshares(epoch_id, &[key]);

        let _ = storage_2
            .import_backup(
                partial_keyset.keyshares().to_vec(),
                &expected_keyset.keyset(),
            )
            .await
            .expect_err("Backup import should fail when backup has too few shares");

        let _ = storage_2
            .update_permanent_keyshares(&partial_keyset.keyset())
            .await
            .expect_err("Permanent update should fail after incomplete backup");
        let loaded = storage_2
            .update_permanent_keyshares(&expected_keyset.keyset())
            .await
            .unwrap();
        assert_eq!(&loaded, &expected_keyset.keyshares());
    }

    #[tokio::test]
    async fn test_get_keyshares() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_0 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 2, 3, &mut rng);
        let mut keyset = KeysetBuilder::from_keyshares(epoch_id, &[]);
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        populate_permanent_keystore(key_1.clone(), &mut keyset, &mut storage).await;
        let keyset0 = KeysetBuilder::from_keyshares(epoch_id, &[key_0]).keyset();

        let _ = storage
            .get_keyshares(&keyset0)
            .await
            .expect_err("Missing keyset should return an error");

        let keyset1 = KeysetBuilder::from_keyshares(epoch_id, &[key_1.clone()]).keyset();

        assert_eq!(storage.get_keyshares(&keyset1).await.unwrap(), vec![key_1]);
    }

    #[tokio::test]
    async fn test_get_keyshare_from_temporary() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_0 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .start_generating_key(&[], key_0.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_0.clone())
            .await
            .unwrap();

        let keyset0 = KeysetBuilder::from_keyshares(epoch_id, &[key_0.clone()]).keyset();

        // At this point keyset0 must be in temporary storage
        assert_eq!(
            storage.get_keyshares(&keyset0).await.unwrap(),
            vec![key_0.clone()]
        );

        // Now we move keyset0 to permanent storage
        let loaded1 = storage.update_permanent_keyshares(&keyset0).await.unwrap();
        assert_eq!(&loaded1, &vec![key_0]);
    }

    #[tokio::test]
    async fn keyshare_storage__should_reject_temporary_keyshare_with_mismatched_public_key() {
        // Given
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let stored = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let other = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        assert_ne!(stored.public_key().unwrap(), other.public_key().unwrap());
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .start_generating_key(&[], stored.key_id)
            .await
            .unwrap()
            .commit_keyshare(stored)
            .await
            .unwrap();
        let contract_keyset = KeysetBuilder::from_keyshares(epoch_id, &[other]).keyset();

        // When
        let get_result = storage.get_keyshares(&contract_keyset).await;
        let update_result = storage.update_permanent_keyshares(&contract_keyset).await;

        // Then
        get_result.expect_err("mismatched temporary keyshare must not be returned");
        update_result.expect_err("mismatched temporary keyshare must not be promoted");
        assert_eq!(storage.permanent.load().await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_get_keyshare_does_not_mutate_state() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;
        let key_0 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 2, 1, &mut rng);
        let keyset0 = KeysetBuilder::from_keyshares(epoch_id, &[key_0.clone()]);
        let keyset1 = KeysetBuilder::from_keyshares(epoch_id, &[key_0.clone(), key_1.clone()]);
        let keyset2 = KeysetBuilder::from_keyshares(epoch_id, &[key_1.clone(), key_0.clone()]);
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        storage
            .start_generating_key(&[], key_0.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_0.clone())
            .await
            .unwrap();
        storage
            .start_generating_key(&keyset0.generated(), key_1.key_id)
            .await
            .unwrap()
            .commit_keyshare(key_1.clone())
            .await
            .unwrap();
        storage
            .update_permanent_keyshares(&keyset0.keyset())
            .await
            .unwrap();

        let key_shares_permanent_storage = storage
            .permanent
            .load()
            .await
            .unwrap()
            .unwrap()
            .keyshares_vec();
        let key_share_in_temporary_storage = storage
            .temporary
            .load_keyshare(key_1.key_id)
            .await
            .unwrap()
            .unwrap();

        // Get correct keyshares from permanent
        assert_eq!(
            storage.get_keyshares(&keyset0.keyset()).await.unwrap(),
            vec![key_0.clone()]
        );
        // Get correct keyshares from permanent and temporary
        assert_eq!(
            storage.get_keyshares(&keyset1.keyset()).await.unwrap(),
            vec![key_0.clone(), key_1.clone()]
        );
        // Reordered keyset should now succeed (order-independent matching)
        let reordered_result = storage.get_keyshares(&keyset2.keyset()).await.unwrap();
        // The result should contain the same keyshares (sorted by domain_id)
        assert_eq!(reordered_result, vec![key_0.clone(), key_1.clone()]);

        let final_key_shares_permanent_storage = storage
            .permanent
            .load()
            .await
            .unwrap()
            .unwrap()
            .keyshares_vec();
        let final_key_share_in_temporary_storage = storage
            .temporary
            .load_keyshare(key_1.key_id)
            .await
            .unwrap()
            .unwrap();

        // Permanent storage did not change
        assert_eq!(
            final_key_shares_permanent_storage,
            key_shares_permanent_storage
        );
        // This key remains in temporary storage
        assert_eq!(
            final_key_share_in_temporary_storage,
            key_share_in_temporary_storage
        );
    }

    /// Test that keyshares generated in one order can be loaded with a differently-ordered keyset.
    #[tokio::test]
    async fn test_order_independent_keyset_loading() {
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let epoch_id = 1;

        // Generate keys for domains 1 and 2 in order
        let key_1 = test_utils::generate_dummy_keyshare(epoch_id, 1, 0, &mut rng);
        let key_2 = test_utils::generate_dummy_keyshare(epoch_id, 2, 1, &mut rng);

        // Store them in permanent storage via the normal path (domain 1 first, then domain 2)
        let (mut storage, _tempdir) = super::generate_key_storage().await;
        let mut keyset_ordered = KeysetBuilder::from_keyshares(epoch_id, &[]);
        populate_permanent_keystore(key_1.clone(), &mut keyset_ordered, &mut storage).await;
        populate_permanent_keystore(key_2.clone(), &mut keyset_ordered, &mut storage).await;

        // Now create a keyset with reversed domain order (domain 2 first, then domain 1)
        let keyset_reversed =
            KeysetBuilder::from_keyshares(epoch_id, &[key_2.clone(), key_1.clone()]);

        // Loading with the reversed keyset should succeed
        let loaded = storage
            .get_keyshares(&keyset_reversed.keyset())
            .await
            .unwrap();
        // Result should be sorted by domain_id regardless of keyset order
        assert_eq!(loaded, vec![key_1.clone(), key_2.clone()]);

        // update_permanent_keyshares should also work with the reversed keyset
        let loaded = storage
            .update_permanent_keyshares(&keyset_reversed.keyset())
            .await
            .unwrap();
        assert_eq!(loaded, vec![key_1, key_2]);
    }

    #[tokio::test]
    async fn update_permanent_keyshares__should_delete_keysets_left_by_earlier_versions() {
        // Given
        let mut rng = rand::rngs::StdRng::from_seed([1u8; 32]);
        let (storage_config, _tempdir) = super::generate_key_storage_config();
        let backend = test_utils::open_test_permanent_backend(&storage_config.home_dir).await;
        let keysets: Vec<KeysetBuilder> = (0..3)
            .map(|epoch_id| KeysetBuilder::new_populated(epoch_id, 1, &mut rng))
            .collect();
        let stored: Vec<PermanentKeyshareData> = keysets
            .iter()
            .map(KeysetBuilder::permanent_key_data)
            .collect();
        let identifiers: Vec<_> = stored
            .iter()
            .map(PermanentKeyshareData::storage_identifier)
            .collect();
        test_utils::store_without_pruning(&backend, &stored).await;
        let mut storage = storage_config.create().await.unwrap();

        // When
        storage
            .update_permanent_keyshares(&keysets[2].keyset())
            .await
            .unwrap();

        // Then
        assert_eq!(
            test_utils::list_permanent_keysets(&storage_config.home_dir),
            identifiers[1..]
        );
    }
}
