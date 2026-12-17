use std::collections::BTreeMap;

use near_account_id::AccountId;
use near_mpc_contract_interface::types::{BackupServiceInfo, DestinationNodeInfo, MigrationInfo};
use near_sdk::{near, store::IterableMap};

use crate::storage_keys::StorageKey;

#[near(serializers=[borsh])]
#[derive(Debug)]
pub struct NodeMigrations {
    backup_services_info: IterableMap<AccountId, BackupServiceInfo>,
    ongoing_migrations: IterableMap<AccountId, DestinationNodeInfo>,
}

impl Default for NodeMigrations {
    fn default() -> Self {
        Self {
            backup_services_info: IterableMap::new(StorageKey::BackupServicesInfo),
            ongoing_migrations: IterableMap::new(StorageKey::NodeMigrations),
        }
    }
}

impl NodeMigrations {
    pub(crate) fn backup_services_info(&self) -> &IterableMap<AccountId, BackupServiceInfo> {
        &self.backup_services_info
    }
    pub fn set_backup_service_info(&mut self, account_id: AccountId, info: BackupServiceInfo) {
        self.backup_services_info.insert(account_id, info);
    }

    pub fn set_destination_node_info(
        &mut self,
        account_id: AccountId,
        destination_node_info: DestinationNodeInfo,
    ) {
        self.ongoing_migrations
            .insert(account_id, destination_node_info);
    }

    pub fn remove_account_data(&mut self, account_id: &AccountId) {
        self.backup_services_info.remove(account_id);
        self.ongoing_migrations.remove(account_id);
    }

    pub fn ongoing_migration(&self, account_id: &AccountId) -> Option<&DestinationNodeInfo> {
        self.ongoing_migrations.get(account_id)
    }

    pub(crate) fn ongoing_migrations(
        &self,
    ) -> impl Iterator<Item = (&AccountId, &DestinationNodeInfo)> {
        self.ongoing_migrations.iter()
    }

    pub fn remove_migration(&mut self, account_id: &AccountId) -> Option<DestinationNodeInfo> {
        self.ongoing_migrations.remove(account_id)
    }

    pub fn get_for_account(
        &self,
        account_id: &AccountId,
    ) -> (
        AccountId,
        Option<BackupServiceInfo>,
        Option<DestinationNodeInfo>,
    ) {
        (
            account_id.clone(),
            self.backup_services_info.get(account_id).cloned(),
            self.ongoing_migrations.get(account_id).cloned(),
        )
    }

    pub fn get_all(&self) -> MigrationInfo {
        let mut combined = BTreeMap::new();

        for (id, backup_serivce_info) in self.backup_services_info.iter() {
            combined.insert(id.clone(), (Some(backup_serivce_info.clone()), None));
        }

        for (id, destination_node_info) in self.ongoing_migrations.iter() {
            combined
                .entry(id.clone())
                .and_modify(|entry| entry.1 = Some(destination_node_info.clone()))
                .or_insert((None, Some(destination_node_info.clone())));
        }

        combined.into()
    }
}

#[cfg(test)]
mod tests {

    use rand::{SeedableRng, rngs::StdRng};
    use std::collections::BTreeMap;

    use near_mpc_contract_interface::types::BackupServiceInfo;

    use crate::{api, node_migrations::NodeMigrations, primitives::test_utils};

    #[test]
    fn test_set_backup_service_info() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut migrations = NodeMigrations::default();
        let backup_service_pk = test_utils::bogus_ed25519_public_key(&mut rng);

        let account_id = test_utils::gen_account_id(&mut rng);
        let info = BackupServiceInfo {
            public_key: backup_service_pk,
        };

        // sanity check
        assert!(migrations.backup_services_info.get(&account_id).is_none());
        assert_eq!(
            migrations.get_for_account(&account_id),
            (account_id.clone(), None, None)
        );
        assert!(migrations.get_all().is_empty());

        migrations.set_backup_service_info(account_id.clone(), info.clone());

        assert_eq!(
            migrations.backup_services_info.get(&account_id).unwrap(),
            &info
        );
        assert_eq!(
            migrations.get_for_account(&account_id),
            (account_id.clone(), Some(info.clone()), None)
        );
        assert_eq!(
            *migrations.get_all(),
            BTreeMap::from([(account_id.clone(), (Some(info.clone()), None))])
        );
    }

    #[test]
    fn test_ongoing_migrations() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut migrations = NodeMigrations::default();
        let account_id = test_utils::gen_account_id(&mut rng);
        let destination_node_info =
            api::test_utils::destination_of(&test_utils::node_for(&account_id, &mut rng));
        // sanity checks
        assert!(migrations.ongoing_migrations.get(&account_id).is_none());
        assert!(migrations.remove_migration(&account_id).is_none());
        assert_eq!(
            migrations.get_for_account(&account_id),
            (account_id.clone(), None, None)
        );
        assert!(migrations.get_all().is_empty());

        migrations.set_destination_node_info(account_id.clone(), destination_node_info.clone());
        assert_eq!(
            migrations.ongoing_migrations.get(&account_id).unwrap(),
            &destination_node_info
        );

        assert_eq!(
            migrations.get_for_account(&account_id),
            (
                account_id.clone(),
                None,
                Some(destination_node_info.clone())
            )
        );
        assert_eq!(
            *migrations.get_all(),
            BTreeMap::from([(
                account_id.clone(),
                (None, Some(destination_node_info.clone()))
            )])
        );

        // check removing works
        assert_eq!(
            migrations.remove_migration(&account_id).unwrap(),
            destination_node_info
        );
        // ensure the entry has been removed
        assert!(migrations.ongoing_migrations.get(&account_id).is_none());
        assert_eq!(
            migrations.get_for_account(&account_id),
            (account_id.clone(), None, None)
        );
        assert!(migrations.get_all().is_empty());
        // sanity check
        assert!(migrations.remove_migration(&account_id).is_none());
    }

    #[test]
    fn test_remove_account_data() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut migrations = NodeMigrations::default();
        let account_id = test_utils::gen_account_id(&mut rng);
        let backup_service_pk = test_utils::bogus_ed25519_public_key(&mut rng);

        let info = BackupServiceInfo {
            public_key: backup_service_pk,
        };

        let destination_node_info =
            api::test_utils::destination_of(&test_utils::node_for(&account_id, &mut rng));

        // sanity checks
        assert!(migrations.ongoing_migrations.get(&account_id).is_none());
        assert!(migrations.remove_migration(&account_id).is_none());
        assert!(migrations.backup_services_info.get(&account_id).is_none());

        migrations.set_backup_service_info(account_id.clone(), info.clone());
        migrations.set_destination_node_info(account_id.clone(), destination_node_info.clone());

        // those asserts only fail if one of the above test fails. Still good to keep them.
        assert_eq!(
            migrations.backup_services_info.get(&account_id).unwrap(),
            &info
        );
        assert_eq!(
            migrations.ongoing_migrations.get(&account_id).unwrap(),
            &destination_node_info
        );

        assert_eq!(
            migrations.get_for_account(&account_id),
            (
                account_id.clone(),
                Some(info.clone()),
                Some(destination_node_info.clone())
            )
        );
        assert_eq!(
            *migrations.get_all(),
            BTreeMap::from([(
                account_id.clone(),
                (Some(info.clone()), Some(destination_node_info.clone()))
            )])
        );

        migrations.remove_account_data(&account_id);
        // sanity checks
        assert!(migrations.ongoing_migrations.get(&account_id).is_none());
        assert!(migrations.backup_services_info.get(&account_id).is_none());
        assert_eq!(
            migrations.get_for_account(&account_id),
            (account_id.clone(), None, None)
        );
        assert!(migrations.get_all().is_empty());
        // sanity check
        assert!(migrations.remove_migration(&account_id).is_none());
    }
}
