//! The node's `home_dir`-relative paths.

use std::path::{Path, PathBuf};

/// nearcore's node `config.json`.
pub fn near_config_file(home_dir: &Path) -> PathBuf {
    home_dir.join("config.json")
}

/// SecretDB: triples.
pub fn assets_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("assets")
}

/// Directory holding the files of the current permanent keyset and of the previous
/// epoch.
pub fn permanent_keys_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("permanent_keys")
}

/// Hard link to the current keyshare in [`permanent_keys_dir`].
pub fn permanent_key_link(home_dir: &Path) -> PathBuf {
    home_dir.join("key")
}

/// Local secrets (`p2p_private_key`, `near_signer_key`).
pub fn secrets_file(home_dir: &Path) -> PathBuf {
    home_dir.join("secrets.json")
}

pub fn backup_encryption_key_file(home_dir: &Path) -> PathBuf {
    home_dir.join("backup_encryption_key.hex")
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::home_paths;
    use std::path::Path;

    /// Tripwire: relocating any of these under the wipe target turns the
    /// near-data wipe into a keyshare-destroyer. Each must call the same path
    /// helper the runtime uses, so the assertion tracks the real layout.
    #[test]
    fn near_data_dir__should_be_disjoint_from_protected_paths() {
        // Given
        let home = Path::new("/home/mpc");
        let wipe_target = chain_gateway::near_data_dir(home);
        let protected = [
            home_paths::assets_dir(home),
            home_paths::permanent_keys_dir(home),
            home_paths::permanent_key_link(home),
            home_paths::secrets_file(home),
            home_paths::backup_encryption_key_file(home),
        ];

        // Then
        for path in protected {
            assert!(
                !path.starts_with(&wipe_target),
                "{path:?} is inside the near-data wipe target {wipe_target:?}; \
                 a wipe would destroy it"
            );
        }
    }
}
