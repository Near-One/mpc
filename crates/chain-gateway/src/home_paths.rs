use std::path::{Path, PathBuf};

/// Records the last `wipe_near_data_token` the chain gateway acted on.
pub(crate) fn wipe_token_file(home_dir: &Path) -> PathBuf {
    home_dir.join(".near_data_wipe_token")
}

/// Holds the data dir mid-wipe: the wipe renames the store here in one atomic
/// step, then deletes it. Leftovers from an interrupted delete are cleaned on
/// the next startup.
pub(crate) fn near_data_trash_dir(home_dir: &Path) -> PathBuf {
    home_dir.join(".near_data_trash")
}

/// nearcore's chain store. This is the default location, `store.path` in the
/// near config can override where the store actually lives.
pub fn near_data_dir(home_dir: &Path) -> PathBuf {
    home_dir.join("data")
}

#[cfg(test)]
#[expect(non_snake_case)]
mod tests {
    use crate::home_paths;
    use std::path::Path;

    #[test]
    fn wipe_token_file__should_be_outside_the_wipe_target() {
        // Given
        let home = Path::new("/home/mpc");
        let wipe_target = home_paths::near_data_dir(home);

        // When
        let token_file = home_paths::wipe_token_file(home);

        // Then
        assert!(
            !token_file.starts_with(&wipe_target),
            "{token_file:?} is inside the near-data wipe target {wipe_target:?}; \
             a wipe would destroy it"
        );
    }

    /// The wipe renames the data dir into the trash dir, which requires the two to
    /// be siblings — neither can be nested inside the other.
    #[test]
    fn near_data_trash_dir__should_be_a_sibling_of_the_wipe_target() {
        // Given
        let home = Path::new("/home/mpc");
        let data = home_paths::near_data_dir(home);
        let trash = home_paths::near_data_trash_dir(home);

        // Then
        assert!(!trash.starts_with(&data), "{trash:?} is inside {data:?}");
        assert!(!data.starts_with(&trash), "{data:?} is inside {trash:?}");
    }
}
