//! The update held in the node home, `<home>/devices`, and the fork kept beside it,
//! `<home>/devices.conflict`.
//!
//! A fold writes either ([`fold`](super::fold), and [`fold_fork`](super::fold_fork) for the fork); a root
//! signing this machine's own row and a restore where no fold can run also write `devices`, each after
//! adding the list's revocations to `revoked`, as the fold does. An exchange reads `devices` afresh each
//! time it answers, so an update folded while `serve` runs is the one it gives next, with no restart.

use std::path::{Path, PathBuf};

use crate::escape::EscapedPath;
use crate::home::HomeWrite;

/// Write `blob`, a signed update, to `path`, replacing what was there.
///
/// Written under `home.lock` through [`write_private_atomic`](crate::config::write_private_atomic): an owner-only temp unique
/// to this write, synced, renamed over the target, then the directory synced. A reader sees the old update
/// or the new one, never a torn one, and the update is on disk before any offer of it is made.
pub(crate) fn write(home_lock: &HomeWrite, path: &Path, blob: &[u8]) -> Result<(), ArtifactError> {
    crate::config::write_private_atomic(home_lock, path, blob).map_err(|source| {
        ArtifactError::Write {
            path: path.to_owned(),
            source,
        }
    })
}

/// Why an update could not be written.
#[derive(Debug, thiserror::Error)]
pub enum ArtifactError {
    /// The update could not be written.
    #[error("could not write {}", EscapedPath(path))]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}
