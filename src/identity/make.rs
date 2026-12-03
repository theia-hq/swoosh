//! Whether this machine may be given its first key.

use crate::home::Home;
use crate::standing::{
    CHANGED, Disagreement, Restored, Standing, StandingError, UNFINISHED_MINT, damaged_line,
};

/// Leave to make this machine's key, which every make takes as a value, so none is written without the check.
///
/// A home whose records name a root but whose key is gone was restored from a backup that leaves the key out:
/// a key made there would be a stranger to the root those records trust, and would hide why the old one is
/// missing.
#[derive(Debug)]
pub struct MayMake(());

/// What a make does where a root made on this machine did not finish: its `root.key` is here with no pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalfMadeRoot {
    /// Refuse: the next `invite` makes the key as it finishes the root.
    Refused,
    /// Make the key, which that `invite` then finds.
    Allowed,
}

impl MayMake {
    /// Read this home's standing: a key is made only on a home that trusts no root, or beside one whose making
    /// did not finish, where `half_made` allows it. Writes nothing and asks nothing.
    ///
    /// # Errors
    ///
    /// No key is made here, or the records could not be read.
    pub async fn read(home: &Home, half_made: HalfMadeRoot) -> Result<Self, NotMade> {
        match Standing::read(home).await {
            Ok(Standing::Unpinned) => Ok(Self(())),
            Ok(Standing::InterruptedMint { .. }) => match half_made {
                HalfMadeRoot::Allowed => Ok(Self(())),
                HalfMadeRoot::Refused => Err(NotMade::UnfinishedRoot),
            },
            // Each needs a key here that its records name, so one came since the caller found none.
            Ok(Standing::Device { .. } | Standing::HoldsRoot { .. }) => Err(NotMade::Changed),
            // Nothing a restored home's steps name can mend a torn `root.key`, so it says so itself.
            Err(StandingError::Damaged(what @ Disagreement::UnreadableRoot { .. })) => {
                Err(NotMade::TornRoot(what))
            }
            Err(StandingError::Damaged(_)) => Err(NotMade::Restored(Restored::read(home).await?)),
            Err(error) => Err(error.into()),
        }
    }

    /// Leave with no read, for a caller that does not ask yet.
    pub(super) const fn ungated() -> Self {
        Self(())
    }
}

/// Why no key is made here. Nothing was written.
#[derive(Debug, thiserror::Error)]
pub enum NotMade {
    /// The home was restored without this machine's key.
    #[error("this machine's key is not in this home\n  System backups leave it out.{}", .0.refusal_steps())]
    Restored(Restored),
    /// The bytes of the `root.key` here are not a root key.
    #[error("{}", damaged_line(.0))]
    TornRoot(Disagreement),
    /// A root made on this machine did not finish.
    #[error("{UNFINISHED_MINT}")]
    UnfinishedRoot,
    /// A key arrived while this ran.
    #[error("{CHANGED}")]
    Changed,
    /// This machine's records could not be read.
    #[error(transparent)]
    Standing(#[from] StandingError),
}
