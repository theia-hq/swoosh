//! Whether this machine may be given its first key.

use core::marker::PhantomData;

use crate::home::{Home, HomeWrite};
use crate::key_file::KeyFile;
use crate::standing::{
    CHANGED, Disagreement, Restored, Standing, StandingError, UNFINISHED_MINT, damaged_line,
};

/// Leave to make this machine's key, which every make takes as a value, so none is written without the check.
/// It is read under `home.lock` and borrows it, so the write happens under the same hold: no swoosh command
/// changes the records between the two.
///
/// A home whose records name a root but whose key is gone was restored from a backup that leaves the key out:
/// a key made there would be a stranger to the root those records trust, and would hide why the old one is
/// missing.
#[derive(Debug)]
pub struct MayMake<'lock>(PhantomData<&'lock HomeWrite>);

/// What a make does where a root made on this machine did not finish: its `root.key` is here with no pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HalfMadeRoot {
    /// Refuse: the next `invite` makes the key as it finishes the root.
    Refused,
    /// Make the key, which that `invite` then finds.
    Allowed,
}

impl<'lock> MayMake<'lock> {
    /// [`check`](MayMake::check), under `home.lock`.
    ///
    /// # Errors
    ///
    /// As [`check`](MayMake::check)'s.
    pub async fn read(
        _home_lock: &'lock HomeWrite,
        home: &Home,
        half_made: HalfMadeRoot,
    ) -> Result<Self, NotMade> {
        MayMake::check(home, half_made).await?;
        Ok(Self(PhantomData))
    }
}

impl MayMake<'static> {
    /// Read this home's standing: a key is made only on a home that trusts no root, or beside one whose making
    /// did not finish, where `half_made` allows it. Takes no lock, writes nothing and asks nothing, so a command
    /// that asks a person refuses by it first; leave itself is read once they have answered.
    ///
    /// # Errors
    ///
    /// No key is made here, or the records could not be read.
    pub async fn check(home: &Home, half_made: HalfMadeRoot) -> Result<(), NotMade> {
        match Standing::read(home).await {
            Ok(Standing::Unpinned) => Ok(()),
            Ok(Standing::InterruptedMint { .. }) => match half_made {
                HalfMadeRoot::Allowed => Ok(()),
                HalfMadeRoot::Refused => Err(NotMade::UnfinishedRoot),
            },
            // Each needs a key here that its records name, so one came since the caller found none.
            Ok(Standing::Device { .. } | Standing::HoldsRoot { .. }) => Err(NotMade::Changed),
            // A `join` that made this machine's key writes its records one file at a time, so part of them read
            // as damage.
            Err(StandingError::Damaged(_)) if key_is_here(home)? => Err(NotMade::Changed),
            // Nothing a restored home's steps name can mend a torn `root.key`, so it says so itself.
            Err(StandingError::Damaged(what @ Disagreement::UnreadableRoot { .. })) => {
                Err(NotMade::TornRoot(what))
            }
            Err(StandingError::Damaged(_)) => Err(NotMade::Restored(Restored::read(home).await?)),
            Err(error) => Err(error.into()),
        }
    }

    /// Leave with no read, for `inspect`, which no verb makes its key by: built for tests only.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn ungated() -> Self {
        Self(PhantomData)
    }
}

/// Whether this machine's key file is in `home`.
fn key_is_here(home: &Home) -> Result<bool, NotMade> {
    KeyFile::machine(home)
        .load()
        .map(|stored| stored.is_some())
        .map_err(|refused| StandingError::OwnKey(refused).into())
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
