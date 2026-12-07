//! A key that came in an invite, and the root whose invite carried it.
//!
//! Nothing else in the home tells a key an invite carried from one made here: the pin and the standing are the
//! same files for both. Yet whoever made that invite may hold the key too, so it is this machine's key only under
//! the root whose invite carried it. `join` writes `machine/key.invite` before it writes such a key, under the
//! `home.lock` it writes the key under: the key, then the root, one per line.
//!
//! The mark names its key, so it says nothing of any other: once the key is set aside or replaced, the mark is
//! inert until the next invite's key, so a copy of that key put back by hand is still marked. Every write of it is
//! atomic, so only a hand makes one that cannot be read as two keys. That one marks whatever key is here, from a
//! root no one can name: read as no mark, it would hand the key to any root, and refused, it would refuse the
//! `leave` that sets the key aside. `leave` sets such a mark aside with the key.

use std::io;
use std::path::PathBuf;

use bifrost::NodeId;

use crate::escape::EscapedPath;
use crate::home::{Home, HomeWrite};

/// The key an invite carried, and the root whose invite it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InviteMark {
    /// The key the invite carried.
    pub key: NodeId,
    /// The root whose invite carried it.
    pub root: NodeId,
}

/// A key that came in an invite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried {
    /// The root whose invite carried it, or `None` where the mark could not be read.
    pub root: Option<NodeId>,
}

impl InviteMark {
    /// Whether an invite carried `own`, and from which root: `None` where no mark is there, or the mark is for
    /// another key. A mark that cannot be read carries any key, from no root this machine can name.
    pub async fn carried(home: &Home, own: NodeId) -> Option<Carried> {
        match Self::read(home).await {
            Ok(mark) => mark.filter(|mark| mark.key == own).map(|mark| Carried {
                root: Some(mark.root),
            }),
            Err(_) => Some(Carried { root: None }),
        }
    }

    /// Whether a mark is there that cannot be read as two keys.
    pub async fn unreadable(home: &Home) -> bool {
        Self::read(home).await.is_err()
    }

    /// Write the mark, atomically, under `home.lock`, before the key it names is written.
    ///
    /// # Errors
    ///
    /// `machine/` could not be made, or the mark could not be written.
    pub fn write(&self, home_lock: &HomeWrite, home: &Home) -> eyre::Result<()> {
        super::make_machine_dir(home)?;
        let text = format!("{}\n{}\n", self.key, self.root);
        crate::config::write_private_atomic(home_lock, &home.invite_mark(), text.as_bytes())?;
        Ok(())
    }

    /// Set a mark that cannot be read aside as `machine/key.invite.replaced-<day>[-n]`, once the key it marked is
    /// set aside or replaced, so the next key reads unmarked. `day` is today, as `YYYY-MM-DD`. Renamed, never
    /// deleted, under `home.lock` (`_home_lock`).
    ///
    /// # Errors
    ///
    /// The mark could not be renamed, or `machine/` synced after it; either names the mark.
    pub fn set_aside(_home_lock: &HomeWrite, home: &Home, day: &str) -> io::Result<PathBuf> {
        let mark = home.invite_mark();
        let at = |n: u32| match n {
            0 => home.machine().join(format!("key.invite.replaced-{day}")),
            n => home
                .machine()
                .join(format!("key.invite.replaced-{day}-{n}")),
        };
        let mut n = 0;
        while at(n).exists() {
            n += 1;
        }
        let kept = at(n);
        let named = |error: io::Error| {
            io::Error::new(
                error.kind(),
                format!("could not set {} aside: {error}", EscapedPath(&mark)),
            )
        };
        std::fs::rename(&mark, &kept).map_err(named)?;
        std::fs::File::open(home.machine())
            .and_then(|dir| dir.sync_all())
            .map_err(named)?;
        Ok(kept)
    }

    /// The mark as its file holds it, `None` when there is none, or the error that kept it from reading as two
    /// keys.
    // `core::io::ErrorKind` is still unstable, so the kinds read from `std`.
    #[allow(clippy::std_instead_of_core)]
    async fn read(home: &Home) -> io::Result<Option<Self>> {
        let text = match crate::home::read_trust_file_async(&home.invite_mark()).await {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut keys = text.lines().map(|line| line.trim().parse::<NodeId>().ok());
        match (keys.next(), keys.next(), keys.next()) {
            (Some(Some(key)), Some(Some(root)), None) => Ok(Some(Self { key, root })),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}
