//! Replacing this machine's key with a fresh random one, keeping the old key and its links aside, and setting a
//! key aside with none in its place.
//!
//! The caller holds `serve.lock` ([`ServeLock`]), so no node serves as the key being replaced, and `home.lock`
//! when it puts the new key in place. The new key is written whole beside the old one first; the old one is then
//! linked to its kept name and the new one renamed over it, so a crash at any step leaves either the old key or
//! the new one at `<home>/machine/key`, never neither.

use std::io;
use std::path::{Path, PathBuf};

use bifrost::NodeId;
use keystore::{Protection, Stored};

use crate::escape::EscapedPath;
use crate::home::{Home, HomeWrite, ServeLock};
use crate::key_file::KeyFile;
use crate::passphrase::Prompt;

/// What [`NewKey::put`] did.
#[derive(Debug)]
pub struct Replaced {
    /// The new key.
    pub key: NodeId,
    /// Where the old key was kept, when there was one.
    pub kept: Option<PathBuf>,
    /// Where the old key's links were kept, when there were any.
    pub links_kept: Option<PathBuf>,
}

/// The name a new key is staged under, beside this machine's key, until it is put in place.
pub(crate) const STAGED: &str = "key.new";

/// The refusal when the new key is to be locked and nobody is at a terminal to choose its passphrase. Whatever
/// locked the old key, the new one gets a passphrase alone.
pub const CHOOSE_NEEDS_TERMINAL: &str = "the new key gets a passphrase, and choosing one needs a terminal\n  Over swoosh ssh, add -t after --.";

/// A fresh random key written whole at `<home>/machine/key.new`, not yet in place. Staging runs every step that
/// can ask or fail, so a caller stages first, makes its own writes, then [`put`](Self::put)s it. Dropped
/// unput, the staged file is removed.
#[derive(Debug)]
#[must_use = "the key is staged, not replaced, until it is put"]
pub struct NewKey {
    /// The new key.
    key: NodeId,
    /// `<home>/machine/key.new`.
    staged: PathBuf,
    /// Whether it was put, so the drop leaves it.
    put: bool,
}

impl NewKey {
    /// Choose the new passphrase if the old key was locked, and write the new key at
    /// `<home>/machine/key.new`.
    pub fn stage(home: &Home, prompt: &mut impl Prompt) -> eyre::Result<Self> {
        let file = KeyFile::machine(home);
        let old = file.load()?;
        let locked = matches!(old, Some(Stored::Locked(_)));
        if locked && !prompt.terminal() {
            eyre::bail!("{CHOOSE_NEEDS_TERMINAL}");
        }
        let passphrase = if locked {
            Some(crate::passphrase::choose(
                prompt,
                crate::passphrase::Asked::MachineKey,
            )?)
        } else {
            None
        };
        let protection = passphrase
            .as_ref()
            .map_or(Protection::Plain, Protection::Passphrase);
        let secret = keystore::Secret::generate()?;
        super::make_machine_dir(home)?;
        let staged = file.beside(STAGED);
        remove(staged.path())?;
        let new = Self {
            key: secret.with_bytes(NodeId::from_ed25519_secret),
            staged: staged.path().to_path_buf(),
            put: false,
        };
        staged.write(&secret, protection)?;
        Ok(new)
    }

    /// Put the staged key in place, keeping the old key as `machine/key.replaced-<day>[-n]` and `links` as
    /// `links.replaced-<day>[-n]` with the first `n` free for both. `day` is today, as `YYYY-MM-DD`. The
    /// old key stays in `machine/`, which system backups leave out, as a key's every copy here does.
    ///
    /// Whether there is an old key is read here, under `home.lock`, never when the key was staged: a key a
    /// `share` or `serve` made since then is kept aside like any other, never renamed over.
    pub fn put(mut self, _home_lock: &HomeWrite, home: &Home, day: &str) -> eyre::Result<Replaced> {
        let path = home.key();
        let (kept, links_kept) = free_names(home, day);
        let kept = if std::fs::exists(&path)? {
            std::fs::hard_link(&path, &kept)?;
            Some(kept)
        } else {
            None
        };
        std::fs::rename(&self.staged, &path)?;
        self.put = true;
        let links_kept = if home.links().exists() {
            std::fs::rename(home.links(), &links_kept)?;
            Some(links_kept)
        } else {
            None
        };
        std::fs::File::open(home.machine())?.sync_all()?;
        std::fs::File::open(home.dir())?.sync_all()?;
        Ok(Replaced {
            key: self.key,
            kept,
            links_kept,
        })
    }
}

impl Drop for NewKey {
    fn drop(&mut self) {
        if !self.put {
            let _ = remove(&self.staged);
        }
    }
}

/// Set this machine's key aside as `machine/key.replaced-<day>[-n]`, with no key put in its place, and say where
/// it is kept. `day` is today, as `YYYY-MM-DD`. One rename, so a stop leaves the key at one name or the other,
/// never neither and never both. `links` stays where it is: a link made with the key works again only under that
/// same key, so the same invite joined again finds them, and under any other key they are inert. The caller
/// holds `serve.lock` (`_serve_lock`), so no node serves as the key, and `home.lock` (`_home_lock`).
///
/// # Errors
///
/// The key could not be renamed, or `machine/` synced after it; either names the key.
pub fn set_aside(
    _serve_lock: &ServeLock,
    _home_lock: &HomeWrite,
    home: &Home,
    day: &str,
) -> io::Result<PathBuf> {
    let key = home.key();
    let (kept, _) = free_names(home, day);
    // `leave` has dropped the pin by now, so the line says which file it stopped at.
    let named = |error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("could not set {} aside: {error}", EscapedPath(&key)),
        )
    };
    std::fs::rename(&key, &kept).map_err(named)?;
    std::fs::File::open(home.machine())
        .and_then(|dir| dir.sync_all())
        .map_err(named)?;
    Ok(kept)
}

/// The first `key.replaced-<day>[-n]` and `links.replaced-<day>[-n]` pair with neither name taken.
fn free_names(home: &Home, day: &str) -> (PathBuf, PathBuf) {
    let at = |n: u32| {
        let suffix = if n == 0 {
            day.to_owned()
        } else {
            format!("{day}-{n}")
        };
        (
            home.machine().join(format!("key.replaced-{suffix}")),
            home.dir().join(format!("links.replaced-{suffix}")),
        )
    };
    let mut n = 0;
    loop {
        let (key, links) = at(n);
        if !key.exists() && !links.exists() {
            return (key, links);
        }
        n += 1;
    }
}

/// Remove a file. Already gone is done.
// `core::io::ErrorKind` is still unstable, so the kind reads from `std`.
#[allow(clippy::std_instead_of_core)]
pub(super) fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
