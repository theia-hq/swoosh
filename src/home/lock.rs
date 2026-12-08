//! The home's two locks: `home.lock`, held for a moment by every change to the home, and `serve.lock`, held
//! by a running `serve`.
//!
//! `home.lock` is a value, [`HomeWrite`]. Every function that writes the home takes it as an argument, so a
//! write without it does not compile and nothing below the function that took it takes it again. Taking it
//! twice would never return: a second flock on one file in one process waits on the first. It is never held
//! across a prompt or a network wait, and an async taker waits without blocking its thread.
//!
//! `serve.lock` is held exclusive by `swoosh serve` for its whole run, and records its pid and, under
//! `--admit`, the root it admits. A command that replaces this machine's key takes it too, without waiting,
//! so a key is never replaced under a serve running as it. It is taken and probed only under `home.lock`, so
//! a probe never makes a starting serve refuse, and what it records is never read half written.
//!
//! Both files are opened `O_NOFOLLOW`, owner-only, and never removed or replaced by a rename, so every holder
//! locks the same inode.

use core::time::Duration;
use std::fs::File;
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use bifrost::NodeId;

use super::Home;
use crate::escape::EscapedPath;

/// How long an async taker waits between two tries while another process holds `home.lock`.
const RETRY: Duration = Duration::from_millis(10);

/// The most bytes read from `serve.lock`: a pid, a key and two newlines, with room to spare.
const RECORD_CAP: u64 = 256;

/// A lock file could not be opened or taken.
#[derive(Debug, thiserror::Error)]
#[error("could not lock {}", EscapedPath(.path))]
pub struct LockError {
    /// The lock file.
    pub path: PathBuf,
    /// Why.
    #[source]
    pub source: io::Error,
}

/// Why a lock file is refused for what it is, not for a fault: a fact a person must see to tell a planted
/// file from a broken disk. It rides inside the `io::Error` a [`LockError`] carries, so a printer picks it by
/// type and puts it after the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unlockable {
    /// A directory, a FIFO or a device stands at the lock file's name.
    #[error("not a regular file")]
    NotRegular,
    /// Another user owns the lock file, and could hold it for good.
    #[error("it is owned by another user")]
    OwnedByAnother,
    /// A symlink stands at the lock file's name, which the lock never follows.
    #[error("it is a symlink")]
    Symlink,
}

/// `<home>/home.lock`, held: a change to the home is under way. Released when this drops.
#[derive(Debug)]
#[must_use = "the home is held only while this value lives"]
pub struct HomeWrite {
    /// Held, never read: the lock lives exactly as long as this open file does.
    _held: File,
}

impl HomeWrite {
    /// Take `home.lock`, making the home if it is not there yet, and wait for any other change to finish.
    /// It waits without blocking the thread, so a task of this process holding it can finish meanwhile.
    ///
    /// # Errors
    ///
    /// [`LockError`] when the home or its lock file cannot be made or opened, or the lock fails.
    pub async fn take(home: &Home) -> Result<Self, LockError> {
        let path = home.home_lock();
        let file = open(home, &path)?;
        loop {
            if try_lock(&file, libc::LOCK_EX).map_err(|source| failed(&path, source))? {
                return Ok(Self { _held: file });
            }
            tokio::time::sleep(RETRY).await;
        }
    }

    /// [`take`](Self::take) for a synchronous verb, which waits on its own thread. Never called on a tokio
    /// worker.
    ///
    /// # Errors
    ///
    /// As [`take`](Self::take).
    pub fn wait(home: &Home) -> Result<Self, LockError> {
        let path = home.home_lock();
        let file = open(home, &path)?;
        flock(&file, libc::LOCK_EX).map_err(|source| failed(&path, source))?;
        Ok(Self { _held: file })
    }
}

/// Why `serve.lock` was not taken.
#[derive(Debug, thiserror::Error)]
pub enum ServeLockError {
    /// A running `serve` holds it, or a command replacing this machine's key does.
    #[error(
        "swoosh serve is running, or this machine's key is being replaced\n  If it is serve, stop it:\n    \
         swoosh stop\n  If it is a key replacement, wait for it to finish."
    )]
    Held,
    /// It could not be opened or taken.
    #[error(transparent)]
    Lock(#[from] LockError),
}

/// `home.lock` excludes every writer of every file in the home, `<home>/revoked` among them, so a write to
/// the revocations under it takes no lock of its own and makes no lock file beside it.
impl nauthy::Exclusive for HomeWrite {}

/// `<home>/serve.lock`, held exclusive: by a `serve` for its whole run, or by a command replacing this
/// machine's key while it runs. Emptied and released when this drops.
#[derive(Debug)]
#[must_use = "the lock is held only while this value lives"]
pub struct ServeLock {
    /// The flocked lock file, written through to record the holder.
    file: File,
}

/// What `serve.lock` records: the pid of the `serve` that wrote it, and the root it admits under `--admit`.
/// Read without the lock, so it can name a `serve` that has since stopped; [`serve_running`] asks first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recorded {
    /// The pid of the `serve` that wrote it.
    pub pid: Option<u32>,
    /// The root it admits, under `--admit`.
    pub admit: Option<NodeId>,
}

/// Whether `serve.lock` was held when probed under `HomeWrite`, and by what. This value retains no lock and
/// reserves no future absence.
///
/// Only [`Free`](Self::Free) says no `serve` runs here, and only as far as the lock can tell: a process of
/// this user that unlinks `serve.lock` under a running `serve` leaves that `serve` holding a file no probe
/// opens, so this reads `Free` beside it. That is the same-user floor the control socket has too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentPresence {
    /// The flock is held and the record is not empty: a `serve`, since a `serve` takes the lock and
    /// records itself under one `home.lock`. A record that does not parse is still this, never `Free`.
    ///
    /// The pid its first line records, read on the probe's own fd once the owner was checked; `None` when
    /// it does not parse. A claim, never proof of which process holds the lock: the lock belongs to an
    /// open file, and a pid from another namespace or host parses the same.
    Serving(Option<ProcessId>),
    /// The flock is held and the record is empty: a command replacing this machine's key, which takes
    /// the lock and records nothing. A `serve` stopping empties its record just before it lets the lock
    /// go, so that moment reads this too; both refuse.
    Replacing,
    /// The lock file is absent or its flock was free at the probe. A stale recorded PID does not make
    /// it held.
    Free,
}

/// A positive process ID within the platform's signed process-ID range.
///
/// This value checks the numeric domain only. It does not establish that a process exists, identify
/// its executable or prove that it has exited.
// Keep the field private so neither boundary can construct an unchecked value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId(core::num::NonZeroU32);

impl ProcessId {
    /// Return the checked numeric process ID for an operating-system or serialization boundary.
    pub fn get(self) -> u32 {
        self.0.get()
    }
}

impl TryFrom<u32> for ProcessId {
    type Error = io::Error;

    /// Check that a process ID is positive and fits the platform's signed process-ID range.
    ///
    /// # Errors
    ///
    /// Returns an error for zero or a value outside that range.
    fn try_from(pid: u32) -> Result<Self, Self::Error> {
        if pid > i32::MAX as u32 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        core::num::NonZeroU32::new(pid)
            .map(Self)
            .ok_or_else(|| io::ErrorKind::InvalidData.into())
    }
}

impl core::str::FromStr for ProcessId {
    type Err = io::Error;

    /// Parse a process ID from a nonempty sequence of ASCII decimal digits. Signs, whitespace, zero
    /// and values outside the platform's signed process-ID range are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if the text is not in this form or the value is outside the accepted range.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        // Record syntax is digits only: integer parsing alone also accepts a leading plus.
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let pid = text
            .parse::<u32>()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Self::try_from(pid)
    }
}

impl core::fmt::Display for ProcessId {
    /// Render the process ID as decimal digits without a sign or padding.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl ServeLock {
    /// Probe the actual `serve.lock` flock under `HomeWrite` without changing its record. Release any
    /// temporary lock before returning.
    ///
    /// The result describes only the probe time. Release `HomeWrite` before socket or network waits,
    /// signing or prompting.
    ///
    /// # Errors
    ///
    /// Returns an error if opening, inspecting, probing or reading the lock file fails. A symlink, a
    /// nonregular file or one another user owns is an error, not a free lock.
    pub fn presence(home_lock: &HomeWrite, home: &Home) -> Result<ResidentPresence, LockError> {
        Self::presence_as(home_lock, home, crate::node_client::euid())
    }

    /// [`presence`](Self::presence) with the owner the lock file must have injected, so a test can pin the
    /// owner check without a second user. A lock file another user owns is an error, never a `serve`:
    /// in a home others can write, it would otherwise hold every command here off for good.
    pub(crate) fn presence_as(
        _home_lock: &HomeWrite,
        home: &Home,
        owner: u32,
    ) -> Result<ResidentPresence, LockError> {
        let path = home.serve_lock();
        let Some(file) = open_existing(&path)? else {
            return Ok(ResidentPresence::Free);
        };
        owned_by(&file, &path, owner)?;
        if try_lock(&file, libc::LOCK_SH).map_err(|source| failed(&path, source))? {
            return Ok(ResidentPresence::Free);
        }
        // Held. Read on the same fd, bounded, under `home.lock`, so a `serve` is seen with its whole
        // record and a key replacement with none. Only a clean read of no bytes is a replacement; a read
        // that fails is the error, and anything else read is a `serve`.
        let mut record = Vec::new();
        (&file)
            .take(RECORD_CAP + 1)
            .read_to_end(&mut record)
            .map_err(|source| failed(&path, source))?;
        if record.is_empty() {
            return Ok(ResidentPresence::Replacing);
        }
        let pid = match record.len() as u64 > RECORD_CAP {
            true => None,
            false => core::str::from_utf8(&record)
                .ok()
                .and_then(|text| text.lines().next())
                .and_then(|line| line.parse().ok()),
        };
        Ok(ResidentPresence::Serving(pid))
    }

    /// Whether `serve.lock` is absent, by a stat that takes no lock and makes nothing. The stat does not
    /// follow a link, so a dangling one at that name is not absent and is left to the open, which refuses
    /// it; any other failed stat is not absent either.
    pub(crate) fn absent(home: &Home) -> bool {
        std::fs::symlink_metadata(home.serve_lock())
            .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
    }

    /// Read the PID recorded in the selected home's `serve.lock` for connected-listener attribution.
    /// The record alone does not establish that a resident is running.
    ///
    /// # Errors
    ///
    /// Returns an error if the record cannot be read or does not contain a valid PID.
    pub fn checked_pid(home: &Home) -> Result<ProcessId, LockError> {
        let path = home.serve_lock();
        let invalid = || failed(&path, io::ErrorKind::InvalidData.into());
        let file = open_existing(&path)?.ok_or_else(invalid)?;
        let mut text = String::new();
        file.take(RECORD_CAP + 1)
            .read_to_string(&mut text)
            .map_err(|source| failed(&path, source))?;
        if text.len() as u64 > RECORD_CAP {
            return Err(invalid());
        }
        let line = text.lines().next().ok_or_else(invalid)?;
        line.parse().map_err(|source| failed(&path, source))
    }

    /// Take `serve.lock` exclusive without waiting, under `home.lock`, and empty it: what it records is now
    /// this holder's.
    ///
    /// # Errors
    ///
    /// [`ServeLockError::Held`] while a `serve` or a key replacement holds it; [`ServeLockError::Lock`] when
    /// it cannot be opened or taken.
    pub fn take(_home_lock: &HomeWrite, home: &Home) -> Result<Self, ServeLockError> {
        let path = home.serve_lock();
        let file = open(home, &path)?;
        if !try_lock(&file, libc::LOCK_EX).map_err(|source| failed(&path, source))? {
            return Err(ServeLockError::Held);
        }
        file.set_len(0).map_err(|source| failed(&path, source))?;
        Ok(Self { file })
    }

    /// Record this process as the running `serve`, admitting `admit` under `--admit`. Called under
    /// `home.lock`, so a `join` reading it sees all of it or none.
    ///
    /// # Errors
    ///
    /// The write failed.
    pub fn record(&self, _home_lock: &HomeWrite, admit: Option<NodeId>) -> io::Result<()> {
        let mut text = format!("{}\n", std::process::id());
        if let Some(root) = admit {
            text.push_str(&format!("{root}\n"));
        }
        let mut file = &self.file;
        file.set_len(0)?;
        file.rewind()?;
        file.write_all(text.as_bytes())?;
        file.sync_data()
    }

    /// The root a running `serve --admit` admits, or `None` when no `serve` holds the lock or the one that
    /// does admits none. Asked under `home.lock`, which every holder takes the lock under, so the answer
    /// holds until the caller lets `home.lock` go.
    ///
    /// # Errors
    ///
    /// [`LockError`] when the lock file cannot be opened or probed.
    pub fn admitting(_home_lock: &HomeWrite, home: &Home) -> Result<Option<NodeId>, LockError> {
        let path = home.serve_lock();
        let file = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(failed_open(&path, source)),
        };
        if try_lock(&file, libc::LOCK_SH).map_err(|source| failed(&path, source))? {
            return Ok(None);
        }
        Ok(parse(&file).admit)
    }

    /// What `serve.lock` records, read without the lock: an absent or unreadable file records nothing.
    pub fn recorded(home: &Home) -> Recorded {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(home.serve_lock())
            .map(|file| parse(&file))
            .unwrap_or_default()
    }
}

impl Drop for ServeLock {
    /// Empty the file before the lock goes, so a stopped `serve` leaves no pid or root behind.
    fn drop(&mut self) {
        let _ = self.file.set_len(0);
    }
}

/// Whether a `serve` runs on `home` now: asked over its control socket first, then read from the pid
/// `serve.lock` records. The answer can be stale by the time it is read, so it only chooses what a line
/// says; a command that must not run beside a `serve` takes [`ServeLock`] instead.
pub async fn serve_running(home: &Home) -> bool {
    use crate::node_client::{ControlClient, NodeClient as _};

    if let Ok(client) = ControlClient::resolve(home)
        && client.services().await.is_ok()
    {
        return true;
    }
    ServeLock::recorded(home).pid.is_some_and(alive)
}

/// Whether the process `pid` is alive: a signal 0 to it is delivered, or refused only for permission.
fn alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: signal 0 only checks that `pid` names a process this one may signal; nothing is delivered.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Parse what `serve.lock` records: the pid on its first line, the admitted root on its second.
fn parse(file: &File) -> Recorded {
    let mut text = String::new();
    if file.take(RECORD_CAP).read_to_string(&mut text).is_err() {
        return Recorded::default();
    }
    let mut lines = text.lines();
    Recorded {
        pid: lines.next().and_then(|line| line.trim().parse().ok()),
        admit: lines.next().and_then(|line| line.trim().parse().ok()),
    }
}

// Nonblocking open precedes the regular-file check: a FIFO at this name must not park a
// synchronous reader. O_NOFOLLOW refuses symlinks, including dangling ones, without mutation.
fn open_existing(path: &Path) -> Result<Option<File>, LockError> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => return Err(failed_open(path, source)),
    };
    if !file
        .metadata()
        .map_err(|source| failed(path, source))?
        .is_file()
    {
        return Err(failed(path, io::Error::other(Unlockable::NotRegular)));
    }
    Ok(Some(file))
}

/// Open (creating) the lock file at `path` in `home`, owner-only, never following a link at its name, and
/// check it is a regular file this user owns.
fn open(home: &Home, path: &Path) -> Result<File, LockError> {
    open_as(home, path, crate::node_client::euid())
}

/// [`open`] with the owner the lock file must have injected, so a test can pin the owner check without a
/// second user. A lock file another user owns is an error: in a home others can write, its owner could
/// hold it for good and keep every change, and every probe, here waiting.
fn open_as(home: &Home, path: &Path, owner: u32) -> Result<File, LockError> {
    crate::config::create_store_dir(home.dir()).map_err(|source| failed(home.dir(), source))?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| failed_open(path, source))?;
    let meta = file.metadata().map_err(|source| failed(path, source))?;
    if !meta.is_file() {
        return Err(failed(path, io::Error::other(Unlockable::NotRegular)));
    }
    owned_by(&file, path, owner)?;
    Ok(file)
}

/// Refuse the open lock file at `path` unless `owner` owns it, read on its fd so no rename can swap it.
fn owned_by(file: &File, path: &Path, owner: u32) -> Result<(), LockError> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = file.metadata().map_err(|source| failed(path, source))?;
    match meta.uid() == owner {
        true => Ok(()),
        false => Err(failed(path, io::Error::other(Unlockable::OwnedByAnother))),
    }
}

/// Take `operation` on `file` without waiting: `true` when taken, `false` when another holder has it.
fn try_lock(file: &File, operation: libc::c_int) -> io::Result<bool> {
    match flock(file, operation | libc::LOCK_NB) {
        Ok(()) => Ok(true),
        Err(error) if error.raw_os_error() == Some(libc::EWOULDBLOCK) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The one flock call: `operation` on `file`.
fn flock(file: &File, operation: libc::c_int) -> io::Result<()> {
    // SAFETY: `file` owns a valid fd for the whole call, and `flock` only attaches an advisory lock to it,
    // released when the file is closed.
    if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Name `path` on a failed lock.
fn failed(path: &Path, source: io::Error) -> LockError {
    LockError {
        path: path.to_path_buf(),
        source,
    }
}

/// [`failed`] for an `O_NOFOLLOW` open, which refuses a symlink at the name with `ELOOP`: that refusal
/// carries [`Unlockable::Symlink`], its kind kept, so the line says what stands there.
fn failed_open(path: &Path, source: io::Error) -> LockError {
    match source.raw_os_error() == Some(libc::ELOOP) {
        true => failed(path, io::Error::new(source.kind(), Unlockable::Symlink)),
        false => failed(path, source),
    }
}

#[cfg(test)]
#[path = "lock_tests.rs"]
mod lock_tests;
