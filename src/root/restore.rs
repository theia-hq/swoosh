//! `root restore <dir>`: put your root on this machine from a copy.
//!
//! Restore is for a machine where no root is kept any more: one that keeps no root, or a device of this
//! root. A machine that was never one of your devices restores with a key of its own, made if it has none;
//! a lost machine is replaced, not restored, so a copy never carries a machine's key.
//!
//! In two steps, so nothing is dialed before the prompt and a refusal binds no transport:
//!
//! 1. [`restore`]: every check, the copy's passphrase, then under `home.lock` the root's files. A copy is its
//!    key and the last list it signed, so a copy without its list, or with one its root did not sign, is
//!    refused before the prompt, and the bytes that verified then are the ones written; so are the key's,
//!    never sealed again, staged in the home and opened there with the passphrase as this root before
//!    anything of the root is written, so the bytes published are bytes proven to open. The order is
//!    `revoked` and `devices`, then `root.key`, then this machine's row, `key.cert` and the pin. On a device
//!    of this root `root.key` is the commit point (the home keeps the root from then on), so everything the
//!    copy brings lands before it: on a device the list goes through the fold, and elsewhere its revocations
//!    are added and it is written only over an older list or none, decided under the lock. This machine's row
//!    needs nothing signed when it is live; a lapsed row is renewed and an absent one added under the
//!    suggested name for 90 days, as a mint signs its own, and that cut is kept here, offered to nobody. On a
//!    machine that kept no root, a crash before the pin leaves a root with no pin, which running this again
//!    (or the next `invite`) finishes; on a device, the next act that cuts carries the row.
//! 2. [`Restored::sync`]: an exchange with the devices the copy lists, then `invited-by`, for 10 s, which
//!    brings the list here up to date and gives a device that is behind this one. If that shows this
//!    machine's key revoked, the root's files go again, the pin last, and the restore refuses.

use core::time::Duration;
use std::io;
use std::path::{Path, PathBuf};

use bifrost::NodeId;
use keystore::{Health, Passphrase, Stored, Unlock};
use nauthy::VerifyKey;
use rand::seq::SliceRandom as _;
use tightbeam::identity::AsVerifyKey as _;

use super::{
    Act, KEY_FILE, LIST_FILE, Renamed, Root, RootError, between_reads, header_key, not_admitting,
    read_header, read_key, read_list_at, remove_file, still, take_standing, unix_now,
};
use crate::escape::EscapedPath;
use crate::home::{Home, HomeWrite};
use crate::identity::{HalfMadeRoot, Made};
use crate::key_file::{KeyFile, Kind};
use crate::passphrase::{Asked, Prompt};
use crate::roster::Epoch;
use crate::standing::Standing;
use crate::sync::{Dial, Until};

/// How long the exchange after a restore asks your devices.
const SYNC_BOUND: Duration = Duration::from_secs(10);

/// Why a root was not restored on this machine.
#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    /// `<dir>` holds no root key.
    #[error(
        "no copy of your root\n{}\n  Make one first:\n    swoosh root backup {}",
        crate::escape::typed_path_row("copy", .dir),
        crate::escape::command_path(.dir)
    )]
    NoCopy {
        /// The directory named.
        dir: PathBuf,
    },
    /// `<dir>` holds a root key but not the list of your devices beside it.
    #[error(
        "the copy in {} has no list of your devices beside its key, so it is not a whole copy of your root; use \
         another copy.",
        EscapedPath(.dir)
    )]
    NoList {
        /// The directory named.
        dir: PathBuf,
    },
    /// This root is already kept here.
    #[error("your root is already on this machine.")]
    AlreadyHere,
    /// Another root is kept here.
    #[error(
        "this machine keeps root:{}, and the copy in {} is root:{}; to restore the copy here, first remove \
         root:{} from this machine: swoosh root forget --help",
        crate::credential::short(.held),
        EscapedPath(.dir),
        crate::credential::short(.root),
        crate::credential::short(.held)
    )]
    KeepsAnother {
        /// The root kept here.
        held: NodeId,
        /// The directory named.
        dir: PathBuf,
        /// The copy's root.
        root: NodeId,
    },
    /// This machine is a device of another root.
    #[error(
        "the copy in {} is root:{}, and this machine is a device of root:{}; to restore the copy here, first \
         leave root:{}: swoosh leave",
        EscapedPath(.dir),
        crate::credential::short(.root),
        crate::credential::short(.pin),
        crate::credential::short(.pin)
    )]
    DeviceOfAnother {
        /// The directory named.
        dir: PathBuf,
        /// The root this machine trusts.
        pin: NodeId,
        /// The copy's root.
        root: NodeId,
    },
    /// The copy's key changed between the reads around its unlock, or its bytes, staged here, did not open
    /// as this root with the passphrase that opened the copy.
    #[error(
        "the copy changed while it was read\n{}\n  Nothing was restored.\n  Run it again:\n    \
         swoosh root restore {}",
        crate::escape::typed_path_row("copy", .dir),
        crate::escape::command_path(.dir)
    )]
    Changed {
        /// The directory named.
        dir: PathBuf,
    },
    /// This machine's key is revoked by this root.
    #[error(
        "this machine's key was revoked; to restore here, first give this machine a new key: swoosh leave \
         --new-key"
    )]
    RevokedOwnKey,
    /// The passphrase could not be asked for, or did not open the copy.
    #[error("{0}")]
    Prompt(String),
    /// The root, its records, or a file failed.
    #[error(transparent)]
    Root(#[from] RootError),
}

/// A root restored here, before the exchange that brings it up to date.
#[derive(Debug)]
#[must_use = "a restore is checked against your devices"]
pub struct Restored {
    /// The root.
    pub root: NodeId,
    /// Whether this machine was a device of the root before: else the copy came from elsewhere, and a
    /// copy of the root is wherever the lost one is.
    pub was_device: bool,
    own: VerifyKey,
    /// The live devices the copy lists, but this machine, in random order.
    peers: Vec<(VerifyKey, String)>,
    /// The number of the list the restore left as `devices`: its own cut, or the copy's list.
    written: Epoch,
    /// The root, unlocked at the prompt and held through the exchange, so an answer above `written` is
    /// carried with no second prompt.
    unlocked: Root,
    /// This machine's row, renamed in the list the restore cut, when a fork kept here gave its name to
    /// another device.
    renamed: Option<Renamed>,
    /// Whether the copy's `touch-id` lock does not open on this Mac now, as the enclave says with no dialog:
    /// the root keeps it (a restore writes the copy's bytes), and a person sets it again to use it here.
    /// Never on a lock that cannot be checked now.
    pub touch_id_dead: bool,
    /// Whether this machine's key opens with `touch-id` alone, which a machine that keeps a root does not
    /// do: no verb gives it a new key there, so its key keeps a passphrase beside the touch.
    pub machine_key_touch_id_alone: bool,
}

/// What the exchange after a restore found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Synced {
    /// `me/<name>` of the first device that answered, if one did.
    pub from: Option<String>,
    /// This machine's row, renamed in the list that stands: the restore's own cut, or the re-cut's when
    /// an answer replaced it.
    pub renamed: Option<Renamed>,
}

/// Restore the root in the copy at `dir` on this machine: every check, the passphrase, then this machine's key
/// where it has none, then the root's files. A key made is put in `made`, which the caller says whether the restore
/// then succeeds or fails: nothing is printed under `home.lock`.
///
/// # Errors
///
/// A check refused, the passphrase did not open the copy, or a read or a write failed.
pub async fn restore(
    home: &Home,
    dir: &Path,
    prompt: &mut impl Prompt,
    made: &mut Option<Made>,
) -> Result<Restored, RestoreError> {
    let key_file = dir.join(KEY_FILE);
    if !key_file.is_file() {
        return Err(RestoreError::NoCopy {
            dir: dir.to_path_buf(),
        });
    }
    // The copy's key as bytes, read before the key store reads it and again after the unlock, so a copy that
    // changed during the prompt refuses before the lock. Agreeing reads prove nothing about the key store's
    // read between them (storage can serve other bytes to each open), so these bytes are staged and opened
    // again under the lock before they are published.
    let file = KeyFile::copy(dir);
    let key_bytes = read_key(&file)?;
    between_reads();
    let locked = read_header(&file)?;
    let root = header_key(&key_file, &locked)?;
    let pin = root.verify_key().map_err(RootError::from)?;
    let revoked = crate::revoked::open(home)
        .map_err(crate::standing::StandingError::from)
        .map_err(RootError::from)?;
    if revoked.is_revoked_key(&pin) {
        return Err(RootError::Revoked { root }.into());
    }
    let standing = Standing::read(home).await.map_err(RootError::from)?;
    let was_device = match standing {
        Standing::HoldsRoot { pin: held, .. } if held == root => {
            return Err(RestoreError::AlreadyHere);
        }
        Standing::HoldsRoot { pin: held, .. } => {
            return Err(RestoreError::KeepsAnother {
                held,
                dir: dir.to_path_buf(),
                root,
            });
        }
        Standing::InterruptedMint { root_key } if root_key != root => {
            return Err(RestoreError::KeepsAnother {
                held: root_key,
                dir: dir.to_path_buf(),
                root,
            });
        }
        // A restore that stopped before its pin: this run finishes it.
        Standing::InterruptedMint { .. } | Standing::Unpinned => false,
        Standing::Device { pin: trusted, .. } if trusted != root => {
            return Err(RestoreError::DeviceOfAnother {
                dir: dir.to_path_buf(),
                pin: trusted,
                root,
            });
        }
        Standing::Device { .. } => true,
    };
    // `None` on a machine with no key, which makes its own below: a copy never carries one, and a key not made
    // yet is listed and revoked nowhere.
    let was = super::own_key(home)?;
    // The copy's list, required and verified now, before the prompt: these bytes are the ones written.
    let Some((copied, copied_bytes)) = read_list_at(&dir.join(LIST_FILE), pin)? else {
        return Err(RestoreError::NoList {
            dir: dir.to_path_buf(),
        });
    };
    // Revoked by the copy's list or by one held here, a fork kept as the conflict among them.
    if was.is_some_and(|own| copied.is_revoked_key(&own)) || super::own_key_revoked(home, pin)? {
        return Err(RestoreError::RevokedOwnKey);
    }
    if !prompt.terminal() {
        return Err(RootError::NoTerminalToUnlock.into());
    }
    // An unlock proves the header, so the key opened is this root's. The passphrase is kept to prove the
    // bytes published.
    let (secret, passphrase) = crate::passphrase::unlock(prompt, Asked::Copy(dir), |passphrase| {
        file.unlock(&locked, Unlock::Passphrase(passphrase))
    })
    .map_err(|report| RestoreError::Prompt(format!("{report:#}")))?;
    if read_key(&file)? != key_bytes {
        return Err(RestoreError::Changed {
            dir: dir.to_path_buf(),
        });
    }

    let home_lock = HomeWrite::take(home).await.map_err(RootError::from)?;
    still(&home_lock, home, standing).await?;
    not_admitting(&home_lock, home)?;
    // A key that was here is the one checked above; one that was not is made here, so a restore refused before
    // this leaves none behind.
    if was.is_some() {
        super::same_own(&home_lock, home, was)?;
    }
    let read = crate::identity::find_or_make_held(&home_lock, home, HalfMadeRoot::Allowed)
        .await
        .map_err(RootError::from)?;
    *made = read.made().cloned();
    let own = read.key().verify_key().map_err(RootError::from)?;
    // Again, on the key this machine has now: another command can write one while the prompt waits.
    if copied.is_revoked_key(&own) || super::own_key_revoked(home, pin)? {
        return Err(RestoreError::RevokedOwnKey);
    }
    // The copy's key bytes, staged beside `root.key` and opened there as this root with the passphrase,
    // before anything of the root is written: bytes that do not open refuse as a copy that changed, with
    // nothing written. Not on a restore that stopped after its `root.key`, which keeps the one it wrote.
    let staged = match standing {
        Standing::InterruptedMint { .. } => None,
        _ => Some(
            Staged::prove(&home_lock, home, &key_bytes, root, &passphrase)?.ok_or_else(|| {
                RestoreError::Changed {
                    dir: dir.to_path_buf(),
                }
            })?,
        ),
    };
    drop(key_bytes);
    drop(passphrase);
    // 1. `revoked` and `devices`, never over a newer list: decided here, under the lock. A device folds the
    // copy's list (newer taken, the same number with other bytes kept as the conflict, older nothing), and
    // the fold adds the revocations of what it takes or keeps; elsewhere, where the standing lets no fold
    // run, the copy's revocations are added and its bytes written only over an older list or none.
    match standing {
        Standing::Device { .. } => {
            crate::roster::fold(&home_lock, home, &copied_bytes)
                .await
                .map_err(RootError::from)?;
        }
        // `HoldsRoot` returned before the prompt, and `still` refuses a standing that moved since.
        // The copy's revocations land whether its list is written or not: they only ever add.
        Standing::Unpinned | Standing::InterruptedMint { .. } | Standing::HoldsRoot { .. } => {
            crate::revoked::add(&home_lock, home, copied.revocations(unix_now()))
                .map_err(|error| RootError::Write(error.into()))?;
            let held_here = crate::roster::read_held(&home.devices(), pin);
            if held_here.is_none_or(|(held, _)| held.epoch() < copied.epoch()) {
                crate::roster::write(&home_lock, &home.devices(), &copied_bytes)
                    .map_err(RootError::from)?;
            }
        }
    }
    drop(copied_bytes);
    // A list or a fork that revokes this machine can land while the prompt waits, so the refusal before the
    // prompt is made again here, before the commit point. What step 1 folded stays: revocations only grow.
    if super::own_key_revoked(home, pin)? {
        return Err(RestoreError::RevokedOwnKey);
    }
    // 2. `root.key`, unless a restore that stopped left it: the stage renamed into place, the copy's own
    // bytes proven above, over the revoked root an unpinned home may keep (which is no root). Never sealed
    // again: it is the same key, the same lock, the same passphrase and the same file format, and a new
    // sealing would differ only in its random salt and nonces, so nothing about how keys are stored changes,
    // and a restored root is byte for byte its copy (a backup into that copy then keeps it). On a device this
    // is the commit point.
    if let Some(staged) = staged {
        staged.publish(&home_lock, home)?;
    }
    super::seam(super::Seam::Keyed)?;
    // 3. This machine's row, `key.cert` and the pin.
    let newest = crate::roster::read_held(&home.devices(), pin).map(|(list, _)| list);
    let mut act = Act::new(home, root, None, newest.as_ref(), Some(own));
    let renamed = act.bring_forward(&mut io::sink())?;
    let now = unix_now();
    let row = act.book.rows.iter().find(|row| row.node == own).cloned();
    let peers = peers(&act, own);
    let mut root_here = Root { secret, act };
    let renamed = match row {
        // Live: nothing to sign, so nothing is cut, and records renamed on the way are dropped. A device's
        // own standing is kept when it already runs as long.
        Some(row) if row.until > now => {
            let kept = matches!(standing, Standing::Device { until, .. }
                if until >= super::at(row.until));
            if !kept {
                take_standing(&home_lock, home, root, &row.standing)?;
            }
            None
        }
        // Lapsed or absent: signed as a mint signs its own, into a list kept here, which carries the rename.
        // `take_own` writes that list's revocations and the list itself, on a device too, not through the fold.
        _ => {
            root_here.take_own(&home_lock, own, &crate::names::Suggested::read())?;
            renamed
        }
    };
    // Read under the lock: a fold that lands once it is let go is an answer above this number, and is
    // carried after the sync.
    let written = crate::roster::read_held(&home.devices(), pin)
        .map_or(Epoch::UNVERSIONED, |(list, _)| list.epoch());
    drop(home_lock);
    // Read with no dialog, after the restore is done, so it says what is there and asks nothing.
    let touch_id_dead = prompt.health(&locked) == Some(Health::Dead);
    let machine_key_touch_id_alone = crate::identity::touch_id_alone_beside_root(home);
    Ok(Restored {
        root,
        was_device,
        own,
        peers,
        written,
        unlocked: root_here,
        renamed,
        touch_id_dead,
        machine_key_touch_id_alone,
    })
}

/// The copy's key bytes, staged in the home beside `root.key` (as `root.key.tmp.restore`) and proven there to
/// open as this root, so the bytes published are the bytes proven. Dropped unpublished, the stage is removed.
/// A crash after staging leaves it behind: nothing reads that name, the next restore writes over it, and
/// `root forget` sweeps it with the root (every `root.key.tmp.` name is a stage of the root's key).
#[derive(Debug)]
struct Staged {
    path: PathBuf,
}

impl Staged {
    /// Stage `bytes` under the lock and open them as `root` with `passphrase`: `None`, the stage removed,
    /// when they are not a sealed root key, name another root, or do not open.
    ///
    /// # Errors
    ///
    /// The stage could not be written, or the key store could not read it back.
    fn prove(
        home_lock: &HomeWrite,
        home: &Home,
        bytes: &[u8],
        root: NodeId,
        passphrase: &Passphrase,
    ) -> Result<Option<Self>, RootError> {
        let file = KeyFile::root(home).beside(&format!("{KEY_FILE}.tmp.restore"));
        let staged = Self {
            path: file.path().to_path_buf(),
        };
        crate::config::write_private_atomic(home_lock, &staged.path, bytes)
            .map_err(super::io_at(&staged.path))?;
        let opens = match file.load() {
            // An unlock proves the header, and the header names the root.
            Ok(Some(Stored::Locked(locked))) => {
                header_key(&staged.path, &locked).is_ok_and(|key| key == root)
                    && file.unlock(&locked, Unlock::Passphrase(passphrase)).is_ok()
            }
            Ok(Some(Stored::Plain(_)) | None) => false,
            Err(error) if matches!(error.kind(), Kind::Format { .. }) => false,
            // A file this run wrote that cannot be read back is the home failing, not the copy changing.
            Err(error) => return Err(error.into()),
        };
        Ok(opens.then_some(staged))
    }

    /// Rename the stage to `root.key`, durably.
    ///
    /// # Errors
    ///
    /// The rename, or the sync of the home after it, failed.
    fn publish(self, home_lock: &HomeWrite, home: &Home) -> Result<(), RootError> {
        let root_key = home.root_key();
        crate::config::rename_private(home_lock, &self.path, &root_key)
            .map_err(super::io_at(&root_key))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Published, the name is gone already; any other failure leaves a stage the next restore writes over.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The live devices `act` lists, but `own`, in random order.
fn peers(act: &Act, own: VerifyKey) -> Vec<(VerifyKey, String)> {
    let mut peers: Vec<(VerifyKey, String)> = act
        .book
        .rows
        .iter()
        .filter(|row| row.node != own)
        .map(|row| (row.node, format!("me/{}", row.label)))
        .collect();
    peers.shuffle(&mut rand::thread_rng());
    peers
}

impl Restored {
    /// Exchange with your devices through `dial`: the ones the copy lists, then `invited-by`, for 10 s. When
    /// that shows this machine's key revoked, take the root off again, the pin last, and refuse.
    ///
    /// # Errors
    ///
    /// This machine's key is revoked, or a write failed.
    pub async fn sync(self, home: &Home, dial: &impl Dial) -> Result<Synced, RestoreError> {
        let devices = crate::sync::devices(home, self.peers)
            .await
            .map_err(RootError::from)?;
        let replies = crate::sync::round(dial, &devices, Until::Newer, SYNC_BOUND).await;
        let from = replies
            .into_iter()
            .find(|(_, reply)| reply.answer().is_some())
            .map(|(device, _)| device.name);
        let pin = self.root.verify_key().map_err(RootError::from)?;
        if super::own_key_revoked(home, pin)? {
            let _home_lock = HomeWrite::take(home).await.map_err(RootError::from)?;
            for path in [home.root_key(), home.key_cert(), home.root_pub()] {
                remove_file(&path)?;
            }
            return Err(RestoreError::RevokedOwnKey);
        }
        let held = crate::roster::read_held(&home.devices(), pin);
        // An answer above the restore's own number replaced `devices` with a list that may not carry this
        // machine's row. The row step runs again on that list's records, never a union with the replaced cut
        // (a union would take a name the newer list gave another key, and revoke this machine), and the cut
        // goes to your devices. At or below, the list here is the restore's own, and nothing is cut.
        // The restore's own cut, and a rename in it, stand only while no answer replaced it.
        let Some((newer, _)) = held.filter(|(held, _)| held.epoch() > self.written) else {
            return Ok(Synced {
                from,
                renamed: self.renamed,
            });
        };
        let mut root = self.unlocked;
        root.act = Act::new(home, self.root, None, Some(&newer), Some(self.own));
        let renamed = root.act.bring_forward(&mut io::sink())?;
        root.carry_own()?;
        let committed = root.commit_to(&mut io::sink()).await?;
        if committed.number > newer.epoch() {
            let _reach = committed.offer(dial).await;
        }
        Ok(Synced { from, renamed })
    }
}
