//! `swoosh root lock [<method>] [<dir>] [--remove]`: show your root's locks, or change its passphrase, or add
//! or remove its `touch-id` lock, on this machine or in a copy.
//!
//! Bare, and with a directory alone, it only reads ([`swoosh::root::locks`]): `lock`'s screen over the root's
//! locks, on stdout, with no prompt, no `home.lock` and nothing written. It runs the checks a change runs on
//! where the root is, and nothing opens the file, so a copy's header is shown as the file states it. Naming a
//! method changes that lock: it rewrites `root.key` only
//! ([`swoosh::root::lock`], [`swoosh::root::lock_touch_id`]), and nothing is signed or synced. Other copies
//! keep their locks. `touch-id` is a value on a macOS build only, and the passphrase is never removed: it is
//! how every copy opens on another machine.
//!
//! Both arguments are optional, so a lone word is told apart by its shape: a method's name is a method, and a
//! directory holds a `/` (or is `.` or `..`). A word that is neither is refused with the fix, so a mistyped
//! method is never taken for a directory.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use keystore::{Health, Method};
use swoosh::escape::{EscapedComplete, command_path, peer_cell, room, typed_path_rows};
use swoosh::home::Home;
use swoosh::identity::Locks;
use swoosh::passphrase::{Prompt, Terminal};
use swoosh::root::{Relocked, TouchIdChange};

use crate::commands::lock::{Enclave, ROW_COLUMN, rows, steps};
use crate::screen::{Block, Cell, Paint, Screen};

/// show or change your root's locks, here or in <dir>
#[derive(Debug, Args)]
pub struct RootLockCmd {
    // `touch-id` is a method on a macOS build only, so the help names it there only.
    #[cfg_attr(
        target_os = "macos",
        doc = "Passphrase or touch-id to change; a copy's directory to show"
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Passphrase to change; a copy's directory to show"
    )]
    #[arg(value_name = "method", value_parser = first)]
    pub(crate) first: Option<First>,
    /// The copy to show or change; without it, your root here
    #[arg(value_name = "dir")]
    pub(crate) dir: Option<PathBuf>,
    /// Take this lock off
    // A bare `--remove` names no lock to take off, so it is clap's own usage error, never a guess.
    #[arg(long, requires = "first")]
    pub(crate) remove: bool,
}

/// The first argument, by its shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum First {
    /// A method's name.
    Method(Method),
    /// A copy's own directory.
    Dir(PathBuf),
}

/// What the arguments, read together, ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Act<'a> {
    /// Show the locks of the root kept here, or of the copy in the directory: no method is named.
    Read(Option<&'a Path>),
    /// Change the lock named, here or in the copy.
    Change(Method, Option<&'a Path>),
}

/// The methods `root lock` takes, by name: the passphrase everywhere, `touch-id` on a macOS build.
fn method(word: &str) -> Option<Method> {
    match word {
        "passphrase" => Some(Method::Passphrase),
        #[cfg(target_os = "macos")]
        "touch-id" => Some(Method::TouchId),
        _ => None,
    }
}

/// A first word that is no method and no directory, refused at parse. A type of its own, so `main` prints its
/// lines whole, under `root lock`'s usage, rather than in clap's `invalid value` frame.
#[derive(Debug, thiserror::Error)]
pub(crate) enum NotAMethod {
    /// A word with no `/`, meant as a directory: its row escapes it and cuts it to the row's room, and the fix
    /// names it as a directory, quoted where a shell needs it, so it runs as pasted.
    #[error(
        "not a lock method\n  word   {}\n  A directory needs a /.\n  Put a / in it:\n    swoosh root lock {}",
        peer_cell(.0, room("  word   ".len())),
        command_path(&Path::new(".").join(.0))
    )]
    NoSlash(String),
    /// `touch-id` on a build with no enclave: a method elsewhere, never sent to a directory.
    #[cfg(not(target_os = "macos"))]
    #[error("touch-id is a lock on macOS only")]
    MacOnly,
}

/// Parse the first argument: a method, or a directory, which holds a `/`.
fn first(word: &str) -> Result<First, NotAMethod> {
    if let Some(method) = method(word) {
        return Ok(First::Method(method));
    }
    #[cfg(not(target_os = "macos"))]
    if word == "touch-id" {
        return Err(NotAMethod::MacOnly);
    }
    if word.contains('/') || word == "." || word == ".." {
        return Ok(First::Dir(PathBuf::from(word)));
    }
    Err(NotAMethod::NoSlash(word.to_owned()))
}

/// The command a usage error names to put the method before a `<dir>`: one this build takes, so it runs here.
#[cfg(target_os = "macos")]
const NAME_FIRST: &str = "swoosh root lock touch-id <dir>";
#[cfg(not(target_os = "macos"))]
const NAME_FIRST: &str = "swoosh root lock passphrase <dir>";

/// A usage error found once the arguments are read together, as clap would print it: exit 2.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Usage(pub String);

/// The refusal of `root lock passphrase --remove`: the passphrase is the one lock that opens every copy.
pub(crate) const KEEPS_PASSPHRASE: &str =
    "your root always keeps its passphrase: it is how every copy opens on another machine";

impl RootLockCmd {
    /// Show the locks on stdout, or change one at the terminal, saying what changed on stderr.
    pub async fn run(self, home: &Home) -> eyre::Result<()> {
        self.lock(
            home,
            &mut Terminal,
            &mut anstream::stdout(),
            &mut io::stderr(),
        )
        .await
    }

    /// What the arguments ask for, read together.
    fn target(&self) -> Result<Act<'_>, Usage> {
        let act = match (&self.first, &self.dir) {
            (None, dir) => Act::Read(dir.as_deref()),
            (Some(First::Method(method)), dir) => Act::Change(*method, dir.as_deref()),
            (Some(First::Dir(dir)), None) => Act::Read(Some(dir.as_path())),
            (Some(First::Dir(dir)), Some(_)) => {
                // The directory as typed, whole, so the person sees what was read as the method.
                return Err(Usage(format!(
                    "not a lock method\n{}\n  Name the method first:\n    {NAME_FIRST}",
                    typed_path_rows("  word   ".len(), &[("word", dir)])
                )));
            }
        };
        // `--remove` takes off the lock it names. With a directory alone it names none, and the one lock a root
        // always has is the passphrase, which it always keeps.
        match act {
            Act::Read(_) | Act::Change(Method::Passphrase, _) if self.remove => {
                Err(Usage(KEEPS_PASSPHRASE.to_owned()))
            }
            act => Ok(act),
        }
    }

    pub(crate) async fn lock(
        self,
        home: &Home,
        prompt: &mut impl Prompt,
        out: &mut impl Paint,
        err: &mut impl Write,
    ) -> eyre::Result<()> {
        let (method, dir) = match self.target()? {
            Act::Read(dir) => return show(home, dir, prompt, out).await,
            Act::Change(method, dir) => (method, dir),
        };
        let here = |relocked: Relocked| matches!(relocked, Relocked::Here) || dir.is_none();
        match method {
            Method::Passphrase => {
                let relocked = swoosh::root::lock(home, dir, prompt).await?;
                match dir {
                    Some(dir) if !here(relocked) => writeln!(
                        err,
                        "Changed your root's passphrase in:\n  {}\nOther copies keep the old one.",
                        EscapedComplete(&dir.to_string_lossy())
                    )?,
                    _ => writeln!(
                        err,
                        "Changed your root's passphrase on this machine.\nOther copies keep the old one."
                    )?,
                }
            }
            Method::TouchId => {
                let (relocked, change) =
                    swoosh::root::lock_touch_id(home, dir, self.remove, prompt).await?;
                match dir {
                    // A copy's path is whole on its own line, never cut, since the person may copy it.
                    Some(dir) if !here(relocked) => {
                        let path = EscapedComplete(&dir.to_string_lossy()).to_string();
                        match change {
                            TouchIdChange::Added => writeln!(
                                err,
                                "Added touch-id to the copy of your root in:\n  {path}\nIt opens on this Mac, beside its passphrase."
                            )?,
                            TouchIdChange::Removed => writeln!(
                                err,
                                "Removed touch-id from the copy of your root in:\n  {path}\nIt now opens with its passphrase only."
                            )?,
                            TouchIdChange::NoTouchId => writeln!(
                                err,
                                "No touch-id on the copy of your root in:\n  {path}\nNothing was changed."
                            )?,
                        }
                    }
                    _ => match change {
                        TouchIdChange::Added => writeln!(
                            err,
                            "added touch-id to your root on this Mac, beside its passphrase."
                        )?,
                        TouchIdChange::Removed => writeln!(
                            err,
                            "removed touch-id from your root, which now opens with its passphrase only."
                        )?,
                        TouchIdChange::NoTouchId => {
                            writeln!(err, "your root has no touch-id; nothing was changed.")?;
                        }
                    },
                }
            }
        }
        Ok(())
    }
}

/// The read: the root's locks and the steps that change them, on `out`, exit 0. Read from the key file's
/// header with `prompt` borrowed shared, so nothing is asked or touched, and no `home.lock` is taken. A root
/// a change would refuse, or no root at all, refuses in the change's words, exit 1: unlike bare `lock`, the
/// read has no step that makes one.
async fn show(
    home: &Home,
    dir: Option<&Path>,
    prompt: &impl Prompt,
    out: &mut impl Paint,
) -> eyre::Result<()> {
    let (relocked, locks) = swoosh::root::locks(home, dir, prompt).await?;
    let place = match (relocked, dir) {
        // Whole, never cut: the row stacks where it does not fit beside its label.
        (Relocked::Copy, Some(dir)) => Place::Copy {
            row: EscapedComplete(&dir.to_string_lossy()).to_string(),
            typed: command_path(dir),
        },
        _ => Place::Kept,
    };
    read(locks, &place, Enclave::BUILT).write(out)?;
    Ok(())
}

/// Which root the read shows: the one kept here, or a copy, by its row and as a command names it.
enum Place {
    /// The root kept on this machine.
    Kept,
    /// The copy in a directory: the directory as its row shows it, and as a command names it.
    Copy { row: String, typed: String },
}

/// The commands the read's steps name, each a change: bare `root lock` is the read itself.
const CHANGE_PASSPHRASE: &str = "swoosh root lock passphrase";
const ADD_TOUCH_ID: &str = "swoosh root lock touch-id";
const REMOVE_TOUCH_ID: &str = "swoosh root lock touch-id --remove";

/// The read's screen for a root whose locks are `locks`, at `place`: the first sentence, `lock`'s `locks`
/// rows, then the steps, each a change this state would not refuse. A root always keeps its passphrase, so
/// a Touch ID lock reads as beside it, and the passphrase can always be changed, so that step closes every
/// screen. A build with no enclave cannot read Touch ID, so it reads as set on another Mac: no step names it.
fn read(locks: Locks, place: &Place, enclave: Enclave) -> Screen<'_> {
    let touch_id = match locks {
        Locks::None | Locks::Passphrase => None,
        Locks::TouchId(health) | Locks::Both(health) => Some(match enclave {
            Enclave::Here => health,
            Enclave::Absent => None,
        }),
    };
    let either = touch_id == Some(Some(Health::Live));
    let title = match place {
        Place::Kept => Block::titled(if either {
            "Your root opens with Touch ID or a passphrase."
        } else {
            "Your root opens with a passphrase."
        }),
        Place::Copy { row, .. } => Block::titled(if either {
            "The copy's key file says it opens with Touch ID or a passphrase."
        } else {
            "The copy's key file says it opens with a passphrase."
        })
        .column(ROW_COLUMN)
        .row([Cell::Word("copy"), Cell::Escaped(row)]),
    };
    let command = |step: &str| match place {
        Place::Kept => step.to_owned(),
        Place::Copy { typed, .. } => format!("{step} {typed}"),
    };
    let touch_id_step = match (touch_id, enclave) {
        (None, Enclave::Here) => steps(
            "To add Touch ID beside the passphrase:",
            &[command(ADD_TOUCH_ID)],
        ),
        // Set on another Mac, or unread on a build with no enclave: as in `lock`'s read, no Touch ID step.
        (None, Enclave::Absent) | (Some(None), _) => Block::default(),
        (Some(Some(_)), _) => steps("To take Touch ID off:", &[command(REMOVE_TOUCH_ID)]),
    };
    let rows = rows(touch_id.map_or(Locks::Passphrase, Locks::Both), enclave);
    Screen::default()
        .block(title)
        .block(rows)
        .block(touch_id_step)
        .block(steps(
            "To change the passphrase:",
            &[command(CHANGE_PASSPHRASE)],
        ))
}

#[cfg(test)]
#[path = "lock_tests.rs"]
mod lock_tests;
