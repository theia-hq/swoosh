//! `swoosh root backup <dir>`: copy your root to a new directory.
//!
//! The copy is your root's two files, locked as they are stored, so nothing is asked and nothing is
//! unlocked ([`swoosh::root::backup`]). Your root stays on this machine; `root forget <dir>` takes it off once
//! the copy is checked.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use swoosh::escape::{command_path, path_cell};
use swoosh::home::Home;
use swoosh::root::Copied;

/// copy your root to a new directory
#[derive(Debug, Args)]
pub struct BackupCmd {
    /// The directory to copy your root into
    #[arg(value_name = "dir")]
    pub(crate) dir: PathBuf,
}

impl BackupCmd {
    /// Copy, then say where the root is now, and when a key the copy held was replaced.
    pub async fn run(self, home: &Home) -> eyre::Result<()> {
        self.backup(home, &mut io::stderr()).await
    }

    pub(crate) async fn backup(self, home: &Home, err: &mut impl Write) -> eyre::Result<()> {
        let copied = swoosh::root::backup(home, &self.dir).await?;
        err.write_all(said(&self.dir, copied).as_bytes())?;
        Ok(())
    }
}

/// What a backup into `dir` says: where the root is now, and, when a key the copy held was replaced by this
/// machine's, whatever locked it, a warning, never silence.
pub(super) fn said(dir: &Path, copied: Copied) -> String {
    // The directory as its row shows it, escaped and cut to the row's room; as a command names it, so the
    // command runs as pasted.
    let (row, typed) = (path_cell(dir), command_path(dir));
    let lines = format!(
        "Copied your root.\n  copy   {row}\nYour root is still on this machine.\nTo take it off:\n  swoosh root \
         forget {typed}\n"
    );
    match copied {
        Copied::Replaced => format!(
            "{lines}warning: the copy was locked differently or damaged, so it was replaced\n  copy   {row}\n  It \
             now opens with your root's passphrase on this machine.\n  If you gave the copy its own passphrase, \
             set it again:\n    swoosh root lock passphrase {typed}\n"
        ),
        Copied::New | Copied::Kept => lines,
    }
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod backup_tests;
