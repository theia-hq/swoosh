//! `swoosh root restore <dir>`: put your root on this machine from a copy.
//!
//! Two steps, like `join`: every check, the passphrase and the writes run here, before any transport is
//! bound ([`RestoreCmd::run_local`]), so a refusal binds nothing; then [`RestoreSync`] binds one to exchange
//! with your devices, which brings the restored root up to date, and prints what happened.

use std::io::Write;
use std::path::PathBuf;

use clap::Args;
use swoosh::home::Home;
use swoosh::passphrase::{Asked, Prompt, Terminal};
use swoosh::root::Restored;
use swoosh::sync::Dial;
use swoosh::touch::{Lines, WARNING};
use swoosh::transport::ReachArgs;

use crate::commands::key;
use crate::screen::Paint;

/// put your root on this machine from a copy
#[derive(Debug, Args)]
pub struct RestoreCmd {
    /// The copy's own directory, which root backup made
    #[arg(value_name = "dir")]
    pub(crate) dir: PathBuf,
    #[command(flatten)]
    pub(crate) reach: ReachArgs,
}

impl RestoreCmd {
    /// Check, ask and write, at the terminal: the exchange to run next, or the refusal.
    pub async fn run_local(self, home: &Home) -> eyre::Result<RestoreSync> {
        self.restore(home, &mut Terminal, &mut std::io::stderr())
            .await
    }

    pub(crate) async fn restore(
        self,
        home: &Home,
        prompt: &mut impl Prompt,
        err: &mut impl Paint,
    ) -> eyre::Result<RestoreSync> {
        let mut made = None;
        let restored = swoosh::root::restore(home, &self.dir, prompt, &mut made).await;
        // Before a failure is returned, so a restore that made the key and then failed has said it.
        key::made(made.as_ref(), key::lock_here(), err);
        Ok(RestoreSync {
            restored: restored?,
            reach: self.reach,
        })
    }
}

/// The exchange after a restore, with your devices: it binds a transport.
#[derive(Debug)]
pub struct RestoreSync {
    restored: Restored,
    reach: ReachArgs,
}

impl RestoreSync {
    /// Exchange through `dial`, then say what was restored and from where.
    pub(crate) async fn finish(
        self,
        home: &Home,
        dial: &impl Dial,
        err: &mut impl Write,
    ) -> eyre::Result<()> {
        let (root, was_device) = (self.restored.root, self.restored.was_device);
        let touch_id_dead = self.restored.touch_id_dead;
        let machine_key_touch_id_alone = self.restored.machine_key_touch_id_alone;
        let synced = self.restored.sync(home, dial).await?;
        let short = swoosh::credential::short(&root);
        match &synced.from {
            Some(from) => write!(
                err,
                "Restored root:{short} on this machine.\nIt was brought up to date from {from}."
            )?,
            None => write!(
                err,
                "Restored root:{short} on this machine.\nNo device answered.\nYour other devices learn of this \
                 machine the next time you use your root."
            )?,
        }
        // A rename follows whichever line printed, on lines of its own.
        writeln!(err)?;
        if let Some(renamed) = &synced.renamed {
            writeln!(err, "{renamed}")?;
        }
        if !was_device {
            writeln!(
                err,
                "A copy of your root, locked with its passphrase, is wherever the lost copy is.\nA strong \
                 passphrase holds; a weak or seen one does not.\nTo read how to replace your root:\n  swoosh \
                 revoke --help"
            )?;
        }
        // The copy's bytes are kept whole, a lock that does not open here included; these say what to do.
        // A dead lock gets the line every use of it says, check on an added fingerprint and all: the command
        // it names sets a lock that opens under every finger enrolled now.
        if touch_id_dead {
            let file = swoosh::key_file::KeyFile::root(home);
            writeln!(
                err,
                "{}{}",
                WARNING,
                Lines::of(Asked::Root, &file, true).dead()
            )?;
        }
        if machine_key_touch_id_alone {
            writeln!(err, "{}", swoosh::identity::TOUCH_ID_ALONE_BESIDE_ROOT)?;
        }
        Ok(())
    }
}

impl swoosh::reaching::Reaching for RestoreSync {
    fn reach_args(&self) -> &ReachArgs {
        &self.reach
    }

    /// The exchange dials your devices itself.
    fn dialed(&self) -> Option<&swoosh::peer::Peer> {
        None
    }

    fn identity(&self) -> swoosh::identity::Identity {
        self.bind_role().identity()
    }

    /// Dialing, as this machine: each device's gate admits it by the standing the restore just wrote.
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(swoosh::credential::Credential::Family {
            present: None,
        })
    }
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod restore_tests;
