//! `swoosh key`: print this machine's key, making it first in a home with none.
//!
//! The key is read from its file's header, so a locked one is never unlocked. It goes to stdout alone, and the
//! lines that say one was made go to stderr, never to the terminal itself, so a runner or a login agent gets
//! them.

use clap::Args;
use swoosh::home::Home;
use swoosh::identity::{HalfMadeRoot, InviteMark, Made};
use swoosh::touch::TouchHere;

use crate::commands::lock;
use crate::screen::{Block, Paint, Screen};

/// Show this machine's key, making it first if there is none.
#[derive(Debug, Args)]
pub struct KeyCmd {}

impl KeyCmd {
    /// Print the key on stdout, and what was made on stderr.
    pub async fn run(self, home: &Home) -> eyre::Result<()> {
        self.show(
            home,
            lock_here(),
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )
        .await
    }

    /// [`run`](Self::run), the key on `out` and the made lines on `err`.
    pub(crate) async fn show(
        self,
        home: &Home,
        here: TouchHere,
        out: &mut impl Paint,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        let read = swoosh::identity::find_or_make(home, HalfMadeRoot::Refused).await?;
        let invited = InviteMark::carried(home, read.key()).await.is_some();
        made(read.made(), here, err);
        writeln!(out, "{}", read.key())?;
        out.flush()?;
        // A key that came in an invite says so under it, on stderr, so the key still goes to contacts alone on
        // stdout. Dropped like the made lines: the key is printed by then.
        if invited {
            let [came, may_hold] = swoosh::standing::FROM_AN_INVITE;
            let _ = Screen::default()
                .block(
                    Block::default()
                        .text(came.to_owned())
                        .text(may_hold.to_owned()),
                )
                .write(err);
        }
        Ok(())
    }
}

/// Whether the step the [`made`] lines name can be Touch ID. A person runs it later, so a run with no terminal
/// still names Touch ID, and one over ssh does not, where Touch ID cannot be set.
pub(crate) fn lock_here() -> TouchHere {
    TouchHere::of(
        cfg!(target_os = "macos"),
        swoosh::touch::over_ssh(|name| std::env::var_os(name)),
        || true,
    )
}

/// The line that says this run made this machine's key, before anything locks it.
pub(crate) const MADE: &str = "Made this machine's key, with no lock.";

/// Say on `err` that this run made this machine's key, how to lock it `here`, and a blank line, so the verb's own
/// screen stands apart; nothing where it made none. Said as soon as the key is made, so a verb that then fails has
/// said it, and by `serve --quiet` too: it happens once in a home's life. A failed write is dropped: the key is
/// made by then, and a stderr nobody reads must not stop the verb that made it.
pub(crate) fn made(key: Option<&Made>, here: TouchHere, err: &mut impl Paint) {
    let Some(Made { failed, .. }) = key else {
        return;
    };
    let block = Block::default().text(MADE.to_owned());
    let block = match here {
        TouchHere::Here => block
            .text("To lock it with Touch ID:".to_owned())
            .command(lock::ADD_TOUCH_ID.to_owned()),
        TouchHere::OverSsh(_) | TouchHere::NoEnclave | TouchHere::NoTerminal => block
            .text("To lock it with a passphrase:".to_owned())
            .command(lock::ADD_PASSPHRASE.to_owned()),
    };
    let _ = Screen::default()
        .block(block)
        .block(lock::failure(failed.as_deref()))
        .write(err);
    let _ = writeln!(err);
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod key_tests;
