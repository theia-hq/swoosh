//! `swoosh key`: print this machine's key, making it first in a home with none.
//!
//! The key is read from its file's header, so a locked one is never unlocked. It goes to stdout alone, and the
//! lines that say one was made go to stderr, never to the terminal itself, so a runner or a login agent gets
//! them.

use clap::Args;
use swoosh::home::Home;
use swoosh::identity::{HalfMadeRoot, Inspected, MayMake};

use crate::commands::lock::{self, Enclave};
use crate::screen::{Block, Paint, Screen};

/// Show this machine's key, making it first if there is none.
#[derive(Debug, Args)]
pub struct KeyCmd {}

impl KeyCmd {
    /// Print the key on stdout, and what was made on stderr.
    pub async fn run(self, home: &Home) -> eyre::Result<()> {
        self.show(home, &mut std::io::stdout(), &mut std::io::stderr())
            .await
    }

    /// [`run`](Self::run), the key on `out` and the made lines on `err`.
    pub(crate) async fn show(
        self,
        home: &Home,
        out: &mut impl Paint,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        let read = match swoosh::identity::peek(home)? {
            Some(key) => Inspected::Found(key),
            None => {
                let may = MayMake::read(home, HalfMadeRoot::Refused).await?;
                swoosh::identity::make(home, may)?
            }
        };
        made(&read, Enclave::BUILT, err);
        writeln!(out, "{}", read.key())?;
        out.flush()?;
        Ok(())
    }
}

/// Say on `err` that `read` made this machine's key, how to lock it, and a blank line, so the verb's own screen
/// stands apart; nothing where the key was found. A failed write is dropped: the key is made by then, and a
/// stderr nobody reads must not stop the verb that made it.
pub(crate) fn made(read: &Inspected, enclave: Enclave, err: &mut impl Paint) {
    let Inspected::Made { failed, .. } = read else {
        return;
    };
    let block = Block::default().text("Made this machine's key, with no lock.".to_owned());
    let block = match enclave {
        Enclave::Here => block
            .text("To lock it with Touch ID:".to_owned())
            .command(lock::ADD_TOUCH_ID.to_owned()),
        Enclave::Absent => block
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
