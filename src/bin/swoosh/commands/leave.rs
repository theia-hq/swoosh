//! `swoosh leave [--new-key]`: stop being one of your devices, and with `--new-key` also give this machine
//! a new key.
//!
//! `leave` removes this machine's standing, its copy of your devices' list, and the pin, the pin last
//! ([`swoosh::joining::leave`]). It keeps every revocation this machine learned, and refuses where your
//! root is kept. `--new-key` replaces the key too, keeping the old key and its links aside; it refuses while
//! `serve` runs, since a running `serve` is this machine's old key. On a machine that is no root's device
//! it only replaces the key, and refuses where there is none: `key` makes a first one.
//!
//! A key that came in an invite ([`InviteMark`]) may be held by whoever made the invite, so plain `leave` sets
//! it aside once the root is left, with no key in its place and nothing asked. A running `serve` is that key:
//! the root is left at once, and the key after `swoosh stop` and a second `leave`. A mark that cannot be read
//! marks any key, so it is set aside beside the key it marked.

use std::io::{self, Write};
use std::time::SystemTime;

use bifrost::NodeId;
use clap::Args;
use swoosh::escape::EscapedPath;
use swoosh::home::{Home, HomeWrite, ServeLock, ServeLockError};
use swoosh::identity::InviteMark;
use swoosh::passphrase::{Prompt, Terminal};
use swoosh::root::Date;
use swoosh::standing::{Standing, StandingError};

use crate::screen::{Block, Cell, Screen};

/// Stop being one of your devices. `--new-key` also gives this machine a new key.
#[derive(Debug, Args)]
#[command(
    after_long_help = "A server you reach only through swoosh needs its console after\n\
                       leave --new-key, unless it first issued you a link.\n\
                       To issue one, run this on that server:\n\
                       \x20 swoosh share ssh <your key>"
)]
pub struct LeaveCmd {
    /// Also give this machine a new key
    #[arg(long = "new-key")]
    pub new_key: bool,
}

/// The refusal of a key that came in an invite while a `serve` runs as it, once the root is left.
const KEY_IN_USE: &str = "this machine's key is still in use by swoosh serve\n  This machine's key came in an \
                          invite.\n  To set it aside:\n    swoosh stop\n  Then:\n    swoosh leave";

/// The refusal of `--new-key` on a machine that is no root's device and has no key to replace.
const NO_KEY: &str = "this machine has no key to replace\n  To make one:\n    swoosh key";

/// What became of a key that came in an invite, as plain `leave` left.
enum Aside {
    /// Set aside, kept at this path.
    Kept(std::path::PathBuf),
    /// Kept in place: a `serve` runs as it.
    Serving,
}

/// A key that came in an invite, before the root is left: free to set aside, or the key a `serve` runs as.
enum ToSetAside {
    /// No `serve` runs, and none starts while this is held.
    Free(ServeLock),
    /// A `serve` runs as it.
    Serving,
}

/// What this machine was before it left.
enum Was {
    /// A device of `root` until `until`.
    Device { root: NodeId, until: u64 },
    /// A home whose records disagreed, trusting `root` if its pin could be read.
    Damaged { root: Option<NodeId> },
    /// No root's device.
    Unpinned,
}

impl LeaveCmd {
    /// Leave, on the real terminal and clock, printing the new key on stdout.
    pub async fn run(self, home: &Home) -> eyre::Result<()> {
        self.leave(
            home,
            &mut Terminal,
            SystemTime::now(),
            &mut io::stdout(),
            &mut io::stderr(),
        )
        .await
    }

    pub(crate) async fn leave(
        &self,
        home: &Home,
        prompt: &mut impl Prompt,
        now: SystemTime,
        out: &mut impl Write,
        err: &mut impl Write,
    ) -> eyre::Result<()> {
        let was = match Standing::read(home).await {
            Ok(standing) => match standing {
                Standing::Device { pin, until } => Was::Device {
                    root: pin,
                    until: unix(until),
                },
                // `--new-key` replaces a key and never makes a first one, which is `key`'s: refused before any
                // lock file is taken.
                Standing::Unpinned if self.new_key => match swoosh::identity::peek(home)? {
                    Some(_) => Was::Unpinned,
                    None => eyre::bail!("{NO_KEY}"),
                },
                Standing::Unpinned => eyre::bail!("this machine is not one of your devices"),
                Standing::HoldsRoot { .. } => eyre::bail!("{}", swoosh::root::KEPT_HERE),
                Standing::InterruptedMint { .. } => {
                    eyre::bail!(swoosh::standing::UNFINISHED_MINT)
                }
            },
            Err(StandingError::Damaged(_)) => Was::Damaged {
                root: swoosh::config::load_signet(home).await.ok().flatten(),
            },
            // `--new-key` sets this machine's key aside and never needs its identity, so a key file damaged
            // past use is a damaged home to it. A root kept here is still never left, and plain `leave` keeps
            // refusing.
            Err(StandingError::UnusableKey(_)) if self.new_key => {
                if home.keeps_root()? {
                    eyre::bail!("{}", swoosh::root::KEPT_HERE);
                }
                Was::Damaged {
                    root: swoosh::config::load_signet(home).await.ok().flatten(),
                }
            }
            Err(other) => return Err(other.into()),
        };

        // Taken once the standing is read, so a refusal of the standing leaves no lock file behind. Taken
        // without waiting and held to the end, `serve.lock` rules out a running `serve`. The new key is
        // staged before anything is left, so a passphrase that is not chosen leaves the home as it was.
        let (_serve_lock, new_key) = if self.new_key {
            let serve_lock = {
                let home_lock = HomeWrite::take(home).await?;
                ServeLock::take(&home_lock, home)?
            };
            (
                Some(serve_lock),
                Some(swoosh::identity::NewKey::stage(home, prompt)?),
            )
        } else {
            (None, None)
        };
        let serving = !self.new_key && swoosh::home::serve_running(home).await;
        let home_lock = HomeWrite::take(home).await?;
        still(&home_lock, home, &was).await?;
        let name = match was {
            Was::Device { .. } => own_name(home).await,
            Was::Damaged { .. } | Was::Unpinned => None,
        };
        let day = Date(unix(now)).iso();
        // Read before the first write, so a key or a mark that does not read stops `leave` with the home as it was:
        // a key that came in an invite goes once the root has, and `--new-key` replaces it anyway. A mark that cannot
        // be read marks any key here, and goes with the key set aside or replaced.
        let unreadable_mark = InviteMark::unreadable(home).await;
        let from_invite = match new_key {
            Some(_) => None,
            None => match swoosh::identity::peek(home)? {
                Some(own) => InviteMark::carried(home, own).await,
                None => None,
            },
        };
        // `serve.lock` too, so the only error once the pin is gone is a failed rename. A running `serve` is the key.
        let to_set_aside = match from_invite {
            Some(_) => Some(match ServeLock::take(&home_lock, home) {
                Ok(serve_lock) => ToSetAside::Free(serve_lock),
                Err(ServeLockError::Held) => ToSetAside::Serving,
                Err(other) => return Err(other.into()),
            }),
            None => None,
        };
        if !matches!(was, Was::Unpinned) {
            swoosh::joining::leave(&home_lock, home)?;
        }
        // The pin is gone first, so a running `serve` stops admitting under it at once.
        let aside =
            match to_set_aside {
                Some(ToSetAside::Free(serve_lock)) => Some(Aside::Kept(
                    swoosh::identity::set_aside(&serve_lock, &home_lock, home, &day)?,
                )),
                Some(ToSetAside::Serving) => Some(Aside::Serving),
                None => None,
            };
        // With the key it marked, or alone where no key is here; never beside a key a `serve` still runs as.
        if unreadable_mark && new_key.is_none() && !matches!(aside, Some(Aside::Serving)) {
            InviteMark::set_aside(&home_lock, home, &day)?;
        }
        let left = match was {
            Was::Device { root, .. } | Was::Damaged { root: Some(root) } => Some(root),
            Was::Damaged { root: None } | Was::Unpinned => None,
        };
        // The lines borrow these, so they outlive the screen.
        let (key, kept);
        let mut screen = Screen::default();
        if let Some(root) = left {
            // The left root's key on its own line, then what a running `serve` cut under it, so `that root`
            // has its referent; then where your root still lists this machine, with the revoke that ends it.
            key = format!("root:{root}");
            screen = screen.block(
                Block::default()
                    .text("This machine no longer trusts this root:".to_owned())
                    .row([Cell::Token(&key)]),
            );
            if serving {
                screen = screen.block(super::join::sessions_end());
            }
            if let Was::Device { until, .. } = &was {
                // Every device that leaves is still on the root's list, named or not, so the block always
                // prints. A device that never synced holds no verified list, and the revoke reads `<name>`
                // for the person to fill in: never the invite's unsigned name, which may be another device's.
                let name = name.as_deref().unwrap_or("<name>");
                screen = screen.block(
                    Block::default()
                        .text(match Date(*until).left(unix(now)) {
                            Some(left) => format!(
                                "Your root still lists this machine as me/{name}, ending in {left}."
                            ),
                            None => format!(
                                "Your root still lists this machine as me/{name} until {}.",
                                Date(*until)
                            ),
                        })
                        .text("To revoke it, run this where your root is kept:".to_owned())
                        .command(format!("swoosh revoke me/{name}")),
                );
            }
        }
        // Where the key is kept, then what no longer works under it. Links stay in the home: they work again
        // only under this same key.
        if let Some(Aside::Kept(path)) = &aside {
            kept = EscapedPath(path).to_string();
            screen = screen
                .block(
                    Block::default()
                        .text(
                            "This machine's key came in an invite, so it was set aside.".to_owned(),
                        )
                        .text("The key is kept at:".to_owned())
                        .row([Cell::Escaped(&kept)]),
                )
                .block(
                    Block::default()
                        .text("Links made with that key stop working.".to_owned())
                        .text("Contacts that saved it need this machine's new key.".to_owned()),
                );
        }
        let mut printed = Vec::new();
        screen.write(&mut printed)?;
        err.write_all(&printed)?;
        if let Some(Aside::Serving) = aside {
            eyre::bail!("{KEY_IN_USE}");
        }

        if let Some(new_key) = new_key {
            let replaced = new_key.put(&home_lock, home, &day)?;
            // The new key is unmarked once a mark that marked any key is gone; one that reads names the old key.
            if unreadable_mark {
                InviteMark::set_aside(&home_lock, home, &day)?;
            }
            writeln!(out, "{}", replaced.key)?;
            out.flush()?;
            // The path alone on its row, as the root's key is above it. A damaged home can have had no old key,
            // and so no link made under one.
            let kept = replaced
                .kept
                .as_deref()
                .map(|kept| EscapedPath(kept).to_string());
            let mut after = Screen::default();
            if let Some(kept) = &kept {
                after = after.block(
                    Block::default()
                        .text("The old key is kept at:".to_owned())
                        .row([Cell::Escaped(kept)])
                        .text("Links made with the old key stop working.".to_owned()),
                );
            }
            if matches!(was, Was::Device { .. }) {
                after = after.block(
                    Block::default().text(
                        "Give the new key to the machine that keeps your root to invite it again."
                            .to_owned(),
                    ),
                );
            }
            let mut lines = Vec::new();
            after.write(&mut lines)?;
            // A blank line from the root's blocks, as between any two blocks.
            if !printed.is_empty() && !lines.is_empty() {
                writeln!(err)?;
            }
            err.write_all(&lines)?;
        }
        Ok(())
    }
}

/// Refuse, under `home.lock`, when this machine's standing is no longer `was`, the one read before the
/// lock: a `join`, a mint or another `leave` ran meanwhile, during the new key's prompt or before it.
async fn still(_home_lock: &HomeWrite, home: &Home, was: &Was) -> eyre::Result<()> {
    let holds = match Standing::read(home).await {
        Ok(standing) => match (was, standing) {
            (Was::Device { root, .. }, Standing::Device { pin, .. }) => *root == pin,
            (Was::Unpinned, Standing::Unpinned) => true,
            _ => false,
        },
        Err(StandingError::Damaged(_) | StandingError::UnusableKey(_)) => {
            matches!(was, Was::Damaged { .. })
        }
        Err(other) => return Err(other.into()),
    };
    if !holds {
        eyre::bail!("{}", swoosh::standing::CHANGED);
    }
    Ok(())
}

/// This machine's name among your devices, when it has one.
async fn own_name(home: &Home) -> Option<String> {
    swoosh::renewal::own_label(home)
        .await
        .map(|label| label.to_string())
}

/// `when` in unix seconds.
fn unix(when: SystemTime) -> u64 {
    when.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
#[path = "leave_tests.rs"]
pub(crate) mod leave_tests;
