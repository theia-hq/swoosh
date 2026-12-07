//! `swoosh sync`: bring your device list up to date with your other devices, both ways.
//!
//! It exchanges with every live device of your root ([`swoosh::sync`]), one at a time, each within 5 s
//! and all within 20 s, and asks every one: it takes a newer list from any that has one and gives the
//! newest to any that lacks it, asking again any device it had asked before a take. It prints one report on stdout. It takes no argument, and runs only on a device of a
//! root, one that holds it or not. When your devices refuse this machine because its standing has ended
//! or was revoked here, it picks up its renewal from one of them ([`swoosh::renewal`]), says so, and
//! exchanges again. Then it asks each saved machine of a person with no root saved which root vouches for
//! it, and offers that root once per person ([`swoosh::learn`]).

use core::time::Duration;
use std::io::Write;

use clap::Args;
use swoosh::contacts::DeviceLabel;
use swoosh::home::Home;
use swoosh::renewal::{Fetch, PickUp, Renewed};
use swoosh::standing::{Standing, StandingError};
use swoosh::streams::StreamSource;
use swoosh::sync::{Answer, Device, Dial, Reply, Until};
use swoosh::transport::ReachArgs;

use crate::commands::learning;

/// How long `sync` spends on all your devices together.
const TOTAL: Duration = Duration::from_secs(20);

/// The refusal on a machine that is not a device of any root.
const NOT_A_DEVICE: &str = "this machine is not one of your devices yet\n  There is nothing to sync.\n  To join \
                            yours:\n    swoosh join";

/// Bring your device list up to date with your other devices, both ways.
#[derive(Debug, Args)]
pub struct SyncCmd {
    #[command(flatten)]
    pub reach: ReachArgs,
}

impl swoosh::reaching::Reaching for SyncCmd {
    fn reach_args(&self) -> &ReachArgs {
        &self.reach
    }

    /// `sync` dials every device itself, and each dial is an exchange already.
    fn dialed(&self) -> Option<&swoosh::peer::Peer> {
        None
    }

    fn identity(&self) -> swoosh::identity::Identity {
        self.bind_role().identity()
    }

    /// Dialing, as this machine: each device's gate admits it by the standing it presents, which is
    /// bound to this home's key.
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(swoosh::credential::Credential::Family {
            present: None,
        })
    }
}

impl SyncCmd {
    /// Exchange with every device through `dial`, pick up a renewal through `fetch` when one refused this
    /// machine, then ask the unrooted machines through `source`, the lines on `out`: the body on either
    /// path. The devices the round asked, by the names its rows give them.
    pub(crate) async fn exchange(
        self,
        home: &Home,
        dial: &impl Dial,
        fetch: &impl Fetch,
        source: &impl StreamSource,
        out: &mut impl Write,
    ) -> eyre::Result<Vec<Device>> {
        refuse_unless_device(home).await?;
        let devices = swoosh::sync::devices(home, []).await?;
        let mut replies = swoosh::sync::round(dial, &devices, Until::Every, TOTAL).await;
        // Refused for a standing that needs a renewal: pick it up from one of your devices, then exchange
        // again with it.
        match swoosh::renewal::after_round(home, fetch, &replies).await {
            PickUp::Skipped => {}
            PickUp::Took(renewed) => {
                writeln!(out, "{}", took(&renewed))?;
                replies = swoosh::sync::round(dial, &devices, Until::Every, TOTAL).await;
            }
            PickUp::Missed => {
                let label = swoosh::renewal::own_label(home).await;
                writeln!(out, "{}", missed(label.as_ref()))?;
                learn_roots(source, home).await;
                return Ok(devices);
            }
        }
        let rows: Vec<(String, Row)> = replies
            .into_iter()
            .map(|(device, reply)| (device.name, Row::of(reply)))
            .collect();
        write!(out, "{}", report(&rows))?;
        learn_roots(source, home).await;
        Ok(devices)
    }
}

/// After `sync`'s own lines: ask each saved machine of a person with no root saved which root vouches for
/// it ([`swoosh::learn::sweep`]), and tell the person once per person, in name order. Silent for a machine
/// that does not answer; never a failure of `sync`.
async fn learn_roots(source: &impl StreamSource, home: &Home) {
    let machines = match swoosh::contacts::ContactsStore::open(home).await {
        Ok(store) => swoosh::learn::unrooted(store.contacts()),
        Err(error) => {
            tracing::debug!(%error, "the book could not be read to ask for roots");
            return;
        }
    };
    let shown = swoosh::learn::sweep(source, machines).await;
    learning::tell_each(
        home,
        &shown,
        learning::Asking::here(),
        &mut swoosh::passphrase::Terminal,
        &mut std::io::stderr(),
    )
    .await;
}

/// The line `sync` prints when it took this machine's renewal from one of your devices.
pub(crate) fn took(renewed: &Renewed) -> String {
    format!(
        "took your renewal from {}: this machine is {} until {}.",
        renewed.from,
        renewed.name,
        renewed.ends()
    )
}

/// The lines `sync` prints when none of your devices had a renewal for this machine, the command that
/// makes it alone on the last, to run where your root is kept.
pub(crate) fn missed(label: Option<&DeviceLabel>) -> String {
    let name = label.map_or_else(|| "<name>".to_owned(), ToString::to_string);
    format!(
        "None of your devices had a renewal for this machine.\nWhere your root is kept, run:\n  swoosh \
         invite {name}"
    )
}

/// Refuse on every standing but a device's, with `status`'s line for it.
pub(crate) async fn refuse_unless_device(home: &Home) -> eyre::Result<()> {
    let standing = match Standing::read(home).await {
        Ok(standing) => standing,
        Err(StandingError::Damaged(what)) => {
            eyre::bail!("{}", swoosh::standing::damaged_line(&what))
        }
        Err(other) => return Err(other.into()),
    };
    match standing {
        Standing::Device { .. } | Standing::HoldsRoot { .. } => Ok(()),
        Standing::Unpinned => eyre::bail!(NOT_A_DEVICE),
        Standing::InterruptedMint { .. } => eyre::bail!(swoosh::standing::UNFINISHED_MINT),
    }
}

/// What `sync` counts one device as, from its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Row {
    /// It held the same list.
    InSync,
    /// It held a newer list, and this machine took it.
    Took,
    /// It lacked the newest list, and took it from this machine.
    Gave,
    /// It holds another list at the same number: two copies of your root both signed one.
    Fork,
    /// It sent a list of your devices signed by a key that is not your root, and nothing was taken.
    Foreign,
    /// It refused, or did not answer in time.
    NoAnswer,
}

impl Row {
    /// The row one reply reads as; a device that refused this machine, or did not answer, is one that did
    /// not answer.
    pub(crate) fn of(reply: Reply) -> Self {
        match reply {
            Reply::Answered(Answer::Same) => Self::InSync,
            Reply::Answered(Answer::Took) => Self::Took,
            Reply::Answered(Answer::Gave) => Self::Gave,
            Reply::Answered(Answer::Forked | Answer::ForkRecorded { .. }) => Self::Fork,
            Reply::Foreign => Self::Foreign,
            Reply::Answered(Answer::Refused) | Reply::NotAdmitted | Reply::Silent => Self::NoAnswer,
        }
    }
}

/// The report, one sentence a line: a fork's lines for each device that holds another list, a line for
/// each device that sent a list another key signed, then the one line that says what moved, with the
/// devices that did not answer in brackets; when only forks or foreign lists answered, the devices that
/// did not answer on a line of their own.
pub(crate) fn report(rows: &[(String, Row)]) -> String {
    let names = |row: Row| -> Vec<&str> {
        rows.iter()
            .filter(|(_, got)| *got == row)
            .map(|(name, _)| name.as_str())
            .collect()
    };
    if rows.iter().all(|(_, row)| *row == Row::NoAnswer) {
        return "no device answered; your devices get it at their next sync.\n".to_owned();
    }
    let mut out = String::new();
    // One block for every fork, a name a line, so it fits 80 at any name length and any count.
    let forks = names(Row::Fork);
    if !forks.is_empty() {
        out.push_str(if forks.len() == 1 {
            "This device holds a different list of your devices:\n"
        } else {
            "These devices hold a different list of your devices:\n"
        });
        for name in forks {
            out.push_str(&format!("  {name}\n"));
        }
        out.push_str("Kept every revoked key from both.\nYour next invite or revoke settles it.\n");
    }
    // A foreign list is never `did not answer`: the device answered, with a list this machine refused.
    // The name is this home's own for the device, never one the refused list claims.
    // One block, a name a line, as the fork block is, so it fits 80 at any name length.
    let foreign = names(Row::Foreign);
    if !foreign.is_empty() {
        out.push_str(if foreign.len() == 1 {
            "This device sent a list of your devices signed by a key that is not your root:\n"
        } else {
            "These devices sent a list of your devices signed by a key that is not your root:\n"
        });
        for name in foreign {
            out.push_str(&format!("  {name}\n"));
        }
    }
    let missed = names(Row::NoAnswer).join(", ");
    let (took, gave, same) = (names(Row::Took), names(Row::Gave), names(Row::InSync));
    let line = if !took.is_empty() {
        let gave = if gave.is_empty() {
            String::new()
        } else {
            format!("; gave it to {}", gave.join(", "))
        };
        format!(
            "took the newest list of your devices from {}{gave}",
            took.join(", ")
        )
    } else if !gave.is_empty() {
        format!(
            "gave the newest list of your devices to {}",
            gave.join(", ")
        )
    } else if !same.is_empty() {
        format!("in sync with {}", same.join(", "))
    } else {
        // Only forks or foreign lists answered: the devices that did not answer get their own line.
        if !missed.is_empty() {
            out.push_str(&format!("{missed} did not answer.\n"));
        }
        return out;
    };
    let missed = if missed.is_empty() {
        String::new()
    } else {
        format!(" ({missed} did not answer)")
    };
    out.push_str(&format!("{line}{missed}.\n"));
    out
}

#[cfg(test)]
#[path = "sync_tests.rs"]
mod sync_tests;
