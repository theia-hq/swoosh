//! `swoosh service on <service>` / `swoosh service off <service>`: turn one service on or off here, live,
//! without stopping `serve`.
//!
//! Both are LOCAL FILE WRITES on the `off` list of `<home>/serve.toml`, never a socket call: the running
//! `serve` is never asked anything. Its gate reads the file live (the
//! [`LiveServeToml`](swoosh::serve_toml::LiveServeToml) it consults per stream), so an `off` refuses the
//! service on the next stream and an `on` restores it, with no restart; with no `serve` running, the next
//! start reads the same file. So one line fits both: the setting is written either way. An `off` PERSISTS
//! (fail-closed): a restart keeps it off, and no start clears it, saved or not.
//!
//! `off` takes any service name, saved or not: the gate refuses a name on the `off` list whoever bound it
//! and however `serve` was started, so a name a `serve` binds can always be turned off, even one typed on
//! its command line and never saved. `on` takes a name the list holds, read as a bare `serve` reads it
//! ([`Started::bare`]), the default included on a home that never named a list, or a name on the `off`
//! list, so every mark can be cleared. `on` of a name that is neither refuses and names the `service add`
//! that would list it: it has no mark to clear and no route to open. A name not saved is said to be, so a
//! typo shows. A list that bare read refuses is refused by both, naming the file. Neither opens a new
//! service: `on` only takes a name off the `off` list.
//!
//! A machine typed after the service (`[me/<name>]`), or alone in its slot, is parsed so it can be refused
//! with exit 2, and hidden from usage: these act on this machine only until they can reach another of your
//! devices. A second service after the first is refused with exit 2 too: each takes one.
//!
//! Two racing toggles cannot lose an edit: the read-modify-write runs under `home.lock`, and the rewrite goes
//! through the home's one write routine, so a crash mid-write can never leave a torn list.

use clap::Args;
use nauthy::Service;
use swoosh::escape::Escaped;
use swoosh::home::{Home, HomeWrite};
use swoosh::names::Name;
use swoosh::serve::{ServingError, Started};
use swoosh::serve_toml::ServeToml;

use super::Usage;
use super::name_input::NameError;

/// Turn a service on or off; the leaf carries the service, and the subcommand says which way.
#[derive(Debug, Args)]
pub struct ServiceToggleCmd {
    /// A service name
    #[arg(value_name = "service", value_parser = slot)]
    pub service: Slot,
    // One of your devices: refused until this can act there, so usage does not show it. Any text parses, so
    // a second service reaches its own refusal rather than clap's.
    #[arg(value_name = "me/<name>", hide = true, value_parser = after)]
    pub machine: Option<After>,
}

/// What was typed in the service slot, sorted by shape: a service name, or a machine typed where the service
/// goes. A machine is never a service name (no name holds a `/`), so the two cannot be mistaken.
#[derive(Debug, Clone)]
pub enum Slot {
    /// A service name, through the one name rule.
    Service(Service),
    /// Text shaped like a machine (`me/nas`), kept so its refusal can name it.
    Machine(String),
    /// Text that is neither: not a service name, or a definition or URL typed where a name goes. Its text
    /// is not kept, so its refusal cannot repeat it.
    Invalid,
}

// Total but for a reserved word, so clap never echoes invalid NAME text; here() refuses the categorical
// result. A reserved word is one of five fixed ones, refused at parse with its own line.
fn slot(text: &str) -> Result<Slot, swoosh::names::ReservedService> {
    // Definitions and URLs must not be retained as machine-shaped operands.
    if text.contains('=')
        || (text.contains(':') && !swoosh::root_key::is_prefixed(text))
        || text.contains('@')
    {
        return Ok(Slot::Invalid);
    }
    if is_machine(text) {
        return Ok(Slot::Machine(text.to_owned()));
    }
    match swoosh::names::service(text) {
        Ok(service) => Ok(Slot::Service(service)),
        Err(swoosh::names::NameError::ReservedService(reserved)) => Err(reserved),
        Err(swoosh::names::NameError::NotAName(_) | swoosh::names::NameError::Reserved(_)) => {
            Ok(Slot::Invalid)
        }
    }
}

/// What was typed after the service: a machine (`me/nas`), or a second word, which `on` and `off` never
/// take. Sorted by the same `/` as [`Slot`], since no name holds one.
#[derive(Debug, Clone)]
pub enum After {
    /// Text shaped like a machine, kept so its refusal can name it.
    Machine(String),
    /// Anything else: most likely a second service, as `add` and `rm` take several.
    Word,
}

/// The value parser for the machine slot: total, so every text there reaches [`ServiceToggleCmd::here`].
fn after(text: &str) -> Result<After, core::convert::Infallible> {
    Ok(if is_machine(text) {
        After::Machine(text.to_owned())
    } else {
        After::Word
    })
}

/// Whether `text` is shaped like a machine: it holds a `/`, or it is a root's key (`root:ed01…`), which these
/// refuse as any machine is refused, by the head alone, so the key is never printed back.
fn is_machine(text: &str) -> bool {
    text.contains('/') || swoosh::root_key::is_prefixed(text)
}

/// Which way a toggle turns its service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// `service on`: take the name off the `off` list.
    On,
    /// `service off`: put the name on it.
    Off,
}

impl Way {
    /// The subcommand, as typed.
    pub fn verb(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
        }
    }
}

/// What a toggle found: it turned a saved service, it moved the mark of a name not saved, or the name was
/// already that way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Toggled {
    /// The setting changed for a name the list holds.
    Turned,
    /// The setting changed for a name the list does not hold: only its mark moved, and nothing is said of
    /// whether it serves, since no `serve` is asked.
    Unsaved,
    /// It already was; nothing was written.
    Already,
}

impl ServiceToggleCmd {
    /// The service to turn, here: refused as a usage error when a second word or a machine was typed. A
    /// second word is a second service, which these never take. A machine, in the service slot or after it,
    /// acts only here; when it is one of your devices (`me/<name>`) the refusal names the command to run
    /// there, with the service as typed or the literal `<service>` when only a machine was typed. Any other
    /// machine (a contact's `bob/nas`, a bare `me/`) gets no command: an `ssh` there would reach a machine
    /// that is not yours.
    ///
    /// # Errors
    ///
    /// [`Usage`] when a second word or a machine was typed.
    pub fn here(&self, way: Way) -> Result<&Service, Usage> {
        let verb = way.verb();
        let machine = match (&self.service, &self.machine) {
            (Slot::Invalid, _) => return Err(Usage(NameError { index: 1 }.to_string())),
            (Slot::Service(service), None) => return Ok(service),
            (Slot::Service(_), Some(After::Word)) => {
                return Err(Usage(format!("swoosh service {verb} takes one service")));
            }
            (Slot::Machine(machine), _) | (Slot::Service(_), Some(After::Machine(machine))) => {
                machine
            }
        };
        let head = format!("swoosh service {verb} acts only on this machine");
        let Some(name) = machine
            .strip_prefix("me/")
            .and_then(|name| name.parse::<Name>().ok())
        else {
            return Err(Usage(head));
        };
        let service = match &self.service {
            Slot::Service(service) => service.as_str(),
            Slot::Machine(_) | Slot::Invalid => "<service>",
        };
        Err(Usage(format!(
            "{head}\n  To run it on {name}:\n    swoosh ssh {} -- swoosh service {verb} {service}",
            Escaped(machine)
        )))
    }

    /// Turn the service `way` here, in `<home>/serve.toml` under `home.lock`, and say so on stderr. The
    /// running `serve` is not asked: its gate reads the file live, and a stopped one reads it at start.
    ///
    /// # Errors
    ///
    /// [`Usage`] when a machine was typed; `on` of a name neither saved nor off here; the saved list is one
    /// a bare `serve` refuses; the file cannot be read or written, or would grow past what a read accepts.
    pub async fn run(self, home: &Home, way: Way) -> eyre::Result<()> {
        let service = self.here(way)?;
        let name = service.as_str();
        let home_lock = HomeWrite::take(home).await?;
        // Membership is read as saved, never anchored at this cwd, so a removed cwd cannot block a toggle.
        let toggled = ServeToml::try_update(&home_lock, home, |file| toggle(file, name, way))?;
        drop(home_lock);
        let toggled = match toggled {
            Ok(toggled) => toggled,
            Err(Refused::NotListed) => eyre::bail!(
                "{name} is not saved here; add it: swoosh service add {}",
                swoosh::serve::entry_for(name)
            ),
            Err(Refused::List(error)) => return Err(error.into()),
        };
        eprintln!("{}", toggled.line(name, way));
        Ok(())
    }
}

impl Toggled {
    /// The line a toggle says for `name`, turned `way`: true from the file alone, since no `serve` is asked.
    fn line(self, name: &str, way: Way) -> String {
        match (self, way) {
            (Self::Turned, _) => format!("Turned {name} {} here.", way.verb()),
            (Self::Unsaved, Way::Off) => format!("Turned {name} off here.\nIt is not saved here."),
            // Never "on": a mark cleared for a name not saved opens nothing, and only a `serve` that binds
            // the name, which is not asked, would answer it.
            (Self::Unsaved, Way::On) => format!("{name} is no longer off.\nIt is not saved here."),
            (Self::Already, _) => format!("{name} is already {}.", way.verb()),
        }
    }
}

/// Why a toggle changed nothing.
#[derive(Debug)]
enum Refused {
    /// `on` was given a name the list does not hold and the `off` list does not either: nothing to clear.
    NotListed,
    /// The list is one a bare `serve` refuses to start from, so no name on it can be trusted as listed.
    List(ServingError),
}

// Read membership through bare selection so shorthand names retain the same meaning.
fn toggle(file: &mut ServeToml, name: &str, way: Way) -> Result<Toggled, Refused> {
    let saved = Started::bare(file)
        .map_err(Refused::List)?
        .names()
        .iter()
        .any(|held| held == name);
    let changed = match way {
        // Any name: the gate refuses a marked name in every launch mode, so a name bound but never saved
        // can still be turned off, and no `serve` needs to say what it bound.
        Way::Off => file.off.insert(name.to_owned()),
        // A saved name, or any mark: every mark `off` can write, `on` can clear.
        Way::On if saved || file.off.contains(name) => file.off.remove(name),
        Way::On => return Err(Refused::NotListed),
    };
    Ok(match (changed, saved) {
        (false, _) => Toggled::Already,
        (true, true) => Toggled::Turned,
        (true, false) => Toggled::Unsaved,
    })
}

#[cfg(test)]
#[path = "toggle_tests.rs"]
mod toggle_tests;
