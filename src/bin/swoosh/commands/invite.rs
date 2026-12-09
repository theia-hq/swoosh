//! `swoosh invite`: add one of your devices, renew one, hand a machine with no console a key, or list what
//! is due.
//!
//! ```text
//! invite <name> <key>        add the device that made <key>, or renew it if <name> is already that key
//! invite <name>              renew that device
//! invite <name> --new-key    an invite that carries a new key, for a machine with no console
//! invite                     list what is due, one line each; writes nothing
//! ```
//!
//! Only the root adds or renews a device, so every form but the bare one is a root act that cuts: it refuses
//! before the passphrase whatever the records held here refuse, asks your devices for a newer list, checks
//! the records again, signs, writes, prints the invite, and then offers the cut to your other devices. The
//! bare form reads the root's records with no lock and no prompt.

use core::time::Duration;
use std::io::{self, Write};
use std::path::PathBuf;

use bifrost::NodeId;
use clap::Args;
use nauthy::{Link, VerifyKey};
use swoosh::contacts::{ContactsStore, DeviceLabel, ME};
use swoosh::escape::LINE_WIDTH;
use swoosh::home::Home;
use swoosh::identity::Locks;
use swoosh::invite::Invite;
use swoosh::key_file::KeyFile;
use swoosh::names::Suggested;
use swoosh::passphrase::Prompt;
use swoosh::peer::KeyTextError;
use swoosh::reach_report::Reach;
use swoosh::root::{
    self, Date, Making, Minted, NewDevice, Records, Root, RootError, RootPlace, RootVerb,
};
use swoosh::roster::Member;
use swoosh::standing::{Standing, StandingError};
use swoosh::sync::Dial;
use swoosh::transport::ReachArgs;
use tightbeam::duration::Lifetime;
use tightbeam::identity::AsVerifyKey as _;

use crate::commands::key;
use crate::commands::lock::root_locks;
use crate::commands::status::report::COLUMN;
use crate::screen::{Block, Cell, Paint, Screen, Style};

const DAY: u64 = 24 * 60 * 60;

/// The shortest `--expires` a device takes.
const SHORTEST: u64 = 60 * 60;

/// The longest `--expires` a device takes.
const LONGEST: u64 = 365 * DAY;

/// Under this, an issue says a leaked copy dies with its date.
const SHORT_LIVED: u64 = 30 * DAY;

/// Add one of your devices, or renew it. Bare `invite` lists what is due.
#[derive(Debug, Args)]
pub struct InviteCmd {
    /// The device, as it is named among your devices (me/<name>)
    #[arg(value_name = "name", value_parser = device_name)]
    pub name: Option<DeviceLabel>,
    /// The key the device made (swoosh key on it prints it)
    #[arg(value_name = "key", requires = "name", value_parser = typed_key)]
    pub key: Option<String>,
    /// Make a new key: inside the invite, or for this machine
    #[arg(long = "new-key", requires = "name", conflicts_with = "key")]
    pub new_key: bool,
    /// How long: `2h`, `90d`.
    #[arg(long, value_name = "d", requires = "name", value_parser = device_expiry)]
    pub expires: Option<Duration>,
    /// Use the copy of your root in <dir>
    #[arg(long = "root", value_name = "dir")]
    pub root: Option<PathBuf>,
    #[command(flatten)]
    pub reach: ReachArgs,
}

/// The refusal for a root's key typed where the device's key goes, at parse and with no echo of the key:
/// an invite is for one machine, and `key` on that machine prints its key.
pub const ROOT_IS_NO_MACHINE: &str = "that is a root key, not a machine's key\n  An invite is for one \
                                      machine.\n  On that machine, this prints its key:\n    swoosh key";

/// The first positional: a name under the one name rule, and never text that is a key. A key typed where
/// the name goes is refused, naming the form that takes it.
fn device_name(text: &str) -> Result<DeviceLabel, String> {
    match swoosh::peer::raw_key(text) {
        Ok(Some(_)) => Err(format!(
            "{text} is a key, not a name: swoosh invite <name> {text}"
        )),
        Err(unusable) => Err(unusable.to_string()),
        Ok(None) => text
            .parse()
            .map_err(|error: swoosh::names::NameError| error.to_string()),
    }
}

/// The second positional as typed: a key nobody can hold is refused here, with the line every typed key
/// refuses with. Text that is no key at all is refused later, naming the renewal it may have meant.
fn typed_key(text: &str) -> Result<String, String> {
    match swoosh::peer::parse_key(text) {
        Err(KeyTextError::Unusable(unusable)) => Err(unusable.to_string()),
        Ok(_) | Err(KeyTextError::NotAKey(_)) => Ok(text.to_owned()),
    }
}

/// A device's `--expires`: a duration from 1h to 365d.
fn device_expiry(text: &str) -> Result<Duration, String> {
    let duration = text
        .parse::<Lifetime>()
        .map_err(|error| error.to_string())?
        .duration();
    if !(SHORTEST..=LONGEST).contains(&duration.as_secs()) {
        return Err("a device's --expires is 1h to 365d".to_owned());
    }
    Ok(duration)
}

/// What the command line asks for, before the records are read.
#[derive(Debug, Clone, Copy)]
enum Ask {
    /// `invite <name> <key>`.
    Add(VerifyKey),
    /// `invite <name> --new-key`.
    NewKey,
    /// `invite <name>`.
    Renew,
}

impl Ask {
    /// The new device asked for, as a refusal spells it back; `None` for a renewal, which adds none.
    fn new_device(self) -> Option<NewDevice> {
        match self {
            Self::Add(key) => Some(NewDevice::Key(key)),
            Self::NewKey => Some(NewDevice::NewKey),
            Self::Renew => None,
        }
    }
}

/// What the act does, once the records are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Plan {
    /// Add the device that made this key.
    Add(VerifyKey),
    /// Add a device whose key the root makes.
    Keyed,
    /// Renew the named device, keeping its key.
    Renew,
    /// Hand the named device, whose key came in its invite, a new one.
    Rekey,
}

impl InviteCmd {
    fn place(&self) -> RootPlace {
        self.root.clone().map_or(RootPlace::Home, RootPlace::Dir)
    }

    /// The bare `invite`: one `swoosh invite <name>` line on `out` for each device due to renew, read with
    /// no lock and no prompt, writing nothing.
    pub async fn run_due(self, home: &Home) -> eyre::Result<()> {
        self.due(home, &mut io::stdout()).await
    }

    pub(crate) async fn due(&self, home: &Home, out: &mut impl Write) -> eyre::Result<()> {
        let inspected = Root::inspect(home, self.place()).await?;
        for row in inspected.due(unix_now()) {
            writeln!(out, "swoosh invite {}", row.label)?;
        }
        Ok(())
    }

    /// Add, renew or rekey the named device: refuse before the passphrase whatever the records held here
    /// refuse, check them again after the sync, sign, write, print the invite on `out`, then offer the cut
    /// through `dial`. Every other line goes to `err`.
    pub(crate) async fn issue(
        self,
        home: &Home,
        prompt: &mut impl Prompt,
        dial: &impl Dial,
        out: &mut impl Write,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        let place = self.place();
        let Some(name) = self.name else {
            eyre::bail!("name the device: swoosh invite <name> <key>");
        };
        let ask = match (&self.key, self.new_key) {
            (Some(key), _) => Ask::Add(parse_key(key)?),
            (None, true) => Ask::NewKey,
            (None, false) => Ask::Renew,
        };
        refuse_a_contact(home, &name).await?;
        let standing = match Standing::read(home).await {
            Ok(standing) => standing,
            Err(StandingError::Damaged(what)) => {
                eyre::bail!("{}", swoosh::standing::damaged_line(&what))
            }
            Err(other) => return Err(other.into()),
        };
        let mints = place == RootPlace::Home
            && matches!(
                standing,
                Standing::Unpinned | Standing::InterruptedMint { .. }
            );

        // A renewal that would sign nothing, with nothing else to sign, takes no lock and asks nothing. Only
        // on one of your devices: anywhere else a root act refuses, and this read must not get past that.
        let device = matches!(
            standing,
            Standing::HoldsRoot { .. } | Standing::Device { .. }
        );
        if device && !matches!(ask, Ask::NewKey) {
            let unchanged = Root::unchanged(home, place.clone(), &name, self.expires).await?;
            if let Some((key, until, standing)) = unchanged
                && match ask {
                    Ask::Add(asked) => asked == key,
                    Ask::NewKey | Ask::Renew => true,
                }
            {
                let from = own_key(home)?;
                let own = from.verify_key().ok() == Some(key);
                writeln!(out, "{}", Invite::bound(from, name.clone(), standing))?;
                writeln!(err, "{}", needs_no_renewal(&name, until, unix_now(), own))?;
                return Ok(());
            }
        }

        // Read once, before the first root's checks: the name they check is the name the mint signs, and the
        // result's line on where it came from is true of it.
        let named = mints.then(Suggested::read);
        let (mut root, plan) = if let Some(named) = &named {
            refuse_before_the_first_root(home, &standing, &name, ask, named, &*prompt, err)?;
            let mut made = None;
            let minted = Root::mint_to(home, prompt, named, &mut made, err).await;
            // Said as soon as the key is written, so a mint that then fails has said it.
            key::made(made.as_ref(), key::lock_here(), err);
            match minted? {
                // The result names the device, so its line before the passphrase is not said here, after it.
                Minted::Made(root) => {
                    let plan = plan(&root.records(), &name, ask, &mut Vec::new())?;
                    (*root, plan)
                }
                Minted::Finished => present(home, place, prompt, dial, err, &name, ask).await?,
            }
        } else {
            // What the records held here refuse, read with no lock, so asking for it costs no passphrase.
            refuse_before_the_prompt(home, place.clone(), &name, ask).await?;
            // Before the prompt, which is the stop: a lapsed device a renewal lets back in, read with no lock.
            if prompt.terminal() {
                warn_lapsed(home, place.clone(), &name, ask, err).await?;
            }
            present(home, place, prompt, dial, err, &name, ask).await?
        };
        // A renewal of a device whose date passed, as the records the act signs from have it.
        let ended = match plan {
            Plan::Renew => root
                .records()
                .device(&name)
                .filter(|row| row.until <= root.records().now())
                .map(|row| row.until),
            Plan::Add(_) | Plan::Keyed | Plan::Rekey => None,
        };

        let from = own_key(home)?;
        let own = from.verify_key().ok();
        let issued = match plan {
            Plan::Add(key) => {
                let duration = self.expires.unwrap_or(root::DEFAULT_DURATION);
                let standing = root.sign_standing(key, name.clone(), duration)?;
                Issued::bound(standing, duration, self.expires.is_none())
            }
            Plan::Keyed => {
                let duration = self.expires.unwrap_or(root::DEFAULT_DURATION);
                let (standing, seed) = root.sign_keyed(name.clone(), duration)?;
                Issued {
                    standing,
                    seed: Some(seed),
                    duration,
                    default: self.expires.is_none(),
                    old: None,
                    unchanged: None,
                }
            }
            Plan::Rekey => {
                let duration = self
                    .expires
                    .unwrap_or_else(|| own_duration(root.rows(), &name));
                let rekeyed = root.rekey(&name, duration)?;
                Issued {
                    standing: rekeyed.standing,
                    seed: Some(rekeyed.seed),
                    duration,
                    default: self.expires.is_none(),
                    old: Some(OldKey {
                        key: rekeyed.old_key,
                        until: rekeyed.old_until,
                        older_until: rekeyed.older_until,
                    }),
                    unchanged: None,
                }
            }
            Plan::Renew => {
                let default = self.expires.is_none();
                let mut list = root.renew(core::slice::from_ref(&name), self.expires)?;
                match (list.renewed.pop(), list.unchanged.pop()) {
                    (Some(renewed), _) => {
                        let duration = self
                            .expires
                            .unwrap_or_else(|| own_duration(root.rows(), &name));
                        Issued::bound(renewed.standing, duration, default)
                    }
                    (None, Some((_, until, standing))) => Issued {
                        standing,
                        seed: None,
                        duration: Duration::ZERO,
                        default,
                        old: None,
                        unchanged: Some(until),
                    },
                    (None, None) => {
                        return Err(RootError::NoDeviceToRenew { name: name.clone() }.into());
                    }
                }
            }
        };
        let _ = root.renew_due()?;
        let committed = root.commit_to(err).await?;
        let row = root.rows().iter().find(|row| row.label == name).cloned();
        let until = row.as_ref().map_or(0, |row| row.until);
        let now = root.records().now();

        // A first root's result, read back from the records the commit wrote, before the invite it ends with.
        // It claims an invite only for a new device: a finish can renew a listed one, which `runs` says below.
        let invited = match plan {
            Plan::Add(_) | Plan::Keyed => Some(&name),
            Plan::Rekey | Plan::Renew => None,
        };
        let first = root.first().zip(named.as_ref());
        if let Some((making, named)) = first {
            let locks = match KeyFile::root(home).load() {
                Ok(Some(stored)) => Some(Locks::of(&stored, &*prompt)),
                _ => None,
            };
            // A stderr nobody reads must not stop the invite the commit already made.
            let _ = FirstRoot {
                making,
                named,
                invited,
                key: root.key(),
                rows: root.rows(),
                own,
                locks,
                now: root.records().now(),
            }
            .write(err);
        }

        // After the commit, and before the offer: the invite alone on stdout, then what it means.
        let invite = match issued.seed.clone() {
            Some(seed) => Invite::keyed(seed, from, name.clone(), issued.standing.clone()),
            None => Invite::bound(from, name.clone(), issued.standing.clone()),
        };
        writeln!(out, "{invite}")?;
        out.flush()?;
        let device = format!("me/{name}");
        if let Some(until) = issued.unchanged {
            let own_row = row.as_ref().is_some_and(|row| Some(row.node) == own);
            writeln!(err, "{}", needs_no_renewal(&name, until, now, own_row))?;
        } else {
            // A first root's result already gave a new device's date.
            if first.is_none() || invited.is_none() {
                issued.runs(err, &device, until, ended, now)?;
            }
            issued.carries(err, &name, until, now)?;
        }

        let reach = committed.offer(dial).await;
        // Only a newer list on your devices has more to say: the invite itself says the rest.
        if reach == Reach::Behind {
            crate::commands::reached::invite_behind(&device, err)?;
        }
        let renewed_another = plan == Plan::Renew
            && issued.unchanged.is_none()
            && row.as_ref().is_some_and(|row| Some(row.node) != own);
        if renewed_another {
            crate::commands::reached::renewed(&device, until, now, &reach, err)?;
        }
        Ok(())
    }
}

/// What the act signed for the named device, to print.
struct Issued {
    standing: Link,
    /// The key the invite carries, when it carries one.
    seed: Option<zeroize::Zeroizing<[u8; 32]>>,
    duration: Duration,
    /// Whether `--expires` was left to its default.
    default: bool,
    /// The key a rekeyed device held before, which stays one of the devices to its own end.
    old: Option<OldKey>,
    /// When a named device that needed no renewal ends: its stored standing is what prints.
    unchanged: Option<u64>,
}

/// The key a rekeyed device held before, and when it stops being one of the devices.
struct OldKey {
    key: VerifyKey,
    /// The old key's last standing's end, in unix seconds: never its invite's, which a bound renewal of the
    /// device leaves behind.
    until: u64,
    /// The latest end among every earlier key's live ids, this one's included, in unix seconds; 0 when none
    /// was live. Later than `until` when a key before this one outlasts it.
    older_until: u64,
}

impl Issued {
    fn bound(standing: Link, duration: Duration, default: bool) -> Self {
        Self {
            standing,
            seed: None,
            duration,
            default,
            old: None,
            unchanged: None,
        }
    }

    /// The lines after a new invite that say how long it runs: the span, then, when it was left to its
    /// default, how to change it, then the date a renewed device's standing had ended on, when it had. Within
    /// a day of `now`, a date ahead gives way to the time left: the span already says it, so the line drops
    /// its date.
    fn runs(
        &self,
        err: &mut impl Paint,
        device: &str,
        until: u64,
        ended: Option<u64>,
        now: u64,
    ) -> io::Result<()> {
        let date = Date(until);
        let span = swoosh::grants::humanize(self.duration);
        let until_date = date
            .left(now)
            .map_or_else(|| format!(", until {date}"), |_| String::new());
        let mut block =
            Block::default().text(format!("{device} runs {span} from now{until_date}."));
        if self.default {
            block = block.text("Change it with --expires, from 1h to 365d.".to_owned());
        }
        if let Some(ended) = ended {
            block = block.text(format!("It had ended on {}.", Date(ended)));
        }
        Screen::default().block(block).write(err)
    }

    /// The lines after [`runs`](Self::runs): for an invite that carries a key, who it makes the device and
    /// that it is not renewed on its own; for a short one, that a leaked copy dies with it. For a device
    /// handed a new key, also where its name now points, the old key whole while it is still admitted, the
    /// end of an earlier key that outlasts it, how to end them now, and the steps for a machine that keeps
    /// running on it.
    fn carries(
        &self,
        err: &mut impl Paint,
        name: &DeviceLabel,
        until: u64,
        now: u64,
    ) -> io::Result<()> {
        let device = format!("me/{name}");
        let date = Date(until);
        let left = date.left(now);
        match &self.old {
            // The runner's command reads the invite on its stdin, so it hands over this invite; running the
            // invite again would make another key.
            Some(old) => {
                let key = old.key.to_string();
                let carried = Block::default()
                    .text(format!("{device}'s new key is inside this invite."))
                    .text("Send it privately.".to_owned())
                    .text("If it starts from an invite each time, give it this one.".to_owned())
                    .text("For a runner, set it as the secret:".to_owned())
                    .command("gh secret set SWOOSH_INVITE".to_owned());
                let mut named = Block::default()
                    .text(format!("{device} now names the new key."))
                    .text(
                        "A machine on the old key is not reached by name until it joins this invite."
                            .to_owned(),
                    );
                // The old key is admitted to its own end, so it prints whole while that is ahead: the one
                // way to reach a machine the rename left behind.
                let admitted = old.until > now;
                if admitted {
                    let old_end = Date(old.until);
                    let when = old_end
                        .left(now)
                        .map_or_else(|| format!("Until {old_end}"), |left| format!("For {left}"));
                    named = named
                        .text(format!("{when}, reach it at its old key:"))
                        .row([Cell::Token(&key)])
                        .text("The old key is still one of your devices until then.".to_owned());
                }
                // A key before the old one outlasts it: its key is not held, so only its end prints, one
                // date for all of them since the revoke below ends them all.
                if old.older_until > old.until && old.older_until > now {
                    let older_end = Date(old.older_until);
                    let when = older_end.left(now).map_or_else(
                        || format!("until {older_end}"),
                        |left| format!("for {left}"),
                    );
                    named = named.text(format!(
                        "An earlier key is still one of your devices {when}."
                    ));
                }
                // While any earlier key is admitted, the old one or one before it.
                let admitted_any = admitted || old.older_until > now;
                // With the old key ended and none printed, the head names the earlier key still admitted.
                let head = if admitted {
                    "To end the old key now, run this where your root is kept:"
                } else {
                    "To end the earlier key now, run this where your root is kept:"
                };
                // A device revoke ends every key the row holds, the new one too: no command ends only
                // the old key.
                let ending = Block::default()
                    .text(head.to_owned())
                    .command(format!("swoosh revoke {device}"))
                    .text("That ends the new key too, so invite it again:".to_owned())
                    .command(format!("swoosh invite {name} --new-key"));
                // `leave` prints `swoosh revoke me/<name>`, which at the root now ends the new key.
                let steps = Block::default()
                    .text("If it keeps running, stop swoosh serve on it:".to_owned())
                    .command("swoosh stop".to_owned())
                    .text("Then set the old key aside:".to_owned())
                    .command("swoosh leave".to_owned())
                    .text("Then paste the newest invite for it:".to_owned())
                    .command("swoosh join".to_owned())
                    .text("Then start swoosh serve:".to_owned())
                    .command("swoosh serve".to_owned())
                    .text(
                        "Skip the revoke that swoosh leave prints there: it would end the new key."
                            .to_owned(),
                    );
                let mut screen = Screen::default().block(carried).block(named);
                if admitted_any {
                    screen = screen.block(ending);
                }
                screen.block(steps).write(err)?
            }
            None if self.seed.is_some() => writeln!(
                err,
                "anyone holding this invite becomes {device} {}: send it privately.",
                left.map_or_else(|| format!("until {date}"), |left| format!("for {left}"))
            )?,
            None => {}
        }
        if self.seed.is_some() {
            let ends = left.map_or_else(|| format!("on {date}"), |left| format!("in {left}"));
            writeln!(err, "it ends {ends} and is not renewed on its own")?;
        } else if self.duration.as_secs() < SHORT_LIVED {
            writeln!(
                err,
                "it ends on its date and is not renewed on its own, so a leaked copy dies with it"
            )?;
        }
        Ok(())
    }
}

/// Present the root to `invite`, planning the act on the records it signs from, after the unlock and the sync.
async fn present<E: Paint>(
    home: &Home,
    place: RootPlace,
    prompt: &mut impl Prompt,
    dial: &impl Dial,
    err: &mut E,
    name: &DeviceLabel,
    ask: Ask,
) -> Result<(Root, Plan), RootError> {
    Root::present_with(
        home,
        place,
        RootVerb::Invite,
        prompt,
        dial,
        err,
        |records, err| plan(records, name, ask, err),
    )
    .await
}

/// What `ask` does to the records, or why they refuse it; and the lines the act prints once it has them.
fn plan(
    records: &Records<'_>,
    name: &DeviceLabel,
    ask: Ask,
    err: &mut impl Paint,
) -> Result<Plan, RootError> {
    if let Some(new) = ask.new_device() {
        records.check_own_name(name, new)?;
    }
    let device = records.device(name);
    let plan = match (ask, device) {
        (Ask::Add(key), Some(row)) if row.node == key => Plan::Renew,
        (Ask::Add(key), _) => {
            records.check_add(key, name)?;
            Plan::Add(key)
        }
        (Ask::NewKey, Some(_)) => {
            records.check_rekey(name)?;
            Plan::Rekey
        }
        (Ask::NewKey, None) => Plan::Keyed,
        (Ask::Renew, Some(_)) => Plan::Renew,
        (Ask::Renew, None) => return Err(RootError::NoDeviceToRenew { name: name.clone() }),
    };
    // Two sentences, two lines: a line that wrapped would break at a column the name moves.
    if let Plan::Add(_) | Plan::Keyed = plan {
        let _ = Screen::default()
            .block(
                Block::default()
                    .text(format!("me/{name} will be one of your own devices."))
                    .text("It reaches everything your devices serve.".to_owned()),
            )
            .write(err);
    }
    Ok(plan)
}

/// The warning before the prompt when `ask` renews a device whose date passed: renewing it lets whatever machine
/// holds its key back in, and the prompt is where to stop. Read from the records with no lock and no prompt; a
/// root that cannot be read says nothing here, and the act refuses after.
async fn warn_lapsed(
    home: &Home,
    place: RootPlace,
    name: &DeviceLabel,
    ask: Ask,
    err: &mut impl Paint,
) -> io::Result<()> {
    let Ok(inspected) = Root::inspect(home, place).await else {
        return Ok(());
    };
    lapsed_warning(&inspected.records(), name, ask, unix_now(), err)
}

/// [`warn_lapsed`]'s line, from `records` already read: the first invite reads a half-made root's records
/// with no lock to refuse before its prompt, and warns from the same read.
fn lapsed_warning(
    records: &Records<'_>,
    name: &DeviceLabel,
    ask: Ask,
    now: u64,
    err: &mut impl Paint,
) -> io::Result<()> {
    let lapsed = records.device(name).filter(|row| {
        row.until <= now
            && match ask {
                Ask::Add(key) => row.node == key,
                Ask::Renew => true,
                Ask::NewKey => false,
            }
    });
    let Some(row) = lapsed else {
        return Ok(());
    };
    // The command sits under a detail line, so it indents two past the detail's own two.
    Screen::default()
        .block(
            Block::default()
                .head(
                    Style::WARNING,
                    "warning:",
                    format!("me/{name} ended on {}", Date(row.until)),
                )
                .text("  Renewing it lets whatever machine holds that key back in.".to_owned())
                .text(
                    "  If you no longer have that machine, do not type the passphrase.".to_owned(),
                )
                .text("  Revoke it instead:".to_owned())
                .command(format!("  swoosh revoke me/{name}")),
        )
        .write(err)
}

/// Before a root is made or finished here, refuse what its records would once it is, so the refusal
/// costs no prompt and writes nothing: this machine's own key, which becomes its first device, read with
/// no mint, since a home with no key has no key to match; for a root whose making or restore was
/// interrupted, whatever its records refuse, or, for a new root, a renewal, since it has no device yet;
/// and the name the root would give this machine from `named`, where no row names it yet. Past every
/// refusal, at a terminal, an interrupted root warns of a lapsed device the act would renew, as any
/// renewal does before its prompt.
fn refuse_before_the_first_root(
    home: &Home,
    standing: &Standing,
    name: &DeviceLabel,
    ask: Ask,
    named: &Suggested,
    prompt: &impl Prompt,
    err: &mut impl Paint,
) -> eyre::Result<()> {
    let half = match standing {
        Standing::InterruptedMint { root_key } => Some(Root::half_made(home, *root_key)?),
        _ => None,
    };
    let names_this = if let Some(half) = &half {
        plan(&half.records(), name, ask, &mut Vec::new())?;
        half.names_this(named)
    } else if let Ask::Renew = ask {
        return Err(RootError::NoDeviceToRenew { name: name.clone() }.into());
    } else {
        Some(named.name().as_str().parse()?)
    };
    if let Ask::Add(key) = ask
        && swoosh::identity::peek(home)?.and_then(|own| own.verify_key().ok()) == Some(key)
    {
        let own = named.name().as_str().parse()?;
        return Err(RootError::OwnKey { name: own }.into());
    }
    if let Some(new) = ask.new_device()
        && names_this.as_ref() == Some(name)
    {
        return Err(RootError::FirstName {
            name: name.clone(),
            named: named.clone(),
            new,
        }
        .into());
    }
    if let Some(half) = &half
        && prompt.terminal()
    {
        let records = half.records();
        lapsed_warning(&records, name, ask, records.now(), err)?;
    }
    Ok(())
}

/// Refuse a new device that the records held here already refuse, read with no lock and no prompt, so the
/// refusal costs no passphrase: this machine's own name, a revoked key, a key already a device, a name taken,
/// too many devices, or a rekey refused. A renewal is not checked here.
///
/// A courtesy only, never the check that counts: the records here may be behind, so a pass means only that
/// the prompt is asked, and the act plans again on the records it signs from, after the unlock and the sync
/// ([`present`]). Nothing this read plans is kept or passed on. A root that cannot be read refuses nothing
/// here; the act refuses it when it reads the root again.
async fn refuse_before_the_prompt(
    home: &Home,
    place: RootPlace,
    name: &DeviceLabel,
    ask: Ask,
) -> Result<(), RootError> {
    if ask.new_device().is_none() {
        return Ok(());
    }
    let Ok(inspected) = Root::inspect(home, place).await else {
        return Ok(());
    };
    plan(&inspected.records(), name, ask, &mut Vec::new()).map(drop)
}

/// What the first invite says once its root is made, or finished by signing this machine's row: what it did,
/// where this machine's name came from, the root's place, key and locks, this machine and any new device, and
/// the one step, each read back from the records the commit wrote. The invite follows it on stdout.
struct FirstRoot<'a> {
    making: Making,
    /// The name the mint named this machine from.
    named: &'a Suggested,
    /// The new device the invite is for; `None` where the act renewed or rekeyed a listed one, which this
    /// screen does not claim as an invite.
    invited: Option<&'a DeviceLabel>,
    /// The root's key.
    key: NodeId,
    /// The live devices the commit wrote.
    rows: &'a [Member],
    /// This machine's key.
    own: Option<VerifyKey>,
    /// The root's locks, read from its key file's header; `None` where it could not be read, which claims none.
    locks: Option<Locks>,
    /// When the act ran, in unix seconds.
    now: u64,
}

impl FirstRoot<'_> {
    fn write(&self, err: &mut impl Paint) -> io::Result<()> {
        let now = self.now;
        let own = self.rows.iter().find(|row| Some(row.node) == self.own);
        let invited = self
            .invited
            .and_then(|name| self.rows.iter().find(|row| &row.label == name));

        let did = match self.making {
            Making::Made => "Made your root",
            Making::Finished => "Finished your root",
        };
        let mut said = match self.invited {
            Some(name) => wrapped(words(did).chain(["and".to_owned(), format!("invited {name}.")])),
            None => vec![format!("{did}.")],
        };
        if let Some(own) = own {
            // Where the name came from, only where it did: a name the hostname did not give claims none.
            let (name, why) = match self.named {
                Suggested::Hostname(from) if from.as_str() == own.label.as_str() => {
                    (format!("me/{},", own.label), "named from its hostname.")
                }
                Suggested::NoName if own.label.as_str() == "this" => (
                    format!("me/{},", own.label),
                    "because its hostname gives no name.",
                ),
                Suggested::Hostname(_) | Suggested::NoName => (format!("me/{}.", own.label), ""),
            };
            said.extend(wrapped(
                words("This machine is").chain([name]).chain(words(why)),
            ));
        }
        let outcome = said.into_iter().fold(Block::default(), Block::text);

        let key = format!("root:{}", self.key);
        let your_root = Block::titled("your root")
            .column(COLUMN)
            .value(Cell::Word("on this machine"))
            .row([Cell::Word("key"), Cell::Token(&key)]);
        let your_root = match self.locks {
            Some(locks) => your_root.row([Cell::Word("lock"), Cell::Word(root_locks(locks))]),
            None => your_root,
        };

        let devices: Vec<(String, String)> = own
            .map(|row| (row, "this machine, "))
            .into_iter()
            .chain(invited.map(|row| (row, "can join ")))
            .map(|(row, what)| {
                let lasts = match Date(row.until).left(now) {
                    Some(left) => format!("for {left}"),
                    None => format!("until {}", Date(row.until)),
                };
                (format!("me/{}", row.label), format!("{what}{lasts}"))
            })
            .collect();
        // One column three past the longest name that fits on its line; a longer one puts its value below it.
        let fits = devices
            .iter()
            .filter(|(name, value)| 2 + name.len() + 3 + value.len() <= LINE_WIDTH)
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or(0);
        let devices_block = devices.iter().fold(
            Block::titled("devices").columns([fits + 5]),
            |block, (name, value)| block.row([Cell::Token(name), Cell::Escaped(value)]),
        );

        let backup = Block::default()
            .text("Back up your root now, to a drive off this disk:".to_owned())
            .command("swoosh root backup <dir>".to_owned());
        Screen::default()
            .block(outcome)
            .block(your_root)
            .block(devices_block)
            .block(backup)
            .write(err)
    }
}

/// `text`'s words, each its own span.
fn words(text: &'static str) -> impl Iterator<Item = String> {
    text.split_whitespace().map(str::to_owned)
}

/// One sentence of `spans`, a space apart, in lines of at most 80, a span never split: a sentence a long name
/// pushes past 80 runs on to the next line, which starts with a lowercase span as the screen law reads one.
fn wrapped(spans: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for span in spans {
        match lines.last_mut() {
            Some(line) if line.len() + 1 + span.len() <= LINE_WIDTH => {
                line.push(' ');
                line.push_str(&span);
            }
            _ => lines.push(span),
        }
    }
    lines
}

/// Refuse a name that is a contact's: a person is shared with, never made one of your devices.
async fn refuse_a_contact(home: &Home, name: &DeviceLabel) -> eyre::Result<()> {
    let store = ContactsStore::open(home).await?;
    let contact = store
        .contacts()
        .petnames()
        .any(|person| person.as_str() != ME && person.as_str() == name.as_str());
    if contact {
        eyre::bail!(
            "{name} is a contact: to let {name} use a service, swoosh share <service> {name}"
        );
    }
    Ok(())
}

/// The second positional, which is always a key, read by the parser every typed key goes through.
fn parse_key(text: &str) -> eyre::Result<VerifyKey> {
    match swoosh::peer::parse_key(text) {
        Ok(key) => Ok(key.verify_key()?),
        Err(KeyTextError::Unusable(unusable)) => Err(unusable.into()),
        Err(KeyTextError::NotAKey(_)) => {
            eyre::bail!("{text} is not a key: to renew {text}, swoosh invite {text}")
        }
    }
}

/// This machine's key, which every root act left here: a device has one, and a mint or its finish made one.
fn own_key(home: &Home) -> eyre::Result<NodeId> {
    Ok(swoosh::identity::peek(home)?.ok_or(RootError::StandingChanged)?)
}

/// The named device's own renewal length, or the default when it has none.
fn own_duration(rows: &[Member], name: &DeviceLabel) -> Duration {
    rows.iter()
        .find(|row| &row.label == name)
        .map(|row| row.duration)
        .filter(|duration| *duration != 0)
        .map_or(root::DEFAULT_DURATION, Duration::from_secs)
}

/// Why a named device's stored standing printed: it needs no renewal. For another device, how it takes the
/// line; this machine takes its standing from its own fold, and `join` refuses where the root is kept.
/// Within a day of `now`, the head gives the time left in place of the date.
fn needs_no_renewal(name: &DeviceLabel, until: u64, now: u64, own: bool) -> String {
    let head = match Date(until).left(now) {
        Some(left) => format!("me/{name} needs no renewal (ends in {left})."),
        None => format!("me/{name} needs no renewal (until {}).", Date(until)),
    };
    if own {
        head
    } else {
        format!("{head}\nIf it left or its date passed, paste the invite into swoosh join on it.")
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl swoosh::reaching::Reaching for InviteCmd {
    fn reach_args(&self) -> &ReachArgs {
        &self.reach
    }

    /// `invite` dials your devices itself: to sync before it signs, and to offer what it cut.
    fn dialed(&self) -> Option<&swoosh::peer::Peer> {
        None
    }

    fn identity(&self) -> swoosh::identity::Identity {
        self.bind_role().identity()
    }

    /// Dialing, as this machine: each device's gate admits it by the standing it presents.
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(swoosh::credential::Credential::Family {
            present: None,
        })
    }
}

#[cfg(test)]
#[path = "invite_tests.rs"]
pub(crate) mod invite_tests;
