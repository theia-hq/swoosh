//! `swoosh join [<invite> | -] [--switch]`: make this machine one of your devices, from an invite.
//!
//! The invite comes from `swoosh invite` where your root is kept. With no argument, or `-`, it is read from
//! stdin; at a terminal with nothing piped, `join` first makes this machine's key if it has none, prints the
//! `invite` line to run where your root is kept, then waits for the paste. An invite that carries a key is a secret, so
//! given as an argument it is refused before anything in it is decoded.
//!
//! The order is fixed: check the invite, then this machine's standing, then write, under one `home.lock`: an
//! invite's key with its mark first ([`InviteMark`]), then [`swoosh::joining::join`]'s writes, the pin last;
//! then one exchange with the machine that made the invite, so this machine holds your root's list of devices
//! from the start. A key that came in an invite works only with that invite's root, so another root's invite
//! is refused, and bare `join` never prints that key.

use core::time::Duration;
use std::io::{self, BufRead, IsTerminal as _, Read as _};
use std::time::SystemTime;

use bifrost::NodeId;
use clap::Args;
use keystore::Stored;
use nauthy::Link;
use swoosh::home::{Home, HomeWrite, ResidentPresence, ServeLock};
use swoosh::identity::{HalfMadeRoot, InviteMark, Made};
use swoosh::invite::{Invite, PREFIX};
use swoosh::joining::Join;
use swoosh::passphrase::{Prompt, Terminal};
use swoosh::root::Date;
use swoosh::standing::{Disagreement, Standing, StandingError};
use swoosh::sync::Dial;
use swoosh::transport::ReachArgs;
use tightbeam::identity::{AsNodeId as _, AsVerifyKey as _};
use zeroize::Zeroizing;

use crate::commands::lock::Enclave;
use crate::commands::{key, lock};
use crate::screen::{Block, Cell, Paint, Screen};

/// The most bytes of stdin read as an invite: far above any invite, far below anything that costs a read
/// to hold.
const READ_CAP: u64 = 4096;

/// The refusal of an invite that would take a key that came in another invite elsewhere: from another root, from
/// any root when the mark names none, or bound to another key. An invite from the same root that carries a new
/// key has its own refusal. After `leave` sets the key aside, `join` makes one of this machine's own.
const ONLY_ITS_ROOT: &str = "this machine's key came in an invite, and works only with that root\n  To set it \
                             aside:\n    swoosh leave\n  Then:\n    swoosh join";

/// Make this machine one of your devices, from an invite.
#[derive(Debug, Args)]
pub struct JoinCmd {
    /// The invite, or `-` to read it from stdin (the default)
    #[arg(value_name = "invite")]
    pub invite: Option<String>,
    /// Join a different root than the one this machine is on.
    #[arg(long)]
    pub switch: bool,
    #[command(flatten)]
    pub reach: ReachArgs,
}

/// Where `join` reads from and writes to, so a test can stand in for the terminal and the clock.
pub(crate) struct Io<'a, I: BufRead, P: Prompt, E: Paint> {
    /// stdin.
    pub input: I,
    /// Whether stdin is a terminal with nothing piped.
    pub input_terminal: bool,
    /// Who is asked for a passphrase, and whether anyone can be.
    pub prompt: &'a P,
    /// This machine's hostname, for the name `join` suggests.
    pub hostname: &'a str,
    /// Now.
    pub now: SystemTime,
    /// stderr.
    pub err: E,
}

impl JoinCmd {
    /// Read the invite, check it and this machine's standing, write, and say what changed: everything but
    /// the first exchange. The machine to exchange with first, unless it is this one.
    pub(crate) async fn admit<I: BufRead, P: Prompt, E: Paint>(
        &self,
        home: &Home,
        mut io: Io<'_, I, P, E>,
    ) -> eyre::Result<Option<NodeId>> {
        let (text, made) = self.read_invite(home, &mut io).await?;
        let invite = Invite::parse(&text)?;
        drop(text);

        // The invite, alone.
        let root = invite.standing.root().node_id()?;
        let file = swoosh::key_file::KeyFile::machine(home);
        let stored = file.load()?;
        let stored_key = stored
            .as_ref()
            .map(|stored| swoosh::identity::key_of(&file, stored))
            .transpose()?;
        // Whether an invite carried this machine's key, and from which root.
        let from = match stored_key {
            Some(key) => InviteMark::carried(home, key).await,
            None => None,
        };
        let own = match (&invite.seed, stored_key) {
            (Some(seed), stored) => {
                let carried = NodeId::from_ed25519_secret(seed);
                // A key this run made to print is no one's yet: the invite's own key takes its place.
                if let Some(stored) = stored
                    && stored != carried
                    && made != Some(stored)
                {
                    if let Some(from) = from {
                        // Never a swap: nothing in an invite proves which device it was made for, since its
                        // name is unsigned, so the person who knows runs the steps.
                        if from.root != Some(root) {
                            eyre::bail!("{ONLY_ITS_ROOT}");
                        }
                        // "The same root" is said only once that root's signature on the carried key holds,
                        // and the steps, which set this machine's key aside, only for an invite that could
                        // then join: never one ended, or revoked here.
                        let Ok(Some(until)) = invite.standing.cap().expiry() else {
                            eyre::bail!("this is not a swoosh invite");
                        };
                        let signed = invite
                            .standing
                            .cap()
                            .verify_member_at_root_without_revocation(
                                until,
                                carried.verify_key()?,
                                root.verify_key()?,
                            )
                            .is_ok();
                        if !signed {
                            eyre::bail!("this is not a swoosh invite");
                        }
                        refuse_spent(home, &invite.standing, until, io.now, root, carried)?;
                        eyre::bail!("{}", new_key_from_its_root(home.resident_presence().await?));
                    }
                    // The invite's name is unsigned: anyone who relays it can rewrite it, so no command
                    // printed here carries it, and the person fills in a name they know.
                    eyre::bail!(
                        "this invite carries its own key, and this machine already has one\n  Use the invite \
                         on a fresh machine, with an empty --home <dir>.\n  Or invite this machine's key:\n    \
                         swoosh invite <name> {stored}"
                    );
                }
                carried
            }
            (None, Some(stored)) => stored,
            (None, None) => eyre::bail!(
                "this invite is for a key this machine does not have yet\n  Ask for an invite with its key \
                 inside:\n    swoosh invite <name> --new-key"
            ),
        };
        let until = match invite.standing.cap().expiry() {
            Ok(Some(until)) => until,
            Ok(None) | Err(_) => eyre::bail!("this is not a swoosh invite"),
        };
        // Asked at the standing's own end, so an invite for this key that has ended reads as ended, not as
        // an invite for another key.
        let bound = invite
            .standing
            .cap()
            .verify_member_at_root_without_revocation(until, own.verify_key()?, root.verify_key()?)
            .is_ok();
        // A key that came in an invite joins no other root, even in an invite that carries that same key: whoever
        // made the first invite may hold it, and would be this device there too. A mark that cannot be read names
        // no root, so it joins none. Another root that signed this key in an invite of its own may list it now, so
        // the refusal says first where to revoke it. What is checked is that root's signature on this key, not a
        // list, and the invite's name is unsigned, so the revoke prints `<name>` for the person to fill in.
        if from.is_some_and(|from| from.root != Some(root)) {
            if bound && invite.seed.is_none() {
                eyre::bail!(
                    "this machine's key came in an invite, and works only with that root\n  \
                     The root that made this invite has signed this machine's key.\n  \
                     To revoke it, run this where the invite's root is kept:\n    \
                     swoosh revoke me/<name>\n  \
                     To set this machine's key aside:\n    \
                     swoosh leave\n  \
                     Then:\n    \
                     swoosh join"
                );
            }
            eyre::bail!("{ONLY_ITS_ROOT}");
        }
        if own == root {
            eyre::bail!("a machine cannot be its own root's device");
        }
        if !bound {
            match invite.seed {
                Some(_) => eyre::bail!("this is not a swoosh invite"),
                None if from.is_some() => eyre::bail!("{ONLY_ITS_ROOT}"),
                None => eyre::bail!(
                    "this invite is for another machine's key\n  This machine is {own}.\n  To invite this \
                     machine:\n    swoosh invite <name> {own}"
                ),
            }
        }
        refuse_spent(home, &invite.standing, until, io.now, root, own)?;
        let locked = matches!(stored, Some(Stored::Locked(_)));
        if locked && invite.seed.is_none() && !io.prompt.terminal() {
            eyre::bail!(
                "this machine's key has a passphrase: run this with -t after --, and paste the invite at the \
                 prompt"
            );
        }

        // Then this machine's standing. A switch that stopped before its pin left this machine trusting
        // the root it was leaving: this join finishes the switch, whichever invite it is given.
        let (standing, switching) = standing(home).await?;
        let was = match standing {
            Standing::Unpinned => switching,
            Standing::Device { pin, until: held } => {
                if pin == root && until < held {
                    // The pin is the invite's root, so the name the verified list under it gives this key is
                    // this device's own; with no list held, `<name>`. Never the invite's unsigned name: a
                    // revoke by a name anyone could have written ends whichever device holds it.
                    let name = swoosh::renewal::own_label(home)
                        .await
                        .map_or_else(|| "<name>".to_owned(), |label| label.to_string());
                    eyre::bail!(
                        "this invite ends sooner than this machine's current one\n  This invite ends {}.\n  \
                         This machine's current one ends {}.\n  It changes nothing here.\n  To end this \
                         device sooner, run this with your root:\n    swoosh revoke me/{name}\n  Then run this \
                         here:\n    swoosh leave --new-key\n  Then invite the new key.",
                        Date(unix(until)),
                        Date(unix(held))
                    );
                }
                if pin != root && !self.switch {
                    eyre::bail!(
                        "this invite is from a different root\n  This machine trusts:\n    root:{pin}\n  \
                         This invite is from:\n    root:{root}\n  To move this machine to the invite's \
                         root:\n    swoosh join --switch"
                    );
                }
                Some(pin)
            }
            Standing::HoldsRoot { .. } => eyre::bail!("{}", swoosh::root::KEPT_HERE),
            Standing::InterruptedMint { .. } => eyre::bail!(swoosh::standing::UNFINISHED_MINT),
        };
        // No `serve --admit` may run while this machine pins a root: asked under `home.lock` before a sealed key
        // is opened, and again under it for the writes, which a `serve --admit` records its root under.
        refuse_if_admitting(&HomeWrite::take(home).await?, home)?;
        // A sealed copy of the invite's key is opened by its own lock now: `home.lock` is never held while a
        // person is asked.
        let opened = match &invite.seed {
            Some(seed) => swoosh::identity::open_carried(seed, home, &mut Terminal)?,
            None => None,
        };

        // Then write, under one `home.lock`, once what was checked is read again under it.
        let home_lock = HomeWrite::take(home).await?;
        refuse_if_admitting(&home_lock, home)?;
        still(&home_lock, home, standing, switching).await?;
        let here = swoosh::identity::peek(home)?;
        let here_from = match here {
            Some(key) => InviteMark::carried(home, key).await,
            None => None,
        };
        if (here, here_from) != (stored_key, from) {
            eyre::bail!("{}", swoosh::standing::CHANGED);
        }
        // The mark before the key: a stop between leaves a mark for a key that is not here, which says nothing.
        if let Some(seed) = &invite.seed {
            InviteMark { key: own, root }.write(&home_lock, home)?;
            swoosh::identity::put_carried(&home_lock, home, seed, made, opened.as_ref())?;
        }
        // A root kept here is a revoked one, which every read takes as none: a revoke stopped after its
        // latch. It goes with the join, as it goes with a mint, so no later finish of that revoke can find
        // it beside this root's files.
        if Standing::revoked_root(home).await?.is_some() {
            match std::fs::remove_file(home.root_key()) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
        }
        swoosh::joining::join(
            &home_lock,
            home,
            Join {
                root,
                standing: &invite.standing,
                from: invite.from,
                name: &invite.name,
                // A stopped switch left the lists and `invited-by` of the root it was joining: written anew.
                pin_changes: was != Some(root) || switching.is_some(),
            },
        )?;
        // The root and the date print as the pin and the standing hold them now, read back under the lock
        // that wrote them, never as the invite named them: the check compares what this machine trusts.
        let Standing::Device {
            pin: pinned,
            until: held,
        } = Standing::read(home).await?
        else {
            eyre::bail!(
                "this command could not confirm which root this machine now trusts\n  To see what this \
                 machine trusts:\n    swoosh status"
            );
        };
        drop(home_lock);

        // A `serve` here reads the pin at every admission: it ended the old root's sessions, and admits the
        // new root's devices before the person has checked the key.
        let serving = swoosh::home::serve_running(home).await;
        let left = was
            .filter(|was| *was != pinned)
            .map(|was| format!("root:{was}"));
        let mut screen = Screen::default();
        if let Some(left) = &left {
            screen = screen.block(
                Block::default()
                    .text("This machine no longer trusts the root it had:".to_owned())
                    .row([Cell::Token(left)]),
            );
            if serving {
                screen = screen.block(sessions_end());
            }
        }
        let key = format!("root:{pinned}");
        let name = format!(
            "This machine is now me/{}, a device of this root,",
            invite.name
        );
        // Within a day, the time left in the date's place.
        let lasts = match Date(unix(held)).left(unix(io.now)) {
            Some(left) => format!("for {left}:"),
            None => format!("until {}:", Date(unix(held))),
        };
        let head = format!("{name} {lasts}");
        // A long name takes the head past 80: it wraps before its date, so the key still follows the colon.
        let joined = if head.chars().count() > swoosh::escape::LINE_WIDTH {
            Block::default().text(name).text(lasts)
        } else {
            Block::default().text(head)
        };
        let check = Block::default().text("An invite alone does not prove who sent it.".to_owned());
        // A key the invite carried is the invite maker's too, and `leave` sets it aside.
        let (check, undo) = match invite.seed {
            Some(_) => (
                check
                    .text("This machine's key came in that invite.".to_owned())
                    .text(swoosh::standing::FROM_AN_INVITE[1].to_owned()),
                "If it does not, leave this root and set this machine's key aside:",
            ),
            None => (check, "If it does not, leave this root:"),
        };
        screen = screen.block(joined.row([Cell::Token(&key)])).block(
            check
                .text(
                    "On the machine that keeps your root, check that swoosh status shows that root."
                        .to_owned(),
                )
                .text(undo.to_owned())
                .command("swoosh leave".to_owned()),
        );
        if serving {
            screen = screen
                .block(Block::default().text(
                    "A swoosh serve running here admits that root's devices now.".to_owned(),
                ));
        }
        if was.is_none() && !locked {
            screen = screen.block(unlocked(Enclave::BUILT));
        }
        screen.write(&mut io.err)?;
        Ok((invite.from != own).then_some(invite.from))
    }

    /// The invite's text: the argument, or a line of stdin. An argument that carries a key is refused at its
    /// field count, before anything in it is decoded, and its text is never echoed. Beside it, the key this
    /// run made to print, when the home had none.
    async fn read_invite<I: BufRead, P: Prompt, E: Paint>(
        &self,
        home: &Home,
        io: &mut Io<'_, I, P, E>,
    ) -> eyre::Result<(Zeroizing<String>, Option<NodeId>)> {
        if let Some(text) = self.invite.as_deref().filter(|text| *text != "-") {
            if fields(text) == 5 {
                eyre::bail!("this invite contains a private key; pass it on stdin: swoosh join");
            }
            return Ok((Zeroizing::new(text.to_owned()), None));
        }
        let mut made = None;
        if io.input_terminal {
            // Made on disk, under `home.lock` and only where a key may be made, so the key printed here outlives a
            // paste that never comes: the invite typed for it on the root's machine still joins it next time.
            let read = swoosh::identity::find_or_make(home, HalfMadeRoot::Refused).await?;
            made = read.made().map(|made| made.key);
            let key = read.key();
            // A key that came in an invite is never put in an `invite` command: typed where another root is
            // kept, it would make that root's device a key whoever made the first invite may hold.
            if InviteMark::carried(home, key).await.is_some() {
                writeln!(
                    io.err,
                    "This machine's key came in an invite, so it works only with that invite's root."
                )?;
                writeln!(io.err, "To join another root, first run:")?;
                writeln!(io.err, "  swoosh leave")?;
                write!(io.err, "Invite: ")?;
            } else {
                invite_for(read.made(), key, io.hostname).write(&mut io.err)?;
                write!(io.err, "Invite: ")?;
            }
            io.err.flush()?;
        }
        let mut text = Zeroizing::new(String::new());
        (&mut io.input).take(READ_CAP).read_line(&mut text)?;
        Ok((text, made))
    }
}

/// What bare `join` prints at a terminal before it waits for the invite: that it made `own`, where it did, with
/// no lock step since the result names one; then the `invite` command for `own`, alone on its line and whole. It
/// says where to run it, not that it makes this machine a device: a joined machine prints it too, to renew or
/// switch. Where the hostname leaves no name, the command holds `<name>` and the next line says to replace it.
fn invite_for<'a>(made: Option<&'a Made>, own: NodeId, hostname: &str) -> Screen<'a> {
    let suggested = swoosh::names::suggested_from(hostname);
    let (name, named) = match &suggested {
        Some(name) => (
            name.as_str(),
            "The name comes from this machine's hostname.",
        ),
        None => (
            "<name>",
            "Choose a name for this machine in place of <name>.",
        ),
    };
    Screen::default()
        .block(made.map_or_else(Block::default, |_| {
            Block::default().text(key::MADE.to_owned())
        }))
        .block(lock::failure(made.and_then(|made| made.failed.as_deref())))
        .block(
            Block::default()
                .text(
                    "To get an invite for this machine, run this where your root is kept,"
                        .to_owned(),
                )
                .text("or on your first machine if you have no root yet:".to_owned()),
        )
        .block(Block::default().command(format!("swoosh invite {name} {own}")))
        .block(Block::default().text(named.to_owned()))
        .block(Block::default().text("Then paste the invite it prints.".to_owned()))
}

/// How many `.`-separated fields an invite's text has after its prefix, read without decoding any.
fn fields(text: &str) -> usize {
    let text = text.trim();
    let body = text
        .get(..PREFIX.len())
        .filter(|head| head.eq_ignore_ascii_case(PREFIX))
        .and_then(|_| text.get(PREFIX.len()..))
        .unwrap_or(text);
    body.split('.').count()
}

/// Refuse an invite no join could take, whatever route leads to it: one that ended, one whose root this
/// machine revoked, and one whose standing or key `key` this machine's revocations or held list revoke.
fn refuse_spent(
    home: &Home,
    standing: &Link,
    until: SystemTime,
    now: SystemTime,
    root: NodeId,
    key: NodeId,
) -> eyre::Result<()> {
    if until <= now {
        eyre::bail!(
            "this invite ended on {}\n  With your root, run:\n    swoosh invite <name>\n  For a device that \
             starts from its invite each time, run:\n    swoosh invite <name> --new-key\n  Then join what it \
             prints.",
            Date(unix(until))
        );
    }
    if swoosh::config::is_revoked(home, root)? {
        eyre::bail!("root:{root} was revoked on this machine\n  Recovery is a new root.");
    }
    // No command: any `invite` step would need the invite's unsigned name, and nothing here undoes a revoke.
    if swoosh::joining::revoked_here(home, root, standing, key)? {
        eyre::bail!(
            "this invite was revoked on this machine\n  Ask whoever holds the root for a new invite."
        );
    }
    Ok(())
}

/// The refusal of an invite from the root this machine's key came from that carries another key: a machine
/// keeps one key until it leaves. `leave` prints the revoke of `me/<name>`, which at the root now names this
/// invite's key, so the steps say to skip it. The stop step prints only while a `serve` holds this home.
fn new_key_from_its_root(presence: ResidentPresence) -> String {
    let stop = match presence {
        ResidentPresence::Serving(_) => {
            "\n  First stop swoosh serve, which runs here:\n    swoosh stop"
        }
        ResidentPresence::Replacing | ResidentPresence::Free => "",
    };
    format!(
        "this machine already has a key from this root's invite\n  This invite carries another key from the \
         same root.\n  A machine keeps one key until it leaves.\n  Whoever made or saw an invite holds its \
         key.\n  Use this one only if it was made for this machine.{stop}\n  To set this machine's key \
         aside:\n    swoosh leave\n  Then run this again, and paste the invite:\n    swoosh join\n  Then \
         start swoosh serve:\n    swoosh serve\n  Skip the revoke that swoosh leave prints: it would end \
         this invite's key."
    )
}

/// Refuse, under `home.lock`, while a `serve --admit` runs on this home: a machine that pins a root admits
/// no other root's devices.
fn refuse_if_admitting(home_lock: &HomeWrite, home: &Home) -> eyre::Result<()> {
    if ServeLock::admitting(home_lock, home)?.is_some() {
        eyre::bail!("swoosh serve is running\n  Stop it first:\n    swoosh stop");
    }
    Ok(())
}

/// This machine's standing as `join` reads it, and the root a stopped switch was leaving. A join that
/// stopped after its standing and before its pin is no standing yet, so running `join` again finishes it:
/// a first join reads as no standing, and a switch as no standing beside the root its pin still names.
/// Every other damaged home refuses with its line: a key that came in an invite and stands under no root of
/// that invite's among them, which `leave` sets aside.
async fn standing(home: &Home) -> eyre::Result<(Standing, Option<NodeId>)> {
    match Standing::read(home).await {
        Ok(standing) => Ok((standing, None)),
        Err(StandingError::Damaged(Disagreement::StandingWithoutPin { .. })) => {
            Ok((Standing::Unpinned, None))
        }
        Err(StandingError::Damaged(Disagreement::StandingFromAnotherRoot { pin, .. })) => {
            Ok((Standing::Unpinned, Some(pin)))
        }
        Err(StandingError::Damaged(what)) => {
            eyre::bail!("{}", swoosh::standing::damaged_line(&what))
        }
        Err(other) => Err(other.into()),
    }
}

/// Refuse, under `home.lock`, when this machine's standing is no longer `was`, the one checked before the
/// key write and any prompt: another `join`, a `leave` or a mint ran meanwhile.
async fn still(
    _home_lock: &HomeWrite,
    home: &Home,
    was: Standing,
    switching: Option<NodeId>,
) -> eyre::Result<()> {
    let (now, now_switching) = standing(home).await?;
    if !now.same(&was) || now_switching != switching {
        eyre::bail!("{}", swoosh::standing::CHANGED);
    }
    Ok(())
}

/// What a first `join` says where this machine's key has no lock: a command per lock this build can put on
/// it, each alone on its line, so neither is a guess at which the person wants.
pub(crate) fn unlocked(enclave: Enclave) -> Block<'static> {
    let block = Block::default().text("This machine's key has no lock.".to_owned());
    let block = match enclave {
        Enclave::Here => block
            .text("To lock it with Touch ID:".to_owned())
            .command("swoosh lock touch-id".to_owned()),
        Enclave::Absent => block,
    };
    block
        .text("To lock it with a passphrase:".to_owned())
        .command("swoosh lock passphrase".to_owned())
}

/// What a change of root prints while `serve` runs, under the left root's block so `that root` has its
/// referent: what it cut, and what it did not.
pub(crate) fn sessions_end() -> Block<'static> {
    Block::default()
        .text(
            "Sessions this machine admitted under the root it no longer trusts end now,".to_owned(),
        )
        .text("including one you reached it through as a device of that root.".to_owned())
        .text("A session through a link this machine issued stays open.".to_owned())
}

/// One exchange with `from`, the machine that made the invite, so this machine holds your root's list of
/// devices from the start. Never printed: a machine that does not answer now is asked at the next sync.
pub(crate) async fn pull(dial: &impl Dial, from: NodeId) {
    let _ = swoosh::sync::once(dial, from).await;
}

/// `when` in unix seconds.
fn unix(when: SystemTime) -> u64 {
    when.duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

impl JoinCmd {
    /// Everything before the first exchange, on the real stdin, terminal and clock.
    pub async fn run_local(&self, home: &Home) -> eyre::Result<Option<NodeId>> {
        let stdin = io::stdin();
        let input_terminal = stdin.is_terminal();
        self.admit(
            home,
            Io {
                input: stdin.lock(),
                input_terminal,
                prompt: &Terminal,
                hostname: &swoosh::names::hostname(),
                now: SystemTime::now(),
                err: io::stderr(),
            },
        )
        .await
    }
}

/// The first exchange after a join, as a reaching verb: it binds this machine's key, which the join may
/// just have written, and presents the standing it just stored.
#[derive(Debug)]
pub struct JoinPull {
    /// The machine that made the invite.
    pub from: NodeId,
    /// The reach flags `join` was given.
    pub reach: ReachArgs,
}

impl swoosh::reaching::Reaching for JoinPull {
    fn reach_args(&self) -> &ReachArgs {
        &self.reach
    }

    /// The pull dials the machine that made the invite itself.
    fn dialed(&self) -> Option<&swoosh::peer::Peer> {
        None
    }

    fn identity(&self) -> swoosh::identity::Identity {
        self.bind_role().identity()
    }

    /// Dialing, as this machine: the other device's gate admits it by the standing it presents.
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(swoosh::credential::Credential::Family {
            present: None,
        })
    }
}

#[cfg(test)]
#[path = "join_tests.rs"]
mod join_tests;
