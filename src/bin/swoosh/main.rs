//! swoosh: work with a machine addressed by its public key, not its address.
//!
//! You give swoosh a peer's public key and it dials that peer directly, wherever the peer is on the
//! internet, across NATs, without you knowing the peer's address: no lookup, no account.
//! From that one connection swoosh does whatever you ask of the machine: today it stays reachable and
//! measures the link; as it grows, the same primitive carries files, tunnels, shared access, and
//! fetches. Under the hood every job is one cap-gated byte-stream to a key, behind a thin front door
//! per job, so the surface is broad while the core stays one thing.
//!
//! Today's verbs: `swoosh serve` prints this machine's key and stays reachable; `swoosh ping <peer>`
//! measures the round-trip time to a key; `swoosh speed <peer>` measures throughput; `swoosh status
//! <peer>` reports whether the link is direct or relayed; `swoosh contact add alice/laptop <key>` saves
//! a petname so `swoosh ping alice/laptop` works. A peer is a raw key or a saved
//! petname, interchangeably.
//!
//! Each command runs under a key of its own. `serve` must be reachable at one address, so it persists a
//! key and keeps a stable address across runs. The outward verbs only dial out, so they mint a throwaway
//! key each run unless you pin a home with `--home`/`SWOOSH_HOME` (the key then lives at `<home>/machine/key`).
//! The full verb arc (send, tunnel, share, fetch, run, cluster, MagicDNS names) is tracked in the README's
//! Roadmap; it ticks as it ships.

use std::path::PathBuf;

use bifrost::{Discovery, Node, Transport};
use clap::{CommandFactory, Parser, Subcommand};
use eyre::WrapErr as _;
use swoosh::contacts::{Contacts, ContactsStore};
use swoosh::escape::{error_head, log_causes};
use swoosh::home::Home;
use swoosh::identity::Identity;
use swoosh::peer::{Machine, Peer};
use swoosh::reaching::{BindRole, Reaching};
use swoosh::transport::{MdnsState, PeerHint};
use swoosh::{credential, reaching, transport};

// The verb modules this binary dispatches to, each its own tree beside the composition root. The
// library (`swoosh::`) keeps only the node engine and the domain modules the verbs drive.
use crate::commands::{
    contact, forward, invite, join, key, learning, leave, lock, ping, proxy, revoke, root, send,
    serve, service, share, speed, ssh, status, stop, sync,
};

mod commands;
mod decision;
mod help;
mod screen;

/// `--home`'s row, which fits 80 where `serve -h` sets its column.
const HOME_HELP: &str = "Use another home";

/// The end of `swoosh`'s own help: the default home of the platform this binary was built for
/// ([`swoosh::home::Home::resolve`]), and what a home is.
#[cfg(target_os = "macos")]
const HOMES: &str = "The default home is ~/Library/Application Support/swoosh.\n\
    Each home is its own machine, with its own key.";

/// The end of `swoosh`'s own help: the default home of the platform this binary was built for
/// ([`swoosh::home::Home::resolve`]), and what a home is.
#[cfg(not(target_os = "macos"))]
const HOMES: &str = "The default home is $XDG_STATE_HOME/swoosh, else ~/.local/state/swoosh.\n\
    Each home is its own machine, with its own key.";

#[derive(Debug, Parser)]
#[command(
    name = "swoosh",
    // Every usage line says `swoosh` whatever the program file is called (a release asset is
    // `swoosh-aarch64-macos`, a symlink may be `sw`): the docs teach `swoosh`, and the stop line's link
    // refusal reads `swoosh stop` in clap's usage to know the line was `stop`'s.
    bin_name = "swoosh",
    version,
    about = "Reach your own machines by their keys.",
    // The verbs print under the command table's headings, which clap has no section for.
    help_template = help::template(),
    after_help = HOMES,
    // A bare `swoosh` is a mistake, not a default action: print the help on stderr and exit 2. This
    // must hold even with `SWOOSH_HOME` set, but an env-backed global `--home` counts as an arg to clap,
    // so `arg_required_else_help` would fall to a terse "subcommand required" line there instead of the
    // help. So the subcommand is `Option` and the no-verb case is handled in `run`, one behavior whether
    // or not the env var is set.
    arg_required_else_help = true
)]
struct Cli {
    // clap appends the `[env: SWOOSH_HOME]` annotation itself from `env` below, so the help must NOT
    // spell the env var again (doing so double-prints it). The default home is in the top command's
    // help (`HOMES`): a long help here would lay out every verb's `--help` in clap's long form.
    #[arg(
        help = HOME_HELP,
        long = "home",
        id = "node-home",
        value_name = "dir",
        env = "SWOOSH_HOME",
        // Help names the variable, never its value: a home the user set is not printed back.
        hide_env_values = true,
        global = true
    )]
    home: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Serve services on this machine for those you admit
    #[command(after_help = serve::AT_LOGIN)]
    Serve(serve::ServeCmd),
    /// Stop swoosh serve here or on one of your own devices
    Stop(stop::StopCmd),
    /// Show or change what this machine serves
    Service {
        #[command(subcommand)]
        command: Option<service::ServiceCmd>,
    },
    /// Measure the round-trip time to a machine
    Ping(ping::PingCmd),
    /// Measure throughput to a machine
    Speed(speed::SpeedCmd),
    /// Show this machine, or how you reach another machine
    Status(status::StatusCmd),
    /// Forward a machine's service to a local port or stdout
    Forward(forward::ForwardCmd),
    /// Mint a local URL that reaches an origin through a machine you name
    Proxy(proxy::ProxyCmd),
    /// Push a file or directory to a machine
    #[command(name = "send")]
    Send(send::SendCmd),
    /// Bring your device list up to date with your other devices, both ways
    Sync(sync::SyncCmd),
    /// Save or remove another person's key under a name
    #[command(subcommand)]
    Contact(contact::ContactCmd),
    /// Show this machine's key, making it first if there is none
    ///
    /// The key alone goes to stdout, so KEY=$(swoosh key) works on a new home.
    Key(key::KeyCmd),
    // `touch-id` is a method on a macOS build only, so the summary names Touch ID there only.
    #[cfg_attr(
        target_os = "macos",
        doc = "Lock this machine's key with a passphrase or Touch ID"
    )]
    #[cfg_attr(
        not(target_os = "macos"),
        doc = "Lock this machine's key with a passphrase"
    )]
    Lock(lock::LockCmd),
    /// Copy, restore or forget your root, or change its locks
    #[command(
        subcommand,
        subcommand_required = true,
        arg_required_else_help = true,
        after_help = "To see how to end a root for good:\n  swoosh revoke --help"
    )]
    Root(root::RootCmd),
    /// Add one of your devices, or renew it; bare invite lists what is due
    Invite(invite::InviteCmd),
    /// Make this machine one of your devices, from an invite
    Join(join::JoinCmd),
    /// Stop being one of your devices
    Leave(leave::LeaveCmd),
    /// Take back a share or a device, or end a root for good
    Revoke(revoke::RevokeCmd),
    /// Reach a machine's sshd; runs the system ssh
    Ssh(ssh::SshCmd),
    /// Make a link to a service for a person, a device, a key, or anyone
    Share(share::ShareCmd),
}

/// Declare the reaching verbs ONCE: the list below becomes both the [`Outward`] enum and its whole
/// [`Reaching`] impl, so a verb joins the reach family by adding one line rather than an arm in each of
/// four parallel matches. Four hand-written arm lists is the shape the retired `self_badge()` drifted in:
/// nothing keeps them in step but the author's eye, and a `_` wildcard in any one of them silently admits
/// a verb that never stated its auth need. Generated, the four cannot disagree, and a verb missing from the
/// list is a compile error at [`Command::split`] rather than a verb that reaches a gate carrying nothing.
///
/// Earned by that invariant, not by the keystrokes: the forwarding is mechanical and identical per arm.
/// How each verb runs is not generated here: [`Outward::split`] names that per verb, by hand, because
/// the verbs' bodies take different arguments.
macro_rules! reaching_verbs {
    ($($(#[$note:meta])* $verb:ident($cmd:ty)),+ $(,)?) => {
        /// A verb that reaches a peer: it binds a transport and dials. Split from the local `contact` group,
        /// which touches only the address book and never composes a transport.
        enum Outward {
            $($(#[$note])* $verb($cmd),)+
        }

        impl Reaching for Outward {
            /// The reach-family flags this verb carries (`--local`, `--peer`, `--relay`, `--resolver`).
            /// Shared by every reaching verb and no local one, so they are flattened into each reach command
            /// rather than made a root global; the composition root reads them here to pick the bind mode,
            /// the reach services, and the discovery seed.
            fn reach_args(&self) -> &transport::ReachArgs {
                match self {
                    $(Self::$verb(cmd) => cmd.reach_args(),)+
                }
            }

            /// The peer the selected verb dials, for the stale-list exchange beside it.
            fn dialed(&self) -> Option<&swoosh::peer::Peer> {
                match self {
                    $(Self::$verb(cmd) => cmd.dialed(),)+
                }
            }

            /// The identity this verb binds under. For the reach-outward verbs it derives from the bind
            /// role's credential (`Family -> PersistedIfPresent`), so identity and badge cannot disagree;
            /// `serve` declares `Persisted` explicitly, because a stable address is its whole job.
            fn identity(&self) -> Identity {
                match self {
                    $(Self::$verb(cmd) => cmd.identity(),)+
                }
            }

            /// What this verb's bind is for, and (when it dials) what it presents. Read BEFORE the bind,
            /// since it selects the iroh constructor: only `serve` publishes, so a short-lived command
            /// cannot overwrite the live record (0.9.0 F1), and only a dialing verb resolves slots.
            fn bind_role(&self) -> BindRole {
                match self {
                    $(Self::$verb(cmd) => cmd.bind_role(),)+
                }
            }
        }
    };
}

reaching_verbs! {
    Serve(serve::ServeCmd),
    Ping(ping::PingCmd),
    Speed(speed::SpeedCmd),
    Status(status::StatusCmd),
    Proxy(proxy::ProxyCmd),
    /// `swoosh forward`: the generic dial, any service, any local end. Presents a membership badge (like
    /// `ping`/`send`), which a link typed as the peer overrides, so it rides the reach path under the
    /// persisted identity when one exists.
    Forward(forward::ForwardCmd),
    /// `swoosh send`: push files to a peer's gated `recv:` service. Presents a membership badge (like
    /// `ping`/`speed`), so it rides the reach path under the persisted identity when one exists.
    Send(send::SendCmd),
    /// `swoosh stop me/<name>` for another of your devices, once resolved locally: ask its member-only
    /// `control.serve` for a graceful stop. Presents this device's membership badge, so it rides the
    /// reach path under the persisted identity when one exists.
    Stop(stop::StopDevice),
    /// `swoosh sync`: exchange with every live device of your root. Presents this machine's standing and
    /// binds its own key, so each device's gate admits it as one of your devices.
    Sync(sync::SyncCmd),
    /// `swoosh invite <name> …`: a root act that syncs with your devices before it signs and offers them
    /// its cut after. Presents this machine's standing, like `sync`. A bare `invite` splits to a local read.
    Invite(invite::InviteCmd),
    /// `swoosh join`'s first exchange, with the machine that made the invite: it presents the standing the
    /// join just stored, under this machine's key.
    Join(join::JoinPull),
    /// `swoosh revoke me/<name>` with your root, once this machine's block is written: a root act that
    /// syncs with your devices before it signs and offers them its cut after, like `invite`.
    Revoke(revoke::RevokeRoot),
    /// `swoosh root restore <dir>`'s exchange, once the root is written: it presents the standing the
    /// restore just wrote, under this machine's key, to bring the restored root up to date.
    RootRestore(Box<root::restore::RestoreSync>),
}

impl Command {
    /// This command's path in swoosh's command table, without `swoosh` (`serve`, `root lock`): the words the
    /// Touch ID dialog names. Literals from a match with no wildcard at any level, so a new command does not
    /// build until it names itself, and nothing typed after the command (a peer, a service, a path) is in it.
    const fn path(&self) -> &'static str {
        match self {
            Self::Serve(_) => "serve",
            Self::Stop(_) => "stop",
            Self::Service { command } => match command {
                None => "service",
                Some(service::ServiceCmd::Add(_)) => "service add",
                Some(service::ServiceCmd::Rm(_)) => "service rm",
                Some(service::ServiceCmd::On(_)) => "service on",
                Some(service::ServiceCmd::Off(_)) => "service off",
            },
            Self::Ping(_) => "ping",
            Self::Speed(_) => "speed",
            Self::Status(_) => "status",
            Self::Forward(_) => "forward",
            Self::Proxy(_) => "proxy",
            Self::Send(_) => "send",
            Self::Sync(_) => "sync",
            Self::Contact(cmd) => match cmd {
                contact::ContactCmd::Add(_) => "contact add",
                contact::ContactCmd::Rm(_) => "contact rm",
            },
            Self::Key(_) => "key",
            Self::Lock(_) => "lock",
            Self::Root(cmd) => match cmd {
                root::RootCmd::Backup(_) => "root backup",
                root::RootCmd::Forget(_) => "root forget",
                root::RootCmd::Restore(_) => "root restore",
                root::RootCmd::Lock(_) => "root lock",
            },
            Self::Invite(_) => "invite",
            Self::Join(_) => "join",
            Self::Leave(_) => "leave",
            Self::Revoke(_) => "revoke",
            Self::Ssh(_) => "ssh",
            Self::Share(_) => "share",
        }
    }

    /// Split the parsed verb into the local `contact` group (no transport) or a reaching verb (binds
    /// one). The two paths diverge before any transport is composed, so `contact add` never spins up an
    /// endpoint it does not need.
    fn split(self) -> Verb {
        match self {
            Self::Contact(cmd) => Verb::Contact(cmd),
            Self::Key(cmd) => Verb::Key(cmd),
            Self::Lock(cmd) => Verb::Lock(cmd),
            Self::Root(cmd) => match cmd.split() {
                root::Split::Local(local) => Verb::Root(local),
                root::Split::Restore(restore) => Verb::RootRestore(Box::new(restore)),
            },
            // A bare `invite` lists what is due from the root's records and dials nothing; a named one is a
            // root act that syncs and offers, so it binds a transport.
            Self::Invite(cmd) => match cmd.name {
                Some(_) => Verb::Outward(Outward::Invite(cmd)),
                None => Verb::Invite(cmd),
            },
            Self::Join(cmd) => Verb::Join(cmd),
            Self::Leave(cmd) => Verb::Leave(cmd),
            Self::Revoke(cmd) => Verb::Revoke(cmd),
            Self::Ssh(cmd) => Verb::Ssh(cmd),
            Self::Share(cmd) => Verb::Share(cmd),
            Self::Forward(cmd) => Verb::Outward(Outward::Forward(cmd)),
            Self::Send(cmd) => Verb::Outward(Outward::Send(cmd)),
            Self::Sync(cmd) => Verb::Outward(Outward::Sync(cmd)),
            // `stop` resolves its machine against the list of your devices first, with no transport: only
            // another of your devices goes on to dial.
            Self::Stop(cmd) => Verb::Stop(cmd),
            // The service group stays local: bare output reads the saved list and control socket; edits
            // change the saved configuration. No transport is composed.
            Self::Service { command } => Verb::Service(command),
            Self::Serve(cmd) => Verb::Outward(Outward::Serve(cmd)),
            Self::Ping(cmd) => Verb::Outward(Outward::Ping(cmd)),
            Self::Speed(cmd) => Verb::Outward(Outward::Speed(cmd)),
            // A bare `status` (no peer) reports THIS machine from its own files; with a peer it reaches out
            // and reports its path. Split here so the bare case never composes a transport.
            Self::Status(cmd) => match cmd.peer {
                Some(_) => Verb::Outward(Outward::Status(cmd)),
                None => Verb::Status(cmd),
            },
            Self::Proxy(cmd) => Verb::Outward(Outward::Proxy(cmd)),
        }
    }
}

/// The three kinds of verb, once split: purely local, a launcher, or reaching outward over a transport.
enum Verb {
    /// Edits the address book; needs no transport.
    Contact(contact::ContactCmd),
    /// Prints this machine's key, making it first if there is none; needs only the home.
    Key(key::KeyCmd),
    /// Shows, adds, changes or removes a lock on this machine's key; needs only the home.
    Lock(lock::LockCmd),
    /// `root backup`, `forget` or `lock`: needs only the home.
    Root(root::Local),
    /// `root restore`: checks, asks and writes locally, then exchanges as a reaching verb.
    RootRestore(Box<root::restore::RestoreCmd>),
    /// A bare `swoosh invite`: what is due, from the root's records; it binds no transport. With a name it is
    /// a reaching verb instead.
    Invite(invite::InviteCmd),
    /// Joins a root from an invite: checks and writes locally, then makes one exchange as a reaching verb.
    Join(join::JoinCmd),
    /// Leaves the root this machine trusts; needs only the home.
    Leave(leave::LeaveCmd),
    /// Takes back a link, a device, or what was shared with a contact: blocks here first, with no
    /// transport; a device's part that needs your root then runs as a reaching verb.
    Revoke(revoke::RevokeCmd),
    /// Reads the address book to resolve a peer, then execs the system `ssh` over the overlay. A launcher:
    /// it reaches a peer, but binds no transport of its own (tightbeam, run as ssh's `ProxyCommand`, does),
    /// so it dispatches beside the local verbs, off the store, before any transport is composed.
    Ssh(ssh::SshCmd),
    /// Show or edit this home's services without composing a transport.
    Service(Option<service::ServiceCmd>),
    /// `swoosh stop [me/<name>]`: resolves the machine against the list of your devices with no transport,
    /// and stops this machine over its control socket; another of your devices goes on as a reaching verb.
    Stop(stop::StopCmd),
    /// A bare `swoosh status` (no peer): this machine, read from its own files; it binds no transport.
    /// With a peer it is a reaching verb instead.
    Status(status::StatusCmd),
    /// Makes a link with this machine's key, or a shorter copy of a link, wholly offline. Binds no
    /// transport.
    Share(share::ShareCmd),
    /// Reaches a peer; binds a transport.
    Outward(Outward),
}

impl Outward {
    /// Whether a dial of this verb may teach the machine's root: `ping`, `speed`, `status <machine>` and
    /// `send`, under this home's own key, where the answer can be told once the verb has printed. Never
    /// `forward` (the ssh bridge among its uses: its stderr is ssh's, and ssh ends it at the session's end),
    /// `proxy`, a link to anyone's throwaway key, or a verb that dials your own devices itself.
    fn teaches_root(&self) -> bool {
        let verb = match self {
            Self::Ping(_) | Self::Speed(_) | Self::Status(_) | Self::Send(_) => true,
            Self::Serve(_)
            | Self::Proxy(_)
            | Self::Forward(_)
            | Self::Stop(_)
            | Self::Sync(_)
            | Self::Invite(_)
            | Self::Join(_)
            | Self::Revoke(_)
            | Self::RootRestore(_) => false,
        };
        verb && matches!(
            self.bind_role(),
            BindRole::Dialing(credential::Credential::Family { .. })
        )
    }

    /// Claim the home for a `serve` (a no-op for every other verb): its lock and control socket, and the
    /// services it starts with, taken before anything else is opened, written or bound.
    async fn claim(self, home: &Home) -> eyre::Result<Self> {
        match self {
            Self::Serve(cmd) => Ok(Self::Serve(cmd.claim(home).await?)),
            verb => Ok(verb),
        }
    }
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Print the error's head, not eyre's `Debug` form: returning `eyre::Result` from `main` trails a
    // source `Location:` (and a spantrace) that is noise to a user and reads as "go read our source".
    // `print_error` prints the head with a system error's kind in swoosh's words, and logs the cause
    // chain at `debug`; the backtrace stays behind `RUST_BACKTRACE` for anyone debugging.
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(report) => {
            // A run through `serve` that failed printed its error itself, before finishing its reading.
            if !report.is::<commands::through_serve::Reported>() {
                print_error(&report, &mut std::io::stderr());
            }
            std::process::ExitCode::FAILURE
        }
    }
}

/// A root act's error after it landed: what [`Landed`](commands::through_serve::Landed) on its own lines,
/// then the error, on `err`, and [`Reported`](commands::through_serve::Reported) for the exit 1. Any other
/// error is returned as it is, for the composition root to print.
fn landed_then(report: eyre::Report, err: &mut impl screen::Paint) -> eyre::Report {
    use commands::through_serve::{ActLanded, Reported};

    match report.downcast::<ActLanded>() {
        Ok(ActLanded { landed, report }) => {
            let _ = writeln!(err, "{landed}");
            print_error(&report, err);
            Reported.into()
        }
        Err(report) => report,
    }
}

/// Print `report` as a run's error line, its [`error_head`] on `err`, `error:` styled where `err` shows
/// it. Its whole cause chain goes to the log first ([`log_causes`]), which shows it only at
/// `RUST_LOG=swoosh::cause=debug`.
fn print_error(report: &eyre::Report, err: &mut impl screen::Paint) {
    log_causes(report);
    // Never `eprintln!`, which panics when the write fails: stderr can be a socket whose writing
    // `forward -` has already ended with its stdout, and the run must still exit 1.
    // One write, so a line logged beside it cannot land inside it.
    let _ = err.write_all(error_lines(report, &*err).as_bytes());
}

/// The bytes [`print_error`] writes for `report` on `on`, and nothing else builds them, so a test holds a
/// refusal to the screen law on exactly what a person sees: plain on a writer that shows no style.
fn error_lines(report: &eyre::Report, on: &impl screen::Paint) -> String {
    let error = screen::Style::ERROR.paint("error:", on);
    format!("{error} {}\n", error_head(report))
}

/// Parse `argv`. A `forward` missing only its local end is refused with [`forward::NO_LOCAL_END`], which says
/// what `-` means where clap's own required-argument line shows only the metavar; a `stop` given more than
/// one machine is refused with [`stop::ONE_MACHINE`], and one given a link or a path with
/// [`stop::A_LINK_STOPS_NOTHING`]; an `invite` given a root's key for the device's is refused with
/// [`invite::ROOT_IS_NO_MACHINE`], and a `serve --admit` given a machine's key with
/// [`serve::ADMIT_TAKES_A_ROOT`]. A `forward` whose `--peer` gives one key more addresses than one dial
/// takes is refused with [`transport::CrowdedHints`]. A reserved word in a service slot is refused with
/// [`ReservedService`](swoosh::names::ReservedService)'s line, and a name under `me/` given to `contact add`
/// with [`contact::MeIsYourRoots`]'s; a first word of `root lock` that is no method with
/// [`NotAMethod`](root::lock::NotAMethod)'s. A serve argument conflict between positional definitions and relative flags uses a fixed message instead of echoing operand values. Every other error is clap's own. Refused here, at parse, so nothing is
/// read, opened or bound first, the home included.
fn parse_from<I, T>(argv: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString>,
{
    let argv: Vec<std::ffi::OsString> = argv.into_iter().map(Into::into).collect();
    let parsed = Cli::try_parse_from(&argv);
    // A reserved word in any service slot, refused with its own line under the usage of the verb it was
    // typed to, rather than in clap's `invalid value` frame. Checked before the match, as no arm below reads
    // a reserved word.
    if let Err(error) = &parsed
        && let Some(reserved) = reserved_service(error)
    {
        let path = verb_path(&argv);
        let path: Vec<&str> = path.iter().map(String::as_str).collect();
        return Err(usage(&path, &reserved.to_string()));
    }
    // A first word of `root lock` that is no method: its lines whole, under the leaf's usage.
    if let Err(error) = &parsed
        && let Some(refused) = core::error::Error::source(error)
            .and_then(|cause| cause.downcast_ref::<root::lock::NotAMethod>())
    {
        return Err(usage(&["root", "lock"], &refused.to_string()));
    }
    // A name under `me/` given to `contact add`: its lines whole, under the leaf's usage, as the run's own
    // refusal of the same name prints them.
    if let Err(error) = &parsed
        && core::error::Error::source(error)
            .is_some_and(|cause| cause.is::<contact::MeIsYourRoots>())
    {
        return Err(usage(
            &["contact", "add"],
            &contact::MeIsYourRoots.to_string(),
        ));
    }
    match parsed {
        Err(error) if error.kind() == clap::error::ErrorKind::ArgumentConflict => {
            // Clap may include operand values in a conflict. Confirm this particular conflict with
            // the same parser, without its positional exclusion, then return only approved fixed text.
            let lenient = Cli::command().mut_subcommand("serve", |serve| {
                serve.mut_arg("services", |services| {
                    services.conflicts_with(clap::builder::Resettable::<clap::Id>::Reset)
                })
            });
            match lenient.try_get_matches_from(&argv) {
                Ok(matches)
                    if matches.subcommand().is_some_and(|(verb, args)| {
                        verb == "serve"
                            && args.contains_id("services")
                            && (args.contains_id("with") || args.contains_id("without"))
                    }) =>
                {
                    Err(usage(
                        &["serve"],
                        "--with and --without cannot be used with services typed on the command line",
                    ))
                }
                _ => Err(error),
            }
        }
        Err(error) if error.kind() == clap::error::ErrorKind::MissingRequiredArgument => {
            // The model again with only `forward`'s local end optional: a line it accepts was missing that
            // slot and nothing else. A line it refuses too was missing something else, and clap's own
            // error stands.
            let lenient = Cli::command().mut_subcommand("forward", |forward| {
                forward.mut_arg(forward::LOCAL_END, |end| end.required(false))
            });
            match lenient.try_get_matches_from(&argv) {
                Ok(_) => Err(usage(&["forward"], forward::NO_LOCAL_END)),
                Err(_) => Err(error),
            }
        }
        Err(error) if error.kind() == clap::error::ErrorKind::UnknownArgument => {
            // The model again with `stop` taking any number of plain words: a line it accepts was refused
            // only for its extra machines. A line it refuses too stays clap's own error, unless the
            // argument clap names is a link typed as a second machine: refused with the fixed line
            // instead, so its token is never printed back.
            let lenient = Cli::command().mut_subcommand("stop", |stop| {
                stop.mut_arg(stop::MACHINE, |machine| {
                    machine
                        .num_args(1..)
                        .action(clap::ArgAction::Append)
                        .value_parser(clap::builder::NonEmptyStringValueParser::new())
                })
            });
            match lenient.try_get_matches_from(&argv) {
                Ok(_) => Err(usage(&["stop"], stop::ONE_MACHINE)),
                Err(_) if stop_link_unexpected(&error) => {
                    Err(usage(&["stop"], stop::A_LINK_STOPS_NOTHING))
                }
                Err(_) => Err(error),
            }
        }
        // A machine's key typed to `serve --admit`, refused here rather than in clap's frame, which would
        // echo the key.
        Err(error)
            if core::error::Error::source(&error)
                .is_some_and(|cause| cause.is::<serve::MachineAdmitted>()) =>
        {
            Err(usage(&["serve"], serve::ADMIT_TAKES_A_ROOT))
        }
        // A root's key where `invite`'s machine key goes, refused here, before anything binds, with no echo
        // of the key.
        Ok(Cli {
            command:
                Some(Command::Invite(invite::InviteCmd {
                    key: Some(ref key), ..
                })),
            ..
        }) if swoosh::root_key::is_prefixed(key) => {
            Err(usage(&["invite"], invite::ROOT_IS_NO_MACHINE))
        }
        // A link or a path where `stop`'s machine goes, refused here with no echo of what was typed, so a
        // pasted link's token is never printed back.
        Ok(Cli {
            command:
                Some(Command::Stop(stop::StopCmd {
                    machine: Some(stop::Aim::Link),
                    ..
                })),
            ..
        }) => Err(usage(&["stop"], stop::A_LINK_STOPS_NOTHING)),
        other => other,
    }
}

/// The reserved word a service slot's parser refused, when that is what `error` is: the parser's own error
/// is its cause, a [`ReservedService`](swoosh::names::ReservedService) or the name rule's error carrying one.
fn reserved_service(error: &clap::Error) -> Option<swoosh::names::ReservedService> {
    use swoosh::names::{NameError, ReservedService};

    let cause = core::error::Error::source(error)?;
    if let Some(reserved) = cause.downcast_ref::<ReservedService>() {
        return Some(*reserved);
    }
    match cause.downcast_ref::<NameError>()? {
        NameError::ReservedService(reserved) => Some(*reserved),
        NameError::NotAName(_) | NameError::Reserved(_) => None,
    }
}

/// The subcommand words `argv` names (`["service", "off"]`), walked through clap's own model one word at a
/// time, so a usage error found in a parser prints the usage of the leaf it was typed to. A word that names
/// no subcommand of the one reached is passed over.
fn verb_path(argv: &[std::ffi::OsString]) -> Vec<String> {
    let mut command = Cli::command();
    let mut path = Vec::new();
    for word in argv.iter().skip(1).filter_map(|word| word.to_str()) {
        // A clone, as `usage` takes one: a borrow taken here would outlive the walk.
        if let Some(sub) = command.find_subcommand(word).cloned() {
            path.push(word.to_owned());
            command = sub;
        }
    }
    path
}

/// Whether `error`, an unexpected argument, is a link or a path typed on a `stop` line: the argument clap
/// names sorts as a link, and the usage clap shows is `stop`'s. Read from clap's own error rather than argv,
/// so a path given to another flag (`--home ./x`) never reads as a machine.
fn stop_link_unexpected(error: &clap::Error) -> bool {
    use clap::error::{ContextKind, ContextValue};

    let Some(ContextValue::String(unexpected)) = error.get(ContextKind::InvalidArg) else {
        return false;
    };
    let Some(ContextValue::StyledStr(usage)) = error.get(ContextKind::Usage) else {
        return false;
    };
    usage.to_string().contains("swoosh stop")
        && matches!(stop::Aim::parse(unexpected), Ok(stop::Aim::Link))
}

/// Show the local service list or run a service edit.
///
/// Edit usage errors exit 2; a failed detail read exits 1 without partial rows.
async fn run_service(cmd: Option<service::ServiceCmd>, home: &Home) -> eyre::Result<()> {
    use service::toggle::Way;

    let Some(cmd) = cmd else {
        return service::view::View.run(home).await;
    };
    let (leaf, done) = match cmd {
        service::ServiceCmd::Add(add) => ("add", add.run(home).await),
        service::ServiceCmd::Rm(rm) => ("rm", rm.run(home).await),
        service::ServiceCmd::On(on) => ("on", on.run(home, Way::On).await),
        service::ServiceCmd::Off(off) => ("off", off.run(home, Way::Off).await),
    };
    let Err(report) = done else {
        return Ok(());
    };
    match report.downcast_ref::<service::Usage>() {
        Some(service::Usage(usage)) => usage_error(&["service", leaf], usage),
        None => Err(report),
    }
}

/// Exit as clap does on a usage error of the command at `path` (`["root", "lock"]`): `error: <message>`, its
/// usage line, and exit 2. For a usage error found only once the verb runs, such as stdin that held no link.
fn usage_error(path: &[&str], message: &str) -> ! {
    usage(path, message).exit()
}

/// The usage error [`usage_error`] exits with: the command `path` names, walked one word at a time, so a
/// leaf prints its own usage and never its parent's. A word that names no subcommand stops the walk there.
fn usage(path: &[&str], message: &str) -> clap::Error {
    let mut command = Cli::command();
    // Built first, so each subcommand carries its full name (`swoosh root lock`) into its usage line.
    command.build();
    for word in path {
        match command.find_subcommand(word) {
            // A clone, on the way to an exit: a borrow taken in one arm would outlive the walk.
            Some(sub) => command = sub.clone(),
            None => break,
        }
    }
    command.error(clap::error::ErrorKind::InvalidValue, message)
}

/// The verb word typed (`ping`) and the reach flag typed on it, if any, read from `argv` by clap's own model:
/// the word so a usage error a verb exits with once it runs prints that verb's usage line, and the flag
/// because only clap's matches can tell a typed flag from its variable.
fn typed(argv: &[std::ffi::OsString]) -> (Option<String>, Option<transport::BareReachFlag>) {
    let Ok(matches) = Cli::command().try_get_matches_from(argv) else {
        return (None, None);
    };
    let Some((verb, sub)) = matches.subcommand() else {
        return (None, None);
    };
    // Only the forms that may reach no machine ask; every other verb's matches may not hold these ids.
    let bare = match verb {
        "status" | "stop" => transport::ReachArgs::typed_bare(sub),
        _ => None,
    };
    (Some(verb.to_owned()), bare)
}

/// Exit 2 when `reach` gives a reach flag the selected bind would never read, as clap's own usage errors
/// do, under the usage line of the command at `path`.
fn unused_reach(path: &[&str], reach: &transport::ReachArgs) {
    if let Err(unused) = reach.reject_unused_reach() {
        usage_error(path, &unused.to_string());
    }
}

/// The one machine `peer` names in `contacts`, or exit 2 when it is not one machine. A bare person with
/// one machine saved is announced on stderr, once, before anything is dialed. A link with no usable key is
/// an error, not a usage error.
fn resolve_machine(
    peer: &Peer,
    contacts: &Contacts,
    verb: &str,
    argv: &[std::ffi::OsString],
) -> eyre::Result<Machine> {
    match peer.machine(contacts) {
        Ok(machine) => {
            if let Some(line) = commands::machine::picked(&machine) {
                eprintln!("{line}");
            }
            Ok(machine)
        }
        Err(error) => match commands::machine::usage(&error, verb, argv, &peer.to_string()) {
            Some(message) => usage_error(&[verb], &message),
            None => Err(error.into()),
        },
    }
}

/// The log when `RUST_LOG` names nothing: swoosh's own errors, and no dependency's at all. The log is not
/// a place a person looks, so a transport's or resolver's error during a normal run (a relay channel
/// closing as a dial ends) stays off their stderr. swoosh's own errors stay: a serving node says there that
/// it admits no link while its grants ledger cannot be read. The directive matches a target by prefix, so
/// `swoosh` covers the library's modules and the binary's alike.
const DEFAULT_LOG: &str = "off,swoosh=error";

/// The subscriber filter: `RUST_LOG` when it names at least one directive, else [`DEFAULT_LOG`]. An empty or
/// all-invalid `RUST_LOG` names none, and reads as unset rather than as everything off or everything on.
/// `parse_lossy` never fails, so a malformed directive beside a valid one is ignored rather than aborting
/// the binary.
fn log_filter(directives: Option<String>) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::filter::Directive;

    // The same split `parse_lossy` makes, so "names a directive" here and there agree.
    let names_one = |text: &String| {
        text.split(',')
            .any(|directive| !directive.is_empty() && directive.parse::<Directive>().is_ok())
    };
    tracing_subscriber::EnvFilter::builder().parse_lossy(
        directives
            .filter(names_one)
            .unwrap_or_else(|| DEFAULT_LOG.to_owned()),
    )
}

/// The real entry point, split from `main` so a failure prints its clean line rather than eyre's `Debug`
/// form (see the note in `main`).
async fn run() -> eyre::Result<()> {
    use tracing_subscriber::util::SubscriberInitExt as _;

    let directives = std::env::var_os(tracing_subscriber::EnvFilter::DEFAULT_ENV);
    tracing_subscriber::fmt()
        .with_env_filter(log_filter(
            directives.and_then(|value| value.into_string().ok()),
        ))
        // Diagnostics ride stderr, never stdout: stdout is a verb's product (`swoosh forward -` writes the
        // stream there) and the action's public log, so a log line must not interleave. The action holds
        // serve's stderr in a file and echoes it only on failure, redacted.
        .with_writer(std::io::stderr)
        .finish()
        .init();

    // Kept whole: a refusal of a mistyped machine hands back this very line with only the machine replaced.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let cli = parse_from(&argv).unwrap_or_else(|error| error.exit());
    let (verb_word, typed_reach) = typed(&argv);

    // No verb given (a bare `swoosh`, even with `SWOOSH_HOME` set): a mistake, so the help goes to stderr
    // with exit 2, as clap's own `arg_required_else_help` does (stdout stays empty, no `error:` line).
    // See the note on `Cli` for why this is handled here rather than by that attribute alone.
    let Some(command) = cli.command else {
        eprint!("{}", Cli::command().render_help());
        std::process::exit(2);
    };
    // Named before the split, which consumes the command, and before any verb can open a key.
    swoosh::touch::for_command(command.path());
    let verb = command.split();

    // The node home, resolved ONCE from `--home`/`SWOOSH_HOME` (else the platform default): every
    // node path (identity key, signet, badge, contacts, denylist, ledger) derives from it, so a verb never
    // re-derives one and two verbs can never disagree on where the store is.
    let home = Home::resolve(cli.home)?;
    // Before any verb reads it: a trust file another user could have written is never loaded.
    home.check_trust_files()?;
    // And a key file others can read, this machine's or a root kept here, is refused with its own line,
    // never the key store's.
    home.check_key_file()?;

    // Local verbs run here, before any transport is composed: `contact` only edits the address book. A
    // reaching verb falls through to bind a transport below.
    // The `--peer` addresses as each machine's hints, for a verb whose Opens through `serve` carry them:
    // checked once, at the arm, and kept for the route.
    let mut hints = std::collections::HashMap::new();
    let reach = match verb {
        // A bare `swoosh status` (no peer): this machine, from its own files. It never dials; with a
        // peer it is a reach verb. A reach flag typed on it exits 2; one set in the environment is ignored.
        Verb::Status(cmd) => {
            if let Some(flag) = typed_reach {
                usage_error(&["status"], &flag.to_string());
            }
            return cmd.run_local(&home).await;
        }
        // `swoosh stop`: every shape the list of your devices refuses exits 2 here, before any transport
        // is composed, and this machine stops over its control socket. Only another of your devices binds.
        Verb::Stop(cmd) => match cmd.run_local(&home, typed_reach).await {
            // Its `--peer` addresses are checked here as the other dialing verbs' are: what one Open could
            // not carry is usage, `serve` running or not, before `serve` is asked.
            Ok(Some(device)) => {
                hints = hints_or_usage(&["stop"], device.reach_args());
                Outward::Stop(device)
            }
            Ok(None) => return Ok(()),
            Err(report) => match report.downcast_ref::<stop::Usage>() {
                Some(usage) => usage_error(&["stop"], &usage.0),
                None => return Err(report),
            },
        },
        // Bare service output reads the local configuration and resident snapshot; edits change the
        // saved configuration. Neither path composes a transport or opens the identity store.
        Verb::Service(cmd) => return run_service(cmd, &home).await,
        // Each `contact` verb opens the book itself, holding `home.lock` from its read to its save. A root
        // key given for a machine is found only once `contact add` runs, and exits 2, as clap's own do.
        Verb::Contact(cmd) => {
            let done = cmd
                .run(
                    &home,
                    &mut swoosh::passphrase::Terminal,
                    &mut std::io::stderr(),
                )
                .await;
            return match done {
                Err(report) => match report.downcast_ref::<contact::add::Usage>() {
                    Some(usage) => usage_error(&["contact", "add"], &usage.0),
                    None => Err(report),
                },
                done => done,
            };
        }
        Verb::Key(cmd) => return cmd.run(&home).await,
        // The passphrase on this machine's key, and the `root` leaves that need only the home: no store and
        // no transport, so they dispatch here beside the other local verbs.
        Verb::Lock(cmd) => return cmd.run(&home).await,
        Verb::Root(cmd) => {
            return match cmd.run(&home).await {
                Err(report) => match report.downcast_ref::<root::lock::Usage>() {
                    Some(usage) => usage_error(&["root", "lock"], &usage.0),
                    None => Err(report),
                },
                done => done,
            };
        }
        // `root restore`: every check, the passphrase and the writes are local and come first; only the
        // exchange that brings the restored root up to date binds a transport, under the key it wrote for.
        Verb::RootRestore(cmd) => {
            unused_reach(&["root", "restore"], &cmd.reach);
            hints = hints_or_usage(&["root", "restore"], &cmd.reach);
            commands::through_serve::refuse_moot(&home, &cmd.reach).await?;
            Outward::RootRestore(Box::new(cmd.run_local(&home).await?))
        }
        // A bare `swoosh invite`: what is due, read from the root's records with no lock and no prompt.
        Verb::Invite(cmd) => return cmd.run_due(&home).await,
        // Joins a root from an invite: every check and write is local; only the first exchange with the
        // machine that made the invite binds a transport, under the key the join may just have written. A
        // reach flag that exchange would never read is refused first, before the join writes anything.
        Verb::Join(cmd) => {
            unused_reach(&["join"], &cmd.reach);
            hints = hints_or_usage(&["join"], &cmd.reach);
            commands::through_serve::refuse_moot(&home, &cmd.reach).await?;
            match cmd.run_local(&home).await? {
                Some(from) => Outward::Join(join::JoinPull {
                    from,
                    reach: cmd.reach,
                }),
                None => return Ok(()),
            }
        }
        Verb::Leave(cmd) => return cmd.run(&home).await,
        // Revokes: the block and its lines are local and come first, before any transport is composed,
        // so nothing a bind does can delay or stop them; a reach flag `serve` makes moot is refused first,
        // as `unused_reach` is. Only a device's part that your root publishes goes on to bind, to sync and
        // to offer the cut. A root's revoke runs whole here: it dials nobody.
        Verb::Revoke(cmd) => {
            unused_reach(&["revoke"], &cmd.reach);
            hints = hints_or_usage(&["revoke"], &cmd.reach);
            commands::through_serve::refuse_moot(&home, &cmd.reach).await?;
            match cmd
                .block(
                    &home,
                    std::io::stdin().lock(),
                    &mut swoosh::passphrase::Terminal,
                    &revoke::Undialed,
                    &mut std::io::stderr(),
                )
                .await
            {
                Ok(Some(publish)) => Outward::Revoke(revoke::RevokeRoot {
                    publish,
                    reach: cmd.reach,
                }),
                Ok(None) => return Ok(()),
                Err(report) => match report.downcast_ref::<revoke::Usage>() {
                    Some(usage) => usage_error(&["revoke"], &usage.0),
                    None => return Err(report),
                },
            }
        }
        // `share` signs with this machine's key and reads the address book to resolve who a link is for;
        // `share <link>` is wholly offline. Neither binds a transport, so it dispatches here beside the
        // local verbs. A usage error found once it runs (no recipient) exits 2, as clap's own do.
        Verb::Share(cmd) => {
            let done = cmd
                .run(
                    &home,
                    std::io::stdin().lock(),
                    &mut std::io::stdout(),
                    &mut std::io::stderr(),
                )
                .await;
            return match done {
                Err(report) => match report.downcast_ref::<share::Usage>() {
                    Some(usage) => usage_error(&["share"], &usage.0),
                    None => Err(report),
                },
                done => done,
            };
        }
        // A launcher: read the store to resolve the peer, then hand off to the system `ssh` (which runs
        // tightbeam as its `ProxyCommand`). swoosh binds no transport here; on unix `run` execs and does
        // not return on success.
        Verb::Ssh(cmd) => {
            let store = ContactsStore::open(&home).await?;
            let machine = resolve_machine(&cmd.peer, store.contacts(), "ssh", &argv)?;
            return cmd.run(&machine, &home, &mut std::io::stderr());
        }
        Verb::Outward(outward) => {
            // Before anything is opened or minted: a flag the selected bind would never read is refused
            // here, not after the store is loaded and a key provisioned, so a refused
            // `serve --local --relay` on a fresh home leaves that home exactly as it found it.
            unused_reach(
                &[verb_word.as_deref().unwrap_or_default()],
                outward.reach_args(),
            );
            // The exchange verbs and the dialing verbs take `--peer` on every path: what one Open could not
            // carry is usage here, `serve` running or not, before `serve` is asked. Exhaustive with no
            // wildcard, so a new verb says whether its Opens carry them.
            match &outward {
                // The resident: its `--peer` seeds its own discovery, and it makes no Open here.
                Outward::Serve(_) => {}
                // These arrive through their local step, which checked them there.
                Outward::Stop(_)
                | Outward::Join(_)
                | Outward::Revoke(_)
                | Outward::RootRestore(_) => {}
                Outward::Sync(_)
                | Outward::Invite(_)
                | Outward::Ping(_)
                | Outward::Speed(_)
                | Outward::Status(_)
                | Outward::Send(_)
                | Outward::Forward(_)
                | Outward::Proxy(_) => {
                    hints = hints_or_usage(
                        &[verb_word.as_deref().unwrap_or_default()],
                        outward.reach_args(),
                    );
                }
            }
            // A `serve` takes its home's lock and control socket before anything is opened or bound, so a
            // second one for the home refuses leaving everything as the running one has it. Its typed
            // services that cannot be one list exit 2 first, as clap's own errors do, and so does a reserved
            // word in a service slot, typed or saved.
            match outward.claim(&home).await {
                Ok(claimed) => claimed,
                Err(report) => match serve::usage_of(&report) {
                    Some(line) => usage_error(&["serve"], &line),
                    None => return Err(report),
                },
            }
        }
    };

    // The address book lives in the node home, `<home>/contacts.toml`. A reach verb reads it to resolve a
    // petname in its peer slot.
    let store = ContactsStore::open(&home).await?;
    // The machine the verb dials resolves here, once: after the book opens and before the key is read, so a
    // machine that is not one machine exits 2 without a passphrase asked, a pick-up tried or anything bound.
    let machine = reach
        .dialed()
        .map(|peer| {
            resolve_machine(
                peer,
                store.contacts(),
                verb_word.as_deref().unwrap_or_default(),
                &argv,
            )
        })
        .transpose()?;
    // A path `send` cannot read refuses here, before the key is read or anything is dialed or bound.
    if let Outward::Send(cmd) = &reach {
        cmd.check_paths().await?;
    }

    // What the own bind reads off the verb, and what runs beside it on either path, read before the verb
    // splits into how it runs: facts of the verb alone, so nothing is opened or read for them.
    let identity = reach.identity();
    let bind_role = reach.bind_role();
    let own_peer = reach.dialed().is_some();
    let beside = Beside::of(&reach, &home, machine.as_ref());

    // The run's path, decided once, here: after the machine resolves and before the key is unlocked, so a
    // run through `serve` never unlocks or mints one. A dial to this machine ends here as usage, on both
    // paths, before anything is opened or bound.
    let verb = verb_word.as_deref().unwrap_or_default();
    let decided = decision::decide(reach.split(), &home, machine.as_ref())
        .await
        .map_err(
            |report| match report.downcast_ref::<commands::through_serve::ThisMachine>() {
                Some(this) => usage_error(&[verb], &this.to_string()),
                None => landed_then(report, &mut std::io::stderr()),
            },
        );
    let run = match decided? {
        decision::Decision::Own(run) => run,
        // `speed`, `ping`, `status <machine>`, `send`, `forward`, `proxy` and `stop` while `serve` runs
        // here: each stream, the stale-list exchange beside it and the root question are each one Open
        // there.
        decision::Decision::Dials {
            dialing,
            machine,
            slip,
            socket,
            this,
        } => {
            let through = ThroughServe {
                machine,
                slip,
                socket,
                this,
                hints,
                contacts: store.contacts(),
            };
            return dial_through_serve(
                dialing,
                beside,
                through,
                learning::Asking::here(),
                commands::connect::stdio,
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            )
            .await
            // `serve` refuses a dial to the key it runs as at the first Open, should the decision's
            // check have missed it: the same usage line.
            .map_err(|report| {
                match report.downcast_ref::<commands::through_serve::ThisMachine>() {
                    Some(this) => usage_error(&[verb], &this.to_string()),
                    None => report,
                }
            });
        }
        // `sync`, `invite`, `revoke`, `root restore` and `join`'s pull while `serve` runs here: each
        // exchange, offer, pick-up and root question is one Open there, so nothing is bound beside it and
        // no machine key is unlocked.
        decision::Decision::Exchanges { exchanging, socket } => {
            return exchange_through_serve(
                exchanging,
                &home,
                socket,
                hints,
                &mut swoosh::passphrase::Terminal,
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            )
            .await;
        }
    };

    // The verb decides its identity: `serve` persists so it is reachable at one address, a reach-outward
    // verb binds the home's key where one exists (its badge roots there) and a throwaway where none does,
    // writing nothing. Resolve it before binding, since the secret is what the transport is bound under.
    // A serving node took `serve.lock` with its claim, before its key is read, so a key replacement can
    // never replace the key it is serving as.
    let resolved = swoosh::identity::resolve(identity, &home).await?;
    // At once, so a `serve` whose bind then fails has said it.
    commands::key::made(
        resolved.made.as_ref(),
        commands::key::lock_here(),
        &mut std::io::stderr(),
    );
    let secret = resolved.secret;

    // The one and only place a concrete transport is named. Everything downstream speaks `bifrost`. The
    // reach-family flags travel on the verb itself, so the bind mode and the dial hints are read off the
    // chosen reaching verb, not a root global.
    let local = run.reach_args().local;
    // The verb's bind role, read off the verb above, BEFORE the bind selects a constructor: only a
    // `Serving` verb publishes the home key's address record, so a dial-only command never overwrites the
    // live `serve` record (0.9.0 F1). It carries the dialing verb's credential too, so the one read
    // answers both what this bind publishes and what it presents.
    let peers = run.reach_args().peer.clone();
    // What this run bound, as ONE value: every consumer (a failed dial's teaching line, `serve`'s banner)
    // reads both facts, so they travel together from here. The relay and the resolver come from the
    // flags and the home files, over the ONE bind that reads them (the guard at the arm above refused the
    // flags on every other), so a stale file can never refuse a `--local` bind that would not have
    // opened it.
    let bound = transport::Bound {
        local,
        reach: match run.reach_args().unused_reach_bind() {
            Some(_unused) => transport::Reach::default(),
            // A serving verb keeps the two servers it was pointed at in the home once its routes bind
            // (`serve`'s own write); a dialing verb's flag is this run only. Nothing is written here.
            // A `serve` binds over what its one watcher of `serve.toml` first read, when it claimed the
            // home: the same read its services came from.
            None => match run.serve_toml() {
                Some(kept) => run.reach_args().reach_over(kept),
                None => run.reach_args().reach(&home).await?,
            },
        },
    };
    // Resolve the membership badge BEFORE the secret is consumed by the transport bind, for what the
    // resolve checks: a badge about to expire is warned of, and one already dead is refused here, before
    // the bind, with its cause. Each stream's open reads what it presents itself. The exposer
    // context (`serve`) is resolved before the bind too: its ssh host seed derives from the secret
    // before the bind consumes it.
    //
    // The SERVING verb resolves nothing: it is the gate, so it presents no credential and never mints or
    // loads a badge it would not send. There is no wildcard here and no "present nothing" credential for a
    // dialing verb to reach for: the role it declared decides, and only one of its arms resolves.
    //
    // Only a verb that dials a peer of its own resolves. `sync`, `invite` and `join` dial your
    // devices themselves and present this home's standing on each exchange, so they resolve nothing
    // here: a standing that has passed its date must reach their exchange, whose refusal is what sends
    // them to the pick-up route.
    //
    // A verb that dials its own peer and presents this home's standing, when that standing has passed
    // its date or was revoked here, first tries the pick-up route at your own devices, once the node is
    // bound; its badge is resolved after that, so the standing checked is the one it may just have
    // taken. An `anyone` link dials under a throwaway key, which must never reach your devices, and a
    // slip presents its own authority, so neither tries it.
    let renew = match &bind_role {
        BindRole::Dialing(dial @ credential::Credential::Family { present: None })
            if own_peer && swoosh::renewal::is_due(&home, std::time::SystemTime::now()).await =>
        {
            Some(Renew {
                credential: credential::Credential::clone(dial),
            })
        }
        BindRole::Serving | BindRole::Dialing(_) => None,
    };
    match (&bind_role, &renew) {
        (BindRole::Dialing(dial), None) if own_peer => {
            reaching::resolve(credential::Credential::clone(dial), secret.node_id(), &home).await?;
        }
        (BindRole::Serving | BindRole::Dialing(_), _) => {}
    }
    let expose = run.expose_context(&secret, &home).await?;
    // Attach the resolved exposer context to the `serve` verb (a no-op otherwise), so `serve` reads its OWN
    // context.
    let run = run.attach_expose(expose);
    // iroh self-discovers (n0 pkarr/DNS + relays) AND honors explicit hints: the composed discovery
    // feeds it the `--peer` addresses and any LAN peer heard over mDNS as direct addresses, so a
    // same-network dial goes straight there instead of relaying. With nothing known locally the resolve
    // is empty and iroh self-discovers exactly as before. The verb's bind role picks the n0 constructor
    // (serving publishes the address record, dialing does not); `--local` swaps in the persisted key
    // with no n0, no relays. The bind borrows the seed and returns a future that holds only what it
    // derived, so the seed never leaves its wiping owner. The transport's own text is a cause, never
    // the head: the head is swoosh's sentence.
    let endpoint = IrohBind::of(local, &bind_role)
        .bind(&secret, transport::Reach::clone(&bound.reach))
        .await
        .wrap_err("could not open a network port")?;
    let composed = PeerHint::discovery(&endpoint, peers, &bind_role);
    let node = Node::new(endpoint, composed.discovery);
    let run = run.attach_bound_reach(&bound.reach);
    run_and_close(
        run.attach_mdns(composed.mdns),
        &node,
        beside,
        store.contacts(),
        &bound,
        renew,
        verb,
    )
    .await
}

/// The `--peer` addresses as each machine's hints, or the usage error they make, exit 2: checked before
/// anything is read, written or opened.
fn hints_or_usage(
    path: &[&str],
    reach: &transport::ReachArgs,
) -> std::collections::HashMap<bifrost::NodeId, swoosh::peers::Hints> {
    commands::through_serve::hints(reach)
        .unwrap_or_else(|error| usage_error(path, &error.to_string()))
}

/// A reaching verb split by how it runs: `serve` itself, one machine of its own, or an exchange with your
/// devices. Built once from the verb ([`Outward::split`]), before the run's path is decided, so both paths
/// dispatch from this one value and each verb has one body they share.
enum Run {
    /// `serve`, the resident: the one verb that runs on a node of its own.
    Serve(serve::ServeCmd),
    /// A verb that dials one machine of its own.
    Dials(Dialing),
    /// A verb that exchanges with your devices.
    Exchanges(Exchanging),
}

impl Outward {
    /// Split the verb by how it runs. Exhaustive with no wildcard: a new reaching verb does not compile
    /// until it says which body it has.
    fn split(self) -> Run {
        match self {
            Self::Serve(cmd) => Run::Serve(cmd),
            Self::Ping(cmd) => Run::Dials(Dialing::Ping(cmd)),
            Self::Speed(cmd) => Run::Dials(Dialing::Speed(cmd)),
            Self::Status(cmd) => Run::Dials(Dialing::Status(cmd)),
            Self::Send(cmd) => Run::Dials(Dialing::Send(cmd)),
            Self::Forward(cmd) => Run::Dials(Dialing::Forward(cmd)),
            Self::Proxy(cmd) => Run::Dials(Dialing::Proxy(cmd)),
            Self::Stop(cmd) => Run::Dials(Dialing::Stop(cmd)),
            Self::Sync(cmd) => Run::Exchanges(Exchanging::Sync(cmd)),
            Self::Invite(cmd) => Run::Exchanges(Exchanging::Invite(cmd)),
            Self::Revoke(cmd) => Run::Exchanges(Exchanging::Revoke(cmd)),
            Self::RootRestore(cmd) => Run::Exchanges(Exchanging::RootRestore(cmd)),
            Self::Join(pull) => Run::Exchanges(Exchanging::Join(pull)),
        }
    }
}

impl Run {
    /// The verb's reach flags.
    fn reach_args(&self) -> &transport::ReachArgs {
        match self {
            Self::Serve(cmd) => cmd.reach_args(),
            Self::Dials(dialing) => dialing.reach_args(),
            Self::Exchanges(exchanging) => exchanging.reach_args(),
        }
    }

    /// `<home>/serve.toml` as a claimed `serve`'s one watcher first read it; `None` for every other verb,
    /// which reads the file itself.
    fn serve_toml(&self) -> Option<&swoosh::serve_toml::ServeToml> {
        match self {
            Self::Serve(cmd) => cmd.first_read(),
            Self::Dials(_) | Self::Exchanges(_) => None,
        }
    }

    /// Attach the resolved [`serve::ExposeContext`] to the `serve` verb (a no-op for every other verb, which
    /// carries no expose context), so `serve` reads its OWN context at run time. Called once in the root
    /// after the context is cut (while the secret is still live), before dispatch: the one verb that needs
    /// it gets it on ITSELF here, not as an `Option` threaded through every verb's dispatch.
    fn attach_expose(self, expose: Option<serve::ExposeContext>) -> Self {
        match (self, expose) {
            (Self::Serve(cmd), Some(expose)) => Self::Serve(cmd.with_expose(expose)),
            // A non-serve verb resolves `expose` to `None` (see `expose_context`), so there is nothing to
            // attach; a `serve` with no context is a root bug caught at its own `run`, not here.
            (run @ (Self::Serve(_) | Self::Dials(_) | Self::Exchanges(_)), _) => run,
        }
    }

    /// Attach the composed discovery's live [`MdnsState`] to the `serve` verb (a no-op for every other
    /// verb), so `serve`'s banner reports the discovery that started instead of assuming one. Called
    /// once per bind, at the seam that composed discovery, beside
    /// [`attach_expose`](Self::attach_expose); a `serve` that reaches its banner without one is a root
    /// bug caught there, not here.
    fn attach_mdns(self, mdns: MdnsState) -> Self {
        match self {
            Self::Serve(cmd) => Self::Serve(cmd.with_mdns(mdns)),
            run @ (Self::Dials(_) | Self::Exchanges(_)) => run,
        }
    }

    /// Attach the composed [`transport::Reach`] to the `serve` verb (a no-op for every other verb), so
    /// its log names the relay it offers and the resolver it publishes to instead of promising n0's.
    /// Called at the iroh arm only, beside [`attach_mdns`](Self::attach_mdns): every other bind leans on
    /// neither.
    fn attach_bound_reach(self, bound: &transport::Reach) -> Self {
        match self {
            Self::Serve(cmd) => Self::Serve(cmd.with_bound_reach(transport::Reach::clone(bound))),
            run @ (Self::Dials(_) | Self::Exchanges(_)) => run,
        }
    }

    /// The exposer context `serve` needs, resolved before the secret is consumed by the transport bind:
    /// swoosh's ssh host seed (derived from the secret), and the one gate `serve` runs in every standing
    /// with its live cut ([`swoosh::gate::anchored`]). All read from swoosh's OWN store, the node home.
    /// Every other verb returns `None`. Async because the gate's files are read from disk.
    ///
    /// The gate never treats this machine's own key as a root: with no pin it admits no member, and the
    /// own key admits only the links this machine recorded signing.
    async fn expose_context(
        &self,
        secret: &swoosh::identity::Secret,
        home: &Home,
    ) -> eyre::Result<Option<serve::ExposeContext>> {
        match self {
            // `serve` drives the gated exposer, so it resolves the exposer context; every other verb
            // returns `None`. Nothing is signed here (or anywhere in `serve`): an update it gives or
            // takes was signed by the root.
            Self::Serve(cmd) => {
                if let Some(root) = cmd.admit {
                    cmd.admit(home, secret.node_id(), root).await?;
                }
                let admitted = cmd
                    .admit
                    .map(|root| tightbeam::identity::AsVerifyKey::verify_key(&root))
                    .transpose()?;
                let (gate, cut) = swoosh::gate::anchored_admitting(
                    home,
                    secret.node_id(),
                    admitted,
                    cmd.bound_targets()?,
                )
                .await?;
                Ok(Some(serve::ExposeContext {
                    #[cfg(feature = "ssh")]
                    host_seed: secret.ssh_host_seed(),
                    #[cfg(not(feature = "ssh"))]
                    host_seed: [0u8; 32],
                    gate,
                    cut,
                    // The SAME home the root resolved once, so the serve and its control clients name
                    // the same paths.
                    home: home.clone(),
                }))
            }
            Self::Dials(_) | Self::Exchanges(_) => Ok(None),
        }
    }
}

/// A verb that dials one machine of its own, on either path: by its own bind, or through `serve` when one
/// answers here.
enum Dialing {
    Ping(ping::PingCmd),
    Speed(speed::SpeedCmd),
    Status(status::StatusCmd),
    Send(send::SendCmd),
    /// `forward`, to every local end: a `unix:` end is refused by its body on either path.
    Forward(forward::ForwardCmd),
    Proxy(proxy::ProxyCmd),
    /// `stop me/<name>`: its one stream rides a connection of its own on both paths.
    Stop(stop::StopDevice),
}

impl Dialing {
    /// The verb's reach flags.
    fn reach_args(&self) -> &transport::ReachArgs {
        match self {
            Self::Ping(cmd) => cmd.reach_args(),
            Self::Speed(cmd) => cmd.reach_args(),
            Self::Status(cmd) => cmd.reach_args(),
            Self::Send(cmd) => cmd.reach_args(),
            Self::Forward(cmd) => cmd.reach_args(),
            Self::Proxy(cmd) => cmd.reach_args(),
            Self::Stop(cmd) => cmd.reach_args(),
        }
    }

    /// What the verb dials as: the credential its bind role carries, and what each of its own bind's
    /// streams presents.
    fn credential(&self) -> credential::Credential {
        match self {
            Self::Ping(cmd) => cmd.credential(),
            Self::Speed(cmd) => cmd.credential(),
            Self::Status(cmd) => cmd.credential(),
            Self::Send(cmd) => cmd.credential(),
            Self::Forward(cmd) => cmd.credential(),
            Self::Proxy(cmd) => cmd.credential(),
            Self::Stop(cmd) => cmd.credential(),
        }
    }

    /// Whether a record of `serve` gone, met beside a run the verb ended clean, ends it with that line:
    /// for a verb that reports, the run's result says nothing of what came after. Never for `forward`
    /// or `proxy`: the bridge's exit 0 says the far side holds every byte, so a `serve` that went after
    /// a clean session is not that session's failure, and a listener never ends clean. Never for `stop`
    /// either: the ack proves the stop, as the far side's end proves the bridge.
    fn reports_gone(&self) -> bool {
        match self {
            Self::Ping(_) | Self::Speed(_) | Self::Status(_) | Self::Send(_) => true,
            Self::Forward(_) | Self::Proxy(_) | Self::Stop(_) => false,
        }
    }

    /// The service the verb's stream to `machine` asks for.
    fn service(&self, machine: &Machine) -> eyre::Result<nauthy::Service> {
        Ok(match self {
            Self::Ping(_) => swoosh::reach::PING_SERVICE.parse()?,
            Self::Speed(_) => swoosh::reach::SPEED_SERVICE.parse()?,
            Self::Status(_) => status::StatusCmd::service(machine)?,
            Self::Send(cmd) => nauthy::Service::clone(&cmd.service),
            Self::Forward(cmd) => nauthy::Service::clone(&cmd.service),
            Self::Proxy(cmd) => nauthy::Service::clone(&cmd.service),
            Self::Stop(_) => swoosh::serve::CONTROL_SERVE_SERVICE.parse()?,
        })
    }

    /// Run the verb's one body over `source` to `machine`, on either path, each outcome worded by `route`.
    /// Its first admitted stream gives `admitted` its question. `send` sets `sent` at each file it sent;
    /// the bridge's stream goes to the stdin and stdout `stdio` opens; every other line goes to `out` and
    /// `err`, `proxy`'s URL to `out`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the run's machine, its book, its signal and its writers ride beside its source"
    )]
    async fn run<'s, S, O>(
        &self,
        source: S,
        route: &commands::route::Route<'_>,
        machine: &Machine,
        contacts: &Contacts,
        admitted: swoosh::learn::Admitted<'s>,
        sent: &core::cell::Cell<bool>,
        stdio: impl FnOnce() -> eyre::Result<(commands::connect::Stdin, O)>,
        out: &mut impl std::io::Write,
        err: &mut impl screen::Paint,
    ) -> eyre::Result<()>
    where
        S: swoosh::streams::Observing + Copy + 's,
        S::Read: commands::connect::Download,
        O: commands::connect::Output,
    {
        match self {
            Self::Ping(cmd) => cmd.probe(source, route, machine, admitted, out, err).await,
            Self::Speed(cmd) => {
                cmd.measure(source, route, machine, admitted, out, err)
                    .await
            }
            Self::Status(cmd) => cmd.probe(source, route, machine, admitted, out, err).await,
            Self::Send(cmd) => cmd.send(source, route, machine, admitted, sent, err).await,
            // None of these asks a root, so the signal goes unheard.
            Self::Forward(cmd) => cmd.forward(source, route, machine, contacts, stdio).await,
            Self::Proxy(cmd) => cmd.proxy(source, route, machine, contacts, out).await,
            Self::Stop(cmd) => cmd.stop(source, route, machine, err).await,
        }
    }

    /// Run the verb's one body over this run's own bind on `node`: its streams from `peers`, each presenting
    /// what its open reads from `home` (or the link typed as the machine), worded by the own route, which
    /// names what was `bound`. Its lines go to this process's stdout and stderr, the bridge's stream to its stdin
    /// and stdout.
    #[expect(
        clippy::too_many_arguments,
        reason = "the own bind's parts, the machine as resolved, and the run's signal"
    )]
    async fn by_own_bind<'s, 'n: 's, T: Transport, D: Discovery>(
        &self,
        node: &Node<T, D>,
        peers: &'s swoosh::peers::Peers<'n, T, D>,
        home: &'s Home,
        bound: &transport::Bound,
        machine: &Machine,
        contacts: &Contacts,
        admitted: swoosh::learn::Admitted<'s>,
    ) -> eyre::Result<()>
    where
        T::Session: 'static,
        <T::Session as bifrost::Session>::Write: Send + 'static,
        <T::Session as bifrost::Session>::Read: Send + 'static,
    {
        let route = commands::route::Route::Own {
            bound,
            this: node.node_id(),
        };
        let credential = self.credential();
        self.run(
            swoosh::streams::OwnBind::new(peers, home, node.node_id(), &credential),
            &route,
            machine,
            contacts,
            admitted,
            // By own bind no `serve` can stop under the run, so nothing reads it.
            &core::cell::Cell::new(false),
            commands::connect::stdio,
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        )
        .await
    }
}

/// A verb that exchanges with your devices, on either path: by its own bind, or through `serve` when one
/// answers here.
enum Exchanging {
    Sync(sync::SyncCmd),
    Invite(invite::InviteCmd),
    Revoke(revoke::RevokeRoot),
    RootRestore(Box<root::restore::RestoreSync>),
    Join(join::JoinPull),
}

/// What an exchange verb did, for the line a `serve` gone under it ends on.
enum Exchanged {
    /// `sync`: the devices its exchanges named.
    Synced(Vec<swoosh::sync::Device>),
    /// `invite` or `root restore`: a root act, which may cut the very device its exchange met.
    Acted,
    /// `revoke`: a root act too, with where its cut reached. A published one is the change the sync a
    /// started `serve` runs first offers your devices, so its endings after the act say so; one a newer
    /// list kept back is not, and ends as [`Acted`](Self::Acted) does.
    Revoked(swoosh::reach_report::Reach),
    /// `join`'s pull: never printed, so nothing after it is either.
    Pulled,
}

/// Which line a run ends on once `serve` went under it, by what the verb did before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// `sync`: nothing landed, so the plain lines, a rerun included.
    Sync,
    /// A landed root act whose change a started `serve` is not shown to send: `invite`, `root restore`,
    /// or a `revoke` a newer list kept back. No rerun, and no promise about your devices.
    Act,
    /// A published `revoke`: the sync a started `serve` runs first tells your devices, so the line says
    /// so.
    Revoke,
}

impl Exchanged {
    /// Which line the run ends on if `serve` went under it: `None` for `join`'s pull, which prints
    /// nothing.
    fn ending(&self) -> Option<Ending> {
        use swoosh::reach_report::Reach;

        match self {
            Self::Synced(_) => Some(Ending::Sync),
            // A cut a newer list kept back is not published, so no started `serve` sends it: the plain
            // lines, which promise nothing of your devices.
            Self::Acted | Self::Revoked(Reach::Behind) => Some(Ending::Act),
            Self::Revoked(
                Reach::Complete
                | Reach::Published { .. }
                | Reach::Held { .. }
                | Reach::LocalOnly { .. },
            ) => Some(Ending::Revoke),
            Self::Pulled => None,
        }
    }
}

impl Ending {
    /// The line for `serve` gone as `why`, a stopped one naming `machine`, the device its exchange met.
    fn line(self, why: swoosh::streams::GoneWhy, machine: String) -> eyre::Report {
        use commands::through_serve::{
            ServeStopped, Skew, SkewAfterRevoke, StoppedAfterAct, StoppedAfterRevoke, Unresponsive,
            UnresponsiveAfterRevoke,
        };
        use swoosh::streams::GoneWhy;

        match (why, self) {
            (GoneWhy::Skew, Self::Revoke) => SkewAfterRevoke.into(),
            (GoneWhy::Skew, Self::Sync | Self::Act) => Skew.into(),
            (GoneWhy::Unresponsive, Self::Revoke) => UnresponsiveAfterRevoke.into(),
            (GoneWhy::Unresponsive, Self::Sync | Self::Act) => Unresponsive.into(),
            (GoneWhy::Stopped, Self::Sync) => ServeStopped::to(machine).into(),
            (GoneWhy::Stopped, Self::Act) => StoppedAfterAct(machine).into(),
            (GoneWhy::Stopped, Self::Revoke) => StoppedAfterRevoke(machine).into(),
        }
    }
}

impl Exchanging {
    /// The verb's reach flags.
    fn reach_args(&self) -> &transport::ReachArgs {
        match self {
            Self::Sync(cmd) => cmd.reach_args(),
            Self::Invite(cmd) => cmd.reach_args(),
            Self::Revoke(cmd) => cmd.reach_args(),
            Self::RootRestore(cmd) => cmd.reach_args(),
            Self::Join(pull) => pull.reach_args(),
        }
    }

    /// Run the verb's one body from `home`, on either path: its exchanges through `dial`, `sync`'s
    /// pick-up through `fetch` and its streams from `source`, a root act's passphrase asked of `prompt`,
    /// its lines on `out` and `err`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the run's three ways to reach your devices and its writers ride beside its home"
    )]
    async fn run(
        self,
        home: &Home,
        source: &impl swoosh::streams::StreamSource,
        dial: &impl swoosh::sync::Dial,
        fetch: &impl swoosh::renewal::Fetch,
        prompt: &mut impl swoosh::passphrase::Prompt,
        out: &mut impl std::io::Write,
        err: &mut impl screen::Paint,
    ) -> eyre::Result<Exchanged> {
        Ok(match self {
            Self::Sync(cmd) => {
                Exchanged::Synced(cmd.exchange(home, dial, fetch, source, out).await?)
            }
            Self::Invite(cmd) => {
                cmd.issue(home, prompt, dial, out, err).await?;
                Exchanged::Acted
            }
            Self::Revoke(cmd) => {
                Exchanged::Revoked(cmd.publish.run(home, prompt, dial, err).await?)
            }
            Self::RootRestore(cmd) => {
                cmd.finish(home, dial, err).await?;
                Exchanged::Acted
            }
            // The pull is never printed: a machine that does not answer now is asked at the next sync.
            Self::Join(pull) => {
                join::pull(dial, pull.from).await;
                Exchanged::Pulled
            }
        })
    }
}

/// The `serve` a dialing verb runs through, and what its Opens carry: the machine, the link it was
/// typed as, if one was, and the addresses typed for each machine.
struct ThroughServe<'a> {
    machine: &'a Machine,
    slip: Option<nauthy::Link>,
    socket: swoosh::node_client::UidSocket,
    /// The key `serve` runs as, read by the decision's probe.
    this: bifrost::NodeId,
    hints: std::collections::HashMap<bifrost::NodeId, swoosh::peers::Hints>,
    /// This home's book, to name the machine.
    contacts: &'a Contacts,
}

/// Run a dialing verb through the `serve` on `through.socket`: its streams, the stale-list exchange
/// beside it and the root question are each one Open there, with the hints riding the Opens to their
/// own machine. Each verb's body is the one its own bind runs, worded for this path by its route.
///
/// A `unix:` local end refuses first, on its own line, then a reach flag `serve` makes moot, both before
/// anything is opened. The expiring-badge warning the own
/// bind prints before its bind prints here before the first Open, keyed to `through.this`, the key the
/// decision's probe read `serve` running as, so no second ask precedes the first Open. What
/// runs beside the verb ends with it and prints nothing of its own; a beside Open dropped unanswered is
/// never asked about, so a slow machine never reads as `serve` stalled. One that met `serve` gone or of
/// another version ends a run the verb ended clean with that line, once, unless the verb is the bridge
/// ([`Dialing::reports_gone`]). A root the machine showed is told after the run, asking as `asking` says.
/// Its lines go to `out` and `err`, `proxy`'s URL to `out`; the bridge's stream goes to the stdin and
/// stdout `stdio` opens.
async fn dial_through_serve<O: commands::connect::Output>(
    dialing: Dialing,
    beside: Beside<'_>,
    through: ThroughServe<'_>,
    asking: learning::Asking,
    stdio: impl FnOnce() -> eyre::Result<(commands::connect::Stdin, O)>,
    out: &mut impl std::io::Write,
    err: &mut impl screen::Paint,
) -> eyre::Result<()> {
    use commands::route::Route;
    use commands::through_serve::{Dial, Moot, Skew, Unresponsive};
    use swoosh::streams::GoneWhy;

    // A local end not built yet is the line for it, before a reach flag's: the flag is not why it ends.
    if let Dialing::Forward(cmd) = &dialing {
        cmd.refuse_unbuilt_end()?;
    }
    if let Some(moot) = Moot::first(dialing.reach_args()) {
        return Err(moot.into());
    }
    let ThroughServe {
        machine,
        slip,
        socket,
        this,
        hints,
        contacts,
    } = through;
    let home = beside.home;
    let socket = std::rc::Rc::new(socket);
    let source = swoosh::streams::Tracked::new(
        swoosh::streams::Resident::new(std::rc::Rc::clone(&socket)),
        hints,
    );
    reaching::warn_expiring(home, this, Option::clone(&slip), err).await;
    let service = dialing.service(machine)?;
    let dial = Dial {
        machine,
        service: &service,
        contacts,
    };
    let source = &source;
    let route = Route::Serve {
        dial: &dial,
        socket: &socket,
    };
    let route = &route;
    // Set once a `send` file prints `sent`, for the record's line below; no other verb sets it.
    let sent = &core::cell::Cell::new(false);
    let reports_gone = dialing.reports_gone();
    let verb = async |admitted| {
        dialing
            .run(
                source, route, machine, contacts, admitted, sent, stdio, out, err,
            )
            .await
    };
    let (ended, shown) = run_verb(beside, &swoosh::sync::SourceDial::new(source, home), verb).await;
    // Told once the run is done, as by own bind: a question at the terminal can wait on the person.
    if let Some(shown) = shown {
        learning::tell(home, &shown, asking, &mut swoosh::passphrase::Terminal, err).await;
    }
    // A record none of the verb's Opens met: `serve` went, or answered in another version, after they
    // were sent, so the verb ended clean and said nothing of it. Its line ends the run, once, after the
    // verb's own lines. A verb that ended on a line keeps it: a record made before one of its Opens is
    // what ended it. No `settle`: a beside Open dropped unanswered still never reads as `serve` stalled.
    // A `send` that ended clean sent every file, so after a `sent` line nothing is left to send again.
    match (ended, source.went()) {
        (Ok(()), Some(gone)) if reports_gone => Err(match gone.why {
            GoneWhy::Skew => Skew.into(),
            GoneWhy::Stopped if sent.get() => dial.stopped_line().after_all_sent().into(),
            GoneWhy::Stopped => dial.serve_stopped(),
            GoneWhy::Unresponsive => Unresponsive.into(),
        }),
        (ended, _) => ended,
    }
}

/// Run an exchange verb's exchanges through the `serve` on `socket`: each is one Open there, on Main with
/// no slip, `hints` riding the Opens to their own machine. A reach flag `serve` makes moot refuses before
/// the first Open. When `serve` went away or stopped answering during the run, the verb's own lines come
/// first and its line ends the run; once it has, nothing more is opened through it.
async fn exchange_through_serve(
    exchanging: Exchanging,
    home: &Home,
    socket: swoosh::node_client::UidSocket,
    hints: std::collections::HashMap<bifrost::NodeId, swoosh::peers::Hints>,
    prompt: &mut impl swoosh::passphrase::Prompt,
    out: &mut impl std::io::Write,
    err: &mut impl screen::Paint,
) -> eyre::Result<()> {
    use commands::through_serve::Moot;

    if let Some(moot) = Moot::first(exchanging.reach_args()) {
        return Err(moot.into());
    }
    let source = swoosh::streams::Tracked::new(
        swoosh::streams::Resident::new(std::rc::Rc::new(socket)),
        hints,
    );
    let dial = swoosh::sync::SourceDial::new(&source, home);
    let fetch = swoosh::renewal::SourceFetch::new(&source);
    // A root act may cut the very device its exchange met, so its names are read before it, and after.
    let before = swoosh::sync::devices(home, []).await.unwrap_or_default();
    let after = async || swoosh::sync::devices(home, []).await.unwrap_or_default();
    // What the verb did picks the line it ends on, should `serve` have gone ([`Exchanged::ending`]).
    let exchanged = exchanging
        .run(home, &source, &dial, &fetch, prompt, out, err)
        .await?;
    let Some(ending) = exchanged.ending() else {
        return Ok(());
    };
    let named = match exchanged {
        Exchanged::Synced(named) => named,
        Exchanged::Acted | Exchanged::Revoked(_) => after().await,
        // Its `ending` is `None`, so the run returned above; it prints nothing either way.
        Exchanged::Pulled => return Ok(()),
    };
    source.settle().await;
    let Some(gone) = source.went() else {
        return Ok(());
    };
    let machine = named
        .into_iter()
        .chain(before)
        .find(|device| device.key == gone.peer)
        .map_or_else(|| credential::short(&gone.peer), |device| device.name);
    Err(ending.line(gone.why, machine))
}

/// Which iroh constructor the bind selects, the flags' one mechanism. A named choice instead of an
/// inline `if local`, so the composition root's match has an arm per mode with no wildcard to fall
/// through, and the mapping is a pure value a unit test can pin without binding a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IrohBind {
    /// The n0 default under a SERVING verb: discovery (pkarr/DNS) plus relays, and the address-record
    /// write peers resolve.
    Reachable,
    /// The n0 default under a DIALING verb: the same resolvers and relays, no publisher, so a
    /// short-lived command never overwrites the live `serve` record (0.9.0 F1).
    Dialing,
    /// `--local`: the persisted key with no n0 discovery, no relays, and no NAT traversal.
    Local,
}

impl IrohBind {
    async fn bind(
        self,
        secret: &swoosh::identity::Secret,
        reach: transport::Reach,
    ) -> Result<bifrost_iroh::Endpoint, bifrost_iroh::BindError> {
        match self {
            Self::Reachable => {
                secret
                    .with_bytes(|seed| {
                        bifrost_iroh::Endpoint::bind_reachable_with_secret_via(seed, reach)
                    })
                    .await
            }
            Self::Dialing => {
                secret
                    .with_bytes(|seed| {
                        bifrost_iroh::Endpoint::bind_dialing_with_secret_via(seed, reach)
                    })
                    .await
            }
            Self::Local => {
                secret
                    .with_bytes(bifrost_iroh::Endpoint::bind_local_with_secret)
                    .await
            }
        }
    }

    /// Map the `--local` bit and the verb's [`BindRole`] to the constructor they select. `--local` wins:
    /// it removes n0 entirely, so there is no discovery to resolve and no record to write either way.
    fn of(local: bool, role: &BindRole) -> Self {
        if local {
            Self::Local
        } else {
            match role {
                BindRole::Serving => Self::Reachable,
                BindRole::Dialing(_) => Self::Dialing,
            }
        }
    }
}

/// The device a dialing verb's machine is, when this machine's list is stale and that machine is one of
/// your devices: the one to make the stale-list exchange with.
async fn stale_device(home: &Home, machine: &Machine) -> Option<bifrost::NodeId> {
    if !swoosh::sync::is_stale(home).await {
        return None;
    }
    swoosh::sync::is_own_device(home, machine.key())
        .await
        .then_some(machine.key())
}

/// What runs beside a dialing verb: the stale-list exchange with its machine, and the root question its
/// first admitted stream lets it ask.
struct Beside<'a> {
    home: &'a Home,
    /// The machine the verb dials, resolved before it runs; `None` for a verb that dials none of its own.
    machine: Option<&'a Machine>,
    /// Whether the verb dials under this home's key. One under a throwaway is none of your devices, so it
    /// makes no exchange.
    exchanges: bool,
    /// Whether the verb may teach its machine's root ([`Outward::teaches_root`]).
    asks_root: bool,
}

impl<'a> Beside<'a> {
    /// What runs beside `outward` dialing `machine` from `home`, read before the verb is consumed.
    fn of(outward: &Outward, home: &'a Home, machine: Option<&'a Machine>) -> Self {
        Self {
            home,
            machine,
            exchanges: outward.identity() != Identity::Ephemeral,
            asks_root: outward.teaches_root(),
        }
    }
}

/// Run a dialing verb, and beside it, from the moment it starts, the stale-list exchange with the device
/// it dials (through `dial`). The exchange never waits for the verb, never depends on it succeeding, and
/// ends with it: whatever the exchange has not finished when the verb returns is dropped, before the node
/// closes or the socket's run ends. It is never printed; a failure logs at debug.
///
/// Beside it too, once the verb's first stream is admitted and never ahead of it, a verb that may teach a
/// root asks the machine which root vouches for it ([`swoosh::learn`]), through what the verb opened its
/// stream through and within [`swoosh::learn::DEADLINE`] of asking: a machine that never answers is
/// dropped silently. `verb` gets the signal that stream gives. What it showed comes back beside the verb's
/// result, to be told once the run has closed.
async fn run_verb<'s>(
    beside: Beside<'_>,
    dial: &impl swoosh::sync::Dial,
    verb: impl AsyncFnOnce(swoosh::learn::Admitted<'s>) -> eyre::Result<()>,
) -> (eyre::Result<()>, Option<swoosh::learn::Shown>) {
    let device = match beside.machine {
        Some(machine) if beside.exchanges => stale_device(beside.home, machine).await,
        _ => None,
    };
    let (admitted, lookup) = lookup(
        beside
            .machine
            .filter(|_| beside.asks_root)
            .and_then(swoosh::learn::Asked::of),
    );
    let verb = async { tokio::join!(verb(admitted), lookup) };
    match device {
        None => verb.await,
        Some(device) => {
            let exchange = swoosh::sync::once(dial, device);
            tokio::pin!(verb, exchange);
            tokio::select! {
                biased;
                _ = &mut exchange => verb.await,
                done = &mut verb => done,
            }
        }
    }
}

/// The root question a verb that may teach a root asks about `asked`'s machine: the signal its first
/// admitted stream gives, and the lookup that hears it, then asks within [`swoosh::learn::DEADLINE`]. A
/// machine that never answers is dropped silently. With nothing to ask, the signal is unheard and the
/// lookup ends at once; one never given, when the verb ended with no stream admitted, asks nothing.
pub(crate) fn lookup<'s>(
    asked: Option<swoosh::learn::Asked>,
) -> (
    swoosh::learn::Admitted<'s>,
    impl Future<Output = Option<swoosh::learn::Shown>> + 's,
) {
    let (admitted, heard) = match &asked {
        Some(_) => {
            let (admitted, heard) = swoosh::learn::Admitted::new();
            (admitted, Some(heard))
        }
        None => (swoosh::learn::Admitted::unheard(), None),
    };
    let lookup = async move {
        let (Some(asked), Some(heard)) = (asked, heard) else {
            return None;
        };
        let question = heard.await.ok()?;
        let standing = tokio::time::timeout(swoosh::learn::DEADLINE, question)
            .await
            .ok()
            .flatten()?;
        asked.taught(&standing)
    };
    (admitted, lookup)
}

/// Run a reaching verb over its own bind on `node`, then await node close on success or error.
/// Cancellation can bypass this close. `serve` runs on the node itself; a dialing verb's one body runs over
/// the run's own streams, worded by its own route, which names what was `bound`; an exchange verb's over
/// the same streams, presenting this home's standing. `beside` runs beside it, as on the other path.
///
/// A root the machine showed is told after the close: a question at the terminal can wait on the person
/// for as long as they take, and nothing is held open meanwhile.
async fn run_and_close<T: Transport, D: Discovery>(
    run: Run,
    node: &Node<T, D>,
    beside: Beside<'_>,
    contacts: &Contacts,
    bound: &transport::Bound,
    renew: Option<Renew>,
    verb: &str,
) -> eyre::Result<()>
where
    T::Session: 'static,
    <T::Session as bifrost::Session>::Write: Send + 'static,
    <T::Session as bifrost::Session>::Read: Send + 'static,
{
    let (home, machine) = (beside.home, beside.machine);
    let (result, shown) = {
        // Every borrower and the sweep end inside this scope, before the endpoint's awaited close.
        let peers = swoosh::peers::Peers::new(node);
        // The pick-up, the stale-list exchange and every exchange verb present this home's standing, never
        // the verb's slip.
        let own = swoosh::streams::OwnBind::new(
            &peers,
            home,
            node.node_id(),
            &credential::Credential::Family { present: None },
        );
        let run = async {
            if let Some(renew) = renew {
                let fetch = swoosh::renewal::SourceFetch::new(&own);
                reaching::renew_before_dial(home, &fetch, &mut std::io::stderr()).await;
                if let Err(error) = reaching::resolve(renew.credential, node.node_id(), home).await
                {
                    return (Err(error), None);
                }
            }
            // The question may borrow what the verb opens through, so the streams are the run's for as
            // long.
            let body = async |admitted| match run {
                Run::Serve(cmd) => cmd.run(node, &peers).await,
                Run::Dials(dialing) => {
                    // A bare `status` splits to its local run before any transport is composed, and every
                    // other dialing verb names a machine resolved before the bind, so a missing one here is
                    // a root-dispatch bug, not a user error.
                    let Some(machine) = machine else {
                        eyre::bail!(
                            "internal: `{verb}` ran without its machine resolved (root-dispatch bug)"
                        );
                    };
                    dialing
                        .by_own_bind(node, &peers, home, bound, machine, contacts, admitted)
                        .await
                }
                // The names and the act only word a `serve` gone under the run, which cannot happen here.
                Run::Exchanges(exchanging) => exchanging
                    .run(
                        home,
                        &own,
                        &swoosh::sync::SourceDial::new(&own, home),
                        &swoosh::renewal::SourceFetch::new(&own),
                        &mut swoosh::passphrase::Terminal,
                        &mut std::io::stdout(),
                        &mut std::io::stderr(),
                    )
                    .await
                    .map(drop),
            };
            run_verb(beside, &swoosh::sync::SourceDial::new(&own, home), body).await
        };
        tokio::select! {
            result = run => result,
            never = peers.sweep() => match never {},
        }
    };
    node.close().await;
    if let Some(shown) = shown {
        learning::tell(
            home,
            &shown,
            learning::Asking::here(),
            &mut swoosh::passphrase::Terminal,
            &mut std::io::stderr(),
        )
        .await;
    }
    result
}

/// What a dialing verb that tries the pick-up route first resolves its badge from, after the try.
struct Renew {
    /// The credential the verb declared; the bound endpoint already owns the machine identity.
    credential: credential::Credential,
}

// The CLI-surface proofs that drive a real verb (clap-parsed, exactly as the binary dispatches it):
// they live with the binary because they exercise its command types, and the library only sees the
// core those verbs call.
#[cfg(test)]
#[path = "bearer_dial_tests.rs"]
mod bearer_dial_tests;
#[cfg(test)]
#[path = "bridge_route_tests.rs"]
mod bridge_route_tests;
#[cfg(test)]
#[path = "command_path_tests.rs"]
mod command_path_tests;
#[cfg(test)]
#[path = "dial_route_tests.rs"]
mod dial_route_tests;
#[cfg(test)]
#[path = "exchange_tests.rs"]
mod exchange_tests;
#[cfg(test)]
#[path = "iroh_group_tests.rs"]
mod iroh_group_tests;
#[cfg(test)]
#[path = "learn_root_tests.rs"]
mod learn_root_tests;
#[cfg(test)]
#[path = "listen_route_tests.rs"]
mod listen_route_tests;
#[cfg(test)]
#[path = "machine_args_tests.rs"]
mod machine_args_tests;
#[cfg(test)]
#[path = "probe_route_tests.rs"]
mod probe_route_tests;
#[cfg(test)]
#[path = "revoke_by_key_tests.rs"]
mod revoke_by_key_tests;
#[cfg(test)]
#[path = "signet_dial_verb_tests.rs"]
mod signet_dial_verb_tests;
#[cfg(test)]
#[path = "stale_exchange_tests.rs"]
mod stale_exchange_tests;

#[cfg(test)]
mod tests {
    use bifrost::NodeId;
    use clap::Parser;

    use super::*;

    /// One `share` makes and copies links: it is a top-level verb, and the `grant` group it replaced, with
    /// its `issue` and `narrow` leaves, resolves nowhere.
    #[test]
    fn share_is_the_one_verb_for_links() {
        let cli = Cli::try_parse_from(["swoosh", "share", "ssh", "anyone"]).expect("share parses");
        assert!(matches!(cli.command, Some(Command::Share(_))));
        for argv in [
            ["swoosh", "grant", "issue", "ssh"].as_slice(),
            ["swoosh", "grant", "narrow", "swoosh:x"].as_slice(),
            ["swoosh", "issue", "ssh"].as_slice(),
            ["swoosh", "narrow", "swoosh:x"].as_slice(),
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?} resolves");
        }
    }

    /// I.2 (no aliases, one spelling per act): the five retired spellings do not resolve, and the
    /// canonical spelling of each act still does. The retired alias stays retired, pinned so a
    /// convenience alias cannot reappear unnoticed.
    #[test]
    fn retired_aliases_do_not_resolve() {
        for argv in [
            vec!["swoosh", "id"],
            vec!["swoosh", "status", "--key"],
            vec!["swoosh", "service", "list"],
            vec!["swoosh", "service", "ls"],
            vec!["swoosh", "service", "enable", "ssh"],
            vec!["swoosh", "service", "disable", "ssh"],
            vec!["swoosh", "grant", "list"],
            vec!["swoosh", "contact", "list"],
            vec!["swoosh", "contact", "remove"],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{argv:?} must not resolve: one spelling per act (I.2)"
            );
        }
        for argv in [
            vec!["swoosh", "status"],
            vec!["swoosh", "key"],
            vec!["swoosh", "service", "rm", "ssh"],
            vec!["swoosh", "contact", "rm", "alice"],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_ok(),
                "{argv:?} is the canonical spelling and must resolve"
            );
        }
    }

    /// The `tunnel` noun is retired: its two leaves are the flat top-level verbs `serve` (publish
    /// services) and `forward` (the generic dial). `swoosh tunnel ...` does not resolve; `serve` and
    /// `forward` do.
    #[test]
    fn tunnel_is_gone_and_serve_and_forward_are_flat() {
        let peer = NodeId::from_ed25519_secret(&[2u8; 32]).to_string();

        // The retired noun and both old paths are unknown commands.
        assert!(Cli::try_parse_from(["swoosh", "tunnel"]).is_err());
        assert!(Cli::try_parse_from(["swoosh", "tunnel", "expose", "ping=ping:"]).is_err());
        assert!(Cli::try_parse_from(["swoosh", "tunnel", "connect", &peer, "22"]).is_err());

        // `serve` is the primary publish verb: bare (default `ping` + `speed`) and with an
        // explicit service set.
        assert!(matches!(
            Cli::try_parse_from(["swoosh", "serve"])
                .expect("bare serve parses")
                .command,
            Some(Command::Serve(_))
        ));
        assert!(matches!(
            Cli::try_parse_from(["swoosh", "serve", "ssh=sshd:", "ping=ping:"])
                .expect("serve with services parses")
                .command,
            Some(Command::Serve(_))
        ));

        // `forward` is the flat generic dial; its local end is a port, `-` (stdout), or `unix:<path>`.
        for end in ["5432", "-", "unix:/run/x.sock"] {
            assert!(
                matches!(
                    Cli::try_parse_from(["swoosh", "forward", &peer, "web", end])
                        .expect("forward parses each local end")
                        .command,
                    Some(Command::Forward(_))
                ),
                "forward {end} parses to the forward verb"
            );
        }
        // A bare path or a source-only scheme is a hard parse error, never a silent misparse.
        for bad in ["/tmp/out", "fifo:/tmp/x", "0"] {
            assert!(
                Cli::try_parse_from(["swoosh", "forward", &peer, "web", bad]).is_err(),
                "forward {bad} must be rejected"
            );
        }
        // The local end is a positional: neither `--to` nor the retired `--stdio` boolean resolves.
        for flag in [["--to", "-"].as_slice(), ["--stdio"].as_slice()] {
            let mut argv = vec!["swoosh", "forward", peer.as_str(), "web"];
            argv.extend_from_slice(flag);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{argv:?} must not resolve"
            );
        }
    }

    /// `reach` is no command, not even a hidden alias: one spelling per act, and the act is `forward`.
    /// clap refuses it as an unknown subcommand, a usage error.
    #[test]
    fn reach_is_not_a_command() {
        let peer = NodeId::from_ed25519_secret(&[2u8; 32]).to_string();
        for argv in [
            vec!["swoosh", "reach"],
            vec!["swoosh", "reach", peer.as_str(), "web", "-"],
            vec!["swoosh", "reach", peer.as_str(), "web", "--to", "-"],
        ] {
            let error = Cli::try_parse_from(&argv).expect_err("reach is no command");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::InvalidSubcommand,
                "{argv:?}"
            );
            assert_eq!(error.exit_code(), 2, "{argv:?}");
        }
        assert!(
            Cli::command().find_subcommand("reach").is_none(),
            "no subcommand, visible or hidden, is named reach"
        );
    }

    /// `fetch` is no command either: its act is `proxy`, with the machine first.
    #[test]
    fn fetch_is_not_a_command_and_proxy_takes_the_machine_first() {
        let peer = NodeId::from_ed25519_secret(&[2u8; 32]).to_string();
        let error = Cli::try_parse_from(["swoosh", "fetch", "https://example.com", "--via", &peer])
            .expect_err("fetch is no command");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        let Some(Command::Proxy(cmd)) =
            Cli::try_parse_from(["swoosh", "proxy", &peer, "https://example.com"])
                .expect("proxy parses")
                .command
        else {
            panic!("proxy parses to the proxy verb");
        };
        assert_eq!(cmd.url.as_str(), "https://example.com/");
        assert!(
            Cli::try_parse_from(["swoosh", "proxy", "https://example.com", "--via", &peer])
                .is_err(),
            "`--via` is gone: the machine is the first positional"
        );
    }

    /// The generic dial's slots, pinned: the SERVICE has no default, and the LOCAL END has none either.
    /// A `forward` with no local end is a usage error, exit 2, whose line names the three local ends and
    /// neither the machine nor the service, under forward's own usage line.
    ///
    /// Default the local end to `-` and the line parses instead: the bytes would silently go to the
    /// terminal, which is the default the surface rules out.
    #[test]
    fn forward_without_a_local_end_is_a_usage_error() {
        assert!(
            Cli::try_parse_from(["swoosh", "forward", "me/nas"]).is_err(),
            "the service slot is required: a dial with no service is clap's own error here"
        );
        assert!(
            Cli::try_parse_from(["swoosh", "forward", "me/nas", "--service", "db", "5432"])
                .is_err(),
            "the service is a positional, not a flag: `--service` is not a spelling of it"
        );
        // A line missing more than the local end keeps clap's own error, never the local-end line.
        let other = parse_from(["swoosh", "forward", "me/nas"])
            .expect_err("a forward with no service refuses");
        assert_eq!(
            other.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );

        let error = parse_from(["swoosh", "forward", "me/nas", "db"])
            .expect_err("a forward with no local end refuses at parse");
        assert_eq!(error.exit_code(), 2, "a usage error exits 2");
        let printed = error.to_string();
        assert!(
            printed.starts_with(
                "error: forward needs a local end: a port (5432), unix:<path>, or - for stdout\n"
            ),
            "the line names the three ends and nothing typed: {printed}"
        );
        assert!(
            printed.contains("Usage: swoosh forward"),
            "it prints forward's own usage line: {printed}"
        );
    }

    /// More `--peer` addresses for one key than one dial takes is refused by the hints every dialing verb
    /// reads before anything else, naming the key whole: the line the arm prints as usage, exit 2.
    /// Addresses count, not hints, and each key counts on its own.
    #[test]
    fn a_forward_giving_one_key_more_than_sixteen_addresses_refuses_its_hints() {
        let (crowded, other) = (
            NodeId::from_ed25519_secret(&[1u8; 32]),
            NodeId::from_ed25519_secret(&[2u8; 32]),
        );
        let hints = |key: NodeId, many: u16| -> Vec<String> {
            (0..many)
                .flat_map(|at| {
                    [
                        "--peer".to_owned(),
                        format!("{key}=127.0.0.1:{}", 9000 + at),
                    ]
                })
                .collect()
        };
        let forward = |extra: Vec<String>| {
            let mut argv = vec!["swoosh", "forward", "me/nas", "ssh", "-"]
                .into_iter()
                .map(str::to_owned)
                .collect::<Vec<_>>();
            argv.extend(extra);
            let Some(Command::Forward(cmd)) = parse_from(argv).expect("a forward parses").command
            else {
                panic!("a `forward`");
            };
            commands::through_serve::hints(&cmd.reach).map(|_| ())
        };
        assert!(forward(hints(crowded, 16)).is_ok(), "sixteen is the bound");
        let mut apart = hints(crowded, 16);
        apart.extend(hints(other, 16));
        assert!(forward(apart).is_ok(), "each key counts on its own");
        let error =
            forward(hints(crowded, 17)).expect_err("a seventeenth address for one key refuses");
        assert_eq!(
            error.to_string(),
            format!("--peer or SWOOSH_PEER gives more than 16 addresses for one key:\n  {crowded}")
        );
    }

    /// The `swoosh ssh` ProxyCommand ABI, which is the PUBLIC `forward` verb: ssh re-invokes
    /// `<self> forward <peer> <service> -`, so the exact line that carries an ssh session is one an
    /// operator can run by hand to debug a launch that fails.
    ///
    /// This is the PARSING half of that ABI; `ssh_argv`'s tests are the writing half. Every token the
    /// launcher may append rides one line, in the order it writes them: the global `--home`, then one
    /// `--peer <key>=<addr>` per hint. No link rides beside the peer: a link is given where the machine
    /// goes, or not at all.
    #[test]
    fn the_ssh_proxycommand_line_parses_as_a_public_forward() {
        let peer = NodeId::from_ed25519_secret(&[1u8; 32]).to_string();
        let hint = format!("{peer}=127.0.0.1:9000");
        let cli = Cli::try_parse_from([
            "swoosh", "forward", &peer, "ssh", "-", "--home", "/tmp/yah", "--peer", &hint,
        ])
        .expect("the ProxyCommand line parses as a forward");
        assert_eq!(cli.home, Some(PathBuf::from("/tmp/yah")));
        let Some(Command::Forward(cmd)) = cli.command else {
            panic!("the ProxyCommand line is a `forward`");
        };
        assert_eq!(cmd.service.as_str(), "ssh");
        assert_eq!(
            cmd.to,
            commands::connect::To::Stdout,
            "the bridge streams the single service over stdin/stdout"
        );
        assert_eq!(cmd.reach.peer.len(), 1, "each `--peer` hint rides verbatim");

        // The retired spellings are gone: a stale `swoosh ssh` launched from an older binary's config, or
        // a hand-typed guess, gets clap's unknown-subcommand error rather than a hidden verb.
        for retired in ["tunnel-connect", "reach"] {
            assert!(
                Cli::try_parse_from(["swoosh", retired, &peer, "ssh", "-"]).is_err(),
                "`{retired}` is no spelling of this act"
            );
        }
    }

    /// No verb takes `--present`: a link is given where the machine goes. Walked over the real command
    /// tree, hidden flags included, so a verb added later with the flag fails here.
    #[test]
    fn no_verb_has_a_present_flag() {
        fn walk(command: &clap::Command, path: &str, found: &mut Vec<String>) {
            for arg in command.get_arguments() {
                if arg.get_long() == Some("present") {
                    found.push(format!("{path} --present"));
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), found);
            }
        }
        let mut found = Vec::new();
        let mut root = Cli::command();
        root.build();
        walk(&root, "swoosh", &mut found);
        assert!(
            found.is_empty(),
            "verbs that still take --present: {found:?}"
        );
        // And every `--help` reads the same: the word appears in none of them.
        for sub in root.get_subcommands_mut() {
            let help = sub.render_long_help().to_string();
            assert!(
                !help.contains("--present"),
                "`swoosh {}` --help names --present",
                sub.get_name()
            );
        }
    }

    /// No verb takes `--at` or `--on`: a machine is a positional. Walked over the real command tree, hidden
    /// flags included, so a verb added later with either flag fails here, and every `--help` is read too.
    #[test]
    fn no_verb_has_a_machine_flag() {
        fn walk(command: &clap::Command, path: &str, found: &mut Vec<String>) {
            for arg in command.get_arguments() {
                if let Some(long) = arg.get_long().filter(|long| ["at", "on"].contains(long)) {
                    found.push(format!("{path} --{long}"));
                }
            }
            for sub in command.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), found);
            }
        }
        let mut found = Vec::new();
        let mut root = Cli::command();
        root.build();
        walk(&root, "swoosh", &mut found);
        assert!(
            found.is_empty(),
            "verbs that take a machine flag: {found:?}"
        );
        fn helps(command: &mut clap::Command, path: &str, found: &mut Vec<String>) {
            let help = command.render_long_help().to_string();
            for flag in ["--at ", "--on "] {
                if help.contains(flag) {
                    found.push(format!("{path} names {flag}"));
                }
            }
            for sub in command.get_subcommands_mut() {
                let path = format!("{path} {}", sub.get_name());
                helps(sub, &path, found);
            }
        }
        helps(&mut root, "swoosh", &mut found);
        assert!(
            found.is_empty(),
            "help that names a machine flag: {found:?}"
        );
    }

    /// A `serve` asked for its gate before it claimed its home has no list of what it binds to check each
    /// link against, so it builds no gate rather than one that admits every link.
    #[tokio::test]
    async fn an_unclaimed_serve_builds_no_gate() {
        let dir = std::env::temp_dir().join(format!("swoosh-unclaimed-ctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create an empty config dir");
        let home = Home::resolve(Some(dir.clone())).expect("resolve an explicit home");
        let secret = swoosh::identity::Secret::ephemeral();
        let serve = match Cli::try_parse_from(["swoosh", "serve"])
            .expect("bare serve parses")
            .command
            .expect("serve is a command")
            .split()
        {
            Verb::Outward(outward) => outward,
            _ => panic!("serve splits to a reaching verb"),
        };
        let built = serve.split().expose_context(&secret, &home).await;
        let _ = std::fs::remove_dir_all(&dir);
        let Err(error) = built else {
            panic!("no gate before the claim");
        };
        assert!(
            error.to_string().contains("before it claimed its home"),
            "{error:#}"
        );
    }

    /// The gate `serve` builds refuses a pin to a root this home revoked, as if there were no pin, and
    /// fails to build at all over a `revoked` it cannot read, rather than serving as if nothing were
    /// revoked.
    #[tokio::test]
    async fn the_serve_gate_honors_the_homes_revoked_roots() {
        let dir = std::env::temp_dir().join(format!("swoosh-latch-ctx-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create an empty config dir");
        let home = Home::resolve(Some(dir.clone())).expect("resolve an explicit home");
        let secret = swoosh::identity::Secret::ephemeral();
        // The call `expose_context` makes for a claimed `serve`, which takes this machine's runtime
        // directory and so is not made here.
        let build = || {
            swoosh::gate::anchored(
                &home,
                secret.node_id(),
                swoosh::serve::BoundTargets::default(),
            )
        };
        let disabled = swoosh::testkit::TestRoot::seeded(41);
        let live = swoosh::testkit::TestRoot::seeded(42);
        let device = swoosh::testkit::TestNode::seeded(43).verify_key();
        let hour = nauthy::Request::expires_in(core::time::Duration::from_secs(3600));
        let service: nauthy::Service = "ssh".parse().expect("valid service");
        let admits = |gate: &nauthy::Gate, root: &swoosh::testkit::TestRoot| {
            matches!(
                gate.admit(
                    nauthy::ProvenPeer::from_handshake(device),
                    Some(&root.member_badge(device, hour).expect("mint")),
                    &service,
                ),
                nauthy::Decision::Admit
            )
        };
        swoosh::revoked::add(
            &swoosh::testkit::lock(),
            &home,
            [nauthy::Revocation::Key(disabled.verify_key())],
        )
        .expect("revoke a root");

        swoosh::config::write_signet(&swoosh::testkit::lock(), &home, disabled.node_id())
            .expect("pin the disabled root");
        let (built, _cut) = build().await.expect("the gate builds");
        assert!(
            !admits(&built, &disabled),
            "a pin to a disabled root admits none of its devices"
        );

        swoosh::config::write_signet(&swoosh::testkit::lock(), &home, live.node_id())
            .expect("pin a live root");
        let (built, _cut) = build().await.expect("the gate builds");
        assert!(admits(&built, &live), "a live pin admits its devices");

        std::fs::write(home.revoked(), "not a key\n").expect("corrupt the revocations");
        assert!(
            build().await.is_err(),
            "an unreadable revoked stops the serve rather than trusting every root"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real `swoosh:` capability link, minted through the library so a parse test exercises the true
    /// boundary (a `Peer::Capability` arm), not a fake token a lenient parser would wave through.
    fn shown_link() -> String {
        let link = swoosh::testkit::TestNode::seeded(3)
            .fleet_slip(
                &"ssh".parse().expect("valid service"),
                swoosh::testkit::TestRoot::seeded(4).verify_key(),
                nauthy::Request::expires_in(core::time::Duration::from_secs(3600)),
            )
            .expect("mint a swoosh: link");
        swoosh::link::Link::from(link).to_string()
    }

    /// Every DIALING verb that may reach any machine takes a unified `<peer>`: a saved petname, a raw key,
    /// and a `swoosh:` link all parse in its peer slot, uniform across `ping`/`speed`/`status`/`forward`/
    /// `send`/`proxy`/`ssh`, each positionally. `stop` takes only your own devices, so it is not here.
    #[test]
    fn every_dialing_verb_takes_a_petname_a_key_and_a_link() {
        let key = NodeId::from_ed25519_secret(&[8u8; 32]).to_string();
        let link = shown_link();
        for peer in ["alice", key.as_str(), link.as_str()] {
            let cases: [&[&str]; 7] = [
                &["swoosh", "ping", peer],
                &["swoosh", "speed", peer],
                &["swoosh", "status", peer],
                &["swoosh", "forward", peer, "web", "5432"],
                &["swoosh", "send", "afile", peer],
                &["swoosh", "proxy", peer, "http://example.com/x"],
                &["swoosh", "ssh", peer],
            ];
            for argv in cases {
                assert!(
                    Cli::try_parse_from(argv).is_ok(),
                    "{argv:?} should accept the peer form {peer:?}"
                );
            }
        }
    }

    /// At the root, an ssh passthrough token can no longer swallow `--home`. After `--` everything is
    /// ssh's (including a literal `--home`); without the separator an ssh-shaped token is a parse error,
    /// so `swoosh ssh alice -p 2222 --home <dir>` can never silently dial the default home again.
    #[test]
    fn ssh_passthrough_args_do_not_swallow_root_flags() {
        let cli = Cli::try_parse_from([
            "swoosh",
            "--home",
            "/tmp/right",
            "ssh",
            "alice",
            "--",
            "-p",
            "2222",
            "--home",
            "/tmp/is-ssh-arg",
        ])
        .expect("the separated form parses");
        assert_eq!(cli.home, Some(PathBuf::from("/tmp/right")));
        let Some(Command::Ssh(cmd)) = cli.command else {
            panic!("ssh parses to the ssh verb");
        };
        assert_eq!(cmd.args, ["-p", "2222", "--home", "/tmp/is-ssh-arg"]);

        assert!(
            Cli::try_parse_from(["swoosh", "ssh", "alice", "-p", "2222", "--home", "/tmp/x"])
                .is_err(),
            "an ssh-shaped token before `--` must be a parse error, never a silent capture"
        );
    }

    /// The `--peer` HINT flag still parses, now under its de-collided clap id `peer-hint`, alongside a
    /// verb's positional `<peer>` with no clap id collision.
    #[test]
    fn the_peer_hint_flag_still_parses() {
        let key = NodeId::from_ed25519_secret(&[8u8; 32]).to_string();
        let cli = Cli::try_parse_from([
            "swoosh",
            "ping",
            "alice",
            "--peer",
            &format!("{key}=127.0.0.1:9000"),
        ])
        .expect("the --peer hint parses under its new id peer-hint");
        assert!(matches!(cli.command, Some(Command::Ping(_))));
    }

    /// The `--local` flag is a reach-family bind knob: it parses on the reaching verbs (the dial half
    /// rides the same bind), nowhere else. Placement is the reach group's, not a root global's.
    #[test]
    fn the_local_flag_lives_on_the_reach_family_only() {
        let parsed = Cli::try_parse_from(["swoosh", "ping", "alice", "--local"])
            .expect("ping --local parses");
        assert!(matches!(
            parsed.command,
            Some(Command::Ping(ping::PingCmd {
                reach: transport::ReachArgs { local: true, .. },
                ..
            }))
        ));

        // Placement: the flag rides `ReachArgs`, so a root or a transport-free verb never takes it.
        assert!(
            Cli::try_parse_from(["swoosh", "--local", "serve"]).is_err(),
            "`--local` is not a root global"
        );
        assert!(
            Cli::try_parse_from(["swoosh", "contact", "rm", "alice", "--local"]).is_err(),
            "`contact rm` binds no transport"
        );
    }

    /// `serve` shows how it is reached by default, so it has no `--verbose`: the flag is refused at parse
    /// like any unknown one, with no stub and no alias. `ping` prints a row per probe by default, so it
    /// has no `-v` either.
    #[test]
    fn serve_has_no_verbose_flag() {
        let error = Cli::try_parse_from(["swoosh", "serve", "--verbose"])
            .expect_err("serve takes no verbose flag");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        let error = Cli::try_parse_from(["swoosh", "ping", "alice", "-v"])
            .expect_err("ping takes no verbose flag");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    /// The bind's one mechanism is constructor selection: `--local` picks the persisted-minimal iroh
    /// bind, else the verb's bind role picks between the serving (publishing) and the dialing
    /// (non-publishing) n0 constructors. A pure mapping, so every branch is covered without a socket,
    /// and the composition root's match has an arm per mode with no wildcard.
    #[test]
    fn the_local_flag_and_bind_role_select_the_iroh_constructor() {
        let dialing = || BindRole::Dialing(credential::Credential::Family { present: None });
        assert_eq!(IrohBind::of(false, &BindRole::Serving), IrohBind::Reachable);
        assert_eq!(IrohBind::of(false, &dialing()), IrohBind::Dialing);
        assert_eq!(IrohBind::of(true, &BindRole::Serving), IrohBind::Local);
        assert_eq!(IrohBind::of(true, &dialing()), IrohBind::Local);
    }

    /// F1 (0.9.1): only `serve` writes the home key's address record. A dialing verb on the serving
    /// machine must not touch what other machines resolve, and the table fails on the old switch (every
    /// verb selected the publishing constructor). Asserted through the constructor each role selects,
    /// which is the observable consequence the bind acts on. One parseable argv per reach verb, split to
    /// its [`Verb::Outward`] arm.
    #[test]
    fn only_serve_registers_the_node_record() {
        let key = NodeId::from_ed25519_secret(&[7u8; 32]).to_string();
        let cases: Vec<(Vec<&str>, IrohBind)> = vec![
            (vec!["swoosh", "serve"], IrohBind::Reachable),
            (vec!["swoosh", "ping", &key], IrohBind::Dialing),
            (vec!["swoosh", "speed", &key], IrohBind::Dialing),
            (vec!["swoosh", "status", &key], IrohBind::Dialing),
            (
                vec!["swoosh", "proxy", &key, "https://example.com"],
                IrohBind::Dialing,
            ),
            (
                vec!["swoosh", "forward", &key, "web", "-"],
                IrohBind::Dialing,
            ),
            (vec!["swoosh", "send", "notes.md", &key], IrohBind::Dialing),
            (vec!["swoosh", "sync"], IrohBind::Dialing),
        ];

        for (argv, expected) in cases {
            let cli = Cli::try_parse_from(argv.iter().copied())
                .unwrap_or_else(|err| panic!("{argv:?} parses: {err}"));
            let Some(command) = cli.command else {
                panic!("{argv:?} selects a verb");
            };
            let Verb::Outward(outward) = command.split() else {
                panic!("{argv:?} must split to the reach path");
            };
            assert_eq!(
                IrohBind::of(false, &outward.bind_role()),
                expected,
                "{argv:?} must select the {expected:?} constructor"
            );
        }
    }

    /// `--local` is a bind knob, not an auth knob: it must not change what `serve` gates or what
    /// `--public` opens. The parsed shape carries the same opened set and the same credential/identity
    /// declaration as the unflagged serve; the flag never enters the gate path.
    #[test]
    fn the_local_flag_leaves_the_gate_and_public_shape_alone() {
        let cli = Cli::try_parse_from(["swoosh", "serve", "--local", "--public", "speed"])
            .expect("serve --local --public parses");
        let Some(Command::Serve(cmd)) = cli.command else {
            panic!("serve parses to the serve verb");
        };
        assert!(cmd.reach.local, "the flag is set");
        assert_eq!(
            cmd.public,
            vec!["speed".parse::<nauthy::Service>().expect("a service")],
            "--public names the same opened set"
        );
        assert!(
            matches!(cmd.bind_role(), BindRole::Serving),
            "serve still serves, and states no dial credential"
        );
        assert_eq!(
            cmd.identity(),
            swoosh::identity::Identity::Persisted,
            "serve still binds the persisted key"
        );
    }

    /// `stop` resolves its machine before any transport: bare and `me/<name>` both split to the local verb,
    /// which binds only for another of your devices once the list of your devices names it. `--at` is gone:
    /// a machine is a positional.
    #[test]
    fn stop_resolves_locally_and_takes_no_at() {
        for argv in [vec!["swoosh", "stop"], vec!["swoosh", "stop", "me/nas"]] {
            let cli = Cli::try_parse_from(&argv).expect("stop parses");
            assert!(
                matches!(cli.command.expect("a command").split(), Verb::Stop(_)),
                "{argv:?} resolves locally first"
            );
        }
        let error = Cli::try_parse_from(["swoosh", "stop", "--at", "me/nas"])
            .expect_err("--at is no flag of stop");
        assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
    }

    /// `stop` takes one machine: a second is a usage error, exit 2, naming the rule, whatever the second
    /// one is, before the home is read. Accept two and the first one stops.
    #[test]
    fn stop_takes_one_machine() {
        for second in ["me/pi", "./nas.link", "bob"] {
            let error = parse_from(["swoosh", "stop", "me/nas", second])
                .expect_err("two machines refuse at parse");
            assert_eq!(error.exit_code(), 2, "a usage error exits 2");
            let printed = error.to_string();
            assert!(
                printed.starts_with("error: swoosh stop takes one machine\n"),
                "{printed}"
            );
            assert!(printed.contains("Usage: swoosh stop"), "{printed}");
        }
        // A line wrong for another reason keeps clap's own error.
        let other = parse_from(["swoosh", "stop", "me/nas", "--bogus"])
            .expect_err("an unknown flag refuses");
        assert!(!other.to_string().contains("takes one machine"), "{other}");
    }

    /// The `service` group: `add`, `rm`, `on` and `off` are local leaves, each split to the one local verb
    /// with no transport. `ls`, `enable`, `disable` and the flat `service --at <peer>` are gone, and no leaf
    /// takes `--at`.
    #[test]
    fn service_group_is_add_rm_on_off() {
        let bare = Cli::try_parse_from(["swoosh", "service"]).unwrap();
        assert!(matches!(bare.command.unwrap().split(), Verb::Service(None)));
        for argv in [
            ["swoosh", "service", "add", "ssh"].as_slice(),
            ["swoosh", "service", "add", "ssh", "web=tcp:localhost:3000"].as_slice(),
            ["swoosh", "service", "rm", "ssh", "web"].as_slice(),
            ["swoosh", "service", "on", "ssh"].as_slice(),
            ["swoosh", "service", "off", "ssh"].as_slice(),
            ["swoosh", "service", "off", "ssh", "me/nas"].as_slice(),
            ["swoosh", "service", "off", "me/nas"].as_slice(),
        ] {
            let cli = Cli::try_parse_from(argv).unwrap_or_else(|error| panic!("{argv:?}: {error}"));
            assert!(
                matches!(cli.command.expect("a command").split(), Verb::Service(_)),
                "{argv:?} is a local verb"
            );
        }
        let key = NodeId::from_ed25519_secret(&[6u8; 32]).to_string();
        for argv in [
            ["swoosh", "service", "--at", &key].as_slice(),
            ["swoosh", "service", "add"].as_slice(),
            ["swoosh", "service", "rm"].as_slice(),
            ["swoosh", "service", "on"].as_slice(),
            ["swoosh", "service", "off", "ssh", "--at", &key].as_slice(),
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?} resolves");
        }
    }

    /// A synthetic callsite backing the probe metadata below. The filter's static target directives
    /// read only an event's target and level, so this callsite is never consulted; it exists because
    /// `FieldSet`'s only constructor takes one.
    struct ProbeCallsite;

    impl tracing::Callsite for ProbeCallsite {
        fn set_interest(&self, _interest: tracing::subscriber::Interest) {}
        fn metadata(&self) -> &tracing::Metadata<'_> {
            &PROBE_TRANSFER_INFO
        }
    }

    static PROBE_CALLSITE: ProbeCallsite = ProbeCallsite;

    /// Synthetic event metadata for the filter probes: the receive engine's target at INFO, swoosh's own
    /// target at INFO and at ERROR, and a dependency's at ERROR (the transport's, whose relay lines a
    /// normal dial used to print). `Metadata::new` is const, so each probe is a static.
    static PROBE_TRANSFER_INFO: tracing::Metadata<'static> =
        probe_meta("transfer", tracing::Level::INFO);
    static PROBE_OWN_INFO: tracing::Metadata<'static> = probe_meta("swoosh", tracing::Level::INFO);
    static PROBE_OWN_ERROR: tracing::Metadata<'static> =
        probe_meta("swoosh::grants", tracing::Level::ERROR);
    static PROBE_DEPENDENCY_ERROR: tracing::Metadata<'static> =
        probe_meta("iroh::magicsock", tracing::Level::ERROR);

    const fn probe_meta(target: &'static str, level: tracing::Level) -> tracing::Metadata<'static> {
        tracing::Metadata::new(
            "swoosh-log-filter-probe",
            target,
            level,
            None,
            None,
            None,
            tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&PROBE_CALLSITE)),
            tracing::metadata::Kind::EVENT,
        )
    }

    /// What the subscriber `run` installs, filtered by `directives`, writes while `emit` runs: the same
    /// filter and stderr format, with an in-memory writer.
    fn formatted(directives: Option<&str>, emit: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};

        // The subscriber owns its writer; the test reads the shared bytes after dispatch.
        #[derive(Clone)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let capture = Capture(Arc::clone(&bytes));
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(log_filter(directives.map(str::to_owned)))
            .with_ansi(false)
            .without_time()
            .with_writer(move || Capture::clone(&capture))
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        String::from_utf8(Vec::clone(&bytes.lock().unwrap())).unwrap()
    }

    /// [`formatted`] for one synthetic event carrying `meta`.
    fn formatted_probe(
        meta: &'static tracing::Metadata<'static>,
        directives: Option<&str>,
    ) -> String {
        formatted(directives, || {
            tracing::dispatcher::get_default(|dispatch| {
                if dispatch.enabled(meta) {
                    dispatch.event(&tracing::Event::new(meta, &meta.fields().value_set(&[])));
                }
            });
        })
    }

    /// With `RUST_LOG` unset, empty, or naming nothing that parses, a dependency's error prints nothing
    /// and swoosh's own error prints, and nothing below error prints at all: the receive engine's target
    /// gets no raised default, because an arrival is an activity line the serving root renders.
    #[test]
    fn the_default_log_shows_swoosh_errors_and_no_dependency_line() {
        use tracing_subscriber::filter::LevelFilter;

        for directives in [None, Some(""), Some(",,"), Some("not[a[directive")] {
            assert_eq!(
                formatted_probe(&PROBE_DEPENDENCY_ERROR, directives),
                "",
                "{directives:?}"
            );
            assert!(
                formatted_probe(&PROBE_OWN_ERROR, directives).starts_with("ERROR swoosh::grants"),
                "{directives:?}"
            );
            assert_eq!(formatted_probe(&PROBE_OWN_INFO, directives), "");
            assert_eq!(formatted_probe(&PROBE_TRANSFER_INFO, directives), "");
            assert_eq!(
                log_filter(directives.map(str::to_owned)).max_level_hint(),
                Some(LevelFilter::ERROR)
            );
        }
    }

    /// The binary's own events carry a `swoosh` target too, so the default keeps them: a real callsite
    /// here, in the binary crate, not a synthetic one.
    #[test]
    fn the_binary_own_errors_print_by_default() {
        assert!(module_path!().starts_with("swoosh::"), "{}", module_path!());
        let printed = formatted(None, || tracing::error!("a binary error"));
        assert!(printed.contains("a binary error"), "{printed:?}");
        assert_eq!(formatted(None, || tracing::warn!("a binary warning")), "");
    }

    /// A `RUST_LOG` that names a directive replaces the default whole, in both directions: `error` shows a
    /// dependency's error, `off` hides swoosh's own, and one valid directive beside a broken one counts.
    #[test]
    fn an_explicit_rust_log_replaces_the_default() {
        assert!(!formatted_probe(&PROBE_DEPENDENCY_ERROR, Some("error")).is_empty());
        assert!(
            !formatted_probe(&PROBE_DEPENDENCY_ERROR, Some("not[a[directive,iroh=error"))
                .is_empty()
        );
        assert_eq!(formatted_probe(&PROBE_OWN_ERROR, Some("off")), "");
        assert_eq!(formatted_probe(&PROBE_OWN_ERROR, Some("iroh=error")), "");
        assert!(!formatted_probe(&PROBE_TRANSFER_INFO, Some("transfer=info")).is_empty());
        assert!(!formatted_probe(&PROBE_OWN_INFO, Some("info")).is_empty());
        assert_eq!(
            log_filter(Some("warn".to_owned())).max_level_hint(),
            Some(tracing_subscriber::filter::LevelFilter::WARN)
        );
    }

    /// A refusal's line is its head with the innermost system error's kind in swoosh's words, never the
    /// chain under it: no OS text; a loose or not-regular trust file is the line whole, its fix kept; a lock
    /// file refused for what it is says why in place of the kind; a kind swoosh has no words for leaves the
    /// head alone; the kind joins a head's first line, its detail lines kept; and an io error that is the
    /// head itself takes no kind after it. Red when the chain prints, OS text shows, a loose file's fix or a
    /// lock's reason is lost, or the kind lands on a detail line.
    #[test]
    fn a_refusal_prints_its_head_and_kind_never_the_chain() {
        use std::io;

        use swoosh::home::{LockError, Loose, LooseFile, NotAFile, Unlockable};

        let head = "could not read /h/contacts";
        let over = |cause: io::Error| eyre::Report::new(cause).wrap_err(head);
        let loose = || LooseFile {
            path: "/h/contacts".into(),
            why: Loose::Writable,
        };
        let not_a_file = || NotAFile {
            path: "/h/contacts".into(),
        };
        let rows = [
            (
                over(io::Error::from_raw_os_error(libc::EACCES)),
                format!("error: {head}: permission denied\n"),
            ),
            (
                over(io::Error::new(io::ErrorKind::PermissionDenied, loose())),
                format!("error: {}\n", loose()),
            ),
            (
                over(io::Error::new(io::ErrorKind::InvalidInput, not_a_file())),
                format!("error: {}\n", not_a_file()),
            ),
            (
                over(io::Error::other("a library's own words")),
                format!("error: {head}\n"),
            ),
            (
                over(io::ErrorKind::TimedOut.into()),
                format!("error: {head}: timed out\n"),
            ),
            (
                eyre::Report::new(io::Error::from_raw_os_error(libc::EACCES))
                    .wrap_err(format!("{head}\n  Run it again.")),
                format!("error: {head}: permission denied\n  Run it again.\n"),
            ),
            (
                eyre::Report::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "a library's own words",
                )),
                "error: a library's own words\n".to_owned(),
            ),
            (
                eyre::Report::new(LockError {
                    path: "/h/home.lock".into(),
                    source: io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        Unlockable::OwnedByAnother,
                    ),
                }),
                "error: could not lock /h/home.lock: it is owned by another user\n".to_owned(),
            ),
        ];
        for (report, want) in rows {
            let printed = error_lines(&report, &Vec::new());
            assert_eq!(printed, want);
            assert!(!printed.contains("os error"), "{printed:?}");
        }
    }

    /// The cause chain is logged at `debug` under `swoosh::cause`, each cause escaped, so a peer's CR, LF or
    /// escape sequence in it cannot forge or colour a log line, and no filter short of that target's debug
    /// shows it. Red when a raw control byte reaches the log, or the chain logs by default.
    #[test]
    fn the_cause_chain_logs_escaped_and_only_at_debug() {
        let report =
            eyre::eyre!("a peer said\r\nERROR forged\x1b[31m").wrap_err("could not reach me/nas");
        let logged = |directives: Option<&str>| {
            formatted(directives, || print_error(&report, &mut Vec::new()))
        };
        for quiet in [None, Some("swoosh=info")] {
            assert_eq!(logged(quiet), "", "{quiet:?}");
        }
        assert_eq!(
            logged(Some("swoosh::cause=debug")),
            "DEBUG swoosh::cause: error chain=could not reach me/nas: a peer said\\r\\nERROR \
             forged\\u{1b}[31m\n"
        );
    }

    /// A key nobody can hold is refused where it enters: typed (as a contact's root or device) with the
    /// one line that names the check it failed, and stored (as the pin) as the damaged home, naming the
    /// file, from the read every verb that loads the pin goes through.
    #[tokio::test]
    async fn a_malformed_key_is_refused_where_it_enters() {
        let key = swoosh::testkit::torsioned_text();
        let line = format!("{key} is not a usable key: carries a torsion component");
        for typed in [
            ["swoosh", "contact", "add", "alice", key.as_str()],
            ["swoosh", "contact", "add", "alice/laptop", key.as_str()],
        ] {
            let error = Cli::try_parse_from(typed).expect_err("a torsioned key is refused");
            assert_eq!(error.exit_code(), 2, "a typed bad key is a usage error");
            assert!(
                error.to_string().contains(&line),
                "the typed refusal names the check: {error}"
            );
        }

        let dir = std::env::temp_dir().join(format!("swoosh-malformed-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        swoosh::config::create_store_dir(&dir).expect("create the home");
        let home = Home::resolve(Some(dir.clone())).expect("resolve an explicit home");
        std::fs::write(home.root_pub(), format!("{key}\n")).expect("write the pin");
        let error = swoosh::config::load_signet(&home)
            .await
            .expect_err("a torsioned pin is refused");
        assert_eq!(
            error.to_string(),
            swoosh::standing::damaged_line(&swoosh::standing::Disagreement::UnreadablePin {
                path: home.root_pub()
            }),
            "the stored bad key reads as the damaged home"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `mint` is no command: clap refuses it as an unknown subcommand, a usage error.
    #[test]
    fn mint_is_not_a_command() {
        let error = Cli::try_parse_from(["swoosh", "mint"]).expect_err("mint is no command");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
        assert_eq!(error.exit_code(), 2);
    }

    /// The pick-up route is `control.renewal`: every `serve`'s catalog names it, and like every internal
    /// route it is dotted, so no service name a person types can be it.
    #[tokio::test]
    async fn the_pick_up_route_is_control_renewal() {
        assert_eq!(swoosh::serve::RENEWAL_SERVICE, "control.renewal");
        let dir = std::env::temp_dir().join(format!("swoosh-pick-up-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        swoosh::config::create_store_dir(&dir).expect("a scratch home");
        let home = Home::resolve(Some(dir.clone())).expect("the scratch home resolves");
        let own = swoosh::testkit::TestNode::seeded(0x61).node_id();
        let (gate, _cut) =
            swoosh::gate::anchored(&home, own, swoosh::serve::BoundTargets::default())
                .await
                .expect("the gate builds");
        let (router, _watched) =
            swoosh::serve::control::bind_exchanges(tightbeam::tunnel::Router::new(gate), &home)
                .await
                .expect("the route binds");
        assert!(
            router
                .catalog(None)
                .entries()
                .any(|entry| entry.name == swoosh::serve::RENEWAL_SERVICE),
            "the catalog names the route"
        );
        let Some(Command::Serve(mut cmd)) =
            Cli::try_parse_from(["swoosh", "serve", "control.renewal=tcp:localhost:1"])
                .unwrap()
                .command
        else {
            panic!("serve parses");
        };
        assert!(
            cmd.normalize_services(std::path::Path::new("/work"))
                .is_err()
        );
        let error = Cli::try_parse_from(["swoosh", "serve", "--public", "control.renewal"])
            .expect_err("public names still refuse during clap parsing");
        assert_eq!(error.exit_code(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Constructor names are checked and folded at the pure claim boundary, before anything binds.
    #[test]
    fn a_typed_service_name_cannot_be_an_internal_route() {
        for entry in [
            "control.stop=tcp:localhost:1",
            "a:b=tcp:127.0.0.1:1",
            "control.stop",
        ] {
            let Some(Command::Serve(mut cmd)) = Cli::try_parse_from(["swoosh", "serve", entry])
                .unwrap()
                .command
            else {
                panic!("serve parses");
            };
            let error = cmd
                .normalize_services(std::path::Path::new("/work"))
                .unwrap_err();
            assert!(matches!(
                error,
                swoosh::serve::ServingError::Definition(swoosh::serve::DefinitionError {
                    operand: swoosh::serve::Operand::Positional,
                    index: 1,
                    cause: swoosh::serve::DefinitionCause::Name,
                })
            ));
            assert_eq!(
                error.to_string(),
                "invalid service definition at index 1: invalid service name"
            );
        }
        let Some(Command::Serve(mut cmd)) =
            Cli::try_parse_from(["swoosh", "serve", "Web=tcp:localhost:1"])
                .expect("a capital name parses")
                .command
        else {
            panic!("serve parses to the serve verb");
        };
        cmd.normalize_services(std::path::Path::new("/work"))
            .unwrap();
        assert_eq!(cmd.services, ["web=tcp:localhost:1"]);

        // Every service name a person types takes the same rule: a dotted route refuses at parse, exit 2,
        // wherever it is typed.
        for verb in ["rm", "on", "off", "add"] {
            let Some(Command::Service { command: Some(cmd) }) =
                Cli::try_parse_from(["swoosh", "service", verb, "control.stop"])
                    .unwrap()
                    .command
            else {
                panic!("service parses");
            };
            use crate::commands::service::ServiceCmd;
            match cmd {
                ServiceCmd::Rm(cmd) => assert_eq!(
                    cmd.checked_names().unwrap_err().to_string(),
                    "invalid service name at index 1"
                ),
                ServiceCmd::On(cmd) => assert_eq!(
                    cmd.here(crate::commands::service::toggle::Way::On)
                        .unwrap_err()
                        .to_string(),
                    "invalid service name at index 1"
                ),
                ServiceCmd::Off(cmd) => assert_eq!(
                    cmd.here(crate::commands::service::toggle::Way::Off)
                        .unwrap_err()
                        .to_string(),
                    "invalid service name at index 1"
                ),
                ServiceCmd::Add(cmd) => {
                    assert!(swoosh::serve::Mistyped::check(&cmd.entries).is_err())
                }
            }
        }
        let key = bifrost::NodeId::from_ed25519_secret(&[3u8; 32]).to_string();
        for argv in [
            vec!["swoosh", "serve", "--public", "control.stop"],
            vec!["swoosh", "serve", "--public-unsafe", "control.stop"],
            vec!["swoosh", "share", "control.stop", "anyone"],
            vec!["swoosh", "forward", key.as_str(), "control.stop", "-"],
            vec!["swoosh", "ssh", key.as_str(), "--service", "control.stop"],
            vec![
                "swoosh",
                "send",
                "f",
                key.as_str(),
                "--service",
                "control.stop",
            ],
        ] {
            let error = Cli::try_parse_from(&argv).expect_err("a dotted service name refuses");
            assert_eq!(error.exit_code(), 2, "{argv:?} is a usage error");
            assert!(
                error.to_string().contains("control.stop is not a name"),
                "{argv:?} states the rule: {error}"
            );
        }

        // And a capital folds to the one spelling the node serves.
        let parsed = |argv: &[&str]| Cli::try_parse_from(argv).expect("a capital parses").command;
        let Some(Command::Serve(cmd)) =
            parsed(&["swoosh", "serve", "Web=tcp:localhost:1", "--public", "Web"])
        else {
            panic!("serve parses to the serve verb");
        };
        assert_eq!(
            cmd.public,
            ["web".parse::<nauthy::Service>().expect("a service")]
        );
        let Some(Command::Share(share::ShareCmd {
            what: share::Shared::Service(service),
            ..
        })) = parsed(&["swoosh", "share", "Web", "anyone"])
        else {
            panic!("share parses to a service");
        };
        assert_eq!(service.as_str(), "web");
        let Some(Command::Forward(args)) = parsed(&["swoosh", "forward", key.as_str(), "Web", "-"])
        else {
            panic!("forward parses");
        };
        assert_eq!(args.service.as_str(), "web");
    }

    /// A device typed as an address follows the one name rule, and its refusal is the rule's own line, not a
    /// generic wrapper.
    #[test]
    fn a_typed_address_refuses_with_the_name_rule() {
        for (argv, bad) in [
            (vec!["swoosh", "ssh", "me/La.ptop"], "La.ptop"),
            (vec!["swoosh", "share", "ssh", "a.b/x"], "a.b"),
        ] {
            let error = Cli::try_parse_from(&argv).expect_err("a bad name refuses");
            assert_eq!(error.exit_code(), 2, "{argv:?} is a usage error");
            assert!(
                error.to_string().contains(&format!(
                    "{bad} is not a name: a name uses a-z, 0-9 and -, and starts with a letter or digit"
                )),
                "{argv:?} states the rule: {error}"
            );
        }
    }
}
