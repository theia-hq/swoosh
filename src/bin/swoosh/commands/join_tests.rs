//! `join` over homes built on disk the way the product leaves them: a fresh machine, one with its own key,
//! a device of a root, and the machine where a root is kept. Each join runs in process, with its stdin, its
//! terminal, its hostname and its clock given, and its first exchange run over devices that answer in
//! memory.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bifrost::NodeId;
use clap::Parser;
use keystore::{KeyFile, Passphrase, Protection};
use nauthy::Link;
use swoosh::config;
use swoosh::contacts::{ContactsStore, ME, Petname};
use swoosh::home::Home;
use swoosh::invite::Invite;
use swoosh::passphrase::{Asked, Choice, Prompt};
use swoosh::roster::{Epoch, Folded, RosterDoc, fold};
use swoosh::standing::Standing;
use swoosh::testkit::{Loopback, TestNode, TestRoot};
use zeroize::Zeroizing;

use super::{Io, JoinCmd};

/// This machine's key.
const OWN: u8 = 0x11;
/// The root this machine joins.
const ROOT: u8 = 0x21;
/// Another root.
const OTHER: u8 = 0x31;
/// The machine where the root is kept, which made the invite.
const FROM: u8 = 0x41;
/// Another machine.
const STRANGER: u8 = 0x42;

const DAY: u64 = 24 * 60 * 60;

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

fn at(secs: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn node(seed: u8) -> NodeId {
    TestNode::seeded(seed).node_id()
}

fn root(seed: u8) -> NodeId {
    TestRoot::seeded(seed).node_id()
}

/// A fresh home with no key.
fn empty(tag: &str) -> Home {
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("swoosh-join-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    config::create_store_dir(&dir).unwrap();
    Home::resolve(Some(dir)).unwrap()
}

/// A fresh home holding the key `seed`, plain.
fn keyed(tag: &str, seed: u8) -> Home {
    let home = empty(tag);
    let mut bytes = TestNode::seeded(seed).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut bytes), Protection::Plain)
        .unwrap();
    home
}

/// A fresh home holding this machine's key, plain.
fn scratch(tag: &str) -> Home {
    keyed(tag, OWN)
}

/// A standing `by` signed for `device`, ending at `until`.
fn standing(by: u8, device: NodeId, until: u64) -> Link {
    TestRoot::seeded(by)
        .device_badge(device, at(until))
        .unwrap()
}

/// The bound invite `swoosh invite <name> <device>` prints where the root `by` is kept.
fn bound(by: u8, device: NodeId, name: &str, until: u64) -> String {
    Invite::bound(
        node(FROM),
        name.parse().unwrap(),
        standing(by, device, until),
    )
    .to_string()
}

/// The bound invite for this machine, from `ROOT`, ending in 90 days.
fn for_me() -> String {
    bound(ROOT, node(OWN), "laptop", now() + 90 * DAY)
}

/// The key-carrying invite `swoosh invite <name> --new-key` prints where `ROOT` is kept.
fn carrying(seed: [u8; 32], name: &str) -> String {
    carrying_by(ROOT, seed, name)
}

/// The key-carrying invite `swoosh invite <name> --new-key` prints where the root `by` is kept.
fn carrying_by(by: u8, seed: [u8; 32], name: &str) -> String {
    let device = NodeId::from_ed25519_secret(&seed);
    Invite::keyed(
        seed,
        node(FROM),
        name.parse().unwrap(),
        standing(by, device, now() + 90 * DAY),
    )
    .to_string()
}

/// Every file under `dir`, with its bytes.
/// The check every join prints after the root's key, ending in the command that undoes the join.
const CHECK: &str = "An invite alone does not prove who sent it.\n\
                     On the machine that keeps your root, check that swoosh status shows that root.\n\
                     If it does not, leave this root:\n  swoosh leave\n";

/// The check after an invite that carried this machine's key: that key is the invite maker's too.
const KEYED_CHECK: &str = "An invite alone does not prove who sent it.\n\
                           This machine's key came in that invite.\n\
                           Whoever made the invite may hold the key too.\n\
                           On the machine that keeps your root, check that swoosh status shows that root.\n\
                           If it does not, leave this root and set this machine's key aside:\n  swoosh leave\n";

/// The refusal of an invite that would take a key that came in another invite elsewhere.
const ONLY_ITS_ROOT: &str = "this machine's key came in an invite, and works only with that root\n  To set it \
                             aside:\n    swoosh leave\n  Then:\n    swoosh join";

/// The refusal of another root's invite bound to a key that came in an invite: that root signed the key, and
/// the revoke takes `<name>`, never the invite's unsigned name.
const LISTS_IT: &str = "this machine's key came in an invite, and works only with that root\n  \
                        The root that made this invite has signed this machine's key.\n  \
                        To revoke it, run this where the invite's root is kept:\n    swoosh revoke me/<name>\n  \
                        To set this machine's key aside:\n    swoosh leave\n  Then:\n    swoosh join";

/// What bare `join` prints at a terminal for a key it found, up to the line that says where `name` came from.
fn invite_for(name: &str, key: NodeId) -> String {
    format!(
        "To get an invite for this machine, run this where your root is kept,\n\
         or on your first machine if you have no root yet:\n\n  swoosh invite {name} {key}\n\n"
    )
}

/// What a change of root prints while `serve` runs: what it cut, and what it did not.
const SESSIONS: &str = "Sessions this machine admitted under the root it no longer trusts end now,\n\
                        including one you reached it through as a device of that root.\n\
                        A session through a link this machine issued stays open.";

/// What a join under a running `serve` adds after the check.
const SERVING: &str = "A swoosh serve running here admits that root's devices now.";

/// What a switch prints first: the root it left, whole, by `seed`.
fn left(seed: u8) -> String {
    format!(
        "This machine no longer trusts the root it had:\n  root:{}\n\n",
        root(seed)
    )
}

/// `captured` holds the screen law.
fn hold(captured: &str) {
    if let Err(breach) = crate::screen::law::holds(captured) {
        panic!("{breach}\n{captured}");
    }
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                files.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    files
}

/// A passphrase prompt that can or cannot reach a person, and asks nothing.
struct Asks {
    terminal: bool,
    /// Run each time a command asks whether a person is there: another command's write, between its reads.
    on_terminal: Option<Box<dyn Fn()>>,
}

impl Prompt for Asks {
    fn terminal(&self) -> bool {
        if let Some(meanwhile) = &self.on_terminal {
            meanwhile();
        }
        self.terminal
    }

    fn unlock(&mut self, _asked: Asked<'_>) -> eyre::Result<Passphrase> {
        eyre::bail!("join asks for no passphrase")
    }

    fn choose(&mut self, _asked: Asked<'_>) -> eyre::Result<Choice> {
        eyre::bail!("join asks for no passphrase")
    }

    fn say(&mut self, _line: &str) {}
}

#[derive(Debug, Parser)]
struct Cli {
    #[command(flatten)]
    join: JoinCmd,
}

fn parse(args: &[&str]) -> JoinCmd {
    Cli::try_parse_from(core::iter::once("join").chain(args.iter().copied()))
        .unwrap()
        .join
}

/// How one `join` is run.
struct Setup<'a> {
    args: &'a [&'a str],
    stdin: &'a str,
    terminal_stdin: bool,
    prompt_terminal: bool,
    hostname: &'a str,
    now: SystemTime,
    on_terminal: Option<Box<dyn Fn()>>,
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Self {
            args: &[],
            stdin: "",
            terminal_stdin: false,
            prompt_terminal: true,
            hostname: "laptop.local",
            now: SystemTime::now(),
            on_terminal: None,
        }
    }
}

/// What one `join` did.
struct Ran {
    result: eyre::Result<Option<NodeId>>,
    err: String,
}

impl Ran {
    fn refusal(&self) -> String {
        match &self.result {
            Ok(_) => panic!("join refused: {}", self.err),
            Err(error) => format!("{error:#}"),
        }
    }

    fn joined(&self) -> Option<NodeId> {
        match &self.result {
            Ok(from) => *from,
            Err(error) => panic!("join joined: {error:#}\n{}", self.err),
        }
    }
}

async fn run(home: &Home, setup: Setup<'_>) -> Ran {
    let mut err = Vec::new();
    let prompt = Asks {
        terminal: setup.prompt_terminal,
        on_terminal: setup.on_terminal,
    };
    let result = parse(setup.args)
        .admit(
            home,
            Io {
                input: setup.stdin.as_bytes(),
                input_terminal: setup.terminal_stdin,
                prompt: &prompt,
                hostname: setup.hostname,
                now: setup.now,
                err: &mut err,
            },
        )
        .await;
    let err = String::from_utf8(err).unwrap();
    // Every screen a join prints holds the law. A person's paste ends the prompt's line at a terminal;
    // the capture has no echo, so the prompt and what follows are held apart.
    for part in err.split_inclusive("Invite: ") {
        if let Err(breach) = crate::screen::law::holds(part) {
            panic!("{breach}\n{part}");
        }
    }
    Ran { result, err }
}

/// `swoosh join` with `invite` on stdin.
async fn join(home: &Home, invite: &str) -> Ran {
    join_with(home, invite, &[]).await
}

/// `swoosh join <args>` with `invite` on stdin.
async fn join_with(home: &Home, invite: &str, args: &[&str]) -> Ran {
    let stdin = format!("{invite}\n");
    run(
        home,
        Setup {
            args,
            stdin: &stdin,
            ..Setup::default()
        },
    )
    .await
}

/// Assert `ran` refused with `line`, leaving `home` as `before`.
fn refused_before_writing(ran: &Ran, line: &str, home: &Home, before: &BTreeMap<PathBuf, Vec<u8>>) {
    let refusal = ran.refusal();
    assert!(refusal.contains(line), "{refusal}");
    assert!(
        snapshot(home.dir()) == *before,
        "the home is unchanged after: {refusal}"
    );
}

async fn read(home: &Home) -> Standing {
    Standing::read(home).await.unwrap()
}

/// This machine's own name under `me`, as `status` reads it.
async fn me_name(home: &Home) -> Option<String> {
    let store = ContactsStore::open(home).await.unwrap();
    let me = Petname::stored(ME).unwrap();
    store
        .contacts()
        .devices(&me)?
        .find(|(_, key)| **key == node(OWN))
        .map(|(label, _)| label.to_string())
}

/// An update `by` signed at `number`, listing this machine as `name`.
fn update(by: u8, number: u64, name: &str) -> Vec<u8> {
    let root = TestRoot::seeded(by);
    let member = root
        .member(TestNode::seeded(OWN).verify_key(), name.parse().unwrap())
        .unwrap();
    root.sign_update(&RosterDoc::new(Epoch(number), vec![member]).unwrap())
}

/// Make `home` a device of `by` until `until`, holding nothing else.
async fn device_of(home: &Home, by: u8, until: u64) {
    config::write_badge(
        &swoosh::testkit::lock(),
        home,
        &standing(by, node(OWN), until),
    )
    .unwrap();
    config::write_signet(&swoosh::testkit::lock(), home, root(by)).unwrap();
}

/// Keep `ROOT` in `home`: a plain 32-byte key file, which the standing reads by its key without a prompt.
pub(super) fn keep_root(home: &Home) {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.root_key())
        .unwrap()
        .write_all(&TestRoot::seeded(ROOT).seed())
        .unwrap();
}

// --- reading the invite ---

#[tokio::test]
async fn a_secret_invite_in_argv_is_refused() {
    let home = empty("argv-secret");
    let before = snapshot(home.dir());
    let invite = carrying([0x77; 32], "runner");
    let ran = run(
        &home,
        Setup {
            args: &[&invite],
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(
        &ran,
        "this invite contains a private key; pass it on stdin: swoosh join",
        &home,
        &before,
    );
    let seed = invite
        .trim_start_matches("invite:")
        .split('.')
        .next()
        .unwrap();
    assert!(!ran.refusal().contains(seed), "the key is never echoed");
    assert!(!ran.err.contains(seed), "nor printed");

    // Refused at the count: a first field that is no key at all is never decoded.
    let garbled = format!(
        "invite:!!!not-base32!!!.{}",
        invite.split_once('.').unwrap().1
    );
    let ran = run(
        &home,
        Setup {
            args: &[&garbled],
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(&ran, "this invite contains a private key", &home, &before);
}

#[tokio::test]
async fn join_dash_reads_the_invite_from_stdin() {
    let home = scratch("dash");
    let ran = join_with(&home, &for_me(), &["-"]).await;
    ran.joined();
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
}

#[tokio::test]
async fn bare_join_at_a_terminal_prints_the_key_and_the_invite_command() {
    let home = scratch("bare-terminal");
    let stdin = format!("{}\n", for_me());
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            terminal_stdin: true,
            hostname: "Laptop.local",
            ..Setup::default()
        },
    )
    .await;
    ran.joined();
    // A key it found: no made line, and the invite is read after the prompt.
    let (prompt, result) = ran.err.split_once("Invite: ").unwrap();
    assert_eq!(
        prompt,
        format!(
            "{}The name comes from this machine's hostname.\n\nThen paste the invite it prints.\n",
            invite_for("laptop", node(OWN))
        )
    );
    assert!(
        result.starts_with("This machine is now me/laptop, a device of this root, until "),
        "{}",
        ran.err
    );

    // A hostname that leaves no name: the placeholder, and the line that says to replace it. A long one: the
    // command stays whole on its line. Each prompt is held to the law as it runs.
    for (hostname, name) in [
        ("...", "<name>"),
        (
            "a-machine-whose-hostname-runs-on-well-past-the-width-of-any-line.local",
            "a-machine-whose-hostname-runs-on-well-past-the-width-of-any-lin",
        ),
    ] {
        let home = scratch("bare-terminal-named");
        let ran = run(
            &home,
            Setup {
                stdin: &stdin,
                terminal_stdin: true,
                hostname,
                ..Setup::default()
            },
        )
        .await;
        ran.joined();
        let named = match name {
            "<name>" => "Choose a name for this machine in place of <name>.",
            _ => "The name comes from this machine's hostname.",
        };
        assert!(
            ran.err.starts_with(&format!(
                "{}{named}\n\nThen paste the invite it prints.\nInvite: ",
                invite_for(name, node(OWN))
            )),
            "{}",
            ran.err
        );
    }
}

#[tokio::test]
async fn bare_join_at_a_terminal_on_a_fresh_home_takes_a_keyed_invite() {
    // The invite pasted carries its own key: it becomes this machine's key over the one printed.
    let home = empty("bare-fresh-keyed");
    let seed = [0x7a; 32];
    let stdin = format!("{}\n", carrying(seed, "runner"));
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            terminal_stdin: true,
            ..Setup::default()
        },
    )
    .await;
    ran.joined();
    let carried = NodeId::from_ed25519_secret(&seed);
    let (printed, _) = ran.err.split_once("Invite: ").unwrap();
    assert!(
        printed.starts_with(&format!("{}\n\n", super::key::MADE))
            && !printed.contains(&carried.to_string()),
        "{}",
        ran.err
    );
    let key = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home));
    assert_eq!(key, carried, "the invite's key is this machine's key");
    assert!(!home.machine().join("key.new").exists());
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
    // The invite's key replaced the one printed, so the result says whose it is.
    assert!(ran.err.contains(KEYED_CHECK), "{}", ran.err);
}

#[tokio::test]
async fn the_key_bare_join_prints_outlives_a_paste_that_never_comes() {
    // The first run is left before any paste: the key it printed is kept, so the invite typed for it
    // where the root is kept joins the next run.
    let home = empty("bare-fresh-bound");
    let first = run(
        &home,
        Setup {
            terminal_stdin: true,
            ..Setup::default()
        },
    )
    .await;
    let _ = first.refusal();
    let key = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home));
    assert!(
        first.err.starts_with(&format!(
            "{}\n\n{}",
            super::key::MADE,
            invite_for("laptop", key)
        )),
        "{}",
        first.err
    );
    let stdin = format!("{}\n", bound(ROOT, key, "laptop", now() + 90 * DAY));
    let second = run(
        &home,
        Setup {
            stdin: &stdin,
            terminal_stdin: true,
            ..Setup::default()
        },
    )
    .await;
    second.joined();
    // Made once: the second run finds the key, and prints the same command for it.
    assert!(
        second.err.starts_with(&invite_for("laptop", key)),
        "{}",
        second.err
    );
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
}

#[tokio::test]
async fn piped_join_prints_no_key_lines() {
    let home = scratch("piped");
    let ran = join(&home, &for_me()).await;
    ran.joined();
    // None of the prompt: no made line, no command, no `Invite: `.
    for line in [super::key::MADE, "swoosh invite", "Invite: "] {
        assert!(!ran.err.contains(line), "{line}: {}", ran.err);
    }
}

// --- what the invite's hints can and cannot do ---

#[tokio::test]
async fn a_tampered_from_or_name_changes_no_trust() {
    let until = now() + 90 * DAY;
    let signed = standing(ROOT, node(OWN), until);
    let honest = Invite::bound(node(FROM), "laptop".parse().unwrap(), signed.clone()).to_string();
    let tampered = Invite::bound(node(STRANGER), "evil".parse().unwrap(), signed).to_string();

    let clean = scratch("tamper-clean");
    join(&clean, &honest).await.joined();
    let home = scratch("tamper");
    let ran = join(&home, &tampered).await;
    assert_eq!(
        ran.joined(),
        Some(node(STRANGER)),
        "the hint is only who to ask"
    );

    for (file, path) in [
        ("pin", Home::root_pub as fn(&Home) -> PathBuf),
        ("certificate", Home::key_cert),
    ] {
        assert_eq!(
            std::fs::read(path(&home)).unwrap(),
            std::fs::read(path(&clean)).unwrap(),
            "the {file} is the standing's, whatever the hints say"
        );
    }
    assert_eq!(read(&home).await, read(&clean).await);
    assert_eq!(
        me_name(&home).await,
        None,
        "the invite's name is kept nowhere: only the root's list names this machine"
    );

    // The first fold of the root's update lays down the root's name for this machine.
    assert_eq!(
        fold(
            &swoosh::home::HomeWrite::take(&home).await.unwrap(),
            &home,
            &update(ROOT, 1, "laptop")
        )
        .await
        .unwrap(),
        Folded::Newer
    );
    assert_eq!(me_name(&home).await.as_deref(), Some("laptop"));
}

// --- the same root, and a switch ---

#[tokio::test]
async fn a_same_root_join_keeps_the_floor_and_the_fork() {
    let home = scratch("same-root");
    join(&home, &bound(ROOT, node(OWN), "laptop", now() + 30 * DAY))
        .await
        .joined();
    fold(
        &swoosh::home::HomeWrite::take(&home).await.unwrap(),
        &home,
        &update(ROOT, 3, "laptop"),
    )
    .await
    .unwrap();
    std::fs::write(home.devices_conflict(), b"a fork kept as evidence").unwrap();
    let held = std::fs::read(home.devices()).unwrap();
    assert!(
        !home.invited_by().exists(),
        "the held list names the devices to ask"
    );

    // Later than the standing the fold may have picked up, so the join is a renewal.
    let renewal = Invite::bound(
        node(STRANGER),
        "laptop".parse().unwrap(),
        standing(ROOT, node(OWN), swoosh::testkit::STANDING_UNTIL + DAY),
    )
    .to_string();
    join(&home, &renewal).await.joined();
    assert_eq!(
        std::fs::read(home.devices()).unwrap(),
        held,
        "the floor stays"
    );
    assert!(home.devices_conflict().exists(), "the fork stays");
    assert!(
        !home.invited_by().exists(),
        "a same-root join does not bring back the invite's device to ask"
    );
    // A replay of the update below the floor still changes nothing.
    assert_eq!(
        fold(
            &swoosh::home::HomeWrite::take(&home).await.unwrap(),
            &home,
            &update(ROOT, 2, "laptop")
        )
        .await
        .unwrap(),
        Folded::NotNewer
    );
}

#[tokio::test]
async fn a_switch_to_a_new_root_ignores_the_old_standings_date() {
    let home = scratch("switch-date");
    device_of(&home, ROOT, now() + 365 * DAY).await;
    let ran = join_with(
        &home,
        &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY),
        &["--switch"],
    )
    .await;
    ran.joined();
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(OTHER)));
    assert!(ran.err.starts_with(&left(ROOT)), "{}", ran.err);
    hold(&ran.err);
}

#[tokio::test]
async fn a_switched_device_accepts_its_new_roots_first_update() {
    let home = scratch("switch-floor");
    join(&home, &for_me()).await.joined();
    fold(
        &swoosh::home::HomeWrite::take(&home).await.unwrap(),
        &home,
        &update(ROOT, 5, "laptop"),
    )
    .await
    .unwrap();
    join_with(
        &home,
        &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY),
        &["--switch"],
    )
    .await
    .joined();
    assert!(
        !home.devices().exists(),
        "the old root's update goes with its pin"
    );
    assert_eq!(
        fold(
            &swoosh::home::HomeWrite::take(&home).await.unwrap(),
            &home,
            &update(OTHER, 1, "laptop")
        )
        .await
        .unwrap(),
        Folded::Newer,
        "the new root's first update is newer than nothing"
    );
}

// --- the first exchange ---

#[tokio::test]
async fn a_joined_device_pulls_its_first_update_unprompted() {
    // The machine that made the invite: a device of the root, holding its update.
    let inviter = keyed("pull-inviter", FROM);
    config::write_badge(
        &swoosh::testkit::lock(),
        &inviter,
        &standing(ROOT, node(FROM), now() + 90 * DAY),
    )
    .unwrap();
    config::write_signet(&swoosh::testkit::lock(), &inviter, root(ROOT)).unwrap();
    fold(
        &swoosh::home::HomeWrite::take(&inviter).await.unwrap(),
        &inviter,
        &update(ROOT, 4, "laptop"),
    )
    .await
    .unwrap();

    let home = scratch("pull");
    let from = join(&home, &for_me())
        .await
        .joined()
        .expect("a machine to ask");
    assert_eq!(from, node(FROM), "the one the invite names");
    let dial = Loopback::new(home.clone(), [(node(FROM), inviter.clone())]);
    super::pull(&dial, from).await;
    assert_eq!(dial.dialed(), vec![node(FROM)]);
    assert_eq!(
        std::fs::read(home.devices()).unwrap(),
        std::fs::read(inviter.devices()).unwrap(),
        "the device holds the root's update from the start"
    );
}

#[tokio::test]
async fn an_offer_after_join_switch_under_serve_folds_the_new_roots_update() {
    let home = scratch("offer-after-switch");
    join(&home, &for_me()).await.joined();
    fold(
        &swoosh::home::HomeWrite::take(&home).await.unwrap(),
        &home,
        &update(ROOT, 7, "laptop"),
    )
    .await
    .unwrap();
    join_with(
        &home,
        &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY),
        &["--switch"],
    )
    .await
    .joined();

    // Another device of the new root offers its update: this machine answers as its `serve` does, reading
    // the pin as it stands now.
    let other = keyed("offer-other", FROM);
    config::write_badge(
        &swoosh::testkit::lock(),
        &other,
        &standing(OTHER, node(FROM), now() + 90 * DAY),
    )
    .unwrap();
    config::write_signet(&swoosh::testkit::lock(), &other, root(OTHER)).unwrap();
    let bytes = update(OTHER, 1, "laptop");
    fold(
        &swoosh::home::HomeWrite::take(&other).await.unwrap(),
        &other,
        &bytes,
    )
    .await
    .unwrap();
    let dial = Loopback::new(other, [(node(OWN), home.clone())]);
    let answer = swoosh::sync::Dial::offer(&dial, node(OWN), Epoch(1), &bytes)
        .await
        .unwrap();
    assert_eq!(answer, swoosh::sync::Answer::Gave);
    assert_eq!(std::fs::read(home.devices()).unwrap(), bytes);
}

// --- what it prints ---

/// The unlocked key's lines on a build with no enclave: the passphrase's step alone, since `touch-id` is no
/// value there. Red when Touch ID's step prints there.
#[test]
fn an_unlocked_key_off_a_mac_names_the_passphrase_alone() {
    let mut out = Vec::new();
    crate::screen::Screen::default()
        .block(super::unlocked(crate::commands::lock::Enclave::Absent))
        .write(&mut out)
        .unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "This machine's key has no lock.\nTo lock it with a passphrase:\n  swoosh lock passphrase\n"
    );
}

/// A first `join` on an unlocked key names a command per lock this build can put on, each alone on its line,
/// never a bare `swoosh lock`, which only reads; a second says nothing of it. Red when a byte differs.
#[tokio::test]
async fn join_prints_the_lock_line_once() {
    let home = scratch("lock-line");
    #[cfg(target_os = "macos")]
    let line = "\nThis machine's key has no lock.\n\
                To lock it with Touch ID:\n  swoosh lock touch-id\n\
                To lock it with a passphrase:\n  swoosh lock passphrase\n";
    #[cfg(not(target_os = "macos"))]
    let line = "\nThis machine's key has no lock.\n\
                To lock it with a passphrase:\n  swoosh lock passphrase\n";
    let first = join(&home, &bound(ROOT, node(OWN), "laptop", now() + 30 * DAY)).await;
    first.joined();
    assert!(first.err.contains(line), "{}", first.err);
    let second = join(&home, &bound(ROOT, node(OWN), "laptop", now() + 60 * DAY)).await;
    second.joined();
    assert!(!second.err.contains(line), "{}", second.err);
}

/// The signed screen, amended (A3): the outcome names no root as yours before the check, the root prints
/// once, whole, as `status` prints it and as the pin holds it, and the check names `swoosh leave` alone on
/// its line. Red when `root root:` returns, the key prints twice, or the check loses its command.
#[tokio::test]
async fn join_result_is_the_signed_screen() {
    let home = scratch("lines");
    let until = now() + 90 * DAY;
    let ran = join(&home, &bound(ROOT, node(OWN), "laptop", until)).await;
    ran.joined();
    let root = root(ROOT);
    assert!(
        ran.err.starts_with(&format!(
            "This machine is now me/laptop, a device of this root, until {}:\n  root:{root}\n\n{CHECK}",
            swoosh::root::Date(until)
        )),
        "{}",
        ran.err
    );
    assert_eq!(ran.err.matches(&root.to_string()).count(), 1, "{}", ran.err);
    // No line says `your` before the check: the root is no one's until the person has compared it.
    let (before, _) = ran.err.split_once("An invite alone").unwrap();
    assert!(!before.contains("your"), "{}", ran.err);
    assert!(!ran.err.contains("root root:"), "{}", ran.err);
    assert!(!ran.err.contains(SERVING), "no serve runs: {}", ran.err);
    hold(&ran.err);
}

/// Within a day of the join, the head says `for` and the time left in place of `until` and the date, and
/// a long name wraps it before the span as before its date; a second past a day, the date. At a fixed
/// clock, far ahead of the wall clock. Red on any byte.
#[tokio::test]
async fn a_join_within_a_day_of_the_end_says_the_time_left() {
    const AT: u64 = 3_900_000_000;
    let head = |tag, name: &'static str, until| async move {
        let home = scratch(tag);
        let stdin = format!("{}\n", bound(ROOT, node(OWN), name, until));
        let ran = run(
            &home,
            Setup {
                stdin: &stdin,
                now: at(AT),
                ..Setup::default()
            },
        )
        .await;
        ran.joined();
        hold(&ran.err);
        let (head, _) = ran.err.split_once("\n  root:").unwrap();
        head.to_owned()
    };
    assert_eq!(
        head("join-soon", "laptop", AT + 5_400).await,
        "This machine is now me/laptop, a device of this root, for 1h 30m:"
    );
    let long = "a-device-named-past-the-screen";
    assert_eq!(
        head("join-soon-long", long, AT + 5_400).await,
        format!("This machine is now me/{long}, a device of this root,\nfor 1h 30m:")
    );
    assert_eq!(
        head("join-far", "laptop", AT + DAY + 1).await,
        format!(
            "This machine is now me/laptop, a device of this root, until {}:",
            swoosh::root::Date(AT + DAY + 1)
        )
    );
}

/// A name long enough to take the head past 80 wraps it before its date, at the same indent, so the head
/// still ends in the colon the key follows. Red when the head passes 80.
#[tokio::test]
async fn a_long_name_wraps_the_head_before_its_date() {
    let home = scratch("long-name");
    let name = "a-device-named-past-the-screen";
    let until = now() + 90 * DAY;
    let ran = join(&home, &bound(ROOT, node(OWN), name, until)).await;
    ran.joined();
    assert!(
        ran.err.starts_with(&format!(
            "This machine is now me/{name}, a device of this root,\nuntil {}:\n  root:{}\n",
            swoosh::root::Date(until),
            root(ROOT)
        )),
        "{}",
        ran.err
    );
    hold(&ran.err);
}

/// A first join under a running `serve` says, after the check, that the serve admits the new root's devices
/// already, since it reads the pin at every admission: the check is then the person's only gate. Red when
/// the line goes.
#[tokio::test]
async fn a_first_join_under_serve_says_it_admits_that_root_now() {
    let home = scratch("first-serving");
    let _serving = swoosh::testkit::serving(&home, None);
    let ran = join(&home, &bound(ROOT, node(OWN), "laptop", now() + 90 * DAY)).await;
    ran.joined();
    assert!(
        ran.err.contains(&format!("{CHECK}\n{SERVING}\n")),
        "{}",
        ran.err
    );
}

/// A switch prints the old root first, whole, then the sessions a running `serve` ended under it, then the
/// new root and the same check, so the key just above the check is the one to compare (A3.4); and a running
/// `serve`, which admits the new root's devices at once, is said after the check. Red when either root
/// prints twice or `root root:` returns.
#[tokio::test]
async fn a_switch_under_serve_prints_both_roots_once_then_the_check() {
    let home = scratch("switch-serving");
    device_of(&home, ROOT, now() + 365 * DAY).await;
    let _serving = swoosh::testkit::serving(&home, None);
    let until = now() + 90 * DAY;
    let ran = join_with(
        &home,
        &bound(OTHER, node(OWN), "laptop", until),
        &["--switch"],
    )
    .await;
    ran.joined();
    let left = left(ROOT);
    let (head, _) = left.split_at(left.len() - 1);
    assert_eq!(
        ran.err,
        format!(
            "{head}\n{}\n\nThis machine is now me/laptop, a device of this root, until {}:\n  root:{}\n\n\
             {CHECK}\nA swoosh serve running here admits that root's devices now.\n",
            SESSIONS,
            swoosh::root::Date(until),
            root(OTHER)
        )
    );
    for seed in [ROOT, OTHER] {
        assert_eq!(
            ran.err.matches(&root(seed).to_string()).count(),
            1,
            "{}",
            ran.err
        );
    }
    hold(&ran.err);
}

#[tokio::test]
async fn a_key_carrying_invite_becomes_this_machines_key() {
    let home = empty("carrying");
    let seed = [0x78; 32];
    join(&home, &carrying(seed, "runner")).await.joined();
    let key = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home));
    assert_eq!(key, NodeId::from_ed25519_secret(&seed));
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
}

// --- one test per refusal, each before any write ---

#[tokio::test]
async fn join_refuses_an_invite_whose_standing_has_passed() {
    let home = scratch("lapsed");
    let until = now() + 10 * DAY;
    let before = snapshot(home.dir());
    let stdin = format!("{}\n", bound(ROOT, node(OWN), "laptop", until));
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            now: at(until + 1),
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(
        &ran,
        &format!(
            "this invite ended on {}\n  With your root, run:\n    swoosh invite <name>\n  For a device that \
             starts from its invite each time, run:\n    swoosh invite <name> --new-key\n  Then join what it \
             prints.",
            swoosh::root::Date(until)
        ),
        &home,
        &before,
    );
}

/// A per-job home that starts from a key-carrying invite each time: once that invite has ended, `join`
/// refuses before it writes the key, so the job has no key a device of yours could renew, and never reaches
/// the pick-up route.
#[tokio::test]
async fn a_lapsed_key_carrying_invite_never_reaches_the_door() {
    let home = empty("carrying-lapsed");
    let before = snapshot(home.dir());
    let stdin = format!("{}\n", carrying([0x7a; 32], "runner"));
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            now: at(now() + 91 * DAY),
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(&ran, "this invite ended on ", &home, &before);
    assert!(
        KeyFile::new(home.key()).load().unwrap().is_none(),
        "no key is written"
    );
}

#[tokio::test]
async fn join_refuses_while_serve_admit_runs() {
    let home = scratch("admitting");
    let _serving = swoosh::testkit::serving(&home, Some(root(OTHER)));
    let before = snapshot(home.dir());
    let ran = join(&home, &for_me()).await;
    refused_before_writing(
        &ran,
        "swoosh serve is running\n  Stop it first:\n    swoosh stop",
        &home,
        &before,
    );
}

#[tokio::test]
async fn join_refuses_a_key_carrying_invite_on_a_machine_with_a_key() {
    let home = scratch("carrying-has-key");
    let before = snapshot(home.dir());
    let ran = join(&home, &carrying([0x79; 32], "runner")).await;
    refused_before_writing(
        &ran,
        &format!(
            "this invite carries its own key, and this machine already has one\n  Use the invite on a \
             fresh machine, with an empty --home <dir>.\n  Or invite this machine's key:\n    swoosh invite \
             <name> {}",
            node(OWN)
        ),
        &home,
        &before,
    );
}

#[tokio::test]
async fn join_refuses_an_invite_whose_root_is_this_machines_key() {
    let home = keyed("own-root", ROOT);
    let before = snapshot(home.dir());
    let invite = Invite::bound(
        node(FROM),
        "laptop".parse().unwrap(),
        standing(ROOT, root(ROOT), now() + 90 * DAY),
    )
    .to_string();
    let ran = join(&home, &invite).await;
    refused_before_writing(
        &ran,
        "a machine cannot be its own root's device",
        &home,
        &before,
    );
}

#[tokio::test]
async fn join_refuses_a_bound_invite_for_another_key() {
    let home = scratch("other-key");
    let before = snapshot(home.dir());
    let ran = join(
        &home,
        &bound(ROOT, node(STRANGER), "laptop", now() + 90 * DAY),
    )
    .await;
    refused_before_writing(
        &ran,
        &format!(
            "this invite is for another machine's key\n  This machine is {own}.\n  To invite this \
             machine:\n    swoosh invite <name> {own}",
            own = node(OWN)
        ),
        &home,
        &before,
    );
    assert!(
        !ran.refusal().contains("laptop"),
        "the invite's unsigned name is in no command"
    );
}

#[tokio::test]
async fn join_refuses_a_bound_invite_on_a_machine_with_no_key() {
    let home = empty("no-key");
    let before = snapshot(home.dir());
    let ran = join(&home, &for_me()).await;
    refused_before_writing(
        &ran,
        "this invite is for a key this machine does not have yet\n  Ask for an invite with its key \
         inside:\n    swoosh invite <name> --new-key",
        &home,
        &before,
    );
}

#[tokio::test]
async fn join_refuses_where_the_root_is_kept() {
    let home = scratch("holds-root");
    keep_root(&home);
    device_of(&home, ROOT, now() + 90 * DAY).await;
    assert!(matches!(read(&home).await, Standing::HoldsRoot { .. }));
    let before = snapshot(home.dir());
    let ran = join(&home, &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY)).await;
    refused_before_writing(&ran, KEPT_HERE, &home, &before);
    assert!(
        !ran.refusal().contains("--switch"),
        "it names only root backup and root forget"
    );
}

/// The refusal of `join` and `leave` where a root is kept: the two commands that take the root off, each
/// alone on its line.
const KEPT_HERE: &str = "your root is on this machine, and this runs only where no root is kept\n  To back it up:\n    swoosh root backup <dir>\n  Then remove it from this machine:\n    swoosh root forget <dir>";

/// No printed line tells a person to type a command that will not exist: the lines after a root is first
/// made, `join` and `leave` where a root is kept, and the root's refusals on a machine that is no device of
/// it and where a root is already kept.
#[tokio::test]
async fn no_printed_line_names_a_retired_root_command() {
    use swoosh::root::RootError;

    use crate::commands::invite::invite_tests;
    use crate::commands::leave::LeaveCmd;

    let minting = invite_tests::scratch("mint-lines");
    let made = invite_tests::invite(&minting, &["tv", &node(STRANGER).to_string()]).await;
    assert!(made.result.is_ok(), "{:?}: {}", made.result, made.err);
    assert!(
        made.err.contains(
            "Back up your root now, to a drive off this disk:\n  swoosh root backup <dir>\n"
        ),
        "{}",
        made.err
    );

    let home = scratch("retired-names");
    keep_root(&home);
    device_of(&home, ROOT, now() + 90 * DAY).await;
    let join = join(&home, &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY))
        .await
        .refusal();
    let mut left = Vec::new();
    let leave = LeaveCmd { new_key: false }
        .leave(
            &home,
            &mut Asks {
                terminal: true,
                on_terminal: None,
            },
            SystemTime::now(),
            &mut Vec::new(),
            &mut left,
        )
        .await
        .expect_err("leave refuses where the root is kept");
    let leave = format!("{leave:#}");
    assert_eq!(join, KEPT_HERE);
    assert_eq!(leave, KEPT_HERE);

    let lines = [
        ("the lines after a root is made", made.err),
        ("join where a root is kept", join),
        ("leave where a root is kept", leave),
        ("no device", RootError::NotADevice.to_string()),
        ("a root kept here", RootError::HeldHere.to_string()),
    ];
    for (site, text) in &lines {
        for retired in [
            "move-root",
            "swoosh backup",
            "swoosh restore",
            "lock --root",
        ] {
            assert!(!text.contains(retired), "{site} names {retired}: {text}");
        }
    }
    assert!(
        lines[3].1.ends_with(":\n    swoosh root restore <dir>"),
        "{}",
        lines[3].1
    );
    assert_eq!(lines[4].1, "your root is on this machine, so drop --root");
}

#[tokio::test]
async fn join_refuses_another_root_without_switch() {
    let home = scratch("no-switch");
    device_of(&home, ROOT, now() + 90 * DAY).await;
    let before = snapshot(home.dir());
    let ran = join(&home, &bound(OTHER, node(OWN), "laptop", now() + 90 * DAY)).await;
    refused_before_writing(
        &ran,
        &format!(
            "this invite is from a different root\n  This machine trusts:\n    root:{}\n  This invite is \
             from:\n    root:{}\n  To move this machine to the invite's root:\n    swoosh join --switch",
            root(ROOT),
            root(OTHER)
        ),
        &home,
        &before,
    );
}

/// With no list held, the revoke this refusal prints takes `<name>`, never the invite's name.
#[tokio::test]
async fn join_refuses_an_earlier_date_on_the_same_root() {
    let home = scratch("earlier");
    let held = now() + 90 * DAY;
    let earlier = now() + 30 * DAY;
    device_of(&home, ROOT, held).await;
    let before = snapshot(home.dir());
    let ran = join(&home, &bound(ROOT, node(OWN), "evil", earlier)).await;
    refused_before_writing(
        &ran,
        &format!(
            "this invite ends sooner than this machine's current one\n  This invite ends {}.\n  This \
             machine's current one ends {}.\n  It changes nothing here.\n  To end this device sooner, run \
             this with your root:\n    swoosh revoke me/<name>\n  Then run this here:\n    swoosh leave \
             --new-key\n  Then invite the new key.",
            swoosh::root::Date(earlier),
            swoosh::root::Date(held)
        ),
        &home,
        &before,
    );
    assert!(
        !ran.refusal().contains("evil"),
        "the invite's unsigned name is in no command"
    );
}

/// A `me` table written into `contacts.toml` names nothing in the revoke: with no list held the refusal
/// prints `<name>`, and with one it prints the list's name.
#[tokio::test]
async fn an_earlier_date_refusal_ignores_a_planted_me_table() {
    let home = scratch("earlier-planted");
    let held = now() + 90 * DAY;
    let earlier = now() + 30 * DAY;
    device_of(&home, ROOT, held).await;
    let plant = |home: &Home| {
        std::fs::write(
            home.contacts(),
            format!("[me]\nplanted = \"{}\"\n", node(OWN)),
        )
        .unwrap();
    };
    let tail = "this with your root:\n    swoosh revoke me/";
    plant(&home);
    let before = snapshot(home.dir());
    let ran = join(&home, &bound(ROOT, node(OWN), "evil", earlier)).await;
    refused_before_writing(&ran, &format!("{tail}<name>\n"), &home, &before);

    fold(
        &swoosh::home::HomeWrite::take(&home).await.unwrap(),
        &home,
        &update(ROOT, 1, "laptop"),
    )
    .await
    .unwrap();
    plant(&home);
    let before = snapshot(home.dir());
    let ran = join(&home, &bound(ROOT, node(OWN), "evil", earlier)).await;
    refused_before_writing(&ran, &format!("{tail}laptop\n"), &home, &before);
    for word in ["planted", "evil"] {
        assert!(
            !ran.refusal().contains(word),
            "{word} is in no command: {}",
            ran.refusal()
        );
    }
}

#[tokio::test]
async fn join_refuses_a_root_revoked_here() {
    let home = scratch("revoked-root");
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &home,
        [nauthy::Revocation::Key(TestRoot::seeded(ROOT).verify_key())],
    )
    .unwrap();
    let before = snapshot(home.dir());
    let ran = join(&home, &for_me()).await;
    refused_before_writing(
        &ran,
        &format!(
            "root:{} was revoked on this machine\n  Recovery is a new root.",
            root(ROOT)
        ),
        &home,
        &before,
    );
}

#[tokio::test]
async fn join_refuses_a_locked_key_over_pipes() {
    let home = empty("locked-pipes");
    let passphrase =
        Passphrase::try_from(Zeroizing::new("correct horse battery staple".to_owned())).unwrap();
    let mut seed = TestNode::seeded(OWN).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(
            &keystore::Secret::take(&mut seed),
            Protection::Passphrase(&passphrase),
        )
        .unwrap();
    let before = snapshot(home.dir());
    let stdin = format!("{}\n", for_me());
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            prompt_terminal: false,
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(
        &ran,
        "this machine's key has a passphrase: run this with -t after --, and paste the invite at the prompt",
        &home,
        &before,
    );

    // At a terminal it joins, and says nothing about locking a key that is locked.
    let ran = join(&home, &for_me()).await;
    ran.joined();
    assert!(!ran.err.contains("has no lock"), "{}", ran.err);

    // A mark written for this key between the first read and `home.lock` (at the passphrase check) is read
    // again under the lock: the join changes nothing.
    let before = snapshot(home.dir());
    let marks = home.clone();
    let stdin = format!("{}\n", for_me());
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            on_terminal: Some(Box::new(move || {
                swoosh::identity::InviteMark {
                    key: node(OWN),
                    root: root(ROOT),
                }
                .write(&swoosh::testkit::lock(), &marks)
                .unwrap();
            })),
            ..Setup::default()
        },
    )
    .await;
    std::fs::remove_file(home.invite_mark()).unwrap();
    refused_before_writing(&ran, swoosh::standing::CHANGED, &home, &before);
}

#[tokio::test]
async fn join_refuses_a_damaged_home() {
    let home = scratch("damaged");
    // A pin beside a standing that is not one: no act leaves this.
    std::fs::write(home.key_cert(), "not a standing").unwrap();
    config::write_signet(&swoosh::testkit::lock(), &home, root(ROOT)).unwrap();
    let before = snapshot(home.dir());
    let ran = join_with(&home, &for_me(), &["--switch"]).await;
    refused_before_writing(&ran, "To start over:\n    swoosh leave", &home, &before);
}

#[tokio::test]
async fn join_refuses_text_that_is_not_an_invite() {
    let home = scratch("not-an-invite");
    let before = snapshot(home.dir());
    let ran = join(&home, "swoosh:ed01notalink").await;
    refused_before_writing(&ran, "this is not a swoosh invite", &home, &before);
}

/// The line `status` ends with on `home`, when an act there did not finish.
async fn unfinished(home: &Home) -> String {
    match Standing::read(home).await {
        Err(swoosh::standing::StandingError::Damaged(what)) => {
            swoosh::standing::damaged_line(&what)
        }
        Ok(Standing::InterruptedMint { .. }) => swoosh::standing::UNFINISHED_MINT.to_owned(),
        other => panic!("an act that did not finish: {other:?}"),
    }
}

/// Each act that stopped part way reads as not finished, naming its verb, and running that verb again
/// finishes it: a first join and a switch by `join`, a leave by `leave`, a mint by `invite`, a root's
/// revoke by `revoke root:<key>`.
#[tokio::test]
async fn each_unfinished_act_is_finished_by_its_verb() {
    use crate::commands::invite::invite_tests;
    use crate::commands::leave::leave_tests;
    use crate::commands::revoke::revoke_tests;

    // A first join, stopped after its standing and before its pin.
    let joining = scratch("stopped-join");
    config::write_badge(
        &swoosh::testkit::lock(),
        &joining,
        &standing(ROOT, node(OWN), now() + 90 * DAY),
    )
    .unwrap();
    std::fs::write(joining.invited_by(), format!("{}\nlaptop\n", node(FROM))).unwrap();
    assert_eq!(
        unfinished(&joining).await,
        "joining did not finish; to finish it: swoosh join"
    );
    join(&joining, &for_me()).await.joined();
    assert!(matches!(read(&joining).await, Standing::Device { pin, .. } if pin == root(ROOT)));

    // The same under a key an invite carried: the same invite finishes it.
    let seed = [0x7e; 32];
    let keyed_join = carried_stopped("stopped-keyed-join", seed);
    assert_eq!(
        unfinished(&keyed_join).await,
        "joining did not finish; to finish it: swoosh join"
    );
    join(&keyed_join, &carrying(seed, "runner")).await.joined();
    assert!(matches!(read(&keyed_join).await, Standing::Device { pin, .. } if pin == root(ROOT)));

    // A switch from `OTHER` to `ROOT`, stopped after its standing and before its pin. `join` finishes it
    // without `--switch`: the switch was asked for when it began.
    let switching = scratch("stopped-switch");
    device_of(&switching, OTHER, now() + 90 * DAY).await;
    config::write_badge(
        &swoosh::testkit::lock(),
        &switching,
        &standing(ROOT, node(OWN), now() + 90 * DAY),
    )
    .unwrap();
    assert_eq!(
        unfinished(&switching).await,
        "joining did not finish; to finish it: swoosh join"
    );
    let ran = join(&switching, &for_me()).await;
    ran.joined();
    assert!(matches!(read(&switching).await, Standing::Device { pin, .. } if pin == root(ROOT)));
    assert!(ran.err.starts_with(&left(OTHER)), "{}", ran.err);

    // A leave, stopped after its standing went and before its pin did.
    let leaving = scratch("stopped-leave");
    config::write_signet(&swoosh::testkit::lock(), &leaving, root(ROOT)).unwrap();
    assert_eq!(
        unfinished(&leaving).await,
        "leaving did not finish; to finish it: swoosh leave"
    );
    leave_tests::leave(&leaving, &[]).await.left();
    assert!(!leaving.root_pub().exists(), "the pin went");
    assert_eq!(read(&leaving).await, Standing::Unpinned);

    // A mint, stopped after its list: `root.key` and the root's first list carrying this machine's
    // standing, with no standing taken here and no pin.
    let minting = invite_tests::scratch("stopped-mint");
    let own = invite_tests::live(OWN, "desk");
    invite_tests::root_key_at(&minting.root_key());
    invite_tests::held(
        &minting,
        &invite_tests::records(1, core::slice::from_ref(&own), Vec::new()),
    );
    assert_eq!(
        unfinished(&minting).await,
        "making your root did not finish; to finish it: swoosh invite <name> <key>"
    );
    let ran = invite_tests::invite(&minting, &["tv", &node(STRANGER).to_string()]).await;
    let _ = ran.invite();
    assert_eq!(
        ran.prompts, 1,
        "one prompt: the invite's, none for the finish"
    );
    assert_eq!(
        invite_tests::kept_list(&minting).epoch(),
        Epoch(2),
        "the invite cut above the list"
    );
    assert_eq!(
        config::load_badge(&minting)
            .await
            .unwrap()
            .unwrap()
            .as_str(),
        own.standing.as_str(),
        "the finish took this machine's standing from the list"
    );
    assert!(matches!(read(&minting).await, Standing::HoldsRoot { pin, .. } if pin == root(ROOT)));

    // A root's revoke where it is kept, stopped after its latch: `root.key` and every file it vouched for
    // are still here, rooted at a revoked key, and read as no root. `status` names the command, whole.
    let revoking = invite_tests::scratch("stopped-revoke-root");
    invite_tests::holds(&revoking, &[invite_tests::live(OWN, "desk")], Vec::new()).await;
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &revoking,
        [nauthy::Revocation::Key(TestRoot::seeded(ROOT).verify_key())],
    )
    .unwrap();
    assert_eq!(read(&revoking).await, Standing::Unpinned);
    assert_eq!(
        Standing::revoked_root(&revoking).await.unwrap(),
        Some(root(ROOT))
    );
    let stored = KeyFile::new(revoking.key()).load().unwrap();
    let report = crate::commands::status::report::Report::gather(&revoking, stored.as_ref(), now())
        .await
        .unwrap()
        .render();
    assert!(
        report.contains(&format!(
            "A revoked root is still on this machine; to delete it:\n  swoosh revoke root:{}\n",
            root(ROOT)
        )),
        "{report}"
    );
    let _ = revoke_tests::revoke_root(&revoking, ROOT, &revoke_tests::prefix(ROOT))
        .await
        .ok()
        .to_owned();
    assert!(!revoking.root_key().exists(), "the revoked root is gone");
    assert!(!revoking.root_pub().exists(), "and the pin it vouched for");
    assert_eq!(Standing::revoked_root(&revoking).await.unwrap(), None);
}

/// A root's revoke stopped after its latch, then a `join` to another root: the join takes the revoked
/// `root.key` off under its lock, as a mint does, so running the revoke again finds no root kept here and
/// leaves this machine a device of the root it joined. Red when the join leaves the revoked `root.key` beside
/// the new root's pin.
#[tokio::test]
async fn a_join_after_a_stopped_root_revoke_takes_the_revoked_root_off() {
    use crate::commands::invite::invite_tests;
    use crate::commands::revoke::revoke_tests;

    let home = invite_tests::scratch("join-after-revoke");
    invite_tests::holds(&home, &[invite_tests::live(OWN, "desk")], Vec::new()).await;
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &home,
        [nauthy::Revocation::Key(TestRoot::seeded(ROOT).verify_key())],
    )
    .unwrap();
    join(&home, &bound(OTHER, node(OWN), "desk", now() + 90 * DAY))
        .await
        .joined();
    assert!(
        !home.root_key().exists(),
        "the join took the revoked root.key off"
    );
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(OTHER)));

    let _ = revoke_tests::revoke_root(&home, ROOT, &revoke_tests::prefix(ROOT))
        .await
        .ok()
        .to_owned();
    assert!(
        matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(OTHER)),
        "this machine stays a device of the root it joined"
    );
    assert!(home.key_cert().exists() && home.root_pub().exists());
}

/// The name an invite gives this machine is an unsigned hint: before a list of your devices lands, this
/// machine has no name a command takes, so nothing builds a `revoke` or an `invite` on it.
#[tokio::test]
async fn an_invites_name_is_no_name_before_the_first_sync() {
    let home = scratch("named");
    join(&home, &for_me()).await.joined();
    assert!(!home.devices().exists(), "no list has landed");
    assert_eq!(swoosh::renewal::own_label(&home).await, None);
}

// --- a key that came in an invite ---

/// A first join under the key `seed` that `ROOT`'s invite carried, stopped after its standing and before its
/// pin: the mark, the key and the standing.
fn carried_stopped(tag: &str, seed: [u8; 32]) -> Home {
    let home = empty(tag);
    let carried = NodeId::from_ed25519_secret(&seed);
    swoosh::identity::InviteMark {
        key: carried,
        root: root(ROOT),
    }
    .write(&swoosh::testkit::lock(), &home)
    .unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut { seed }), Protection::Plain)
        .unwrap();
    config::write_badge(
        &swoosh::testkit::lock(),
        &home,
        &standing(ROOT, carried, now() + 90 * DAY),
    )
    .unwrap();
    home
}

/// A device whose key came in `ROOT`'s invite, joined over a pipe, with its key.
async fn invited(tag: &str, seed: [u8; 32]) -> Home {
    let home = empty(tag);
    join(&home, &carrying(seed, "runner")).await.joined();
    home
}

/// A key that came in an invite is never put in an `invite` command and never joins another root: not by bare
/// `join` at a terminal, not by an invite from another root, keyed or bound, with or without `--switch`, not by
/// one from its own root bound to another key, and not after a join that stopped once its key was written. Red
/// when any of them joins, or prints the key.
#[tokio::test]
async fn a_key_from_an_invite_is_never_offered_to_another_root() {
    let seed = [0x7b; 32];
    let carried = NodeId::from_ed25519_secret(&seed);
    let home = invited("invite-key-offered", seed).await;
    let before = snapshot(home.dir());
    let elsewhere = bound(OTHER, carried, "laptop", now() + 90 * DAY);
    let stdin = format!("{elsewhere}\n");
    let bare = run(
        &home,
        Setup {
            stdin: &stdin,
            terminal_stdin: true,
            ..Setup::default()
        },
    )
    .await;
    assert_eq!(
        bare.err,
        "This machine's key came in an invite, so it works only with that invite's root.\n\
         To join another root, first run:\n  swoosh leave\nInvite: "
    );
    refused_before_writing(&bare, LISTS_IT, &home, &before);
    for (invite, args, line) in [
        (elsewhere.clone(), &[][..], LISTS_IT),
        (elsewhere, &["--switch"][..], LISTS_IT),
        (
            carrying_by(OTHER, [0x7c; 32], "runner"),
            &["--switch"][..],
            ONLY_ITS_ROOT,
        ),
        // Another root's invite that carries this same key: whoever holds the first invite's key made it.
        (
            carrying_by(OTHER, seed, "runner"),
            &["--switch"][..],
            ONLY_ITS_ROOT,
        ),
        (
            bound(ROOT, node(STRANGER), "laptop", now() + 90 * DAY),
            &[][..],
            ONLY_ITS_ROOT,
        ),
    ] {
        let ran = join_with(&home, &invite, args).await;
        refused_before_writing(&ran, line, &home, &before);
        assert!(
            !ran.refusal().contains(&carried.to_string()),
            "{}",
            ran.refusal()
        );
        assert!(!ran.err.contains(&carried.to_string()), "{}", ran.err);
    }

    // A join stopped after its standing, before its pin: another root's invite is refused.
    let stopped = carried_stopped("invite-key-stopped", seed);
    let before = snapshot(stopped.dir());
    let ran = join_with(
        &stopped,
        &bound(OTHER, carried, "laptop", now() + 90 * DAY),
        &["--switch"],
    )
    .await;
    refused_before_writing(&ran, LISTS_IT, &stopped, &before);

    // A mark that is not two keys names no root, so even its own root's invite is refused.
    std::fs::write(home.invite_mark(), b"not a key\n").unwrap();
    let before = snapshot(home.dir());
    let ran = join(&home, &carrying(seed, "runner")).await;
    refused_before_writing(&ran, ONLY_ITS_ROOT, &home, &before);
    for home in [home, stopped] {
        let _ = std::fs::remove_dir_all(home.dir());
    }
}

/// An invite from this machine's own root that carries another key is refused with the steps, and never
/// taken: its name is unsigned, so nothing in it proves it was made for this machine. The key stays and the
/// home is unchanged. The stop step prints only while a `serve` holds this home. A same-root invite whose
/// standing does not sign the key it carries is no invite, never "the same root". Red when the join takes the
/// new key, or the refusal says `works only with that root`.
#[tokio::test]
async fn a_new_key_from_the_same_root_is_refused_and_the_key_stays() {
    let seed = [0x7b; 32];
    let carried = NodeId::from_ed25519_secret(&seed);
    let home = invited("invite-key-same-root", seed).await;
    let head = "this machine already has a key from this root's invite\n  This invite carries another key from \
                the same root.\n  A machine keeps one key until it leaves.\n  Whoever made or saw an invite \
                holds its key.\n  Use this one only if it was made for this machine.\n";
    let steps = "  To set this machine's key aside:\n    swoosh leave\n  Then run this again, and paste the \
                 invite:\n    swoosh join\n  Then start swoosh serve:\n    swoosh serve\n  Skip the revoke \
                 that swoosh leave prints: it would end this invite's key.";
    let renewed = carrying([0x7c; 32], "runner");
    let before = snapshot(home.dir());
    let ran = join(&home, &renewed).await;
    refused_before_writing(&ran, &format!("{head}{steps}"), &home, &before);
    assert!(
        !ran.refusal().contains("works only with that root"),
        "{}",
        ran.refusal()
    );

    let serving = swoosh::testkit::serving(&home, None);
    let before = snapshot(home.dir());
    let ran = join(&home, &renewed).await;
    let stop = "  First stop swoosh serve, which runs here:\n    swoosh stop\n";
    refused_before_writing(&ran, &format!("{head}{stop}{steps}"), &home, &before);
    drop(serving);

    // Signed by this root, but for another key than the one it carries.
    let unsigned = Invite::keyed(
        [0x7c; 32],
        node(FROM),
        "runner".parse().unwrap(),
        standing(ROOT, node(STRANGER), now() + 90 * DAY),
    )
    .to_string();
    let before = snapshot(home.dir());
    let ran = join(&home, &unsigned).await;
    refused_before_writing(&ran, "this is not a swoosh invite", &home, &before);
    assert_eq!(
        swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home)),
        carried,
        "the machine keeps its key"
    );
    let _ = std::fs::remove_dir_all(home.dir());
}

/// A same-root invite carrying another key that no join could take is refused for what it is, without the
/// steps that set this machine's key aside: one that ended, one whose key this machine revoked, and one whose
/// root it revoked. The key stays. After a `leave`, a revoked invite still never joins. Red when any refusal
/// gives `swoosh leave`, the key moves, or the revoked invite joins.
#[tokio::test]
async fn a_spent_invite_from_the_same_root_gives_no_steps() {
    use tightbeam::identity::AsVerifyKey as _;

    use crate::commands::leave::leave_tests;

    const REVOKED: &str =
        "this invite was revoked on this machine\n  Ask whoever holds the root for a new invite.";
    let seed = [0x7b; 32];
    let carried = NodeId::from_ed25519_secret(&seed);
    let home = invited("invite-key-spent", seed).await;
    let spent = [0x7e; 32];
    let spent_key = NodeId::from_ed25519_secret(&spent);
    let no_steps = |ran: &Ran| {
        assert!(!ran.refusal().contains("swoosh leave"), "{}", ran.refusal());
    };

    // Its date passed: the clock is past the 90 days it runs.
    let stdin = format!("{}\n", carrying(spent, "runner"));
    let before = snapshot(home.dir());
    let ran = run(
        &home,
        Setup {
            stdin: &stdin,
            now: at(now() + 91 * DAY),
            ..Setup::default()
        },
    )
    .await;
    refused_before_writing(&ran, "this invite ended on ", &home, &before);
    no_steps(&ran);

    let revoke = |home: &Home, key: nauthy::VerifyKey| {
        swoosh::revoked::add(
            &swoosh::testkit::lock(),
            home,
            [nauthy::Revocation::Key(key)],
        )
        .unwrap();
    };
    revoke(&home, spent_key.verify_key().unwrap());
    let before = snapshot(home.dir());
    let ran = join(&home, &carrying(spent, "runner")).await;
    refused_before_writing(&ran, REVOKED, &home, &before);
    no_steps(&ran);

    revoke(&home, TestRoot::seeded(ROOT).verify_key());
    let before = snapshot(home.dir());
    let ran = join(&home, &carrying([0x7f; 32], "runner")).await;
    let root_revoked = format!(
        "root:{} was revoked on this machine\n  Recovery is a new root.",
        root(ROOT)
    );
    refused_before_writing(&ran, &root_revoked, &home, &before);
    no_steps(&ran);
    assert_eq!(
        swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home)),
        carried,
        "the machine keeps its key"
    );

    // The same revoked invite after the steps were followed anyway: `leave` keeps the revocations.
    let left = invited("invite-key-spent-left", seed).await;
    revoke(&left, spent_key.verify_key().unwrap());
    leave_tests::leave(&left, &[]).await.left();
    let before = snapshot(left.dir());
    let ran = join(&left, &carrying(spent, "runner")).await;
    refused_before_writing(&ran, REVOKED, &left, &before);
    for home in [home, left] {
        let _ = std::fs::remove_dir_all(home.dir());
    }
}

/// `leave` sets a key that came in an invite aside, so the same invite joins again, over a pipe, and takes its
/// key back: the links made with it are still in the home, and work again under it. Red when the second join is
/// refused or the links moved.
#[tokio::test]
async fn a_left_keyed_invite_joins_again() {
    use crate::commands::leave::leave_tests;

    let seed = [0x7d; 32];
    let invite = carrying(seed, "runner");
    let home = invited("invite-key-again", seed).await;
    std::fs::write(home.links(), b"links made with the carried key").unwrap();
    leave_tests::leave(&home, &[]).await.left();
    assert!(!home.key().exists(), "the key was set aside");
    join(&home, &invite).await.joined();
    assert_eq!(
        swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home)),
        NodeId::from_ed25519_secret(&seed)
    );
    assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
    assert_eq!(
        std::fs::read(home.links()).unwrap(),
        b"links made with the carried key"
    );
    let _ = std::fs::remove_dir_all(home.dir());
}
