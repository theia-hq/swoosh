//! `leave` over homes built on disk the way the product leaves them: a device of a root, a machine that is
//! no root's device, a damaged home, and the machine where a root is kept. Each run is in process, with a
//! scripted passphrase and a fixed day.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bifrost::NodeId;
use clap::Parser;
use keystore::{KeyFile, Passphrase, Protection, Stored};
use swoosh::config;
use swoosh::contacts::{ContactsStore, ME, Petname};
use swoosh::home::Home;
use swoosh::passphrase::{Asked, Choice, Prompt};
use swoosh::roster::{Epoch, RosterDoc, fold};
use swoosh::standing::Standing;
use swoosh::testkit::{Counting, TestNode, TestRoot};
use zeroize::Zeroizing;

use super::LeaveCmd;

/// This machine's key.
const OWN: u8 = 0x11;
/// The root this machine is a device of.
const ROOT: u8 = 0x21;
/// Another root.
const OTHER: u8 = 0x31;

const DAY: u64 = 24 * 60 * 60;
/// The day every run here takes place: 2026-09-25.
const TODAY: u64 = 1_790_294_400;
const PASS: &str = "correct horse battery staple";

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

fn node(seed: u8) -> NodeId {
    TestNode::seeded(seed).node_id()
}

fn root(seed: u8) -> NodeId {
    TestRoot::seeded(seed).node_id()
}

/// What a change of root prints while `serve` runs: what it cut, and what it did not.
const SESSIONS: &str = "Sessions this machine admitted under the root it no longer trusts end now,\n\
                        including one you reached it through as a device of that root.\n\
                        A session through a link this machine issued stays open.";

/// What `leave` prints first: the root it left, whole, by `seed`.
fn left(seed: u8) -> String {
    format!(
        "This machine no longer trusts this root:\n  root:{}\n",
        root(seed)
    )
}

/// `captured` holds the screen law.
fn hold(captured: &str) {
    if let Err(breach) = crate::screen::law::holds(captured) {
        panic!("{breach}\n{captured}");
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A home with nothing in it: no key, no root.
fn keyless(tag: &str) -> Home {
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("swoosh-leave-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    config::create_store_dir(&dir).unwrap();
    Home::resolve(Some(dir)).unwrap()
}

/// A fresh home holding this machine's key, locked under [`PASS`] when `locked`.
fn scratch_with(tag: &str, locked: bool) -> Home {
    let home = keyless(tag);
    let passphrase = Passphrase::try_from(Zeroizing::new(PASS.to_owned())).unwrap();
    let protection = if locked {
        Protection::Passphrase(&passphrase)
    } else {
        Protection::Plain
    };
    let mut seed = TestNode::seeded(OWN).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut seed), protection)
        .unwrap();
    home
}

fn scratch(tag: &str) -> Home {
    scratch_with(tag, false)
}

/// Mark this machine's key in `home` as one `ROOT`'s invite carried.
fn from_invite(home: &Home) {
    swoosh::identity::InviteMark {
        key: node(OWN),
        root: root(ROOT),
    }
    .write(&swoosh::testkit::lock(), home)
    .unwrap();
}

/// What `leave` says last once it set aside a key that came in an invite, kept at `kept`.
fn set_aside(kept: &Path) -> String {
    format!(
        "This machine's key came in an invite, so it was set aside.\nThe key is kept at:\n  {}\n\n\
         Links made with that key stop working.\nContacts that saved it need this machine's new key.\n",
        kept.display()
    )
}

/// Make `home` a device of `ROOT` named `laptop`, holding an update, a revoked key and `me`.
async fn device(home: &Home, until: u64) {
    let root = TestRoot::seeded(ROOT);
    config::write_badge(
        &swoosh::testkit::lock(),
        home,
        &root
            .device_badge(
                node(OWN),
                SystemTime::UNIX_EPOCH + Duration::from_secs(until),
            )
            .unwrap(),
    )
    .unwrap();
    config::write_signet(&swoosh::testkit::lock(), home, root.node_id()).unwrap();
    // The list's row ends when the standing does: a leave reads the date from the row.
    let member = swoosh::roster::Member {
        until,
        ..root
            .member(
                TestNode::seeded(OWN).verify_key(),
                "laptop".parse().unwrap(),
            )
            .unwrap()
    };
    let doc = RosterDoc::with_revocations(
        Epoch(1),
        vec![member],
        vec![],
        vec![swoosh::testkit::revoked(
            TestNode::seeded(0x66).verify_key(),
        )],
    )
    .unwrap();
    fold(
        &swoosh::home::HomeWrite::take(home).await.unwrap(),
        home,
        &root.sign_update(&doc),
    )
    .await
    .unwrap();
    std::fs::write(home.invited_by(), format!("{}\n", node(0x41))).unwrap();
}

fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            files.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    files
}

#[derive(Debug, Parser)]
struct Cli {
    #[command(flatten)]
    leave: LeaveCmd,
}

/// What one `leave` did.
pub(crate) struct Ran {
    result: eyre::Result<()>,
    out: String,
    err: String,
    prompts: usize,
}

impl Ran {
    fn refusal(&self) -> String {
        match &self.result {
            Ok(()) => panic!("leave refused: {}", self.err),
            Err(error) => format!("{error:#}"),
        }
    }

    pub(crate) fn left(&self) {
        if let Err(error) = &self.result {
            panic!("leave left: {error:#}\n{}", self.err);
        }
    }
}

pub(crate) async fn leave(home: &Home, args: &[&str]) -> Ran {
    leave_asking(home, args, &mut Counting::new([PASS])).await
}

/// `leave <args>`, asking `prompt` for any passphrase.
async fn leave_asking(home: &Home, args: &[&str], prompt: &mut (impl Prompt + Events)) -> Ran {
    let cmd = Cli::try_parse_from(core::iter::once("leave").chain(args.iter().copied()))
        .unwrap()
        .leave;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = cmd
        .leave(
            home,
            prompt,
            SystemTime::UNIX_EPOCH + Duration::from_secs(TODAY),
            &mut out,
            &mut err,
        )
        .await;
    let err = String::from_utf8(err).unwrap();
    // Every screen a leave prints holds the law.
    if let Err(breach) = crate::screen::law::holds(&err) {
        panic!("{breach}\n{err}");
    }
    Ran {
        result,
        out: String::from_utf8(out).unwrap(),
        err,
        prompts: prompt.events(),
    }
}

/// How many times a prompt was asked.
trait Events {
    fn events(&self) -> usize;
}

impl Events for Counting {
    fn events(&self) -> usize {
        Counting::events(self)
    }
}

/// A prompt with nobody at a terminal: it asks nothing.
struct NoTerminal;

impl Prompt for NoTerminal {
    fn terminal(&self) -> bool {
        false
    }

    fn unlock(&mut self, _asked: Asked<'_>) -> eyre::Result<Passphrase> {
        eyre::bail!("no terminal")
    }

    fn choose(&mut self, _asked: Asked<'_>) -> eyre::Result<Choice> {
        eyre::bail!("no terminal")
    }

    fn say(&mut self, _line: &str) {}
}

impl Events for NoTerminal {
    fn events(&self) -> usize {
        0
    }
}

async fn read(home: &Home) -> Standing {
    Standing::read(home).await.unwrap()
}

fn stored_key(home: &Home) -> NodeId {
    swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(home))
}

/// Keep `ROOT` in `home`: a plain 32-byte key file, which the standing reads by its key without a prompt.
fn keep_root(home: &Home) {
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

/// Within a day of the leave, the line naming this machine on your root's list says `ending in` and the
/// time left, in place of `until` and the date; a second past a day, the date. Red on any byte.
#[tokio::test]
async fn a_leave_within_a_day_of_the_end_says_the_time_left() {
    let lists = |tag, until| async move {
        let home = scratch(tag);
        device(&home, until).await;
        let ran = leave(&home, &[]).await;
        ran.left();
        hold(&ran.err);
        ran.err
    };
    let tail = "To revoke it, run this where your root is kept:\n  swoosh revoke me/laptop\n";
    assert_eq!(
        lists("left-soon", TODAY + 5_400).await,
        format!(
            "{}\nYour root still lists this machine as me/laptop, ending in 1h 30m.\n{tail}",
            left(ROOT)
        )
    );
    assert_eq!(
        lists("left-far", TODAY + DAY + 1).await,
        format!(
            "{}\nYour root still lists this machine as me/laptop until {}.\n{tail}",
            left(ROOT),
            swoosh::root::Date(TODAY + DAY + 1)
        )
    );
}

#[tokio::test]
async fn leave_removes_the_standing_and_the_pin_and_keeps_the_revocations() {
    let home = scratch("device");
    device(&home, now() + 90 * DAY).await;
    let Standing::Device { until, .. } = read(&home).await else {
        panic!("a device");
    };
    let until = until
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let revoked = std::fs::read(home.revoked()).unwrap();
    let ran = leave(&home, &[]).await;
    ran.left();
    assert_eq!(read(&home).await, Standing::Unpinned);
    for path in [
        home.key_cert(),
        home.root_pub(),
        home.devices(),
        home.synced(),
        home.invited_by(),
        home.devices_conflict(),
    ] {
        assert!(!path.exists(), "{} is gone", path.display());
    }
    let store = ContactsStore::open(&home).await.unwrap();
    assert!(
        store
            .contacts()
            .devices(&Petname::stored(ME).unwrap())
            .is_none(),
        "no list of the old root's devices stays"
    );
    assert_eq!(
        std::fs::read(home.revoked()).unwrap(),
        revoked,
        "every revocation it learned stays"
    );
    assert_eq!(
        ran.err,
        format!(
            "{}\nYour root still lists this machine as me/laptop until {}.\n\
             To revoke it, run this where your root is kept:\n  swoosh revoke me/laptop\n",
            left(ROOT),
            swoosh::root::Date(until)
        )
    );
    hold(&ran.err);
    assert!(ran.out.is_empty(), "plain leave prints nothing on stdout");
}

#[tokio::test]
async fn leave_refuses_on_a_machine_that_is_no_device() {
    // A lone key, and no key at all: nothing to leave, and no step to take.
    for home in [scratch("unpinned"), keyless("unpinned-keyless")] {
        let before = snapshot(home.dir());
        let ran = leave(&home, &[]).await;
        assert_eq!(ran.refusal(), "this machine is not one of your devices");
        assert!(snapshot(home.dir()) == before, "nothing is written");
    }
}

#[tokio::test]
async fn leave_refuses_where_the_root_is_kept() {
    for args in [&[][..], &["--new-key"][..]] {
        let home = scratch("holds-root");
        keep_root(&home);
        device(&home, now() + 90 * DAY).await;
        assert!(matches!(read(&home).await, Standing::HoldsRoot { .. }));
        let before = snapshot(home.dir());
        let ran = leave(&home, args).await;
        assert_eq!(
            ran.refusal(),
            "your root is on this machine, and this runs only where no root is kept\n  To back it up:\n    swoosh root backup <dir>\n  Then remove it from this machine:\n    swoosh root forget <dir>",
            "{args:?}"
        );
        assert!(snapshot(home.dir()) == before, "{args:?} writes nothing");
        assert!(ran.out.is_empty());
    }
}

#[tokio::test]
async fn leave_on_a_damaged_home_removes_the_standing_and_the_pin_and_keeps_the_root() {
    let home = scratch("damaged");
    keep_root(&home);
    // A root kept here under a pin to another root.
    config::write_signet(&swoosh::testkit::lock(), &home, root(OTHER)).unwrap();
    assert!(
        Standing::read(&home).await.is_err(),
        "the home reads as damaged"
    );
    let ran = leave(&home, &[]).await;
    ran.left();
    assert!(!home.root_pub().exists());
    assert!(home.root_key().exists(), "the root stays");
    assert!(matches!(
        read(&home).await,
        Standing::InterruptedMint { .. }
    ));
    assert_eq!(ran.err, left(OTHER));
}

/// A torn `root.key` is not mended by `leave`, which keeps a root kept here: once a device leaves, `status`
/// still reads the home as damaged, and its line names no command, so it never sends the person round to
/// `leave` again.
#[tokio::test]
async fn after_leave_a_torn_root_key_names_no_command() {
    let home = scratch("torn-root");
    device(&home, now() + 90 * DAY).await;
    std::fs::write(home.root_key(), b"not a key").unwrap();
    // Owner-only, as swoosh writes a key: a key others can read is refused as loose, not as torn.
    std::fs::set_permissions(
        home.root_key(),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
    )
    .unwrap();
    let ran = leave(&home, &[]).await;
    ran.left();
    assert!(home.root_key().exists(), "the torn root stays");

    let (mut out, mut err) = (Vec::new(), Vec::new());
    crate::commands::status::report::run_to(&home, &mut out, &mut err)
        .await
        .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(
        out.trim_end().ends_with(
            "\nthis machine's records disagree (root.key is not a root key)\n  This machine cannot \
             tell which root to trust."
        ),
        "{out}"
    );
    assert!(!out.contains("swoosh leave"), "{out}");
}

#[tokio::test]
async fn leave_new_key_on_an_unpinned_home_replaces_the_key() {
    let home = scratch("new-key-unpinned");
    let ran = leave(&home, &["--new-key"]).await;
    ran.left();
    let key = stored_key(&home);
    assert_ne!(key, node(OWN), "the key is replaced");
    assert_eq!(ran.out, format!("{key}\n"), "stdout is the new key alone");
    let kept = home.machine().join("key.replaced-2026-09-25");
    assert_eq!(
        swoosh::testkit::stored_key(
            &swoosh::key_file::KeyFile::machine(&home).beside("key.replaced-2026-09-25")
        ),
        node(OWN),
        "the old key is kept aside"
    );
    // It only replaces the key: no root block, and no step to a root.
    assert_eq!(
        ran.err,
        format!(
            "The old key is kept at:\n  {}\nLinks made with the old key stop working.\n",
            kept.display()
        )
    );
    assert_eq!(ran.prompts, 0, "a plain key gets a plain key");
}

#[tokio::test]
async fn leave_new_key_on_a_device_leaves_and_keeps_the_old_key_and_links_aside() {
    let home = scratch("new-key-device");
    device(&home, now() + 90 * DAY).await;
    std::fs::write(home.links(), b"a link row\n").unwrap();
    // A day that already has a kept key takes the first free number.
    std::fs::write(home.machine().join("key.replaced-2026-09-25"), b"earlier").unwrap();
    let ran = leave(&home, &["--new-key"]).await;
    ran.left();
    assert_eq!(read(&home).await, Standing::Unpinned);
    assert_eq!(
        std::fs::read(home.machine().join("key.replaced-2026-09-25")).unwrap(),
        b"earlier",
        "an earlier kept key is never replaced"
    );
    assert!(home.machine().join("key.replaced-2026-09-25-1").exists());
    assert_eq!(
        std::fs::read(home.dir().join("links.replaced-2026-09-25-1")).unwrap(),
        b"a link row\n"
    );
    assert!(!home.links().exists(), "the old key's links are set aside");
    // The kept key a block below the root's, then the step that keeps this machine a device.
    assert!(
        ran.err.contains(&format!(
            "swoosh revoke me/laptop\n\nThe old key is kept at:\n  {}\nLinks made with the old key stop \
             working.\n\nGive the new key to the machine that keeps your root to invite it again.\n",
            home.machine().join("key.replaced-2026-09-25-1").display()
        )),
        "{}",
        ran.err
    );
    assert_eq!(ran.out.lines().count(), 1, "stdout is the new key alone");
    assert!(
        !ran.err.contains(SESSIONS),
        "no serve runs, so no session ends: {}",
        ran.err
    );
}

#[tokio::test]
async fn leave_new_key_whose_passphrase_is_not_chosen_writes_nothing() {
    use std::os::unix::fs::OpenOptionsExt as _;

    // Two passphrases that do not match, and nobody at a terminal: either way the new key's passphrase is
    // never chosen, and the machine is still its root's device with its old key.
    for no_terminal in [false, true] {
        let home = scratch_with("new-key-unchosen", true);
        device(&home, now() + 90 * DAY).await;
        // A home that has served has its lock files already, emptied. Written rather than taken and
        // dropped: a child a sibling test forks while a taken lock is open shares its flock past the drop,
        // and `leave --new-key` takes `serve.lock` without waiting.
        for lock in [home.home_lock(), home.serve_lock()] {
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(lock)
                .unwrap();
        }
        let before = snapshot(home.dir());
        let ran = if no_terminal {
            leave_asking(&home, &["--new-key"], &mut NoTerminal).await
        } else {
            leave_asking(&home, &["--new-key"], &mut Counting::refusing()).await
        };
        let refusal = ran.refusal();
        if no_terminal {
            assert_eq!(
                refusal,
                "the new key gets a passphrase, and choosing one needs a terminal\n  Over swoosh ssh, add -t \
                 after --."
            );
        }
        assert!(
            snapshot(home.dir()) == before,
            "nothing is written: {refusal}"
        );
        assert!(
            ran.err.is_empty(),
            "nothing is said to have left: {}",
            ran.err
        );
        assert!(ran.out.is_empty());
        assert!(matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(ROOT)));
    }
}

#[tokio::test]
async fn leave_new_key_locks_the_new_key_when_the_old_one_was_locked() {
    let home = scratch_with("new-key-locked", true);
    let ran = leave(&home, &["--new-key"]).await;
    ran.left();
    assert_eq!(ran.prompts, 1, "a new passphrase is chosen, once");
    assert!(matches!(
        KeyFile::new(home.key()).load().unwrap().unwrap(),
        Stored::Locked(_)
    ));
}

/// A prompt that, while `leave --new-key` waits at it, joins this home to the root seeded `OTHER`, as a
/// `join --switch` run beside it would, then answers.
struct Switching {
    home: Home,
    events: usize,
}

impl Switching {
    fn switch(&mut self) -> eyre::Result<Passphrase> {
        self.events += 1;
        let other = TestRoot::seeded(OTHER);
        let standing = other.standing(TestNode::seeded(OWN).verify_key()).unwrap();
        swoosh::joining::join(
            &swoosh::home::HomeWrite::wait(&self.home).unwrap(),
            &self.home,
            swoosh::joining::Join {
                root: other.node_id(),
                standing: &standing,
                from: node(0x41),
                name: &"b".parse().unwrap(),
                pin_changes: true,
            },
        )
        .unwrap();
        Ok(Passphrase::try_from(Zeroizing::new(PASS.to_owned())).unwrap())
    }
}

impl Prompt for Switching {
    fn terminal(&self) -> bool {
        true
    }

    fn unlock(&mut self, _asked: Asked<'_>) -> eyre::Result<Passphrase> {
        self.switch()
    }

    fn choose(&mut self, _asked: Asked<'_>) -> eyre::Result<Choice> {
        self.switch().map(Choice::Chosen)
    }

    fn say(&mut self, _line: &str) {}
}

impl Events for Switching {
    fn events(&self) -> usize {
        self.events
    }
}

#[tokio::test]
async fn a_join_during_leaves_prompt_stops_the_leave() {
    // The standing `leave` read was a device of ROOT. While it waited for the new key's passphrase, a join
    // moved this machine to OTHER; leaving now would end OTHER's standing while saying it left ROOT.
    let home = scratch_with("new-key-switched", true);
    device(&home, now() + 90 * DAY).await;
    let mut prompt = Switching {
        home: home.clone(),
        events: 0,
    };
    let ran = leave_asking(&home, &["--new-key"], &mut prompt).await;
    assert_eq!(ran.prompts, 1);
    assert_eq!(
        ran.refusal(),
        "this machine's records changed while this ran\n  Run it again."
    );
    assert!(
        matches!(read(&home).await, Standing::Device { pin, .. } if pin == root(OTHER)),
        "the join stands"
    );
    assert_eq!(stored_key(&home), node(OWN), "the key is not replaced");
}

#[tokio::test]
async fn leave_new_key_refuses_while_serve_runs() {
    let home = scratch("new-key-serving");
    device(&home, now() + 90 * DAY).await;
    let _serving = swoosh::testkit::serving(&home, None);
    let before = snapshot(home.dir());
    let ran = leave(&home, &["--new-key"]).await;
    assert_eq!(
        ran.refusal(),
        "swoosh serve is running, or this machine's key is being replaced\n  If it is serve, stop it:\n    swoosh stop\n  If it is a key replacement, wait for it to finish."
    );
    assert!(ran.out.is_empty());
    assert!(snapshot(home.dir()) == before, "nothing is written");
}

#[tokio::test]
async fn leave_under_a_running_serve_says_its_sessions_end() {
    let home = scratch("serving");
    device(&home, now() + 90 * DAY).await;
    let _serving = swoosh::testkit::serving(&home, None);
    let ran = leave(&home, &[]).await;
    ran.left();
    // The sessions lines sit under the left root's block, so `that root` has its referent.
    assert!(
        ran.err
            .starts_with(&format!("{}\n{}\n\n", left(ROOT), SESSIONS)),
        "{}",
        ran.err
    );

    // A key that came in an invite: the root is left at once, and the key, which the `serve` runs as, stays
    // until it stops and a second `leave` sets it aside.
    let home = scratch("serving-invite-key");
    device(&home, now() + 90 * DAY).await;
    from_invite(&home);
    let serving = swoosh::testkit::serving(&home, None);
    let ran = leave(&home, &[]).await;
    assert_eq!(
        ran.refusal(),
        "this machine's key is still in use by swoosh serve\n  This machine's key came in an invite.\n  \
         To set it aside:\n    swoosh stop\n  Then:\n    swoosh leave"
    );
    assert!(
        ran.err
            .starts_with(&format!("{}\n{}\n\n", left(ROOT), SESSIONS)),
        "{}",
        ran.err
    );
    assert!(!home.root_pub().exists(), "the root is left");
    assert_eq!(
        stored_key(&home),
        node(OWN),
        "the key stays beside its serve"
    );
    drop(serving);
    let ran = leave(&home, &[]).await;
    ran.left();
    let kept = home.machine().join("key.replaced-2026-09-25");
    assert_eq!(ran.err, set_aside(&kept));
    assert!(!home.key().exists());
}

/// `leave --new-key` on a home with no key refuses and names `key`: it replaces a key, and never makes a first
/// one. No file is written, a lock file neither.
#[tokio::test]
async fn leave_new_key_on_an_empty_home_refuses() {
    let home = keyless("new-key-keyless");
    let before = snapshot(home.dir());
    let ran = leave(&home, &["--new-key"]).await;
    assert_eq!(
        ran.refusal(),
        "this machine has no key to replace\n  To make one:\n    swoosh key"
    );
    assert!(snapshot(home.dir()) == before, "nothing is written");
    assert!(!home.machine().exists(), "no key, no key directory");
    assert!(ran.out.is_empty() && ran.err.is_empty());
}

/// Before a list of your devices lands, `leave` still says the root lists this machine, and its `revoke`
/// reads `<name>`: the only name it has is the one the invite carried, unsigned, and it may name another
/// device.
#[tokio::test]
async fn leave_builds_no_revoke_on_the_invites_name() {
    let home = scratch("hinted");
    let root = TestRoot::seeded(ROOT);
    config::write_badge(
        &swoosh::testkit::lock(),
        &home,
        &root
            .device_badge(
                node(OWN),
                SystemTime::UNIX_EPOCH + Duration::from_secs(now() + 90 * DAY),
            )
            .unwrap(),
    )
    .unwrap();
    config::write_signet(&swoosh::testkit::lock(), &home, root.node_id()).unwrap();
    std::fs::write(home.invited_by(), format!("{}\ndesk\n", node(0x41))).unwrap();
    let Standing::Device { until, .. } = read(&home).await else {
        panic!("a device");
    };
    let until = until
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ran = leave(&home, &[]).await;
    ran.left();
    assert_eq!(
        ran.err,
        format!(
            "This machine no longer trusts this root:\n  root:{}\n\nYour root still lists this machine as \
             me/<name> until {}.\nTo revoke it, run this where your root is kept:\n  swoosh revoke me/<name>\n",
            root.node_id(),
            swoosh::root::Date(until)
        )
    );
    assert!(!ran.err.contains("desk"), "{}", ran.err);
}

/// Where `root.key` is kept, `devices` and `devices.conflict` are the root's list and what its next number
/// is read from: `leave` from a damaged home there takes the standing and the pin, and keeps them.
#[tokio::test]
async fn leave_keeps_the_list_of_a_root_kept_here() {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let home = scratch("root-list");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(home.root_key())
        .unwrap()
        .write_all(&TestRoot::seeded(ROOT).seed())
        .unwrap();
    config::write_signet(&swoosh::testkit::lock(), &home, root(ROOT)).unwrap();
    std::fs::write(home.key_cert(), "not a standing").unwrap();
    std::fs::write(home.devices(), b"the root's list").unwrap();
    std::fs::write(home.devices_conflict(), b"the other list").unwrap();
    leave(&home, &[]).await.left();
    assert!(!home.key_cert().exists() && !home.root_pub().exists());
    assert_eq!(std::fs::read(home.devices()).unwrap(), b"the root's list");
    assert_eq!(
        std::fs::read(home.devices_conflict()).unwrap(),
        b"the other list"
    );
    assert!(home.root_key().exists(), "the root stays");
}

/// Damage the header of this machine's sealed key: the key it names is a point no key can be.
fn damage_key(home: &Home) {
    let mut bytes = std::fs::read(home.key()).unwrap();
    bytes[10..42].fill(0);
    std::fs::write(home.key(), &bytes).unwrap();
}

/// `leave --new-key` sets a damaged machine key aside and makes a new one, as it does any key: it never
/// needs the old key's identity. Plain `leave` still refuses, and a root kept here is still never left.
/// Red when `--new-key` refuses a damaged key.
#[tokio::test]
async fn leave_new_key_replaces_a_damaged_key() {
    let home = scratch_with("new-key-damaged", true);
    device(&home, swoosh::testkit::STANDING_UNTIL).await;
    damage_key(&home);

    let refused = leave(&home, &[]).await;
    assert!(
        refused
            .refusal()
            .contains("is damaged and holds no usable key"),
        "plain leave keeps refusing"
    );

    let ran = leave(&home, &["--new-key"]).await;
    ran.left();
    let new = stored_key(&home);
    assert_ne!(new, node(OWN), "a new key");
    assert!(matches!(read(&home).await, Standing::Unpinned));

    // With a root kept here, `--new-key` still refuses, and leaves the damaged key as it is.
    let home = scratch_with("new-key-damaged-root", true);
    device(&home, swoosh::testkit::STANDING_UNTIL).await;
    keep_root(&home);
    damage_key(&home);
    let before = std::fs::read(home.key()).unwrap();
    let ran = leave(&home, &["--new-key"]).await;
    assert_eq!(ran.refusal(), swoosh::root::KEPT_HERE);
    assert_eq!(std::fs::read(home.key()).unwrap(), before);
}

/// Plain `leave` sets a key that came in an invite aside, locked or not, asking nothing: the root goes, then the
/// key, kept whole under a dated name, and the home has no key. A leave stopped between the two, the root gone
/// and the key still here, is finished by the next. Red when the key is still at `machine/key`.
#[tokio::test]
async fn leave_sets_a_key_from_an_invite_aside() {
    for locked in [false, true] {
        let home = scratch_with("invite-key-aside", locked);
        device(&home, now() + 90 * DAY).await;
        from_invite(&home);
        let key = std::fs::read(home.key()).unwrap();
        let ran = leave_asking(&home, &[], &mut NoTerminal).await;
        ran.left();
        assert_eq!(ran.prompts, 0, "nothing is asked");
        let kept = home.machine().join("key.replaced-2026-09-25");
        assert!(ran.err.ends_with(&set_aside(&kept)), "{}", ran.err);
        assert!(ran.out.is_empty());
        assert!(!home.key().exists(), "the key was set aside");
        assert_eq!(std::fs::read(&kept).unwrap(), key, "kept whole");
        assert_eq!(read(&home).await, Standing::Unpinned);
    }

    let stopped = scratch("invite-key-stopped");
    from_invite(&stopped);
    let ran = leave(&stopped, &[]).await;
    ran.left();
    let kept = stopped.machine().join("key.replaced-2026-09-25");
    assert_eq!(ran.err, set_aside(&kept));
    assert_eq!(read(&stopped).await, Standing::Unpinned);

    // A mark that is not two keys marks the key here: plain `leave` sets both aside, and `--new-key` puts a key in
    // place past it. A mark that reads names the old key alone, so it stays, inert.
    let garbled = b"not a key\n";
    for (args, readable) in [
        (&[][..], false),
        (&["--new-key"][..], false),
        (&["--new-key"][..], true),
    ] {
        let home = scratch("invite-key-garbled");
        device(&home, now() + 90 * DAY).await;
        from_invite(&home);
        if !readable {
            std::fs::write(home.invite_mark(), garbled).unwrap();
        }
        let mark = std::fs::read(home.invite_mark()).unwrap();
        leave(&home, args).await.left();
        assert!(
            home.machine().join("key.replaced-2026-09-25").exists(),
            "{args:?}: the old key is kept"
        );
        let mark_kept = home.machine().join("key.invite.replaced-2026-09-25");
        if readable {
            assert_eq!(std::fs::read(home.invite_mark()).unwrap(), mark, "{args:?}");
        } else {
            assert!(
                !home.invite_mark().exists(),
                "{args:?}: the mark was set aside"
            );
            assert_eq!(
                std::fs::read(&mark_kept).unwrap(),
                mark,
                "{args:?}: kept whole"
            );
        }
        assert_eq!(read(&home).await, Standing::Unpinned, "{args:?}");
        let _ = std::fs::remove_dir_all(home.dir());
    }
}
