//! `invite` over homes built on disk the way the product leaves them: the machine where the root is kept,
//! with a sealed root, its signed records and the update it last cut; a device of that root; and a fresh
//! home. Each act runs in process, with a scripted passphrase, devices that answer in memory, and a tape
//! that records what printed, when the passphrase was asked, and when the cut was offered.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::cell::RefCell;
use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use bifrost::NodeId;
use clap::Parser;
use keystore::{KeyFile, Passphrase, Protection};
use nauthy::{Cap, Link, VerifyKey};
use swoosh::config;
use swoosh::contacts::{ContactsStore, DeviceLabel};
use swoosh::home::Home;
use swoosh::invite::Invite;
use swoosh::passphrase::{Asked as Question, Choice, Prompt};
use swoosh::root::{Date, Root, RootPlace};
use swoosh::roster::{Epoch, Id, Member, RevokedDevice, RosterDoc};
use swoosh::sync::{Answer, Dial, ExchangeError};
use swoosh::testkit::{Answering, Counting, TestNode, TestRoot};
use tightbeam::identity::AsVerifyKey as _;
use zeroize::Zeroizing;

use super::InviteCmd;

/// This machine's key.
pub(crate) const OWN: u8 = 0x11;
/// The root this machine keeps, or trusts.
pub(crate) const ROOT: u8 = 0x21;
/// Other devices of the root.
pub(crate) const LAPTOP: u8 = 0x41;
pub(crate) const PHONE: u8 = 0x42;
pub(crate) const NAS: u8 = 0x43;
/// A machine an act adds.
const TV: u8 = 0x44;
/// A device whose key came in its invite.
pub(crate) const CI: u8 = 0x45;
/// A device the root revoked.
const OLD: u8 = 0x46;
/// A device another copy of the root revoked.
const PAD: u8 = 0x47;
/// A device revoked on this machine only.
const WATCH: u8 = 0x48;
/// A person in the address book.
pub(crate) const ALICE: u8 = 0x51;

pub(crate) const PASS: &str = "correct horse battery staple";

pub(crate) const HOUR: u64 = 60 * 60;
pub(crate) const DAY: u64 = 24 * HOUR;
pub(crate) const NINETY: u64 = 90 * DAY;

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(crate) fn key(seed: u8) -> VerifyKey {
    TestNode::seeded(seed).verify_key()
}

pub(crate) fn node(seed: u8) -> NodeId {
    TestNode::seeded(seed).node_id()
}

pub(crate) fn name(text: &str) -> DeviceLabel {
    text.parse().unwrap()
}

/// A fresh home holding this machine's key, plain.
pub(crate) fn scratch(tag: &str) -> Home {
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("swoosh-invite-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    config::create_store_dir(&dir).unwrap();
    let home = Home::resolve(Some(dir)).unwrap();
    let mut seed = TestNode::seeded(OWN).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut seed), Protection::Plain)
        .unwrap();
    home
}

/// A standing `ROOT` signed for the device `seed`, ending at `until`.
pub(crate) fn standing(seed: u8, until: u64) -> Link {
    TestRoot::seeded(ROOT)
        .device_badge(
            node(seed),
            SystemTime::UNIX_EPOCH + Duration::from_secs(until),
        )
        .unwrap()
}

/// The id `standing` is revoked by, for a standing ending at `until`.
pub(crate) fn id_of(standing: &Link, until: u64) -> Id {
    let cap = Cap::parse(standing.as_str()).unwrap();
    Id {
        expires: until,
        id: cap.root_revocation_id().unwrap(),
    }
}

/// A row for the device `seed` named `label`, renewed for `duration` once per end in `ends`; its standing
/// is the one ending last.
pub(crate) fn signed(seed: u8, label: &str, duration: u64, ends: &[u64]) -> Row {
    let mut ids = Vec::new();
    let mut newest = None;
    for until in ends {
        let link = standing(seed, *until);
        ids.push(id_of(&link, *until));
        newest = Some((link, *until));
    }
    let (standing, until) = newest.unwrap();
    Row {
        key: key(seed),
        label: name(label),
        until,
        duration,
        invite_until: 0,
        revoked_on: 0,
        ids,
        standing,
    }
}

/// A live device renewed ten days ago: not due, and a renewal by name would move its date.
pub(crate) fn live(seed: u8, label: &str) -> Row {
    signed(seed, label, NINETY, &[now() + 80 * DAY])
}

/// A device inside the last half of its duration: due to renew.
pub(crate) fn due(seed: u8, label: &str) -> Row {
    signed(seed, label, NINETY, &[now() + 20 * DAY])
}

/// A device renewed an hour ago.
fn fresh(seed: u8, label: &str) -> Row {
    signed(seed, label, NINETY, &[now() + NINETY - HOUR])
}

/// A device whose date passed five days ago.
pub(crate) fn lapsed(seed: u8, label: &str) -> Row {
    signed(seed, label, NINETY, &[now() - 5 * DAY])
}

/// A device revoked a day ago.
pub(crate) fn revoked(seed: u8, label: &str) -> Row {
    Row {
        revoked_on: now() - DAY,
        ..due(seed, label)
    }
}

/// One device of the root as a test sets it up: live, or revoked (`revoked_on` set), whose key a list
/// revokes and whose row it no longer carries.
#[derive(Debug, Clone)]
pub(crate) struct Row {
    pub(crate) key: VerifyKey,
    pub(crate) label: DeviceLabel,
    pub(crate) until: u64,
    pub(crate) duration: u64,
    pub(crate) invite_until: u64,
    pub(crate) revoked_on: u64,
    pub(crate) ids: Vec<Id>,
    pub(crate) standing: Link,
}

impl Row {
    /// Whether the device is revoked.
    pub(crate) fn is_revoked(&self) -> bool {
        self.revoked_on != 0
    }

    /// A live device as a list carries it.
    fn of(member: &Member, revoked: bool) -> Self {
        Self {
            key: member.node,
            label: member.label.clone(),
            until: member.until,
            duration: member.duration,
            invite_until: member.invite_until,
            revoked_on: u64::from(revoked),
            ids: member.ids.clone(),
            standing: member.standing.clone(),
        }
    }
}

/// A device whose key came in its invite, which ends when its standing does.
pub(crate) fn carrying(row: Row) -> Row {
    Row {
        invite_until: row.until,
        ..row
    }
}

/// The member a list carries for the live `row`.
pub(crate) fn member(row: &Row) -> Member {
    Member {
        node: row.key,
        label: row.label.clone(),
        until: row.until,
        duration: row.duration,
        invite_until: row.invite_until,
        ids: row.ids.clone(),
        standing: row.standing.clone(),
    }
}

/// The list `rows` make at `epoch`: each live row, each revoked row's key and name, and `revoked` ids.
pub(crate) fn records(epoch: u64, rows: &[Row], revoked: Vec<Id>) -> RosterDoc {
    let keys = rows
        .iter()
        .filter(|row| row.is_revoked())
        .map(|row| RevokedDevice {
            node: row.key,
            label: row.label.clone(),
        })
        .collect();
    let members = rows
        .iter()
        .filter(|row| !row.is_revoked())
        .map(member)
        .collect();
    RosterDoc::with_revocations(Epoch(epoch), members, revoked, keys).unwrap()
}

/// `doc`, signed by `ROOT`, as the update `home` holds.
pub(crate) fn held(home: &Home, doc: &RosterDoc) {
    std::fs::write(home.devices(), TestRoot::seeded(ROOT).sign_update(doc)).unwrap();
}

/// `ROOT`'s key file sealed under [`PASS`], sealed once per process.
fn sealed() -> Vec<u8> {
    static SEALED: OnceLock<Mutex<Option<Vec<u8>>>> = OnceLock::new();
    let mut cache = SEALED.get_or_init(Mutex::default).lock().unwrap();
    cache
        .get_or_insert_with(|| {
            let dir =
                std::env::temp_dir().join(format!("swoosh-invite-sealed-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            config::create_store_dir(&dir).unwrap();
            let path = dir.join("root.key");
            let passphrase = Passphrase::try_from(Zeroizing::new(PASS.to_owned())).unwrap();
            let mut seed = TestRoot::seeded(ROOT).seed();
            KeyFile::strict(&path)
                .write(
                    &keystore::Secret::take(&mut seed),
                    Protection::Passphrase(&passphrase),
                )
                .unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            bytes
        })
        .clone()
}

/// `ROOT`'s key, sealed, written at `path`.
pub(crate) fn root_key_at(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt as _;

    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(&sealed())
        .unwrap();
}

/// A copy of `ROOT` at `dir`: its key, and `list` beside it as the list it signed last.
pub(crate) fn copy(dir: &Path, list: &RosterDoc) {
    config::create_store_dir(dir).unwrap();
    root_key_at(&dir.join("root.key"));
    std::fs::write(
        dir.join("devices"),
        TestRoot::seeded(ROOT).sign_update(list),
    )
    .unwrap();
}

/// A copy of `ROOT` holding `list`, in a directory beside `home`: its path, as `--root` takes it.
pub(crate) fn copy_beside(home: &Home, list: &RosterDoc) -> String {
    let dir = home.dir().with_extension("copy");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, list);
    dir.to_str().unwrap().to_owned()
}

/// Make `home` a device of `ROOT`: its pin, and `own` as its standing.
pub(crate) async fn device_of(home: &Home, own: &Row) {
    config::write_signet(
        &swoosh::testkit::lock(),
        home,
        TestRoot::seeded(ROOT).node_id(),
    )
    .unwrap();
    config::write_badge(&swoosh::testkit::lock(), home, &own.standing).unwrap();
}

/// Make `home` keep `ROOT` with `rows` (this machine's own row first) and `revoked` ids: its key beside the
/// list those records make, the home's own `devices`.
pub(crate) async fn holds(home: &Home, rows: &[Row], revoked: Vec<Id>) {
    device_of(home, &rows[0]).await;
    root_key_at(&home.root_key());
    held(home, &records(1, rows, revoked));
}

/// Every file under `dir`, with its bytes.
pub(crate) fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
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

/// The devices kept in `home`, read as `status` reads them: the live ones, then the ones the records
/// brought forward mark revoked.
pub(crate) async fn kept(home: &Home) -> Vec<Row> {
    let inspected = Root::inspect(home, RootPlace::Home).await.unwrap();
    inspected
        .rows()
        .iter()
        .map(|row| Row::of(row, false))
        .chain(inspected.marked().iter().map(|row| Row::of(row, true)))
        .collect()
}

/// The list kept beside the root's key in `home`.
pub(crate) fn kept_list(home: &Home) -> RosterDoc {
    swoosh::roster::held(home, TestRoot::seeded(ROOT).verify_key()).unwrap()
}

/// The row named `label` in `rows`.
pub(crate) fn row_of<'a>(rows: &'a [Row], label: &str) -> &'a Row {
    rows.iter()
        .find(|row| row.label.as_str() == label)
        .unwrap_or_else(|| panic!("a row named {label}"))
}

/// Everything an act printed and asked, in the order it happened.
#[derive(Clone, Default)]
pub(crate) struct Tape(Rc<RefCell<String>>);

impl Tape {
    pub(crate) fn push(&self, text: &str) {
        self.0.borrow_mut().push_str(text);
    }

    pub(crate) fn text(&self) -> String {
        self.0.borrow().clone()
    }

    /// Where `needle` first appears, which must be somewhere.
    pub(crate) fn at(&self, needle: &str) -> usize {
        let text = self.text();
        text.find(needle)
            .unwrap_or_else(|| panic!("{needle:?} is on the tape: {text}"))
    }
}

/// One stream of an act, kept on its own and on the tape.
pub(crate) struct Stream {
    pub(crate) bytes: Vec<u8>,
    pub(crate) tape: Tape,
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        self.tape.push(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl crate::screen::Paint for Stream {}

/// The scripted passphrase, marking the tape each time it is asked.
pub(crate) struct Asked {
    pub(crate) inner: Counting,
    pub(crate) terminal: bool,
    pub(crate) tape: Tape,
}

impl Prompt for Asked {
    fn terminal(&self) -> bool {
        self.terminal
    }

    fn unlock(&mut self, asked: Question<'_>) -> eyre::Result<Passphrase> {
        self.tape.push("<prompt>\n");
        self.inner.unlock(asked)
    }

    fn choose(&mut self, asked: Question<'_>) -> eyre::Result<Choice> {
        self.tape.push("<prompt>\n");
        self.inner.choose(asked)
    }

    fn say(&mut self, line: &str) {
        self.inner.say(line);
    }
}

/// Devices that answer `answer` in memory, marking the tape at each exchange and each offer.
struct Devices {
    inner: Answering,
    tape: Tape,
}

impl Dial for Devices {
    async fn exchange(&self, peer: NodeId) -> Result<Answer, ExchangeError> {
        self.tape.push("<exchange>\n");
        self.inner.exchange(peer).await
    }

    async fn offer(
        &self,
        peer: NodeId,
        number: Epoch,
        bytes: &[u8],
    ) -> Result<Answer, ExchangeError> {
        self.tape.push("<offer>\n");
        self.inner.offer(peer, number, bytes).await
    }
}

#[derive(Debug, Parser)]
struct Cli {
    #[command(flatten)]
    invite: InviteCmd,
}

fn parse(args: &[&str]) -> InviteCmd {
    Cli::try_parse_from(core::iter::once("invite").chain(args.iter().copied()))
        .unwrap()
        .invite
}

/// What one `invite` did.
pub(crate) struct Ran {
    pub(crate) result: eyre::Result<()>,
    pub(crate) out: String,
    pub(crate) err: String,
    tape: Tape,
    pub(crate) prompts: usize,
}

impl Ran {
    /// The refusal, which there must be.
    fn refusal(&self) -> String {
        match &self.result {
            Ok(()) => panic!("the act refused: out {} err {}", self.out, self.err),
            Err(error) => format!("{error:#}"),
        }
    }

    /// The invite on stdout, which is its only line.
    pub(crate) fn invite(&self) -> Invite {
        assert!(self.result.is_ok(), "{:?}: {}", self.result, self.err);
        assert_eq!(self.out.lines().count(), 1, "one line: {}", self.out);
        Invite::parse(self.out.trim_end()).unwrap()
    }
}

/// Run `swoosh invite <args>` on `home`.
pub(crate) async fn invite(home: &Home, args: &[&str]) -> Ran {
    invite_at(home, args, true).await
}

/// Run `swoosh invite <args>` on `home`, at a terminal or not.
async fn invite_at(home: &Home, args: &[&str], terminal: bool) -> Ran {
    invite_answering(home, args, terminal, &[PASS]).await
}

/// Run `swoosh invite <args>` on `home`, the prompt answering `answers` in order.
async fn invite_answering(
    home: &Home,
    args: &[&str],
    terminal: bool,
    answers: &[&'static str],
) -> Ran {
    let tape = Tape::default();
    let mut out = Stream {
        bytes: Vec::new(),
        tape: tape.clone(),
    };
    let mut err = Stream {
        bytes: Vec::new(),
        tape: tape.clone(),
    };
    let mut prompt = Asked {
        inner: Counting::new(answers.iter().copied()),
        terminal,
        tape: tape.clone(),
    };
    let dial = Devices {
        inner: Answering::with(Answer::Same),
        tape: tape.clone(),
    };
    let cmd = parse(args);
    let result = if cmd.name.is_some() {
        cmd.issue(home, &mut prompt, &dial, &mut out, &mut err)
            .await
    } else {
        cmd.due(home, &mut out).await
    };
    let err = String::from_utf8(err.bytes).unwrap();
    if let Err(breach) = crate::screen::law::holds(&err) {
        panic!("{breach}\n{err}");
    }
    Ran {
        result,
        out: String::from_utf8(out.bytes).unwrap(),
        err,
        tape,
        prompts: prompt.inner.events(),
    }
}

/// Assert `ran` refused with `line`, after one prompt at most, leaving `home` as `before`. A refusal comes
/// before the passphrase when the command line, the standing or the records held here make it, and after it
/// when only the records the sync brings forward do.
fn refused_before_writing(ran: &Ran, line: &str, home: &Home, before: &BTreeMap<PathBuf, Vec<u8>>) {
    let refusal = ran.refusal();
    assert!(refusal.contains(line), "{refusal}");
    assert!(ran.prompts <= 1, "one prompt at most: {}", ran.prompts);
    assert!(ran.out.is_empty(), "nothing on stdout: {}", ran.out);
    assert!(
        snapshot(home.dir()) == *before,
        "the home is unchanged after: {refusal}"
    );
}

// --- the forms and their refusals ---

#[tokio::test]
async fn invite_unknown_label_without_key_or_new_key_refuses_and_writes_nothing() {
    let home = scratch("unknown");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["phone"]).await;
    refused_before_writing(
        &ran,
        "you have no device phone\n  For a machine with no console:\n    swoosh invite phone --new-key\n  \
         Otherwise:\n    swoosh invite phone <its key>",
        &home,
        &before,
    );
}

#[tokio::test]
async fn invite_live_label_other_key_refuses() {
    let home = scratch("other-key");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["laptop", &node(PHONE).to_string()]).await;
    refused_before_writing(
        &ran,
        &format!(
            "me/laptop is taken by {}\n  To replace it:\n    swoosh revoke me/laptop\n  Then invite the new \
             key.",
            swoosh::credential::short(&key(LAPTOP))
        ),
        &home,
        &before,
    );

    // This machine's own name, at the mint's list and after a cut, by key and with `--new-key`: refused
    // before the passphrase, with no fix that revokes this machine.
    for epoch in [1, 2] {
        let home = scratch("own-name-other-key");
        holds(&home, &[live(OWN, "desk")], Vec::new()).await;
        held(&home, &records(epoch, &[live(OWN, "desk")], Vec::new()));
        let before = snapshot(home.dir());
        for (args, command) in [
            (
                vec!["desk".to_owned(), node(TV).to_string()],
                format!("swoosh invite <other-name> {}", node(TV)),
            ),
            (
                vec!["desk".to_owned(), "--new-key".to_owned()],
                "swoosh invite <other-name> --new-key".to_owned(),
            ),
        ] {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let ran = invite(&home, &args).await;
            let line = format!(
                "desk is this machine's name\n  Pick another name for the new device:\n    {command}"
            );
            refused_before_writing(&ran, &line, &home, &before);
            assert_eq!(ran.prompts, 0, "{epoch} {args:?}");
            assert!(!ran.refusal().contains("revoke"), "{}", ran.refusal());
        }
    }
    // The keeper's own row came with its key: `--new-key` would hand this machine's row a new key.
    let home = scratch("own-name-seeded");
    holds(&home, &[carrying(live(OWN, "desk"))], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["desk", "--new-key"]).await;
    refused_before_writing(&ran, "desk is this machine's name\n", &home, &before);
    assert_eq!(ran.prompts, 0);
}

#[tokio::test]
async fn invite_new_key_on_a_self_keyed_device_refuses() {
    let home = scratch("self-keyed");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["laptop", "--new-key"]).await;
    refused_before_writing(
        &ran,
        "me/laptop keeps its own key, so --new-key does not apply\n  Renew it without --new-key.\n  For a \
         new key, run this on it:\n    swoosh leave --new-key\n  Then run this here:\n    swoosh revoke \
         me/laptop\n  Then invite the new key:\n    swoosh invite laptop <key>",
        &home,
        &before,
    );
}

#[tokio::test]
async fn invite_label_that_is_a_contact_refuses() {
    let home = scratch("contact");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let mut store = ContactsStore::open(&home).await.unwrap();
    store
        .contacts_mut()
        .add("alice".parse().unwrap(), None, node(ALICE));
    store.save(&swoosh::testkit::lock()).unwrap();
    let before = snapshot(home.dir());
    let ran = invite(&home, &["alice", &node(TV).to_string()]).await;
    refused_before_writing(
        &ran,
        "alice is a contact: to let alice use a service, swoosh share <service> alice",
        &home,
        &before,
    );
}

#[test]
fn invite_refuses_a_name_outside_the_rule() {
    let key = node(TV).to_string();
    for bad in ["bad.name", "under_score", &"a".repeat(64)] {
        let error = Cli::try_parse_from(["invite", bad, key.as_str()])
            .expect_err("a name outside the rule is refused");
        assert_eq!(error.exit_code(), 2, "{bad}: a usage error");
        let rule = bad.parse::<DeviceLabel>().unwrap_err().to_string();
        assert!(
            error.to_string().contains(&rule),
            "{bad}: the rule's line: {error}"
        );
    }
    let error = Cli::try_parse_from(["invite", "bad.name", key.as_str()]).unwrap_err();
    assert!(
        error.to_string().contains(
            "bad.name is not a name: a name uses a-z, 0-9 and -, and starts with a letter or digit"
        ),
        "{error}"
    );
}

/// Text that is a key is never a name: typed where the name goes, it is refused, naming the form that
/// takes a key; one nobody can hold is refused with the line every typed key refuses with.
#[test]
fn invite_refuses_a_key_typed_as_the_name() {
    let key = node(TV).to_string();
    for args in [vec![key.as_str()], vec![key.as_str(), "--new-key"]] {
        let error = Cli::try_parse_from(core::iter::once("invite").chain(args))
            .expect_err("a key is not a name");
        assert_eq!(error.exit_code(), 2, "a usage error");
        assert!(
            error.to_string().contains(&format!(
                "{key} is a key, not a name: swoosh invite <name> {key}"
            )),
            "{error}"
        );
    }
    let torsioned = swoosh::testkit::torsioned_text();
    let error = Cli::try_parse_from(["invite", torsioned.as_str()]).unwrap_err();
    assert_eq!(error.exit_code(), 2);
    assert!(
        error.to_string().contains(&format!(
            "{torsioned} is not a usable key: carries a torsion component"
        )),
        "{error}"
    );
}

/// A torsioned key is refused as the key an invite admits, naming the check it failed, never read as a
/// name to renew.
#[test]
fn a_torsioned_key_is_refused_as_an_invite_key() {
    let key = swoosh::testkit::torsioned_text();
    let error = Cli::try_parse_from(["invite", "tv", key.as_str()])
        .expect_err("a torsioned key is refused");
    assert_eq!(error.exit_code(), 2, "a typed bad key is a usage error");
    let error = error.to_string();
    assert!(
        error.contains(&format!(
            "{key} is not a usable key: carries a torsion component"
        )),
        "the refusal names the key and the check: {error}"
    );
    assert!(!error.contains("to renew"), "{error}");
}

#[test]
fn invite_refuses_a_reserved_name() {
    let key = node(TV).to_string();
    for reserved in ["me", "root", "anyone"] {
        let error = Cli::try_parse_from(["invite", reserved, key.as_str()])
            .expect_err("a reserved name is refused");
        assert_eq!(error.exit_code(), 2, "{reserved}: a usage error");
    }
}

#[tokio::test]
async fn invite_refuses_to_make_a_root_while_serve_admit_runs() {
    // A machine that trusts no root, admitting another root's devices for this run.
    let home = scratch("admitting");
    let _serving = swoosh::testkit::serving(&home, Some(TestRoot::seeded(0x31).node_id()));
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tv", &node(0x44).to_string()]).await;
    refused_before_writing(
        &ran,
        "swoosh serve is running\n  Stop it first:\n    swoosh stop",
        &home,
        &before,
    );
    assert!(!home.root_key().exists(), "no root is made");
    assert!(!home.root_pub().exists(), "no root is pinned");
}

#[tokio::test]
async fn invite_refuses_this_machines_key() {
    let home = scratch("own-key");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tv", &node(OWN).to_string()]).await;
    refused_before_writing(
        &ran,
        "that is this machine's key; it is already your device me/desk",
        &home,
        &before,
    );
}

/// The check before a first root reads this machine's key with no mint: its own key is refused as
/// [`invite_refuses_this_machines_key`] shows, and on a home with no key file another key passes with no
/// key file made by the check. A new device under the name the first root would give this machine is
/// refused, whether the hostname gives it or gives none, on a home with no key and on a root whose making
/// stopped before it listed this machine.
#[test]
fn the_first_root_check_refuses_this_machines_key_and_name() {
    use swoosh::names::Suggested;
    use swoosh::standing::Standing;

    let desk = Suggested::of("desk.local");
    let own = node(OWN).verify_key().unwrap();
    let tv = node(TV).verify_key().unwrap();
    let prompt = Asked {
        inner: Counting::new([PASS]),
        terminal: true,
        tape: Tape::default(),
    };
    let check = |home: &Home, standing: &Standing, label: &str, ask, named: &Suggested| {
        super::refuse_before_the_first_root(
            home,
            standing,
            &name(label),
            ask,
            named,
            &prompt,
            &mut Vec::new(),
        )
    };
    let home = scratch("own-key-peek");
    let refused = check(
        &home,
        &Standing::Unpinned,
        "tv",
        super::Ask::Add(own),
        &desk,
    )
    .expect_err("own key");
    assert_eq!(
        format!("{refused:#}"),
        "that is this machine's key; it is already your device me/desk"
    );
    std::fs::remove_file(home.key()).unwrap();
    check(&home, &Standing::Unpinned, "tv", super::Ask::Add(tv), &desk).unwrap();
    assert!(!home.key().exists(), "no key minted by the check");

    // A hostname that leaves no name: the first root would name this machine `this`, and says why.
    let refused = check(
        &home,
        &Standing::Unpinned,
        "this",
        super::Ask::NewKey,
        &Suggested::of("..."),
    )
    .expect_err("the name the first root gives this machine");
    assert_eq!(
        format!("{refused:#}"),
        "this is this machine's name\n  Its hostname leaves no name, so your first invite names this machine \"this\".\n  \
         Pick another name for the new device:\n    swoosh invite <other-name> --new-key"
    );
    assert!(!home.key().exists(), "no key made by the refusal");

    // The hostname's name, on a home with no key and on a half-made root that lists only another device.
    let half = scratch("first-hostname-half");
    root_key_at(&half.root_key());
    held(&half, &records(0, &[live(LAPTOP, "laptop")], Vec::new()));
    let interrupted = Standing::InterruptedMint {
        root_key: TestRoot::seeded(ROOT).node_id(),
    };
    for (home, standing) in [(&home, Standing::Unpinned), (&half, interrupted)] {
        for (ask, command) in [
            (super::Ask::Add(tv), node(TV).to_string()),
            (super::Ask::NewKey, "--new-key".to_owned()),
        ] {
            let refused =
                check(home, &standing, "desk", ask, &desk).expect_err("the hostname's name");
            assert_eq!(
                format!("{refused:#}"),
                format!(
                    "desk is this machine's name\n  Your first invite names this machine from its hostname.\n  \
                     Pick another name for the new device:\n    swoosh invite <other-name> {command}"
                )
            );
        }
    }
    assert!(!home.key().exists(), "no key made by the refusal");
    let _ = std::fs::remove_dir_all(home.dir());
    let _ = std::fs::remove_dir_all(half.dir());
}

#[tokio::test]
async fn invite_refuses_on_a_device_without_the_root() {
    let home = scratch("device");
    let own = live(OWN, "desk");
    device_of(&home, &own).await;
    held(&home, &records(1, &[own], Vec::new()));
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tv", &node(TV).to_string()]).await;
    refused_before_writing(
        &ran,
        "your root is not on this machine\n  Run this where it is kept, or give a copy with --root <dir>.",
        &home,
        &before,
    );
}

/// A root whose making or restore stopped before its pin: what its records refuse is refused before the
/// passphrase, and nothing is finished or written.
#[tokio::test]
async fn invite_refuses_on_a_half_made_root_before_the_prompt() {
    let home = scratch("half-made");
    root_key_at(&home.root_key());
    // This machine's row came with its key, so a new key for it is refused only as this machine's name.
    held(
        &home,
        &records(
            0,
            &[carrying(live(OWN, "desk")), live(LAPTOP, "laptop")],
            Vec::new(),
        ),
    );
    let before = snapshot(home.dir());
    let ran = invite(&home, &["phone"]).await;
    refused_before_writing(&ran, "you have no device phone\n", &home, &before);
    let ran = invite(&home, &["tv", &node(OWN).to_string()]).await;
    refused_before_writing(
        &ran,
        "that is this machine's key; it is already your device me/desk",
        &home,
        &before,
    );
    let ran = invite(&home, &["laptop", &node(PHONE).to_string()]).await;
    refused_before_writing(&ran, "me/laptop is ", &home, &before);
    for asked in [node(PHONE).to_string(), "--new-key".to_owned()] {
        let ran = invite(&home, &["desk", &asked]).await;
        refused_before_writing(&ran, "desk is this machine's name\n", &home, &before);
        assert_eq!(ran.prompts, 0, "{asked}");
    }
}

#[tokio::test]
async fn invite_with_two_positionals_always_reads_name_and_key() {
    let cmd = parse(&["laptop", "nas"]);
    assert_eq!(cmd.name, Some(name("laptop")));
    assert_eq!(cmd.key.as_deref(), Some("nas"));

    let home = scratch("two-names");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop"), live(NAS, "nas")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["laptop", "nas"]).await;
    refused_before_writing(&ran, "nas is not a key", &home, &before);
}

#[tokio::test]
async fn invite_second_positional_that_is_not_a_key_refuses() {
    let home = scratch("not-a-key");
    holds(&home, &[live(OWN, "desk"), live(NAS, "nas")], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tv", "nas"]).await;
    refused_before_writing(
        &ran,
        "nas is not a key: to renew nas, swoosh invite nas",
        &home,
        &before,
    );
}

// --- bare `invite` ---

#[tokio::test]
async fn bare_invite_lists_due_and_writes_nothing() {
    let home = scratch("bare");
    holds(
        &home,
        &[live(OWN, "desk"), due(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &[]).await;
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(ran.out, "swoosh invite laptop\n");
    assert_eq!(ran.prompts, 0, "bare invite never asks");
    assert!(snapshot(home.dir()) == before, "bare invite writes nothing");
}

#[tokio::test]
async fn bare_invite_lists_only_due_devices() {
    let now = now();
    let home = scratch("bare-only-due");
    let rows = [
        live(OWN, "desk"),
        due(LAPTOP, "laptop"),
        live(PHONE, "phone"),
        // In its window, but at four renewals in force: the renewal skips it, so it is not due.
        signed(
            NAS,
            "nas",
            NINETY,
            &[
                now + 5 * DAY,
                now + 10 * DAY,
                now + 15 * DAY,
                now + 20 * DAY,
            ],
        ),
        lapsed(TV, "tv"),
        carrying(due(CI, "ci")),
        revoked(OLD, "old"),
        // Due in the records, but revoked by another copy of the root: the update held here says so.
        due(PAD, "pad"),
        // Due in the records, but its key revoked on this machine only.
        due(WATCH, "watch"),
    ];
    holds(&home, &rows, Vec::new()).await;
    let state = records(1, &rows, Vec::new());
    let mut keys = state.revoked_devices().to_vec();
    keys.push(swoosh::testkit::revoked(key(PAD)));
    let members = rows
        .iter()
        .filter(|row| !row.is_revoked() && row.key != key(PAD))
        .map(member)
        .collect();
    held(
        &home,
        &RosterDoc::with_revocations(Epoch(2), members, Vec::new(), keys).unwrap(),
    );
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &home,
        [nauthy::Revocation::Key(key(WATCH))],
    )
    .unwrap();
    let ran = invite(&home, &[]).await;
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(ran.out, "swoosh invite laptop\n");
}

#[tokio::test]
async fn bare_invite_prints_one_line_per_due_device() {
    let home = scratch("bare-each");
    holds(
        &home,
        &[
            live(OWN, "desk"),
            due(LAPTOP, "laptop"),
            due(PHONE, "phone"),
        ],
        Vec::new(),
    )
    .await;
    let ran = invite(&home, &[]).await;
    let mut lines: Vec<&str> = ran.out.lines().collect();
    lines.sort_unstable();
    assert_eq!(lines, ["swoosh invite laptop", "swoosh invite phone"]);
}

// --- what an act renews on its own ---

/// Add the TV: an act that cuts, and so renews whatever is due.
async fn add_tv(home: &Home) -> Ran {
    let ran = invite(home, &["tv", &node(TV).to_string()]).await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    ran
}

#[tokio::test]
async fn a_seeded_row_is_never_renewed_on_its_own() {
    let home = scratch("seeded");
    let ci = carrying(due(CI, "ci"));
    let laptop = due(LAPTOP, "laptop");
    holds(
        &home,
        &[live(OWN, "desk"), ci.clone(), laptop.clone()],
        Vec::new(),
    )
    .await;
    add_tv(&home).await;
    let state = kept(&home).await;
    assert_eq!(
        row_of(&state, "ci").until,
        ci.until,
        "a key-carrying row waits"
    );
    assert!(
        row_of(&state, "laptop").until > laptop.until,
        "a due row renews"
    );
}

#[tokio::test]
async fn renewal_skips_a_revoked_device() {
    let home = scratch("skip-revoked");
    let old = revoked(OLD, "old");
    holds(&home, &[live(OWN, "desk"), old], Vec::new()).await;
    add_tv(&home).await;
    let list = kept_list(&home);
    assert!(
        list.members().iter().all(|member| member.node != key(OLD)),
        "a revoked device is never renewed back onto the list"
    );
    assert!(list.is_revoked_key(&key(OLD)));
}

#[tokio::test]
async fn renewal_skips_a_row_whose_key_is_revoked() {
    let home = scratch("skip-revoked-key");
    let laptop = due(LAPTOP, "laptop");
    let own = live(OWN, "desk");
    holds(&home, &[own.clone(), laptop.clone()], Vec::new()).await;
    // Another copy of the root revoked the laptop; the update this machine holds says so.
    let elsewhere = RosterDoc::with_revocations(
        Epoch(2),
        vec![member(&own)],
        Vec::new(),
        vec![swoosh::testkit::revoked(key(LAPTOP))],
    )
    .unwrap();
    held(&home, &elsewhere);
    add_tv(&home).await;
    let list = kept_list(&home);
    assert!(
        list.members()
            .iter()
            .all(|member| member.node != key(LAPTOP)),
        "a revoked key is never renewed"
    );
    assert!(list.is_revoked_key(&key(LAPTOP)));
}

#[tokio::test]
async fn renewal_skips_judge_the_new_key_not_an_old_keys_longer_id() {
    // Given a new key five days ago for ten days, while the old key's standing runs sixty more: the row
    // keeps the old key's id, and a renewal by name past the day mark still signs the new key.
    let now = now();
    let home = scratch("skip-new-key");
    let mut ci = carrying(signed(CI, "ci", 10 * DAY, &[now + 5 * DAY]));
    let old = standing(LAPTOP, now + 60 * DAY);
    ci.ids.push(id_of(&old, now + 60 * DAY));
    holds(&home, &[live(OWN, "desk"), ci.clone()], Vec::new()).await;
    let ran = invite(&home, &["ci"]).await;
    let printed = ran.invite();
    assert_eq!(ran.prompts, 1, "a renewal signs");
    assert_ne!(printed.standing.as_str(), ci.standing.as_str());
    let state = kept(&home).await;
    let row = row_of(&state, "ci");
    assert!(row.until > ci.until, "the new key's date moves later");
    assert_eq!(printed.standing.as_str(), row.standing.as_str());
}

#[tokio::test]
async fn renewal_keeps_a_row_with_only_a_capped_revoked_id() {
    let now = now();
    let home = scratch("capped-id");
    let laptop = signed(LAPTOP, "laptop", NINETY, &[now + 10 * DAY, now + 20 * DAY]);
    let capped = laptop.ids[0].clone();
    holds(&home, &[live(OWN, "desk"), laptop.clone()], vec![capped]).await;
    add_tv(&home).await;
    let state = kept(&home).await;
    let row = row_of(&state, "laptop");
    assert!(!row.is_revoked(), "a revoked id alone never marks its row");
    assert!(row.until > laptop.until, "and the row renews");
}

#[tokio::test]
async fn renewal_never_revives_an_expired_device_on_its_own() {
    let home = scratch("expired");
    let laptop = lapsed(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    add_tv(&home).await;
    assert_eq!(row_of(&kept(&home).await, "laptop").until, laptop.until);
}

#[tokio::test]
async fn a_renewal_runs_its_full_duration_from_now() {
    let home = scratch("full-duration");
    holds(
        &home,
        &[live(OWN, "desk"), due(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = now();
    add_tv(&home).await;
    let after = now();
    let until = row_of(&kept(&home).await, "laptop").until;
    assert!(
        (before + NINETY..=after + NINETY).contains(&until),
        "{until} runs 90 days from the act"
    );
}

#[tokio::test]
async fn a_short_lived_device_is_never_renewed_on_its_own() {
    let home = scratch("short-lived");
    let laptop = signed(LAPTOP, "laptop", 20 * DAY, &[now() + 5 * DAY]);
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    add_tv(&home).await;
    assert_eq!(row_of(&kept(&home).await, "laptop").until, laptop.until);
}

#[tokio::test]
async fn a_replayed_update_never_shortens_a_standing() {
    let home = scratch("replayed");
    let own = live(OWN, "desk");
    let laptop = live(LAPTOP, "laptop");
    device_of(&home, &own).await;
    // A newer update held here that carries an older, shorter standing for the laptop than the copy's.
    let shorter = signed(LAPTOP, "laptop", NINETY, &[now() + 30 * DAY]);
    let replay = RosterDoc::new(Epoch(2), vec![member(&own), member(&shorter)]).unwrap();
    held(&home, &replay);
    let dir = copy_beside(&home, &records(1, &[own, laptop.clone()], Vec::new()));
    let ran = invite(&home, &["tv", &node(TV).to_string(), "--root", &dir]).await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    let list = kept_list(&home);
    let row = list
        .members()
        .iter()
        .find(|member| member.node == key(LAPTOP))
        .unwrap();
    assert_eq!(row.until, laptop.until);
    assert_eq!(row.standing.as_str(), laptop.standing.as_str());
}

#[tokio::test]
async fn renewal_prints_its_list_after_the_prompt() {
    let home = scratch("list-first");
    holds(
        &home,
        &[live(OWN, "desk"), due(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = add_tv(&home).await;
    let listed = "Renewing 1 device:\n  me/laptop\n";
    assert!(ran.tape.at("<prompt>") < ran.tape.at(listed));
}

// --- renewing by name ---

#[tokio::test]
async fn renewing_a_lapsed_row_warns_before_the_prompt_and_says_it_had_ended_after() {
    let laptop = lapsed(LAPTOP, "laptop");
    let warning = format!(
        "warning: me/laptop ended on {}\n  Renewing it lets whatever machine holds that key back in.\n  If you \
         no longer have that machine, do not type the passphrase.\n  Revoke it instead:\n    swoosh revoke \
         me/laptop\n",
        Date(laptop.until),
    );
    let renewed = format!("It had ended on {}.", Date(laptop.until));

    let home = scratch("lapsed-line");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let ran = invite(&home, &["laptop"]).await;
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert!(
        ran.tape.at(&warning) < ran.tape.at("<prompt>"),
        "the prompt is the stop"
    );
    assert!(ran.tape.at("<prompt>") < ran.tape.at(&renewed));
    assert!(!ran.err.contains("stop here"), "{}", ran.err);

    // A root whose making stopped before it listed this machine warns from its half-made records, and the
    // finish that signs this machine's row says what it renewed, never that it invited.
    let home = scratch("lapsed-line-half-made");
    root_key_at(&home.root_key());
    held(
        &home,
        &records(0, core::slice::from_ref(&laptop), Vec::new()),
    );
    let ran = invite(&home, &["laptop"]).await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    assert!(ran.tape.at(&warning) < ran.tape.at("<prompt>"));
    assert!(ran.tape.at("Finished your root.\n") < ran.tape.at(&renewed));
    assert!(!ran.err.contains("invited"), "{}", ran.err);
    assert!(!ran.err.contains("can join"), "{}", ran.err);

    // At no terminal, the act refuses before its prompt, and warns of nothing it will not do.
    let home = scratch("lapsed-line-no-terminal");
    holds(&home, &[live(OWN, "desk"), laptop], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite_at(&home, &["laptop"], false).await;
    assert!(ran.result.is_err());
    assert!(!ran.err.contains("warning:"), "{}", ran.err);
    assert!(!ran.err.contains("It had ended on"), "{}", ran.err);
    assert!(snapshot(home.dir()) == before, "nothing signed");
}

/// The passphrase is asked before any device is dialed, and a wrong one asked again never dials again: the
/// sync runs once, after the passphrase that opened the root. Red when the sync runs before the prompt.
#[tokio::test]
async fn the_passphrase_prompt_comes_before_any_sync() {
    let home = scratch("prompt-before-sync");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = invite_answering(
        &home,
        &["tv", &node(TV).to_string()],
        true,
        &["not the passphrase", PASS],
    )
    .await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    assert_eq!(ran.prompts, 2, "one wrong, then the right one");
    let tape = ran.tape.text();
    let first_exchange = tape.find("<exchange>").expect("the act syncs");
    assert!(
        tape.rfind("<prompt>").expect("asked") < first_exchange,
        "every prompt comes before the sync: {tape}"
    );
    assert_eq!(tape.matches("<exchange>").count(), 1, "the sync ran once");
}

/// A wrong passphrase, three times, ends the act having said nothing of it: `invite` names the device it
/// adds only after the root is unlocked. Red when the line prints before the prompt.
#[tokio::test]
async fn invite_states_its_effect_after_the_unlock() {
    let home = scratch("effect-after-unlock");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite_answering(
        &home,
        &["tv", &node(TV).to_string()],
        true,
        &["wrong one", "wrong two", "wrong three"],
    )
    .await;
    let refusal = ran.refusal();
    assert!(
        refusal.contains(
            "that passphrase does not open your root\n  \
             If you are sure it is right, the key file may be damaged."
        ),
        "{refusal}"
    );
    assert_eq!(ran.prompts, 3);
    assert!(
        !ran.err.contains("will be one of your own devices"),
        "{}",
        ran.err
    );
    assert!(snapshot(home.dir()) == before, "nothing written");
}

#[tokio::test]
async fn a_named_renewal_at_four_prints_the_stored_standing() {
    let now = now();
    let home = scratch("at-four");
    let laptop = signed(
        LAPTOP,
        "laptop",
        NINETY,
        &[
            now + 50 * DAY,
            now + 55 * DAY,
            now + 60 * DAY,
            now + 65 * DAY,
        ],
    );
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let ran = invite(&home, &["laptop"]).await;
    assert_eq!(
        ran.invite().standing.as_str(),
        laptop.standing.as_str(),
        "the stored standing, never a refusal"
    );
    assert_eq!(
        ran.err,
        format!(
            "me/laptop needs no renewal (until {}).\nIf it left or its date passed, paste the invite into \
             swoosh join on it.\n",
            Date(laptop.until)
        )
    );
}

/// A fixed clock for the date rows: no wall clock moves a span under them.
const AT: u64 = 1_798_027_200;

/// A device that needs no renewal says the time left within a day of the run, in place of `until` and the
/// date, and the date a second past a day. Red on any byte.
#[test]
fn a_renewal_needing_none_within_a_day_says_the_time_left() {
    let head = |until| {
        let line = super::needs_no_renewal(&name("tv"), until, AT, true);
        if let Err(breach) = crate::screen::law::holds(&line) {
            panic!("{breach}\n{line}");
        }
        line
    };
    assert_eq!(head(AT + 5_400), "me/tv needs no renewal (ends in 1h 30m).");
    assert_eq!(head(AT + DAY), "me/tv needs no renewal (ends in 1d).");
    assert_eq!(
        head(AT + DAY + 1),
        format!("me/tv needs no renewal (until {}).", Date(AT + DAY + 1))
    );
}

/// The lines after an invite, at a fixed clock: within a day the run line drops its date, the key-carrying
/// lines say `for` and `ends in` the time left, and a rekey's old key is reachable `For` it; a second past a
/// day, each says its date. A past `had ended` date stays a date. A rekey whose old key has ended prints no
/// old key and no way to end it. Red on any byte.
#[test]
fn an_invite_ending_within_a_day_says_the_time_left() {
    let lines = |until, old: Option<u64>, seed: bool, default: bool, ended: Option<u64>| {
        let issued = super::Issued {
            standing: standing(TV, until),
            seed: seed.then(|| zeroize::Zeroizing::new([7; 32])),
            duration: Duration::from_secs(2 * HOUR),
            default,
            old: old.map(|until| super::OldKey {
                key: key(OLD),
                until,
                older_until: until,
            }),
            unchanged: None,
        };
        let mut err = Vec::new();
        issued.runs(&mut err, "me/tv", until, ended, AT).unwrap();
        issued.carries(&mut err, &name("tv"), until, AT).unwrap();
        String::from_utf8(err).unwrap()
    };
    let soon = AT + 2 * HOUR;
    let far = AT + DAY + 1;
    let short =
        "it ends on its date and is not renewed on its own, so a leaked copy dies with it\n";
    assert_eq!(
        lines(soon, None, false, false, None),
        format!("me/tv runs 2h from now.\n{short}")
    );
    assert_eq!(
        lines(soon, None, false, true, Some(AT - DAY)),
        format!(
            "me/tv runs 2h from now.\nChange it with --expires, from 1h to 365d.\nIt had ended on {}.\n{short}",
            Date(AT - DAY)
        )
    );
    assert_eq!(
        lines(far, None, false, false, None),
        format!("me/tv runs 2h from now, until {}.\n{short}", Date(far))
    );
    assert_eq!(
        lines(soon, None, true, false, None),
        "me/tv runs 2h from now.\nanyone holding this invite becomes me/tv for 2h: send it privately.\n\
         it ends in 2h and is not renewed on its own\n"
    );
    assert_eq!(
        lines(far, None, true, false, None),
        format!(
            "me/tv runs 2h from now, until {date}.\nanyone holding this invite becomes me/tv until {date}: \
             send it privately.\nit ends on {date} and is not renewed on its own\n",
            date = Date(far)
        )
    );
    let rekey = |old: &str| {
        let named = match old {
            "" => String::new(),
            when => format!(
                "{when}, reach it at its old key:\n  {}\nThe old key is still one of your devices until \
                 then.\n\nTo end the old key now, run this where your root is kept:\n  swoosh revoke me/tv\n\
                 That ends the new key too, so invite it again:\n  swoosh invite tv --new-key\n",
                key(OLD)
            ),
        };
        format!(
            "me/tv runs 2h from now.\nme/tv's new key is inside this invite.\nSend it privately.\nIf it \
             starts from an invite each time, give it this one.\nFor a runner, set it as the secret:\n  gh \
             secret set SWOOSH_INVITE\n\nme/tv now names the new key.\nA machine on the old key is not \
             reached by name until it joins this invite.\n{named}\nIf it keeps running, stop swoosh serve \
             on it:\n  swoosh stop\nThen set the old key aside:\n  swoosh leave\nThen paste the \
             newest invite for it:\n  swoosh join\nThen start swoosh serve:\n  swoosh serve\nSkip the revoke that swoosh \
             leave prints there: it would end the new key.\nit ends in 2h and is not renewed on its own\n"
        )
    };
    assert_eq!(
        lines(soon, Some(AT + 5_400), true, false, None),
        rekey("For 1h 30m")
    );
    assert_eq!(
        lines(soon, Some(far), true, false, None),
        rekey(&format!("Until {}", Date(far)))
    );
    assert_eq!(lines(soon, Some(AT - DAY), true, false, None), rekey(""));
    // Each screen holds the law.
    for screen in [
        lines(soon, None, false, false, None),
        lines(soon, None, true, false, None),
        lines(far, None, true, false, None),
        lines(soon, Some(far), true, false, None),
        lines(soon, Some(AT - DAY), true, false, None),
    ] {
        if let Err(breach) = crate::screen::law::holds(&screen) {
            panic!("{breach}\n{screen}");
        }
    }
}

#[tokio::test]
async fn a_named_renewal_under_a_day_signs_nothing() {
    let home = scratch("under-a-day");
    let laptop = fresh(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["laptop"]).await;
    assert_eq!(ran.invite().standing.as_str(), laptop.standing.as_str());
    assert_eq!(ran.prompts, 0, "no prompt");
    assert!(snapshot(home.dir()) == before, "nothing signed or written");
}

#[tokio::test]
async fn invite_own_name_prints_no_join_line() {
    let own = fresh(OWN, "desk");
    let alone = format!("me/desk needs no renewal (until {}).\n", Date(own.until));

    // Nothing else to sign: the stored standing, with no lock or prompt.
    let home = scratch("own-name");
    holds(&home, core::slice::from_ref(&own), Vec::new()).await;
    let ran = invite(&home, &["desk"]).await;
    assert_eq!(ran.invite().standing.as_str(), own.standing.as_str());
    assert_eq!(ran.prompts, 0);
    assert_eq!(ran.err, alone);
    // With its own key: the same renewal, never refused as this machine's name.
    let ran = invite(&home, &["desk", &node(OWN).to_string()]).await;
    assert_eq!(ran.invite().standing.as_str(), own.standing.as_str());
    assert_eq!(ran.prompts, 0);
    assert_eq!(ran.err, alone);

    // Something else to sign: after the unlock, the same line alone.
    let home = scratch("own-name-cut");
    holds(&home, &[own.clone(), due(LAPTOP, "laptop")], Vec::new()).await;
    let ran = invite(&home, &["desk"]).await;
    assert_eq!(ran.invite().standing.as_str(), own.standing.as_str());
    assert_eq!(ran.prompts, 1);
    assert!(ran.err.contains(&alone), "{}", ran.err);
    assert!(!ran.err.contains("swoosh join"), "{}", ran.err);
}

#[tokio::test]
async fn invite_revives_a_lapsed_device_by_name() {
    let home = scratch("revive");
    holds(
        &home,
        &[live(OWN, "desk"), lapsed(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = invite(&home, &["laptop"]).await;
    let printed = ran.invite();
    let state = kept(&home).await;
    let row = row_of(&state, "laptop");
    assert!(row.until > now(), "the lapsed device runs again");
    assert_eq!(printed.standing.as_str(), row.standing.as_str());
    assert!(printed.seed.is_none(), "a bound invite");
}

#[tokio::test]
async fn a_short_standing_that_ended_under_a_day_after_signing_renews_by_name() {
    // An hour-long standing signed ninety minutes ago: renewed under a day ago, but ended, so the day
    // since its signing never holds a renewal back.
    let home = scratch("ended-short");
    let laptop = signed(LAPTOP, "laptop", HOUR, &[now() - HOUR / 2]);
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let ran = invite(&home, &["laptop"]).await;
    let printed = ran.invite();
    assert_eq!(ran.prompts, 1, "a renewal signs");
    assert_ne!(printed.standing.as_str(), laptop.standing.as_str());
    let state = kept(&home).await;
    let row = row_of(&state, "laptop");
    assert!(row.until > now(), "the ended device runs again");
    assert_eq!(printed.standing.as_str(), row.standing.as_str());
}

#[tokio::test]
async fn a_named_renewal_of_a_device_revoked_here_prints_no_standing_and_cuts() {
    // Its standing revoked on this machine only: renewing it signs a new one, and the cut carries the
    // revocation.
    let home = scratch("revoked-here-id");
    let laptop = fresh(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &home,
        [nauthy::Revocation::Id(laptop.ids[0].id.clone())],
    )
    .unwrap();
    let ran = invite(&home, &["laptop"]).await;
    let printed = ran.invite();
    assert_ne!(
        printed.standing.as_str(),
        laptop.standing.as_str(),
        "never the revoked standing"
    );
    assert_eq!(ran.prompts, 1);
    let update = swoosh::roster::held(&home, TestRoot::seeded(ROOT).verify_key()).unwrap();
    assert_eq!(update.epoch(), Epoch(2), "cut");
    assert!(
        update.revoked().iter().any(|id| id.id == laptop.ids[0].id),
        "the cut carries the revocation"
    );

    // Its key revoked on this machine only: it is no device to renew.
    let home = scratch("revoked-here-key");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &home,
        [nauthy::Revocation::Key(key(LAPTOP))],
    )
    .unwrap();
    let ran = invite(&home, &["laptop"]).await;
    assert!(ran.result.is_err());
    assert!(ran.out.is_empty(), "never its standing: {}", ran.out);
}

#[tokio::test]
async fn a_capped_oldest_id_on_an_offline_device_rejoins_by_named_renew() {
    let now = now();
    let home = scratch("capped-rejoin");
    let own = live(OWN, "desk");
    let ends = [
        now + 50 * DAY,
        now + 55 * DAY,
        now + 60 * DAY,
        now + 65 * DAY,
    ];
    let laptop = signed(LAPTOP, "laptop", NINETY, &ends);
    device_of(&home, &own).await;
    // Another copy renewed it once more, and its update carries its four newest: bringing that forward
    // holds five, and caps the oldest.
    let elsewhere = signed(
        LAPTOP,
        "laptop",
        NINETY,
        &[ends[1], ends[2], ends[3], now + 70 * DAY],
    );
    held(
        &home,
        &RosterDoc::new(Epoch(2), vec![member(&own), member(&elsewhere)]).unwrap(),
    );
    let dir = copy_beside(&home, &records(1, &[own, laptop.clone()], Vec::new()));
    let ran = invite(&home, &["laptop", "--root", &dir]).await;
    let printed = ran.invite();
    assert_eq!(
        printed.standing.as_str(),
        elsewhere.standing.as_str(),
        "the newest standing, which the cap kept"
    );
    let state = kept_list(&home);
    assert!(
        state
            .revoked()
            .iter()
            .all(|id| id.id != elsewhere.ids[3].id),
        "the printed standing is not revoked"
    );
    assert!(
        state.revoked().iter().any(|id| id.id == laptop.ids[0].id),
        "the oldest was capped"
    );
}

// --- `--new-key` ---

#[tokio::test]
async fn invite_new_key_signs_the_same_day_as_an_automatic_renewal() {
    let home = scratch("new-key-same-day");
    holds(
        &home,
        &[live(OWN, "desk"), carrying(fresh(CI, "ci"))],
        Vec::new(),
    )
    .await;
    let ran = invite(&home, &["ci", "--new-key"]).await;
    assert!(ran.invite().seed.is_some(), "a key-carrying invite");
    assert_eq!(ran.prompts, 1);
}

#[tokio::test]
async fn invite_new_key_refuses_a_row_that_keeps_its_key() {
    let home = scratch("new-key-own");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["laptop", "--new-key"]).await;
    refused_before_writing(
        &ran,
        "me/laptop keeps its own key, so --new-key does not apply\n  Renew it without --new-key.",
        &home,
        &before,
    );
}

#[tokio::test]
async fn invite_new_key_refuses_a_row_at_four_renewals() {
    let now = now();
    let home = scratch("new-key-four");
    let ends = [
        now + 50 * DAY,
        now + 55 * DAY,
        now + 60 * DAY,
        now + 65 * DAY,
    ];
    holds(
        &home,
        &[live(OWN, "desk"), carrying(signed(CI, "ci", NINETY, &ends))],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["ci", "--new-key"]).await;
    refused_before_writing(
        &ran,
        &format!(
            "me/ci has 4 renewals in force\n  The earliest ends on {}.\n  To hand it a new key now:\n    \
             swoosh revoke me/ci\n  Then invite a new key:\n    swoosh invite ci --new-key",
            Date(ends[0])
        ),
        &home,
        &before,
    );
}

#[tokio::test]
async fn a_key_carrying_invite_says_who_holding_it_becomes() {
    let home = scratch("keyed-lines");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let ran = invite(&home, &["tv", "--new-key"]).await;
    assert!(ran.invite().seed.is_some(), "a key-carrying invite");
    let until = row_of(&kept(&home).await, "tv").until;
    let date = Date(until);
    assert_eq!(
        ran.err,
        format!(
            "me/tv will be one of your own devices.\nIt reaches everything your devices serve.\n\
             me/tv runs 90d from now, until {date}.\nChange it with --expires, from 1h to 365d.\n\
             anyone holding this invite becomes me/tv until {date}: send it privately.\n\
             it ends on {date} and is not renewed on its own\n"
        )
    );
}

/// A `--new-key` renewal leaves the old key a device, unrevoked, and prints it whole with the end of its last
/// standing: a bound renewal moved that past the end of the invite it came in, which never prints. Red when the
/// old key is revoked, cut short, or printed with its invite's end.
#[tokio::test]
async fn invite_new_key_prints_the_old_key_whole_to_its_real_end() {
    let home = scratch("new-key-old");
    // Its invite ends in ten days; a bound renewal took its standing to eighty.
    let ci = Row {
        invite_until: now() + 10 * DAY,
        ..carrying(live(CI, "ci"))
    };
    holds(&home, &[live(OWN, "desk"), ci.clone()], Vec::new()).await;
    let ran = invite(&home, &["ci", "--new-key"]).await;
    let printed = ran.invite();
    let seed = printed.seed.as_deref().copied().unwrap();
    let new = NodeId::from_ed25519_secret(&seed).verify_key().unwrap();
    let state = kept(&home).await;
    let row = row_of(&state, "ci");
    assert_eq!(row.key, new, "the row takes the new key");
    assert!(
        row.ids.contains(&ci.ids[0]),
        "the old key's id stays in the row"
    );
    let list = kept_list(&home);
    assert!(!list.revoked().contains(&ci.ids[0]), "and is not revoked");
    assert!(!list.is_revoked_key(&key(CI)), "the old key is not revoked");
    assert!(
        ran.err.contains(&format!(
            "Until {}, reach it at its old key:\n  {}\n",
            Date(ci.until),
            key(CI)
        )),
        "{}",
        ran.err
    );
    assert!(
        !ran.err.contains(&Date(ci.invite_until).to_string()),
        "{}",
        ran.err
    );
}

/// A second `--new-key` after the first one's short key ended: the key before it still stands to its own end.
/// The ended key prints nowhere; that earlier key's end does, with the revoke that ends it, under a head that
/// names the earlier key. Red when the earlier key's date or its revoke is dropped, or the ended key prints.
#[tokio::test]
async fn invite_new_key_again_prints_an_earlier_key_that_outlasts_the_old_one() {
    let now = now();
    let home = scratch("new-key-earlier");
    // K0, made for 90 days, has 88 left; K1, made for a day, ended a day ago and holds the row.
    let first_end = now + 88 * DAY;
    let first = standing(OLD, first_end);
    let mut ci = carrying(signed(CI, "ci", DAY, &[now - DAY]));
    ci.ids.insert(0, id_of(&first, first_end));
    holds(&home, &[live(OWN, "desk"), ci.clone()], Vec::new()).await;
    let ran = invite(&home, &["ci", "--new-key"]).await;
    assert!(ran.invite().seed.is_some(), "a key-carrying invite");
    assert!(
        row_of(&kept(&home).await, "ci")
            .ids
            .contains(&id_of(&first, first_end)),
        "the earlier key's id stays in the row"
    );
    assert!(
        ran.err.contains(&format!(
            "A machine on the old key is not reached by name until it joins this invite.\n\
             An earlier key is still one of your devices until {}.\n\n\
             To end the earlier key now, run this where your root is kept:\n  swoosh revoke me/ci\n",
            Date(first_end)
        )),
        "{}",
        ran.err
    );
    for gone in [
        "reach it at its old key".to_owned(),
        "To end the old key now".to_owned(),
        key(CI).to_string(),
    ] {
        assert!(!ran.err.contains(&gone), "{gone}\n{}", ran.err);
    }
}

#[tokio::test]
async fn a_bound_renewal_of_a_key_carrying_row_keeps_the_warning() {
    let now = now();
    let home = scratch("bound-keeps-warning");
    // Its invite ends in ten days; its standing was signed eighty days ago.
    let ci = Row {
        invite_until: now + 10 * DAY,
        ..carrying(signed(CI, "ci", NINETY, &[now + 10 * DAY]))
    };
    holds(&home, &[live(OWN, "desk"), ci.clone()], Vec::new()).await;
    let ran = invite(&home, &["ci"]).await;
    assert!(ran.invite().seed.is_none(), "a bound invite");
    let state = kept(&home).await;
    let row = row_of(&state, "ci");
    assert!(row.until > ci.until, "renewed");
    assert_eq!(row.invite_until, ci.invite_until, "its invite's end stays");
    let stored = KeyFile::new(home.key()).load().unwrap();
    let report = crate::commands::status::report::Report::gather(&home, stored.as_ref(), now)
        .await
        .unwrap()
        .render();
    assert!(
        report.contains(&format!(
            "me/ci's key came in its invite, which ends on {}.",
            Date(ci.invite_until)
        )),
        "{report}"
    );
}

// --- the invite printed (84's add rules) ---

#[tokio::test]
async fn a_revoked_key_is_not_re_admitted() {
    let home = scratch("revoked-key");
    holds(&home, &[live(OWN, "desk"), revoked(OLD, "old")], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["new", &node(OLD).to_string()]).await;
    refused_before_writing(
        &ran,
        &format!(
            "{} was me/old's key and is revoked\n  A revoked key is not admitted again.\n  Give that \
             machine a new key and invite that one.\n  On that machine, run:\n    swoosh leave --new-key",
            swoosh::credential::short(&key(OLD)),
        ),
        &home,
        &before,
    );
}

#[tokio::test]
async fn a_key_in_revoked_keys_is_not_re_admitted() {
    let home = scratch("revoked-keys");
    let own = live(OWN, "desk");
    holds(&home, core::slice::from_ref(&own), Vec::new()).await;
    // Another copy of the root added the laptop and revoked it; this copy never had a row for it, and
    // the update this machine holds carries its key and name, and no row.
    held(
        &home,
        &RosterDoc::with_revocations(
            Epoch(2),
            vec![member(&own)],
            Vec::new(),
            vec![RevokedDevice {
                node: key(LAPTOP),
                label: revoked(LAPTOP, "laptop").label,
            }],
        )
        .unwrap(),
    );
    let ran = invite(&home, &["new", &node(LAPTOP).to_string()]).await;
    // With no row to read, the name comes from the update's entry for the key.
    let refusal = ran.refusal();
    assert!(
        refusal.contains(&format!(
            "{} was me/laptop's key and is revoked\n  A revoked key is not admitted again.",
            swoosh::credential::short(&key(LAPTOP)),
        )),
        "{refusal}"
    );
    assert_eq!(ran.prompts, 0, "the records refuse before the passphrase");
}

#[tokio::test]
async fn an_invite_after_revoke_carries_a_new_key() {
    let home = scratch("after-revoke");
    holds(
        &home,
        &[live(OWN, "desk"), carrying(revoked(CI, "ci"))],
        Vec::new(),
    )
    .await;
    let ran = invite(&home, &["ci", "--new-key"]).await;
    let seed = ran.invite().seed.as_deref().copied().unwrap();
    assert_ne!(
        NodeId::from_ed25519_secret(&seed).verify_key().unwrap(),
        key(CI),
        "never the revoked key"
    );
}

#[tokio::test]
async fn two_invites_for_one_label_never_share_a_key() {
    let mut seeds = Vec::new();
    for tag in ["one-label-a", "one-label-b"] {
        let home = scratch(tag);
        holds(&home, &[live(OWN, "desk")], Vec::new()).await;
        let ran = invite(&home, &["ci", "--new-key"]).await;
        seeds.push(ran.invite().seed.as_deref().copied().unwrap());
    }
    assert_ne!(seeds[0], seeds[1]);
}

#[tokio::test]
async fn invite_for_a_key_under_another_name_is_refused() {
    let home = scratch("another-name");
    let laptop = live(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tablet", &node(LAPTOP).to_string()]).await;
    refused_before_writing(
        &ran,
        &format!(
            "{} is already your device me/laptop\n  It runs until {}.\n  To renew it:\n    swoosh invite \
             laptop\n  A machine has one name.",
            swoosh::credential::short(&key(LAPTOP)),
            Date(laptop.until)
        ),
        &home,
        &before,
    );
    assert_eq!(
        ran.prompts, 0,
        "the records held here refuse before the passphrase"
    );
}

#[tokio::test]
async fn the_invite_names_its_device_before_the_first_sync() {
    let home = scratch("names");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let printed = add_tv(&home).await.invite();
    assert_eq!(printed.name, name("tv"));
    assert_eq!(printed.from, node(OWN), "from this machine");
    let cap = Cap::parse(printed.standing.as_str()).unwrap();
    assert_eq!(cap.root(), TestRoot::seeded(ROOT).verify_key());
}

#[tokio::test]
async fn the_invite_prints_only_after_commit() {
    let home = scratch("after-commit");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    // The cut cannot be kept here: the commit fails.
    std::fs::remove_file(home.devices()).unwrap();
    std::fs::create_dir(home.devices()).unwrap();
    let ran = invite(&home, &["tv", &node(TV).to_string()]).await;
    assert!(ran.result.is_err());
    assert!(ran.out.is_empty(), "no invite: {}", ran.out);
}

#[tokio::test]
async fn the_invite_prints_before_the_offer() {
    let home = scratch("before-offer");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = add_tv(&home).await;
    let printed = ran.out.trim_end().to_owned();
    assert!(ran.tape.at(&printed) < ran.tape.at("<offer>"));
}

/// The first invite on a home with no key: what it makes before the passphrase, the key it made once the
/// passphrase is answered, then one screen read back from what the commit wrote, and the invite alone on
/// stdout. The screen holds the law with names at their longest, and says a name came from the hostname only
/// where it did. Red on any byte of the result.
#[tokio::test]
async fn the_first_invite_result_is_one_screen() {
    use swoosh::identity::Locks;
    use swoosh::names::Suggested;
    use swoosh::root::Making;

    let home = scratch("first-screen");
    std::fs::remove_file(home.key()).unwrap();
    let ran = invite(&home, &["tv", &node(TV).to_string()]).await;
    let _ = ran.invite();
    let tape = &ran.tape;
    assert!(tape.at("<prompt>") < tape.at(crate::commands::key::MADE));
    assert!(tape.at(crate::commands::key::MADE) < tape.at("Made your root and invited tv."));
    let Ok(swoosh::standing::Standing::HoldsRoot { pin, .. }) =
        swoosh::standing::Standing::read(&home).await
    else {
        panic!("the invite made a root");
    };
    let rows = kept(&home).await;
    let own = rows.iter().find(|row| row.label.as_str() != "tv").unwrap();
    let tv = row_of(&rows, "tv");
    let source = match Suggested::of(&swoosh::names::hostname()) {
        Suggested::Hostname(_) => "named from its hostname.",
        Suggested::NoName => "because its hostname gives no name.",
    };
    let wide = format!("me/{}", own.label).len().max("me/tv".len());
    let result = format!(
        "Made your root and invited tv.\n\
         This machine is me/{own_name}, {source}\n\
         \n\
         your root        on this machine\n\
         \x20 key            root:{pin}\n\
         \x20 lock           passphrase\n\
         \n\
         devices\n\
         \x20 {own_row:wide$}   this machine, until {own_until}\n\
         \x20 {tv_row:wide$}   can join until {tv_until}\n\
         \n\
         Back up your root now, to a drive off this disk:\n\
         \x20 swoosh root backup <dir>\n",
        own_name = own.label,
        own_row = format!("me/{}", own.label),
        tv_row = "me/tv",
        own_until = Date(own.until),
        tv_until = Date(tv.until),
    );
    assert!(ran.err.ends_with(&result), "{}", ran.err);
    assert!(
        !ran.err.contains(" runs "),
        "the block gives the date: {}",
        ran.err
    );

    // At a fixed clock, both names at their longest: the outcome and the name's source run on to a lowercase
    // line, and a device row past 80 puts its value below its name.
    let own_name = "a".repeat(63);
    let tv_name = format!("tv{}", "b".repeat(61));
    let rows = [
        member(&signed(OWN, &own_name, NINETY, &[AT + 2 * HOUR])),
        member(&signed(TV, &tv_name, NINETY, &[AT + DAY + 1])),
    ];
    let screen = |making, named: &Suggested, rows: &[Member]| {
        let mut err = Vec::new();
        super::FirstRoot {
            making,
            named,
            invited: Some(&name(&tv_name)),
            key: TestRoot::seeded(ROOT).node_id(),
            rows,
            own: Some(key(OWN)),
            locks: Some(Locks::Passphrase),
            now: AT,
        }
        .write(&mut err)
        .unwrap();
        String::from_utf8(err).unwrap()
    };
    let long = screen(Making::Finished, &Suggested::of(&own_name), &rows);
    crate::screen::law::holds(&long).unwrap();
    assert_eq!(
        long,
        format!(
            "Finished your root and\n\
             invited {tv_name}.\n\
             This machine is\n\
             me/{own_name}, named from\n\
             its hostname.\n\
             \n\
             your root        on this machine\n\
             \x20 key            root:{root}\n\
             \x20 lock           passphrase\n\
             \n\
             devices\n\
             \x20 me/{own_name}\n\
             \x20   this machine, for 2h\n\
             \x20 me/{tv_name}\n\
             \x20   can join until {until}\n\
             \n\
             Back up your root now, to a drive off this disk:\n\
             \x20 swoosh root backup <dir>\n",
            root = TestRoot::seeded(ROOT).node_id(),
            until = Date(AT + DAY + 1),
        )
    );

    // The source line claims the hostname only for the name the hostname gave.
    let named_as = |label: &str, named: &Suggested| {
        let rows = [member(&signed(OWN, label, NINETY, &[AT + DAY + 1]))];
        let screen = screen(Making::Made, named, &rows);
        screen
            .lines()
            .find(|line| line.starts_with("This machine is"))
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        named_as("this", &Suggested::of("")),
        "This machine is me/this, because its hostname gives no name."
    );
    assert_eq!(
        named_as("desk", &Suggested::of("desk.local")),
        "This machine is me/desk, named from its hostname."
    );
    assert_eq!(
        named_as("desk-2", &Suggested::of("desk.local")),
        "This machine is me/desk-2."
    );
    assert_eq!(
        named_as("this", &Suggested::of("desk.local")),
        "This machine is me/this."
    );
}

#[tokio::test]
async fn invite_stdout_is_only_the_invite() {
    let home = scratch("stdout");
    holds(
        &home,
        &[live(OWN, "desk"), due(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = add_tv(&home).await;
    let printed = ran.invite();
    assert_eq!(ran.out, format!("{printed}\n"));
    assert!(
        ran.err.contains(
            "me/tv will be one of your own devices.\nIt reaches everything your devices serve.\n"
        ),
        "{}",
        ran.err
    );
}

// --- the root, presented and kept ---

#[tokio::test]
async fn a_sealed_root_prompts_exactly_once_per_verb() {
    let home = scratch("once");
    holds(
        &home,
        &[live(OWN, "desk"), due(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = add_tv(&home).await;
    assert_eq!(ran.prompts, 1, "one prompt, the cut included");
}

#[tokio::test]
async fn a_presented_root_leaves_no_root_record_here() {
    let home = scratch("presented");
    let own = live(OWN, "desk");
    device_of(&home, &own).await;
    let state = records(1, &[own], Vec::new());
    held(&home, &state);
    let dir = home.dir().with_extension("copy");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, &state);
    let dir_text = dir.to_str().unwrap().to_owned();
    let ran = invite(&home, &["tv", &node(TV).to_string(), "--root", &dir_text]).await;
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert!(!home.root_key().exists(), "no root.key here");
    assert!(home.devices().is_file(), "the cut is kept here");
}

#[tokio::test]
async fn a_root_act_folds_its_own_cut_here() {
    let home = scratch("folds");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    add_tv(&home).await;
    let update = swoosh::roster::held(&home, TestRoot::seeded(ROOT).verify_key()).unwrap();
    assert!(
        update.members().iter().any(|member| member.node == key(TV)),
        "the new device is in the update this machine holds"
    );
}

#[tokio::test]
async fn a_failed_invite_writes_nothing() {
    let home = scratch("failed");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let before = snapshot(home.dir());
    let ran = invite(&home, &["tablet", &node(LAPTOP).to_string()]).await;
    refused_before_writing(&ran, "is already your device me/laptop", &home, &before);
}

// --- the device's side: joining what `invite` prints ---

#[derive(Debug, Parser)]
struct JoinCli {
    #[command(flatten)]
    join: crate::commands::join::JoinCmd,
}

/// A fresh home holding the key `seed`, plain: another machine than the one where the root is kept.
fn machine(tag: &str, seed: u8) -> Home {
    let home = scratch(tag);
    std::fs::remove_file(home.key()).unwrap();
    let mut bytes = TestNode::seeded(seed).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut bytes), Protection::Plain)
        .unwrap();
    home
}

/// `swoosh join` on `home`, with `invite` on stdin; what it printed on stderr.
async fn join(home: &Home, invite: &str) -> eyre::Result<String> {
    let cmd = JoinCli::try_parse_from(["join"]).unwrap().join;
    let stdin = format!("{invite}\n");
    let mut err = Vec::new();
    cmd.admit(
        home,
        crate::commands::join::Io {
            input: stdin.as_bytes(),
            input_terminal: false,
            prompt: &Counting::refusing(),
            hostname: "laptop",
            now: SystemTime::now(),
            err: &mut err,
        },
    )
    .await?;
    Ok(String::from_utf8(err).unwrap())
}

/// When `home`'s device standing ends, in unix seconds, if it is a device.
async fn device_until(home: &Home) -> Option<u64> {
    match swoosh::standing::Standing::read(home).await.unwrap() {
        swoosh::standing::Standing::Device { until, .. } => Some(
            until
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        ),
        _ => None,
    }
}

#[tokio::test]
async fn a_lapsed_offline_device_renews_by_joining_the_printed_invite() {
    let home = scratch("lapsed-join-root");
    let laptop = lapsed(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    // The device, down while its standing ended: it holds the lapsed standing, which no device of the root
    // admits, so it cannot pull the renewal.
    let device = machine("lapsed-join-device", LAPTOP);
    device_of(&device, &laptop).await;
    assert_eq!(device_until(&device).await, Some(laptop.until));

    let ran = invite(&home, &["laptop"]).await;
    let printed = ran.invite();
    join(&device, &printed.to_string()).await.unwrap();
    let until = device_until(&device).await.expect("still a device");
    assert!(
        until > now(),
        "the device runs again, from the printed line"
    );
    assert_eq!(until, row_of(&kept(&home).await, "laptop").until);
}

#[tokio::test]
async fn a_machine_that_left_just_after_joining_rejoins_by_renew() {
    let home = scratch("left-rejoin-root");
    let laptop = fresh(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    let device = machine("left-rejoin-device", LAPTOP);
    let first = Invite::bound(node(OWN), name("laptop"), laptop.standing.clone());
    join(&device, &first.to_string()).await.unwrap();

    // It leaves an hour after joining.
    let cmd = LeaveCli::try_parse_from(["leave"]).unwrap().leave;
    cmd.leave(
        &device,
        &mut Counting::refusing(),
        SystemTime::now(),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .await
    .unwrap();
    assert_eq!(device_until(&device).await, None);

    // A renewal under a day signs nothing and prints the stored standing, which it joins again.
    let ran = invite(&home, &["laptop"]).await;
    assert_eq!(ran.prompts, 0);
    assert!(
        ran.err
            .contains("If it left or its date passed, paste the invite into swoosh join on it."),
        "{}",
        ran.err
    );
    join(&device, &ran.invite().to_string()).await.unwrap();
    assert_eq!(device_until(&device).await, Some(laptop.until));
}

#[derive(Debug, Parser)]
struct LeaveCli {
    #[command(flatten)]
    leave: crate::commands::leave::LeaveCmd,
}

#[tokio::test]
async fn every_making_verb_prints_only_its_artifact_on_stdout() {
    // `invite <name> <key>`: the invite.
    let home = scratch("artifacts");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let ran = add_tv(&home).await;
    let printed = ran.invite();
    assert_eq!(ran.out, format!("{printed}\n"));
    assert!(!ran.err.is_empty(), "the lines about it go to stderr");

    // `key`: the key.
    let home = machine("artifacts-status", TV);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    crate::commands::key::KeyCmd {}
        .show(&home, swoosh::touch::TouchHere::Here, &mut out, &mut err)
        .await
        .unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), format!("{}\n", node(TV)));

    // `leave --new-key`: the new key.
    let cmd = LeaveCli::try_parse_from(["leave", "--new-key"])
        .unwrap()
        .leave;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    cmd.leave(
        &home,
        &mut Counting::refusing(),
        SystemTime::now(),
        &mut out,
        &mut err,
    )
    .await
    .unwrap();
    let key = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home));
    assert_eq!(String::from_utf8(out).unwrap(), format!("{key}\n"));
    assert!(!err.is_empty(), "the lines about it go to stderr");
}

/// Every name a home may hold: the paths of the home's layout, with the marker that keeps `machine/` out of
/// backups on platforms other than macOS.
const RULED: &[&str] = &[
    "machine/",
    "machine/key",
    "machine/CACHEDIR.TAG",
    "root.key",
    "root.pub",
    "key.cert",
    "devices",
    "devices.conflict",
    "synced",
    "invited-by",
    "revoked",
    "revoked.written",
    "links",
    "contacts.toml",
    "serve.toml",
    "home.lock",
    "serve.lock",
    "known_hosts",
];

/// What `home` holds, by name: each entry of the home, a directory with a `/`, and each entry of `machine/`
/// under it.
fn names_in(home: &Home) -> Vec<String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(home.dir()).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().unwrap().is_dir() {
            names.push(format!("{name}/"));
        } else {
            names.push(name);
        }
    }
    for entry in std::fs::read_dir(home.machine()).unwrap() {
        names.push(format!(
            "machine/{}",
            entry.unwrap().file_name().to_string_lossy()
        ));
    }
    names.sort();
    names
}

#[tokio::test]
async fn a_fresh_home_has_only_the_ruled_names() {
    let home = scratch("ruled-names-root");
    let ran = invite(&home, &["laptop", &node(LAPTOP).to_string()]).await;
    let printed = ran.invite();
    let device = machine("ruled-names-device", LAPTOP);
    join(&device, &printed.to_string()).await.unwrap();

    for (after, home) in [("invite", &home), ("join", &device)] {
        let names = names_in(home);
        for name in &names {
            assert!(
                RULED.contains(&name.as_str()),
                "after {after}, the home holds {name}: {names:?}"
            );
        }
        for name in ["machine/key", "root.pub", "key.cert"] {
            assert!(
                names.contains(&name.to_owned()),
                "after {after}, the home holds {name}: {names:?}"
            );
        }
    }
    assert!(
        names_in(&device).contains(&"invited-by".to_owned()),
        "a joined device holds the machine to ask first, until its first sync"
    );
}

// --- the root: its key, and the last list it signed beside it ---

/// The names `dir` holds, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// The list at `path`, as `ROOT` signed it.
fn list_at(path: &Path) -> RosterDoc {
    swoosh::roster::verify(
        &std::fs::read(path).unwrap(),
        TestRoot::seeded(ROOT).verify_key(),
    )
    .unwrap()
}

#[tokio::test]
async fn a_root_on_this_machine_is_root_key_beside_devices() {
    let home = scratch("root-beside-devices");
    let ran = invite(&home, &["laptop", &node(LAPTOP).to_string()]).await;
    let _ = ran.invite();
    let names = names_in(&home);
    assert!(
        names.contains(&"root.key".to_owned()) && names.contains(&"devices".to_owned()),
        "the root is root.key beside devices, at the top: {names:?}"
    );
    assert!(
        names
            .iter()
            .all(|name| !name.ends_with('/') || name == "machine/"),
        "no directory but machine/: {names:?}"
    );
    let root = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::root(&home));
    let list = swoosh::roster::held(&home, root.verify_key().unwrap()).unwrap();
    assert_eq!(
        list.epoch(),
        Epoch(2),
        "the mint's list, then the invite's cut"
    );
    assert!(
        list.members()
            .iter()
            .any(|member| member.node == key(LAPTOP)),
        "devices is the last list the root signed"
    );
}

#[tokio::test]
async fn a_copy_is_a_directory_of_two_files() {
    let home = scratch("copy-two-files");
    let own = live(OWN, "desk");
    device_of(&home, &own).await;
    held(&home, &records(3, core::slice::from_ref(&own), Vec::new()));
    // The copy signed list 5, which this machine has not seen.
    let laptop = live(LAPTOP, "laptop");
    let dir = copy_beside(&home, &records(5, &[own, laptop], Vec::new()));
    assert_eq!(listing(Path::new(&dir)), ["devices", "root.key"]);

    let ran = invite(&home, &["tv", &node(TV).to_string(), "--root", &dir]).await;
    let _ = ran.invite();
    let cut = list_at(&Path::new(&dir).join("devices"));
    assert_eq!(cut.epoch(), Epoch(6), "read from the list beside the key");
    assert!(
        cut.members()
            .iter()
            .any(|member| member.node == key(LAPTOP)),
        "carrying what the copy's list carries"
    );
    assert_eq!(
        listing(Path::new(&dir)),
        ["devices", "root.key"],
        "the copy still holds those two files and nothing else"
    );
    assert_eq!(
        kept_list(&home).epoch(),
        Epoch(6),
        "and this machine took the cut"
    );
}

#[tokio::test]
async fn seeded_survives_a_bring_forward() {
    let home = scratch("seeded-forward");
    let own = live(OWN, "desk");
    device_of(&home, &own).await;
    // Another copy added me/ci with a key it made, so its invite carried the key; ci is in the last half
    // of its standing. This copy's list is older, and has no row for it.
    let ci = carrying(due(CI, "ci"));
    held(&home, &records(2, &[own.clone(), ci.clone()], Vec::new()));
    let dir = copy_beside(&home, &records(1, &[own], Vec::new()));

    let ran = invite(&home, &["--root", &dir]).await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    assert_eq!(
        ran.out, "",
        "a key that came in its invite never renews on its own"
    );

    let ran = invite(&home, &["tv", &node(TV).to_string(), "--root", &dir]).await;
    let _ = ran.invite();
    let cut = list_at(&Path::new(&dir).join("devices"));
    let carried = cut
        .members()
        .iter()
        .find(|member| member.node == key(CI))
        .unwrap();
    assert_eq!(
        carried.invite_until, ci.invite_until,
        "still came with its key"
    );
    assert_eq!(carried.until, ci.until, "and was not renewed");
}

/// An act that cuts on the root kept here, with this machine's key revoked by the list held here, goes on:
/// it warns before the prompt, cuts its own change, and signs no row for this machine. Red when the act
/// signs this machine a row, refuses, or says nothing.
#[tokio::test]
async fn a_cutting_act_with_this_machines_key_revoked_signs_no_own_row_and_warns() {
    let home = scratch("own-key-revoked");
    holds(
        &home,
        &[revoked(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let ran = add_tv(&home).await;
    let warning = "warning: this machine's key was revoked, so your devices no longer admit it\n  Your root \
                   still works here.";
    assert!(
        ran.tape.at(warning) < ran.tape.at("<prompt>"),
        "{}",
        ran.err
    );
    let list = kept_list(&home);
    assert!(list.members().iter().any(|member| member.node == key(TV)));
    assert!(
        !list.members().iter().any(|member| member.node == key(OWN)),
        "no row for a revoked key"
    );
    assert!(list.is_revoked_key(&key(OWN)));
}

/// A named `invite` of a device that needs no renewal still signs, when the root kept here lists no live
/// row for this machine: it carries one. Red when it takes the "needs no renewal" exit.
#[tokio::test]
async fn a_named_invite_with_nothing_due_carries_a_missing_own_row() {
    let home = scratch("own-row-missing");
    // me/laptop was renewed an hour ago: a renewal of it by name signs nothing on its own.
    let laptop = fresh(LAPTOP, "laptop");
    holds(&home, &[live(OWN, "desk"), laptop.clone()], Vec::new()).await;
    held(&home, &records(2, &[laptop], Vec::new()));
    let ran = invite(&home, &["laptop"]).await;
    assert!(ran.result.is_ok(), "{:?}: {}", ran.result, ran.err);
    assert_eq!(ran.prompts, 1, "it signs");
    let list = kept_list(&home);
    let own = list
        .members()
        .iter()
        .find(|member| member.node == key(OWN))
        .expect("a row for this machine");
    assert!(own.until > now());
}
