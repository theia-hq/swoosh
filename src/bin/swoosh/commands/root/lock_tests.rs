//! `swoosh root lock [<method>] [<dir>]`: the root's locks, shown with nothing asked or written, and changed on
//! this machine or in a copy, and nothing else.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use keystore::{KeyFile, Stored, Unlock};
use swoosh::home::Home;
use swoosh::testkit::Counting;

use super::RootLockCmd;
use crate::commands::invite::invite_tests::{
    LAPTOP, OWN, PASS, ROOT, copy, device_of, holds, live, records, scratch, snapshot,
};

/// A new passphrase the minimum takes.
const FRESH: &str = "a fresh root passphrase";

/// Run `swoosh root lock passphrase [<dir>]` on `home`: the result, and stderr. A change prints nothing on
/// stdout, which is the read's.
async fn root_lock(
    home: &Home,
    dir: Option<&Path>,
    prompt: &mut Counting,
) -> (eyre::Result<()>, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = RootLockCmd {
        first: Some(super::First::Method(keystore::Method::Passphrase)),
        dir: dir.map(Path::to_path_buf),
        remove: false,
    }
    .lock(home, prompt, &mut out, &mut err)
    .await;
    assert!(out.is_empty(), "a change prints nothing on stdout");
    (result, String::from_utf8(err).unwrap())
}

/// Run `swoosh root lock <args>` on `home` with `prompt`: the result, stdout and stderr.
async fn show(
    home: &Home,
    args: &[&str],
    prompt: &mut Counting,
) -> (eyre::Result<()>, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = parse(args)
        .unwrap()
        .lock(home, prompt, &mut out, &mut err)
        .await;
    (
        result,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// Every file under `home` but `home.lock`, which taking the lock makes the first time.
fn content(home: &Home) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = snapshot(home.dir());
    files.remove(&home.home_lock());
    files
}

/// Whether the root key at `path`, a `root.key`, opens under `passphrase`.
fn opens(path: &Path, passphrase: &str) -> bool {
    let file = swoosh::key_file::KeyFile::copy(path.parent().unwrap());
    let Some(Stored::Locked(locked)) = file.load().unwrap() else {
        panic!("a sealed root key");
    };
    let passphrase =
        keystore::Passphrase::try_from(zeroize::Zeroizing::new(passphrase.to_owned())).unwrap();
    file.unlock(&locked, Unlock::Passphrase(&passphrase))
        .is_ok()
}

/// A copy of `ROOT` beside `home`.
fn stick(home: &Home) -> PathBuf {
    let dir = home.dir().with_extension("stick");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, &records(1, &[live(OWN, "desk")], Vec::new()));
    dir
}

/// Only `root.key` changes: the list beside it, and its number, stay. Red when it commits a cut.
#[tokio::test]
async fn root_lock_rewrites_only_the_root_key_and_cuts_nothing() {
    let home = scratch("root-lock-home");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let mut before = content(&home);
    let mut prompt = Counting::new([PASS, FRESH]);
    let (result, err) = root_lock(&home, None, &mut prompt).await;
    result.unwrap();
    assert_eq!(prompt.events(), 2, "the current one, then the new one");
    assert_eq!(
        err,
        "Changed your root's passphrase on this machine.\nOther copies keep the old one.\n"
    );
    assert!(opens(&home.root_key(), FRESH));
    let mut after = content(&home);
    before.remove(&home.root_key());
    after.remove(&home.root_key());
    assert!(after == before, "nothing but root.key changed");
}

/// `root lock <dir>` changes the copy, and leaves the root on this machine as it was. Red when it changes
/// this machine's.
#[tokio::test]
async fn root_lock_in_a_dir_changes_the_copy() {
    let home = scratch("root-lock-dir");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    let kept = std::fs::read(home.root_key()).unwrap();
    let (result, err) = root_lock(&home, Some(&dir), &mut Counting::new([PASS, FRESH])).await;
    result.unwrap();
    assert_eq!(
        err,
        format!(
            "Changed your root's passphrase in:\n  {}\nOther copies keep the old one.\n",
            dir.display()
        )
    );
    assert!(opens(&dir.join("root.key"), FRESH));
    assert_eq!(std::fs::read(home.root_key()).unwrap(), kept);
}

/// The read's every state, byte for byte, through the screen law: the root kept here and a copy, on a build
/// with and without an enclave. Every step it prints parses to a change, never to the read, on this build.
/// Red when a byte moves off the ruled words, or a step names the read or a method this build lacks.
#[test]
fn the_read_shows_each_state_and_every_step_is_a_change() {
    use keystore::Health::{Dead, Live, Unchecked};
    use swoosh::identity::Locks;

    use super::Place;
    use crate::commands::lock::Enclave::{self, Absent, Here};

    let copy = || Place::Copy {
        row: "./backups".to_owned(),
        typed: "./backups".to_owned(),
    };
    let off = "  touch-id     off   a touch on this Mac's sensor; opens on this Mac only\n";
    let on = |state: &str| format!("  touch-id     on    {state}\n");
    let passphrase = "  passphrase   on    typed at each use; a copy opens on any machine\n";
    let screen = |title: &str, touch_id: &str, steps: &str| {
        format!("{title}\n\nlocks\n{touch_id}{passphrase}\n{steps}")
    };
    let change = "To change the passphrase:\n  swoosh root lock passphrase\n";
    let take_off =
        format!("To take Touch ID off:\n  swoosh root lock touch-id --remove\n\n{change}");
    let a_passphrase = "Your root opens with a passphrase.";
    let cases: Vec<(Locks, Place, Enclave, String)> = vec![
        (
            Locks::Passphrase,
            Place::Kept,
            Here,
            screen(
                a_passphrase,
                off,
                &format!(
                    "To add Touch ID beside the passphrase:\n  swoosh root lock touch-id\n\n{change}"
                ),
            ),
        ),
        (
            Locks::Passphrase,
            copy(),
            Here,
            screen(
                "The copy's key file says it opens with a passphrase.\n  copy   ./backups",
                off,
                "To add Touch ID beside the passphrase:\n  swoosh root lock touch-id ./backups\n\n\
                 To change the passphrase:\n  swoosh root lock passphrase ./backups\n",
            ),
        ),
        (
            Locks::Passphrase,
            Place::Kept,
            Absent,
            screen(a_passphrase, "", change),
        ),
        (
            Locks::Both(Some(Live)),
            Place::Kept,
            Here,
            screen(
                "Your root opens with Touch ID or a passphrase.",
                &on("a touch on this Mac's sensor; opens on this Mac only"),
                &take_off,
            ),
        ),
        (
            Locks::Both(Some(Dead)),
            Place::Kept,
            Here,
            screen(
                a_passphrase,
                &on("does not open on this Mac now"),
                &take_off,
            ),
        ),
        (
            Locks::Both(Some(Unchecked)),
            Place::Kept,
            Here,
            screen(a_passphrase, &on("cannot be checked now"), &take_off),
        ),
        (
            Locks::Both(None),
            copy(),
            Here,
            screen(
                "The copy's key file says it opens with a passphrase.\n  copy   ./backups",
                &on("opens only on the Mac that set it"),
                "To change the passphrase:\n  swoosh root lock passphrase ./backups\n",
            ),
        ),
        (
            Locks::Both(Some(Live)),
            Place::Kept,
            Absent,
            screen(
                a_passphrase,
                &on("opens only on the Mac that set it"),
                change,
            ),
        ),
    ];
    for (locks, place, enclave, expected) in &cases {
        let mut out = Vec::new();
        super::read(*locks, place, *enclave)
            .write(&mut out)
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            *expected,
            "{locks:?} {enclave:?}"
        );
    }

    let healths = [Some(Live), Some(Dead), Some(Unchecked), None];
    let every = [Locks::None, Locks::Passphrase]
        .into_iter()
        .chain(healths.into_iter().map(Locks::TouchId))
        .chain(healths.into_iter().map(Locks::Both));
    for locks in every {
        for enclave in [Here, Absent] {
            for place in [Place::Kept, copy()] {
                let mut out = Vec::new();
                super::read(locks, &place, enclave).write(&mut out).unwrap();
                let out = String::from_utf8(out).unwrap();
                let commands: Vec<_> = out
                    .lines()
                    .filter_map(|line| line.strip_prefix("  swoosh "))
                    .collect();
                assert!(!commands.is_empty(), "{out}");
                if enclave == Absent {
                    assert!(!commands.iter().any(|c| c.contains("touch-id")), "{out}");
                } else if !cfg!(target_os = "macos") {
                    continue;
                }
                for command in commands {
                    let words: Vec<&str> = command.split(' ').collect();
                    let [root, lock, args @ ..] = words.as_slice() else {
                        panic!("{command}");
                    };
                    assert_eq!([*root, *lock], ["root", "lock"], "{command}");
                    let cmd = parse(args).unwrap();
                    assert!(
                        matches!(cmd.target(), Ok(super::Act::Change(..))),
                        "{command}"
                    );
                }
            }
        }
    }
}

/// Bare `root lock` and `root lock <dir>` show the locks of the root kept here and of the copy, on stdout,
/// and ask, touch and write nothing: no prompt, no `home.lock`, every byte of the home and the copy as it was.
/// The home itself named reads the root kept here. Red when a read prompts, touches or writes, or a read of
/// the copy shows the root kept here.
#[tokio::test]
async fn bare_root_lock_reads_and_asks_nothing() {
    let home = scratch("root-lock-read");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    with_touch_id(&dir.join("root.key"));
    let _ = std::fs::remove_file(home.home_lock());
    let (here, copied) = (snapshot(home.dir()), snapshot(&dir));
    let mut prompt = Counting::refusing().at_this_mac(keystore::Health::Live);
    let kept = "Your root opens with a passphrase.\n\nlocks\n";
    for args in [Vec::new(), vec![home.dir().to_str().unwrap()]] {
        let (result, out, err) = show(&home, &args, &mut prompt).await;
        result.unwrap();
        assert!(out.starts_with(kept), "{args:?}: {out}");
        assert_eq!(err, "");
    }
    let (result, out, _) = show(&home, &[dir.to_str().unwrap()], &mut prompt).await;
    result.unwrap();
    // A build with no enclave cannot read Touch ID, so there the copy reads as opening with a passphrase.
    let opens_with = if cfg!(target_os = "macos") {
        "Touch ID or a passphrase"
    } else {
        "a passphrase"
    };
    assert!(
        out.starts_with(&format!(
            "The copy's key file says it opens with {opens_with}.\n{}\n\nlocks\n",
            copy_row(&dir)
        )),
        "{out}"
    );
    assert!(
        out.ends_with(&format!(
            "  swoosh root lock passphrase {}\n",
            swoosh::escape::command_path(&dir)
        )),
        "{out}"
    );
    assert_eq!(prompt.events(), 0);
    assert!(prompt.touches().is_empty());
    assert!(prompt.said().is_empty());
    assert!(snapshot(home.dir()) == here, "nothing written here");
    assert!(snapshot(&dir) == copied, "nothing written in the copy");
}

/// The read runs the checks a change runs on where the root is, so it refuses these as a change does, in the
/// same words, before anything is asked: no root here, a root kept elsewhere, no copy in the directory, another
/// root's copy, and a root revoked here. Red when a foreign or revoked root is shown, or the read words a refusal its own way.
#[tokio::test]
async fn the_read_refuses_what_a_change_refuses() {
    let none = scratch("root-lock-read-none");
    let device = scratch("root-lock-read-device");
    device_of(&device, &live(OWN, "desk")).await;
    let missing = none.dir().with_extension("missing");
    let other = scratch("root-lock-read-other");
    holds(&other, &[live(OWN, "desk")], Vec::new()).await;
    let foreign = other.dir().with_extension("foreign");
    let _ = std::fs::remove_dir_all(&foreign);
    swoosh::config::create_store_dir(&foreign).unwrap();
    let passphrase =
        keystore::Passphrase::try_from(zeroize::Zeroizing::new(PASS.to_owned())).unwrap();
    let mut seed = swoosh::testkit::TestRoot::seeded(0x22).seed();
    KeyFile::strict(foreign.join("root.key"))
        .write(
            &keystore::Secret::take(&mut seed),
            keystore::Protection::Passphrase(&passphrase),
        )
        .unwrap();
    let revoked = scratch("root-lock-read-revoked");
    let latched = stick(&revoked);
    swoosh::revoked::add(
        &swoosh::testkit::lock(),
        &revoked,
        [nauthy::Revocation::Key(
            swoosh::testkit::TestRoot::seeded(ROOT).verify_key(),
        )],
    )
    .unwrap();
    let cases: [(&Home, Option<&Path>, Option<&str>); 5] = [
        (
            &none,
            None,
            Some(
                "this machine holds no root\n  Your first invite makes one:\n    swoosh invite <name> <key>",
            ),
        ),
        (
            &device,
            None,
            Some(
                "your root is not on this machine\n  To change the passphrase in a copy:\n    \
                 swoosh root lock passphrase <dir>",
            ),
        ),
        (&none, Some(&missing), None),
        (&other, Some(&foreign), None),
        (&revoked, Some(&latched), None),
    ];
    for (home, dir, words) in cases {
        let dir = dir.map(|dir| dir.to_str().unwrap());
        let mut prompt = Counting::refusing();
        let (read, out, _) = show(home, &dir.into_iter().collect::<Vec<_>>(), &mut prompt).await;
        let change = ["passphrase"].into_iter().chain(dir).collect::<Vec<_>>();
        let (changed, _, _) = show(home, &change, &mut prompt).await;
        let refused = format!("{:#}", read.unwrap_err());
        assert_eq!(refused, format!("{:#}", changed.unwrap_err()), "{dir:?}");
        assert_eq!(out, "", "{refused}");
        assert_eq!(prompt.events(), 0, "{refused}");
        if let Some(words) = words {
            assert_eq!(refused, words);
            crate::screen::law::holds(&format!("error: {refused}")).unwrap();
        }
    }
}

/// A machine that trusts no root may change a copy's passphrase: nothing is cut. Red when it refuses.
#[tokio::test]
async fn an_unpinned_machine_may_lock_a_presented_copy() {
    let home = scratch("root-lock-unpinned");
    let dir = stick(&home);
    root_lock(&home, Some(&dir), &mut Counting::new([PASS, FRESH]))
        .await
        .0
        .unwrap();
    assert!(opens(&dir.join("root.key"), FRESH));
}

/// A root passphrase under the minimum is refused at the mint and at `root lock`, and nothing is written:
/// the home and the copy are byte for byte as they were. Red when it is accepted, or the prompt moves after
/// a write.
#[tokio::test]
async fn a_root_passphrase_below_the_minimum_is_refused() {
    let short = ["fourteen chars", "fourteen chars", "fourteen chars"];

    // At the mint.
    let home = scratch("root-short-mint");
    let before = content(&home);
    let refused = swoosh::root::Root::mint_to(
        &home,
        &mut Counting::new(short),
        &swoosh::names::Suggested::read(),
        &mut None,
        &mut Vec::new(),
    )
    .await
    .expect_err("a short root passphrase");
    assert_eq!(refused.to_string(), swoosh::passphrase::TOO_SHORT_LAST);
    assert!(content(&home) == before, "no root made");

    // At `root lock`, here and in a copy.
    let home = scratch("root-short-lock");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    let (here, copied) = (content(&home), snapshot(&dir));
    for at in [None, Some(dir.as_path())] {
        let mut prompt = Counting::new([PASS, short[0], short[1], short[2]]);
        let (result, _) = root_lock(&home, at, &mut prompt).await;
        assert_eq!(
            format!("{:#}", result.unwrap_err()),
            swoosh::passphrase::TOO_SHORT_LAST
        );
    }
    assert!(content(&home) == here);
    assert!(snapshot(&dir) == copied);
}

/// An act that cuts nothing dials nobody: `root backup <dir>` and `root lock` take no dial at all, and leave
/// no trace of a sync. Red when either syncs as a cutting act's `present` does.
#[tokio::test]
async fn a_non_cutting_act_never_syncs() {
    let home = scratch("root-no-sync");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    let dir = home.dir().with_extension("backup");
    let _ = std::fs::remove_dir_all(&dir);
    super::super::backup::BackupCmd { dir }
        .backup(&home, &mut Vec::new())
        .await
        .unwrap();
    root_lock(&home, None, &mut Counting::new([PASS, FRESH]))
        .await
        .0
        .unwrap();
    assert!(!home.synced().exists(), "no exchange ran");
}

/// `root lock <dir>` where `<dir>` is the home itself changes the root kept here, as `root lock` does: under
/// `home.lock`, and said as "on this machine". Red when the home is treated as a copy.
#[tokio::test]
async fn root_lock_in_the_home_itself_is_root_lock() {
    let home = scratch("root-lock-home-dir");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let (result, err) = root_lock(&home, Some(home.dir()), &mut Counting::new([PASS, FRESH])).await;
    result.unwrap();
    assert_eq!(
        err,
        "Changed your root's passphrase on this machine.\nOther copies keep the old one.\n"
    );
    assert!(opens(&home.root_key(), FRESH));
}

/// Parse `swoosh root lock <args>`.
fn parse(args: &[&str]) -> Result<RootLockCmd, clap::Error> {
    use clap::Parser as _;

    let cli = crate::Cli::try_parse_from(["swoosh", "root", "lock"].iter().chain(args).copied())?;
    match cli.command {
        Some(crate::Command::Root(crate::commands::root::RootCmd::Lock(cmd))) => Ok(cmd),
        other => panic!("not root lock: {other:?}"),
    }
}

/// Run `swoosh root lock touch-id [<dir>] [--remove]` on `home` with `prompt`: the result, and stderr. Built
/// as the parser would build it rather than parsed, so it runs on every build: `touch-id` is a value on a
/// macOS build only, and what it runs ([`swoosh::root::lock_touch_id`]) is the same everywhere.
async fn run(
    home: &Home,
    dir: Option<&Path>,
    remove: bool,
    prompt: &mut Counting,
) -> (eyre::Result<()>, String) {
    let mut err = Vec::new();
    let result = RootLockCmd {
        first: Some(super::First::Method(keystore::Method::TouchId)),
        dir: dir.map(Path::to_path_buf),
        remove,
    }
    .lock(home, prompt, &mut Vec::new(), &mut err)
    .await;
    (result, String::from_utf8(err).unwrap())
}

/// The root at `path` under its passphrase and a `touch-id` lock.
fn with_touch_id(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(
        path,
        swoosh::testkit::touch_id::ROOT_PASSPHRASE_AND_TOUCH_ID,
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The methods of the root key's locks at `path`.
fn locks(path: &Path) -> Vec<keystore::Method> {
    let Some(Stored::Locked(locked)) = KeyFile::strict(path).load().unwrap() else {
        panic!("a sealed root key");
    };
    locked.methods().collect()
}

/// A prompt at this Mac that answers the passphrase, and whose touch proves the new lock.
fn at_this_mac(touched: swoosh::touch::Touched) -> Counting {
    Counting::new([PASS])
        .at_this_mac(keystore::Health::Live)
        .touching([touched])
}

/// `root lock --remove` names no lock to take off: clap's own usage error, exit 2, as `lock`'s is. `root lock
/// passphrase --remove` is the passphrase, which a root always keeps: a usage error, before anything is read.
#[test]
fn root_lock_remove_of_the_passphrase_is_a_usage_error() {
    let refused = parse(&["--remove"]).unwrap_err();
    assert_eq!(
        refused.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
    assert_eq!(refused.exit_code(), 2);
    let refused = parse(&["passphrase", "--remove"])
        .unwrap()
        .target()
        .unwrap_err();
    assert_eq!(refused.0, super::KEEPS_PASSPHRASE);
}

/// A word that is no method, and a directory where the method goes, refuse as every refusal does: a head with
/// no word in it, the word on its row, escaped and cut to the row's room, then the fix alone on its line, under
/// `root lock`'s own usage, exit 2. A word with a `/` is a directory, and alone it is the read. Red when clap's
/// `invalid value` frame prints, the word moves into the head, or a long word runs past its row.
#[test]
fn a_word_that_is_no_method_refuses_in_its_row() {
    let printed = |error: clap::Error| {
        assert_eq!(error.exit_code(), 2);
        error.render().to_string()
    };
    let word = |args: &[&str]| {
        printed(crate::parse_from(["swoosh", "root", "lock"].iter().chain(args)).unwrap_err())
    };
    let usage = "\n\nUsage: swoosh root lock ";
    let fix = |row: &str, command: &str| {
        format!(
            "error: not a lock method\n  word   {row}\n  A directory needs a /.\n  Put a / in it:\n    \
             swoosh root lock {command}{usage}"
        )
    };
    let refused = word(&["backups"]);
    assert!(
        refused.starts_with(&fix("backups", "./backups")),
        "{refused}"
    );
    let refused = word(&["back\x1bups"]);
    assert!(
        refused.starts_with(&fix("back\\u{1b}ups", "<dir>")),
        "{refused}"
    );
    let long = "w".repeat(120);
    let refused = word(&[&long]);
    let row = swoosh::escape::peer_cell(&long, swoosh::escape::room("  word   ".len()));
    assert!(row.ends_with(swoosh::escape::CELL_CUT), "{row}");
    assert!(
        refused.starts_with(&fix(&row, &format!("./{long}"))),
        "{refused}"
    );

    let cmd = parse(&["./a", "./b"]).unwrap();
    let refused = printed(crate::usage(
        &["root", "lock"],
        &cmd.target().unwrap_err().0,
    ));
    let method = if cfg!(target_os = "macos") {
        "touch-id"
    } else {
        "passphrase"
    };
    assert!(
        refused.starts_with(&format!(
            "error: not a lock method\n  word   ./a\n  Name the method first:\n    \
             swoosh root lock {method} <dir>{usage}"
        )),
        "{refused}"
    );

    let cmd = parse(&["./backups"]).unwrap();
    assert_eq!(
        cmd.first,
        Some(super::First::Dir(PathBuf::from("./backups")))
    );
}

/// `root lock --help` names `touch-id` as a method on a macOS build only. Red when a build offers a method it
/// does not have.
#[test]
fn root_lock_help_names_touch_id_on_a_mac_only() {
    use clap::CommandFactory as _;

    let mut cli = crate::Cli::command();
    cli.build();
    let help = cli
        .find_subcommand_mut("root")
        .and_then(|root| root.find_subcommand_mut("lock"))
        .unwrap()
        .render_long_help()
        .to_string();
    let line = if cfg!(target_os = "macos") {
        "Passphrase or touch-id to change; a copy's directory to show"
    } else {
        "Passphrase to change; a copy's directory to show"
    };
    assert!(help.contains(line), "{help}");
}

/// On a Mac, `touch-id` is a method, before a directory or alone.
#[cfg(target_os = "macos")]
#[test]
fn touch_id_is_a_method_on_a_mac() {
    let cmd = parse(&["touch-id", "./stick"]).unwrap();
    assert_eq!(
        cmd.target().unwrap(),
        super::Act::Change(keystore::Method::TouchId, Some(Path::new("./stick")))
    );
    let cmd = parse(&["touch-id", "--remove"]).unwrap();
    assert_eq!(
        cmd.target().unwrap(),
        super::Act::Change(keystore::Method::TouchId, None)
    );
}

/// Elsewhere `touch-id` is not a method, and is not taken for a directory either: it says it is macOS only,
/// under `root lock`'s usage, never in clap's `invalid value` frame. Red when it suggests `./touch-id`.
#[cfg(not(target_os = "macos"))]
#[test]
fn touch_id_is_no_method_off_a_mac() {
    let refused = crate::parse_from(["swoosh", "root", "lock", "touch-id"]).unwrap_err();
    assert_eq!(refused.exit_code(), 2);
    let refused = refused.render().to_string();
    assert!(
        refused.starts_with("error: touch-id is a lock on macOS only\n\nUsage: swoosh root lock "),
        "{refused}"
    );
}

/// Where this machine's key opens with `touch-id` too, `root lock touch-id` says the two will share one
/// finger, and that a dialog's words prove nothing, before anything is asked. Red when that line is dropped.
#[tokio::test]
async fn root_lock_touch_id_beside_a_touch_id_key_says_they_share_a_finger() {
    use std::os::unix::fs::PermissionsExt as _;

    let home = scratch("root-lock-touch-id-shared");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    swoosh::identity::make_machine_dir(&home).unwrap();
    std::fs::write(home.key(), swoosh::testkit::touch_id::DEVICE_TOUCH_ID_ALONE).unwrap();
    std::fs::set_permissions(home.key(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut prompt = at_this_mac(swoosh::touch::Touched::Opened(None));
    let (result, _) = run(&home, None, false, &mut prompt).await;
    result.unwrap();
    assert_eq!(
        prompt.warned(),
        [
            swoosh::touch::ROOT_BESIDE_PASSPHRASE,
            swoosh::touch::SHARED_FINGER
        ]
    );
}

/// `root lock touch-id` says what a new fingerprint does, opens with the passphrase, and proves the new lock
/// with one touch beside it. Red when the passphrase lock is dropped.
#[tokio::test]
async fn root_lock_touch_id_adds_it_beside_the_passphrase() {
    let home = scratch("root-lock-touch-id");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let mut prompt = at_this_mac(swoosh::touch::Touched::Opened(None));
    let (result, err) = run(&home, None, false, &mut prompt).await;
    result.unwrap();
    assert_eq!(
        err,
        "added touch-id to your root on this Mac, beside its passphrase.\n"
    );
    assert_eq!(prompt.events(), 1, "the passphrase");
    let [touch] = prompt.touches() else {
        panic!("one touch");
    };
    assert!(matches!(
        touch.act,
        swoosh::touch::TouchAct::BesidePassphrase { .. }
    ));
    assert_eq!(
        touch.reason,
        swoosh::touch::Reason::Change(swoosh::touch::CHECK_ROOT)
    );
    assert_eq!(touch.file.path(), home.root_key());
    assert_eq!(
        prompt.said(),
        [
            swoosh::touch::ROOT_BESIDE_PASSPHRASE,
            "Touch the sensor to add Touch ID…"
        ]
    );
    assert_eq!(
        prompt.warned(),
        [swoosh::touch::ROOT_BESIDE_PASSPHRASE],
        "the notice is a warning, and the wait for the touch is not"
    );
}

/// On a copy, the line names the copy.
#[tokio::test]
async fn root_lock_touch_id_on_a_copy_names_the_copy() {
    let home = scratch("root-lock-touch-id-copy");
    device_of(&home, &live(OWN, "desk")).await;
    let dir = stick(&home);
    let mut prompt = at_this_mac(swoosh::touch::Touched::Opened(None));
    let (result, err) = run(&home, Some(&dir), false, &mut prompt).await;
    result.unwrap();
    assert_eq!(
        err,
        format!(
            "Added touch-id to the copy of your root in:\n  {}\nIt opens on this Mac, beside its passphrase.\n",
            swoosh::escape::EscapedComplete(&dir.to_string_lossy())
        )
    );
    assert_eq!(prompt.touches()[0].file.path(), dir.join("root.key"));
}

/// Refused over ssh on a copy whose folder holds a space and a `~`, the command to run at the Mac names the
/// copy single-quoted, so it runs as pasted. Red when the path prints bare.
#[tokio::test]
async fn root_lock_touch_id_elsewhere_names_a_copy_quoted() {
    let home = scratch("root-lock-touch-id-copy-quoted");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = home.dir().with_extension("Mobile Documents~stick");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, &records(1, &[live(OWN, "desk")], Vec::new()));
    let mut prompt =
        Counting::new([PASS]).here(swoosh::touch::TouchHere::OverSsh("SSH_CONNECTION"));
    let (result, _) = run(&home, Some(&dir), false, &mut prompt).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        format!(
            "Touch ID is set at this Mac's own screen, not over ssh (SSH_CONNECTION is set); run it there: \
             swoosh root lock touch-id '{}'",
            dir.display()
        )
    );
    assert_eq!(prompt.events(), 0);
}

/// Over ssh it is refused before any prompt, and names the variable.
#[tokio::test]
async fn root_lock_touch_id_over_ssh_is_refused_before_any_prompt() {
    let home = scratch("root-lock-touch-id-ssh");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let before = std::fs::read(home.root_key()).unwrap();
    let mut prompt =
        Counting::new([PASS]).here(swoosh::touch::TouchHere::OverSsh("SSH_CONNECTION"));
    let (result, _) = run(&home, None, false, &mut prompt).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        "Touch ID is set at this Mac's own screen, not over ssh (SSH_CONNECTION is set); run it there: \
         swoosh root lock touch-id"
    );
    assert_eq!(prompt.events(), 0);
    assert_eq!(std::fs::read(home.root_key()).unwrap(), before);
}

/// A touch that does not prove the new lock changes nothing, and says so.
#[tokio::test]
async fn root_lock_touch_id_declined_changes_nothing() {
    let home = scratch("root-lock-touch-id-declined");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let mut prompt = at_this_mac(swoosh::touch::Touched::Declined);
    let (result, err) = run(&home, None, false, &mut prompt).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        "Touch ID did not open your root\n  Nothing was changed."
    );
    assert!(err.is_empty());
}

/// A timeout says only that it waited: the write may have finished in the last instant.
#[tokio::test]
async fn root_lock_touch_id_timed_out_never_says_nothing_changed() {
    let home = scratch("root-lock-touch-id-timed-out");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let mut prompt = at_this_mac(swoosh::touch::Touched::TimedOut);
    let (result, _) = run(&home, None, false, &mut prompt).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        swoosh::touch::TIMED_OUT
    );
}

/// `--remove` opens with the passphrase, never a touch, and leaves the passphrase the one lock.
#[tokio::test]
async fn root_lock_touch_id_remove_leaves_the_passphrase() {
    let home = scratch("root-lock-touch-id-remove");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    with_touch_id(&home.root_key());
    let mut prompt = Counting::new([PASS]).at_this_mac(keystore::Health::Live);
    let (result, err) = run(&home, None, true, &mut prompt).await;
    result.unwrap();
    assert_eq!(
        err,
        "removed touch-id from your root, which now opens with its passphrase only.\n"
    );
    assert_eq!(locks(&home.root_key()), [keystore::Method::Passphrase]);
    assert!(prompt.touches().is_empty());
}

/// `--remove` on a root with no `touch-id` asks nothing and changes nothing.
#[tokio::test]
async fn root_lock_touch_id_remove_with_none_asks_nothing() {
    let home = scratch("root-lock-touch-id-remove-none");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let mut prompt = Counting::refusing();
    let (result, err) = run(&home, None, true, &mut prompt).await;
    result.unwrap();
    assert_eq!(err, "your root has no touch-id; nothing was changed.\n");
    assert_eq!(prompt.events(), 0);
}

/// Setting a root's `touch-id` lock that does not open here again says first to check for a fingerprint
/// nobody added, as a warning, before the passphrase is asked. Red when the old lock's health is not read.
#[tokio::test]
async fn root_lock_touch_id_over_a_dead_lock_says_to_check_touch_id_first() {
    let home = scratch("root-lock-touch-id-dead");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    with_touch_id(&home.root_key());
    let mut prompt = Counting::new([swoosh::testkit::touch_id::PASSPHRASE])
        .at_this_mac(keystore::Health::Dead)
        .touching([swoosh::touch::Touched::Opened(None)]);
    let (result, _) = run(&home, None, false, &mut prompt).await;
    result.unwrap();
    assert_eq!(
        prompt.warned(),
        [
            swoosh::touch::ROOT_BESIDE_PASSPHRASE,
            "warning: Touch ID does not open your root on this Mac now\n  \
             The new lock will open with every fingerprint now in Touch ID & Password.\n  \
             If one is not yours, press ctrl-c and remove it first."
        ]
    );
}

/// The read's `copy` row for an ASCII `path`: whole, never cut, beside its label where the row fits 80, else
/// alone on the next line, four in.
fn copy_row(path: &Path) -> String {
    let path = path.display().to_string();
    let row = format!("  copy   {path}");
    if row.len() <= swoosh::escape::LINE_WIDTH {
        return row;
    }
    format!("  copy\n    {path}")
}

/// Three wrong passphrases on a copy end on the copy's final line, its `copy` row naming the typed directory,
/// and change nothing. Red when the line names another key, drops the row, or moves off its words.
#[tokio::test]
async fn root_lock_in_a_dir_with_a_wrong_passphrase_ends_on_the_copys_line() {
    let home = scratch("root-lock-dir-wrong");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    let kept = std::fs::read(dir.join("root.key")).unwrap();
    let wrong = "not the root's passphrase at all";
    let (result, _) = root_lock(&home, Some(&dir), &mut Counting::new([wrong, wrong, wrong])).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        format!(
            "that passphrase does not open the copy\n{}\n  \
             If you are sure it is right, the key file may be damaged.",
            swoosh::escape::typed_path_row("copy", &dir)
        )
    );
    assert_eq!(std::fs::read(dir.join("root.key")).unwrap(), kept);
}

/// A copy whose `root.key` is a link to this machine's own root is refused before anything is asked: a lock
/// change follows the link, so it would change the root kept here while the line said it changed the copy.
/// Red when the root kept here changes, a passphrase is asked, or the line moves off its words.
#[tokio::test]
async fn root_lock_refuses_a_copy_whose_key_file_is_a_link() {
    let home = scratch("root-lock-dir-link");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    std::fs::remove_file(dir.join("root.key")).unwrap();
    std::os::unix::fs::symlink(home.root_key(), dir.join("root.key")).unwrap();
    let kept = std::fs::read(home.root_key()).unwrap();
    let mut prompt = Counting::new([PASS, FRESH]);
    let (result, _) = root_lock(&home, Some(&dir), &mut prompt).await;
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        format!(
            "the copy's key file is a link\n{}\n{}\n  \
             The key file must be the file itself, not a link to it.",
            // One block, at the column the refusal sets its `copy` and `file` rows in.
            swoosh::escape::typed_path_rows(
                "  copy  ".len(),
                &[
                    ("copy", dir.as_path()),
                    ("file", dir.join("root.key").as_path())
                ]
            )
        )
    );
    assert_eq!(prompt.events(), 0);
    assert_eq!(std::fs::read(home.root_key()).unwrap(), kept);
    assert!(opens(&home.root_key(), PASS));
}

/// A copy named that holds no root is refused in a head with no path in it, the directory on a `copy` row,
/// and `root backup` alone under the fix, its directory quoted only when it holds a space. Red when a word
/// moves, the path moves into the head, the command shares a line, or a spaced path prints unquoted.
#[test]
fn root_lock_of_a_dir_with_no_copy_puts_root_backup_alone() {
    use crate::commands::root::root_tests::{PLAIN, SPACED, SPACED_TYPED, refused_with};

    for (dir, typed) in [(SPACED, SPACED_TYPED), (PLAIN, PLAIN)] {
        refused_with(
            swoosh::root::RootLockError::NoCopy { dir: dir.into() },
            &format!("no copy of your root\n  copy  {dir}\n  Make one first:"),
            &format!("    swoosh root backup {typed}"),
        );
    }
}
