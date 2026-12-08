//! `swoosh root backup <dir>`: two files, locked as stored, into a directory of their own.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use swoosh::escape::typed_path_row;
use swoosh::home::Home;

use super::BackupCmd;
use crate::commands::invite::invite_tests::{
    LAPTOP, OWN, PASS, held, holds, live, records, scratch, snapshot,
};

/// Run `swoosh root backup <dir>` on `home`: the result, and stderr.
async fn backup(home: &Home, dir: &Path) -> (eyre::Result<()>, String) {
    let mut err = Vec::new();
    let result = BackupCmd {
        dir: dir.to_path_buf(),
    }
    .backup(home, &mut err)
    .await;
    (result, String::from_utf8(err).unwrap())
}

/// A directory beside `home` that does not exist yet.
fn stick(home: &Home) -> PathBuf {
    let dir = home.dir().with_extension("stick");
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// The names in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// A backup is `root.key` and `devices`, owner-only, in a new owner-only directory, and nothing else. Red
/// when it copies `links`, `root/` or any other file.
#[tokio::test]
async fn root_backup_writes_root_key_and_devices_only() {
    let home = scratch("backup-two");
    holds(
        &home,
        &[live(OWN, "desk"), live(LAPTOP, "laptop")],
        Vec::new(),
    )
    .await;
    std::fs::write(home.links(), "a link").unwrap();
    let dir = stick(&home);
    let (result, err) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(names(&dir), ["devices", "root.key"]);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("root.key")), 0o600);
    assert_eq!(mode(&dir.join("devices")), 0o600);
    assert_eq!(
        std::fs::read(dir.join("devices")).unwrap(),
        std::fs::read(home.devices()).unwrap()
    );
    assert_eq!(err, copied(&dir));
    assert!(home.root_key().exists(), "the root stays on this machine");
}

/// A directory holding anything else is refused and left as it was; one holding a copy of this same root is
/// brought up to date. Red when a backup writes over another directory.
#[tokio::test]
async fn root_backup_refuses_a_directory_that_is_not_empty() {
    let home = scratch("backup-full");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    swoosh::config::create_store_dir(&dir).unwrap();
    std::fs::write(dir.join("notes.txt"), "mine").unwrap();
    let before = snapshot(&dir);
    let (refused, _) = backup(&home, &dir).await;
    assert_eq!(
        format!("{:#}", refused.unwrap_err()),
        format!(
            "that directory is not empty\n{}\n  Name a new directory:\n    swoosh root backup \
             {}/swoosh-root",
            typed_path_row("dir", &dir),
            dir.display()
        )
    );
    assert!(snapshot(&dir) == before, "the directory is left as it was");

    // A copy of this root, behind this machine: brought up to date.
    let dir = stick(&home);
    backup(&home, &dir).await.0.unwrap();
    held(
        &home,
        &records(2, &[live(OWN, "desk"), live(LAPTOP, "laptop")], Vec::new()),
    );
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(
        std::fs::read(dir.join("devices")).unwrap(),
        std::fs::read(home.devices()).unwrap(),
        "the copy's list is this machine's"
    );
}

/// A run killed after `devices` and before `root.key` leaves a directory the next run finishes. Red when
/// that directory is refused as not empty.
#[tokio::test]
async fn root_backup_killed_before_the_key_is_finished_by_running_it_again() {
    let home = scratch("backup-killed");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    swoosh::config::create_store_dir(&dir).unwrap();
    std::fs::copy(home.devices(), dir.join("devices")).unwrap();
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(names(&dir), ["devices", "root.key"]);
}

/// A backup asks for nothing and unlocks nothing: the key is copied as it is stored, byte for byte. Red when
/// the root is presented (a prompt) or sealed again.
#[tokio::test]
async fn root_backup_asks_no_passphrase() {
    let home = scratch("backup-no-prompt");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    // `BackupCmd::backup` takes no prompt: there is no way to ask. The key's bytes show nothing was sealed.
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(home.root_key()).unwrap()
    );
}

/// On a machine with no root, the refusal says a device is replaced, not restored. Red when the generic
/// refusal prints.
#[tokio::test]
async fn root_backup_with_no_root_here_names_invite() {
    let home = scratch("backup-device");
    let (refused, _) = backup(&home, &stick(&home)).await;
    assert_eq!(
        format!("{:#}", refused.unwrap_err()),
        "this machine holds no root, so there is nothing to back up\n  A lost device is replaced, not \
         restored.\n  Invite a new one."
    );

    // On a device of a root kept elsewhere: back it up where it is kept.
    crate::commands::invite::invite_tests::device_of(&home, &live(OWN, "desk")).await;
    let (refused, _) = backup(&home, &stick(&home)).await;
    assert_eq!(
        format!("{:#}", refused.unwrap_err()),
        "your root is not on this machine\n  Back it up on the machine that keeps it."
    );
}

/// A run killed during its first write leaves only its temp: the next run finishes, and removes the temp.
/// Red when a directory of temps is refused as not empty.
#[tokio::test]
async fn root_backup_killed_during_its_first_write_is_finished_by_running_it_again() {
    let home = scratch("backup-killed-first");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    swoosh::config::create_store_dir(&dir).unwrap();
    std::fs::write(dir.join("devices.tmp.1.0"), b"half a list").unwrap();
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(names(&dir), ["devices", "root.key"], "the temp is gone");
}

/// A copy whose `root.key` names this root but is not this machine's key, byte for byte, is replaced, never
/// kept and reported as copied. Red when the header alone decides.
#[tokio::test]
async fn root_backup_replaces_a_copy_key_that_differs() {
    let home = scratch("backup-key-differs");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    backup(&home, &dir).await.0.unwrap();
    // Flip a byte past the header: the header still names the root, and the key no longer opens.
    let mut bytes = std::fs::read(dir.join("root.key")).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(dir.join("root.key"), &bytes).unwrap();
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(home.root_key()).unwrap()
    );
}

/// A copy given its own passphrase with `root lock <dir>` gets this machine's key back at the next backup,
/// and the backup says so on a line of its own. A first backup, and a refresh of a copy that holds this
/// machine's key, say nothing more. Red when the replacement is silent, or said when nothing was replaced.
#[tokio::test]
async fn root_backup_says_when_it_replaced_a_relocked_key() {
    let home = scratch("backup-relocked");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    let copied = copied(&dir);
    let (result, first) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(first, copied, "a first backup replaces nothing");
    let (result, refresh) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(refresh, copied, "the same key is kept");

    swoosh::root::lock(
        &home,
        Some(&dir),
        &mut swoosh::testkit::Counting::new([PASS, "another passphrase for the copy"]),
    )
    .await
    .unwrap();
    let (result, relocked) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(relocked, format!("{copied}{}", replaced(&dir)));
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(home.root_key()).unwrap()
    );
}

/// The lines a backup into `dir` prints: its row as the row cuts it, its command bare, as a scratch path
/// prints.
fn copied(dir: &Path) -> String {
    format!(
        "Copied your root.\n{}\nYour root is still on this machine.\nTo take it off:\n  swoosh root \
         forget {}\n",
        typed_path_row("copy", dir),
        dir.display()
    )
}

/// The lines a backup prints after [`copied`]'s when it replaced the key the copy in `dir` held.
fn replaced(dir: &Path) -> String {
    format!(
        "warning: the copy was locked differently or damaged, so it was replaced\n{}\n  It now opens \
         with your root's passphrase on this machine.\n  If you gave the copy its own passphrase, set it \
         again:\n    swoosh root lock passphrase {}\n",
        typed_path_row("copy", dir),
        dir.display()
    )
}

/// A copy whose key file is damaged past its header gets this machine's key back, and the backup says so on
/// the same line as for a re-locked copy. Red when a damaged key is replaced in silence.
#[tokio::test]
async fn root_backup_says_when_it_replaced_a_damaged_key() {
    let home = scratch("backup-damaged");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    backup(&home, &dir).await.0.unwrap();
    // The last byte is in the sealed body: the header still names this root, so the copy is this root's.
    let mut bytes = std::fs::read(dir.join("root.key")).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(dir.join("root.key"), &bytes).unwrap();
    let (result, err) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(err, format!("{}{}", copied(&dir), replaced(&dir)));
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(home.root_key()).unwrap()
    );
}

/// An empty directory the backup adopts is made owner-only, as one it makes is. Red when its mode is kept.
#[tokio::test]
async fn root_backup_into_an_empty_directory_makes_it_owner_only() {
    let home = scratch("backup-empty-dir");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    backup(&home, &dir).await.0.unwrap();
    assert_eq!(mode(&dir), 0o700);
}

/// A planted pipe named `devices` is refused without blocking: the read checks the file's type first. Red
/// when the read blocks on the pipe.
#[tokio::test]
async fn root_backup_refuses_a_planted_pipe_without_blocking() {
    let home = scratch("backup-fifo");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    swoosh::config::create_store_dir(&dir).unwrap();
    let fifo = std::ffi::CString::new(dir.join("devices").to_str().unwrap()).unwrap();
    // SAFETY: `fifo` is a live NUL-terminated path for the length of the call.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    // On a thread of its own, so a blocking open stalls that thread and never the one that waits here: the
    // wait then runs out and the test fails, rather than hanging with the timer it would wait on.
    let (sent, got) = std::sync::mpsc::channel();
    let (blocked, at) = (home.clone(), dir.clone());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = sent.send(runtime.block_on(backup(&blocked, &at)).0);
    });
    let refused = got
        .recv_timeout(core::time::Duration::from_secs(5))
        .expect("the backup does not block");
    assert!(
        format!("{:#}", refused.unwrap_err()).contains("is not empty"),
        "a pipe is no list"
    );
}

/// A directory that cannot be read says why once. Red when the reason prints twice.
#[tokio::test]
async fn root_backup_into_an_unreadable_directory_says_why_once() {
    let home = scratch("backup-unreadable");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let dir = stick(&home);
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (result, _) = backup(&home, &dir).await;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        format!("{:#}", result.unwrap_err()),
        format!(
            "could not read {}: {}",
            dir.display(),
            std::io::Error::from_raw_os_error(libc::EACCES)
        )
    );
}

/// A home whose own `root.key` is a link to the key file kept elsewhere still backs up: a home's files follow
/// their links, and only a copy's key file is refused as one. Red when the read of the home's key stops
/// following it.
#[tokio::test]
async fn root_backup_follows_a_homes_own_linked_root_key() {
    let home = scratch("backup-linked");
    holds(&home, &[live(OWN, "desk")], Vec::new()).await;
    let kept = home.dir().with_extension("kept");
    let _ = std::fs::remove_dir_all(&kept);
    std::fs::create_dir_all(&kept).unwrap();
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o700)).unwrap();
    let target = kept.join("root.key");
    std::fs::rename(home.root_key(), &target).unwrap();
    std::os::unix::fs::symlink(&target, home.root_key()).unwrap();
    let dir = stick(&home);
    let (result, _) = backup(&home, &dir).await;
    result.unwrap();
    assert_eq!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(&target).unwrap()
    );
    let _ = std::fs::remove_dir_all(&kept);
}

/// A directory that is not empty is refused in a head with no path in it, the directory on a `dir` row, and
/// `root backup` alone under the fix, the new directory quoted only when it holds a space. Red when the path
/// moves into the head, the row takes another label, or the command shares a line.
#[test]
fn root_backup_of_a_full_dir_puts_root_backup_alone() {
    use crate::commands::root::root_tests::{PLAIN, SPACED, refused_with};

    for (dir, typed) in [
        (SPACED, format!("'{SPACED}/swoosh-root'")),
        (PLAIN, format!("{PLAIN}/swoosh-root")),
    ] {
        refused_with(
            swoosh::root::BackupError::NotEmpty { dir: dir.into() },
            &format!("that directory is not empty\n  dir    {dir}\n  Name a new directory:"),
            &format!("    swoosh root backup {typed}"),
        );
    }
}

/// A backup says it copied, the directory on a `copy` row, and puts `root forget` alone under the way to take
/// the root off; a replaced key adds a warning whose head has no path, the row again, and `root lock` alone.
/// Each command quotes a directory with a space and leaves a plain one bare, and the lines hold to the screen
/// law. Red when a word moves, a path moves into a head, a command shares a line, or a spaced directory
/// prints unquoted.
#[test]
fn root_backup_puts_each_command_alone() {
    use swoosh::root::Copied;

    use crate::commands::root::root_tests::{PLAIN, SPACED, SPACED_TYPED};

    for (dir, typed) in [(SPACED, SPACED_TYPED), (PLAIN, PLAIN)] {
        let copied = format!(
            "Copied your root.\n  copy   {dir}\nYour root is still on this machine.\nTo take it off:\n  swoosh \
             root forget {typed}\n"
        );
        for kept in [Copied::New, Copied::Kept] {
            assert_eq!(super::said(Path::new(dir), kept), copied);
        }
        let said = super::said(Path::new(dir), Copied::Replaced);
        assert_eq!(
            said,
            format!(
                "{copied}warning: the copy was locked differently or damaged, so it was replaced\n  copy   \
                 {dir}\n  It now opens with your root's passphrase on this machine.\n  If you gave the copy its \
                 own passphrase, set it again:\n    swoosh root lock passphrase {typed}\n"
            )
        );
        crate::screen::law::holds(&said).unwrap_or_else(|breach| panic!("{breach}\n{said}"));
    }
    // A directory too long for its row prints whole on its own line, four in, never cut.
    let long = format!("/{}", "d".repeat(99));
    let said = super::said(Path::new(&long), Copied::New);
    assert_eq!(
        said,
        format!(
            "Copied your root.\n  copy\n    {long}\nYour root is still on this machine.\nTo take it off:\n  \
             swoosh root forget {long}\n"
        )
    );
    crate::screen::law::holds(&said).unwrap_or_else(|breach| panic!("{breach}\n{said}"));
}
