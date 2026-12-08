//! `swoosh root forget <dir>`: six checks, each a refusal that writes nothing, then `root.key` goes.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::cell::RefCell;
use core::time::Duration;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use keystore::{KeyFile, Passphrase, Protection};
use swoosh::escape::typed_path_row;
use swoosh::home::Home;
use swoosh::passphrase::{Asked, Choice, Prompt};
use swoosh::root::{Disk, Place, RealDisk};
use swoosh::testkit::{Counting, TestRoot};
use zeroize::Zeroizing;

use super::ForgetCmd;
use crate::commands::invite::invite_tests::{
    LAPTOP, OWN, PASS, copy, device_of, held, holds, live, records, scratch, snapshot,
};

/// Check 4 as a test steers it: a file in the home is on one disk, every other file on another, and the
/// copy's files are dataless or in memory as asked. The inode is the file's own, so a swap shows.
struct FakeDisk {
    home: PathBuf,
    dataless: bool,
    in_memory: bool,
    emptied: bool,
    read: RefCell<Vec<PathBuf>>,
}

impl FakeDisk {
    fn new(home: &Home) -> Self {
        Self {
            home: home.dir().to_path_buf(),
            dataless: false,
            in_memory: false,
            emptied: false,
            read: RefCell::default(),
        }
    }
}

impl Disk for FakeDisk {
    fn place(&self, path: &Path) -> std::io::Result<Place> {
        self.read.borrow_mut().push(path.to_path_buf());
        let metadata = std::fs::metadata(path)?;
        let in_home = path.starts_with(&self.home);
        Ok(Place {
            dev: if in_home { 1 } else { 2 },
            ino: metadata.ino(),
            dataless: !in_home && self.dataless,
            in_memory: !in_home && self.in_memory,
            emptied: !in_home && self.emptied,
        })
    }
}

/// A prompt with nobody at a terminal.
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

/// A prompt that runs `meanwhile` while the command waits at it, then answers [`PASS`].
struct Meanwhile<F: FnMut()>(F);

impl<F: FnMut()> Prompt for Meanwhile<F> {
    fn terminal(&self) -> bool {
        true
    }

    fn unlock(&mut self, _asked: Asked<'_>) -> eyre::Result<Passphrase> {
        (self.0)();
        Ok(Passphrase::try_from(Zeroizing::new(PASS.to_owned())).unwrap())
    }

    fn choose(&mut self, _asked: Asked<'_>) -> eyre::Result<Choice> {
        eyre::bail!("nothing is chosen here")
    }

    fn say(&mut self, _line: &str) {}
}

/// A home that keeps `ROOT`, and a copy of it beside, holding the same list: ready to forget.
async fn kept(tag: &str) -> (Home, PathBuf) {
    let home = scratch(tag);
    let rows = [live(OWN, "desk"), live(LAPTOP, "laptop")];
    holds(&home, &rows, Vec::new()).await;
    let dir = home.dir().with_extension("stick");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, &records(1, &rows, Vec::new()));
    (home, dir)
}

/// Run `swoosh root forget <dir>` on `home`: the result, and stderr.
async fn forget(
    home: &Home,
    dir: &Path,
    prompt: &mut impl Prompt,
    disk: &impl Disk,
) -> (eyre::Result<()>, String) {
    let mut err = Vec::new();
    let result = ForgetCmd {
        dir: dir.to_path_buf(),
    }
    .forget(home, prompt, disk, &mut err)
    .await;
    (result, String::from_utf8(err).unwrap())
}

fn refusal(result: eyre::Result<()>) -> String {
    format!("{:#}", result.expect_err("a refusal"))
}

/// Check 1: with nobody at a terminal, nothing is read or removed. Red when it deletes anyway.
#[tokio::test]
async fn root_forget_without_a_terminal_refuses() {
    let (home, dir) = kept("forget-tty").await;
    let (result, _) = forget(&home, &dir, &mut NoTerminal, &FakeDisk::new(&home)).await;
    assert_eq!(
        refusal(result),
        "this removes your root from this machine, so it needs a terminal: over swoosh ssh, add -t after --"
    );
    assert!(home.root_key().exists());
}

/// Check 2: no root on this machine. Red when it goes on.
#[tokio::test]
async fn root_forget_with_no_root_here_refuses() {
    let home = scratch("forget-device");
    device_of(&home, &live(OWN, "desk")).await;
    let dir = home.dir().with_extension("stick");
    let _ = std::fs::remove_dir_all(&dir);
    copy(&dir, &records(1, &[live(OWN, "desk")], Vec::new()));
    let (result, _) = forget(
        &home,
        &dir,
        &mut Counting::refusing(),
        &FakeDisk::new(&home),
    )
    .await;
    assert_eq!(refusal(result), "your root is not on this machine.");
}

/// Check 3: `<dir>` as named, never a search. Red when a copy is looked for elsewhere.
#[tokio::test]
async fn root_forget_of_a_dir_with_no_copy_names_root_backup() {
    let (home, dir) = kept("forget-no-copy").await;
    let empty = dir.with_extension("empty");
    let _ = std::fs::remove_dir_all(&empty);
    std::fs::create_dir(&empty).unwrap();
    let (result, _) = forget(
        &home,
        &empty,
        &mut Counting::refusing(),
        &FakeDisk::new(&home),
    )
    .await;
    assert_eq!(
        refusal(result),
        format!(
            "no copy of your root\n{}\n  Make one first:\n    swoosh root backup {}",
            typed_path_row("copy", &empty),
            empty.display()
        )
    );
    assert!(home.root_key().exists());
}

/// Check 4: a copy on the home's own disk dies with it. Here both are under the system temp dir, one disk.
/// Red when check 4 is skipped.
#[tokio::test]
async fn root_forget_refuses_a_copy_on_the_homes_filesystem() {
    let (home, dir) = kept("forget-same-disk").await;
    let mut prompt = Counting::new([PASS]);
    let (result, _) = forget(&home, &dir, &mut prompt, &RealDisk).await;
    let refusal = refusal(result);
    assert!(
        refusal.starts_with(&format!(
            "the copy is on the same disk as this machine's home\n{}\n  If this disk is lost, your \
             root is lost with it.\n  Copy your root to another disk first.",
            typed_path_row("copy", &dir)
        )),
        "{refusal}"
    );
    assert!(
        !refusal.contains("swoosh root backup"),
        "no command that backs up into the same directory: {refusal}"
    );
    assert_eq!(prompt.events(), 0, "refused before the passphrase");
    assert!(home.root_key().exists());
}

/// Check 4: a copy in memory is emptied at the next restart. Red when the in-memory read is skipped.
#[tokio::test]
async fn root_forget_refuses_a_copy_the_disk_says_is_in_memory() {
    let (home, dir) = kept("forget-memory-fake").await;
    let disk = FakeDisk {
        in_memory: true,
        ..FakeDisk::new(&home)
    };
    let (result, _) = forget(&home, &dir, &mut Counting::new([PASS]), &disk).await;
    assert_eq!(
        refusal(result),
        format!(
            "{} is kept in memory and is emptied when this machine restarts; copy your root to another disk \
             first.",
            dir.display()
        )
    );
    assert!(home.root_key().exists());
}

/// Check 4 on Linux's own tmpfs. Red when the magic is not read.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn root_forget_refuses_a_copy_in_memory() {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        return;
    }
    let (home, _) = kept("forget-memory").await;
    let dir = shm.join(format!("swoosh-forget-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    copy(
        &dir,
        &records(1, &[live(OWN, "desk"), live(LAPTOP, "laptop")], Vec::new()),
    );
    let (result, _) = forget(&home, &dir, &mut Counting::new([PASS]), &RealDisk).await;
    assert!(refusal(result).contains("is kept in memory"));
    assert!(home.root_key().exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Check 4: both files dataless pass, even on the home's disk, because the cloud holds them. Red when the
/// disk is checked first.
#[tokio::test]
async fn root_forget_passes_a_dataless_copy() {
    let (home, dir) = kept("forget-dataless").await;
    // Dataless, and on the home's disk: the dataless pass comes first.
    struct SameDiskDataless(FakeDisk);
    impl Disk for SameDiskDataless {
        fn place(&self, path: &Path) -> std::io::Result<Place> {
            let place = self.0.place(path)?;
            Ok(Place { dev: 1, ..place })
        }
    }
    let disk = SameDiskDataless(FakeDisk {
        dataless: true,
        ..FakeDisk::new(&home)
    });
    let (result, err) = forget(&home, &dir, &mut Counting::new([PASS]), &disk).await;
    result.unwrap();
    assert!(!home.root_key().exists());
    assert!(
        err.contains(&format!(
            "Your root is now kept in:\n  {}\nIt is in the cloud, where only its passphrase keeps others \
             out.\n",
            dir.display()
        )),
        "{err}"
    );
}

/// Check 4 reads where the copy is before check 5 reads the copy: a copy refused for its place is refused
/// with no prompt and no read of its key, even an unreadable one. Red when the key is read first.
#[tokio::test]
async fn root_forget_checks_the_place_before_it_reads_the_copy() {
    let (home, dir) = kept("forget-place-first").await;
    std::fs::write(dir.join("root.key"), b"not a key").unwrap();
    let mut prompt = Counting::new([PASS]);
    let (result, _) = forget(&home, &dir, &mut prompt, &RealDisk).await;
    assert!(
        refusal(result).contains("is on the same disk as this machine's home"),
        "the place refuses, not the unreadable key"
    );
    assert_eq!(prompt.events(), 0);
}

/// Check 5: a wrong passphrase, three times, deletes nothing. Red when check 5 is skipped.
#[tokio::test]
async fn root_forget_with_a_wrong_passphrase_deletes_nothing() {
    let (home, dir) = kept("forget-wrong").await;
    let before = snapshot(home.dir());
    let mut prompt = Counting::new(["wrong one", "wrong two", "wrong three"]);
    let (result, _) = forget(&home, &dir, &mut prompt, &FakeDisk::new(&home)).await;
    assert_eq!(
        refusal(result),
        format!(
            "that passphrase does not open the copy in {}; your root is still on this machine.",
            dir.display()
        )
    );
    assert_eq!(prompt.events(), 3);
    assert_eq!(
        prompt.said(),
        [
            "That passphrase does not open it (2 tries left).",
            "That passphrase does not open it (1 try left)."
        ]
    );
    assert!(snapshot(home.dir()) == before);
}

/// Check 5: a copy of another root is refused, naming both. Red when the files are compared by bytes only.
#[tokio::test]
async fn root_forget_refuses_another_root() {
    let (home, dir) = kept("forget-other").await;
    std::fs::remove_file(dir.join("root.key")).unwrap();
    let other = TestRoot::seeded(0x31);
    let mut seed = other.seed();
    let passphrase = Passphrase::try_from(Zeroizing::new(PASS.to_owned())).unwrap();
    KeyFile::strict(dir.join("root.key"))
        .write(
            &keystore::Secret::take(&mut seed),
            Protection::Passphrase(&passphrase),
        )
        .unwrap();
    let (result, _) = forget(
        &home,
        &dir,
        &mut Counting::new([PASS]),
        &FakeDisk::new(&home),
    )
    .await;
    assert_eq!(
        refusal(result),
        format!(
            "the copy in {} is root:{}, and yours is root:{}; your root is still on this machine.",
            dir.display(),
            swoosh::credential::short(&other.node_id()),
            swoosh::credential::short(&TestRoot::seeded(0x21).node_id())
        )
    );
    assert!(home.root_key().exists());
}

/// Check 5: a copy locked again under another passphrase passes; the files need not match byte for byte.
/// Red when equal bytes are required.
#[tokio::test]
async fn root_forget_passes_a_relocked_copy() {
    let (home, dir) = kept("forget-relocked").await;
    let fresh = "a fresh passphrase for the stick";
    swoosh::root::lock(&home, Some(&dir), &mut Counting::new([PASS, fresh]))
        .await
        .unwrap();
    assert_ne!(
        std::fs::read(dir.join("root.key")).unwrap(),
        std::fs::read(home.root_key()).unwrap()
    );
    let (result, _) = forget(
        &home,
        &dir,
        &mut Counting::new([fresh]),
        &FakeDisk::new(&home),
    )
    .await;
    result.unwrap();
    assert!(!home.root_key().exists());
}

/// Check 6: a copy whose list is older is brought up to date, and says so, before the root goes. Red when
/// the root is deleted first.
#[tokio::test]
async fn root_forget_brings_an_older_copy_up_to_date_before_it_deletes() {
    let (home, dir) = kept("forget-older").await;
    held(
        &home,
        &records(2, &[live(OWN, "desk"), live(LAPTOP, "laptop")], Vec::new()),
    );
    let (result, err) = forget(
        &home,
        &dir,
        &mut Counting::new([PASS]),
        &FakeDisk::new(&home),
    )
    .await;
    result.unwrap();
    assert_eq!(
        std::fs::read(dir.join("devices")).unwrap(),
        std::fs::read(home.devices()).unwrap()
    );
    assert!(
        err.starts_with(&format!(
            "brought the copy in {} up to date with this machine's list of your devices.\n",
            dir.display()
        )),
        "{err}"
    );
    assert!(!home.root_key().exists());
}

/// Check 6 into a synced copy writes the list and stops: the update must reach the cloud, and the file be
/// evicted, before the root goes. Red when it deletes in the same run.
#[tokio::test]
async fn root_forget_into_a_synced_copy_writes_the_list_and_stops() {
    let (home, dir) = kept("forget-synced").await;
    held(
        &home,
        &records(2, &[live(OWN, "desk"), live(LAPTOP, "laptop")], Vec::new()),
    );
    let disk = FakeDisk {
        dataless: true,
        ..FakeDisk::new(&home)
    };
    let (result, err) = forget(&home, &dir, &mut Counting::new([PASS]), &disk).await;
    assert_eq!(
        refusal(result),
        format!(
            "brought the copy up to date\n{}\n  Your root is still on this machine.\n  The copy is in \
             a synced folder.\n  Once the update reaches the cloud, choose Remove Download on it.\n  Then run \
             it again:\n    swoosh root forget {}",
            typed_path_row("copy", &dir),
            dir.display()
        )
    );
    assert!(err.is_empty(), "the refusal alone: {err}");
    assert!(home.root_key().exists(), "nothing deleted");
    assert_eq!(
        std::fs::read(dir.join("devices")).unwrap(),
        std::fs::read(home.devices()).unwrap()
    );
}

/// Under the lock, the copy's files are confirmed by device and inode: a key swapped while the command
/// waited at its prompt refuses. Red when the first read is trusted.
#[tokio::test]
async fn root_forget_confirms_the_copy_by_device_and_inode_under_the_lock() {
    let (home, dir) = kept("forget-swapped").await;
    let key = dir.join("root.key");
    let mut prompt = Meanwhile(|| {
        let swap = key.with_extension("swap");
        std::fs::copy(&key, &swap).unwrap();
        std::fs::rename(&swap, &key).unwrap();
    });
    let (result, _) = forget(&home, &dir, &mut prompt, &FakeDisk::new(&home)).await;
    assert!(refusal(result).starts_with(&format!(
        "the copy changed during the checks\n{}\n",
        typed_path_row("copy", &dir)
    )));
    assert!(home.root_key().exists());
}

/// `home.lock` is taken after the prompt: another change to the home completes while forget waits there.
/// Red when the lock is taken first.
#[tokio::test]
async fn root_forget_takes_the_home_lock_after_the_prompt() {
    let (home, dir) = kept("forget-lock-late").await;
    let other = home.clone();
    let mut took = false;
    let mut prompt = Meanwhile(|| {
        let (sent, got) = std::sync::mpsc::channel();
        let other = other.clone();
        std::thread::spawn(move || {
            let _ = sent.send(swoosh::home::HomeWrite::wait(&other).is_ok());
        });
        took = got.recv_timeout(Duration::from_secs(5)).unwrap_or(false);
    });
    let (result, _) = forget(&home, &dir, &mut prompt, &FakeDisk::new(&home)).await;
    result.unwrap();
    assert!(took, "home.lock was free while forget waited at its prompt");
}

/// A run killed after check 6's write and before the delete left the copy up to date and the root here:
/// running it again finishes. Red when that state is refused.
#[tokio::test]
async fn root_forget_killed_after_the_list_is_finished_by_running_it_again() {
    let (home, dir) = kept("forget-killed").await;
    held(
        &home,
        &records(2, &[live(OWN, "desk"), live(LAPTOP, "laptop")], Vec::new()),
    );
    // What check 6 wrote before the kill.
    std::fs::copy(home.devices(), dir.join("devices")).unwrap();
    let (result, err) = forget(
        &home,
        &dir,
        &mut Counting::new([PASS]),
        &FakeDisk::new(&home),
    )
    .await;
    result.unwrap();
    assert!(
        !err.contains("brought the copy"),
        "nothing left to bring: {err}"
    );
    assert!(!home.root_key().exists());
}

/// The success line says where the root is kept, whole however long, and that system backups still hold it,
/// and never that no copy is left on this machine. Red when it claims none is, or the directory is cut.
#[tokio::test]
async fn root_forget_success_line_never_says_no_copy_is_left() {
    let (home, kept_at) = kept("forget-line").await;
    // 318 characters, past the escaper's cap, each name under the system's limit.
    let base = kept_at.with_extension("long");
    let _ = std::fs::remove_dir_all(&base);
    let parent = base.join("c".repeat(100)).join("d".repeat(100));
    let dir = parent.join("e".repeat(318 - parent.as_os_str().len() - 1));
    assert_eq!(dir.as_os_str().len(), 318);
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::rename(&kept_at, &dir).unwrap();
    let (result, err) = forget(
        &home,
        &dir,
        &mut Counting::new([PASS]),
        &FakeDisk::new(&home),
    )
    .await;
    result.unwrap();
    let shown = dir.display();
    assert_eq!(
        err,
        format!(
            "Removed your root from this machine.\nYour root is now kept in:\n  {shown}\nKeep it away from \
             this machine, and use it with --root.\nSystem backups made before now still hold it, locked \
             with its passphrase.\n"
        )
    );
    assert!(!err.contains("no copy"));
    assert!(matches!(
        swoosh::standing::Standing::read(&home).await.unwrap(),
        swoosh::standing::Standing::Device { .. }
    ));
}

/// The copy confirmed is the bytes check 5 opened, byte for byte: a key rewritten in place while the prompt
/// waits (same inode, same header) is refused, and the root stays. Red when only the header is compared.
#[tokio::test]
async fn root_forget_refuses_a_copy_rewritten_in_place_under_the_same_inode() {
    let (home, dir) = kept("forget-in-place").await;
    let key = dir.join("root.key");
    let mut prompt = Meanwhile(|| {
        use std::io::{Seek as _, SeekFrom, Write as _};

        let mut file = std::fs::OpenOptions::new().write(true).open(&key).unwrap();
        let end = file.seek(SeekFrom::End(-1)).unwrap();
        let last = std::fs::read(&key).unwrap()[usize::try_from(end).unwrap()];
        file.write_all(&[last ^ 0xff]).unwrap();
    });
    let (result, _) = forget(&home, &dir, &mut prompt, &FakeDisk::new(&home)).await;
    assert!(
        refusal(result).starts_with(&format!(
            "the copy changed during the checks\n{}\n",
            typed_path_row("copy", &dir)
        )),
        "the in-place rewrite is caught"
    );
    assert!(home.root_key().exists());
}

/// The compare under the lock is the one the delete depends on: a key rewritten in place after the unlock
/// (same inode, same header) is refused there, and the root stays. Red when only the compare before the lock
/// is made.
#[tokio::test]
async fn root_forget_refuses_a_copy_rewritten_in_place_once_the_lock_is_taken() {
    let (home, dir) = kept("forget-in-place-locked").await;
    let disk = RewriteUnderLock {
        disk: FakeDisk::new(&home),
        key: dir.join("root.key"),
        seen: core::cell::Cell::new(0),
    };
    let (result, _) = forget(&home, &dir, &mut Counting::new([PASS]), &disk).await;
    assert!(
        refusal(result).starts_with(&format!(
            "the copy changed during the checks\n{}\n",
            typed_path_row("copy", &dir)
        )),
        "the rewrite under the lock is caught"
    );
    assert!(home.root_key().exists());
}

/// A [`FakeDisk`] that rewrites the copy's key in place, keeping its inode, when the command reads its place
/// the second time: under the lock, after the unlock and the compare before the lock.
struct RewriteUnderLock {
    disk: FakeDisk,
    key: PathBuf,
    seen: core::cell::Cell<usize>,
}

impl Disk for RewriteUnderLock {
    fn place(&self, path: &Path) -> std::io::Result<Place> {
        if path == self.key {
            self.seen.set(self.seen.get() + 1);
            if self.seen.get() == 2 {
                use std::io::Write as _;

                std::fs::OpenOptions::new()
                    .append(true)
                    .open(path)?
                    .write_all(b"\n")?;
            }
        }
        self.disk.place(path)
    }
}

/// A pipe swapped in for the copy's key after its device and inode are confirmed under the lock is opened
/// without blocking, refused as a change, and the root stays: forget never waits on it holding `home.lock`.
/// Red when the read under the lock opens the key blocking, which waits for a writer that never comes.
#[test]
fn root_forget_never_blocks_on_a_pipe_swapped_in_under_the_lock() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (home, dir) = runtime.block_on(kept("forget-pipe-under-lock"));
    // On a thread of its own, so a blocking open stalls that thread and never the one that waits here: the
    // wait then runs out and the test fails, rather than hanging.
    let (sent, got) = std::sync::mpsc::channel();
    let (at_home, at_dir) = (home.clone(), dir.clone());
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let disk = PipeUnderLock {
            disk: FakeDisk::new(&at_home),
            key: at_dir.join("root.key"),
            seen: core::cell::Cell::new(0),
        };
        let (result, _) =
            runtime.block_on(forget(&at_home, &at_dir, &mut Counting::new([PASS]), &disk));
        let _ = sent.send(result.map_err(|refused| format!("{refused:#}")));
    });
    let result = got
        .recv_timeout(Duration::from_secs(60))
        .expect("forget does not block on the pipe");
    assert!(
        result.unwrap_err().starts_with(&format!(
            "the copy changed during the checks\n{}\n",
            typed_path_row("copy", &dir)
        )),
        "the pipe is refused as a change"
    );
    assert!(home.root_key().exists());
}

/// A [`FakeDisk`] that, the second time the command reads the place of the copy's key (under the lock),
/// answers with the key's place and then puts a pipe at its path, the key moved aside.
struct PipeUnderLock {
    disk: FakeDisk,
    key: PathBuf,
    seen: core::cell::Cell<usize>,
}

impl Disk for PipeUnderLock {
    fn place(&self, path: &Path) -> std::io::Result<Place> {
        let place = self.disk.place(path)?;
        if path == self.key {
            self.seen.set(self.seen.get() + 1);
            if self.seen.get() == 2 {
                std::fs::rename(path, path.with_extension("aside"))?;
                let fifo = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
                // SAFETY: `fifo` is a live NUL-terminated path for the length of the call.
                assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            }
        }
        Ok(place)
    }
}

/// A stage a killed key write left beside `root.key` is the one copy of the root left in the home once it
/// goes, so forget removes it. Red when the stages are left.
#[tokio::test]
async fn root_forget_removes_a_stage_of_the_key_left_in_the_home() {
    let (home, dir) = kept("forget-stages").await;
    let stage = home.dir().join("root.key.tmp.4242.0");
    std::fs::copy(home.root_key(), &stage).unwrap();
    let (result, _) = forget(
        &home,
        &dir,
        &mut Counting::new([PASS]),
        &FakeDisk::new(&home),
    )
    .await;
    result.unwrap();
    assert!(!home.root_key().exists());
    assert!(!stage.exists(), "the stage went with the root");
}

/// A copy under `/tmp` or `/var/tmp` is refused whatever disk holds it: those are emptied at boot or aged
/// out on most systems. Red when the place is judged by its disk alone.
#[tokio::test]
async fn root_forget_refuses_a_copy_under_tmp() {
    let (home, dir) = kept("forget-tmp").await;
    let disk = FakeDisk {
        emptied: true,
        ..FakeDisk::new(&home)
    };
    let mut prompt = Counting::new([PASS]);
    let (result, _) = forget(&home, &dir, &mut prompt, &disk).await;
    assert_eq!(
        refusal(result),
        format!(
            "{} is under /tmp or /var/tmp, which are for temporary files; copy your root to a directory \
             outside them first.",
            dir.display()
        )
    );
    assert_eq!(prompt.events(), 0);
    assert!(home.root_key().exists());
}

/// The real disk reads a path under `/tmp` or `/var/tmp`, links followed, as emptied on its own, and a path
/// elsewhere as not. Red when the resolved prefix is not read.
#[test]
fn the_real_disk_reads_tmp_as_emptied() {
    for temp in ["/tmp", "/var/tmp"] {
        let dir = Path::new(temp).join(format!("swoosh-emptied-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("f"), b"x").unwrap();
        assert!(RealDisk.place(&dir.join("f")).unwrap().emptied, "{temp}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap();
    assert!(!RealDisk.place(&home).unwrap().emptied);
}

/// A copy whose key is the root's own file here is refused before anything else, dataless or not. Red when
/// the dataless pass lets it through.
#[tokio::test]
async fn root_forget_refuses_the_roots_own_file_as_its_copy() {
    let (home, _) = kept("forget-own-file").await;
    // Every file reads as dataless, the home's own key included: the one pass that skips the disk check.
    struct AllDataless(FakeDisk);
    impl Disk for AllDataless {
        fn place(&self, path: &Path) -> std::io::Result<Place> {
            let place = self.0.place(path)?;
            Ok(Place {
                dataless: true,
                ..place
            })
        }
    }
    let disk = AllDataless(FakeDisk::new(&home));
    let (result, _) = forget(&home, home.dir(), &mut Counting::new([PASS]), &disk).await;
    assert!(
        refusal(result).contains("is on the same disk as this machine's home"),
        "the root's own file is no copy"
    );
    assert!(home.root_key().exists());
}

/// Each refusal that names a command says so in a head with no path in it, the directory on a `copy` row,
/// each fact a sentence of its own, and the command alone under the line that introduces it, the directory
/// quoted only when it holds a space; the same-disk one names a command only on macOS. Red when a word moves,
/// a path moves into a head, a command shares a line, or a spaced path prints unquoted.
#[test]
fn root_forget_refusals_put_the_command_alone() {
    use swoosh::root::ForgetError;

    use crate::commands::root::root_tests::{PLAIN, SPACED, SPACED_TYPED, refused_with};

    // A directory too long for its row prints whole on its own line, four in, never cut.
    let long = format!("/{}", "d".repeat(99));
    refused_with(
        ForgetError::NoCopy {
            dir: long.as_str().into(),
        },
        &format!("no copy of your root\n  copy\n    {long}\n  Make one first:"),
        &format!("    swoosh root backup {long}"),
    );
    for (dir, typed) in [(SPACED, SPACED_TYPED), (PLAIN, PLAIN)] {
        let forget = format!("    swoosh root forget {typed}");
        refused_with(
            ForgetError::NoCopy { dir: dir.into() },
            &format!("no copy of your root\n  copy  {dir}\n  Make one first:"),
            &format!("    swoosh root backup {typed}"),
        );
        refused_with(
            ForgetError::Changed { dir: dir.into() },
            &format!(
                "the copy changed during the checks\n  copy  {dir}\n  Your root is still on this machine.\n  Run \
                 it again:"
            ),
            &forget,
        );
        refused_with(
            ForgetError::Synced { dir: dir.into() },
            &format!(
                "brought the copy up to date\n  copy  {dir}\n  Your root is still on this machine.\n  The copy \
                 is in a synced folder.\n  Once the update reaches the cloud, choose Remove Download on it.\n  \
                 Then run it again:"
            ),
            &forget,
        );
        let same_disk = format!(
            "the copy is on the same disk as this machine's home\n  copy  {dir}\n  If this disk is lost, your \
             root is lost with it.\n  Copy your root to another disk first."
        );
        if cfg!(target_os = "macos") {
            refused_with(
                ForgetError::SameDisk { dir: dir.into() },
                &format!(
                    "{same_disk}\n  If the copy is in iCloud Drive or a synced folder, choose Remove \
                     Download.\n  Then run:"
                ),
                &forget,
            );
        } else {
            let printed = crate::error_lines(
                &ForgetError::SameDisk { dir: dir.into() }.into(),
                &Vec::new(),
            );
            assert_eq!(printed, format!("error: {same_disk}\n"));
            crate::screen::law::holds(&printed).unwrap_or_else(|breach| panic!("{breach}"));
        }
    }
}
