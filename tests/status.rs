// Setup helpers here panic on failed setup, which is the intent; exempt this test file from the unwrap lints.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Bare `swoosh status` through the real binary: it runs with nothing serving and nothing to dial, makes
//! no key on a home that has none, keeps its report on stdout and its notices on stderr, and never asks for
//! a passphrase, even where a sealed root is kept. And `swoosh key`, which makes one, through the same binary.

use core::sync::atomic::{AtomicU32, Ordering};
use core::time::Duration;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::SystemTime;

use bifrost::NodeId;
use swoosh::config;
use swoosh::home::Home;
use swoosh::names::Suggested;
use swoosh::root::{Minted, Root};
use swoosh::testkit::{Counting, STANDING_UNTIL, TestNode, TestRoot};

static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

/// A scratch base whose `home` does not exist yet. Drop removes the base.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "swoosh-status-bin-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        Self(base)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `swoosh --home <home> <args>` with no terminal: the child leaves the test's session, so a
/// passphrase prompt has nowhere to open and fails the run.
fn swoosh(home: &PathBuf, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_swoosh"));
    command
        .arg("--home")
        .arg(home)
        .args(args)
        .env_remove("SWOOSH_HOME")
        .stdin(Stdio::null());
    // The step `key` names after it makes one depends on an ssh session.
    for variable in swoosh::touch::SSH_VARIABLES {
        command.env_remove(variable);
    }
    // SAFETY: `setsid` is async-signal-safe and touches only the child's own session.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    command.output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Make `home` with this machine's key in it, plain, as the first verb that needs a key leaves it.
fn keyed(home: &Path) -> NodeId {
    let home = Home::resolve(Some(home.to_path_buf())).unwrap();
    config::create_store_dir(home.dir()).unwrap();
    swoosh::identity::make_machine_dir(&home).unwrap();
    let mut seed = TestNode::seeded(0x11).seed();
    keystore::KeyFile::new(home.key())
        .write(
            &keystore::Secret::take(&mut seed),
            keystore::Protection::Plain,
        )
        .unwrap();
    TestNode::seeded(0x11).node_id()
}

/// A bare `status` reaches no machine. A reach variable is a shell's standing setting, so bare `status`
/// ignores each one and runs; the same flag typed on it does nothing there, so it exits 2 naming the flag.
#[test]
fn bare_status_ignores_the_reach_variables_and_refuses_the_typed_flags() {
    let scratch = Scratch::new("reach");
    keyed(&scratch.home());
    let hint = format!("{}=127.0.0.1:9000", TestNode::seeded(0x22).node_id());
    let set: [(&str, &str, &[&str]); 4] = [
        ("SWOOSH_LOCAL", "1", &["--local"]),
        ("SWOOSH_PEER", &hint, &["--peer", &hint]),
        (
            "SWOOSH_RELAY",
            "https://relay.example",
            &["--relay", "https://relay.example"],
        ),
        (
            "SWOOSH_RESOLVER",
            "https://dns.example/pkarr",
            &["--resolver", "https://dns.example/pkarr"],
        ),
    ];
    for (variable, value, typed) in set {
        let mut command = Command::new(env!("CARGO_BIN_EXE_swoosh"));
        let out = command
            .arg("--home")
            .arg(scratch.home())
            .arg("status")
            .env_remove("SWOOSH_HOME")
            .env(variable, value)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{variable} set: {}",
            text(&out.stderr)
        );

        let mut args = vec!["status"];
        args.extend_from_slice(typed);
        let out = swoosh(&scratch.home(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{typed:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).starts_with(&format!(
                "error: {} has no effect without a machine\n",
                typed[0]
            )),
            "{typed:?}: {}",
            text(&out.stderr)
        );
    }
}

/// Bare `status` succeeds with no `serve` running and nobody to dial.
#[test]
fn status_never_dials_and_runs_with_no_node() {
    let scratch = Scratch::new("no-node");
    keyed(&scratch.home());
    let out = swoosh(&scratch.home(), &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).starts_with("this machine     not one of your devices yet\n"),
        "{}",
        text(&out.stdout)
    );
}

/// On a home with no key, `status` says `none yet` on its `key` row and makes no key: no `machine/` appears.
#[test]
fn status_on_a_home_with_no_key_makes_none() {
    let scratch = Scratch::new("no-key");
    let out = swoosh(&scratch.home(), &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout).lines().nth(1),
        Some("  key            none yet"),
        "{}",
        text(&out.stdout)
    );
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    assert!(
        !scratch.home().join("machine").exists(),
        "status made no key"
    );
}

/// `key` in a home with no key makes one and says so on stderr, a pipe with no terminal here, and stdout is the
/// key and a newline, nothing else; run again, it prints the same key and says nothing. Red when the made lines
/// reach stdout or only a terminal, or a second key is made.
#[test]
fn key_on_an_empty_home_makes_it_once() {
    let scratch = Scratch::new("key");
    let made = swoosh(&scratch.home(), &["key"]);
    assert!(made.status.success(), "{}", text(&made.stderr));
    let (name, method) = if cfg!(target_os = "macos") {
        ("Touch ID", "touch-id")
    } else {
        ("a passphrase", "passphrase")
    };
    assert_eq!(
        text(&made.stderr),
        format!(
            "Made this machine's key, with no lock.\nTo lock it with {name}:\n  swoosh lock {method}\n\n"
        )
    );
    let home = Home::resolve(Some(scratch.home())).unwrap();
    let key = swoosh::testkit::stored_key(&swoosh::key_file::KeyFile::machine(&home));
    assert_eq!(text(&made.stdout), format!("{key}\n"));

    let found = swoosh(&scratch.home(), &["key"]);
    assert!(found.status.success(), "{}", text(&found.stderr));
    assert_eq!(found.stdout, made.stdout);
    assert!(found.stderr.is_empty(), "{}", text(&found.stderr));
}

/// The `this machine` block is its title, then exactly `key <key>` and `lock none` on a plain key, each
/// value at column 17, then `serving`, then the home last.
#[test]
fn status_prints_key_then_its_lock() {
    let scratch = Scratch::new("line-one");
    let key = keyed(&scratch.home());
    let out = swoosh(&scratch.home(), &["status"]);
    let stdout = text(&out.stdout);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some("this machine     not one of your devices yet")
    );
    assert_eq!(
        lines.next(),
        Some(format!("  key            {key}").as_str())
    );
    assert_eq!(lines.next(), Some("  lock           none"));
    assert!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("  serving        ")),
        "{stdout}"
    );
    let dir = scratch.home().display().to_string();
    let home = if 17 + dir.chars().count() <= 80 {
        format!("  home           {dir}\n")
    } else {
        format!("  home\n    {dir}\n")
    };
    assert!(
        stdout.contains(&format!("{home}\n")),
        "the home row ends the block: {stdout}"
    );
}

/// The report is on stdout, whole, and stderr holds nothing when there is nothing to note.
#[test]
fn status_report_is_on_stdout_and_its_notices_on_stderr() {
    let scratch = Scratch::new("streams");
    keyed(&scratch.home());
    let out = swoosh(&scratch.home(), &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(stdout.starts_with("this machine "), "{stdout}");
    assert!(
        stdout.ends_with("run this on it:\n  swoosh join\n"),
        "{stdout}"
    );
    assert!(stderr.is_empty(), "{stderr}");
}

/// Where a sealed root is kept, and on a device of a root kept elsewhere, `status` reads the root and asks for no
/// passphrase: the run has no terminal, so any prompt would have failed it.
#[test]
fn status_with_a_root_copy_never_prompts() {
    let keeps = Scratch::new("sealed-root");
    let home = Home::resolve(Some(keeps.home())).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut prompt = Counting::new(["a passphrase for the root"]);
    let minted = runtime.block_on(Root::mint_to(
        &home,
        &mut prompt,
        &Suggested::read(),
        &mut None,
        &mut Vec::new(),
    ));
    assert!(matches!(minted, Ok(Minted::Made(_))), "{minted:?}");
    drop(minted);
    let out = swoosh(&keeps.home(), &["status"]);
    assert!(
        out.status.success(),
        "status reads a sealed root without asking for it: {}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    let root: Vec<&str> = stdout
        .split("\n\n")
        .find(|block| block.starts_with("your root"))
        .map(|block| block.lines().collect())
        .unwrap_or_default();
    assert_eq!(
        (root.first(), root.get(2)),
        (
            Some(&"your root        on this machine"),
            Some(&"  lock           passphrase")
        ),
        "{stdout}"
    );

    let moved = Scratch::new("root-elsewhere");
    let home = Home::resolve(Some(moved.home())).unwrap();
    config::create_store_dir(home.dir()).unwrap();
    let mut seed = TestNode::seeded(0x11).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    keystore::KeyFile::new(home.key())
        .write(
            &keystore::Secret::take(&mut seed),
            keystore::Protection::Plain,
        )
        .unwrap();
    let root = TestRoot::seeded(0x21);
    runtime.block_on(async {
        config::write_signet(&swoosh::testkit::lock(), &home, root.node_id()).unwrap();
        let until = SystemTime::UNIX_EPOCH + Duration::from_secs(STANDING_UNTIL);
        let standing = root
            .device_badge(TestNode::seeded(0x11).node_id(), until)
            .unwrap();
        config::write_badge(&swoosh::testkit::lock(), &home, &standing).unwrap();
    });
    let out = swoosh(&moved.home(), &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains(&format!(
            "\n\nyour root        on another machine\n  key            root:{}\n",
            root.node_id()
        )),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(
        prompt.events(),
        1,
        "the one prompt is the mint's, before either status ran"
    );
}

/// A trust file group or other can write is refused before any verb reads it: exit 1, one line naming
/// the file and the fix, and its contents never printed.
#[test]
fn a_group_writable_trust_file_is_refused_at_load() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = Scratch::new("loose");
    let home = scratch.home();
    keyed(&home);
    let links = Home::resolve(Some(home.clone())).unwrap().links();
    std::fs::write(&links, "a-secret-row\n").unwrap();
    std::fs::set_permissions(&links, std::fs::Permissions::from_mode(0o660)).unwrap();

    let out = swoosh(&home, &["status"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let path = links.display();
    assert_eq!(
        text(&out.stderr),
        format!("error: {path} can be written by others: chmod 600 {path}\n")
    );
}

/// `swoosh --home <home> <args>` from a working directory removed before it runs: the shell enters `gone`,
/// removes it, then becomes the binary.
fn swoosh_from_a_deleted_cwd(gone: &Path, home: &Path, args: &[&str]) -> Output {
    std::fs::create_dir_all(gone).unwrap();
    Command::new("sh")
        .arg("-c")
        .arg(r#"cd "$1" && rmdir "$1" && shift && exec "$@""#)
        .arg("sh")
        .arg(gone)
        .arg(env!("CARGO_BIN_EXE_swoosh"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env_remove("SWOOSH_HOME")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// What a home saved is read as written, never against the reader's directory: `status`, `service off`,
/// `service on` and `service rm` run from a working directory that no longer exists, a hand-edited relative path
/// included.
#[test]
fn status_and_service_toggles_run_from_a_deleted_working_directory() {
    let scratch = Scratch::new("gone-cwd");
    keyed(&scratch.home());
    let added = swoosh(
        &scratch.home(),
        &["service", "add", "web=tcp:localhost:3000"],
    );
    assert!(added.status.success(), "{}", text(&added.stderr));
    let serve_toml = scratch.home().join("serve.toml");
    // A hand edit is the only way a relative path is saved; the writer's permissions stay.
    std::fs::write(
        &serve_toml,
        "services = [\"web=tcp:localhost:3000\", \"site=file:./site\"]\n",
    )
    .unwrap();
    let gone = scratch.0.join("gone");
    let out = swoosh_from_a_deleted_cwd(&gone, &scratch.home(), &["service", "off", "web"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        std::fs::read_to_string(&serve_toml)
            .unwrap()
            .contains("off = [\"web\"]"),
        "web is saved off"
    );
    let out = swoosh_from_a_deleted_cwd(&gone, &scratch.home(), &["status"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("web (off), site, when swoosh serve runs"),
        "{}",
        text(&out.stdout)
    );
    let out = swoosh_from_a_deleted_cwd(&gone, &scratch.home(), &["service", "on", "web"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        !std::fs::read_to_string(&serve_toml)
            .unwrap()
            .contains("off = [\"web\"]"),
        "web is saved on"
    );
    let out = swoosh_from_a_deleted_cwd(&gone, &scratch.home(), &["service", "rm", "site"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let saved = std::fs::read_to_string(&serve_toml).unwrap();
    assert!(
        saved.contains("web=tcp:localhost:3000") && !saved.contains("site"),
        "{saved}"
    );
}
