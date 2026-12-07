// Setup helpers here panic on failed setup, which is the intent; exempt this test file from the unwrap lints.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `<home>/serve.toml` end to end, through the compiled binary: a `serve` saves its relay only once its
//! routes bind, a relay the file keeps is read when the file is, by every verb that reads it, and a service
//! added while `serve` runs is named and starts on the next bare start. Only the exact spawned pid is ever
//! signalled.

use core::time::Duration;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A scratch home removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let home = std::env::temp_dir().join(format!("sw-serve-toml-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).expect("scratch home");
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("0700");
        Self(home)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `swoosh --home <home> <args>`, run to its end with nothing to read.
fn swoosh(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_swoosh"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env_remove("SWOOSH_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("swoosh runs")
}

/// A `serve --relay` that refuses after its bind, before its routes bind, saves nothing: the next verb
/// under the home is not pointed at a relay no `serve` ever ran with.
#[test]
fn a_serve_that_did_not_start_saves_no_relay() {
    let scratch = Scratch::new("no-start");
    // A receive service is never public, so `--public web` refuses once the transport is bound.
    let web = format!("web=recv:{}", scratch.0.join("inbox").display());
    let out = swoosh(
        &scratch.0,
        &[
            "serve",
            "--relay",
            "https://relay.example/",
            "--public",
            "web",
            &web,
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let kept = std::fs::read_to_string(scratch.0.join("serve.toml")).unwrap_or_default();
    assert!(!kept.contains("relay"), "nothing saved: {kept}");
}

/// A relay `serve.toml` keeps that is not a usable one is damage the file is read with: `service off`
/// refuses on it, naming the key, before it writes anything.
#[test]
fn a_bad_relay_in_serve_toml_is_refused_where_the_file_is_read() {
    use std::os::unix::fs::OpenOptionsExt as _;

    let scratch = Scratch::new("bad-relay");
    let path = scratch.0.join("serve.toml");
    let text = "relay = \"http://relay.example\"\n";
    std::io::Write::write_all(
        &mut std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap(),
        text.as_bytes(),
    )
    .unwrap();
    let out = swoosh(&scratch.0, &["service", "off", "speed"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        format!(
            "error: the relay in {} is not a usable relay, and swoosh will not fall back to the default one\n",
            path.display()
        )
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "unchanged");
}

/// A spawned child killed and reaped on drop, so a failing test never orphans it.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `swoosh --home <home> <args>` with its runtime directory at `run`, run to its end.
fn swoosh_in(home: &Path, run: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_swoosh"))
        .arg("--home")
        .arg(home)
        .args(args)
        .env("XDG_RUNTIME_DIR", run)
        .env_remove("SWOOSH_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("swoosh runs")
}

/// Start `swoosh serve <args>` on `home` with `--local`, which reaches no server, and read its whole
/// banner. A piped banner says how to stop it on no line, so the run is given a day with `--expires`:
/// the line that says when it stops closes the banner, piped too. Returns the child, the banner, and its
/// stderr lines as they come.
fn serve(
    home: &Path,
    run: &Path,
    args: &[&str],
) -> (KillOnDrop, String, std::sync::mpsc::Receiver<String>) {
    use std::io::{BufRead as _, Read as _};

    let mut serve = KillOnDrop(
        Command::new(env!("CARGO_BIN_EXE_swoosh"))
            .arg("--home")
            .arg(home)
            .args(["serve", "--local", "--expires", "1d"])
            .args(args)
            .env("XDG_RUNTIME_DIR", run)
            .env_remove("SWOOSH_HOME")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("serve spawns"),
    );
    let stderr = serve.0.stderr.take().expect("piped stderr");
    let (lines, said) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let mut stdout = serve.0.stdout.take().expect("piped stdout");
    let mut seen = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut byte = [0u8; 1];
    let closed = |seen: &[u8]| {
        let seen = String::from_utf8_lossy(seen);
        seen.contains("swoosh is serving")
            && seen
                .rsplit_once("\nServing until ")
                .is_some_and(|(_, line)| line.ends_with(").\n"))
    };
    while !closed(&seen) {
        assert!(
            std::time::Instant::now() < deadline,
            "serve never became ready"
        );
        if stdout.read(&mut byte).expect("read serve's banner") == 0 {
            panic!("serve exited before it was ready");
        }
        seen.push(byte[0]);
    }
    (serve, String::from_utf8_lossy(&seen).into_owned(), said)
}

/// A service added to `serve.toml` while `serve` runs is not served live: the run says, once, that it
/// applies to the next bare `serve`, and `status` still lists only what the run started. The next bare
/// start serves it; repeating explicit constructors keeps their selection.
#[test]
fn a_service_added_to_serve_toml_starts_on_the_next_serve() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = Scratch::new("added");
    let home = scratch.0.join("home");
    let run = scratch.0.join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();

    std::fs::create_dir_all(&home).unwrap();
    let path = home.join("serve.toml");
    let original = "services = []\noff = [\"unused\"]\n";
    std::fs::write(&path, original).unwrap();
    // The key first, so the run's first line on stderr is the one this reads, not the made lines.
    assert!(swoosh_in(&home, &run, &["key"]).status.success());
    let (first, banner, said) = serve(&home, &run, &["ping"]);
    assert!(banner.contains("\n\n  key            "), "{banner}");
    assert!(
        banner.contains("serving\n  selection       this run only (not saved)\n"),
        "{banner}"
    );
    assert!(
        banner.contains("  ping            your devices  ping:\n"),
        "{banner}"
    );
    assert!(
        banner.contains("  saved services  apply to the next bare or --with/--without serve\n"),
        "{banner}"
    );
    let resolved = swoosh::home::Home::resolve(Some(home.clone())).unwrap();
    let kept = swoosh::serve_toml::ServeToml::read(&resolved).unwrap();
    assert_eq!(
        kept.services,
        Some(vec![]),
        "launch preserves saved membership"
    );
    assert_eq!(
        kept.off,
        std::collections::BTreeSet::from(["unused".to_owned()]),
        "launch preserves off names"
    );
    std::fs::write(
        &path,
        "services = [\"ping=ping:\", \"speed=speed:\"]\noff = [\"unused\"]\n",
    )
    .unwrap();

    let line = said
        .recv_timeout(Duration::from_secs(10))
        .expect("the run names what waits");
    assert_eq!(line, "warning: service speed changed in serve.toml");
    // The line under the head says what the change waits for.
    assert_eq!(
        said.recv_timeout(Duration::from_secs(10))
            .expect("the line under the head"),
        "  It applies to the next bare start, or one with --with or --without."
    );
    let status = swoosh_in(&home, &run, &["status"]);
    assert!(
        String::from_utf8_lossy(&status.stdout).contains("\n  serving        ping\n"),
        "the route stays absent: {}",
        String::from_utf8_lossy(&status.stdout)
    );
    assert!(
        said.recv_timeout(Duration::from_secs(3)).is_err(),
        "the line is said once"
    );
    drop(first);

    let (repeated, banner, _) = serve(&home, &run, &["ping"]);
    assert!(banner.contains("this run only (not saved)\n"), "{banner}");
    assert!(
        banner.contains("  ping            your devices          ping:\n"),
        "{banner}"
    );
    assert!(
        !banner
            .lines()
            .any(|line| line.contains("speed") && line.contains("your devices")),
        "{banner}"
    );
    assert!(
        banner.contains("  speed           saved for bare start  speed:\n"),
        "{banner}"
    );
    drop(repeated);

    let (_next, banner, _) = serve(&home, &run, &[]);
    assert!(
        banner.contains("serving\n  selection  saved services\n"),
        "{banner}"
    );
    assert!(
        banner.contains("  ping       your devices  ping:\n"),
        "{banner}"
    );
    assert!(
        banner.contains("  speed      your devices  speed:\n"),
        "{banner}"
    );
}

/// An explicit start on a home that never saved a list differs from the defaults from its first moment,
/// and that is the selection, not a change: neither the banner nor the watch calls the defaults saved.
/// A real later edit is named once, by itself.
#[test]
fn an_explicit_start_on_a_fresh_home_names_only_later_saved_changes() {
    use std::os::unix::fs::PermissionsExt as _;

    let scratch = Scratch::new("fresh-explicit");
    let home = scratch.0.join("home");
    let run = scratch.0.join("run");
    std::fs::create_dir_all(&run).unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();

    let (_serving, banner, said) = serve(&home, &run, &["ping"]);
    assert!(!banner.contains("saved for bare start"), "{banner}");
    let saved = |line: &String| line.contains("changed in serve.toml");
    assert!(
        !said_within(&said, Duration::from_secs(3)).iter().any(saved),
        "nothing was saved or changed"
    );

    std::fs::write(
        home.join("serve.toml"),
        "services = [\"ping=ping:\", \"speed=speed:\", \"web=tcp:localhost:3000\"]\n",
    )
    .unwrap();
    let line = core::iter::from_fn(|| said.recv_timeout(Duration::from_secs(10)).ok())
        .find(saved)
        .expect("the run names the change");
    assert_eq!(line, "warning: service web changed in serve.toml");
    // The line under the head says what the change waits for.
    assert_eq!(
        said.recv_timeout(Duration::from_secs(10))
            .expect("the line under the head"),
        "  It applies to the next bare start, or one with --with or --without."
    );
    assert!(
        !said_within(&said, Duration::from_secs(3)).iter().any(saved),
        "the change is named once"
    );
}

/// The lines `said` gives within `wait`, longer than the run's one-second check, so a line it would say
/// has had time to come.
fn said_within(said: &std::sync::mpsc::Receiver<String>, wait: Duration) -> Vec<String> {
    let deadline = std::time::Instant::now() + wait;
    core::iter::from_fn(|| {
        said.recv_timeout(deadline.checked_duration_since(std::time::Instant::now())?)
            .ok()
    })
    .collect()
}
