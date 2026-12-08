// Setup helpers here panic on failed setup, which is the intent; exempt this test file from the unwrap lints.
#![allow(clippy::unwrap_used, clippy::expect_used)]
// The prompts typed here are a Linux machine's: on a Mac, making a root also offers Touch ID.
#![cfg(target_os = "linux")]

//! Two flows a person types, end to end: the real `swoosh` binary on each machine, each machine with its own
//! home, `$HOME` and runtime dir, on loopback with `--local` and `--peer` hints, so nothing leaves the host.
//!
//! - A stolen device loses access once it is revoked where the root is kept: the revoke reaches the other
//!   device through `sync` between two running `serve`s, and that device then refuses it.
//! - The root change `swoosh revoke --help` gives, typed at the desk against a nas: the new root is admitted,
//!   and the old root and a device it made are refused. Its laptop, runner and friend lines are left out.
//!
//! A root act asks its passphrase on the controlling terminal and nowhere else, so each line that asks one runs
//! as `sh -c <line>` with a pseudo-terminal as its controlling terminal and its stdin, as a person's shell has,
//! and the test types each answer once its prompt appears. Its stdout and stderr stay pipes, so the lines it
//! prints are read apart from the prompts. Every other command runs in a session of its own, with no
//! terminal to ask at.

use core::time::Duration;
use std::ffi::OsString;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

use swoosh::passphrase::{Asked, CHOOSE_AGAIN, CHOOSE_FIRST};

/// How long one command may take before the test calls it hung: room for a slow machine, and for the dials a
/// root act makes, each bounded, to devices that are off.
const HUNG: Duration = Duration::from_secs(120);

/// The passphrase the first root is made under.
const FIRST_ROOT: &str = "the first root of these machines";

/// The passphrase the root that replaces it is made under.
const NEW_ROOT: &str = "the root that replaces the first";

/// The end of the question `revoke root:<key>` asks before it acts: "Type <8> to revoke this root for good:".
const FOR_GOOD: &str = "to revoke this root for good:";

/// A machine with no `serve` of its own reaches others over loopback and its hints, never n0.
const LOCAL: (&str, &str) = ("SWOOSH_LOCAL", "1");

/// The lines of `swoosh revoke --help` this test types at the desk, `ed01OLD…` and `ed01NAS…` filled in.
const SERVER_LINK: &str = "(umask 077; swoosh ssh me/nas -- swoosh share ssh $(swoosh --home ~/.swoosh-rescue key) --expires 7d > ~/nas.link)";
const LEAVE_AT_NAS: &str =
    "swoosh --home ~/.swoosh-rescue ssh ~/nas.link -- -t swoosh revoke root:ed01OLD…";
const RETIRE: &str = "swoosh revoke root:ed01OLD…";
const INVITE_NAS: &str = "swoosh invite nas ed01NAS… > nas.invite";
const JOIN_AT_NAS: &str =
    "swoosh --home ~/.swoosh-rescue ssh ~/nas.link -- swoosh join < nas.invite";
const END_THE_LINK: &str =
    "swoosh ssh me/nas -- swoosh revoke - < ~/nas.link; rm -r ~/nas.link ~/.swoosh-rescue";

/// Which stream a chunk came from: the terminal, stdout, stderr.
const TERMINAL: usize = 0;
const STDOUT: usize = 1;
const STDERR: usize = 2;

/// A scratch dir holding every machine's directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sw-typed-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Only this test's owned child is killed and reaped, including on a failed assertion.
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

/// A running `swoosh serve`, killed and reaped on drop, and the hint that reaches it: `<key>=<address>`.
struct Served {
    _child: KillOnDrop,
    hint: String,
}

/// One machine: a directory that is its `$HOME` and the cwd of every line it runs, holding its swoosh home
/// and the runtime dir its `serve` keeps its socket in.
struct Machine {
    dir: PathBuf,
}

impl Machine {
    fn new(scratch: &Scratch, name: &str) -> Self {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = scratch.0.join(name);
        let runtime = dir.join("run");
        std::fs::create_dir_all(&runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self { dir }
    }

    /// `program` as this machine runs it: its home in `SWOOSH_HOME`, so a typed line and a shell `serve`
    /// starts name none; its runtime dir; its `$HOME`, where a line's `~` points; the test's `swoosh` first
    /// on `PATH`; no reach setting from the caller's environment; then `env`.
    fn command(&self, program: &str, env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.dir)
            .env("HOME", &self.dir)
            .env("SWOOSH_HOME", self.dir.join("swoosh"))
            .env("XDG_RUNTIME_DIR", self.dir.join("run"))
            .env("PATH", path());
        for variable in [
            "SWOOSH_LOCAL",
            "SWOOSH_PEER",
            "SWOOSH_RELAY",
            "SWOOSH_RESOLVER",
            "SWOOSH_QUIET",
            "SWOOSH_SERVICE",
            "RUST_LOG",
        ] {
            command.env_remove(variable);
        }
        command.envs(env.iter().copied());
        command
    }

    /// `swoosh <args>` here with `env`, `stdin` written to it, in a session of its own so `/dev/tty` opens
    /// for nothing: what it exited with and wrote. Fails past [`HUNG`] rather than hanging the run.
    fn swoosh(&self, args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> Output {
        let mut command = self.command(env!("CARGO_BIN_EXE_swoosh"), env);
        command
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: runs in the forked child before exec and calls only `setsid`, which is async-signal-safe
        // and touches only the child's own session.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = KillOnDrop(command.spawn().unwrap());
        if let Some(text) = stdin {
            // Dropped at the end of this block, which closes it: the command reads to its end.
            let mut input = child.0.stdin.take().unwrap();
            input.write_all(text.as_bytes()).unwrap();
            input.write_all(b"\n").unwrap();
        }
        let stdout = drained(child.0.stdout.take().unwrap());
        let stderr = drained(child.0.stderr.take().unwrap());
        let deadline = Instant::now() + HUNG;
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "`swoosh {}` was still running after {HUNG:?}",
                args.join(" ")
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        Output {
            status,
            stdout: stdout.join().unwrap(),
            stderr: stderr.join().unwrap(),
        }
    }

    /// `swoosh <args>` here with `env`, which must succeed: its stdout.
    fn ok(&self, args: &[&str], env: &[(&str, &str)]) -> String {
        let output = self.swoosh(args, env, None);
        assert!(
            output.status.success(),
            "`swoosh {}` failed: {}",
            args.join(" "),
            text(&output.stderr)
        );
        text(&output.stdout)
    }

    /// This machine's key, made on first use, as `swoosh key` prints it.
    fn key(&self) -> String {
        self.ok(&["key"], &[]).trim().to_owned()
    }

    /// `swoosh join < <file>` here with `env`, which must succeed: what it said on stderr.
    fn join(&self, invite: &str, env: &[(&str, &str)]) -> String {
        let output = self.swoosh(&["join"], env, Some(invite));
        let stderr = text(&output.stderr);
        assert!(output.status.success(), "join failed: {stderr}");
        stderr
    }

    /// Type `swoosh invite <name> <key>` here, answer the root as `root` says, and return the invite it
    /// prints. Before this machine serves, so it reaches others over loopback alone.
    fn invite(&self, name: &str, key: &str, root: Root) -> String {
        let mut typing = self.typed(&format!("swoosh invite {name} {key}"), &[LOCAL]);
        root.answer(&mut typing);
        let ran = typing.finish().succeeded();
        ran.stdout
            .lines()
            .find(|line| line.starts_with("invite:"))
            .unwrap_or_else(|| panic!("no invite printed: {ran:#?}"))
            .to_owned()
    }

    /// `swoosh serve --local <entries>` here, once its banner names its key and loopback address.
    fn serve(&self, entries: &[&str]) -> Served {
        let mut command = self.command(env!("CARGO_BIN_EXE_swoosh"), &[]);
        command
            .args(["serve", "--local"])
            .args(entries)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = KillOnDrop(command.spawn().expect("serve spawns"));
        let stdout = child.0.stdout.take().expect("piped stdout");
        // Bound both the wait and queued output; the pipe reader may block, never the deadline owner.
        let (sender, lines) = std::sync::mpsc::sync_channel(16);
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                // Keep draining after readiness, without closing the child's output pipe early.
                let _ = sender.send(line);
            }
        });
        let (key, addr) =
            swoosh::testkit::banner::read(lines, Instant::now() + Duration::from_secs(60));
        Served {
            _child: child,
            hint: format!("{key}={addr}"),
        }
    }

    /// `line` typed here at a terminal: `sh -c <line>`, its controlling terminal and stdin a new
    /// pseudo-terminal, its stdout and stderr pipes, with `env`.
    fn typed(&self, line: &str, env: &[(&str, &str)]) -> AtTerminal {
        let (keys, end) = pty();
        let mut command = self.command("sh", env);
        command
            .args(["-c", line])
            .stdin(Stdio::from(end.try_clone().unwrap()))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let terminal = end.as_raw_fd();
        // A session of its own whose controlling terminal is the pseudo-terminal, as a login shell's is, so
        // `/dev/tty` opens it there and in everything the line starts.
        // SAFETY: runs in the forked child before exec and calls only `setsid` and `ioctl`, which are
        // async-signal-safe, on a descriptor the child holds open until its exec.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(terminal, libc::TIOCSCTTY, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().unwrap();
        let (sender, came) = std::sync::mpsc::channel();
        read_as_it_comes(TERMINAL, keys.try_clone().unwrap(), sender.clone());
        read_as_it_comes(STDOUT, child.stdout.take().unwrap(), sender.clone());
        read_as_it_comes(STDERR, child.stderr.take().unwrap(), sender);
        AtTerminal {
            line: line.to_owned(),
            child,
            keys,
            _end: end,
            came,
            seen: Default::default(),
            asked_to: [0; 3],
            ended: [false; 3],
        }
    }
}

/// How the desk's root answers an act: a first invite chooses its passphrase, typed twice; every later act
/// types it once.
#[derive(Clone, Copy)]
enum Root {
    Make(&'static str),
    Open(&'static str),
}

impl Root {
    fn answer(self, typing: &mut AtTerminal) {
        match self {
            Self::Make(passphrase) => {
                typing.answer(CHOOSE_FIRST, passphrase);
                typing.answer(CHOOSE_AGAIN, passphrase);
            }
            Self::Open(passphrase) => typing.answer(&Asked::Root.prompt(), passphrase),
        }
    }
}

/// A line running at a terminal. Its three streams are read as they come, each on a thread, so a full buffer
/// never holds it. On drop, a line still running is ended with its whole process group, which its `sh`
/// leads, so an `ssh` or a bridge it started is not left behind.
struct AtTerminal {
    line: String,
    child: Child,
    /// The end the test reads the terminal from and types at.
    keys: File,
    /// The line's end, held until the run is read: the terminal outlives the line's own copies of it.
    _end: File,
    came: Receiver<(usize, Option<Vec<u8>>)>,
    /// What each stream wrote so far, by [`TERMINAL`], [`STDOUT`] and [`STDERR`].
    seen: [Vec<u8>; 3],
    /// Where in each stream the next prompt is looked for: past the last one answered.
    asked_to: [usize; 3],
    /// Which streams have ended.
    ended: [bool; 3],
}

impl AtTerminal {
    /// Take what one stream wrote within `wait`: false when nothing came.
    fn take(&mut self, wait: Duration) -> bool {
        match self.came.recv_timeout(wait) {
            Ok((at, Some(chunk))) => {
                self.seen[at].extend(chunk);
                true
            }
            Ok((at, None)) => {
                self.ended[at] = true;
                true
            }
            Err(_) => false,
        }
    }

    /// Wait until `prompt` appears on any stream past the last prompt answered, then type `reply` and Enter.
    /// A prompt swoosh asks here comes on the terminal; one a far machine asks over `ssh -t` comes on stdout.
    fn answer(&mut self, prompt: &str, reply: &str) {
        let deadline = Instant::now() + HUNG;
        loop {
            for at in [TERMINAL, STDOUT, STDERR] {
                if let Some(found) = find(&self.seen[at][self.asked_to[at]..], prompt.as_bytes()) {
                    self.asked_to[at] += found + prompt.len();
                    self.keys
                        .write_all(format!("{reply}\n").as_bytes())
                        .unwrap();
                    return;
                }
            }
            // Once both pipes have ended the line is over, and only its terminal's last bytes are waited for.
            let left = deadline.saturating_duration_since(Instant::now());
            let wait = if self.ended[STDOUT] && self.ended[STDERR] {
                left.min(Duration::from_secs(2))
            } else {
                left
            };
            assert!(
                self.take(wait),
                "`{}` never asked {prompt:?}:\n{}",
                self.line,
                self.shown()
            );
        }
    }

    /// Wait for the line to end, then read its pipes to their end and its terminal until it goes quiet.
    fn finish(mut self) -> Ran {
        let deadline = Instant::now() + HUNG;
        let status: ExitStatus = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "`{}` did not end:\n{}",
                self.line,
                self.shown()
            );
            self.take(Duration::from_millis(50));
        };
        while !(self.ended[STDOUT] && self.ended[STDERR]) && Instant::now() < deadline {
            self.take(deadline.saturating_duration_since(Instant::now()));
        }
        // The terminal never ends while its end is held here.
        while self.take(Duration::from_millis(200)) {}
        Ran {
            line: core::mem::take(&mut self.line),
            code: status.code(),
            stdout: text(&self.seen[STDOUT]),
            stderr: text(&self.seen[STDERR]),
        }
    }

    /// Every stream so far, for a failure's message.
    fn shown(&self) -> String {
        format!(
            "terminal: {:?}\nstdout: {:?}\nstderr: {:?}",
            text(&self.seen[TERMINAL]),
            text(&self.seen[STDOUT]),
            text(&self.seen[STDERR])
        )
    }
}

impl Drop for AtTerminal {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // SAFETY: `kill` reads no memory. The group is the one this line's `setsid` made, and its leader
            // is not yet reaped, so its id names no other group.
            unsafe {
                libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}

/// How a line typed at a terminal ended, and what each stream showed.
#[derive(Debug)]
struct Ran {
    line: String,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Ran {
    fn succeeded(self) -> Self {
        assert_eq!(self.code, Some(0), "`{}` failed: {self:#?}", self.line);
        self
    }
}

/// `PATH` with the test's `swoosh` first, so a typed line and a far machine's shell run this build.
fn path() -> OsString {
    let bin = Path::new(env!("CARGO_BIN_EXE_swoosh"))
        .parent()
        .unwrap()
        .to_path_buf();
    let rest = std::env::var_os("PATH").unwrap_or_default();
    std::env::join_paths(core::iter::once(bin).chain(std::env::split_paths(&rest))).unwrap()
}

/// All of `from`, read on a thread to its end.
fn drained(mut from: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all);
        all
    })
}

/// `from`'s bytes as they come, tagged `at`, on a thread, then `None` once it ends or fails: a terminal fails
/// once every end of it closes.
fn read_as_it_comes(
    at: usize,
    mut from: impl Read + Send + 'static,
    to: Sender<(usize, Option<Vec<u8>>)>,
) {
    std::thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(read @ 1..) = from.read(&mut chunk) {
            if to.send((at, Some(chunk[..read].to_vec()))).is_err() {
                return;
            }
        }
        let _ = to.send((at, None));
    });
}

/// A new pseudo-terminal: the end this process reads and types at, and the end a line is given.
fn pty() -> (File, File) {
    use std::os::fd::{FromRawFd as _, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt as _;

    // `ptsname` writes a buffer every thread shares, and tests run on threads: one terminal at a time.
    static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let held = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: each call is checked before its result is used; the descriptor `posix_openpt` returns is
    // owned by the `OwnedFd` alone, and `ptsname`'s buffer is copied out while `held` keeps every other
    // caller here out.
    let (keys, path) = unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(fd >= 0, "posix_openpt: {}", std::io::Error::last_os_error());
        let keys = OwnedFd::from_raw_fd(fd);
        assert_eq!(libc::grantpt(fd), 0, "{}", std::io::Error::last_os_error());
        assert_eq!(libc::unlockpt(fd), 0, "{}", std::io::Error::last_os_error());
        let name = libc::ptsname(fd);
        assert!(!name.is_null(), "{}", std::io::Error::last_os_error());
        let path = core::ffi::CStr::from_ptr(name).to_str().unwrap().to_owned();
        (keys, path)
    };
    drop(held);
    // Opened here with no claim on it, so this process never takes it as its own terminal.
    let end = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(path)
        .unwrap();
    (File::from(keys), end)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The whole root key `join` printed: the `ed01…` after its first `root:`.
fn root_key_in(joined: &str) -> String {
    let at = joined
        .find("root:ed01")
        .unwrap_or_else(|| panic!("join named no root: {joined}"));
    let key: String = joined[at + "root:".len()..]
        .chars()
        .take_while(char::is_ascii_alphanumeric)
        .collect();
    assert_eq!(key.len(), 56, "join printed the root's whole key: {joined}");
    key
}

/// A recipe line with the old root's key and nas's key filled in.
fn fill(line: &str, old: &str, nas: &str) -> String {
    line.replace("ed01OLD…", old).replace("ed01NAS…", nas)
}

/// A nas whose own `serve` is off while the root revokes a stolen device is told by a sync between the two
/// running `serve`s, and then refuses the stolen device, which reached it before. Red when the revoke does
/// nothing, or nas never takes it.
#[test]
fn a_stolen_device_loses_access_after_revoke() {
    let scratch = Scratch::new("stolen");
    let desk = Machine::new(&scratch, "desk");
    let nas = Machine::new(&scratch, "nas");
    let stolen = Machine::new(&scratch, "stolen");

    // Each device makes its key; where the root is kept, the first invite makes the root.
    let nas_invite = desk.invite("nas", &nas.key(), Root::Make(FIRST_ROOT));
    let stolen_invite = desk.invite("stolen", &stolen.key(), Root::Open(FIRST_ROOT));
    let desk_serve = desk.serve(&["ping"]);
    let to_desk = [LOCAL, ("SWOOSH_PEER", desk_serve.hint.as_str())];
    nas.join(&nas_invite, &to_desk);
    stolen.join(&stolen_invite, &to_desk);

    let nas_serve = nas.serve(&["ping"]);
    let hints = format!("{},{}", desk_serve.hint, nas_serve.hint);
    let from_stolen = [LOCAL, ("SWOOSH_PEER", hints.as_str())];
    // The list names your devices, so the stolen device reaches nas as `me/nas`.
    stolen.ok(&["sync"], &from_stolen);
    let before = stolen.swoosh(&["ping", "me/nas", "-c", "1"], &from_stolen, None);
    assert!(
        before.status.success(),
        "the device reaches nas before the revoke: {}",
        text(&before.stderr)
    );

    // nas is off while the root revokes, so only a sync brings it the revoke. The desk serves, so its
    // commands go through that `serve`, which `--local` already binds.
    drop(nas_serve);
    let mut revoke = desk.typed("swoosh revoke me/stolen", &[]);
    Root::Open(FIRST_ROOT).answer(&mut revoke);
    let revoked = revoke.finish().succeeded();
    assert!(
        revoked.stderr.contains("Revoked me/stolen."),
        "{revoked:#?}"
    );

    let nas_serve = nas.serve(&["ping"]);
    nas.ok(&["sync"], &[("SWOOSH_PEER", desk_serve.hint.as_str())]);
    // nas's running `serve` re-reads `revoked` at most once per debounce.
    std::thread::sleep(nauthy::STAT_DEBOUNCE + Duration::from_millis(100));

    let hints = format!("{},{}", desk_serve.hint, nas_serve.hint);
    let from_stolen = [LOCAL, ("SWOOSH_PEER", hints.as_str())];
    let after = stolen.swoosh(&["ping", "me/nas", "-c", "1"], &from_stolen, None);
    let stderr = text(&after.stderr);
    assert_eq!(after.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr.lines().next(),
        Some("error: me/nas refused ping"),
        "{stderr}"
    );
}

/// The root change, typed as `swoosh revoke --help` gives it, desk and nas only: after it the desk reaches
/// nas as a device of the new root, and a device the old root made is refused there. Red when a line is
/// dropped or does nothing.
#[test]
fn root_change_end_to_end() {
    let scratch = Scratch::new("root-change");
    let desk = Machine::new(&scratch, "desk");
    let nas = Machine::new(&scratch, "nas");
    let phone = Machine::new(&scratch, "phone");

    // The lines typed below are the help's own.
    let help = desk.swoosh(&["revoke", "--help"], &[], None);
    let help = format!("{}{}", text(&help.stdout), text(&help.stderr));
    for line in [
        SERVER_LINK,
        LEAVE_AT_NAS,
        RETIRE,
        INVITE_NAS,
        JOIN_AT_NAS,
        END_THE_LINK,
    ] {
        let typed = format!("  desk$   {line}");
        assert!(help.lines().any(|shown| shown == typed), "{line}: {help}");
    }

    // The old root, made at the desk, and its two devices: nas serves a shell and ping.
    let nas_key = nas.key();
    let nas_invite = desk.invite("nas", &nas_key, Root::Make(FIRST_ROOT));
    let phone_invite = desk.invite("phone", &phone.key(), Root::Open(FIRST_ROOT));
    let old = root_key_in(&nas.join(&nas_invite, &[LOCAL]));
    phone.join(&phone_invite, &[LOCAL]);
    let nas_serve = nas.serve(&["ssh", "ping"]);
    let to_nas = [LOCAL, ("SWOOSH_PEER", nas_serve.hint.as_str())];
    let before = phone.swoosh(&["ping", &nas_key, "-c", "1"], &to_nas, None);
    assert!(
        before.status.success(),
        "the old root's device reaches nas before the change: {}",
        text(&before.stderr)
    );

    // The token `revoke root:` asks for: the 8 characters after the key's `ed01`.
    let token = &old[4..12];
    desk.typed(SERVER_LINK, &to_nas).finish().succeeded();
    let link = std::fs::read_to_string(desk.dir.join("nas.link")).unwrap();
    assert!(link.starts_with("swoosh:"), "the server link: {link:?}");
    // nas's running `serve` re-reads its ledger of links at most once per debounce.
    std::thread::sleep(nauthy::STAT_DEBOUNCE + Duration::from_millis(100));

    let mut leave = desk.typed(&fill(LEAVE_AT_NAS, &old, &nas_key), &to_nas);
    leave.answer(FOR_GOOD, token);
    let left = leave.finish().succeeded();
    assert!(left.stdout.contains("left root:"), "{left:#?}");

    let mut retire = desk.typed(&fill(RETIRE, &old, &nas_key), &to_nas);
    retire.answer(FOR_GOOD, token);
    Root::Open(FIRST_ROOT).answer(&mut retire);
    let retired = retire.finish().succeeded();
    assert!(
        retired.stderr.contains("your root, on this machine."),
        "{retired:#?}"
    );

    let mut invite = desk.typed(&fill(INVITE_NAS, &old, &nas_key), &to_nas);
    Root::Make(NEW_ROOT).answer(&mut invite);
    invite.finish().succeeded();
    desk.typed(JOIN_AT_NAS, &to_nas).finish().succeeded();
    // nas's running `serve` re-reads its pin at most once per debounce.
    std::thread::sleep(nauthy::STAT_DEBOUNCE + Duration::from_millis(100));

    let ended = desk.typed(END_THE_LINK, &to_nas).finish().succeeded();
    assert!(ended.stderr.contains("Revoked the link."), "{ended:#?}");
    assert!(!desk.dir.join("nas.link").exists(), "{ended:#?}");

    // The new root is admitted: the desk, its device now, reaches nas.
    let new = desk.swoosh(&["ping", "me/nas", "-c", "1"], &to_nas, None);
    assert!(
        new.status.success(),
        "the new root's device reaches nas: {}",
        text(&new.stderr)
    );
    // The old root is refused, and with it the device it made.
    let after = phone.swoosh(&["ping", &nas_key, "-c", "1"], &to_nas, None);
    let stderr = text(&after.stderr);
    assert_eq!(after.status.code(), Some(1), "{stderr}");
    assert!(
        stderr
            .lines()
            .next()
            .is_some_and(|line| line.starts_with("error: ") && line.ends_with(" refused ping")),
        "{stderr}"
    );
}
