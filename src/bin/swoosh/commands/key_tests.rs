//! `key` and `lock` over homes with no key: where a first key is made, and where it is refused.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clap::Parser as _;
use keystore::{Method, Passphrase};
use swoosh::config;
use swoosh::home::{Home, HomeWrite};
use swoosh::identity::{Identity, Made};
use swoosh::key_file::KeyFile;
use swoosh::passphrase::{Asked, Choice, Prompt};
use swoosh::testkit::{Counting, TestNode, TestRoot, stored_key, touch_id};
use swoosh::touch::TouchHere;

use super::KeyCmd;

/// The key the home's records were made under, which no backup kept.
const OWN: u8 = 0x11;
/// The root, whose key file the fixture is.
const ROOT: u8 = 0x21;

/// A stderr whose reader is gone.
struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the reader is gone"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("the reader is gone"))
    }
}

impl crate::screen::Paint for Closed {}

/// A prompt that answers as `.1` does, in whose home `.0` a pin arrives once it says what is made, which is after
/// the check made before anything is asked.
struct Pinned(Home, Counting);

impl Prompt for Pinned {
    fn terminal(&self) -> bool {
        true
    }

    fn unlock(&mut self, asked: Asked<'_>) -> eyre::Result<Passphrase> {
        self.1.unlock(asked)
    }

    fn choose(&mut self, asked: Asked<'_>) -> eyre::Result<Choice> {
        self.1.choose(asked)
    }

    fn say(&mut self, line: &str) {
        self.1.say(line);
    }

    fn warn(&mut self, line: &str) {
        put(&self.0, Holds::Pin);
        self.1.warn(line);
    }

    fn touch_here(&self) -> TouchHere {
        self.1.touch_here()
    }
}

/// What a keyless home holds.
#[derive(Debug, Clone, Copy)]
enum Holds {
    Pin,
    Standing,
    Root,
    TornRoot,
    RevokedRoot,
}

fn put(home: &Home, holds: Holds) {
    let root = TestRoot::seeded(ROOT);
    let private = |bytes: &[u8]| {
        use std::os::unix::fs::PermissionsExt as _;

        std::fs::write(home.root_key(), bytes).unwrap();
        std::fs::set_permissions(home.root_key(), std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    match holds {
        Holds::Pin => {
            config::write_signet(&swoosh::testkit::lock(), home, root.node_id()).unwrap();
        }
        Holds::Standing => {
            let until = SystemTime::now() + core::time::Duration::from_secs(90 * 24 * 60 * 60);
            let badge = root
                .device_badge(TestNode::seeded(OWN).node_id(), until)
                .unwrap();
            config::write_badge(&swoosh::testkit::lock(), home, &badge).unwrap();
        }
        Holds::Root => private(&touch_id::ROOT_PASSPHRASE_AND_TOUCH_ID),
        Holds::TornRoot => private(b"torn"),
        Holds::RevokedRoot => swoosh::revoked::add(
            &swoosh::testkit::lock(),
            home,
            [nauthy::Revocation::Key(root.verify_key())],
        )
        .unwrap(),
    }
}

/// Every file under `dir`, with its bytes.
fn bytes(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.push((path.clone(), Vec::new()));
            found.extend(bytes(&path));
        } else {
            found.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    found.sort();
    found
}

const RESTORED: &str = "this machine's key is not in this home\n  System backups leave it out.\n  \
                        To start over:\n    swoosh leave";
const RESTORED_KEEPER: &str = "this machine's key is not in this home\n  System backups leave it out.\n  \
                               A root kept on this machine stays.\n  To start over:\n    swoosh leave\n  \
                               Then:\n    swoosh invite <name> <key>";
const TORN: &str = "this machine's records disagree (root.key is not a root key)\n  This machine cannot \
                    tell which root to trust.";

/// A home with no key makes one only where its records name no live root: `key` and `lock`, bare or not, refuse
/// any other with the steps `status` prints, before anything is asked, and write nothing. A root whose making did not
/// finish stops `key`, `serve` and `share` alone. Where a key is made, `key` prints it though nobody reads
/// stderr, and `status` sends nobody to `leave`, which refuses there. A pin that arrives while `lock` waits at
/// its prompt stops it the same way. The lines that say one was made name a lock that can be put on it there.
/// Red when a key is made under an old standing, or a home with none is left with no way to one.
#[tokio::test]
async fn a_first_key_is_made_only_where_no_live_root_is_named() {
    use Holds::{Pin, RevokedRoot, Root, Standing, TornRoot};

    let unfinished = swoosh::standing::UNFINISHED_MINT;
    // What the home holds, what `key` says where it refuses, and what `lock` does, bare or not.
    let shapes: [(&[Holds], Option<&str>, Option<&str>); 9] = [
        (&[Pin, Standing], Some(RESTORED), Some(RESTORED)),
        (&[Pin], Some(RESTORED), Some(RESTORED)),
        (&[Standing], Some(RESTORED), Some(RESTORED)),
        (
            &[Pin, Standing, Root],
            Some(RESTORED_KEEPER),
            Some(RESTORED_KEEPER),
        ),
        (&[TornRoot], Some(TORN), Some(TORN)),
        (&[Root], Some(unfinished), None),
        (&[Pin, Standing, RevokedRoot], None, None),
        (&[Root, RevokedRoot], None, None),
        (&[RevokedRoot], None, None),
    ];
    for (at, (shape, key_says, lock_says)) in shapes.into_iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("swoosh-key-{}-{at}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        config::create_store_dir(&dir).unwrap();
        let home = Home::resolve(Some(dir.clone())).unwrap();
        for holds in shape {
            put(&home, *holds);
        }
        let before = bytes(home.dir());

        let (mut out, mut err) = (Vec::new(), Vec::new());
        let Some(crate::Command::Lock(bare)) = crate::Cli::try_parse_from(["swoosh", "lock"])
            .unwrap()
            .command
        else {
            panic!("not lock");
        };
        let bare = bare
            .lock(&home, &mut Counting::refusing(), &mut out, &mut err)
            .await
            .map_err(|error| format!("{error:#}"));
        assert_eq!(bare.err().as_deref(), lock_says, "{shape:?}");
        assert_eq!(out.is_empty(), lock_says.is_some(), "{shape:?}");
        assert_eq!(
            (err, bytes(home.dir())),
            (Vec::new(), before.clone()),
            "{shape:?}"
        );

        for method in [Method::Passphrase, Method::TouchId] {
            let mut prompt = Counting::refusing().at_this_mac(keystore::Health::Live);
            let locked = swoosh::identity::lock(&home, method, false, &mut prompt)
                .await
                .map_err(|error| format!("{error:#}"));
            if let Some(says) = lock_says {
                assert_eq!(locked, Err(says.to_owned()), "{shape:?} {method:?}");
                assert!(prompt.said().is_empty(), "{shape:?} {method:?}");
                assert_eq!(bytes(home.dir()), before, "{shape:?} {method:?}");
            } else {
                // Past the gate: it goes on to say what it makes.
                assert!(!prompt.said().is_empty(), "{shape:?} {locked:?}");
            }
            assert!(!home.key().exists(), "{shape:?} {method:?}");
        }

        let (mut out, mut report) = (Vec::new(), Vec::new());
        crate::commands::status::report::run_to(&home, &mut report, &mut Vec::new())
            .await
            .unwrap();
        let report = String::from_utf8(report).unwrap();
        // `key` refuses under `home.lock`, which makes that file; it writes no other.
        drop(HomeWrite::take(&home).await.unwrap());
        let before = bytes(home.dir());
        let here = TouchHere::OverSsh("SSH_TTY");
        let shown = KeyCmd {}.show(&home, here, &mut out, &mut Closed).await;
        let out = String::from_utf8(out).unwrap();
        match (key_says, shown) {
            (Some(says), Err(error)) => {
                // `serve` and `share` take theirs here.
                let resolved = swoosh::identity::resolve(Identity::Persisted, &home).await;
                let refused = resolved.err().map(|error| format!("{error:#}"));
                assert_eq!(refused.as_deref(), Some(says), "{shape:?}");
                assert_eq!(format!("{error:#}"), says, "{shape:?}");
                assert_eq!((out.as_str(), bytes(home.dir())), ("", before), "{shape:?}");
                assert_eq!(
                    report.contains("swoosh leave"),
                    says.contains("swoosh leave"),
                    "{shape:?}: {report}"
                );
            }
            (None, Ok(())) => {
                let key = stored_key(&KeyFile::machine(&home));
                assert_eq!(out, format!("{key}\n"), "{shape:?}");
                assert!(!report.contains("swoosh leave"), "{shape:?}: {report}");
            }
            (says, shown) => panic!("{shape:?}: {says:?}, got {shown:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    for (method, beside, says) in [
        (Method::Passphrase, None, RESTORED),
        (Method::TouchId, None, RESTORED),
        (Method::TouchId, Some(Root), RESTORED_KEEPER),
    ] {
        let dir = std::env::temp_dir().join(format!("swoosh-key-{}-pinned", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        config::create_store_dir(&dir).unwrap();
        let home = Home::resolve(Some(dir.clone())).unwrap();
        if let Some(holds) = beside {
            put(&home, holds);
        }
        let counting = Counting::new(["correct horse battery staple"]);
        let mut prompt = Pinned(home.clone(), counting.at_this_mac(keystore::Health::Live));
        let refused = swoosh::identity::lock(&home, method, false, &mut prompt)
            .await
            .unwrap_err();
        assert_eq!(format!("{refused:#}"), says, "{method:?} {beside:?}");
        assert!(prompt.1.touches().is_empty(), "{method:?} {beside:?}");
        assert!(!home.key().exists(), "{method:?} {beside:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // The lines for a made key: the step is one that works where `key` ran, and a failure after the write is
    // said before the verb's own screen.
    let made = Made {
        key: TestNode::seeded(OWN).node_id(),
        failed: Some("synced nothing".to_owned()),
    };
    for (here, step) in [
        (TouchHere::Here, "Touch ID:\n  swoosh lock touch-id"),
        (
            TouchHere::OverSsh("SSH_TTY"),
            "a passphrase:\n  swoosh lock passphrase",
        ),
        (
            TouchHere::NoEnclave,
            "a passphrase:\n  swoosh lock passphrase",
        ),
    ] {
        let mut err = Vec::new();
        super::made(Some(&made), here, &mut err);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "Made this machine's key, with no lock.\nTo lock it with {step}\n\nwarning: the key file was \
                 written, but a step after it failed\n  failure   synced nothing\n\n"
            )
        );
    }

    // A key that came in an invite says so under it, on stderr, joined or not, and `status` says it too: beside
    // its root the pair alone, with no root the pair and the step that sets the key aside.
    let dir = std::env::temp_dir().join(format!("swoosh-key-{}-invited", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    config::create_store_dir(&dir).unwrap();
    let home = Home::resolve(Some(dir.clone())).unwrap();
    swoosh::identity::make_machine_dir(&home).unwrap();
    keystore::KeyFile::new(home.key())
        .write(
            &keystore::Secret::take(&mut TestNode::seeded(OWN).seed()),
            keystore::Protection::Plain,
        )
        .unwrap();
    swoosh::identity::InviteMark {
        key: TestNode::seeded(OWN).node_id(),
        root: TestRoot::seeded(ROOT).node_id(),
    }
    .write(&swoosh::testkit::lock(), &home)
    .unwrap();
    let step = "To set the key aside:\n  swoosh leave\n";
    for joined in [false, true] {
        if joined {
            put(&home, Holds::Pin);
            put(&home, Holds::Standing);
        }
        let (mut out, mut err) = (Vec::new(), Vec::new());
        KeyCmd {}
            .show(&home, TouchHere::NoEnclave, &mut out, &mut err)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{}\n", TestNode::seeded(OWN).node_id())
        );
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "This machine's key came in an invite.\nWhoever made the invite may hold the key too.\n"
        );
        let mut report = Vec::new();
        crate::commands::status::report::run_to(&home, &mut report, &mut Vec::new())
            .await
            .unwrap();
        let report = String::from_utf8(report).unwrap();
        let said = if joined {
            "This machine's key came in an invite.\nWhoever made the invite may hold the key too.\n"
        } else {
            "This machine's key came in an invite from a root it does not trust.\nWhoever made the invite \
             may hold the key too.\nTo set the key aside:\n  swoosh leave\n"
        };
        assert!(report.contains(said), "joined {joined}: {report}");
        assert_eq!(report.contains(step), !joined, "joined {joined}: {report}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
