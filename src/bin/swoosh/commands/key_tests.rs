//! `key` and `lock` over homes with no key: where a first key is made, and where it is refused.

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use keystore::Method;
use swoosh::config;
use swoosh::home::Home;
use swoosh::key_file::KeyFile;
use swoosh::testkit::{Counting, TestNode, TestRoot, stored_key, touch_id};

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
const TORN: &str = "this machine's records disagree (root.key is not a root key); swoosh cannot tell which \
                    root it trusts";

/// A home with no key makes one only where its records name no live root: `key` and `lock` refuse any other
/// with the steps `status` prints, before anything is asked, and write nothing. A root whose making did not
/// finish stops `key` alone. Where a key is made, `key` prints it though nobody reads stderr, and `status` sends
/// nobody to `leave`, which refuses there. Red when a key is made under an old standing, or a home with none is
/// left with no way to one.
#[tokio::test]
async fn a_first_key_is_made_only_where_no_live_root_is_named() {
    use Holds::{Pin, RevokedRoot, Root, Standing, TornRoot};

    let unfinished = swoosh::standing::UNFINISHED_MINT;
    // What the home holds, what `key` says where it refuses, and what `lock` does.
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
        let before = bytes(home.dir());
        let shown = KeyCmd {}.show(&home, &mut out, &mut Closed).await;
        let out = String::from_utf8(out).unwrap();
        match (key_says, shown) {
            (Some(says), Err(error)) => {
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
}
