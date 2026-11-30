// Setup helpers here panic on failed setup, which is the intent; exempt this test file from the unwrap lints.
#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `contact add` and `rm` print their results straight to the process's own streams, so the compiled binary
//! is run and its bytes read whole: a result starts with a capital and ends with a period, on the stream
//! it always took.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use bifrost::NodeId;
use swoosh::credential::short;
use swoosh::root_key::RootKey;

/// A scratch home removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `swoosh --home <home> contact <args>`, run to its end with nothing to read.
fn contact(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_swoosh"))
        .arg("--home")
        .arg(home)
        .arg("contact")
        .args(args)
        .env_remove("SWOOSH_HOME")
        .stdin(Stdio::null())
        .output()
        .expect("contact runs")
}

/// What a run printed, each stream whole, after it exited 0.
fn printed(ran: &Output) -> (String, String) {
    assert!(ran.status.success(), "{ran:?}");
    (
        String::from_utf8(ran.stdout.clone()).unwrap(),
        String::from_utf8(ran.stderr.clone()).unwrap(),
    )
}

/// Each result `contact` prints, byte for byte: a machine added (stdout), a root saved, a removal and a
/// removal of nothing (stderr). Red when one goes back to a lowercase line with no period.
#[test]
fn each_contact_result_is_a_sentence() {
    let scratch =
        Scratch(std::env::temp_dir().join(format!("sw-contact-lines-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scratch.0);
    std::fs::create_dir_all(&scratch.0).unwrap();
    let home = scratch.0.as_path();
    let desk = NodeId::from_ed25519_secret(&[5u8; 32]);
    let root = RootKey::from(NodeId::from_ed25519_secret(&[6u8; 32]));

    let added = contact(home, &["add", "alice/desk", &desk.to_string()]);
    assert_eq!(
        printed(&added),
        (
            format!("Added alice/desk -> {}.\n", short(&desk)),
            String::new()
        )
    );
    let saved = contact(home, &["add", "alice", &root.to_string()]);
    assert_eq!(
        printed(&saved),
        (
            String::new(),
            format!("Saved {} as alice's root.\n", root.short())
        )
    );
    let removed = contact(home, &["rm", "alice/desk"]);
    assert_eq!(
        printed(&removed),
        (String::new(), "Removed alice/desk.\n".to_owned())
    );
    let absent = contact(home, &["rm", "alice/desk"]);
    assert_eq!(
        printed(&absent),
        (
            String::new(),
            "No such contact alice/desk; nothing to remove.\n".to_owned()
        )
    );
}
