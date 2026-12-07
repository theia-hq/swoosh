//! `sync`: how it reads each reply, what it prints, and where it refuses.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use clap::Parser as _;
use keystore::{KeyFile, Protection};
use swoosh::home::Home;
use swoosh::roster::Epoch;
use swoosh::sync::{Answer, Reply};
use swoosh::testkit::{TestNode, TestRoot};

use super::{Row, refuse_unless_device, report};

#[test]
fn sync_reads_each_reply_as_its_row() {
    let cases = [
        (Reply::Answered(Answer::Same), Row::InSync),
        (Reply::Answered(Answer::Took), Row::Took),
        (Reply::Answered(Answer::Gave), Row::Gave),
        (Reply::Answered(Answer::Forked), Row::Fork),
        (
            Reply::Answered(Answer::ForkRecorded { floor: Epoch(4) }),
            Row::Fork,
        ),
        (Reply::Answered(Answer::Refused), Row::NoAnswer),
        (Reply::Foreign, Row::Foreign),
        (Reply::NotAdmitted, Row::NoAnswer),
        (Reply::Silent, Row::NoAnswer),
    ];
    for (reply, row) in cases {
        assert_eq!(Row::of(reply), row, "{reply:?} reads as {row:?}");
    }
}

#[test]
fn sync_prints_its_lines() {
    let rows = |rows: &[(&str, Row)]| -> Vec<(String, Row)> {
        rows.iter()
            .map(|(name, row)| ((*name).to_owned(), *row))
            .collect()
    };
    // Each report holds the screen law.
    let report = |rows: &[(String, Row)]| -> String {
        let printed = report(rows);
        if let Err(breach) = crate::screen::law::holds(&printed) {
            panic!("{breach}\n{printed}");
        }
        printed
    };
    assert_eq!(
        report(&rows(&[
            ("me/nas", Row::InSync),
            ("me/laptop", Row::InSync),
            ("me/phone", Row::NoAnswer),
        ])),
        "in sync with me/nas, me/laptop (me/phone did not answer).\n"
    );
    assert_eq!(
        report(&rows(&[("me/nas", Row::Took), ("me/laptop", Row::Gave)])),
        "took the newest list of your devices from me/nas; gave it to me/laptop.\n"
    );
    assert_eq!(
        report(&rows(&[("me/nas", Row::Gave)])),
        "gave the newest list of your devices to me/nas.\n"
    );
    assert_eq!(
        report(&rows(&[("me/nas", Row::NoAnswer)])),
        "no device answered; your devices get it at their next sync.\n"
    );
    // A device that sent a foreign list answered: its own line, never `did not answer`.
    assert_eq!(
        report(&rows(&[
            ("me/nas", Row::Foreign),
            ("me/phone", Row::NoAnswer)
        ])),
        "This device sent a list of your devices signed by a key that is not your root:\n  me/nas\n\
         me/phone did not answer.\n"
    );
    assert_eq!(
        report(&rows(&[])),
        "no device answered; your devices get it at their next sync.\n"
    );
    assert_eq!(
        report(&rows(&[("me/nas", Row::Fork)])),
        "This device holds a different list of your devices:\n  me/nas\nKept every revoked key from both.\n\
         Your next invite or revoke settles it.\n"
    );
    // Forks share one block, a name a line, so a name of the longest length still holds the law.
    let long = format!("me/{}", "a".repeat(63));
    assert_eq!(
        report(&rows(&[
            ("me/nas", Row::Fork),
            (&long, Row::Fork),
            ("me/phone", Row::NoAnswer),
        ])),
        format!(
            "These devices hold a different list of your devices:\n  me/nas\n  {long}\nKept every revoked \
             key from both.\nYour next invite or revoke settles it.\nme/phone did not answer.\n"
        ),
        "a device that did not answer is named beside a fork"
    );
}

/// A fresh home holding only this machine's key.
fn home(tag: &str) -> Home {
    let dir = std::env::temp_dir().join(format!(
        "swoosh-sync-cmd-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    swoosh::config::create_store_dir(&dir).unwrap();
    let home = Home::resolve(Some(dir)).unwrap();
    let mut seed = TestNode::seeded(0x11).seed();
    swoosh::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut seed), Protection::Plain)
        .unwrap();
    home
}

#[tokio::test]
async fn sync_refuses_each_standing_that_is_not_a_device() {
    let unpinned = home("unpinned");
    let error = refuse_unless_device(&unpinned).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "this machine is not one of your devices yet\n  There is nothing to sync.\n  To join yours:\n    \
         swoosh join"
    );

    let interrupted = home("interrupted");
    let root = TestRoot::seeded(0x21);
    let mut seed = root.seed();
    let passphrase =
        keystore::Passphrase::try_from(zeroize::Zeroizing::new("a root passphrase".to_owned()))
            .unwrap();
    KeyFile::strict(interrupted.root_key())
        .write(
            &keystore::Secret::take(&mut seed),
            Protection::Passphrase(&passphrase),
        )
        .unwrap();
    let error = refuse_unless_device(&interrupted).await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "making your root did not finish; to finish it: swoosh invite <name> <key>"
    );

    let damaged = home("damaged");
    std::fs::write(damaged.root_pub(), b"not a key").unwrap();
    let error = refuse_unless_device(&damaged).await.unwrap_err();
    let line = error.to_string();
    assert!(
        line.starts_with("this machine's records disagree (")
            && line.ends_with(
                ")\n  This machine cannot tell which root to trust.\n  A root kept on this machine \
                 stays.\n  To start over:\n    swoosh leave"
            ),
        "{line}"
    );
}

#[test]
fn sync_takes_no_argument() {
    let error = crate::Cli::try_parse_from(["swoosh", "sync", "me/nas"]).unwrap_err();
    assert_eq!(error.exit_code(), 2, "a positional is a usage error");
    assert!(crate::Cli::try_parse_from(["swoosh", "sync"]).is_ok());
}
