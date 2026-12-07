//! The store's private posture on disk: a trust file (`root.pub`, `key.cert`) written beside the identity is
//! created owner-only (`0600`) and the store dir owner-only (`0700`), so a co-tenant local user cannot read
//! this node's trust graph. The bug this guards: bare `write`/`create_dir_all` left these `0644` in a
//! likely-`0755` dir whenever the mint-log did not happen to create the dir first.
//!
//! The badge round trip is pinned here too: it is the one credential the store parses on the way out, so
//! what a write puts down a read must give back as the same link, and a file holding anything else must
//! refuse with the escape named rather than hand a reach path a badge the far gate will silently drop.

use std::path::PathBuf;

use nauthy::Link;

use crate::home::Home;
use crate::identity::Secret;

/// A unique store dir under the temp dir, resolved as an explicit [`Home`] (so its trust files derive from
/// that dir). Returns `(home, store_dir)`; the store dir does not exist yet, so a write under it exercises
/// the `0700` create.
fn store(tag: &str) -> (Home, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "swoosh-config-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let home = Home::resolve(Some(dir.clone())).expect("resolve an explicit home");
    (home, dir)
}

/// A real signed membership badge: the store parses what it reads now, so a stand-in string would
/// only prove the reader is lenient.
fn minted_badge() -> Link {
    crate::testkit::TestRoot::seeded(0xb0)
        .device_badge(
            crate::testkit::TestNode::seeded(0xb1).node_id(),
            nauthy::Request::expires_in(core::time::Duration::from_secs(300)),
        )
        .expect("mint a membership badge")
}

#[cfg(unix)]
#[tokio::test]
async fn a_written_badge_is_owner_only_in_an_owner_only_store() {
    use std::os::unix::fs::PermissionsExt as _;

    let (home, dir) = store("badge-perms");
    super::write_badge(&crate::testkit::lock(), &home, &minted_badge())
        .expect("write the badge into a fresh store");

    let dir_mode = std::fs::metadata(&dir)
        .expect("stat the store dir")
        .permissions()
        .mode();
    assert_eq!(
        dir_mode & 0o777,
        0o700,
        "the store dir is created 0700 (owner-only), not left group/world-traversable"
    );

    let file_mode = std::fs::metadata(home.key_cert())
        .expect("stat the badge")
        .permissions()
        .mode();
    assert_eq!(
        file_mode & 0o777,
        0o600,
        "the badge is written 0600 (owner read/write only), never world-readable"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn a_loosened_trust_file_is_retightened_on_rewrite() {
    use std::os::unix::fs::PermissionsExt as _;

    let (home, dir) = store("badge-retighten");
    super::write_badge(&crate::testkit::lock(), &home, &minted_badge()).expect("first badge write");
    let badge = home.key_cert();
    // Simulate a file loosened after an earlier write; the next write must reassert 0600.
    std::fs::set_permissions(&badge, std::fs::Permissions::from_mode(0o644))
        .expect("loosen the badge");
    super::write_badge(&crate::testkit::lock(), &home, &minted_badge())
        .expect("second badge write");

    let mode = std::fs::metadata(&badge)
        .expect("stat the badge")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "a rewrite reasserts 0600 even on a pre-existing, loosened file"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// An unprovisioned home reads as no badge, and so does an EMPTY badge file: neither is a corrupt store,
/// so both dial presenting no badge rather than failing the dial. The empty case is the one a truncated
/// write leaves behind, so it must stay a `None` and not reach the parser.
#[tokio::test]
async fn an_absent_or_empty_badge_file_reads_as_none() {
    let (home, dir) = store("badge-absent");
    assert!(
        super::load_badge(&home)
            .await
            .expect("an unprovisioned home is not an error")
            .is_none(),
        "a home with no badge file has no badge, it is not a failure"
    );

    super::create_store_dir(&dir).expect("create the store dir");
    std::fs::write(home.key_cert(), "   \n").expect("write a blank badge file");
    assert!(
        super::load_badge(&home)
            .await
            .expect("a blank badge file is not an error")
            .is_none(),
        "a blank badge file reads as no badge, never as an empty link"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// The store's round trip: what `write_badge` puts down, `load_badge` gives back as the SAME link, so the
/// credential a dial presents is byte-identical to the one `join` stored (the far gate re-parses the exact
/// text, so a decode/re-encode drift would be a refusal nobody could explain).
#[tokio::test]
async fn a_written_badge_reads_back_as_the_same_link() {
    let (home, dir) = store("badge-round-trip");
    let minted = minted_badge();
    super::write_badge(&crate::testkit::lock(), &home, &minted).expect("write the minted badge");

    let loaded = super::load_badge(&home)
        .await
        .expect("the stored badge loads")
        .expect("a written badge is present");
    assert_eq!(
        loaded.as_str(),
        minted.as_str(),
        "the badge reads back verbatim, the exact bytes the far gate re-parses"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A badge file holding something that is not a link FAILS CLOSED at the load, naming the file and
/// the way out (`leave`, which removes it without loading it). Before the parse moved
/// to the edge, the junk travelled the whole reach path and the peer refused it with nothing said.
#[tokio::test]
async fn a_corrupt_badge_file_fails_closed_and_names_the_fix() {
    let (home, dir) = store("badge-corrupt");
    super::create_store_dir(&dir).expect("create the store dir");
    std::fs::write(home.key_cert(), "not-a-real-link\n").expect("write a corrupt badge file");

    let error = super::load_badge(&home)
        .await
        .expect_err("a badge that does not decode must refuse, never be carried as if valid");
    let chain = format!("{error:#}");
    assert!(
        chain.contains(&home.key_cert().display().to_string()),
        "the message names the file to fix: {chain}"
    );
    assert!(
        chain.contains("swoosh leave"),
        "the message names the way out, which does not loop back through this same load: {chain}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Revoke `key` in `home`'s `revoked` the way a writer on this machine would.
fn disable(home: &Home, dir: &std::path::Path, key: bifrost::NodeId) {
    use tightbeam::identity::AsVerifyKey as _;

    super::create_store_dir(dir).expect("create the store dir");
    crate::revoked::add(
        &crate::testkit::lock(),
        home,
        [nauthy::Revocation::Key(
            key.verify_key().expect("a usable key"),
        )],
    )
    .expect("revoke the key");
}

#[tokio::test]
async fn a_revoked_key_reads_revoked_and_no_other_does() {
    let (home, dir) = store("revoked-roots");
    let (disabled, other) = (Secret::ephemeral().node_id(), Secret::ephemeral().node_id());
    assert!(
        !super::is_revoked(&home, disabled).expect("no file reads"),
        "a home that never revoked anything revokes nothing"
    );
    disable(&home, &dir, disabled);
    assert!(
        super::is_revoked(&home, disabled).expect("read"),
        "the revoked key"
    );
    assert!(
        !super::is_revoked(&home, other).expect("read"),
        "and only that key"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_unreadable_revoked_is_an_error_not_an_empty_set() {
    // Fail closed: a verb that cannot tell whether a key is revoked must not follow it.
    let (home, dir) = store("revoked-roots-bad");
    super::create_store_dir(&dir).expect("create the store dir");
    std::fs::write(home.revoked(), "not a key\n").expect("write a bad file");
    assert!(
        super::is_revoked(&home, Secret::ephemeral().node_id()).is_err(),
        "a malformed file refuses rather than reading as nothing revoked"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A pin write is durable in its directory, not only in its bytes: after the rename the parent is
/// synced, so the pin (the commit point) can never be on disk while a file ordered before it is not.
/// Counted through the sync seam, on a current-thread runtime so every sync lands on this thread.
#[tokio::test(flavor = "current_thread")]
async fn the_atomic_write_fsyncs_its_directory() {
    let (home, dir) = store("dir-fsync");
    super::SYNCS.with_borrow_mut(Vec::clear);
    super::write_signet(
        &crate::testkit::lock(),
        &home,
        crate::testkit::TestRoot::seeded(0xd1).node_id(),
    )
    .expect("write the pin");
    let syncs = super::SYNCS.with_borrow(Clone::clone);
    assert_eq!(
        syncs,
        vec![super::Synced::File, super::Synced::Dir],
        "the bytes, then the directory that names them"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The calls that write or replace a file outside [`write_private_atomic`](super::write_private_atomic).
const PRIVATE_WRITERS: [&str; 3] = ["fs::rename", "File::create", "fs::write"];

/// The places a private writer is allowed, each with how many calls and why. Anything else that writes a
/// file of the home goes through the one routine.
const ALLOWED: &[(&str, usize, &str)] = &[
    ("config.rs", 1, "the routine itself"),
    (
        "identity.rs",
        1,
        "the machine key, sealed or plain by the key store, put in place over the key it replaces",
    ),
    (
        "identity/invite_mark.rs",
        1,
        "a mark that cannot be read, set aside with the key it marked",
    ),
    (
        "identity/replace.rs",
        3,
        "the machine key put in place, the old key's links moved aside whole beside it, and a key set aside",
    ),
    (
        "identity/stage.rs",
        1,
        "a sealed key published by the key store's own rules, to a backup or to the home",
    ),
    (
        "root.rs",
        1,
        "the root's staging directory renamed into place",
    ),
    ("standing.rs", 1, "a root's staging directory renamed away"),
];

/// Every `.rs` file under `dir`, recursively.
fn sources(dir: &std::path::Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read the source dir") {
        let path = entry.expect("a source entry").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn every_home_file_is_written_by_the_one_routine() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let mut found = Vec::new();
    for path in files {
        let name = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .into_owned();
        if name.ends_with("_tests.rs") || name == "testkit.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read a source");
        // A file's own tests, below its `#[cfg(test)] mod tests`, write fixtures as they please.
        let text = text
            .find("#[cfg(test)]\nmod tests")
            .map_or(text.as_str(), |at| &text[..at]);
        let calls: usize = PRIVATE_WRITERS
            .iter()
            .map(|writer| text.matches(writer).count())
            .sum();
        let allowed = ALLOWED
            .iter()
            .find(|(file, _, _)| *file == name)
            .map_or(0, |(_, count, _)| *count);
        if calls > allowed {
            found.push(format!("{name}: {calls} (allowed {allowed})"));
        }
    }
    assert!(
        found.is_empty(),
        "a file is written outside the one write routine: {found:?}"
    );
}

/// What makes this machine's first key, or asks for one to be made: the leave each make takes, and the calls that
/// take it for a verb.
const KEY_MAKERS: [&str; 6] = [
    "MayMake::read(",
    "MayMake::ungated(",
    "find_or_make(",
    "find_or_make_held(",
    "identity::inspect(",
    "Identity::Persisted",
];

/// How many uses of a [`KEY_MAKERS`] each file holds, with where the key made there is said, or why it is not.
const KEYS_MADE: &[(&str, usize)] = &[
    // `resolve_with`'s intent and its leave; `inspect`, which no verb calls; `find_or_make`'s call and the leave
    // it comes to: their callers say it. And the leave of each of `lock`'s three makes, which say their own lines.
    ("identity.rs", 8),
    // `serve`'s identity, twice: `main.rs` says it.
    ("reaching.rs", 1),
    ("bin/swoosh/commands/serve.rs", 1),
    // A mint and its finish, through one call: handed to `invite`, which says it.
    ("root.rs", 1),
    // Handed to the command, which says it.
    ("root/restore.rs", 1),
    // Bare `join` prints the key itself.
    ("bin/swoosh/commands/join.rs", 1),
    // `key` and `share` say it.
    ("bin/swoosh/commands/key.rs", 1),
    ("bin/swoosh/commands/service_state.rs", 1),
];

/// Every place that makes this machine's key is named above with where it is said. Red when a new one is not.
#[test]
fn every_key_made_is_named() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let mut found = Vec::new();
    for path in files {
        let name = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .into_owned();
        if name.ends_with("_tests.rs") || name == "testkit.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read a source");
        let text = text
            .find("#[cfg(test)]\nmod ")
            .map_or(text.as_str(), |at| &text[..at]);
        let uses: usize = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| line.replace("Identity::PersistedIfPresent", ""))
            .map(|line| {
                KEY_MAKERS
                    .iter()
                    .filter(|maker| line.contains(**maker) && !line.contains("fn "))
                    .count()
            })
            .sum();
        let named = KEYS_MADE
            .iter()
            .find(|(file, _)| *file == name)
            .map_or(0, |(_, count)| *count);
        if uses != named {
            found.push(format!("{name}: {uses} (named {named})"));
        }
    }
    assert!(found.is_empty(), "a key is made unnamed: {found:?}");
}
