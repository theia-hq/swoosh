//! The exchange between two devices, and the fold behind it, over in-memory streams.
//!
//! Each home is built on disk the way the product leaves a device: its key, a pin, and a standing the root
//! signed for it. An update is signed by that root and written as the one the home holds, or folded.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};
use core::time::Duration;
use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use bifrost::NodeId;
use keystore::{KeyFile, Protection};
use nauthy::{RevocationId, VerifyKey};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};

use super::{
    AHEAD, ANSWER_WITHIN, AT_ONCE, Answer, Device, Dial as _, EXCHANGE, ExchangeError, REFUSED,
    Receive, SEND_YOURS, Until, answer, digest, exchange, read_update, read_update_into, round,
};
use crate::codec::Id;
use crate::config;
use crate::contacts::{ContactsStore, DeviceLabel};
use crate::home::Home;
use crate::roster::{Epoch, Folded, MAX_ROSTER_BLOB, Member, RosterDoc, fold};
use crate::testkit::{Loopback, STANDING_UNTIL, TestNode, TestRoot};

/// The root every device here belongs to.
const ROOT: u8 = 0x21;
/// This machine.
const DESK: u8 = 0x11;
/// Another device.
const NAS: u8 = 0x12;
/// A third.
const PHONE: u8 = 0x13;
/// A device revoked in an update.
const STOLEN: u8 = 0x14;
/// A fourth device.
const LAPTOP: u8 = 0x15;

fn root() -> TestRoot {
    TestRoot::seeded(ROOT)
}

fn key(seed: u8) -> VerifyKey {
    TestNode::seeded(seed).verify_key()
}

fn node(seed: u8) -> NodeId {
    TestNode::seeded(seed).node_id()
}

fn name(text: &str) -> DeviceLabel {
    text.parse().unwrap()
}

/// An id the update revokes, ending far in the future.
fn id(byte: u8) -> Id {
    Id {
        expires: STANDING_UNTIL,
        id: RevocationId::from_bytes(vec![byte; 64]),
    }
}

/// The devices every update lists.
fn members() -> Vec<Member> {
    [(DESK, "desk"), (NAS, "nas"), (PHONE, "phone")]
        .into_iter()
        .map(|(seed, label)| root().member(key(seed), name(label)).unwrap())
        .collect()
}

/// The update at `number`, revoking `ids` and `keys`, signed by the root.
fn update(number: u64, ids: Vec<Id>, keys: Vec<VerifyKey>) -> Vec<u8> {
    let doc = RosterDoc::with_revocations(
        Epoch(number),
        members(),
        ids,
        keys.into_iter().map(crate::testkit::revoked).collect(),
    )
    .unwrap();
    root().sign_update(&doc)
}

/// A fresh home for the device `seed`: its key, the pin, and a standing the root signed for it, ending
/// at `until`.
async fn device_until(tag: &str, seed: u8, until: u64) -> Home {
    let dir = std::env::temp_dir().join(format!(
        "swoosh-sync-{tag}-{seed}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    config::create_store_dir(&dir).unwrap();
    let home = Home::resolve(Some(dir)).unwrap();
    let mut secret = TestNode::seeded(seed).seed();
    crate::identity::make_machine_dir(&home).unwrap();
    KeyFile::new(home.key())
        .write(&keystore::Secret::take(&mut secret), Protection::Plain)
        .unwrap();
    config::write_signet(&crate::testkit::lock(), &home, root().node_id()).unwrap();
    let badge = root()
        .device_badge(
            node(seed),
            SystemTime::UNIX_EPOCH + Duration::from_secs(until),
        )
        .unwrap();
    config::write_badge(&crate::testkit::lock(), &home, &badge).unwrap();
    home
}

async fn device(tag: &str, seed: u8) -> Home {
    device_until(tag, seed, STANDING_UNTIL).await
}

/// Make `bytes` the update `home` holds, the way a fold leaves it.
async fn holding(home: &Home, bytes: &[u8]) {
    assert_eq!(
        fold(
            &crate::home::HomeWrite::take(home).await.unwrap(),
            home,
            bytes
        )
        .await
        .unwrap(),
        Folded::Newer
    );
}

/// Whether `home`'s gate refuses the device `seed` whatever it presents.
async fn refuses(home: &Home, seed: u8) -> bool {
    crate::revoked::open(home)
        .unwrap()
        .is_revoked_key(&key(seed))
}

/// Whether `home` has revoked `id`.
async fn revoked(home: &Home, id: &Id) -> bool {
    crate::revoked::open(home).unwrap().is_revoked_any([&id.id])
}

fn named(seed: u8, text: &str) -> Device {
    Device {
        key: node(seed),
        name: text.to_owned(),
    }
}

#[tokio::test]
async fn sync_gives_a_held_cut_to_a_reachable_device() {
    let desk = device("gives", DESK).await;
    let nas = device("gives", NAS).await;
    holding(&nas, &update(1, vec![], vec![])).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    holding(&desk, &update(2, vec![], vec![key(STOLEN)])).await;
    assert!(!refuses(&nas, STOLEN).await);

    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Gave));
    assert!(
        refuses(&nas, STOLEN).await,
        "nas stops admitting the key the cut revoked"
    );
}

#[tokio::test]
async fn sync_takes_a_newer_update() {
    let desk = device("takes", DESK).await;
    let nas = device("takes", NAS).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    holding(&nas, &update(2, vec![], vec![key(STOLEN)])).await;

    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Took));
    assert!(
        refuses(&desk, STOLEN).await,
        "this machine stops admitting the key the newer update revoked"
    );
}

#[tokio::test]
async fn sync_gives_what_it_took_to_every_device_it_asked_before() {
    let desk = device("again", DESK).await;
    let phone = device("again", PHONE).await;
    let laptop = device("again", LAPTOP).await;
    let nas = device("again", NAS).await;
    // me/phone is behind this machine, me/laptop holds what it holds, and me/nas holds a newer list.
    holding(&phone, &update(1, vec![], vec![])).await;
    let second = update(2, vec![], vec![]);
    holding(&desk, &second).await;
    holding(&laptop, &second).await;
    holding(&nas, &update(3, vec![], vec![key(STOLEN)])).await;

    let dial = Loopback::new(
        desk.clone(),
        [
            (node(PHONE), phone.clone()),
            (node(LAPTOP), laptop.clone()),
            (node(NAS), nas.clone()),
        ],
    );
    let answers = round(
        &dial,
        &[
            named(PHONE, "me/phone"),
            named(LAPTOP, "me/laptop"),
            named(NAS, "me/nas"),
        ],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    let read: Vec<(&str, Option<Answer>)> = answers
        .iter()
        .map(|(device, answer)| (device.name.as_str(), answer.answer()))
        .collect();
    assert_eq!(
        read,
        vec![
            ("me/phone", Some(Answer::Gave)),
            ("me/laptop", Some(Answer::Gave)),
            ("me/nas", Some(Answer::Took)),
        ]
    );
    for (home, name) in [(&phone, "me/phone"), (&laptop, "me/laptop")] {
        assert!(
            refuses(home, STOLEN).await,
            "{name} holds the list taken from me/nas"
        );
    }
}

/// Two copies of one root: one revokes the stolen device's key, and a sync carries that update to nas, while
/// the other copy, which never saw the revoke, signs the device a fresh standing. nas's `serve` gate, built
/// before the sync as a running `serve` holds it, refuses that standing, and its cut ends the session the
/// device held. The update names the key and no id, so a fold that brings only ids to `revoked` admits the
/// fresh standing. Red when the fold writes ids only, or the cut skips `revoked_peer`.
#[tokio::test]
async fn a_revoked_device_key_is_refused_with_a_fresh_standing() {
    use nauthy::{Cap, Decision, ProvenPeer, Service};
    use tightbeam::tunnel::LiveCuts as _;

    let desk = device("fresh-standing", DESK).await;
    let nas = device("fresh-standing", NAS).await;
    holding(&nas, &update(1, vec![], vec![])).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let (gate, cut) = crate::gate::anchored(&nas, node(NAS), crate::serve::BoundTargets::default())
        .await
        .unwrap();
    let service: Service = "demo".parse().unwrap();
    let admits = |standing: &nauthy::Link| {
        matches!(
            gate.admit(
                ProvenPeer::from_handshake(key(STOLEN)),
                Some(&Cap::parse(standing.as_str()).unwrap()),
                &service
            ),
            Decision::Admit
        )
    };
    assert!(
        admits(&root().standing(key(STOLEN)).unwrap()),
        "the device is admitted before the revoke"
    );
    assert!(!cut.revoked_peer(&key(STOLEN)));

    holding(&desk, &update(2, vec![], vec![key(STOLEN)])).await;
    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;
    assert_eq!(answers[0].1.answer(), Some(Answer::Gave));
    // The gate and the cut re-read `revoked` at most once per debounce, as a running `serve`'s do.
    tokio::time::sleep(nauthy::STAT_DEBOUNCE + Duration::from_millis(50)).await;

    // The second copy signs after the revoke, for the same key: a standing no update names.
    let fresh = TestRoot::seeded(ROOT).standing(key(STOLEN)).unwrap();
    assert!(
        !admits(&fresh),
        "a fresh standing for a revoked key is refused"
    );
    assert!(
        cut.revoked_peer(&key(STOLEN)),
        "and the cut ends the session the device held"
    );
}

/// A stream that counts the bytes read through it.
struct Counted<S> {
    inner: S,
    count: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        let read = buf.filled().len() - before;
        self.count.fetch_add(read, Ordering::SeqCst);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = polled {
            self.count.fetch_add(written, Ordering::SeqCst);
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn an_exchange_between_equals_sends_no_update_bytes() {
    let desk = device("equals", DESK).await;
    let nas = device("equals", NAS).await;
    let held = update(3, vec![id(1)], vec![]);
    holding(&desk, &held).await;
    holding(&nas, &held).await;

    let (near, far) = tokio::io::duplex(64 * 1024);
    let (near_read, near_write) = tokio::io::split(near);
    let (far_read, far_write) = tokio::io::split(far);
    let count = Arc::new(AtomicUsize::new(0));
    let reader = Counted {
        inner: near_read,
        count: Arc::clone(&count),
    };
    let writer = Counted {
        inner: near_write,
        count: Arc::clone(&count),
    };
    let receive = Receive::new();
    let (dialed, answered) = tokio::join!(
        exchange(&desk, reader, writer),
        answer(&nas, &receive, key(DESK), far_read, far_write)
    );
    answered.unwrap();
    assert_eq!(dialed.unwrap(), Answer::Same);
    // The request is a byte, a number and a digest; the answer is a byte and a digest; each side's kept
    // fork, none here, is a zero length. Nothing else crossed.
    let update_bytes = count.load(Ordering::SeqCst) - (1 + 8 + 32) - (1 + 32) - 2 * 4;
    assert_eq!(update_bytes, 0, "equals send no update");
}

#[tokio::test]
async fn a_receipt_triggers_no_further_exchange() {
    let desk = device("receipt", DESK).await;
    let nas = device("receipt", NAS).await;
    let phone = device("receipt", PHONE).await;
    for home in [&desk, &nas, &phone] {
        holding(home, &update(1, vec![], vec![])).await;
    }
    holding(&desk, &update(2, vec![], vec![key(STOLEN)])).await;

    let dial = Loopback::new(
        desk.clone(),
        [(node(NAS), nas.clone()), (node(PHONE), phone.clone())],
    );
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Gave));
    assert_eq!(
        dial.dialed(),
        vec![node(NAS)],
        "only the device asked is dialed"
    );
    assert!(
        !refuses(&phone, STOLEN).await,
        "the phone never heard of the update nas took"
    );
}

#[tokio::test]
async fn an_unpinned_server_never_asks_for_an_update() {
    let desk = device("unpinned", DESK).await;
    holding(&desk, &update(1, vec![], vec![key(STOLEN)])).await;
    let bare = device("unpinned", NAS).await;
    std::fs::remove_file(bare.key_cert()).unwrap();
    std::fs::remove_file(bare.root_pub()).unwrap();

    let (near, far) = tokio::io::duplex(64 * 1024);
    let (near_read, near_write) = tokio::io::split(near);
    let (far_read, far_write) = tokio::io::split(far);
    let receive = Receive::new();
    let (dialed, answered) = tokio::join!(
        exchange(&desk, near_read, near_write),
        answer(&bare, &receive, key(DESK), far_read, far_write)
    );
    answered.unwrap();
    assert!(
        matches!(dialed, Err(ExchangeError::NotHeld)),
        "a machine with no pin asks for nothing, and never reads as holding the dialer's update"
    );
    assert!(!bare.devices().exists(), "and takes nothing");
}

/// A device that answers `mine` or `both` with the very list this machine named is out of turn, never a
/// take. Take it and a stolen device, sending back a copy of the list it was asked about, ends a round
/// before the device holding the list that revokes it is asked.
#[tokio::test]
async fn an_answer_that_sends_back_the_list_named_is_out_of_turn() {
    for code in [0x01_u8, 0x03] {
        let desk = device(&format!("replay-{code}"), DESK).await;
        let held = update(1, vec![], vec![]);
        holding(&desk, &held).await;

        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let (near_read, near_write) = tokio::io::split(near);
        let mut reply = vec![code];
        reply.extend_from_slice(&u32::try_from(held.len()).unwrap().to_be_bytes());
        reply.extend_from_slice(&held);
        far.write_all(&reply).await.unwrap();
        // Nothing more comes, so a dialer that read the reply as a take ends at the forks, not waiting.
        far.shutdown().await.unwrap();
        let dialed = exchange(&desk, near_read, near_write).await;

        assert!(
            matches!(dialed, Err(ExchangeError::Protocol)),
            "a copy of the list named is no newer list ({code:#04x}): {dialed:?}"
        );
    }
}

#[tokio::test]
async fn an_exchange_with_a_fork_keeps_both_revocation_lists() {
    let desk = device("fork", DESK).await;
    let nas = device("fork", NAS).await;
    holding(&desk, &update(4, vec![id(1)], vec![])).await;
    holding(&nas, &update(4, vec![id(2)], vec![])).await;

    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Forked));
    assert!(revoked(&desk, &id(1)).await && revoked(&desk, &id(2)).await);
    let pin = root().verify_key();
    let kept: Vec<Id> = [desk.devices(), desk.devices_conflict()]
        .iter()
        .filter_map(|path| crate::roster::read_held(path, pin))
        .flat_map(|(doc, _)| doc.revoked().to_vec())
        .collect();
    assert!(
        kept.contains(&id(1)) && kept.contains(&id(2)),
        "the updates kept here carry both lists, for the root to bring forward"
    );
}

/// The update a fold writes, the fork it keeps, and the record of the exchange are each owner-only.
#[tokio::test]
async fn every_update_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let desk = device("modes", DESK).await;
    let nas = device("modes", NAS).await;
    holding(&desk, &update(4, vec![id(1)], vec![])).await;
    holding(&nas, &update(4, vec![id(2)], vec![])).await;
    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    for home in [&desk, &nas] {
        for path in [home.devices(), home.devices_conflict(), home.synced()] {
            let mode = std::fs::metadata(&path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{} is owner-only", path.display());
        }
    }
}

/// A `revoked` others can write fails the device list with its refusal, rather than reading as no keys
/// and dialing a device revoked here; owner-only again, it is read and the device is left out.
#[tokio::test]
async fn a_loose_revoked_never_reads_as_empty() {
    use std::os::unix::fs::PermissionsExt as _;

    let desk = device("keys-loose", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    crate::revoked::add(
        &crate::testkit::lock(),
        &desk,
        [nauthy::Revocation::Key(key(PHONE))],
    )
    .unwrap();
    let mode = |mode| {
        std::fs::set_permissions(desk.revoked(), std::fs::Permissions::from_mode(mode)).unwrap();
    };

    for loose in [0o620, 0o602] {
        mode(loose);
        let error = super::devices(&desk, [])
            .await
            .expect_err("a loose revoked fails the list");
        let Some(crate::revoked::RevokedError::Loose(refused)) =
            error.downcast_ref::<crate::revoked::RevokedError>()
        else {
            panic!("the refusal is the loose file: {error:#}");
        };
        assert_eq!(
            refused.why,
            crate::home::Loose::Writable,
            "{loose:o} is refused as loose"
        );
    }

    mode(0o600);
    let listed = super::devices(&desk, []).await.unwrap();
    assert!(
        listed.iter().any(|device| device.key == node(NAS)),
        "the list is made"
    );
    assert!(
        listed.iter().all(|device| device.key != node(PHONE)),
        "a key revoked here is not dialed"
    );
}

#[tokio::test]
async fn an_exchange_at_one_number_with_two_digests_folds_both_ways() {
    let desk = device("both-ways", DESK).await;
    let nas = device("both-ways", NAS).await;
    holding(&desk, &update(4, vec![id(1)], vec![key(STOLEN)])).await;
    holding(&nas, &update(4, vec![id(2)], vec![])).await;

    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(
        &dial,
        &[named(NAS, "me/nas")],
        Until::Every,
        Duration::from_secs(20),
    )
    .await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Forked));
    assert!(
        revoked(&desk, &id(2)).await,
        "this machine holds the other's revocations"
    );
    assert!(
        revoked(&nas, &id(1)).await && refuses(&nas, STOLEN).await,
        "and the other device holds this machine's, after one exchange"
    );
}

/// The stale-fork run: a laptop that holds the root cuts 2, revoking the phone, and reaches nobody; a
/// desk with another copy of the root, still at 1, cuts its own 2 without that revocation and gives it to
/// the nas. The laptop dials the nas, then the nas dials the desk.
#[tokio::test]
async fn a_kept_fork_reaches_the_device_it_is_exchanged_with() {
    let laptop = device("stale-fork", LAPTOP).await;
    let desk = device("stale-fork", DESK).await;
    let nas = device("stale-fork", NAS).await;
    for home in [&laptop, &desk, &nas] {
        holding(home, &update(1, vec![], vec![])).await;
    }
    holding(&laptop, &update(2, vec![], vec![key(STOLEN)])).await;
    let desk_cut = update(2, vec![], vec![]);
    holding(&desk, &desk_cut).await;
    let desk_dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    assert_eq!(
        desk_dial
            .offer(node(NAS), Epoch(2), &desk_cut)
            .await
            .unwrap(),
        Answer::Gave
    );

    let laptop_dial = Loopback::new(laptop.clone(), [(node(NAS), nas.clone())]);
    assert_eq!(
        laptop_dial.exchange(node(NAS)).await.unwrap(),
        Answer::Forked
    );
    let nas_dial = Loopback::new(nas.clone(), [(node(DESK), desk.clone())]);
    assert_eq!(
        nas_dial.exchange(node(DESK)).await.unwrap(),
        Answer::Same,
        "the nas and the desk hold the same update"
    );

    for (home, name) in [(&laptop, "laptop"), (&desk, "desk"), (&nas, "nas")] {
        assert!(
            refuses(home, STOLEN).await,
            "the {name} refuses the phone once the nas has met both"
        );
    }
    assert_eq!(
        std::fs::read(desk.devices()).unwrap(),
        desk_cut,
        "a fork passed on is never the update held"
    );
}

#[tokio::test]
async fn a_kept_fork_below_the_held_update_still_adds_its_revocations() {
    let nas = device("fork-below", NAS).await;
    let laptop = device("fork-below", LAPTOP).await;
    holding(&nas, &update(2, vec![], vec![])).await;
    assert_eq!(
        fold(
            &crate::home::HomeWrite::take(&nas).await.unwrap(),
            &nas,
            &update(2, vec![], vec![key(STOLEN)])
        )
        .await
        .unwrap(),
        Folded::Fork { floor: Epoch(2) }
    );
    let third = update(3, vec![], vec![]);
    holding(&nas, &third).await;
    holding(&laptop, &third).await;
    assert!(
        nas.devices_conflict().exists(),
        "3 lacks the fork's revocation"
    );

    let dial = Loopback::new(nas.clone(), [(node(LAPTOP), laptop.clone())]);
    assert_eq!(dial.exchange(node(LAPTOP)).await.unwrap(), Answer::Same);

    assert!(
        refuses(&laptop, STOLEN).await,
        "a fork below the update held still revokes"
    );
    assert!(
        laptop.devices_conflict().exists(),
        "and is kept, to pass on at the next exchange"
    );
}

#[tokio::test]
async fn an_update_taken_is_still_the_answer_when_the_forks_do_not_pass() {
    let desk = device("forks-break", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let newer = update(2, vec![], vec![key(STOLEN)]);
    let sent = newer.clone();
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (near_read, near_write) = tokio::io::split(near);
    let (mut far_read, mut far_write) = tokio::io::split(far);
    // A server that gives its newer update, then closes before the forks pass.
    let server = async move {
        let mut request = [0_u8; 1 + 8 + 32];
        far_read.read_exact(&mut request).await.unwrap();
        far_write.write_all(&[0x01]).await.unwrap();
        let len = u32::try_from(sent.len()).unwrap();
        far_write.write_all(&len.to_be_bytes()).await.unwrap();
        far_write.write_all(&sent).await.unwrap();
        far_write.shutdown().await.unwrap();
    };
    let (dialed, ()) = tokio::join!(exchange(&desk, near_read, near_write), server);
    assert_eq!(dialed.unwrap(), Answer::Took);
    assert_eq!(std::fs::read(desk.devices()).unwrap(), newer);
}

#[tokio::test]
async fn a_none_yet_exchange_carries_digest_zero() {
    assert_eq!(digest(&[]), [0; 32]);
    let desk = device("none-yet", DESK).await;
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (near_read, near_write) = tokio::io::split(near);
    let (mut far_read, mut far_write) = tokio::io::split(far);
    let server = async move {
        let mut request = [0xff_u8; 1 + 8 + 32];
        far_read.read_exact(&mut request).await.unwrap();
        far_write.write_all(&[0x00]).await.unwrap();
        far_write.write_all(&[0; 32]).await.unwrap();
        far_write.shutdown().await.unwrap();
        request
    };
    let (dialed, request) = tokio::join!(exchange(&desk, near_read, near_write), server);
    assert_eq!(dialed.unwrap(), Answer::Same);
    assert_eq!(request[0], 0x01);
    assert_eq!(request[1..9], [0; 8], "none yet is number zero");
    assert_eq!(request[9..], [0; 32], "and digest zero");
}

#[tokio::test]
async fn a_fold_never_removes_a_revoked_id() {
    let desk = device("never-removes", DESK).await;
    holding(&desk, &update(1, vec![id(1)], vec![key(STOLEN)])).await;
    holding(&desk, &update(2, vec![id(2)], vec![])).await;
    assert!(revoked(&desk, &id(1)).await, "union, never replace");
    assert!(revoked(&desk, &id(2)).await);
    assert!(refuses(&desk, STOLEN).await);
}

#[tokio::test]
async fn a_forked_updates_revocation_is_kept_and_carried_forward() {
    let desk = device("fork-kept", DESK).await;
    holding(&desk, &update(5, vec![], vec![])).await;
    let fork = update(5, vec![], vec![key(STOLEN)]);

    assert_eq!(
        fold(
            &crate::home::HomeWrite::take(&desk).await.unwrap(),
            &desk,
            &fork
        )
        .await
        .unwrap(),
        Folded::Fork { floor: Epoch(5) }
    );

    assert!(
        refuses(&desk, STOLEN).await,
        "the fork's revoked device is refused here"
    );
    assert_eq!(
        std::fs::read(desk.devices_conflict()).unwrap(),
        fork,
        "and the fork is kept, for the root to carry its revocation forward"
    );
}

#[tokio::test]
async fn the_fork_file_survives_a_newer_update_that_drops_its_revocation() {
    let desk = device("fork-survives", DESK).await;
    holding(&desk, &update(5, vec![], vec![])).await;
    let _ = fold(
        &crate::home::HomeWrite::take(&desk).await.unwrap(),
        &desk,
        &update(5, vec![], vec![key(STOLEN)]),
    )
    .await
    .unwrap();
    holding(&desk, &update(6, vec![], vec![])).await;
    assert!(
        desk.devices_conflict().exists(),
        "an update that lacks the fork's revocation leaves the fork"
    );
    holding(&desk, &update(7, vec![], vec![key(STOLEN)])).await;
    assert!(
        !desk.devices_conflict().exists(),
        "one that carries it clears the fork"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_folds_never_lose_a_revocation() {
    let desk = device("concurrent", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let first = update(2, vec![id(1)], vec![]);
    let second = update(2, vec![id(2)], vec![]);

    crate::roster::SLOW.store(true, Ordering::SeqCst);
    let (one, two) = tokio::join!(
        tokio::spawn({
            let desk = desk.clone();
            async move {
                fold(
                    &crate::home::HomeWrite::take(&desk).await.unwrap(),
                    &desk,
                    &first,
                )
                .await
                .unwrap()
            }
        }),
        tokio::spawn({
            let desk = desk.clone();
            async move {
                fold(
                    &crate::home::HomeWrite::take(&desk).await.unwrap(),
                    &desk,
                    &second,
                )
                .await
                .unwrap()
            }
        }),
    );
    crate::roster::SLOW.store(false, Ordering::SeqCst);

    let mut outcomes = [one.unwrap(), two.unwrap()];
    outcomes.sort_by_key(|folded| matches!(folded, Folded::Newer));
    assert_eq!(
        outcomes,
        [Folded::Fork { floor: Epoch(2) }, Folded::Newer],
        "one fold takes the update, the other records the fork"
    );
    let pin = root().verify_key();
    let kept: Vec<Id> = [desk.devices(), desk.devices_conflict()]
        .iter()
        .filter_map(|path| crate::roster::read_held(path, pin))
        .flat_map(|(doc, _)| doc.revoked().to_vec())
        .collect();
    assert!(
        kept.contains(&id(1)) && kept.contains(&id(2)),
        "both updates' revocations are kept"
    );
}

/// A `contact add` holds `home.lock` from its read of the book to its save, so a fold that lands meanwhile
/// waits, and the book keeps both the added contact and the devices the fold wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_contact_writers_never_lose_an_update() {
    let desk = device("contact-writers", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let mut devices = members();
    devices.push(root().member(key(LAPTOP), name("laptop")).unwrap());
    let newer = root()
        .sign_update(&RosterDoc::with_revocations(Epoch(2), devices, vec![], vec![]).unwrap());

    let home_lock = crate::home::HomeWrite::take(&desk).await.unwrap();
    let mut book = ContactsStore::open(&desk).await.unwrap();
    let folding = tokio::spawn({
        let desk = desk.clone();
        async move {
            fold(
                &crate::home::HomeWrite::take(&desk).await.unwrap(),
                &desk,
                &newer,
            )
            .await
            .unwrap()
        }
    });
    // Long enough for a fold that takes no notice of the edit to finish and write the book first.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = book
        .contacts_mut()
        .add("alice".parse().unwrap(), None, node(PHONE));
    book.save(&home_lock).unwrap();
    drop(home_lock);
    assert_eq!(folding.await.unwrap(), Folded::Newer);

    let book = ContactsStore::open(&desk).await.unwrap();
    let contacts = book.contacts();
    assert!(
        contacts
            .petnames()
            .any(|petname| petname.as_str() == "alice"),
        "the added contact is kept"
    );
    assert!(
        contacts
            .devices(&"me".parse().unwrap())
            .is_some_and(|mut devices| devices.any(|(label, _)| label.as_str() == "laptop")),
        "the device the fold wrote is kept"
    );
}

/// A joined device holds `invited-by`, the machine its invite named, because it knows no other device to
/// ask; once a sync with it lands, the device holds the list of its devices, and `invited-by` goes.
#[tokio::test]
async fn invited_by_goes_after_the_first_sync() {
    let desk = device("invited-by", DESK).await;
    let nas = device("invited-by", NAS).await;
    holding(&nas, &update(1, vec![], vec![])).await;
    std::fs::write(desk.invited_by(), format!("{}\n", node(NAS))).unwrap();
    let asked = super::devices(&desk, []).await.unwrap();
    assert_eq!(
        asked.iter().map(|device| device.key).collect::<Vec<_>>(),
        [node(NAS)],
        "the first sync asks the machine the invite named"
    );

    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    let answers = round(&dial, &asked, Until::Every, Duration::from_secs(20)).await;

    assert_eq!(answers[0].1.answer(), Some(Answer::Took));
    assert!(
        !desk.invited_by().exists(),
        "invited-by goes once the sync lands"
    );
    assert!(
        super::devices(&desk, [])
            .await
            .unwrap()
            .iter()
            .any(|device| device.key == node(NAS)),
        "the list it took names the device to ask next"
    );
}

/// `invited-by` stays through an exchange that lands no list: one where neither side holds a list, and one
/// whose offered update the device refused. Until a list is held, it is the only device the device knows to
/// ask.
#[tokio::test]
async fn invited_by_stays_when_a_sync_lands_no_list() {
    let desk = device("invited-by-stays", DESK).await;
    let nas = device("invited-by-stays", NAS).await;
    std::fs::write(desk.invited_by(), format!("{}\n", node(NAS))).unwrap();
    let asks_nas = |asked: Vec<Device>| asked.iter().map(|device| device.key).collect::<Vec<_>>();

    // Neither side holds a list.
    let dial = Loopback::new(desk.clone(), [(node(NAS), nas.clone())]);
    assert_eq!(dial.exchange(node(NAS)).await.unwrap(), Answer::Same);
    assert!(
        desk.invited_by().exists(),
        "an exchange of no list keeps invited-by"
    );
    assert_eq!(
        asks_nas(super::devices(&desk, []).await.unwrap()),
        [node(NAS)],
        "the device still knows whom to ask"
    );

    // Another device offers bytes that are not a list, and the device refuses them.
    let offered = Loopback::new(nas.clone(), [(node(DESK), desk.clone())]);
    assert_eq!(
        offered
            .offer(node(DESK), Epoch(5), b"not a list")
            .await
            .unwrap(),
        Answer::Refused
    );
    assert!(
        desk.invited_by().exists(),
        "a refused update keeps invited-by"
    );
    assert_eq!(
        asks_nas(super::devices(&desk, []).await.unwrap()),
        [node(NAS)],
        "the device still knows whom to ask"
    );
}

/// The devices of `me` are read from the list a fold took, and never written to `contacts.toml`: not by the
/// fold, and not by a later edit of the book that opened with them.
#[tokio::test]
async fn contacts_toml_has_no_me_table() {
    let desk = device("no-me-table", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let mut book = ContactsStore::open(&desk).await.unwrap();
    assert!(
        book.contacts().devices(&"me".parse().unwrap()).is_some(),
        "the book opens with the devices the fold took"
    );
    let _ = book
        .contacts_mut()
        .add("alice".parse().unwrap(), None, node(LAPTOP));
    book.save(&crate::testkit::lock()).unwrap();
    drop(book);

    let text = std::fs::read_to_string(desk.contacts()).unwrap();
    let table: toml::Table = toml::from_str(&text).unwrap();
    assert!(!table.contains_key("me"), "no [me] table: {text}");
    assert!(table.contains_key("alice"), "the edit is saved: {text}");
    let book = ContactsStore::open(&desk).await.unwrap();
    let mine: Vec<String> = book
        .contacts()
        .devices(&"me".parse().unwrap())
        .unwrap()
        .map(|(label, _)| label.to_string())
        .collect();
    assert_eq!(mine, ["desk", "nas", "phone"], "me is the list's devices");
}

/// A verified update that revokes this machine's own key: the fold writes every other revocation, but
/// never this machine's key, since a key in `revoked` closes every link rooted at it and the links this
/// machine signed let people reach it. A link it signed is still admitted by its gate. The root still ends
/// the membership: the pick-up refuses the newer standing the update lists for the revoked key.
#[tokio::test]
async fn a_fold_never_revokes_this_machines_own_key() {
    use nauthy::{Decision, ProvenPeer};

    let desk = device_until("own-key", DESK, crate::testkit::STANDING_UNTIL - 1000).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    let service: nauthy::Service = "demo".parse().unwrap();
    let until = SystemTime::now() + Duration::from_secs(3600);
    let slip = TestNode::seeded(DESK).slip(&service, until).unwrap();
    crate::grants::Grants::at(desk.links())
        .append(
            &crate::testkit::lock(),
            &crate::grants::GrantRecord {
                target: service.clone(),
                serves: Some("echo:".parse().unwrap()),
                kind: crate::grants::GrantKind::Bearer,
                delegation: crate::grants::Delegation::Delegable,
                holder: crate::grants::ANYONE.to_owned(),
                root_id: slip.root_revocation_id().unwrap(),
                expiry: until,
            },
        )
        .unwrap();
    let badge = std::fs::read(desk.key_cert()).unwrap();

    assert_eq!(
        fold(
            &crate::home::HomeWrite::take(&desk).await.unwrap(),
            &desk,
            &update(2, vec![id(1)], vec![key(DESK), key(STOLEN)])
        )
        .await
        .unwrap(),
        Folded::Newer
    );

    let revoked = crate::revoked::open(&desk).unwrap();
    assert!(revoked.is_revoked_key(&key(STOLEN)), "the fold wrote");
    assert!(
        !revoked.is_revoked_key(&key(DESK)),
        "but never this machine's own key"
    );
    let (gate, _cut) =
        crate::gate::anchored(&desk, node(DESK), crate::serve::BoundTargets::default())
            .await
            .unwrap();
    assert!(
        matches!(
            gate.admit(
                ProvenPeer::from_handshake(key(LAPTOP)),
                Some(&slip),
                &service
            ),
            Decision::Admit
        ),
        "a link this machine signed is still admitted"
    );
    assert_eq!(
        std::fs::read(desk.key_cert()).unwrap(),
        badge,
        "the pick-up refuses the standing of a revoked key"
    );
}

/// A `revoked` that lost entries (shorter than its witness) fails the list of devices to dial, which
/// `sync` reads before it asks anyone: the round is refused rather than dialing a device revoked here.
#[tokio::test]
async fn a_damaged_revoked_stops_sync_from_dialing() {
    let desk = device("revoked-damaged", DESK).await;
    holding(&desk, &update(1, vec![], vec![])).await;
    crate::revoked::add(
        &crate::testkit::lock(),
        &desk,
        [
            nauthy::Revocation::Key(key(PHONE)),
            nauthy::Revocation::Key(key(STOLEN)),
        ],
    )
    .unwrap();
    assert!(
        super::devices(&desk, []).await.is_ok(),
        "the list is made while the file holds what its witness says"
    );

    let text = std::fs::read_to_string(desk.revoked()).unwrap();
    let kept = text.lines().last().unwrap();
    std::fs::write(desk.revoked(), format!("{kept}\n")).unwrap();
    let error = super::devices(&desk, [])
        .await
        .expect_err("a revoked that lost entries refuses the round");
    assert!(
        matches!(
            error.downcast_ref::<crate::revoked::RevokedError>(),
            Some(crate::revoked::RevokedError::Lost {
                expected: 2,
                found: 1,
                ..
            })
        ),
        "{error:#}"
    );
}

/// Every file in `home`, by name, with its length and modification time.
fn listing(home: &Home) -> Vec<(String, u64, SystemTime)> {
    let mut files: Vec<_> = std::fs::read_dir(home.dir())
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                meta.len(),
                meta.modified().unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

/// An offer to a machine whose root it has revoked takes nothing there, and the read under it renames and
/// deletes nothing: the pin, the standing and the list the revoked root left all stay as they were. Only
/// running a verb again changes them.
#[tokio::test]
async fn a_fold_on_network_input_writes_only_what_it_takes() {
    let desk = device("offer-revoked", DESK).await;
    let nas = device("offer-revoked", NAS).await;
    holding(&nas, &update(1, vec![], vec![])).await;
    holding(&desk, &update(2, vec![], vec![key(STOLEN)])).await;
    std::fs::write(nas.invited_by(), format!("{}\n", node(DESK))).unwrap();
    crate::revoked::add(
        &crate::testkit::lock(),
        &nas,
        [nauthy::Revocation::Key(root().verify_key())],
    )
    .unwrap();
    let before = listing(&nas);

    let (near, far) = tokio::io::duplex(64 * 1024);
    let (near_read, near_write) = tokio::io::split(near);
    let (far_read, far_write) = tokio::io::split(far);
    let receive = Receive::new();
    let (_dialed, answered) = tokio::join!(
        exchange(&desk, near_read, near_write),
        answer(&nas, &receive, key(DESK), far_read, far_write)
    );
    answered.unwrap();
    assert_eq!(
        listing(&nas),
        before,
        "the answer renamed or deleted nothing"
    );
}

/// Serve `home`'s `control.sync` from an in-memory node, the way `serve` binds it, and open one stream to
/// it as a device of the root: write `request`, end this side, and read what comes back to the stream's
/// end. A clean end reads as `Ok`; a reset reads as `ConnectionReset`, which this transport delivers.
async fn served_exchange(home: &Home, request: &[u8]) -> std::io::Result<Vec<u8>> {
    use bifrost::{NoDiscovery, Node};
    use bifrost_mem::MemTransport;
    use tightbeam::tunnel::{CancellationToken, Router};

    use crate::peers::{Hints, Lane, Peers, Presents};
    use crate::serve::SYNC_SERVICE;

    let store = Arc::new(nauthy::Denylist::load(home.dir().join("denylist")).unwrap());
    let host = Node::new(MemTransport::bind(), NoDiscovery);
    let node = Node::new(MemTransport::bind(), NoDiscovery);
    let badge = root()
        .device_badge(
            node.node_id(),
            SystemTime::UNIX_EPOCH + Duration::from_secs(STANDING_UNTIL),
        )
        .unwrap();
    let exposer = Router::new(nauthy::Gate::rooted(root().verify_key(), store))
        .member_service(
            SYNC_SERVICE.parse().unwrap(),
            crate::serve::control::Sync::new(home.clone()),
        )
        .unwrap()
        .expose()
        .unwrap();
    let cancel = CancellationToken::new();
    let dialing = async {
        let peers = Peers::new(&node);
        let (mut write, mut read) = peers
            .open(
                host.node_id(),
                Hints::NONE,
                SYNC_SERVICE.parse().unwrap(),
                Lane::Main,
                Presents::Standing(Some(badge)),
            )
            .await
            .unwrap();
        write.write_all(request).await.unwrap();
        write.shutdown().await.unwrap();
        let mut answer = Vec::new();
        let read = read.read_to_end(&mut answer).await.map(|_| answer);
        cancel.cancel();
        read
    };
    let ((), read) = tokio::join!(exposer.run(&host, cancel.clone()), dialing);
    node.close().await;
    host.close().await;
    read
}

#[tokio::test]
async fn an_exchange_the_server_cannot_answer_ends_clean_at_the_dialer() {
    let nas = device("served-out-of-turn", NAS).await;
    // Not the exchange request: the server answers nothing, and the dialer reads a clean end, the no
    // answer a round counts as silent, never a reset.
    assert_eq!(served_exchange(&nas, &[0xFF]).await.unwrap(), b"");
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test]
async fn a_refusal_whose_forks_do_not_pass_reaches_the_dialer_whole() {
    let nas = device("served-forks-break", NAS).await;
    // Number zero with a digest the server does not hold, so it asks for the dialer's update; the update
    // is not one the root signed, so it refuses it. The dialer then ends its side without passing a
    // fork, so the forks fail after the answer was written.
    let mut request = vec![EXCHANGE];
    request.extend_from_slice(&0_u64.to_be_bytes());
    request.extend_from_slice(&[0x5A; 32]);
    request.extend_from_slice(&1_u32.to_be_bytes());
    request.push(0x00);
    assert_eq!(
        served_exchange(&nas, &request).await.unwrap(),
        [SEND_YOURS, REFUSED],
        "the answer stands and the stream ends cleanly"
    );
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

/// The request a device holding no update answers with `send yours`: number zero, a digest it does not
/// hold.
fn asks_for_mine() -> Vec<u8> {
    let mut request = vec![EXCHANGE];
    request.extend_from_slice(&0_u64.to_be_bytes());
    request.extend_from_slice(&[0x5A; 32]);
    request
}

/// The largest length an update can claim, as its frame starts.
fn largest_length() -> [u8; 4] {
    u32::try_from(MAX_ROSTER_BLOB).unwrap().to_be_bytes()
}

/// Answer `home`'s side of one stream from `peer` against `dialer`, which gets the other end, and return
/// what the answer ended with and when, from the start.
async fn answered_against<F: Future<Output = ()>>(
    home: &Home,
    receive: &Receive,
    peer: VerifyKey,
    dialer: impl FnOnce(tokio::io::DuplexStream) -> F,
) -> (Result<(), ExchangeError>, Duration) {
    let (near, far) = tokio::io::duplex(64 * 1024);
    let (far_read, far_write) = tokio::io::split(far);
    let start = tokio::time::Instant::now();
    // A dialer that never ends must not end the answer: only the bound does, so it is raced, not joined.
    let answering = async {
        let answered = answer(home, receive, peer, far_read, far_write).await;
        (answered, start.elapsed())
    };
    tokio::select! {
        biased;
        ended = tokio::time::timeout(ANSWER_WITHIN * 2, answering) => {
            ended.expect("the answer ran past its bound")
        }
        () = dialer(near) => panic!("the dialer ended before the answer"),
    }
}

/// A dialer that is asked for its update, claims the largest one, and sends a byte every 5 s, forever;
/// `held` hears once the answer holds its permit.
async fn drip(mut near: tokio::io::DuplexStream, held: Option<tokio::sync::oneshot::Sender<()>>) {
    near.write_all(&asks_for_mine()).await.unwrap();
    assert_eq!(near.read_u8().await.unwrap(), SEND_YOURS);
    near.write_all(&largest_length()).await.unwrap();
    if let Some(held) = held {
        held.send(()).unwrap();
    }
    loop {
        near.write_all(&[0]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

/// An answer to `peer` against [`drip`], holding `peer`'s permit to the bound: returned once it holds it,
/// as the task that says how it ended.
async fn holding_permit(
    home: &Home,
    receive: &Receive,
    peer: VerifyKey,
) -> tokio::task::JoinHandle<(Result<(), ExchangeError>, Duration)> {
    let (held, holder) = tokio::sync::oneshot::channel();
    let (home, receive) = (home.clone(), receive.clone());
    let task = tokio::spawn(async move {
        answered_against(&home, &receive, peer, |near| drip(near, Some(held))).await
    });
    holder.await.unwrap();
    task
}

/// One stream from `peer` that sends `request` and reads the first byte of the answer, then ends: what
/// the answer ended with, and the byte, or nothing for a stream closed unanswered.
async fn first_byte(
    home: &Home,
    receive: &Receive,
    peer: VerifyKey,
    request: &[u8],
) -> (Result<(), ExchangeError>, Vec<u8>) {
    let (mut near, far) = tokio::io::duplex(64 * 1024);
    let (far_read, far_write) = tokio::io::split(far);
    near.write_all(request).await.unwrap();
    let dialing = async {
        let mut first = Vec::new();
        (&mut near).take(1).read_to_end(&mut first).await.unwrap();
        drop(near);
        first
    };
    tokio::join!(answer(home, receive, peer, far_read, far_write), dialing)
}

/// Whether `answered` is the bound cutting the answer, at the bound.
fn cut_at_the_bound(answered: &(Result<(), ExchangeError>, Duration)) -> bool {
    matches!(&answered.0, Err(ExchangeError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
        && answered.1 >= ANSWER_WITHIN
        && answered.1 < ANSWER_WITHIN + Duration::from_secs(1)
}

#[tokio::test(start_paused = true)]
async fn a_silent_exchange_is_dropped_at_the_bound() {
    let nas = device("answer-silent", NAS).await;
    // The dialer holds its end open and sends nothing.
    let answered = answered_against(&nas, &Receive::new(), key(DESK), |near| async move {
        let _near = near;
        core::future::pending::<()>().await;
    })
    .await;
    assert!(cut_at_the_bound(&answered), "{answered:?}");
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_dripping_exchange_is_dropped_at_the_bound() {
    let nas = device("answer-drip", NAS).await;
    // A byte every 5 s is never idle long enough for a bound on each read, so only one on the whole
    // exchange cuts it.
    let answered =
        answered_against(&nas, &Receive::new(), key(DESK), |near| drip(near, None)).await;
    assert!(cut_at_the_bound(&answered), "{answered:?}");
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_slow_update_is_allocated_only_as_it_arrives() {
    let (mut near, mut far) = tokio::io::duplex(64 * 1024);
    near.write_all(&largest_length()).await.unwrap();
    near.write_all(&[0x5A; 1000]).await.unwrap();
    // The rest of the claimed bytes never come; the read is cut where it waits for them.
    let mut steps = Vec::new();
    let read = tokio::time::timeout(
        Duration::from_secs(1),
        read_update_into(&mut far, &mut steps),
    )
    .await;
    assert!(read.is_err(), "the read waits for bytes never sent");
    assert_eq!(steps.iter().map(Vec::len).sum::<usize>(), 1000);
    let allocated: usize = steps.iter().map(Vec::capacity).sum();
    assert!(
        allocated <= 1000 + AHEAD,
        "allocated {allocated} for 1000 bytes arrived"
    );
    drop(near);
}

#[tokio::test]
async fn an_oversize_update_is_refused_before_any_allocation() {
    let (mut near, mut far) = tokio::io::duplex(64);
    let past = u32::try_from(MAX_ROSTER_BLOB + 1).unwrap();
    near.write_all(&past.to_be_bytes()).await.unwrap();
    drop(near);
    let mut steps = Vec::new();
    let read = read_update_into(&mut far, &mut steps).await;
    assert!(matches!(read, Err(ExchangeError::TooLarge)), "{read:?}");
    assert_eq!(steps.capacity(), 0, "nothing allocated");
}

#[tokio::test]
async fn an_update_larger_than_one_step_arrives_whole() {
    // A small pipe, so the update arrives in many reads shorter than one step.
    let (mut near, mut far) = tokio::io::duplex(1024);
    let sent: Vec<u8> = (0..3 * AHEAD + 7).map(|at| (at % 251) as u8).collect();
    let sending = async {
        near.write_all(&u32::try_from(sent.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        near.write_all(&sent).await.unwrap();
        // The frame after: a read of the update that runs past its length takes it.
        near.write_all(&[0xEE]).await.unwrap();
        // Ended, so a read past the frame finds the end rather than waiting.
        drop(near);
    };
    let ((), read) = tokio::join!(sending, read_update(&mut far));
    assert_eq!(read.unwrap(), sent);
    assert_eq!(
        far.read_u8().await.unwrap(),
        0xEE,
        "the next frame is unread"
    );
}

#[tokio::test(start_paused = true)]
async fn a_peer_holding_its_permit_does_not_block_another() {
    let nas = device("answer-two-peers", NAS).await;
    let receive = Receive::new();
    let first = holding_permit(&nas, &receive, key(PHONE)).await;
    let (_, answered) = first_byte(&nas, &receive, key(LAPTOP), &asks_for_mine()).await;
    assert_eq!(answered, [SEND_YOURS], "another peer is answered");
    assert!(cut_at_the_bound(&first.await.unwrap()));
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_busy_peers_second_stream_is_closed_unanswered() {
    let nas = device("answer-busy-peer", NAS).await;
    let receive = Receive::new();
    let first = holding_permit(&nas, &receive, key(DESK)).await;
    let (busy, answered) = first_byte(&nas, &receive, key(DESK), &asks_for_mine()).await;
    assert_eq!(answered, b"", "the second stream is not answered");
    assert!(matches!(busy, Err(ExchangeError::Busy)), "{busy:?}");
    // Once the bound cuts the first, the peer's permit is free again.
    assert!(cut_at_the_bound(&first.await.unwrap()));
    let (_, answered) = first_byte(&nas, &receive, key(DESK), &asks_for_mine()).await;
    assert_eq!(answered, [SEND_YOURS]);
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test(start_paused = true)]
async fn the_cap_closes_one_peer_more_unanswered() {
    let nas = device("answer-cap", NAS).await;
    let receive = Receive::new();
    let mut held = Vec::new();
    for seed in 0..u8::try_from(AT_ONCE).unwrap() {
        held.push(holding_permit(&nas, &receive, key(0x40 + seed)).await);
    }
    let (busy, answered) = first_byte(&nas, &receive, key(LAPTOP), &asks_for_mine()).await;
    assert_eq!(answered, b"", "one peer past the cap is not answered");
    assert!(matches!(busy, Err(ExchangeError::Busy)), "{busy:?}");
    for first in held {
        assert!(cut_at_the_bound(&first.await.unwrap()));
    }
    std::fs::remove_dir_all(nas.dir()).unwrap();
}

#[tokio::test]
async fn an_answer_gives_its_permit_back_when_it_returns() {
    let nas = device("answer-returns", NAS).await;
    let receive = Receive::new();
    // Number zero, digest zero: neither side holds an update, and the answer returns `Ok`.
    let mut none_yet = vec![EXCHANGE];
    none_yet.extend_from_slice(&0_u64.to_be_bytes());
    none_yet.extend_from_slice(&[0; 32]);
    let (returned, _) = first_byte(&nas, &receive, key(DESK), &none_yet).await;
    returned.unwrap();
    assert!(receive.take(key(DESK)).is_ok(), "given back on a return");
    // Asked for its update, the dialer ends instead: the answer fails.
    let (failed, _) = first_byte(&nas, &receive, key(DESK), &asks_for_mine()).await;
    assert!(failed.is_err());
    assert!(receive.take(key(DESK)).is_ok(), "given back on a failure");
    std::fs::remove_dir_all(nas.dir()).unwrap();
}
