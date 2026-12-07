//! The ledger: an append then load returns exactly what was issued, one corrupt line is skipped (not
//! fatal) while good rows survive, each malformed field is its own typed parse error, the file is written
//! owner-only, and concurrent writers never lose a row to a prune.

use core::time::Duration;
use std::time::UNIX_EPOCH;

use nauthy::RevocationId;

use super::{ANYONE, Delegation, GrantKind, GrantRecord, Grants, LedgerError};

/// A ledger backed by a unique temp path, so parallel tests never share a file.
fn ledger(tag: &str) -> (Grants, std::path::PathBuf) {
    let path = std::env::temp_dir().join(format!(
        "swoosh-grants-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&path);
    (Grants::at(path.clone()), path)
}

fn service_target(name: &str) -> nauthy::Service {
    name.parse().expect("valid service")
}

fn record(
    service: &str,
    kind: GrantKind,
    delegation: Delegation,
    holder: &str,
    expiry_secs: u64,
) -> GrantRecord {
    GrantRecord {
        target: service_target(service),
        serves: None,
        kind,
        delegation,
        holder: holder.to_owned(),
        root_id: RevocationId::from_bytes(vec![0xde, 0xad, 0xbe, 0xef, expiry_secs as u8]),
        // Whole seconds, so the round trip through the ledger's unix-seconds encoding is exact.
        expiry: UNIX_EPOCH + Duration::from_secs(expiry_secs),
    }
}

#[tokio::test]
async fn an_absent_ledger_loads_no_grants() {
    let (grants, _path) = ledger("absent");
    assert!(
        grants.load().await.expect("load absent").is_empty(),
        "an unwritten ledger is no grants, not an error"
    );
}

#[tokio::test]
async fn append_then_load_returns_every_record_in_order() {
    let (grants, _path) = ledger("round-trip");
    let bearer = record(
        "ssh",
        GrantKind::Bearer,
        Delegation::Delegable,
        ANYONE,
        1_788_400_000,
    );
    let device = record(
        "web",
        GrantKind::Device,
        Delegation::Sealed,
        "ed01deadbeef",
        1_788_405_000,
    );
    grants
        .append(&crate::testkit::lock(), &bearer)
        .expect("append bearer");
    grants
        .append(&crate::testkit::lock(), &device)
        .expect("append device");

    let loaded = grants.load().await.expect("load");
    // GrantRecord is Eq but not Debug (it holds a Service, which is not Debug), so compare by value rather
    // than through assert_eq's Debug formatting.
    assert!(
        loaded.len() == 2 && loaded[0] == bearer && loaded[1] == device,
        "the ledger returns exactly what was issued, in append order, every field intact"
    );
}

#[tokio::test]
async fn a_corrupt_line_is_skipped_and_the_good_rows_survive() {
    // One bad byte must NOT wedge the whole ledger: `status`/`revoke <holder>` still need the good rows.
    let (grants, path) = ledger("resilient");
    let good = record(
        "ssh",
        GrantKind::Device,
        Delegation::Sealed,
        "ed01deadbeef",
        1_788_400_000,
    );
    grants
        .append(&crate::testkit::lock(), &good)
        .expect("append the good record");
    // Hand-write a file with a blank line, a corrupt line, and the good record.
    let mut body = String::from("\nthis\tis\tnot\ta\tvalid\tline\textra\n");
    body.push_str(&std::fs::read_to_string(&path).expect("read the good line"));
    std::fs::write(&path, body).expect("write a mixed ledger");

    let loaded = grants.load().await.expect("load survives a corrupt line");
    assert!(
        loaded.len() == 1 && loaded[0] == good,
        "the good row survives; the blank line is skipped and the corrupt line is dropped with a warning"
    );
    let _ = std::fs::remove_file(&path);
}

/// Each malformed field is its own typed parse error, so a caller (and a warning) can name what is wrong. A
/// valid reference line is `kind, delegation, service, served target, holder, expiry (secs), root id (hex)`; each case below
/// corrupts exactly one field. `matches!` avoids needing `GrantRecord: Debug` (it holds a non-Debug Service).
#[test]
fn each_malformed_field_is_its_own_parse_error() {
    assert!(GrantRecord::from_line("bearer\tsealed\tssh\tsshd:\t-\t1788400000\tdeadbeef").is_ok());
    assert!(matches!(
        GrantRecord::from_line("nope\tsealed\tssh\t-\t-\t1\tde"),
        Err(LedgerError::Kind(_))
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tmaybe\tssh\t-\t-\t1\tde"),
        Err(LedgerError::Delegation(_))
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tBAD!!\t-\t-\t1\tde"),
        Err(LedgerError::Service(_))
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tssh\t-\t-\tnotanumber\tde"),
        Err(LedgerError::Expiry(_))
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tssh\t-\t-\t1\tzz"),
        Err(LedgerError::RootId)
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tssh\tsshd\t-\t1\tde"),
        Err(LedgerError::Served(_))
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tssh"),
        Err(LedgerError::Malformed)
    ));
    assert!(matches!(
        GrantRecord::from_line("bearer\tsealed\tssh\t-\t-\t1\tde\textra"),
        Err(LedgerError::Malformed)
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn the_created_ledger_is_owner_only() {
    use std::os::unix::fs::PermissionsExt as _;

    let (grants, path) = ledger("perms");
    grants
        .append(
            &crate::testkit::lock(),
            &record(
                "ssh",
                GrantKind::Bearer,
                Delegation::Sealed,
                ANYONE,
                1_788_400_000,
            ),
        )
        .expect("append creates the ledger");
    let mode = std::fs::metadata(&path)
        .expect("stat the ledger")
        .permissions()
        .mode();
    assert_eq!(
        mode & 0o777,
        0o600,
        "the ledger is created 0600 (owner read/write only)"
    );
    let _ = std::fs::remove_file(&path);
}

/// A row for `service` from writer `writer`'s `index`th issue, expired or live.
fn issued(writer: u8, index: u8, live: bool) -> GrantRecord {
    let expiry = if live {
        let now = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after the epoch");
        UNIX_EPOCH + Duration::from_secs(now.as_secs() + 3600)
    } else {
        UNIX_EPOCH + Duration::from_secs(1)
    };
    GrantRecord {
        target: service_target("ssh"),
        serves: None,
        kind: GrantKind::Bearer,
        delegation: Delegation::Sealed,
        holder: ANYONE.to_owned(),
        root_id: RevocationId::from_bytes(vec![writer, index, u8::from(live)]),
        expiry,
    }
}

/// Two writers, each with its own handle as two processes would have, issue 100 links each while a prune
/// runs on nearly every append (each writer adds an expired row before each live one, and the threshold
/// is one). A prune reads the file and replaces it, so without `home.lock` an append landing in between
/// goes to the replaced file and is lost.
#[test]
fn concurrent_issues_never_lose_a_ledger_row() {
    let dir = std::env::temp_dir().join(format!("swoosh-grants-concurrent-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let home = crate::home::Home::resolve(Some(dir.clone())).expect("a scratch home");
    let path = home.links();
    let writers: Vec<_> = [1u8, 2]
        .into_iter()
        .map(|writer| {
            let path = path.clone();
            let home = home.clone();
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("a runtime");
                runtime.block_on(async {
                    let grants = Grants::at(path).pruning_at(1);
                    for index in 0..100u8 {
                        let home_lock = crate::home::HomeWrite::take(&home).await.expect("lock");
                        grants
                            .append(&home_lock, &issued(writer, index, false))
                            .expect("append an expired row");
                        grants
                            .append(&home_lock, &issued(writer, index, true))
                            .expect("append a live row");
                    }
                });
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("the writer ends");
    }

    let rows = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
        .block_on(Grants::at(path.clone()).load())
        .expect("load");
    let live = rows
        .iter()
        .filter(|row| row.expiry > std::time::SystemTime::now())
        .count();
    assert_eq!(live, 200, "every issued link keeps its row");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pruning_retains_an_issuance_id_through_its_encoded_expiry_second() {
    let (grants, path) = ledger("inclusive-second");
    let record = record(
        "ssh",
        GrantKind::Bearer,
        Delegation::Sealed,
        ANYONE,
        1_788_400_000,
    );
    let base = record.expiry;
    let until = crate::testkit::TestRoot::seeded(1)
        .slip(&service_target("ssh"), base)
        .expect("cap")
        .valid_until()
        .expect("effective expiry")
        .expect("bound");
    grants
        .append(&crate::testkit::lock(), &record)
        .expect("append");
    for now in [
        base - Duration::from_nanos(1),
        base,
        base + Duration::from_millis(500),
        until,
    ] {
        super::prune_expired_at(&crate::testkit::lock(), &path, 1, now).expect("prune");
        let rows = grants.read().expect("read retained issuance");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].root_id, record.root_id);
        assert_eq!(rows[0].expiry, base);
    }
    super::prune_expired_at(
        &crate::testkit::lock(),
        &path,
        1,
        base + Duration::from_secs(1),
    )
    .expect("prune after the expiry second");
    assert!(grants.read().expect("read pruned ledger").is_empty());
    std::fs::remove_file(path).expect("remove ledger");
}

#[test]
fn pruning_retains_unconvertible_dates_and_an_unconvertible_clock() {
    let (grants, path) = ledger("conversion-failure");
    let record = record("ssh", GrantKind::Bearer, Delegation::Sealed, ANYONE, 60);
    grants
        .append(&crate::testkit::lock(), &record)
        .expect("append");
    let overflow = "bearer\tsealed\tssh\t-\t-\t18446744073709551615\tdeadbeef";
    assert!(matches!(
        GrantRecord::from_line(overflow),
        Err(LedgerError::Malformed)
    ));
    let text = format!("{}\n{overflow}\nnot a row\n", record.to_line());
    std::fs::write(&path, &text).expect("write unreadable rows");
    let before_epoch = UNIX_EPOCH
        .checked_sub(Duration::from_nanos(1))
        .expect("before epoch");
    super::prune_expired_at(&crate::testkit::lock(), &path, 1, before_epoch)
        .expect("retain on clock conversion failure");
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);
    super::prune_expired_at(
        &crate::testkit::lock(),
        &path,
        1,
        UNIX_EPOCH + Duration::from_secs(61),
    )
    .expect("prune only the readable expired row");
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        format!("{overflow}\nnot a row\n")
    );
    std::fs::remove_file(path).expect("remove ledger");
}

/// A prune waits for [`PRUNE_AT`](super::PRUNE_AT) expired rows, then drops every expired row and keeps
/// every live one and every line it cannot read.
#[tokio::test]
async fn a_prune_drops_only_expired_rows_once_enough_have_expired() {
    let (grants, path) = ledger("prune");
    for index in 0..u8::try_from(super::PRUNE_AT - 1).expect("fits") {
        grants
            .append(&crate::testkit::lock(), &issued(3, index, false))
            .expect("append an expired row");
    }
    grants
        .append(&crate::testkit::lock(), &issued(3, 200, true))
        .expect("append a live row");
    assert_eq!(
        grants.load().await.expect("load").len(),
        super::PRUNE_AT,
        "one short of the threshold, nothing is pruned"
    );

    std::fs::write(
        &path,
        format!(
            "{}not a row\n",
            std::fs::read_to_string(&path).expect("read")
        ),
    )
    .expect("add an unreadable line");
    grants
        .append(&crate::testkit::lock(), &issued(3, 250, false))
        .expect("append the expired row that reaches the threshold");
    grants
        .append(&crate::testkit::lock(), &issued(3, 201, true))
        .expect("append a live row, which prunes first");
    let rows = grants.load().await.expect("load");
    assert_eq!(rows.len(), 2, "only the live rows are left");
    assert!(
        std::fs::read_to_string(&path)
            .expect("read")
            .contains("not a row"),
        "a line the prune cannot read is kept"
    );
    let _ = std::fs::remove_file(&path);
}

/// A row keeps what its name served when the link was made, `sshd:` or nothing, through the file.
#[tokio::test]
async fn a_row_keeps_its_served_target() {
    let (grants, path) = ledger("served");
    let shell = GrantRecord {
        serves: Some("sshd:".parse().expect("a target")),
        ..record(
            "ssh",
            GrantKind::Bearer,
            Delegation::Delegable,
            ANYONE,
            1_788_400_000,
        )
    };
    let nothing = record(
        "demo",
        GrantKind::Device,
        Delegation::Sealed,
        "ed01beef",
        1_788_400_001,
    );
    for row in [&shell, &nothing] {
        grants.append(&crate::testkit::lock(), row).expect("append");
    }
    let loaded = grants.load().await.expect("load");
    assert!(
        loaded.len() == 2 && loaded[0] == shell && loaded[1] == nothing,
        "both rows come back with every field"
    );
    assert!(
        std::fs::read_to_string(&path)
            .expect("read")
            .starts_with("bearer\tdelegable\tssh\tsshd:\t-\t"),
        "the target is its own field, after the service"
    );
    let _ = std::fs::remove_file(&path);
}

/// A scratch home holding the ledger rows `records`, for the gate's reading of it.
fn home_with(tag: &str, records: &[GrantRecord]) -> crate::home::Home {
    let dir = std::env::temp_dir().join(format!("swoosh-issued-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::config::create_store_dir(&dir).expect("a scratch home");
    let home = crate::home::Home::resolve(Some(dir)).expect("the scratch home resolves");
    for record in records {
        Grants::at(home.links())
            .append(&crate::testkit::lock(), record)
            .expect("record the row");
    }
    home
}

/// A live link to `service`, made while it served `serves`, its root id from `id`.
fn live(service: &str, serves: &str, kind: GrantKind, id: u8) -> GrantRecord {
    let delegation = match kind {
        GrantKind::Bearer => Delegation::Delegable,
        GrantKind::Device | GrantKind::Fleet => Delegation::Sealed,
    };
    GrantRecord {
        serves: Some(serves.parse().expect("a target")),
        root_id: RevocationId::from_bytes(vec![0x0f, id]),
        ..record(service, kind, delegation, ANYONE, an_hour_on())
    }
}

/// An hour from now, in whole seconds, so a row holding it reads back equal.
fn an_hour_on() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock past the epoch")
        .as_secs()
        + 3600
}

/// The gate's reading of `home`'s ledger for a `serve` that binds `entries`.
fn issued_ledger(home: &crate::home::Home, entries: &[&str]) -> super::IssuedLedger {
    super::IssuedLedger::open(
        home,
        crate::serve::BoundTargets::of(entries.iter().copied()),
    )
}

/// A link is admitted only against the target its service's name is bound to in this run: one made while
/// `ssh` was a forward is refused by a `serve` that binds a shell there. A bearer link is refused when
/// what it was made for must never face an open gate, or it records nothing, even bound to that very
/// target or not bound at all, so a row any minter wrote for a shell or a receive service opens neither.
/// A link bound to a device still reaches the shell it was made for.
#[test]
fn a_link_is_admitted_only_to_its_target_and_a_bearer_only_to_an_open_one() {
    use nauthy::IssuedIds as _;

    let forward = live("ssh", "tcp:localhost:22", GrantKind::Bearer, 1);
    let shell = live("shell", "sshd:", GrantKind::Bearer, 2);
    let inbox = live("inbox", "recv:/tmp/inbox", GrantKind::Bearer, 3);
    let unrecorded = GrantRecord {
        serves: None,
        ..live("open", "echo:", GrantKind::Bearer, 4)
    };
    let device = live("shell", "sshd:", GrantKind::Device, 5);
    let home = home_with(
        "retarget",
        &[
            forward.clone(),
            shell.clone(),
            inbox.clone(),
            unrecorded.clone(),
            device.clone(),
        ],
    );
    assert!(
        !issued_ledger(&home, &["ssh=sshd:"]).is_issued(&forward.root_id),
        "a shell is bound under ssh"
    );
    assert!(
        issued_ledger(&home, &["ssh=tcp:localhost:22"]).is_issued(&forward.root_id),
        "the forward it was made for"
    );
    let bound = issued_ledger(&home, &["shell=sshd:", "inbox=recv:/tmp/inbox"]);
    assert!(
        !bound.is_issued(&shell.root_id),
        "a bearer link to the shell it was made for"
    );
    assert!(
        !bound.is_issued(&inbox.root_id),
        "a bearer link to the receive service it was made for"
    );
    assert!(
        !issued_ledger(&home, &[]).is_issued(&shell.root_id),
        "a bearer link made for a shell, its name bound by nothing"
    );
    assert!(
        !issued_ledger(&home, &[]).is_issued(&unrecorded.root_id),
        "a bearer link that records no target, its name bound by nothing"
    );
    assert!(
        bound.is_issued(&device.root_id),
        "a device's link to the shell it was made for"
    );
}

/// A row appended after a line an earlier append left without its newline (a crash mid-write) starts a
/// line of its own, so it never joins that tail and reads back whole.
#[test]
fn a_row_after_a_torn_line_starts_its_own_line() {
    let row = live("ssh", "sshd:", GrantKind::Device, 6);
    let home = home_with("torn", &[]);
    std::fs::write(home.links(), "bearer\tdeleg").expect("a ledger whose last line was cut short");
    let grants = Grants::at(home.links());
    grants
        .append(&crate::testkit::lock(), &row)
        .expect("append");
    assert_eq!(
        std::fs::read_to_string(home.links()).expect("read the ledger"),
        format!("bearer\tdeleg\n{}\n", row.to_line()),
        "the row is a line of its own"
    );
    let rows = grants.read().expect("read the rows");
    assert!(
        rows.len() == 1 && rows[0] == row,
        "the torn line is skipped and the row reads whole"
    );
}
