//! S5 tests: the two backends agree on the control contract, and resolve refuses an untrusted path
//! without ever connecting.

use core::sync::atomic::{AtomicU32, Ordering};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bifrost::NodeId;
use tightbeam::tunnel::{CancellationToken, ServiceCatalog};

use super::{NodeClient as _, UidSocket};
use crate::serve::Resident;
use crate::serve::control_codec::{ControlError, DisabledList, Request, Response};
use crate::testkit::{CONTROL_MAGIC, control_frame, control_header};

/// Serializes scratch dir names within this test process; the pid keeps two concurrent runs apart.
/// Names stay short: the control socket path must fit `sun_path` (104 bytes on macOS).
static SCRATCH_SEQ: AtomicU32 = AtomicU32::new(0);

/// A unique per-home runtime leaf with an explicit mode, for driving resolve and a real listener.
fn scratch(tag: &str, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let short: String = tag.chars().take(8).collect();
    let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("swc-{short}-{}-{seq}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("control scratch");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))
        .expect("control scratch mode");
    std::fs::write(dir.join("serve.lock"), format!("{}\n", std::process::id())).unwrap();
    dir
}

fn home(dir: &Path) -> crate::home::Home {
    crate::home::Home::resolve(Some(dir.to_owned())).unwrap()
}

fn resolve_socket(socket: PathBuf) -> Result<UidSocket, ControlError> {
    UidSocket::resolve_socket(&home(socket.parent().unwrap()), socket)
}

/// An empty catalog: these tests exercise the control contract, not service content.
fn empty_catalog() -> ServiceCatalog {
    ServiceCatalog::decode(&0u32.to_be_bytes()).expect("an empty catalog decodes")
}

/// A resident over temp state holding `cancel`, reading the services off from the home at `home`.
fn test_resident(cancel: CancellationToken, home: &Path) -> Resident {
    let home = crate::home::Home::resolve(Some(home.to_owned())).expect("a scratch home");
    Resident::new(
        NodeId::from_ed25519_secret(&[9u8; 32]),
        crate::testkit::loopback_source(),
        empty_catalog(),
        crate::serve_toml::LiveServeToml::load(&home).expect("the services off load"),
        cancel,
        std::sync::Arc::default(),
    )
}

/// The uid-socket backend and the resident answer the same control contract: byte-equal menus and
/// status replies over a real temp-dir socket, and both accept a stop. A menu with one live disabled
/// entry proves the disabled section rides both paths, not only the happy empty case.
#[tokio::test]
async fn backends_agree() {
    let leaf = scratch("agree", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    std::fs::write(leaf.join("serve.toml"), "off = [\"speed\"]\n").expect("write serve.toml");

    let cancel = CancellationToken::new();
    let resident = Arc::new(test_resident(cancel.clone(), &leaf));
    let serving = tokio::spawn({
        let this = Arc::clone(&resident);
        async move { this.serve(listener, &crate::testkit::NoOpens).await }
    });

    let client = resolve_socket(socket).expect("the bound socket resolves");

    let direct = resident.services().await.expect("resident services");
    let over = client.services().await.expect("socket services");
    assert_eq!(direct, over, "the two backends agree on the service menu");
    assert_eq!(
        over.disabled,
        DisabledList::Known(vec!["speed".to_owned()]),
        "the live disabled list rides the socket menu"
    );

    // Both status reads call the same resident, so only the uptime second can differ at a boundary;
    // retry until the two reads land in one second, then assert the whole reply is equal.
    let mut agreed = false;
    for _ in 0..8 {
        let direct = resident.status().await.expect("resident status");
        let over = client.status().await.expect("socket status");
        if direct.uptime_secs == over.uptime_secs {
            assert_eq!(direct, over, "the two backends agree on the status reply");
            agreed = true;
            break;
        }
    }
    assert!(agreed, "the status reads never landed in one uptime second");

    client.stop().await.expect("the socket stop succeeds");
    resident.stop().await.expect("the resident stop succeeds");
    serving
        .await
        .expect("the serve task joins")
        .expect("serve ends Ok");

    let _ = std::fs::remove_dir_all(&leaf);
}

/// One socket `services()` is exactly one control connection: the resident's `served` counter
/// advances by one per call, and the in-process implementation opens no connection at all.
#[tokio::test]
async fn services_is_one_round_trip() {
    let leaf = scratch("round", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let resident = Arc::new(test_resident(CancellationToken::new(), &leaf));
    let serving = tokio::spawn({
        let this = Arc::clone(&resident);
        async move { this.serve(listener, &crate::testkit::NoOpens).await }
    });
    let client = resolve_socket(socket).expect("the bound socket resolves");

    assert_eq!(
        resident.served(),
        0,
        "nothing is served before the first call"
    );
    client.services().await.expect("socket services");
    assert_eq!(
        resident.served(),
        1,
        "one socket services() is one connection"
    );
    resident.services().await.expect("in-process services");
    assert_eq!(
        resident.served(),
        1,
        "the in-process backend opens no connection"
    );
    client.services().await.expect("second socket services");
    assert_eq!(
        resident.served(),
        2,
        "each socket call is exactly one round trip"
    );

    resident.stop().await.expect("stop the resident");
    serving
        .await
        .expect("the serve task joins")
        .expect("serve ends Ok");

    let _ = std::fs::remove_dir_all(&leaf);
}

/// A listener that accepts and then stalls must not park the verb: the client's response-read bound
/// fires and the call returns the typed `Timeout`, never a hang. Paused time makes the five-second
/// bound instant and deterministic.
#[tokio::test(start_paused = true)]
async fn stalled_response_read_times_out() {
    let leaf = scratch("stall", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let stalled = tokio::spawn(async move {
        let listener = tokio::net::UnixListener::from_std(listener).expect("tokio listener");
        let (_stream, _) = listener.accept().await.expect("accept");
        core::future::pending::<()>().await;
    });

    let client = resolve_socket(socket).expect("the bound socket resolves");
    let error = client
        .services()
        .await
        .expect_err("a stalled resident times out");
    assert!(
        matches!(
            error,
            ControlError::Timeout {
                phase: "response read"
            }
        ),
        "the response-read bound fires, never a hang: {error}"
    );

    stalled.abort();
    let _ = stalled.await;
    let _ = std::fs::remove_dir_all(&leaf);
}

/// A dial that never completes must not park the verb: the connect bound fires and the call returns
/// the typed `Timeout`, never a hang. The injected dial resolves only through the production bound;
/// the outer guard fails the test cleanly (instead of hanging CI) if that bound is deleted.
#[tokio::test(start_paused = true)]
async fn connect_deadline_is_bounded() {
    let leaf = scratch("dial", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let client = resolve_socket(socket).expect("the bound socket resolves");
    let error = tokio::time::timeout(
        super::CONNECT_TIMEOUT * 2,
        client.connect_checked_with(
            core::future::pending::<std::io::Result<tokio::net::UnixStream>>(),
            super::real_peer_credentials,
        ),
    )
    .await
    .expect("the connect bound fires before the guard")
    .expect_err("a wedged dial times out");
    assert!(
        matches!(error, ControlError::Timeout { phase: "connect" }),
        "the connect bound is the typed connect-phase timeout: {error}"
    );

    drop(listener);
    let _ = std::fs::remove_dir_all(&leaf);
}

/// A request write that cannot drain must not park the verb: a one-byte duplex the peer never reads
/// fills at the first byte, so the write bound fires and the call returns the typed `Timeout`. The
/// outer guard fails the test cleanly if that bound is deleted.
#[tokio::test(start_paused = true)]
async fn request_write_deadline_is_bounded() {
    let (stream, _peer) = tokio::io::duplex(1);
    let error = tokio::time::timeout(
        super::IO_TIMEOUT * 2,
        UidSocket::exchange_on(stream, &Request::Services),
    )
    .await
    .expect("the write bound fires before the guard")
    .expect_err("a wedged write times out");
    assert!(
        matches!(
            error,
            ControlError::Timeout {
                phase: "request write"
            }
        ),
        "the write bound is the typed request-write timeout: {error}"
    );
}

/// A fake peer-credential checker reporting a uid that is never ours: pins the connected-fd uid
/// proof without root. Shaped as a plain `fn` so it coerces to the checker seam.
fn foreign_uid(_: i32) -> std::io::Result<super::PeerCredentials> {
    super::PeerCredentials::from_kernel(
        if super::euid() == 0 { 1 } else { 0 },
        std::process::id().try_into().unwrap(),
    )
}

/// The connected-fd peer-uid proof refuses a peer the checker reports as foreign: the client twin of
/// the server's uid gate, driven through the same kind of injected checker. Deleting the comparison
/// in `connect_checked_with` lets the live stream through and fails this test.
#[tokio::test]
async fn connect_refuses_a_foreign_uid_peer() {
    let leaf = scratch("peer", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let client = resolve_socket(socket).expect("the bound socket resolves");

    let error = client
        .connect_checked_with(tokio::net::UnixStream::connect(&client.socket), foreign_uid)
        .await
        .expect_err("a foreign-uid peer must refuse");
    assert!(
        matches!(error, ControlError::UntrustedPeer { ref path } if path == &client.socket),
        "a forged peer is UntrustedPeer naming the socket: {error}"
    );
    assert_eq!(error.to_string(), answering_not_known(&client.socket));
    // Another user's listener is UntrustedPeer whatever the record says, never the line naming a
    // process.
    std::fs::remove_file(leaf.join("serve.lock")).unwrap();
    let error = client
        .connect_checked_with(tokio::net::UnixStream::connect(&client.socket), foreign_uid)
        .await
        .expect_err("a foreign-uid peer must refuse");
    assert!(
        matches!(error, ControlError::UntrustedPeer { .. }),
        "a forged peer with no record is still UntrustedPeer: {error}"
    );

    drop(listener);
    let _ = std::fs::remove_dir_all(&leaf);
}

/// The line for a process answering at `socket` that is not known to be this user's: the path is
/// fine, so it names the process, never the path's owner or mode.
fn answering_not_known(socket: &Path) -> String {
    format!(
        "swoosh serve's socket is not private to you\n  The process answering at {} is not known to \
         be yours.\n  Nothing was sent through it.",
        socket.display()
    )
}

fn no_credentials(_: i32) -> std::io::Result<super::PeerCredentials> {
    Err(std::io::Error::other("the credential query failed"))
}

/// This user's listener as the kernel reports one outside the reader's pid namespace: pid 0.
fn zero_pid(_: i32) -> std::io::Result<super::PeerCredentials> {
    super::PeerCredentials::from_kernel(super::euid(), 0)
}

/// A credential query that fails, or names pid 0, is UntrustedPeer, even with a record naming this
/// process: with no pid from the kernel there is no process to name, so the line naming one never
/// prints.
#[tokio::test]
async fn connect_refuses_a_peer_whose_credentials_cannot_be_read() {
    let leaf = scratch("nocred", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let client = resolve_socket(socket).expect("the bound socket resolves");

    for checker in [no_credentials, zero_pid] {
        let error = client
            .connect_checked_with(tokio::net::UnixStream::connect(&client.socket), checker)
            .await
            .expect_err("a peer with no credentials must refuse");
        assert!(
            matches!(error, ControlError::UntrustedPeer { ref path } if path == &client.socket),
            "a peer with no credentials is UntrustedPeer naming the socket: {error}"
        );
        assert_eq!(error.to_string(), answering_not_known(&client.socket));
    }

    drop(listener);
    let _ = std::fs::remove_dir_all(&leaf);
}

/// The production `connect` admits our own uid through the real `getpeereid`/`SO_PEERCRED` checker:
/// a live listener in this process is trusted, so the proof is not a blanket refusal.
#[tokio::test]
async fn connect_admits_our_own_uid() {
    let leaf = scratch("admit", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let client = resolve_socket(socket).expect("the bound socket resolves");

    let (stream, pid) = client
        .connect()
        .await
        .expect("our own uid and PID are admitted");
    assert_eq!(pid.get(), std::process::id());
    drop(stream);
    drop(listener);
    let _ = std::fs::remove_dir_all(&leaf);
}

/// Plant a socket inode at `path` that never listened: `socket` + `bind` + close, no `listen`. The
/// path refuses every connect (`ECONNREFUSED`) and cannot be revived: a non-listening socket stays
/// refusing even while a forked child holds an inherited fd. A `UnixListener` bound and dropped
/// would leave the same path but could still answer through a listening fd a sibling test's
/// concurrent `Command` spawn inherited before its own exec closed it.
fn plant_dead_socket(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt as _;

    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is plain C data (integers plus a byte array); all-zero is a valid
    // initial value and every field the kernel reads is set below.
    let mut addr: libc::sockaddr_un = unsafe { core::mem::zeroed() };
    assert!(
        bytes.len() < addr.sun_path.len(),
        "the scratch socket path fits sun_path"
    );
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `socket` takes no pointers and returns a fresh fd or -1.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    assert!(fd >= 0, "socket() for the dead plant");
    // SAFETY: `fd` is fresh; `addr` names a fully-initialized `sockaddr_un`.
    let bound = unsafe {
        libc::bind(
            fd,
            core::ptr::addr_of!(addr).cast(),
            core::mem::size_of_val(&addr) as libc::socklen_t,
        )
    };
    assert_eq!(bound, 0, "bind() the dead plant");
    // SAFETY: `fd` is owned by no other handle; closing it leaves the bound path behind as the dead
    // inode the production connect must classify.
    let _ = unsafe { libc::close(fd) };
}

/// A dead socket inode maps `ECONNREFUSED` to the typed `NoResident` miss, never a bare I/O error:
/// the stale-resident shape, on the production connect path. Deleting the errno arm turns this into
/// `Io`.
#[tokio::test]
async fn connect_maps_a_dead_listener_to_no_resident() {
    let leaf = scratch("stale", 0o700);
    let socket = leaf.join("control.sock");
    plant_dead_socket(&socket);
    let client = resolve_socket(socket).expect("the dead socket inode still resolves");

    let error = client.connect().await.expect_err("a dead listener refuses");
    assert!(
        matches!(error, ControlError::NoResident),
        "a refused connect is a typed NoResident: {error}"
    );

    let _ = std::fs::remove_dir_all(&leaf);
}

/// Resolve refuses a path that is not this user's 0700 socket, with zero connects: a loose leaf and a
/// non-socket inode are `Untrusted`; an absent socket is the typed `NoResident` miss.
#[test]
fn resolve_refuses_untrusted_paths() {
    let loose = scratch("loose", 0o755);
    let error = resolve_socket(loose.join("control.sock")).expect_err("a 0755 leaf must refuse");
    assert!(
        matches!(error, ControlError::Untrusted { ref path } if path == &loose),
        "a loose leaf is Untrusted naming the dir: {error}"
    );

    let leaf = scratch("inode", 0o700);
    let socket = leaf.join("control.sock");
    std::fs::write(&socket, b"not a socket").expect("write a plain file");
    let error =
        resolve_socket(PathBuf::clone(&socket)).expect_err("a non-socket inode must refuse");
    assert!(
        matches!(error, ControlError::Untrusted { ref path } if path == &socket),
        "a non-socket inode is Untrusted naming the path: {error}"
    );

    let leaf = scratch("absent", 0o700);
    let error = resolve_socket(leaf.join("control.sock")).expect_err("an absent socket misses");
    assert!(
        matches!(error, ControlError::NoResident),
        "an absent socket is a typed NoResident: {error}"
    );
}

/// A leaf owned by another uid is Untrusted. Root-only: a non-root process cannot chown a dir to a
/// foreign owner, so this stays ignored in the normal CI run.
#[test]
#[ignore = "requires root: the leaf is chowned to a foreign uid"]
fn resolve_refuses_a_foreign_owner_leaf() {
    let leaf = scratch("foreign", 0o700);
    let foreign = if super::euid() == 0 { 1 } else { 0 };
    std::os::unix::fs::chown(&leaf, Some(foreign), None).expect("chown the leaf");
    let error =
        resolve_socket(leaf.join("control.sock")).expect_err("a foreign-owner leaf must refuse");
    assert!(
        matches!(error, ControlError::Untrusted { .. }),
        "a foreign-owner leaf is Untrusted: {error}"
    );
}

/// The owner comparisons refuse a foreign owner on either half without root: the dir first, then the
/// socket after the dir passes. Each refusal names its half, so deleting either comparison is caught
/// by the named path, and the same tree resolves with our own uid.
#[test]
fn resolve_refuses_a_foreign_owner() {
    let leaf = scratch("owner", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let foreign = if super::euid() == 0 { 1 } else { 0 };

    let error = UidSocket::resolve_socket_as(
        &home(&leaf),
        PathBuf::clone(&socket),
        foreign,
        super::euid(),
    )
    .expect_err("a foreign-owner leaf must refuse");
    assert!(
        matches!(error, ControlError::Untrusted { ref path } if path == &leaf),
        "a foreign-owner leaf is Untrusted naming the dir: {error}"
    );

    let error = UidSocket::resolve_socket_as(
        &home(&leaf),
        PathBuf::clone(&socket),
        super::euid(),
        foreign,
    )
    .expect_err("a foreign-owner socket must refuse");
    assert!(
        matches!(error, ControlError::Untrusted { ref path } if path == &socket),
        "a foreign-owner socket is Untrusted naming the socket: {error}"
    );

    resolve_socket(socket).expect("our own tree resolves");

    drop(listener);
    let _ = std::fs::remove_dir_all(&leaf);
}

/// A wire `Refused` maps to the typed `ControlError::Refused`, never a stringified protocol error:
/// a scripted server answers a refusal and the client surfaces it as the refusal it is.
#[tokio::test]
async fn socket_maps_a_refusal_to_the_typed_error() {
    let leaf = scratch("refuse", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let server = tokio::spawn(async move {
        let listener = tokio::net::UnixListener::from_std(listener).expect("tokio listener");
        let (mut stream, _) = listener.accept().await.expect("accept");
        let _ = Request::read(&mut stream).await;
        Response::Refused("gated".to_owned())
            .write(&mut stream)
            .await
            .expect("the refusal writes");
    });

    let client = resolve_socket(socket).expect("the bound socket resolves");
    let error = client.services().await.expect_err("a refusal is an error");
    assert!(
        matches!(error, ControlError::Refused(ref reason) if reason == "gated"),
        "a wire refusal is the typed Refused with its reason: {error}"
    );
    server.await.expect("the scripted server joins");

    let _ = std::fs::remove_dir_all(&leaf);
}

/// Only EOF before any response byte, after the complete request was written, permits EOF-based stop
/// success. A partial response is an error.
#[tokio::test]
async fn stop_treats_a_clean_eof_as_success() {
    let leaf = scratch("eof", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let server = tokio::spawn(async move {
        let listener = tokio::net::UnixListener::from_std(listener).expect("tokio listener");
        let (mut stream, _) = listener.accept().await.expect("accept");
        let request = Request::read(&mut stream).await.expect("the stop reads");
        assert_eq!(request, Request::Stop, "the client asked to stop");
        // Drop the stream with no Ack: the client must read the clean EOF as the confirmation.
    });

    let client = resolve_socket(socket).expect("the bound socket resolves");
    client
        .stop()
        .await
        .expect("a clean EOF after the stop is success");
    server.await.expect("the scripted server joins");

    let _ = std::fs::remove_dir_all(&leaf);
}

/// The verb-boundary rendering of the typed control errors: `NoResident` teaches the fix verbatim,
/// a wire `Refused` renders the resident's reason verbatim (never doubled), a `Protocol`
/// error names the skew fix, so a stale resident is never silently bypassed, and a socket path that
/// cannot be trusted, a process answering that cannot, one another process answers, and a `serve` with
/// no answer in time each print their own lines whole, the last with no phase.
#[test]
fn control_errors_render_through_their_taxonomy() {
    let socket = PathBuf::from("/run/user/1000/swoosh/home/control.sock");
    let untrusted = format!(
        "{:#}",
        super::control_error_report(ControlError::Untrusted {
            path: PathBuf::clone(&socket)
        })
    );
    assert_eq!(
        untrusted,
        "swoosh serve's socket is not private to you\n  /run/user/1000/swoosh/home/control.sock is \
         not yours alone.\n  Nothing was sent through it."
    );
    let untrusted_peer = format!(
        "{:#}",
        super::control_error_report(ControlError::UntrustedPeer {
            path: PathBuf::clone(&socket)
        })
    );
    assert_eq!(
        untrusted_peer,
        "swoosh serve's socket is not private to you\n  The process answering at \
         /run/user/1000/swoosh/home/control.sock is not known to be yours.\n  Nothing was sent through \
         it."
    );
    let unattributed = format!(
        "{:#}",
        super::control_error_report(ControlError::Unattributed {
            path: socket,
            pid: 4242.try_into().unwrap(),
        })
    );
    assert_eq!(
        unattributed,
        "another process is answering swoosh serve's socket\n  Process 4242 answers at \
         /run/user/1000/swoosh/home/control.sock.\n  Nothing was sent through it."
    );
    let timeout = format!(
        "{:#}",
        super::control_error_report(ControlError::Timeout {
            phase: "response read"
        })
    );
    assert_eq!(
        timeout,
        "swoosh serve did not answer here\n  Run this command again.\n  If swoosh serve still does not \
         answer, restart it."
    );

    let missing = format!(
        "{:#}",
        super::control_error_report(ControlError::NoResident)
    );
    assert!(
        missing.contains("swoosh serve is not running on this machine"),
        "the missing-serve error says nothing is running: {missing}"
    );

    let refused = format!(
        "{:#}",
        super::control_error_report(ControlError::Refused(
            "not admitted: no member badge or capability for this service was accepted".to_owned()
        ))
    );
    assert!(
        refused.contains("not admitted"),
        "the resident's refusal reason rides through: {refused}"
    );
    assert!(
        !refused.contains("refused (refused)"),
        "the token is never doubled: {refused}"
    );

    let skew = format!(
        "{:#}",
        super::control_error_report(ControlError::Protocol(
            "unknown response tag 0x07".to_owned()
        ))
    );
    assert!(
        skew.starts_with(
            "swoosh serve here is a different version\n  Restart it with this swoosh."
        ),
        "a protocol error names the skew fix: {skew}"
    );
}

#[tokio::test]
async fn every_exchange_rereads_the_record_and_refuses_before_request_bytes() {
    use tokio::io::AsyncReadExt as _;

    let leaf = scratch("pid-gate", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = resolve_socket(path).unwrap();
    let record = leaf.join("serve.lock");
    for bytes in [
        None,
        Some(b"bad\n".as_slice()),
        Some(b"0\n"),
        Some(b"2147483647\n"),
        Some(b"\xff"),
    ] {
        std::fs::remove_file(&record).unwrap();
        if let Some(bytes) = bytes {
            std::fs::write(&record, bytes).unwrap();
        }
        for operation in 0..4 {
            let result = match operation {
                0 => client.services().await.map(|_| ()),
                1 => client.status().await.map(|_| ()),
                2 => client.stop_attributed().await.map(|_| ()),
                _ => client.local_service_detail().await.map(|_| ()),
            };
            assert!(
                matches!(
                    result,
                    Err(ControlError::Unattributed { pid, .. }) if pid.get() == std::process::id()
                ),
                "{bytes:?}: {result:?}"
            );
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut byte = [0];
            assert_eq!(
                tokio::time::timeout(super::IO_TIMEOUT, stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
        }
        // Keep the next iteration's removal independent of whether this record was absent.
        std::fs::write(&record, b"").unwrap();
    }
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir(&record).unwrap();
    assert!(matches!(
        client.services().await,
        Err(ControlError::Unattributed { .. })
    ));
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[tokio::test]
async fn record_at_connect_not_resolution_controls_attribution() {
    let leaf = scratch("restart", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    std::fs::write(leaf.join("serve.lock"), b"2147483647\n").unwrap();
    let client = resolve_socket(PathBuf::clone(&path)).unwrap();
    std::fs::write(leaf.join("serve.lock"), format!("{}\n", std::process::id())).unwrap();
    let (stream, pid) = client.connect().await.unwrap();
    assert_eq!(pid.get(), std::process::id());
    drop(stream);
    let dial = async {
        let stream = tokio::net::UnixStream::connect(&path).await?;
        std::fs::write(leaf.join("serve.lock"), b"2147483647\n")?;
        Ok(stream)
    };
    assert!(matches!(
        client
            .connect_checked_with(dial, super::real_peer_credentials)
            .await,
        Err(ControlError::Unattributed { .. })
    ));
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

// A separate process is essential on macOS: a same-process listener cannot distinguish
// LOCAL_PEERPID reporting the listener from accidentally reporting the connecting process.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn kernel_attribution_names_a_distinct_listener_process() {
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let leaf = scratch("kernel", 0o700);
    let path = leaf.join("control.sock");
    std::fs::remove_file(leaf.join("serve.lock")).unwrap();
    let mut child = Child(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "node_client::node_client_tests::kernel_listener_child",
            ])
            .env("SWOOSH_TEST_LISTENER_HOME", &leaf)
            .spawn()
            .unwrap(),
    );
    tokio::time::timeout(super::CONNECT_TIMEOUT, async {
        loop {
            if std::fs::read_to_string(leaf.join("serve.lock")).ok()
                == Some(format!("{}\n", child.0.id()))
            {
                break;
            }
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "listener child exited before readiness"
            );
            tokio::time::sleep(core::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let client = resolve_socket(path).unwrap();
    let (stream, pid) = client.connect().await.unwrap();
    assert_ne!(pid.get(), std::process::id());
    assert_eq!(pid.get(), child.0.id());
    drop(stream);
    drop(child);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn kernel_listener_child() {
    let Some(leaf) = std::env::var_os("SWOOSH_TEST_LISTENER_HOME") else {
        return;
    };
    let leaf = PathBuf::from(leaf);
    let listener = std::os::unix::net::UnixListener::bind(leaf.join("control.sock")).unwrap();
    std::fs::write(leaf.join("serve.lock"), format!("{}\n", std::process::id())).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    let mut byte = [0];
    assert_eq!(std::io::Read::read(&mut stream, &mut byte).unwrap(), 0);
}

#[test]
fn kernel_pid_must_be_positive() {
    for pid in [0, -1] {
        assert!(super::PeerCredentials::from_kernel(super::euid(), pid).is_err());
    }
    for pid in [1, 42, i32::MAX] {
        let peer = super::PeerCredentials::from_kernel(super::euid(), pid).unwrap();
        assert_eq!(peer.pid.get(), pid as u32);
    }
}

#[tokio::test]
async fn stop_never_treats_a_write_side_eof_as_confirmation() {
    struct WriteEof;
    impl tokio::io::AsyncRead for WriteEof {
        fn poll_read(
            self: core::pin::Pin<&mut Self>,
            _: &mut core::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> core::task::Poll<io::Result<()>> {
            panic!("a failed request must not attempt a response read");
        }
    }
    impl tokio::io::AsyncWrite for WriteEof {
        fn poll_write(
            self: core::pin::Pin<&mut Self>,
            _: &mut core::task::Context<'_>,
            _: &[u8],
        ) -> core::task::Poll<io::Result<usize>> {
            core::task::Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
        }
        fn poll_flush(
            self: core::pin::Pin<&mut Self>,
            _: &mut core::task::Context<'_>,
        ) -> core::task::Poll<io::Result<()>> {
            core::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: core::pin::Pin<&mut Self>,
            _: &mut core::task::Context<'_>,
        ) -> core::task::Poll<io::Result<()>> {
            core::task::Poll::Ready(Ok(()))
        }
    }
    assert!(matches!(
        UidSocket::stop_on(WriteEof, crate::home::ProcessId::try_from(42).unwrap()).await,
        Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[tokio::test]
async fn stop_rejects_every_nonempty_truncated_response() {
    use tokio::io::AsyncWriteExt as _;

    let pid = crate::home::ProcessId::try_from(42).unwrap();
    let mut cases = 0;
    for (name, frame) in [
        ("ack", detail_frame(3, b"")),
        ("refusal", detail_frame(4, b"\0\x05gated")),
        ("error", detail_frame(5, b"\0\x05gated")),
        ("ack-body", detail_frame(3, b"x")),
    ] {
        // Every nonempty prefix covers partial magic, tag, length and declared body.
        // Ack has no valid body, but a declared one must still never confirm on EOF.
        for end in 1..frame.len() {
            let (stream, mut peer) = tokio::io::duplex(64);
            let server = async {
                assert_eq!(Request::read(&mut peer).await.unwrap(), Request::Stop);
                peer.write_all(&frame[..end]).await.unwrap();
                drop(peer);
            };
            let ((), result) = tokio::join!(server, UidSocket::stop_on(stream, pid));
            assert!(
                matches!(result, Err(ControlError::Io(error))
                    if error.kind() == io::ErrorKind::UnexpectedEof),
                "{name} prefix {end} must not return an attributed PID"
            );
            cases += 1;
        }
    }
    assert_eq!(cases, 39);
}

#[tokio::test(start_paused = true)]
async fn stop_response_deadline_includes_prefetch_and_the_entire_frame() {
    use tokio::io::AsyncWriteExt as _;

    let pid = crate::home::ProcessId::try_from(42).unwrap();
    let (stream, mut peer) = tokio::io::duplex(64);
    let writer = tokio::spawn(async move {
        assert_eq!(Request::read(&mut peer).await.unwrap(), Request::Stop);
        for byte in control_frame(b"\x03\0\0") {
            tokio::time::sleep(core::time::Duration::from_secs(1)).await;
            if peer.write_all(&[byte]).await.is_err() {
                break;
            }
        }
    });
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(super::IO_TIMEOUT * 2, UidSocket::stop_on(stream, pid))
        .await
        .unwrap();
    assert!(matches!(
        result,
        Err(ControlError::Timeout {
            phase: "response read"
        })
    ));
    assert_eq!(start.elapsed(), super::IO_TIMEOUT);
    writer.abort();
    let _ = writer.await;
}

fn detail_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = CONTROL_MAGIC.to_vec();
    frame.push(tag);
    frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn detail_read(
    mut bytes: &[u8],
) -> Result<crate::serve::control_codec::LocalServiceSnapshot, ControlError> {
    Response::read_local_detail(&mut bytes)
        .await?
        .into_local_snapshot()
}

#[tokio::test]
async fn local_detail_success_is_one_request_without_eof_or_second_frame_merge() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let target = "unix:秘密=a=b\n";
    let snapshot = crate::serve::control_codec::LocalServiceSnapshot::capture(
        [("a", target, true)].into_iter(),
    )
    .unwrap();
    let mut frames = Vec::new();
    Response::LocalServiceDetail(Ok(snapshot))
        .write(&mut frames)
        .await
        .unwrap();
    frames.extend_from_slice(&detail_frame(9, &[0, 0, 0]));
    let leaf = scratch("detail", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = resolve_socket(PathBuf::clone(&path)).unwrap();
    let server = async {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 7];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request.as_slice(), control_frame(b"\x06\0\0"));
            stream.write_all(&frames).await.unwrap();
            // Keep the response side open until the client drops, proving no EOF wait or retry.
            // Dropping an unread second frame may reset the Unix stream instead of returning EOF.
            let mut extra = [0];
            match stream.read(&mut extra).await {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                result => panic!("expected client close without another request, got {result:?}"),
            }
        }
        assert!(
            tokio::time::timeout(core::time::Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    };
    let calls = async {
        let direct = client.local_service_detail().await.unwrap();
        let delegated = super::ControlClient::resolve_socket(&home(&leaf), path)
            .unwrap()
            .local_service_detail()
            .await
            .unwrap();
        for snapshot in [direct, delegated] {
            assert_eq!(snapshot.len(), 1);
            let pair = snapshot.get("a").unwrap();
            assert_eq!(pair.target().as_str().as_bytes(), target.as_bytes());
            assert!(pair.refused());
        }
    };
    tokio::time::timeout(core::time::Duration::from_secs(2), async {
        tokio::join!(server, calls);
    })
    .await
    .unwrap();
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[tokio::test]
async fn attributed_detail_and_status_return_kernel_pid_not_the_wire_claim() {
    let leaf = scratch("attr", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = super::ControlClient::resolve_socket(&home(&leaf), path).unwrap();
    let resident = test_resident(CancellationToken::new(), &leaf);
    let mut status = resident.status().await.unwrap();
    status.pid = if std::process::id() == 1 { 2 } else { 1 };
    let claimed = status.pid;
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            Request::read(&mut stream).await.unwrap(),
            Request::LocalServiceDetail
        );
        Response::LocalServiceDetail(Ok(
            crate::serve::control_codec::LocalServiceSnapshot::capture(
                [("web", "tcp:localhost:3000", false)].into_iter(),
            )
            .unwrap(),
        ))
        .write(&mut stream)
        .await
        .unwrap();
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(Request::read(&mut stream).await.unwrap(), Request::Status);
        Response::Status(status).write(&mut stream).await.unwrap();
    };
    let calls = async {
        let (detail, detail_pid) = client.local_service_detail_attributed().await.unwrap();
        let (status, status_pid) = client.status_attributed().await.unwrap();
        assert_eq!(
            detail.get("web").unwrap().target().as_str(),
            "tcp:localhost:3000"
        );
        assert_eq!(detail_pid, status_pid);
        assert_eq!(status_pid.get(), std::process::id());
        assert_eq!(status.pid, claimed);
        assert_ne!(status_pid.get(), status.pid);
    };
    tokio::time::timeout(core::time::Duration::from_secs(2), async {
        tokio::join!(server, calls);
    })
    .await
    .unwrap();
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[tokio::test]
async fn local_detail_socket_rejects_diagnostic_declarations_without_waiting_for_body() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let leaf = scratch("d-cap", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = resolve_socket(path).unwrap();
    let server = async {
        for tag in [4, 5] {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                Request::read(&mut stream).await.unwrap(),
                Request::LocalServiceDetail
            );
            stream
                .write_all(&control_header(tag, 0x0103))
                .await
                .unwrap();
            let mut extra = [0];
            assert_eq!(stream.read(&mut extra).await.unwrap(), 0);
        }
    };
    let calls = async {
        for _ in 0..2 {
            assert!(matches!(client.local_service_detail().await,
                Err(ControlError::Protocol(reason)) if reason == "local service detail diagnostic exceeds 256 bytes"));
        }
    };
    tokio::time::timeout(core::time::Duration::from_secs(1), async {
        tokio::join!(server, calls);
    })
    .await
    .unwrap();
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[tokio::test]
async fn local_detail_capture_failures_keep_their_structural_types() {
    use crate::serve::control_codec::{LocalDetailError as E, LocalDetailLimit as L};
    for payload in [&[1][..], &[3], &[2, 1], &[2, 2], &[2, 3], &[2, 4]] {
        let error = detail_read(&detail_frame(9, payload)).await.unwrap_err();
        assert!(match (payload, error) {
            ([1], ControlError::LocalDetail(E::MissingStartup)) => true,
            ([3], ControlError::LocalDetail(E::InconsistentState)) => true,
            ([2, n], ControlError::LocalDetail(E::LimitExceeded(limit))) =>
                limit
                    == [L::BoundCount, L::NameBytes, L::TargetBytes, L::PayloadBytes]
                        [usize::from(*n - 1)],
            _ => false,
        });
    }
}

#[tokio::test]
async fn local_detail_diagnostics_are_bounded_exact_utf8_and_not_classified_by_text() {
    use crate::serve::control_codec::LocalDetailError;
    for tag in [4, 5] {
        for reason in [
            "".to_owned(),
            "é".repeat(128),
            "local service detail resources are unavailable".to_owned(),
        ] {
            let mut payload = u16::try_from(reason.len()).unwrap().to_be_bytes().to_vec();
            payload.extend_from_slice(reason.as_bytes());
            let error = detail_read(&detail_frame(tag, &payload)).await.unwrap_err();
            let owned = match error {
                ControlError::Refused(owned) if tag == 4 => owned,
                ControlError::LocalDetail(LocalDetailError::PeerError(owned)) if tag == 5 => owned,
                error => panic!("{error:?}"),
            };
            assert_eq!(owned, reason);
            assert!(owned.capacity() <= 256);
        }
        for payload in [vec![], vec![0], vec![0, 1], vec![0, 1, 255], vec![0, 0, 0]] {
            assert!(matches!(detail_read(&detail_frame(tag, &payload)).await,
                Err(ControlError::Protocol(reason)) if reason == "invalid local service detail diagnostic"));
        }
        let mut payload = vec![1, 1];
        payload.extend_from_slice(&[b'x'; 257]);
        assert!(matches!(detail_read(&detail_frame(tag, &payload)).await,
            Err(ControlError::Protocol(reason)) if reason == "local service detail diagnostic exceeds 256 bytes"));
        // There is no body to read, and allocation at the declared size is forbidden.
        let header = control_header(tag, 0x0103);
        let result = detail_read(&header).await;
        assert!(
            matches!(result, Err(ControlError::Protocol(reason)) if reason == "local service detail diagnostic exceeds 256 bytes")
        );
    }
    // Narrowing is operation-specific: generic reads retain their larger diagnostic allowance.
    let mut bytes = Vec::new();
    Response::Error("x".repeat(257))
        .write(&mut bytes)
        .await
        .unwrap();
    assert!(
        matches!(Response::read(&mut bytes.as_slice()).await.unwrap(), Response::Error(reason) if reason.len() == 257)
    );
}

#[tokio::test]
async fn local_detail_malformed_unexpected_identity_version_and_eof_never_mean_absent() {
    for tag in [1, 2, 3, 6, 7, 8, 255] {
        assert!(
            matches!(detail_read(&detail_frame(tag, b"private-target/path")).await,
            Err(ControlError::Protocol(reason)) if reason == "unexpected reply to local service detail")
        );
    }
    for payload in [&[][..], &[4], &[2, 5], &[1, 0], &[0, 0, 1]] {
        assert!(matches!(
            detail_read(&detail_frame(9, payload)).await,
            Err(ControlError::Protocol(_))
        ));
    }
    assert!(matches!(
        detail_read(b"BAD1").await,
        Err(ControlError::Foreign)
    ));
    assert!(matches!(
        detail_read(b"SWC9").await,
        Err(ControlError::Version { .. })
    ));
    let valid = detail_frame(9, &[0, 0, 0]);
    for end in 0..valid.len() {
        assert!(
            matches!(detail_read(&valid[..end]).await, Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
    assert!(matches!(
        detail_read(&control_frame(b"\x09\x20\x01")).await,
        Err(ControlError::TooLarge(8193))
    ));
}

#[tokio::test(start_paused = true)]
async fn local_detail_write_and_read_deadlines_enclose_the_whole_phase() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (stream, _peer) = tokio::io::duplex(1);
    let result = tokio::time::timeout(
        super::IO_TIMEOUT * 2,
        UidSocket::exchange_on(stream, &Request::LocalServiceDetail),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(ControlError::Timeout {
            phase: "request write"
        })
    ));
    let (stream, mut peer) = tokio::io::duplex(1);
    let writer = tokio::spawn(async move {
        let mut request = [0; 7];
        peer.read_exact(&mut request).await.unwrap();
        assert_eq!(request.as_slice(), control_frame(b"\x06\0\0"));
        for byte in detail_frame(9, &[0, 0, 0]) {
            if peer.write_all(&[byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(core::time::Duration::from_secs(1)).await;
        }
    });
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        super::IO_TIMEOUT * 2,
        UidSocket::exchange_on(stream, &Request::LocalServiceDetail),
    )
    .await
    .unwrap();
    assert!(matches!(
        result,
        Err(ControlError::Timeout {
            phase: "response read"
        })
    ));
    assert_eq!(start.elapsed(), super::IO_TIMEOUT);
    writer.abort();
    let _ = writer.await;
}

#[tokio::test]
async fn local_detail_no_resident_is_distinct_from_post_connect_eof() {
    let leaf = scratch("d-miss", 0o700);
    let path = leaf.join("control.sock");
    plant_dead_socket(&path);
    let client = resolve_socket(PathBuf::clone(&path)).unwrap();
    assert!(matches!(
        client.local_service_detail().await,
        Err(ControlError::NoResident)
    ));
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        client.local_service_detail().await,
        Err(ControlError::NoResident)
    ));
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let server = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        assert_eq!(
            Request::read(&mut stream).await.unwrap(),
            Request::LocalServiceDetail
        );
    };
    let calls = async {
        assert!(
            matches!(client.local_service_detail().await, Err(ControlError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
        );
    };
    tokio::time::timeout(core::time::Duration::from_secs(2), async {
        tokio::join!(server, calls);
    })
    .await
    .unwrap();
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

#[tokio::test]
async fn local_detail_credential_query_failure_and_symlinks_stay_untrusted() {
    fn failed_pid_query(fd: i32) -> std::io::Result<super::PeerCredentials> {
        super::real_peer_uid(fd)?;
        Err(io::ErrorKind::PermissionDenied.into())
    }
    let leaf = scratch("d-trust", 0o700);
    let path = leaf.join("control.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let client = resolve_socket(PathBuf::clone(&path)).unwrap();
    assert!(matches!(
        client
            .connect_checked_with(tokio::net::UnixStream::connect(&path), failed_pid_query)
            .await,
        Err(ControlError::UntrustedPeer { .. })
    ));
    let alias = leaf.join("alias.sock");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    assert!(matches!(
        resolve_socket(alias),
        Err(ControlError::Untrusted { .. })
    ));
    let alias = leaf.with_extension("alias");
    std::os::unix::fs::symlink(&leaf, &alias).unwrap();
    assert!(matches!(
        resolve_socket(alias.join("control.sock")),
        Err(ControlError::Untrusted { .. })
    ));
    std::fs::remove_file(alias).unwrap();
    drop(listener);
    std::fs::remove_dir_all(leaf).unwrap();
}

/// An Open's reply carries a reference exactly when the Open asked for one; any other reply is a
/// protocol error before either half is handed out.
#[tokio::test]
async fn an_attached_reference_must_match_what_the_open_asked_for() {
    use crate::serve::control_codec::{Attached, Epoch, OpenLane, OpenRequest, PathRef, Ticket};

    let reference = PathRef::new(Epoch::draw(&mut rand::rngs::OsRng).unwrap(), Ticket::FIRST);
    let peer = crate::testkit::TestNode::seeded(0x63).node_id();
    for (observe, carried, matches) in [
        (false, None, true),
        (true, Some(reference), true),
        (false, Some(reference), false),
        (true, None, false),
    ] {
        let request = OpenRequest::new(
            peer,
            crate::peers::Hints::NONE,
            "ssh".parse().unwrap(),
            OpenLane::Main,
            None,
        )
        .unwrap();
        let request = if observe { request.observed() } else { request };
        let (client, mut server) = tokio::net::UnixStream::pair().unwrap();
        let answering = async {
            Request::read(&mut server).await.unwrap();
            Response::Attached(Attached {
                reference: carried,
                info: bifrost::ConnInfo::default(),
            })
            .write(&mut server)
            .await
            .unwrap();
            server
        };
        let (opened, _server) = tokio::join!(UidSocket::open_on(client, request), answering);
        match (opened, matches) {
            (Ok(super::Opened::Attached { reference: got, .. }), true) => {
                assert_eq!(got, carried);
            }
            (Err(ControlError::Protocol(_)), false) => {}
            (other, _) => panic!("{observe} {carried:?}: {other:?}"),
        }
    }
}

/// A resident's Path answers for one reference: a direct sample for it, Unavailable for any other. It
/// keeps every request it was asked, to show the request crossed the socket as sent.
struct OneReference {
    known: crate::serve::control_codec::PathRef,
    asked: std::sync::Mutex<Vec<crate::serve::control_codec::PathRequest>>,
}

impl crate::serve::Opens for OneReference {
    async fn open<R, W>(
        &self,
        _open: crate::serve::control_codec::OpenRequest,
        _from_client: R,
        _to_client: W,
        _gone: crate::serve::ClientGone,
        _control: tokio::sync::SemaphorePermit<'_>,
    ) where
        R: tokio::io::AsyncBufRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
    }

    fn path(
        &self,
        request: crate::serve::control_codec::PathRequest,
    ) -> crate::serve::control_codec::PathReply {
        use crate::serve::control_codec::PathReply;

        self.asked.lock().unwrap().push(request);
        if request.reference == self.known {
            PathReply::Sample(direct())
        } else {
            PathReply::Unavailable
        }
    }

    async fn drive(&self) -> core::convert::Infallible {
        core::future::pending().await
    }
}

fn direct() -> bifrost::ConnInfo {
    bifrost::ConnInfo {
        path: bifrost::Path::Direct,
        rtt: Some(core::time::Duration::from_micros(1500)),
        remote: Some("192.0.2.7:4433".parse().unwrap()),
    }
}

/// `path` over a real, attributed socket: the request reaches the resident as it was sent, each action
/// and reference intact, and the resident's Sample and Unavailable come back as answers, not errors.
#[tokio::test]
async fn path_crosses_the_socket_and_reads_the_residents_answer() {
    use crate::serve::control_codec::{Epoch, PathAction, PathRef, PathReply, PathRequest, Ticket};

    let leaf = scratch("path", 0o700);
    let socket = leaf.join("control.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&socket).expect("bind the control socket");
    let epoch = Epoch::draw(&mut rand::rngs::OsRng).unwrap();
    let known = PathRef::new(epoch, Ticket::FIRST);
    let other = PathRef::new(epoch, Ticket::FIRST.next().unwrap());
    let answers: &'static OneReference = Box::leak(Box::new(OneReference {
        known,
        asked: std::sync::Mutex::default(),
    }));
    let resident = Arc::new(test_resident(CancellationToken::new(), &leaf));
    let serving = tokio::spawn({
        let this = Arc::clone(&resident);
        async move { this.serve(listener, answers).await }
    });
    let client = resolve_socket(socket).expect("the bound socket resolves");

    let ask = |reference, action| PathRequest { reference, action };
    assert_eq!(
        client.path(ask(known, PathAction::Sample)).await.unwrap(),
        PathReply::Sample(direct())
    );
    assert_eq!(
        client.path(ask(known, PathAction::Finish)).await.unwrap(),
        PathReply::Sample(direct())
    );
    assert_eq!(
        client.path(ask(other, PathAction::Sample)).await.unwrap(),
        PathReply::Unavailable
    );
    assert_eq!(
        *answers.asked.lock().unwrap(),
        [
            ask(known, PathAction::Sample),
            ask(known, PathAction::Finish),
            ask(other, PathAction::Sample),
        ]
    );

    serving.abort();
    let _ = std::fs::remove_dir_all(&leaf);
}
