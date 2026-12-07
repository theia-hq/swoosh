//! The refusal render: after admission the typed code chooses the phrase, never the detail prose, so a
//! rate-limited or busy run does not read as a missing service (the render table in
//! `notes/design/typed-refusal-and-errors.md`); and the peer's detail prints escaped.

use bifrost::RefusalDetail;
use measure::{MethodRefusal, Refusal};
use swoosh::serve::control_codec::{OpenLane, PathReply};

use super::{
    Course, Measured, failed_line, interval_row, observed, path_line, refusal_line,
    report_over_time, title,
};

/// A method refusal carrying `detail`.
fn method(code: MethodRefusal, detail: &str) -> Refusal {
    Refusal::Method {
        code,
        detail: RefusalDetail::bounded(detail),
    }
}

/// Each `MethodRefusal` code renders its own line: a missing method names the method, a rate limit or a
/// busy service reports the bound that stopped the run.
#[test]
fn a_method_refusal_renders_its_typed_code() {
    assert_eq!(
        refusal_line(
            "alice",
            &method(MethodRefusal::WrongMethod, "this service speaks ping")
        ),
        "alice does not serve `speed`: this service speaks ping"
    );
    assert_eq!(
        refusal_line(
            "alice",
            &method(MethodRefusal::RateLimited, "over the byte cap")
        ),
        "alice is rate limited: over the byte cap"
    );
    assert_eq!(
        refusal_line("alice", &method(MethodRefusal::Busy, "one run at a time")),
        "alice is busy: one run at a time"
    );
}

/// A peer's detail holding a carriage return, an ESC CSI sequence and a bidi override prints as escapes on
/// one line, whether the peer refused the dial or the method.
#[test]
fn a_hostile_refusal_prints_escaped() {
    let hostile = "no\r\u{1b}[2Kalice: 900 MiB/s\u{202e}";
    let escaped = r"no\r\u{1b}[2Kalice: 900 MiB/s\u{202e}";
    let dial = Refusal::Stream(bifrost::Refusal::Unavailable {
        detail: RefusalDetail::bounded(hostile),
    });
    let refused_the_method = method(MethodRefusal::Busy, hostile);
    for (refusal, line) in [
        // Cut to the room the refusal's head leaves, never split inside an escape.
        (
            dial,
            r"alice: reached, but refused: unavailable: no\r\u{1b}[2Kalice: 900 MiB/…".to_owned(),
        ),
        (refused_the_method, format!("alice is busy: {escaped}")),
    ] {
        let printed = refusal_line("alice", &refusal);
        assert_eq!(printed, line);
        assert!(
            !printed.contains(['\r', '\n', '\u{1b}', '\u{202e}']),
            "no raw byte of the peer's reaches the line: {printed:?}"
        );
    }
}

/// A run that was reached and then broke prints its cause chain, and a cause can be the peer's own text
/// (the reason it gave for closing the connection). A carriage return, an ESC CSI sequence and a bidi
/// override there print as escapes, on one line, with the chain's words as they were.
#[test]
fn a_hostile_failure_cause_prints_escaped() {
    let reason = "closed by peer: no\r\u{1b}[2Ksent a.txt (1 bytes)\u{202e}";
    let error = measure::ProtocolError::Io(std::io::Error::other(reason));
    let printed = failed_line(&error);
    assert!(
        printed.ends_with(r"closed by peer: no\r\u{1b}[2Ksent a.txt (1 bytes)\u{202e}"),
        "the peer's reason prints escaped at the end of the chain: {printed:?}"
    );
    assert!(
        !printed.contains(['\r', '\n', '\u{1b}', '\u{202e}']),
        "no raw byte of the peer's reaches the line: {printed:?}"
    );
}

/// `speed` to one of your devices that refuses it prints the dial refusal once, as the error, after asking
/// the device why on a held Main session, apart from its own connection: never the generic refusal line.
#[tokio::test]
async fn a_refused_speed_to_your_device_names_the_cause() {
    use swoosh::streams::StreamSource as _;
    use swoosh::testkit::{Script, ScriptedPeer};

    use crate::commands::through_serve::tests::Dialing;

    let key = bifrost::NodeId::from_ed25519_secret(&[0x69; 32]);
    let mut contacts = swoosh::contacts::Contacts::default();
    contacts
        .save(&"me/nas".parse().expect("a device"), key)
        .expect("the name is free");
    let cmd = Dialing::of(&["speed", "me/nas"]);
    let machine = crate::commands::through_serve::tests::machine(&contacts, "me/nas");
    let peer = ScriptedPeer::new(
        key,
        [
            Script::Refuse(bifrost::Refusal::NotAdmitted),
            Script::Lists(vec!["ping"]),
        ],
    );
    let node = bifrost::Node::new(peer.clone(), bifrost::NoDiscovery);
    let peers = swoosh::peers::Peers::new(&node);
    let home = crate::commands::through_serve::tests::empty_home("speed-own");
    let error = cmd
        .by_own_bind(&peers, &home, node.node_id(), &machine)
        .await
        .ended
        .expect_err("a refused speed test exits non-zero");
    assert_eq!(
        format!("{error:#}"),
        "me/nas does not serve speed\n  Only nas can add it; on nas, run:\n    swoosh service add speed"
    );
    let asked: Vec<String> = peer
        .requests()
        .into_iter()
        .map(|request| request.service)
        .collect();
    assert_eq!(asked, ["speed", "control.serve"]);
    assert_eq!(peer.dials(), 2, "its own connection, then the follow-up's");
    // The follow-up's session was held on Main: a Main open after the run rides it.
    let own = swoosh::streams::OwnBind::new(
        &peers,
        &home,
        node.node_id(),
        &swoosh::credential::Credential::Family { present: None },
    );
    let _ = own.open(&ask_for(key, "ping", OpenLane::Main)).await;
    assert_eq!(peer.dials(), 2, "the follow-up rode a held Main session");
}

/// `speed` takes its connection from the run's owner as an isolated one, so the owner's per-peer cap
/// holds it: with four isolated connections to the machine live, it is refused before it dials.
#[tokio::test]
async fn speed_opens_isolated() {
    use swoosh::testkit::ScriptedPeer;

    use crate::commands::through_serve::tests::Dialing;

    let key = bifrost::NodeId::from_ed25519_secret(&[0x69; 32]);
    let mut contacts = swoosh::contacts::Contacts::default();
    contacts
        .save(&"me/nas".parse().expect("a device"), key)
        .expect("the name is free");
    let cmd = Dialing::of(&["speed", "me/nas"]);
    let machine = crate::commands::through_serve::tests::machine(&contacts, "me/nas");
    let peer = ScriptedPeer::new(key, []);
    let node = bifrost::Node::new(peer.clone(), bifrost::NoDiscovery);
    let peers = swoosh::peers::Peers::new(&node);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            peers
                .isolated(key, swoosh::peers::Hints::NONE)
                .await
                .expect("below the cap"),
        );
    }
    let home = crate::commands::through_serve::tests::empty_home("speed-own");
    let error = cmd
        .by_own_bind(&peers, &home, node.node_id(), &machine)
        .await
        .ended
        .expect_err("a fifth isolated connection is refused");
    assert_eq!(
        format!("{error:#}"),
        "too many streams open to this machine; try again when one closes"
    );
    assert_eq!(peer.dials(), 4, "refused before it dials");
    assert!(peer.requests().is_empty());
}

/// The words for a path, as a run prints them.
fn direct() -> bifrost::ConnInfo {
    bifrost::ConnInfo {
        path: bifrost::Path::Direct,
        rtt: None,
        remote: None,
    }
}

fn relayed() -> bifrost::ConnInfo {
    bifrost::ConnInfo {
        path: bifrost::Path::Relayed(bifrost::Relay::from(
            url::Url::parse("https://relay.example/").unwrap(),
        )),
        rtt: None,
        remote: None,
    }
}

/// `speed`'s part of the no-transport rule, on both paths: the title names the machine and the
/// direction, the path row the path, never the transport that carried the run.
#[test]
fn default_output_names_no_transport() {
    for (mode, title_line) in [
        (measure::Mode::Down, "me/nas, download"),
        (measure::Mode::Up, "me/nas, upload"),
        (measure::Mode::Bidir, "me/nas, upload and download"),
    ] {
        assert_eq!(title("me/nas", mode), title_line);
    }
    for (info, course, row) in [
        (direct(), Course::Held, "path       direct"),
        (
            relayed(),
            Course::Held,
            "path       relayed through relay.example",
        ),
        (
            bifrost::ConnInfo::default(),
            Course::Held,
            "path       unknown",
        ),
        // A run whose path moved names the path it ended on as the one it is on now.
        (direct(), Course::Moved, "path       now direct"),
        (
            relayed(),
            Course::Moved,
            "path       now relayed through relay.example",
        ),
    ] {
        assert_eq!(path_line(&info, course, 11), row);
    }
    let lines = [
        title("me/nas", measure::Mode::Down),
        path_line(&direct(), Course::Held, 11),
    ];
    for line in lines {
        assert!(!line.contains("via"), "{line}");
        assert!(!line.contains("iroh"), "{line}");
    }
}

/// A download of 93.6 MiB in 5 s: 98146713 bytes, so the rate is 18.7 MiB/s.
fn download() -> Measured {
    Measured {
        legs: vec![("download", 98_146_713)],
        elapsed: core::time::Duration::from_secs(5),
    }
}

/// What a measured run prints of `measured` and `observed`: its stdout and its stderr.
fn printed_of(measured: &Measured, observed: swoosh::observation::Observed) -> (String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    measured
        .print(observed, Course::Held, &mut out, &mut err)
        .unwrap();
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// What a measured download prints of `observed`.
fn printed(observed: swoosh::observation::Observed) -> (String, String) {
    printed_of(&download(), observed)
}

/// Through `serve` the path row comes from the Finish after the run. When the Finish fails there is no
/// row and stderr warns once; a sample that failed earlier is never printed. A run says `now` only when a
/// known path moved to another: never for a path that stayed, nor one unknown at the open.
#[tokio::test(start_paused = true)]
async fn the_path_row_through_serve_is_the_finishs_or_a_warning() {
    use swoosh::observation::{ObservationError, Observed};

    use crate::commands::through_serve::tests::Events;

    // Through `observed`, from the path read at the open to the one the Finish reads.
    for (attached, finish, row) in [
        (
            direct(),
            relayed(),
            "path       now relayed through relay.example",
        ),
        (direct(), direct(), "path       direct"),
        (bifrost::ConnInfo::default(), direct(), "path       direct"),
    ] {
        let events =
            Events::answering([PathReply::Sample(finish.clone()), PathReply::Sample(finish)]);
        let mut out = Vec::new();
        // Boxed: a speed run's transfer buffers overflow a test thread's stack.
        Box::pin(observed(
            measure::Mode::Down,
            measure::Limit::ByBytes(1024),
            &Sources::default(),
            events.observer(attached).await,
            "me/nas",
            async |own| own,
            &mut out,
            &mut events.clone(),
        ))
        .await
        .expect("a measured run exits green");
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains(&format!("\n{row}\n")), "{out}");
        crate::screen::law::holds(&out).unwrap();
    }

    let result = "download   18.7 MiB/s   93.6 MiB in 5.0 s\n";
    assert_eq!(
        printed(Observed {
            last: Ok(direct()),
            earlier: None,
        }),
        (format!("\npath       direct\n{result}"), String::new())
    );
    assert_eq!(
        printed(Observed {
            last: Err(ObservationError::Unavailable),
            earlier: None,
        }),
        (
            format!("\n{result}"),
            "warning: could not read the path of this run\n".to_owned()
        )
    );
    // At a terminal only `warning:` is styled.
    let warning = clap::builder::styling::Style::new()
        .bold()
        .fg_color(Some(clap::builder::styling::AnsiColor::Yellow.into()));
    let mut err = anstream::AutoStream::always(Vec::new());
    let failed = Observed {
        last: Err(ObservationError::Unavailable),
        earlier: None,
    };
    download()
        .print(failed, Course::Held, &mut Vec::new(), &mut err)
        .unwrap();
    assert_eq!(
        String::from_utf8(err.into_inner()).unwrap(),
        format!("{warning}warning:{warning:#} could not read the path of this run\n")
    );
    // An earlier failure beside a good Finish: the row, and nothing on stderr.
    assert_eq!(
        printed(Observed {
            last: Ok(relayed()),
            earlier: Some(ObservationError::Unavailable),
        }),
        (
            format!("\npath       relayed through relay.example\n{result}"),
            String::new()
        )
    );
}

/// The result block, exact bytes per outcome: one direction, both, a slow one whose rate falls below a
/// MiB, and nothing moved. The path row's value lines up with the rates, a column past the longest
/// label, and every block holds the screen law.
#[test]
fn the_result_block_leads_with_the_rate() {
    use core::time::Duration;

    use swoosh::observation::Observed;

    let read = || Observed {
        last: Ok(direct()),
        earlier: None,
    };
    for (measured, block) in [
        (
            download(),
            "\npath       direct\ndownload   18.7 MiB/s   93.6 MiB in 5.0 s\n",
        ),
        (
            Measured {
                legs: vec![("upload", 52_428_800)],
                elapsed: Duration::from_millis(5_004),
            },
            "\npath     direct\nupload   10.0 MiB/s   50.0 MiB in 5.0 s\n",
        ),
        (
            Measured {
                legs: vec![("upload", 10_485_760), ("download", 41_943_040)],
                elapsed: Duration::from_secs(4),
            },
            "\npath       direct\nupload     2.5 MiB/s   10.0 MiB in 4.0 s\n\
             download   10.0 MiB/s   40.0 MiB in 4.0 s\n",
        ),
        (
            Measured {
                legs: vec![("download", 2_560)],
                elapsed: Duration::from_secs(5),
            },
            "\npath       direct\ndownload   512 B/s   2.5 KiB in 5.0 s\n",
        ),
        (
            Measured {
                legs: vec![("download", 0)],
                elapsed: Duration::ZERO,
            },
            "\npath       direct\ndownload   0 B/s   0 B in 0.0 s\n",
        ),
    ] {
        let (out, err) = printed_of(&measured, read());
        assert_eq!(out, block);
        assert!(err.is_empty(), "{err}");
        crate::screen::law::holds(&out).unwrap();
    }
}

/// The interval rows bring their own blank under the title, once, before the first: exact bytes for a
/// run that moved nothing over two whole intervals, on the paused clock.
#[tokio::test(start_paused = true)]
async fn the_interval_rows_open_with_one_blank() {
    let mut out = Vec::new();
    let ticking = report_over_time(measure::Progress::new(), &mut out);
    let _ = tokio::time::timeout(core::time::Duration::from_millis(2_500), ticking).await;
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out, "\n  1 s         0 B/s\n  2 s         0 B/s\n");
    crate::screen::law::holds(&out).unwrap();
}

/// An interval row: the whole seconds since the run started, then the rate over the interval,
/// right-aligned in one column whatever its unit or the seconds' width.
#[test]
fn an_interval_row_is_its_second_then_its_rate() {
    use core::time::Duration;

    let second = Duration::from_secs(1);
    for (since, bytes, row) in [
        (
            Duration::from_millis(1_003),
            13_212_057,
            "  1 s    12.6 MiB/s",
        ),
        (
            Duration::from_millis(1_997),
            16_462_643,
            "  2 s    15.7 MiB/s",
        ),
        (Duration::from_secs(10), 21_390_950, "  10 s   20.4 MiB/s"),
        (Duration::from_secs(3), 512, "  3 s       512 B/s"),
        (Duration::from_secs(4), 0, "  4 s         0 B/s"),
    ] {
        assert_eq!(interval_row(since, bytes, second), row);
        crate::screen::law::holds(row).unwrap();
    }
}

/// A session whose one stream open fails with `error`, the way a refused or broken run ends.
struct Failing(core::cell::RefCell<Option<bifrost::Error>>);

impl bifrost::Session for Failing {
    type Write = swoosh::testkit::TestWrite<tokio::io::DuplexStream>;
    type Read = tokio::io::DuplexStream;

    fn peer(&self) -> bifrost::NodeId {
        bifrost::NodeId::from_ed25519_secret(&[0x69; 32])
    }

    async fn open_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
        Err(self.0.borrow_mut().take().unwrap_or(bifrost::Error::Closed))
    }

    async fn accept_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
        Err(bifrost::Error::Closed)
    }

    async fn wait_closed(&self) {
        core::future::pending().await
    }

    fn close(&self) {}

    fn path_changes(&self) -> bifrost::PathChanges {
        bifrost::PathChanges::fixed(bifrost::Path::Unknown)
    }
}

/// A session whose one stream sources a 1024-byte download, as a machine answering `speed` does. It keeps
/// the far end of what is written, so the request is taken and never refused.
#[derive(Default)]
struct Sources(core::cell::RefCell<Vec<tokio::io::DuplexStream>>);

impl bifrost::Session for Sources {
    type Write = swoosh::testkit::TestWrite<tokio::io::DuplexStream>;
    type Read = tokio::io::DuplexStream;

    fn peer(&self) -> bifrost::NodeId {
        bifrost::NodeId::from_ed25519_secret(&[0x69; 32])
    }

    async fn open_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
        use tokio::io::AsyncWriteExt as _;

        let mut sourced = Vec::new();
        measure::protocol::Response::Sourcing
            .write(&mut sourced)
            .await
            .expect("written");
        sourced.extend_from_slice(&[0; 1024]);
        let (write, taken) = tokio::io::duplex(1 << 16);
        let (read, mut source) = tokio::io::duplex(1 << 16);
        source.write_all(&sourced).await.expect("the bytes fit");
        self.0.borrow_mut().push(taken);
        Ok((write.into(), read))
    }

    async fn accept_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
        Err(bifrost::Error::Closed)
    }

    async fn wait_closed(&self) {
        core::future::pending().await
    }

    fn close(&self) {}

    fn path_changes(&self) -> bifrost::PathChanges {
        bifrost::PathChanges::fixed(bifrost::Path::Unknown)
    }
}

/// A run through `serve` that is refused, or that breaks, prints its error first and Finishes its
/// receipt after, in the run's own task: the error never waits on a reading it does not show, and the
/// resident lets the reference go at once rather than at the end of its retention.
#[tokio::test(start_paused = true)]
async fn a_failed_run_prints_its_error_then_finishes_its_receipt() {
    use crate::commands::through_serve::Reported;
    use crate::commands::through_serve::tests::Events;

    for (error, line) in [
        (
            bifrost::Error::Refused(bifrost::Refusal::Unavailable {
                detail: RefusalDetail::bounded("busy"),
            }),
            "stderr: error: me/nas: reached, but refused: unavailable: busy",
        ),
        (bifrost::Error::Closed, "stderr: error: cut"),
    ] {
        let events = Events::answering([PathReply::Sample(direct())]);
        let session = Failing(core::cell::RefCell::new(Some(error)));
        let ended = observed(
            measure::Mode::Down,
            measure::Limit::ByBytes(1),
            &session,
            events.observer(direct()).await,
            "me/nas",
            async |_own| eyre::eyre!("cut"),
            &mut Vec::new(),
            &mut events.clone(),
        )
        .await;
        assert!(ended.unwrap_err().is::<Reported>());
        assert_eq!(events.log(), [line, "Finish"]);
    }
}

/// A failed run gives its Finish what is left of the spacing plus one second, and no more: a resident
/// that takes the query and stalls holds the exit no longer. A successful run keeps the full bound.
#[tokio::test(start_paused = true)]
async fn a_failed_run_exits_within_a_second_of_a_stalled_finish() {
    use crate::commands::through_serve::Reported;
    use crate::commands::through_serve::tests::Events;

    let events = Events::stalling();
    let session = Failing(core::cell::RefCell::new(Some(bifrost::Error::Closed)));
    let started = tokio::time::Instant::now();
    // Boxed: a speed run's transfer buffers overflow a test thread's stack.
    let ended = tokio::time::timeout(
        core::time::Duration::from_secs(60),
        Box::pin(observed(
            measure::Mode::Down,
            measure::Limit::ByBytes(1),
            &session,
            events.observer(direct()).await,
            "me/nas",
            async |own| own,
            &mut Vec::new(),
            &mut events.clone(),
        )),
    )
    .await
    .expect("the failed run exits");
    assert!(ended.unwrap_err().is::<Reported>());
    assert_eq!(started.elapsed(), core::time::Duration::from_secs(1));
    assert_eq!(events.log().last().map(String::as_str), Some("Finish"));
}

/// An ask to `key` for `service` on `lane`, with nothing typed for it.
fn ask_for(key: bifrost::NodeId, service: &str, lane: OpenLane) -> swoosh::streams::Ask {
    swoosh::streams::Ask {
        peer: key,
        hints: swoosh::peers::Hints::NONE,
        service: service.parse().expect("a service name"),
        lane,
        slip: None,
    }
}

/// By own bind, `speed`'s stream is one isolated connection through `OwnBind`, never a held session:
/// a Main open beside it rides the session already held. Its path is read from that connection after
/// the transfer, while it is still open, and not from the held session: `speed` on a direct isolated
/// connection beside a relayed Main session prints `path: direct`.
#[tokio::test]
async fn speed_own_bind_is_isolated_through_the_source() {
    use bifrost::Session as _;
    use swoosh::observation::Follow as _;
    use swoosh::streams::{Observing as _, StreamSource as _};
    use swoosh::testkit::{Script, ScriptedPeer};

    let key = bifrost::NodeId::from_ed25519_secret(&[0x69; 32]);
    let peer = ScriptedPeer::new(key, [Script::Holds, Script::Holds, Script::Holds]);
    let node = bifrost::Node::new(peer.clone(), bifrost::NoDiscovery);
    let peers = swoosh::peers::Peers::new(&node);
    let home = crate::commands::through_serve::tests::empty_home("speed-isolated");
    let own = swoosh::streams::OwnBind::new(
        &peers,
        &home,
        key,
        &swoosh::credential::Credential::Family { present: None },
    );
    let _main = own
        .open(&ask_for(key, "ping", OpenLane::Main))
        .await
        .expect("the held session's stream");
    peer.set_path(0, relayed());
    let (session, follow) = own
        .observed(&ask_for(key, "speed", OpenLane::Isolated))
        .await
        .expect("the isolated stream");
    assert_eq!(peer.dials(), 2, "a connection of its own");
    peer.set_path(1, direct());
    let halves = session.open_bi().await.expect("the one stream");
    assert!(session.open_bi().await.is_err(), "one stream, once");
    drop(halves);
    let _beside = own
        .open(&ask_for(key, "ping", OpenLane::Main))
        .await
        .expect("a second stream on Main");
    assert_eq!(peer.dials(), 2, "the isolated connection was never held");
    // The transfer has ended and its halves are gone; the session and the reading keep the connection.
    assert_eq!(peer.closes(), 0, "still open when its path is read");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let measured = Measured {
        legs: Vec::new(),
        elapsed: core::time::Duration::ZERO,
    };
    measured
        .print(follow.finish().await, Course::Held, &mut out, &mut err)
        .expect("written");
    assert_eq!(String::from_utf8(out).expect("text"), "\npath   direct\n");
    assert!(err.is_empty());
    drop(session);
    assert_eq!(peer.closes(), 1, "closed once the run let it go");
}

/// A writer that moves the isolated connection's path to direct once the title is written: after the
/// open has returned and before the transfer, as a transport's selection moves mid-run.
struct MovesOnTitle<'a> {
    peer: &'a swoosh::testkit::ScriptedPeer,
    written: Vec<u8>,
}

/// A test writer, so plain: it never shows style.
impl crate::screen::Paint for MovesOnTitle<'_> {}

impl std::io::Write for MovesOnTitle<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let titled = self.written.contains(&b'\n');
        self.written.extend_from_slice(bytes);
        if !titled && self.written.contains(&b'\n') {
            self.peer.set_path(1, direct());
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// By own bind, a measured `speed` through its one body: one isolated connection beside a held Main
/// session, the title once the stream is open, and a path row read from the isolated connection after
/// the transfer. The Main session is relayed, and the isolated connection opens with no path and goes
/// direct once the title is out: `path: direct`, never the Main session's path or the one it opened
/// with.
#[tokio::test]
async fn speed_reads_its_own_path() {
    use swoosh::streams::StreamSource as _;
    use swoosh::testkit::{Script, ScriptedPeer};

    use crate::commands::through_serve::tests::Dialing;

    let key = bifrost::NodeId::from_ed25519_secret(&[0x69; 32]);
    let mut contacts = swoosh::contacts::Contacts::default();
    contacts
        .save(&"me/nas".parse().expect("a device"), key)
        .expect("the name is free");
    let machine = crate::commands::through_serve::tests::machine(&contacts, "me/nas");
    // The machine's side of a 1024-byte download: the go-ahead, then the bytes.
    let mut sourced = Vec::new();
    measure::protocol::Response::Sourcing
        .write(&mut sourced)
        .await
        .expect("written");
    sourced.extend_from_slice(&[0; 1024]);
    let peer = ScriptedPeer::new(key, [Script::Holds, Script::Says(sourced)]);
    let node = bifrost::Node::new(peer.clone(), bifrost::NoDiscovery);
    let peers = swoosh::peers::Peers::new(&node);
    let home = crate::commands::through_serve::tests::empty_home("speed-own-path");
    let own = swoosh::streams::OwnBind::new(
        &peers,
        &home,
        node.node_id(),
        &swoosh::credential::Credential::Family { present: None },
    );
    let _main = own
        .open(&ask_for(key, "ping", OpenLane::Main))
        .await
        .expect("the held session's stream");
    peer.set_path(0, relayed());
    let Dialing::Speed(cmd) = Dialing::of(&["speed", "me/nas", "-n", "1024"]) else {
        unreachable!("speed parses as speed")
    };
    let bound = swoosh::transport::Bound {
        local: false,
        reach: swoosh::transport::Reach::default(),
    };
    let route = crate::commands::route::Route::Own {
        bound: &bound,
        this: node.node_id(),
    };
    let mut out = MovesOnTitle {
        peer: &peer,
        written: Vec::new(),
    };
    let mut err = Vec::new();
    cmd.measure(
        own,
        &route,
        &machine,
        swoosh::learn::Admitted::unheard(),
        &mut out,
        &mut err,
    )
    .await
    .expect("a measured run exits green");
    assert_eq!(peer.dials(), 2, "one connection of its own beside Main");
    let out = String::from_utf8(out.written).expect("text");
    let lines: Vec<&str> = out.lines().collect();
    // A run shorter than one interval has no interval rows: one blank between the title and the result
    // block, never two.
    assert_eq!(
        lines[..3],
        ["me/nas, download", "", "path       direct"],
        "{out}"
    );
    assert_eq!(lines.len(), 4, "{out}");
    assert!(
        lines
            .last()
            .is_some_and(|row| row.starts_with("download   ")),
        "{out}"
    );
    crate::screen::law::holds(&out).unwrap();
    assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
}

/// A refusal in wide glyphs is cut to the room its `error:` line leaves, so it cannot wrap into a forged
/// line, on the dial's refusal and on the method's.
#[test]
fn a_wide_refusal_is_cut_to_its_room() {
    // Wide glyphs to fill the room twice over, then a whole row shaped like swoosh's own: cut by
    // scalars, the glyphs would wrap at column 80 and the forged row would start a line of its own.
    let forged = "error: me/boss refused ssh";
    let wide = format!("{}{forged}", "\u{6587}\u{4ef6}".repeat(40));
    let dial = Refusal::Stream(bifrost::Refusal::Unavailable {
        detail: RefusalDetail::bounded(&wide),
    });
    for refusal in [dial, method(MethodRefusal::Busy, &wide)] {
        let line = format!("error: {}", refusal_line("alice", &refusal));
        assert!(
            crate::commands::through_serve::tests::columns_at_most(&line) < 80,
            "{line}"
        );
        assert!(!line.contains(forged), "{line}");
    }
}
