//! `swoosh ping <machine>`: reach one machine by name or key and report round-trip time, a row per probe.
//!
//! One machine, always: `alice/macbook` pings that one, and a bare person pings their one saved machine
//! (several refuse before anything binds). The title names the machine and its path (`direct` or
//! `relayed through <relay>`, the same words `status` prints) so a slow time reads as "it relayed", not a
//! mystery. A right-aligned row prints as each probe lands, so an outlier the summary hides is seen, and
//! a row names the path each time it moves, so you WATCH a relayed link hole-punch to direct. Then a blank
//! and the summary: how many answered, and the min, avg and max. No line names the transport: through
//! `serve` the verb does not know which one carried the run, and one line has one shape on both paths.
//!
//! By own bind the moves come from the session's own stream of path changes, at the moment the transport
//! selects another; through `serve` from the samples its observer takes each second, so a move may land
//! a probe late. The path read after the run gets a row too, when it is not the one last shown.
//!
//! The run is one stream on Main, the session the rest of this home's traffic rides to the machine, and
//! every probe rides it: by own bind on the run's held session, read from that session after the run;
//! while `swoosh serve` runs here, one observed Open through it, its path read by a Finish after the run.

use core::cell::RefCell;
use core::time::Duration;
use std::io::{self, Write};

use bifrost::{Path, Session};
use clap::Args;
use measure::{Ping, PingReport, Probe, ProtocolError, Refusal};
use nauthy::Service;
use swoosh::escape::{beside, causes};
use swoosh::learn::Admitted;
use swoosh::observation::Follow;
use swoosh::peer::{Machine, Peer};
use swoosh::peers::Hints;
use swoosh::reach;
use swoosh::serve::control_codec::{OpenLane, OpenRefusal, PeerRefusal};
use swoosh::streams::{Ask, Observing, StreamSource, Unopened};
use swoosh::transport::{self, ReachArgs};

use crate::commands::route::Route;
use crate::commands::{machine, through_serve};
use crate::screen::Paint;

/// Measure the round-trip time to a peer, addressed by a petname or their public key.
#[derive(Debug, Args)]
pub struct PingCmd {
    #[arg(value_name = "machine", help = machine::HELP)]
    pub peer: Peer,
    /// How many probes to send
    #[arg(short = 'c', long, value_name = "n", default_value_t = 4)]
    pub count: u32,
    /// Seconds between probes
    #[arg(short = 'i', long, value_name = "s", default_value_t = 1.0)]
    pub interval: f64,
    #[command(flatten)]
    pub reach: ReachArgs,
}

impl swoosh::reaching::Reaching for PingCmd {
    fn reach_args(&self) -> &transport::ReachArgs {
        &self.reach
    }

    /// The peer this verb dials, for the stale-list exchange after it runs.
    fn dialed(&self) -> Option<&swoosh::peer::Peer> {
        Some(&self.peer)
    }

    fn identity(&self) -> swoosh::identity::Identity {
        self.bind_role().identity()
    }

    /// Dialing, and what it dials as. It reaches a peer and never accepts connections under the
    /// home key, so its bind must not write the key's address record (0.9.0 F1).
    ///
    /// `ping` reaches the peer's family-gated `ping` service, so it presents the member badge rooted at
    /// the dialing key. Stating `Family` FUSES the identity to `PersistedIfPresent`, so the self-badge
    /// roots correctly. A link typed as the peer is threaded INTO the credential so the ONE resolver
    /// ([`resolve`](swoosh::reaching::resolve)) owns both slots: slot 1 (link-or-badge) and the
    /// privacy-aware slot 2 (a fleet badge, only for a signet-bound slip).
    ///
    /// An `anyone` link typed as the peer presents alone, under a throwaway key (`Credential::dialing`).
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(self.credential())
    }
}

impl PingCmd {
    /// What this run dials as: the one value that picks its bind and what its stream presents.
    pub(crate) fn credential(&self) -> swoosh::credential::Credential {
        swoosh::credential::Credential::dialing(&self.peer, reach::PING_SERVICE)
    }

    /// Probe `machine` over one stream from `source` on Main, printing on `out` and `err`, as `route`
    /// words what it meets: its path and RTT summary, or the line for how far it got, and only an
    /// answered probe exits green. A machine that refuses the probe `NotAdmitted` prints the refusal as
    /// the error, after one of your devices is asked why through `source`. Once the stream is admitted,
    /// `admitted` gets its question, asked through `source`.
    ///
    /// # Errors
    ///
    /// The run's line: unreached, a refusal, a broken probe, or `serve` gone.
    pub async fn probe<'s, S: Observing + Copy + 's>(
        &self,
        source: S,
        route: &Route<'_>,
        machine: &Machine,
        admitted: Admitted<'s>,
        out: &mut impl Write,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        // Main: the held session the rest of this home's traffic rides to the machine, so the round trip
        // and the path are the ones that traffic gets.
        let ask = Ask {
            peer: machine.key(),
            hints: Hints::NONE,
            service: reach::PING_SERVICE.parse()?,
            lane: OpenLane::Main,
            slip: self.peer.self_present(),
        };
        let (session, follow) = match source.observed(&ask).await {
            Ok(observed) => observed,
            Err(unopened) => {
                return self.unopened(unopened, source, route, machine, out).await;
            }
        };
        admitted.asked_through(source, machine.key());
        let stopped = async || route.stopped().await;
        self.observed(&session, follow, machine, stopped, out, err)
            .await
    }

    /// The line an open that gave no stream prints, and the run's exit: the same words on both paths,
    /// except where `route` words the outcome its own way.
    async fn unopened(
        &self,
        unopened: Unopened,
        source: impl StreamSource,
        route: &Route<'_>,
        machine: &Machine,
        out: &mut impl Write,
    ) -> eyre::Result<()> {
        let label = machine.label();
        let (line, outcome) = match unopened {
            unreached if unreached.unreached() => {
                tracing::debug!(?unreached, "the probe did not reach the machine");
                (format!("{label}: unreachable"), reach::Outcome::Unreachable)
            }
            // The machine refused this machine the service: the refusal, on stderr, once. One of your
            // devices is asked why first, through the same source.
            Unopened::Refused(OpenRefusal::Peer(PeerRefusal::NotAdmitted)) => {
                let service: Service = reach::PING_SERVICE.parse()?;
                let slip = self.peer.self_present();
                let diagnosis = reach::diagnose_through(&source, machine, &service, slip).await;
                return Err(machine::refused(machine, &service, diagnosis));
            }
            // The machine was REACHED but refused this probe some other way: a distinct line that says
            // so, not a healthy machine with 100% loss, and NOT "unreachable".
            Unopened::Refused(OpenRefusal::Peer(refusal)) => {
                let refusal = Refusal::Stream(bifrost::Refusal::from(refusal));
                (refused_line(&label, &refusal), reach::Outcome::Refused)
            }
            Unopened::Refused(
                OpenRefusal::Broken(detail) | OpenRefusal::PeerUnreadable(detail),
            ) => (
                failed_cause_line(&label, &detail.to_string()),
                reach::Outcome::Failed,
            ),
            other => return Err(route.line(other, machine).await),
        };
        writeln!(out, "{line}")?;
        route.result(outcome, machine)
    }

    /// The probes over `session`, one stream, beside `follow`, printing on `out` and `err`. The title and
    /// a row per probe and per move print as they land; a measured run is then finished, and its path
    /// row (when the reading moved), a blank and the summary print. A failed run prints its line and its
    /// error first, and is finished after. Before a broken run blames the machine, `stopped` asks whether
    /// `serve` itself went: then its line stands alone. A run that opened its stream reached the
    /// machine, so its exit names no bind.
    async fn observed<S: Session>(
        &self,
        session: &S,
        mut follow: impl Follow,
        machine: &Machine,
        stopped: impl AsyncFnOnce() -> Option<eyre::Report>,
        out: &mut impl Write,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        let label = machine.label();
        // Both live callbacks print, one per probe and one per move, so they share the rows.
        let rows = RefCell::new(Rows::new(&mut *out, &label, follow.latest().path));
        let probes = self
            .plan()
            .observing(session, |probe| rows.borrow_mut().probe(probe));
        let moves = follow.moves(|info| rows.borrow_mut().moved(&info.path));
        let report = tokio::select! {
            // Biased, so a move that landed prints before the probe row that follows it.
            biased;
            never = moves => match never {},
            report = probes => report,
        };
        let mut rows = rows.into_inner();
        // A live row that could not be written ends a measured run as a failure, finished all the same.
        if report.is_ok()
            && let Some(error) = rows.failed.take()
        {
            return Err(through_serve::failed(error.into(), follow, err).await);
        }
        let (line, outcome) = match report {
            Ok(report) => {
                let observed = follow.finish().await;
                // A cut folds into loss rather than an error, and then the Finish fails too: ask whether
                // `serve` went before warning about a path, since its stop is the run's real end.
                if observed.last.is_err()
                    && report.loss() > 0.0
                    && let Some(gone) = stopped().await
                {
                    through_serve::log_path(observed);
                    rows.end(None, &report)?;
                    return Err(gone);
                }
                // The warning for a path that could not be read lands where its row would have.
                let path = through_serve::final_path(observed, err)?.map(|info| info.path);
                rows.end(path.as_ref(), &report)?;
                // A run that no probe answered measured nothing: its summary row is its whole report,
                // and it exits 1 with nothing more to say.
                return match report.received() {
                    0 => Err(through_serve::Reported.into()),
                    _ => Ok(()),
                };
            }
            Err(ProtocolError::Refused(refusal)) => {
                (refused_line(&label, &refusal), reach::Outcome::Refused)
            }
            // A broken run asks whether `serve` went first: then the machine is not to blame. The full
            // cause chain is rendered because the outer half of a stream failure is routinely the
            // useless half.
            Err(error) => match stopped().await {
                Some(gone) => return Err(through_serve::failed(gone, follow, err).await),
                None => (failed_line(&label, &error), reach::Outcome::Failed),
            },
        };
        // A line that cannot be written ends the run as a failure, finished all the same.
        if let Err(error) = writeln!(rows.out, "{line}") {
            return Err(through_serve::failed(error.into(), follow, err).await);
        }
        through_serve::ended(outcome.unbound_result(&label), follow, err).await
    }

    /// The probes this run sends.
    fn plan(&self) -> Ping {
        Ping {
            count: self.count,
            interval: Duration::from_secs_f64(self.interval),
        }
    }
}

/// A run's rows on `out`, as they land: the title with the first probe, so a run refused at its open
/// prints only its refusal; a row per probe; a row each time the path moves from the one last shown.
/// The first row that cannot be written is kept for after the run, and nothing more is written live.
struct Rows<'o, W> {
    out: &'o mut W,
    label: &'o str,
    /// The path in force: the one the title will name until it prints, then the one last shown.
    path: Path,
    titled: bool,
    failed: Option<io::Error>,
}

impl<'o, W: Write> Rows<'o, W> {
    fn new(out: &'o mut W, label: &'o str, path: Path) -> Self {
        Self {
            out,
            label,
            path,
            titled: false,
            failed: None,
        }
    }

    /// One probe landed: its row, under the title.
    fn probe(&mut self, probe: Probe) {
        self.title();
        self.live(&probe_line(probe));
    }

    /// The path moved: a row once the title is out; before it, the title names the new path.
    fn moved(&mut self, path: &Path) {
        if *path == self.path {
            return;
        }
        self.path = path.clone();
        if self.titled {
            self.live(&change_line(self.label, path));
        }
    }

    /// The title and the blank under it, once.
    fn title(&mut self) {
        if !self.titled {
            self.titled = true;
            let title = title_line(self.label, &self.path);
            self.live(&format!("{title}\n"));
        }
    }

    /// Write one live row, unless an earlier one failed.
    fn live(&mut self, row: &str) {
        if self.failed.is_none()
            && let Err(error) = writeln!(self.out, "{row}")
        {
            self.failed = Some(error);
        }
    }

    /// The rows after the run: the title if no probe printed it, a row for `path` when it is not the
    /// one last shown, then a blank and the summary.
    fn end(mut self, path: Option<&Path>, report: &PingReport) -> io::Result<()> {
        self.title();
        if let Some(path) = path {
            self.moved(path);
        }
        if let Some(error) = self.failed {
            return Err(error);
        }
        let spread = report.min().zip(report.avg()).zip(report.max());
        let spread = spread.map(|((min, avg), max)| [min, avg, max]);
        writeln!(
            self.out,
            "\n{}",
            summary(report.sent(), report.received(), spread)
        )
    }
}

/// The title: `<label>, <path>`, the machine and the path in force when the probes start.
fn title_line(label: &str, path: &Path) -> String {
    format!("{label}, {}", reach::PathLine(path))
}

/// The row for a path that moved: `<label>, now <path>`.
fn change_line(label: &str, path: &Path) -> String {
    format!("{label}, now {}", reach::PathLine(path))
}

/// One probe's row: its round trip, right-aligned in ms to one decimal, so the eye compares down the
/// column; a probe no reply came back for says so in the same column. The title names the machine and
/// the order names the probe, so a row carries neither.
fn probe_line(probe: Probe) -> String {
    match probe.rtt {
        Some(rtt) => format!("  {:>5.1} ms", millis(rtt)),
        None => format!("{:>PROBE_COLUMN$}", "no answer"),
    }
}

/// The width of a probe's row: `  262.8 ms`, so a row with no answer ends where a time does.
const PROBE_COLUMN: usize = "  262.8 ms".len();

/// The summary row: how many of the probes sent were answered, then the min, avg and max round trip
/// when any was. One that no probe answered is the count alone.
fn summary(sent: u32, received: u32, spread: Option<[Duration; 3]>) -> String {
    let answered = format!("{received} of {sent} answered");
    let Some([min, avg, max]) = spread else {
        return answered;
    };
    format!(
        "{answered}   min {:.1} ms   avg {:.1} ms   max {:.1} ms",
        millis(min),
        millis(avg),
        millis(max)
    )
}

/// A duration as fractional milliseconds, the unit ping reports.
fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// The line for a device that was reached and refused the probe. The refusal's detail is the peer's
/// text, so it prints as a peer cell, escaped and cut to the room left before its `)`.
fn refused_line(label: &str, refusal: &Refusal) -> String {
    let words = format!("{label}: reached, but refused (");
    beside(0, &words, &refusal.to_string(), ")")
}

/// The line for a device that was reached and whose exchange then broke.
///
/// Says it was REACHED, so it is never confused with `unreachable`, and names the cause rather than a
/// round-trip time, because a broken exchange measured nothing.
fn failed_line(label: &str, error: &ProtocolError) -> String {
    failed_cause_line(label, &causes(error))
}

/// [`failed_line`] for a cause already rendered. The cause can carry the peer's text, so it prints as a
/// peer cell, escaped and cut to the room left before its `)`.
fn failed_cause_line(label: &str, cause: &str) -> String {
    let words = format!("{label}: reached, but the probe failed (");
    beside(0, &words, cause, ")")
}

#[cfg(test)]
mod tests {
    use bifrost::{PathChanges, Relay};

    use super::*;

    /// `ping` to one of your devices that refuses it prints the dial refusal once, as the error, after
    /// asking the device why through the same run's source; nothing reaches stdout.
    #[tokio::test]
    async fn a_refused_ping_to_your_device_names_the_cause() {
        use swoosh::testkit::{Script, ScriptedPeer};

        use crate::commands::through_serve::tests::Dialing;

        let key = bifrost::NodeId::from_ed25519_secret(&[0x67; 32]);
        let mut contacts = swoosh::contacts::Contacts::default();
        contacts
            .save(&"me/nas".parse().expect("a device"), key)
            .expect("the name is free");
        let cmd = Dialing::of(&["ping", "me/nas"]);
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
        let home = crate::commands::through_serve::tests::empty_home("ping-refused");
        let ran = cmd
            .by_own_bind(&peers, &home, node.node_id(), &machine)
            .await;
        assert!(ran.out.is_empty(), "{}", ran.out);
        let error = ran.ended.expect_err("a refused ping exits non-zero");
        assert_eq!(
            format!("{error:#}"),
            "me/nas refused ping\n  ping was turned off or removed on nas, or nas is too busy to take it \
             now.\n  On nas, run this to see which:\n    swoosh status"
        );
        let asked: Vec<String> = peer
            .requests()
            .into_iter()
            .map(|request| request.service)
            .collect();
        assert_eq!(asked, ["ping", "control.serve"]);
    }

    /// A machine that echoes every probe at once, on the one stream it hands out, or fails that stream
    /// with `refused`, or, `silent`, takes the probes and answers none. A probe with an entry in
    /// `answers` is answered after that delay, or, `None`, not at all.
    #[derive(Default)]
    struct Echo {
        refused: Option<bifrost::Error>,
        silent: bool,
        answers: Vec<Option<Duration>>,
    }

    impl Echo {
        /// A machine that answers probe `n` after `answers[n]`, or never for a `None`.
        fn answering(answers: impl IntoIterator<Item = Option<Duration>>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                ..Self::default()
            }
        }
    }

    impl Echo {
        fn refusing(refusal: bifrost::Refusal) -> Self {
            Self {
                refused: Some(bifrost::Error::Refused(refusal)),
                ..Self::default()
            }
        }
    }

    impl Session for Echo {
        type Write = swoosh::testkit::TestWrite<tokio::io::WriteHalf<tokio::io::DuplexStream>>;
        type Read = tokio::io::ReadHalf<tokio::io::DuplexStream>;

        fn peer(&self) -> bifrost::NodeId {
            bifrost::NodeId::from_ed25519_secret(&[0x67; 32])
        }

        async fn open_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
            use measure::protocol::{Request, Response};

            match &self.refused {
                Some(bifrost::Error::Refused(refusal)) => {
                    return Err(bifrost::Error::Refused(refusal.clone()));
                }
                Some(_) => return Err(bifrost::Error::Stream("the stream was cut".into())),
                None => {}
            }
            let (here, there) = tokio::io::duplex(4096);
            let silent = self.silent;
            let answers = self.answers.clone();
            tokio::spawn(async move {
                if silent {
                    // Hold the far end and read nothing: every probe is lost to its bound.
                    let _held = there;
                    return core::future::pending().await;
                }
                let (mut read, mut write) = tokio::io::split(there);
                while let Ok(Request::Ping {
                    seq,
                    sent_unix_nanos,
                }) = Request::read(&mut read).await
                {
                    match answers.get(seq as usize) {
                        Some(None) => continue,
                        Some(Some(delay)) => tokio::time::sleep(*delay).await,
                        None => {}
                    }
                    let pong = Response::Pong {
                        seq,
                        sent_unix_nanos,
                    };
                    if pong.write(&mut write).await.is_err() {
                        break;
                    }
                }
            });
            let (read, write) = tokio::io::split(here);
            Ok((write.into(), read))
        }

        async fn accept_bi(&self) -> Result<(Self::Write, Self::Read), bifrost::Error> {
            Err(bifrost::Error::Closed)
        }

        async fn wait_closed(&self) {
            core::future::pending().await
        }

        fn close(&self) {}

        fn path_changes(&self) -> PathChanges {
            PathChanges::fixed(Path::Unknown)
        }
    }

    /// `ping <argv>` to `me/nas` through `serve`, over `session`, the Open having attached on a relayed
    /// path and the resident answering the queries with `replies`, `serve` still answering after the
    /// run: what it printed on stdout, what it did in order (stderr lines and queries), and how it ended.
    async fn through_serve(
        argv: &[&str],
        session: &Echo,
        replies: impl IntoIterator<Item = swoosh::serve::control_codec::PathReply>,
    ) -> (String, Vec<String>, eyre::Result<()>) {
        through_serve_with(argv, session, replies, None).await.0
    }

    /// [`through_serve`] with `gone` the line `serve` stops with when asked after the run, or `None`
    /// while it answers, and whether it was asked.
    async fn through_serve_with(
        argv: &[&str],
        session: &Echo,
        replies: impl IntoIterator<Item = swoosh::serve::control_codec::PathReply>,
        gone: Option<&str>,
    ) -> ((String, Vec<String>, eyre::Result<()>), bool) {
        let events = crate::commands::through_serve::tests::Events::answering(replies);
        let mut out = Vec::new();
        let (ended, asked) = run_through_serve(argv, session, &events, gone, &mut out).await;
        (
            (String::from_utf8(out).expect("text"), events.log(), ended),
            asked,
        )
    }

    /// `ping <argv>` to `me/nas` through `serve`, over `session`, the resident and stderr being `events`
    /// and stdout `out`: how it ended, and whether `serve` was asked if it went.
    async fn run_through_serve(
        argv: &[&str],
        session: &Echo,
        events: &crate::commands::through_serve::tests::Events,
        gone: Option<&str>,
        out: &mut impl Write,
    ) -> (eyre::Result<()>, bool) {
        use clap::Parser as _;

        use crate::commands::through_serve::tests::{reading, relayed};

        #[derive(clap::Parser)]
        struct Wrap {
            #[command(flatten)]
            ping: PingCmd,
        }

        let mut contacts = swoosh::contacts::Contacts::default();
        contacts
            .save(&"me/nas".parse().expect("a device"), session.peer())
            .expect("the name is free");
        let cmd = Wrap::try_parse_from(["x", "me/nas"].iter().chain(argv))
            .expect("ping parses")
            .ping;
        let machine = cmd.peer.machine(&contacts).expect("one machine");
        let asked = core::cell::Cell::new(false);
        // On the paused clock, and past measure's own bound on an unanswered probe.
        let ended = tokio::time::timeout(
            Duration::from_secs(60),
            cmd.observed(
                session,
                events.observer(reading(relayed())).await,
                &machine,
                async || {
                    asked.set(true);
                    gone.map(|line| eyre::eyre!("{line}"))
                },
                out,
                &mut events.clone(),
            ),
        )
        .await
        .expect("the run ends");
        (ended, asked.get())
    }

    /// A line that cannot be written to stdout ends the run as a failure, its error printed and its
    /// receipt Finished all the same: the title with the first probe, and the refusal's line.
    #[tokio::test(start_paused = true)]
    async fn an_unwritable_stdout_still_finishes_the_run() {
        use crate::commands::through_serve::Reported;
        use crate::commands::through_serve::tests::{Events, Unwritable};

        let busy = bifrost::Refusal::Unavailable {
            detail: bifrost::RefusalDetail::bounded("busy"),
        };
        for (argv, session) in [
            (&["-c", "1"][..], Echo::default()),
            (&["-c", "1"][..], Echo::refusing(busy)),
        ] {
            let events = Events::default();
            let (ended, _) =
                run_through_serve(argv, &session, &events, None, &mut Unwritable).await;
            assert!(ended.expect_err("exit 1").is::<Reported>(), "{argv:?}");
            assert_eq!(
                events.log(),
                ["stderr: error: broken pipe", "Finish"],
                "{argv:?}"
            );
        }
    }

    /// A reply `millis` after its probe. The paused clock moves in whole milliseconds, so a run here
    /// measures whole ones; the decimal is the rows' own test.
    fn after(millis: u64) -> Option<Duration> {
        Some(Duration::from_millis(millis))
    }

    /// A path that could not be read warns where its row would have printed, between the probe rows and
    /// the summary, as `speed` does.
    #[tokio::test(start_paused = true)]
    async fn the_path_warning_lands_where_the_row_would_have() {
        use crate::commands::through_serve::tests::Events;

        let events = Events::default();
        let (ended, _) = run_through_serve(
            &["-c", "1"],
            &Echo::answering([after(1)]),
            &events,
            None,
            &mut events.stdout(),
        )
        .await;
        ended.expect("the run measured");
        assert_eq!(
            events.log(),
            [
                "stdout: me/nas, relayed through relay.example",
                "stdout: ",
                "stdout:     1.0 ms",
                "Finish",
                "stderr: warning: could not read the path of this run",
                "stdout: ",
                "stdout: 1 of 1 answered   min 1.0 ms   avg 1.0 ms   max 1.0 ms",
            ]
        );
    }

    /// Through `serve` the path the Finish reads after the run gets a row when it is not the one last
    /// shown, never when it is; a run shorter than the spacing is Finished as it ends.
    #[tokio::test(start_paused = true)]
    async fn ping_through_serve_prints_the_finishs_path_when_it_moved() {
        use swoosh::serve::control_codec::PathReply;

        use crate::commands::through_serve::tests::{reading, relayed};

        let direct = bifrost::ConnInfo {
            path: Path::Direct,
            ..bifrost::ConnInfo::default()
        };
        for (finish, moved) in [(direct, "me/nas, now direct\n"), (reading(relayed()), "")] {
            let (out, log, ended) = through_serve(
                &["-c", "1"],
                &Echo::answering([after(1)]),
                [PathReply::Sample(finish)],
            )
            .await;
            ended.expect("an answered ping exits green");
            assert_eq!(
                out,
                format!(
                    "me/nas, relayed through relay.example\n\n    1.0 ms\n{moved}\n\
                     1 of 1 answered   min 1.0 ms   avg 1.0 ms   max 1.0 ms\n"
                )
            );
            assert_eq!(log, ["Finish"]);
            crate::screen::law::holds(&out).unwrap();
        }
    }

    /// When the reading after the run fails, there is no row for it, stderr warns once, and the exit
    /// stays the run's.
    #[tokio::test(start_paused = true)]
    async fn ping_through_serve_without_a_final_path_warns_and_keeps_its_exit() {
        let (out, log, ended) = through_serve(&["-c", "1"], &Echo::answering([after(1)]), []).await;
        ended.expect("the run measured; the missing path does not fail it");
        assert_eq!(
            out,
            "me/nas, relayed through relay.example\n\n    1.0 ms\n\n\
             1 of 1 answered   min 1.0 ms   avg 1.0 ms   max 1.0 ms\n"
        );
        assert_eq!(
            log,
            [
                "Finish",
                "stderr: warning: could not read the path of this run"
            ]
        );
    }

    /// Through `serve`, the title names the path the stream attached on, then a row prints only when a
    /// sample reads another path: a sample on the same path prints nothing, and so does a failed one.
    #[tokio::test(start_paused = true)]
    async fn ping_through_serve_prints_a_row_when_a_sample_moves() {
        use swoosh::serve::control_codec::PathReply;

        let direct = bifrost::ConnInfo {
            path: Path::Direct,
            ..bifrost::ConnInfo::default()
        };
        let relayed = crate::commands::through_serve::tests::reading(
            crate::commands::through_serve::tests::relayed(),
        );
        // Probes at 0, 1.25, 2.5 and 3.75 s; samples at 1, 2 and 3 s, then the Finish.
        let (out, log, ended) = through_serve(
            &["-c", "4", "-i", "1.25"],
            &Echo::answering([after(1), after(2), after(3), after(4)]),
            [
                PathReply::Sample(relayed),
                PathReply::Sample(direct.clone()),
                PathReply::Unavailable,
                PathReply::Sample(direct),
            ],
        )
        .await;
        ended.expect("an answered ping exits green");
        assert_eq!(
            out,
            "me/nas, relayed through relay.example\n\n    1.0 ms\n    2.0 ms\nme/nas, now direct\n\
             \x20   3.0 ms\n    4.0 ms\n\n4 of 4 answered   min 1.0 ms   avg 2.5 ms   max 4.0 ms\n"
        );
        assert_eq!(log, ["Sample", "Sample", "Sample", "Finish"]);
        crate::screen::law::holds(&out).unwrap();
    }

    /// The screen per outcome, exact bytes through the real rows over a machine that answers on a fixed
    /// clock: every probe answered (the summary row, and the outlier a summary hides), some answered (the
    /// count, and the spread of those that were, exit 0), and none (the count alone, exit 1 with nothing
    /// on stderr). Each screen holds the screen law.
    #[tokio::test(start_paused = true)]
    async fn the_screen_per_outcome_holds_its_bytes() {
        use swoosh::serve::control_codec::PathReply;

        use crate::commands::through_serve::Reported;
        use crate::commands::through_serve::tests::{reading, relayed};

        // Enough samples on the path the stream attached on to outlast the lost probes' bounds, so no
        // row moves and the Finish reads the same path.
        let samples = || core::iter::repeat_n(PathReply::Sample(reading(relayed())), 80);
        let title = "me/nas, relayed through relay.example\n\n";
        let all = Echo::answering([after(1), after(2), after(262), after(1)]);
        let (out, log, ended) = through_serve(&["-c", "4"], &all, samples()).await;
        ended.expect("an answered ping exits green");
        assert_eq!(
            out,
            format!(
                "{title}    1.0 ms\n    2.0 ms\n  262.0 ms\n    1.0 ms\n\n\
                 4 of 4 answered   min 1.0 ms   avg 66.5 ms   max 262.0 ms\n"
            )
        );
        assert!(
            !log.iter().any(|event| event.starts_with("stderr")),
            "{log:?}"
        );
        crate::screen::law::holds(&out).unwrap();

        let some = Echo::answering([after(1), None, after(3), after(2)]);
        let (out, log, ended) = through_serve(&["-c", "4"], &some, samples()).await;
        ended.expect("a ping some probe answered exits green");
        assert_eq!(
            out,
            format!(
                "{title}    1.0 ms\n no answer\n    3.0 ms\n    2.0 ms\n\n\
                 3 of 4 answered   min 1.0 ms   avg 2.0 ms   max 3.0 ms\n"
            )
        );
        assert!(
            !log.iter().any(|event| event.starts_with("stderr")),
            "{log:?}"
        );
        crate::screen::law::holds(&out).unwrap();

        let none = Echo::answering([None, None, None, None]);
        let (out, log, ended) = through_serve(&["-c", "4"], &none, samples()).await;
        assert!(
            ended
                .expect_err("an unanswered ping exits 1")
                .is::<Reported>(),
            "nothing more prints"
        );
        assert_eq!(
            out,
            format!("{title} no answer\n no answer\n no answer\n no answer\n\n0 of 4 answered\n")
        );
        assert!(
            !log.iter().any(|event| event.starts_with("stderr")),
            "{log:?}"
        );
        crate::screen::law::holds(&out).unwrap();
    }

    /// A ping through `serve` that is refused prints its line and its error first, and Finishes its
    /// receipt after, in the run's own task.
    #[tokio::test(start_paused = true)]
    async fn a_failed_ping_through_serve_prints_its_error_then_finishes() {
        let busy = bifrost::Refusal::Unavailable {
            detail: bifrost::RefusalDetail::bounded("busy"),
        };
        for (refused, line, error) in [(
            busy,
            "me/nas: reached, but refused (unavailable: busy)\n",
            "stderr: error: me/nas: reached, but refused",
        )] {
            let ((out, log, ended), asked) =
                through_serve_with(&["-c", "1"], &Echo::refusing(refused), [], Some("gone")).await;
            assert!(!asked, "a refusal proves serve relayed an answer");
            assert!(
                ended
                    .expect_err("a refused ping exits non-zero")
                    .is::<crate::commands::through_serve::Reported>()
            );
            assert_eq!(out, line);
            assert_eq!(log, [error, "Finish"]);
        }
    }

    /// A refusal through `serve` names the machine as every other line does, by its name here, not as it
    /// was typed: a bare person reads as the one machine of theirs that was dialed.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_through_serve_names_the_machine_not_the_word_typed() {
        use clap::Parser as _;

        use crate::commands::through_serve::tests::{Events, reading, relayed};

        #[derive(clap::Parser)]
        struct Wrap {
            #[command(flatten)]
            ping: PingCmd,
        }

        let session = Echo::refusing(bifrost::Refusal::Unavailable {
            detail: bifrost::RefusalDetail::bounded("busy"),
        });
        let mut contacts = swoosh::contacts::Contacts::default();
        contacts
            .save(&"alice/laptop".parse().expect("a contact"), session.peer())
            .expect("the name is free");
        let cmd = Wrap::try_parse_from(["x", "alice", "-c", "1"])
            .expect("ping parses")
            .ping;
        let machine = cmd.peer.machine(&contacts).expect("one machine");
        let events = Events::answering([]);
        let mut out = Vec::new();
        let ended = tokio::time::timeout(
            Duration::from_secs(60),
            cmd.observed(
                &session,
                events.observer(reading(relayed())).await,
                &machine,
                async || None,
                &mut out,
                &mut events.clone(),
            ),
        )
        .await
        .expect("the run ends");
        assert!(ended.is_err(), "a refused ping exits non-zero");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "alice/laptop: reached, but refused (unavailable: busy)\n"
        );
        assert_eq!(
            events.log(),
            [
                "stderr: error: alice/laptop: reached, but refused",
                "Finish"
            ]
        );
    }

    /// A run that broke through `serve` asks whether `serve` went before blaming the machine: gone, its
    /// line stands alone with nothing on stdout; still answering, the probe-failed line and its error.
    #[tokio::test(start_paused = true)]
    async fn a_broken_ping_through_serve_asks_whether_serve_went() {
        let cut = Echo {
            refused: Some(bifrost::Error::Closed),
            ..Echo::default()
        };
        let ((out, log, ended), asked) =
            through_serve_with(&["-c", "1"], &cut, [], Some("serve stopped")).await;
        assert!(asked);
        assert!(
            ended
                .expect_err("exit 1")
                .is::<crate::commands::through_serve::Reported>()
        );
        assert_eq!(out, "");
        assert_eq!(log, ["stderr: error: serve stopped", "Finish"]);

        let ((out, log, ended), asked) = through_serve_with(&["-c", "1"], &cut, [], None).await;
        assert!(asked);
        assert!(ended.is_err());
        assert_eq!(
            out,
            "me/nas: reached, but the probe failed (stream: the stream was cut)\n"
        );
        assert_eq!(
            log,
            [
                "stderr: error: me/nas: reached, but the probe failed",
                "Finish"
            ]
        );
    }

    /// A cut that folds into loss leaves measured rows and a failed Finish: `serve` is asked then, and
    /// when it went its line replaces the path warning. While it answers, the warning, and the run that no
    /// probe answered exits 1.
    #[tokio::test(start_paused = true)]
    async fn a_lossy_ping_whose_finish_failed_asks_whether_serve_went() {
        use crate::commands::through_serve::Reported;

        let silent = Echo {
            silent: true,
            ..Echo::default()
        };
        let lost = "me/nas, relayed through relay.example\n\n no answer\n\n0 of 1 answered\n";
        let ((out, log, ended), asked) =
            through_serve_with(&["-c", "1"], &silent, [], Some("serve stopped")).await;
        assert!(asked);
        assert_eq!(format!("{:#}", ended.expect_err("exit 1")), "serve stopped");
        assert_eq!(out, lost);
        assert_eq!(log, ["Sample", "Finish"]);

        let ((out, log, ended), _) = through_serve_with(&["-c", "1"], &silent, [], None).await;
        assert!(ended.expect_err("exit 1").is::<Reported>());
        assert_eq!(out, lost);
        assert_eq!(
            log,
            [
                "Sample",
                "Finish",
                "stderr: warning: could not read the path of this run"
            ]
        );
    }

    /// `ping`'s part of the no-transport rule, on both paths: the title is the machine and its path, and
    /// nothing printed, the error included, names the transport. A run
    /// through `serve` that measured ends with no error, so the error's part is read off one that broke,
    /// whose line and error print on stdout and stderr.
    #[tokio::test(start_paused = true)]
    async fn default_output_names_no_transport() {
        use swoosh::serve::control_codec::PathReply;
        use swoosh::testkit::{Script, ScriptedPeer};

        use crate::commands::through_serve::tests::{Dialing, empty_home, machine};

        let (out, log, ended) = through_serve(
            &["-c", "1"],
            &Echo::default(),
            [PathReply::Sample(bifrost::ConnInfo {
                path: Path::Direct,
                ..bifrost::ConnInfo::default()
            })],
        )
        .await;
        ended.expect("a measured ping through serve exits 0");
        let serve = (out, log.join("\n"), Ok(()));
        // Through `serve`, a ping whose stream was cut prints its line and its error, exit 1.
        let cut = Echo {
            refused: Some(bifrost::Error::Closed),
            ..Echo::default()
        };
        let ((out, log, ended), _) = through_serve_with(&["-c", "1"], &cut, [], None).await;
        assert!(ended.is_err(), "a broken ping exits 1");
        assert_eq!(
            out,
            "me/nas: reached, but the probe failed (stream: the stream was cut)\n"
        );
        assert_eq!(
            log,
            [
                "stderr: error: me/nas: reached, but the probe failed",
                "Finish"
            ]
        );
        for printed in [&out, &log.join("\n")] {
            for word in ["via", "iroh", "transport"] {
                assert!(!printed.contains(word), "broken: {word}: {printed}");
            }
        }
        // By own bind, over a machine that holds the stream and answers no probe: the block still prints.
        let key = Echo::default().peer();
        let mut contacts = swoosh::contacts::Contacts::default();
        contacts
            .save(&"me/nas".parse().expect("a device"), key)
            .expect("the name is free");
        let peer = ScriptedPeer::new(key, [Script::Holds]);
        let node = bifrost::Node::new(peer, bifrost::NoDiscovery);
        let peers = swoosh::peers::Peers::new(&node);
        let home = empty_home("ping-no-transport");
        let ran = Dialing::of(&["ping", "me/nas", "-c", "1"])
            .by_own_bind(&peers, &home, node.node_id(), &machine(&contacts, "me/nas"))
            .await;
        let own = (ran.out, ran.err, ran.ended);
        for (path, (out, err, ended)) in [("serve", serve), ("own", own)] {
            let error = ended
                .err()
                .map(|error| format!("{error:#}"))
                .unwrap_or_default();
            let mut lines = out.lines();
            assert!(
                lines
                    .next()
                    .is_some_and(|title| title.starts_with("me/nas, ")),
                "{path}: {out}"
            );
            for printed in [&out, &err, &error] {
                for word in ["via", "iroh", "transport"] {
                    assert!(!printed.contains(word), "{path}: {word}: {printed}");
                }
            }
        }
    }

    /// A relayed path through `host`, as iroh names one: by the relay's URL.
    fn relayed(host: &str) -> Path {
        Path::Relayed(Relay::from(
            url::Url::parse(&format!("https://{host}/")).expect("a relay url"),
        ))
    }

    /// A device that answered the dial and then broke gets a LINE, not the end of the run. It used to
    /// abort the whole fan-out with its error, so every device after it went untried and the operator
    /// learned nothing about them, while `status` reported all of them. The line says the node was
    /// reached, renders the cause chain rather than a round-trip time (a broken exchange measured
    /// nothing), and folds to an outcome that is not healthy.
    ///
    /// What this cannot assert is the control flow itself: the loop has no seam a unit test can drive.
    /// It pins the rendering and the rank; the continuing is structural, in the arm no longer returning.
    #[test]
    fn a_broken_device_gets_a_line_and_the_run_keeps_its_verdict() {
        let error = ProtocolError::from(bifrost::Error::Stream("peer went away".into()));
        let line = failed_line("alice/nas", &error);

        assert!(
            line.starts_with("alice/nas: reached, but the probe failed ("),
            "the line names the device and says it was reached: {line}"
        );
        assert!(
            line.contains("peer went away"),
            "the cause chain is rendered, not just its useless outer half: {line}"
        );
        assert!(
            !line.contains("rtt"),
            "a broken exchange measured nothing, so no time is reported: {line}"
        );
        assert_ne!(
            reach::Outcome::default().max(reach::Outcome::Failed),
            reach::Outcome::Healthy,
            "one broken device must not leave the run's verdict green"
        );
    }

    /// A path is named by the one carrying bytes, in the title and in the row for a move: `direct`,
    /// `relayed through <host>` with the relay's host and nothing else of its URL, or `unknown`. A direct
    /// path with a standby relay is `Direct` (bifrost's), so it reads `direct`. iroh's default relays are
    /// named with a root dot, which is dropped so the line does not end in what reads as a period.
    #[test]
    fn a_path_is_direct_or_relayed_through_its_relay() {
        for (path, said) in [
            (Path::Direct, "direct"),
            (
                relayed("euw1-1.relay.iroh.network"),
                "relayed through euw1-1.relay.iroh.network",
            ),
            (
                relayed("euc1-1.relay.n0.iroh.link."),
                "relayed through euc1-1.relay.n0.iroh.link",
            ),
            (Path::Unknown, "unknown"),
        ] {
            assert_eq!(
                title_line("alice/macbook", &path),
                format!("alice/macbook, {said}")
            );
            assert_eq!(
                change_line("alice/macbook", &path),
                format!("alice/macbook, now {said}")
            );
        }
    }

    /// The rows read to one decimal of a ms, right-aligned in one column: the ruled screen's bytes, and a
    /// round trip past a second that only pushes its own row right.
    #[test]
    fn the_rows_read_to_one_decimal() {
        let probe = |micros| Probe {
            seq: 0,
            rtt: Some(Duration::from_micros(micros)),
        };
        for (micros, row) in [
            (600, "    0.6 ms"),
            (700, "    0.7 ms"),
            (262_800, "  262.8 ms"),
            (1_234_560, "  1234.6 ms"),
        ] {
            assert_eq!(probe_line(probe(micros)), row);
        }
        let spread = [600, 66_200, 262_800].map(Duration::from_micros);
        assert_eq!(
            summary(4, 4, Some(spread)),
            "4 of 4 answered   min 0.6 ms   avg 66.2 ms   max 262.8 ms"
        );
        assert_eq!(summary(4, 0, None), "0 of 4 answered");
    }

    /// A probe with no reply says so in the time column, right-aligned to a time's width, never a zero
    /// round trip, and with no machine name or sequence number of its own.
    #[test]
    fn a_probe_with_no_reply_reads_no_answer_not_a_zero_rtt() {
        let row = probe_line(Probe { seq: 3, rtt: None });
        assert_eq!(row, " no answer");
        let answered = Probe {
            seq: 0,
            rtt: Some(Duration::from_micros(600)),
        };
        assert_eq!(row.len(), probe_line(answered).len());
        crate::screen::law::holds(&row).unwrap();
    }

    /// A peer's refusal detail holding a carriage return, an ESC CSI sequence and a bidi override prints
    /// as escapes on one line, so a node that refused cannot redraw its line as a healthy probe.
    #[test]
    fn a_hostile_refusal_prints_escaped() {
        let refusal = Refusal::Stream(bifrost::Refusal::Unavailable {
            detail: bifrost::RefusalDetail::bounded(
                "no\r\u{1b}[2Kalice/macbook, path: direct, seq 0 rtt 0.4 ms\u{202e}",
            ),
        });
        let line = refused_line("alice/macbook", &refusal);
        assert_eq!(
            line,
            r"alice/macbook: reached, but refused (unavailable: no\r\u{1b}[2Kalice/macbook…)"
        );
        assert!(
            !line.contains(['\r', '\n', '\u{1b}', '\u{202e}']),
            "no raw byte of the peer's reaches the line: {line:?}"
        );
    }

    /// A refusal in wide glyphs is cut to the room its line leaves, so it cannot wrap into a forged line.
    #[test]
    fn a_wide_refusal_is_cut_to_its_room() {
        // Wide glyphs to fill the room twice over, then a whole row shaped like swoosh's own: cut by
        // scalars, the glyphs would wrap at column 80 and the forged row would start a line of its own.
        let forged = "error: me/boss refused ssh";
        let wide = format!("{}{forged}", "\u{6587}\u{4ef6}".repeat(40));
        let refusal = Refusal::Stream(bifrost::Refusal::Unavailable {
            detail: bifrost::RefusalDetail::bounded(&wide),
        });
        for line in [
            refused_line("alice/macbook", &refusal),
            failed_cause_line("alice/macbook", &wide),
        ] {
            assert!(
                crate::commands::through_serve::tests::columns_at_most(&line) < 80,
                "{line}"
            );
            assert!(!line.contains(forged), "{line}");
        }
    }
}
