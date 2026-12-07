//! `swoosh speed <peer>`: measure throughput to a peer over the overlay, iperf-shaped. One direction at
//! a time (`--up` or `--down`, default down) or both at once (`--bidir`), bounded by time (`-t`) or
//! bytes (`-n`, default `-t 5`).
//!
//! One machine: `alice/macbook` picks that one, and a bare person dials their one saved machine (several
//! refuse before anything binds). Throughput prints OVER TIME: a title naming the machine and the
//! direction, a row per interval as it runs, then a blank and the result block: the connection's path
//! (direct vs relayed, the same source `status` reads) and a row per direction that leads with its rate.
//! The path is read after the transfer, since the run is the window in which a relayed iroh link may
//! hole-punch up to direct: a slow number then reads as "it relayed", not a mystery.
//!
//! The run is one stream on a connection of its own, never a held session, so the rate and the path are
//! this run's. By own bind the path is read from that connection after the transfer, while it is still
//! open; while `swoosh serve` runs here, the stream is one observed Open through it, the path sampled
//! there each second beside the run and read once more by a Finish after it.

use core::convert::Infallible;
use core::time::Duration;
use std::io::{self, Write};

use bifrost::{ConnInfo, Path, Session};
use clap::{ArgGroup, Args};
use measure::{
    Limit, MethodRefusal, Mode, Progress, ProtocolError, Refusal, SpeedReport, Speedtest,
};
use nauthy::Service;
use swoosh::escape::{beside, causes, head_room, peer_cell};
use swoosh::learn::Admitted;
use swoosh::observation::{Follow, Observed};
use swoosh::peer::{Machine, Peer};
use swoosh::peers::Hints;
use swoosh::reach;
use swoosh::serve::control_codec::{OpenLane, OpenRefusal, PeerRefusal};
use swoosh::size::Size;
use swoosh::streams::{Ask, Observing, Unopened};
use swoosh::transport::ReachArgs;
use tokio::time::Instant;

use crate::commands::route::Route;
use crate::commands::{machine, through_serve};
use crate::screen::{self, Paint};

/// How often a running speed test prints its current rate. One second matches iperf's default report
/// interval and reads as a live, once-a-second heartbeat without flooding the terminal.
const REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Measure throughput to a peer: iperf, but over the overlay.
#[derive(Debug, Args)]
#[command(group = ArgGroup::new("way").args(["up", "down", "bidir"]))]
#[command(group = ArgGroup::new("bound").args(["secs", "bytes"]))]
pub struct SpeedCmd {
    #[arg(value_name = "machine", help = machine::HELP)]
    pub peer: Peer,
    /// Measure the upload direction (this machine sends)
    #[arg(long)]
    pub up: bool,
    /// Measure the download direction (this machine receives)
    #[arg(long)]
    pub down: bool,
    /// Measure upload and download at once
    #[arg(long)]
    pub bidir: bool,
    /// How long to run, in seconds (5 unless -n is given)
    #[arg(short = 't', long, value_name = "s")]
    pub secs: Option<f64>,
    /// Transfer this many bytes, not a fixed time
    #[arg(short = 'n', long, value_name = "bytes")]
    pub bytes: Option<u64>,
    #[command(flatten)]
    pub reach: ReachArgs,
}

impl swoosh::reaching::Reaching for SpeedCmd {
    fn reach_args(&self) -> &swoosh::transport::ReachArgs {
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
    /// `speed` reaches the peer's family-gated `speed` service, so it presents the member badge rooted at
    /// the dialing key (like `ping`). `Family` fuses the identity to `PersistedIfPresent`. A
    /// self-addressing `swoosh:` link-as-peer is threaded INTO the credential so the ONE resolver owns both
    /// slots.
    ///
    /// An `anyone` link typed as the peer presents alone, under a throwaway key (`Credential::dialing`).
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(self.credential())
    }
}

impl SpeedCmd {
    /// What this run dials as: the one value that picks its bind and what its stream presents.
    pub(crate) fn credential(&self) -> swoosh::credential::Credential {
        swoosh::credential::Credential::dialing(&self.peer, reach::SPEED_SERVICE)
    }

    /// Measure throughput to `machine` over one stream from `source` on a connection of its own,
    /// printing on `out` and `err`, as `route` words what it meets: the title once the stream is open,
    /// a rate each interval, then the connection's path and the per-direction totals. A machine that
    /// refuses the service `NotAdmitted` prints the refusal as the error, after one of your devices is
    /// asked why through `source`, on Main. Once the stream is admitted, `admitted` gets its question,
    /// asked through `source`.
    ///
    /// # Errors
    ///
    /// The run's line: a refusal, a cut, or `serve` gone.
    pub async fn measure<'s, S: Observing + Copy + 's>(
        &self,
        source: S,
        route: &Route<'_>,
        machine: &Machine,
        admitted: Admitted<'s>,
        out: &mut impl Write,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        let service: Service = reach::SPEED_SERVICE.parse()?;
        // Isolated, never a held session: the rate and the path line it prints belong to this run's own
        // connection, not to whatever else shares a session to the machine.
        let ask = Ask {
            peer: machine.key(),
            hints: Hints::NONE,
            service: Service::clone(&service),
            lane: OpenLane::Isolated,
            slip: self.peer.self_present(),
        };
        let open = source.observed(&ask);
        let opened = screen::waiting(&machine::named(machine), err.at_terminal(), err, open).await;
        let (session, follow) = match opened {
            Ok(observed) => observed,
            Err(Unopened::Refused(OpenRefusal::Peer(PeerRefusal::NotAdmitted))) => {
                let diagnosis = reach::diagnose_through(&source, machine, &service, ask.slip).await;
                return Err(machine::refused(machine, &service, diagnosis));
            }
            Err(unopened) => return Err(route.line(unopened, machine).await),
        };
        admitted.asked_through(source, machine.key());
        let (mode, label) = (self.mode(), machine.label());
        // A title that cannot be written ends the run as a failure, finished all the same.
        if let Err(error) = writeln!(out, "{}", title(&label, mode)) {
            return Err(through_serve::failed(error.into(), follow, err).await);
        }
        observed(
            mode,
            self.limit(),
            &session,
            follow,
            &label,
            async |own| route.cut_or(own).await,
            out,
            err,
        )
        .await
    }

    /// What to measure: `--up`, `--bidir`, or download (the group makes more than one impossible).
    fn mode(&self) -> Mode {
        if self.up {
            Mode::Up
        } else if self.bidir {
            Mode::Bidir
        } else {
            Mode::Down
        }
    }

    /// The stop condition: an explicit byte count, else an explicit or default duration.
    fn limit(&self) -> Limit {
        match (self.bytes, self.secs) {
            (Some(bytes), _) => Limit::ByBytes(bytes),
            (None, Some(secs)) => Limit::ByTime(Duration::from_secs_f64(secs)),
            (None, None) => Limit::ByTime(Duration::from_secs(5)),
        }
    }
}

/// The line a run prints first, on both paths: the machine and the direction, never the transport, since
/// through `serve` the verb does not know which one carried the run, and never the path, which is read
/// after the run.
fn title(label: &str, mode: Mode) -> String {
    match mode {
        Mode::Down => format!("{label}, download"),
        Mode::Up => format!("{label}, upload"),
        Mode::Bidir => format!("{label}, upload and download"),
    }
}

/// The path row, from a reading of the run's own connection, on both paths, its value at `column`: after
/// `now` when the run's path moved, so a figure carried partly on another path never reads as the last
/// path's alone.
fn path_line(info: &ConnInfo, course: Course, column: usize) -> String {
    let now = match course {
        Course::Held => "",
        Course::Moved => "now ",
    };
    format!("{:<column$}{now}{}", "path", reach::conn_path(info))
}

/// Whether a run's path stayed the one its transfer was first read on, at every reading and the final one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Course {
    /// Every known reading named the first known path.
    Held,
    /// A known reading named another known path: the path moved during the run.
    Moved,
}

/// What a run's readings said of its path, in order: the first known path, and whether a later known one
/// named another. An unknown reading names no path, so a path read only after an unknown start never moved.
#[derive(Debug, Default)]
struct Readings {
    first: Option<Path>,
    moved: bool,
}

impl Readings {
    /// Take one reading's `path`.
    fn read(&mut self, path: &Path) {
        if matches!(path, Path::Unknown) {
            return;
        }
        match &self.first {
            None => self.first = Some(path.clone()),
            Some(first) => self.moved |= first != path,
        }
    }

    /// The course the readings so far say the run took.
    fn course(&self) -> Course {
        if self.moved {
            Course::Moved
        } else {
            Course::Held
        }
    }
}

/// The transfer over `session`, one stream, beside `observer`, printing on `out` and `err`. A measured
/// run is finished and then prints its result block: the path row, read from the run's own connection
/// after the transfer (which gave hole-punching time to land), and a row per direction; a failed run
/// prints its error first and is finished after. `cut` turns a broken run's own line into the one it prints, asking `serve` whether it
/// stopped.
#[expect(
    clippy::too_many_arguments,
    reason = "the run, its observer and the lines it prints to"
)]
async fn observed<S: Session>(
    mode: Mode,
    limit: Limit,
    session: &S,
    mut observer: impl Follow,
    label: &str,
    cut: impl AsyncFnOnce(eyre::Report) -> eyre::Report,
    out: &mut impl Write,
    err: &mut impl Paint,
) -> eyre::Result<()> {
    // Every reading of the path, from the one in force as the transfer starts to the final one.
    let mut readings = Readings::default();
    readings.read(&observer.latest().path);
    let moves = observer.moves(|info| readings.read(&info.path));
    let report = match transfer(mode, limit, session, moves, out).await {
        Ok(report) => report,
        Err(ProtocolError::Refused(refusal)) => {
            let line = eyre::eyre!("{}", refusal_line(label, &refusal));
            return Err(through_serve::failed(line, observer, err).await);
        }
        Err(error) => {
            let line = cut(eyre::eyre!("{}", failed_line(&error))).await;
            return Err(through_serve::failed(line, observer, err).await);
        }
    };
    let measured = Measured::of(&report);
    let observed = observer.finish().await;
    if let Ok(info) = &observed.last {
        readings.read(&info.path);
    }
    measured.print(observed, readings.course(), out, err)?;
    Ok(())
}

/// What a measured run moved: the bytes of each direction it measured, upload first, and the window
/// they moved in. The report's numbers as plain values, so the rows they print are one function of them.
struct Measured {
    legs: Vec<(&'static str, u64)>,
    elapsed: Duration,
}

impl Measured {
    fn of(report: &SpeedReport) -> Self {
        let legs = [("upload", report.up()), ("download", report.down())];
        Self {
            legs: legs
                .into_iter()
                .filter_map(|(label, leg)| Some((label, leg?.bytes())))
                .collect(),
            elapsed: report.elapsed(),
        }
    }

    /// Print the result block on `out`, a blank above it, its path from the run's final reading in
    /// `observed`, as `course` found it. A path that cannot be read leaves the measured run as it is: no
    /// row, a warning on `err` where the row would have been, and the exit stays the run's.
    fn print(
        &self,
        observed: Observed,
        course: Course,
        out: &mut impl Write,
        err: &mut impl Paint,
    ) -> io::Result<()> {
        writeln!(out)?;
        let path = through_serve::final_path(observed, err)?;
        for row in self.rows(path.as_ref(), course) {
            writeln!(out, "{row}")?;
        }
        Ok(())
    }

    /// The result block's rows: the path when it was read, then one per direction, each leading with
    /// its rate, then the bytes and the time it took: `download   18.7 MiB/s   93.6 MiB in 5.0 s`. The
    /// values line up a column past the longest label, so a `--bidir` run stacks cleanly.
    fn rows(&self, path: Option<&ConnInfo>, course: Course) -> Vec<String> {
        let widest = self.legs.iter().map(|(label, _)| label.len()).max();
        let column = widest.unwrap_or(0).max("path".len()) + GAP;
        let path = path.map(|info| path_line(info, course, column));
        let legs = self.legs.iter().map(|(label, bytes)| {
            format!(
                "{label:<column$}{}   {} in {:.1} s",
                per_second(*bytes, self.elapsed),
                Size(*bytes),
                self.elapsed.as_secs_f64()
            )
        });
        path.into_iter().chain(legs).collect()
    }
}

/// The space between a result row's cells.
const GAP: usize = 3;

/// Run the transfer over `session` while a ticker prints the rate each interval on `out` and `beside`
/// runs with it: the transfer completes, the other two loop forever, so the select ends them the moment
/// it does. A shared counter the transfer bumps and the ticker reads makes the rate print live rather
/// than only at the end.
async fn transfer<S: Session>(
    mode: Mode,
    limit: Limit,
    session: &S,
    beside: impl Future<Output = Infallible>,
    out: &mut impl Write,
) -> Result<SpeedReport, ProtocolError> {
    let progress = Progress::new();
    let ticker = report_over_time(progress.clone(), out);
    let test = Speedtest::new(mode, limit).tracking(progress).run(session);
    tokio::select! {
        report = test => report,
        never = ticker => match never {},
        never = beside => match never {},
    }
}

/// Print the rate over each [`REPORT_INTERVAL`] on `out` until cancelled: the bytes moved since the last
/// tick as a row. Never returns (its result is [`core::convert::Infallible`]); the caller races it
/// against the transfer and drops it when the run finishes, so the last partial interval is covered by
/// the result rows. The first row brings the blank that parts the rows from the title; a run shorter
/// than one interval has no rows, so only the result block's blank follows its title. A row that cannot
/// be written is dropped: the result rows after the run, on the same writer, report the failed write.
async fn report_over_time(progress: Progress, out: &mut impl Write) -> Infallible {
    let started = Instant::now();
    let mut ticker = tokio::time::interval(REPORT_INTERVAL);
    ticker.tick().await; // The first tick fires immediately; skip it so the first line is one interval in.
    let mut last_bytes = 0u64;
    let mut last_at = started;
    let mut blank = "\n";
    loop {
        ticker.tick().await;
        let now = Instant::now();
        let bytes = progress.bytes();
        let row = interval_row(
            now.duration_since(started),
            bytes - last_bytes,
            now.duration_since(last_at),
        );
        let _ = writeln!(out, "{blank}{row}");
        blank = "";
        last_bytes = bytes;
        last_at = now;
    }
}

/// One interval's row: the whole seconds since the run started, then the rate over the interval,
/// right-aligned so the eye compares down the column: `  1 s    12.6 MiB/s`.
fn interval_row(since: Duration, bytes: u64, over: Duration) -> String {
    // A tick lands a hair past its whole second, never a half second off it.
    let at = format!("{} s", since.as_secs_f64().round() as u64);
    format!("  {at:<4}{:>13}", per_second(bytes, over))
}

/// A rate, `bytes` moved over `over`, in the one human size per second: `12.6 MiB/s`. Zero if no time
/// elapsed.
fn per_second(bytes: u64, over: Duration) -> String {
    let secs = over.as_secs_f64();
    let rate = if secs > 0.0 { bytes as f64 / secs } else { 0.0 };
    // Rounded to whole bytes, far below the one decimal printed past a KiB.
    format!("{}/s", Size(rate.round() as u64))
}

/// The one line a `speed` refusal renders. After admission the typed code chooses the phrase, never the
/// detail prose: `WrongMethod` names the method the peer does not serve; `RateLimited` and `Busy` name the
/// bound that stopped the run, so a capped run never reads as a missing service (the render table in
/// `notes/design/typed-refusal-and-errors.md`). A new code breaks this match at compile time. A refusal
/// of the dial itself says it was reached and refused. The detail is the peer's text, so it prints last
/// as a peer cell, escaped and cut to the room the refusal's head leaves.
fn refusal_line(label: &str, refusal: &Refusal) -> String {
    let (words, detail) = match refusal {
        Refusal::Method { code, detail } => (
            match code {
                MethodRefusal::WrongMethod => format!("{label} does not serve `speed`: "),
                MethodRefusal::RateLimited => format!("{label} is rate limited: "),
                MethodRefusal::Busy => format!("{label} is busy: "),
            },
            detail.as_str().to_owned(),
        ),
        _ => (
            format!("{label}: reached, but refused: "),
            refusal.to_string(),
        ),
    };
    beside("error: ".len(), &words, &detail, "")
}

/// The line for a run that was reached and then broke: the error's cause chain, `outer: inner`, as a
/// report would print it. A cause can carry the peer's text (the reason it gave for closing), so the
/// chain is escaped and cut to the room its `error:` line leaves.
fn failed_line(error: &ProtocolError) -> String {
    peer_cell(&causes(error), head_room(""))
}

#[cfg(test)]
#[path = "speed_tests.rs"]
mod speed_tests;
