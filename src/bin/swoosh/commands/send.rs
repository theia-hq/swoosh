//! `swoosh send <path>... <machine>`: PUSH a file or directory to a machine.
//!
//! The sender-initiates half of file transfer: you dial a waiting receiver (a node serving `recv:`), open
//! one stream per file, and drive [`transfer::wire`]'s [`Transfer`](transfer::wire::Transfer) directly,
//! the same wire `swoosh serve recv=recv:` receives with. A directory expands to every file under it, and
//! files pipeline over concurrent streams (capped so one connection is not flooded); a file that cannot be
//! read is skipped and reported, not fatal, so a courier sends what it can.
//!
//! The `recv:` service is family-gated like `ping`/`speed`, so send presents the same
//! membership badge (or the link typed as the peer) to prove membership before the receiver admits a
//! stream. The sender hashes each file with BLAKE3 and the receiver re-hashes as bytes arrive, which
//! catches a fault on the way and a file that changed while it was sent. It stops no lying sender, who
//! names the root of whatever it sends: who sent the bytes is the gate's proof, and the receiver's line
//! names that key.

use core::cell::Cell;
use core::future::poll_fn;
use core::task::Poll;
use std::io;
use std::path::{Path, PathBuf};

use bifrost::NodeId;
use clap::Args;
use eyre::WrapErr as _;
use futures::StreamExt as _;
use futures::stream::FuturesUnordered;
use nauthy::Service;
use swoosh::escape::{
    DETAIL_ROOM, EscapedPath, LINE_WIDTH, PEER_FLOOR, columns, error_head, escaped_reason_row,
    log_causes, peer_cell, room,
};
use swoosh::learn::Admitted;
use swoosh::peer::{Machine, Peer};
use swoosh::peers::Hints;
use swoosh::serve::control_codec::OpenLane;
use swoosh::size::Size;
use swoosh::streams::{Ask, StreamSource, Unopened};
use swoosh::transport::ReachArgs;
use swoosh::unbound::Unbound;
use transfer::wire::{Blob, Transfer};

use crate::commands::machine;
use crate::commands::route::{Route, peer_error};
use crate::commands::through_serve::{ServeStopped, Unresponsive};
use crate::screen::{self, Paint};

/// The service name a receiver publishes and `swoosh send` reaches: a peer serving `recv:` receives,
/// `swoosh send` pushes.
///
/// Taken FROM the table that knows a bare `swoosh serve` does not bind it (a receive service's sink
/// directory is the operator's to name, so there is no default to inherit).
pub const RECV_SERVICE: &str = Unbound::RECV.name();

/// Files send concurrently over separate streams, capped so one connection is not flooded. Matches iris's
/// pipeline depth; a receiver's exposer accepts these streams concurrently too, so both sides fan out.
pub(crate) const MAX_INFLIGHT: usize = 16;

/// Push a file or directory to a peer, addressed by their public key.
#[derive(Debug, Args)]
pub struct SendCmd {
    /// The files or directories to push.
    #[arg(required = true, value_name = "path")]
    pub paths: Vec<PathBuf>,
    #[arg(value_name = "machine", help = machine::HELP)]
    pub peer: Peer,
    /// the peer's file-receiving service
    // Hidden, with no variable: each verb's default differs, so one variable would retarget three verbs.
    #[arg(long, value_name = "service", default_value = RECV_SERVICE, value_parser = swoosh::names::service, hide = true)]
    pub service: Service,
    #[command(flatten)]
    pub reach: ReachArgs,
}

impl swoosh::reaching::Reaching for SendCmd {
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
    /// `send` pushes to the peer's family-gated `recv:` service, so it presents the member badge rooted
    /// at the dialing key. `Family` fuses the identity to `PersistedIfPresent`. A self-addressing
    /// `swoosh:` link-as-peer is threaded INTO the credential so the ONE resolver owns both slots (so a
    /// signet-bound link-as-peer computes its slot-2 badge there).
    ///
    /// An `anyone` link typed as the peer presents alone, under a throwaway key (`Credential::dialing`).
    fn bind_role(&self) -> swoosh::reaching::BindRole {
        swoosh::reaching::BindRole::Dialing(self.credential())
    }
}

/// The lane `send`'s file streams ride: a fan-out of long transfers, so a slow one never holds the Main
/// session the run's exchanges ride past its open deadline.
const SEND_LANE: OpenLane = OpenLane::Bulk;

impl SendCmd {
    /// What this run dials as: the one value that picks its bind and what each of its streams presents.
    pub(crate) fn credential(&self) -> swoosh::credential::Credential {
        swoosh::credential::Credential::dialing(&self.peer, self.service.as_str())
    }

    /// Refuse the first named path that cannot be read, before anything is dialed or bound, so a run that
    /// would send nothing of it never reaches the machine. A regular file must open; anything else must
    /// list as a directory, as the walk reads it, so a FIFO is refused rather than waited on. A path that is
    /// there keeps the system's error as its cause, so the line says why in swoosh's words
    /// (`could not read a.txt: permission denied`) and the log has the rest.
    ///
    /// # Errors
    ///
    /// The first path that is not there, or that is there and cannot be read.
    pub async fn check_paths(&self) -> eyre::Result<()> {
        for path in &self.paths {
            let read = match tokio::fs::metadata(path).await {
                Ok(meta) if meta.is_file() => tokio::fs::File::open(path).await.map(drop),
                Ok(_) => tokio::fs::read_dir(path).await.map(drop),
                Err(error) => Err(error),
            };
            let Err(error) = read else {
                continue;
            };
            tracing::debug!(%error, path = %EscapedPath(path), "a path to send could not be read");
            return Err(if error.kind() == io::ErrorKind::NotFound {
                eyre::eyre!("no such path: {}", EscapedPath(path))
            } else {
                eyre::Report::new(error).wrap_err(format!("could not read {}", EscapedPath(path)))
            });
        }
        Ok(())
    }

    /// Each file's Open to `machine`, on both paths. It carries no addresses: by own bind the typed ones
    /// reach the run's dials through its discovery, and through `serve` the source fills them in.
    fn ask(&self, machine: &Machine) -> Ask {
        Ask {
            peer: machine.key(),
            hints: Hints::NONE,
            service: self.service.clone(),
            lane: SEND_LANE,
            slip: self.peer.self_present(),
        }
    }

    /// Send on either path as `route` words it, each file one stream from `source`, printing on `err`.
    /// It is handed no stdout: a result is a line for the person, and nothing of a run lands in a pipe.
    /// The first admitted file gives `admitted` its question, asked through `source`. `sent` is set once
    /// a file prints `Sent`, so a line for `serve` stopping after the run can say what is left.
    ///
    /// # Errors
    ///
    /// The run's line, or how many files could not be sent.
    pub async fn send<'s, S: StreamSource + Copy + 's>(
        &self,
        source: S,
        route: &Route<'_>,
        machine: &Machine,
        admitted: Admitted<'s>,
        sent: &Cell<bool>,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        self.run_send(
            source,
            route,
            machine,
            self.ask(machine),
            admitted,
            sent,
            err,
        )
        .await
    }

    /// Push every named file to `machine`, each over its own stream from `source` as `ask` asks for it,
    /// expanding directories first, and printing on `err`. Up to [`MAX_INFLIGHT`] files go at
    /// once. A file that cannot be read, or whose stream alone fails, is skipped and reported; the run
    /// ends non-zero if any was. An outcome every later stream would repeat ends the run with its one
    /// line, never a `skip` per file: for `NotAdmitted`, after asking the machine why, and for a `serve`
    /// confirmed stalled, whose stall every file would meet. A transfer cut after its stream attached
    /// ends the run on `serve`'s line when `serve` went under it, and is that file's skip otherwise.
    /// The first admitted stream gives `admitted` its question, asked through `source`. `sent` is set at each
    /// `Sent` line; a run that ends on `serve` stopping after one says not to send those files again.
    #[expect(
        clippy::too_many_arguments,
        reason = "the run's writer and what it sent ride beside its source and ask"
    )]
    async fn run_send<'s, S: StreamSource + Copy + 's>(
        &self,
        source: S,
        route: &Route<'_>,
        machine: &Machine,
        ask: Ask,
        admitted: Admitted<'s>,
        sent: &Cell<bool>,
        err: &mut impl Paint,
    ) -> eyre::Result<()> {
        // Expand directories, then pipeline up to MAX_INFLIGHT files over concurrent streams.
        let mut files = Vec::new();
        let mut failures = 0usize;
        for path in &self.paths {
            match collect_files(path).await {
                Ok(collected) => files.extend(collected),
                Err(error) => {
                    log_causes(&error);
                    // Named as a file is: escaped, and cut to the room the head leaves it.
                    let name = path.to_string_lossy();
                    writeln!(err, "{}", skip_line(&name, &error_head(&error)))?;
                    failures += 1;
                }
            }
        }

        // The machine as the `Sent` line names it: this home's name for it, else its whole key.
        let to = machine
            .name()
            .map_or_else(|| machine.key().to_string(), ToString::to_string);

        // A `Cell`: the file streams open through a shared borrow on one task, and whichever is admitted
        // first takes the signal.
        let admitted = Cell::new(Some(admitted));
        let first = First {
            admitted: &admitted,
            admitted_any: Cell::new(false),
            opening: Cell::new(false),
            source,
            key: machine.key(),
        };
        let mut pending = files.into_iter();
        let mut sending = FuturesUnordered::new();
        for _ in 0..MAX_INFLIGHT {
            match pending.next() {
                Some((name, path)) => sending.push(send_one(&first, &ask, name, path)),
                None => break,
            }
        }
        // The waiting line's second starts when a file begins its open, never while files only hash, and
        // the line shows until a file stream of this run opens, or a file ends before any does, so the line
        // that file prints comes after the erase.
        let mut ended_first = match until(&mut sending, &first.opening).await {
            Some(ended) => Some(ended),
            None => {
                let opened = until(&mut sending, &first.admitted_any);
                screen::waiting(&machine::named(machine), err.at_terminal(), err, opened).await
            }
        };
        while let Some(result) = match ended_first.take() {
            Some(result) => Some(result),
            None => sending.next().await,
        } {
            match result {
                Ok((name, len)) => {
                    writeln!(err, "{}", sent_line(&name, Size(len), &to))?;
                    sent.set(true);
                }
                // No later file would be admitted: the run ends here with one line, and the files still
                // in flight are dropped.
                Err((_, Unsent::Unopened(unopened))) if first.ends(&unopened) => {
                    drop(sending);
                    let line = route.ending(unopened, &source, &ask, machine).await;
                    return Err(left_unsent(line, sent));
                }
                Err((name, Unsent::Unopened(unopened))) => {
                    let line = route.line(unopened, machine).await;
                    // A stalled `serve` stalls every file: the run ends with its line, once.
                    if line.is::<Unresponsive>() {
                        drop(sending);
                        return Err(line);
                    }
                    writeln!(err, "{}", skip_line(&name, &format!("{line:#}")))?;
                    failures += 1;
                }
                // `serve` going cuts every stream it carries, so the run ends with its line once; a cut
                // it answers through is the file's own, and the run goes on. Asked before the files in
                // flight are dropped: a live `serve` answers at once, and by own bind nothing is asked.
                Err((name, Unsent::Cut(error))) => {
                    if let Some(line) = route.stopped().await {
                        drop(sending);
                        return Err(left_unsent(line, sent));
                    }
                    writeln!(err, "{}", skip_line(&name, &format!("{error:#}")))?;
                    failures += 1;
                }
                // This machine's own failure: its head and kind on the line, its causes to the log.
                Err((name, Unsent::Failed(error))) => {
                    log_causes(&error);
                    writeln!(err, "{}", skip_line(&name, &error_head(&error)))?;
                    failures += 1;
                }
            }
            if let Some((name, path)) = pending.next() {
                sending.push(send_one(&first, &ask, name, path));
            }
        }

        match failures {
            0 => Ok(()),
            // The count holds unreadable paths and failed files alike, so it names no total.
            1 => Err(Unsent::line("1 item could not be sent", sent)),
            n => Err(Unsent::line(&format!("{n} items could not be sent"), sent)),
        }
    }
}

/// The line for a file that was sent: `Sent photo.bin (28.6 MiB) to me/nas.` The name is the file's as
/// found, which whoever made the directory chose, so it is a cell cut to the room the rest of the line
/// leaves, and never under [`PEER_FLOOR`]: past the edge only swoosh's own words can wrap.
fn sent_line(name: &str, size: Size, to: &str) -> String {
    let rest = format!(" ({size}) to {to}.");
    let room = room("Sent ".len() + columns(&rest)).max(PEER_FLOOR);
    format!("Sent {}{rest}", peer_cell(name, room))
}

/// The head of a line for a path or file that was not sent, before its name.
const SKIPPED: &str = "warning: did not send ";

/// The line for a file that was not sent: `warning: did not send <name>: <reason>`. The name is cut as a
/// cell, its cap counting the whole head, and the reason, already escaped and cut where it entered, stays
/// beside it when its first line fits, else takes a detail line of its own labelled `reason`, so neither
/// can wrap onto a line that reads as a row, and a peer's words never stand alone where swoosh's own
/// sentence would.
fn skip_line(name: &str, reason: &str) -> String {
    let cap = DETAIL_ROOM - SKIPPED.len() - ":".len();
    let head = format!("{SKIPPED}{}:", peer_cell(name, cap));
    let first = reason.lines().next().unwrap_or_default();
    if columns(&head) + " ".len() + columns(first) < LINE_WIDTH {
        format!("{head} {reason}")
    } else {
        format!("{head}\n{}", escaped_reason_row(reason))
    }
}

/// `line`, a run's ending met by a file left unsent: `serve` stopping says, after a `sent` line, to leave
/// the sent files out of the rerun, since a bare rerun would send them again. Any other line is unchanged.
fn left_unsent(line: eyre::Report, sent: &Cell<bool>) -> eyre::Report {
    match line.downcast::<ServeStopped>() {
        Ok(stopped) if sent.get() => stopped.after_sent().into(),
        Ok(stopped) => stopped.into(),
        Err(line) => line,
    }
}

/// What a run holds to hand over its root question once a file stream is admitted: the signal, taken
/// by the first, and the source and key the question asks through. It also knows whether any file was
/// admitted, which decides what a machine not reached means.
struct First<'a, 's, S> {
    admitted: &'a Cell<Option<Admitted<'s>>>,
    /// Whether a file stream of this run was admitted. Apart from the signal, which the question takes
    /// and so cannot be read in place.
    // A `Cell`: the file streams open through a shared borrow on one task.
    admitted_any: Cell<bool>,
    /// Whether a file of this run began its open to the machine, after its hash: the waiting line's start.
    opening: Cell<bool>,
    source: S,
    key: NodeId,
}

impl<'s, S: StreamSource + Copy + 's> First<'_, 's, S> {
    /// Whether `unopened` ends this run: an outcome every later open repeats (the shared table), one this
    /// run's fixed ask and home repeat, or a machine not reached before any file was admitted.
    ///
    /// The home and a resident's Error reply belong to the run's fixed inputs: every Error reply an
    /// unobserved Open can get (a home it cannot read, a request it cannot decode) repeats for this ask,
    /// and a passing fault comes back as a typed refusal or no reply at all. A machine not reached before
    /// any admission is a fact about the machine, so every file would repeat it; after one, the path
    /// dropped, and the next file redials.
    fn ends(&self, unopened: &Unopened) -> bool {
        unopened.ends_run()
            || matches!(unopened, Unopened::Home(_) | Unopened::ServeError(_))
            || (unopened.unreached() && !self.admitted_any.get())
    }

    /// A file stream was admitted: the first gives the signal, so the question is asked from now, and
    /// never ahead of it.
    fn admitted(&self) {
        self.admitted_any.set(true);
        let Some(admitted) = self.admitted.take() else {
            return;
        };
        admitted.asked_through(self.source, self.key);
    }
}

/// The next file of `sending` to end, or `None` once `flag` is set or no file is left. A file sets `flag`
/// inside its own poll, so it is read after each poll of the files; their wakers are the files' own.
fn until<'a, F: Future>(
    sending: &'a mut FuturesUnordered<F>,
    flag: &'a Cell<bool>,
) -> impl Future<Output = Option<F::Output>> + 'a {
    poll_fn(move |cx| match sending.poll_next_unpin(cx) {
        Poll::Pending if flag.get() => Poll::Ready(None),
        polled => polled,
    })
}

/// Why one file was not sent: its stream was not opened, kept typed for the run to sort; its transfer
/// broke after the stream attached, which `serve` stopping under it does; or it failed some other way.
/// Each failure carries its line.
enum Unsent {
    Unopened(Unopened),
    /// The transfer broke after the open: the run asks whether `serve` went before it skips the file.
    Cut(eyre::Report),
    Failed(eyre::Report),
}

impl Unsent {
    /// The run's last line when some items were not sent, `head` its count. Under it, once a `Sent` line
    /// printed, that the rest went, so the `skip` lines above read as the whole of what did not.
    fn line(head: &str, sent: &Cell<bool>) -> eyre::Report {
        if sent.get() {
            eyre::eyre!("{head}\n  The others were sent.")
        } else {
            eyre::eyre!("{head}")
        }
    }
}

/// Push one file over its own admitted stream, opened through `first`'s source as `ask` asks: hash it,
/// open the stream, and drive the transfer, naming the file by its relative name so the receiver saves
/// it under that name. The file's name and length once it is sent, else its name and why not, so the
/// skip line names the file.
async fn send_one<'s, S: StreamSource + Copy + 's>(
    first: &First<'_, 's, S>,
    ask: &Ask,
    name: String,
    path: PathBuf,
) -> Result<(String, u64), (String, Unsent)> {
    match send_named(first, ask, &name, &path).await {
        Ok(len) => Ok((name, len)),
        Err(unsent) => Err((name, unsent)),
    }
}

/// [`send_one`]'s body: the file's length once it is sent.
async fn send_named<'s, S: StreamSource + Copy + 's>(
    first: &First<'_, 's, S>,
    ask: &Ask,
    name: &str,
    path: &Path,
) -> Result<u64, Unsent> {
    let blob = {
        let mut file = tokio::fs::File::open(path)
            .await
            .wrap_err("could not open it")
            .map_err(Unsent::Failed)?;
        Blob::hash(&mut file)
            .await
            .wrap_err("could not read it")
            .map_err(Unsent::Failed)?
    };

    first.opening.set(true);
    let opened = first.source.open(ask).await.map_err(Unsent::Unopened)?;
    first.admitted();
    let mut source = tokio::fs::File::open(path)
        .await
        .wrap_err("could not open it")
        .map_err(Unsent::Failed)?;
    Transfer::new(opened.write, opened.read)
        .send(name.as_bytes(), &blob, &mut source)
        .await
        .map_err(|error| Unsent::Cut(peer_error(&error)))?;
    Ok(blob.len())
}

/// Render a path for a line or an error context through the shared escaper, as the `sent` line renders
/// a file's name. Every path this verb prints or wraps comes through here, including the paths inside an
/// error context: the skip line renders its own prefix escaped and then prints the error's head, so a
/// context built with a raw `Path::display` would leak the newline or ESC the prefix just escaped.
fn render_path(path: &Path) -> String {
    EscapedPath(path).to_string()
}

/// Collect `(relative name, path)` pairs to send: a file yields itself; a directory yields every file
/// under it, named by its path relative to the directory's parent (so the directory name is kept). Ported
/// from iris.
async fn collect_files(root: &Path) -> eyre::Result<Vec<(String, PathBuf)>> {
    let meta = tokio::fs::metadata(root)
        .await
        .wrap_err("could not check it")?;

    if meta.is_file() {
        let name = file_name(root)?;
        return Ok(vec![(name, root.to_path_buf())]);
    }

    let base = root.parent().unwrap_or(root);
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        // One line for every step of reading a directory: the person's act is the same whichever failed.
        let unreadable = || format!("could not read directory {}", render_path(&dir));
        let mut entries = tokio::fs::read_dir(&dir).await.wrap_err_with(unreadable)?;
        while let Some(entry) = entries.next_entry().await.wrap_err_with(unreadable)? {
            let path = entry.path();
            let file_type = entry.file_type().await.wrap_err_with(unreadable)?;
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                let relative = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((relative, path));
            }
        }
    }
    Ok(files)
}

/// The file's own name, for a single-file push. A path with no final component (`.`/`..`/`/`) is a hard
/// error rather than a silent misname.
fn file_name(path: &Path) -> eyre::Result<String> {
    path.file_name()
        .and_then(|component| component.to_str())
        .map(str::to_owned)
        .ok_or_else(|| eyre::eyre!("path has no file name: {}", render_path(path)))
}

#[cfg(test)]
#[path = "send_tests.rs"]
mod send_tests;
