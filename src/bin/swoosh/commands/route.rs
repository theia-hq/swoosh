//! The path a dialing verb's streams take, its own bind or a running `swoosh serve`, for the lines an
//! outcome prints there: a verb's body is one on both paths, and each path words the same outcome its
//! own way only where the table of lines says so.

use bifrost::{NodeId, Refusal};
use swoosh::escape::{causes, head_room, peer_cell};
use swoosh::node_client::UidSocket;
use swoosh::peer::Machine;
use swoosh::peers::OpenError;
use swoosh::reach;
use swoosh::serve::control_codec::{OpenRefusal, PeerRefusal};
use swoosh::streams::{Ask, StreamSource, Unopened};
use swoosh::transport::Bound;

use crate::commands::connect::{ConnectionLost, Failure};
use crate::commands::machine;
use crate::commands::through_serve::{Busy, Dial, Skew, StandingEnded, ThisMachine, Unresponsive};

/// The path a run's streams take, for the lines an outcome prints: each path prints its own for the
/// same outcome.
pub enum Route<'a> {
    /// By own bind: what the run bound, for an unreachable machine's line, and the key it bound, for an
    /// ended standing's remedy.
    Own { bound: &'a Bound, this: NodeId },
    /// Through `serve`: the dial's lines, and its socket to ask whether `serve` went.
    Serve {
        dial: &'a Dial<'a>,
        socket: &'a UidSocket,
    },
}

/// What a listener does with a pipe whose open gave no stream.
pub enum Pipe {
    /// Every later pipe would meet it: the run ends. Its line is built once the loop has stopped
    /// ([`Route::ending`]), so a question it asks never races a pipe still in flight.
    Ends(Unopened),
    /// `serve` is there and confirmed stalled: the run ends with this line.
    Stalled(eyre::Report),
    /// That pipe alone: the warning's clause, if it has one, and the line for the log.
    Failed(Option<Failure>, eyre::Report),
}

impl Route<'_> {
    /// What `unopened`, a listener pipe's open, does to the run, the same table on both paths: an
    /// outcome every later open would repeat ends it ([`Unopened::ends_run`]), and so does a reply that
    /// never came from a `serve` a status then confirms stalled, since every later open would wait it
    /// out too. Anything else is that pipe's alone.
    pub async fn pipe(&self, unopened: Unopened, machine: &Machine) -> Pipe {
        if unopened.ends_run() {
            return Pipe::Ends(unopened);
        }
        let failure = Failure::of(&unopened);
        let line = self.line(unopened, machine).await;
        // By own bind no line is `Unresponsive`: only the resident's path asks whether it stalled.
        if line.is::<Unresponsive>() {
            Pipe::Stalled(line)
        } else {
            Pipe::Failed(failure, line)
        }
    }

    /// The line `unopened` prints for `machine`: by own bind, the cause chain as a transport's failure
    /// prints it; through `serve`, the routed verbs' line for it.
    pub async fn line(&self, unopened: Unopened, machine: &Machine) -> eyre::Report {
        let (bound, this) = match self {
            Self::Serve { dial, socket } => {
                let unattached = dial.unopened(unopened, socket).await;
                return dial.unattached(unattached, *socket).await;
            }
            Self::Own { bound, this } => (*bound, *this),
        };
        match unopened {
            Unopened::Refused(OpenRefusal::Peer(refusal)) => {
                peer_error(&bifrost::Error::Refused(Refusal::from(refusal)))
            }
            Unopened::Refused(OpenRefusal::StandingEnded) => StandingEnded(Some(this)).into(),
            Unopened::Refused(OpenRefusal::NotHere) => ThisMachine::of(machine).into(),
            Unopened::Refused(OpenRefusal::Busy) => Busy.into(),
            // Only a `serve` reports these; an own bind's dial that reached nothing is `Own(Unreachable)`.
            // Either way the line is the one every verb prints for a machine it did not reach.
            Unopened::Refused(OpenRefusal::Unreachable(_) | OpenRefusal::Timeout) => {
                reach::could_not_reach(machine, Some(bound))
            }
            Unopened::Refused(
                OpenRefusal::Broken(detail) | OpenRefusal::PeerUnreadable(detail),
            ) => peer_error(&bifrost::Error::Stream(detail.to_string().into())),
            Unopened::Own(error @ OpenError::Unreachable(_)) => {
                reach::open_failed(machine, error, bound)
            }
            Unopened::Own(error) => peer_error(&error),
            Unopened::Home(report) => peer_error(report.as_ref()),
            // The resident's own outcomes, which a run that bound its own never meets.
            Unopened::ServeError(reason) => eyre::eyre!("{}", peer_cell(&reason, head_room(""))),
            Unopened::Skew => Skew.into(),
            Unopened::Malformed(malformed) => malformed.into(),
            Unopened::ServeGone | Unopened::Control(_) => ConnectionLost.into(),
        }
    }

    /// The line a run ends with for `unopened`, which every later stream of `ask` would repeat. A
    /// machine's `NotAdmitted` is the dial refusal, after one of your devices is asked why through
    /// `source`, the path the refused stream took; anything else is [`line`](Self::line).
    pub async fn ending(
        &self,
        unopened: Unopened,
        source: &impl StreamSource,
        ask: &Ask,
        machine: &Machine,
    ) -> eyre::Report {
        match unopened {
            Unopened::Refused(OpenRefusal::Peer(PeerRefusal::NotAdmitted)) => {
                let diagnosis = reach::diagnose_through(
                    source,
                    machine,
                    &ask.service,
                    Option::clone(&ask.slip),
                )
                .await;
                machine::refused(machine, &ask.service, diagnosis)
            }
            other => self.line(other, machine).await,
        }
    }

    /// The error of a probe of `machine` that reached nothing: by own bind it carries the bind's reach
    /// hint; through `serve` no bind of this run's can be the cause.
    pub fn unreached(&self, machine: &Machine) -> eyre::Report {
        match self {
            Self::Own { bound, .. } => reach::could_not_reach(machine, Some(bound)),
            Self::Serve { .. } => reach::could_not_reach(machine, None),
        }
    }

    /// `serve`'s own line when it went, asked after a run broke; by own bind there is none to ask.
    pub async fn stopped(&self) -> Option<eyre::Report> {
        match self {
            Self::Own { .. } => None,
            Self::Serve { dial, socket } => dial.stopped(socket).await,
        }
    }

    /// `own`, the line a broken run prints, unless `serve` went under it: then `serve`'s.
    pub async fn cut_or(&self, own: eyre::Report) -> eyre::Report {
        match self {
            Self::Own { .. } => own,
            Self::Serve { dial, socket } => dial.cut_or(socket, own).await,
        }
    }
}

/// A failed stream or transfer as a line prints it: the cause chain, `outer: inner`, escaped and cut to
/// the room an `error:` line leaves. The chain can carry the peer's text (a refusal detail, the reason it
/// gave for closing), so it is escaped here, where it enters, and not on a skip line, which would escape
/// a path it names twice.
pub fn peer_error(error: &dyn core::error::Error) -> eyre::Report {
    eyre::eyre!("{}", peer_cell(&causes(error), head_room("")))
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod route_tests;
