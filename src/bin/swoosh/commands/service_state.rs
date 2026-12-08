//! The saved next-start configuration and one local resident observation.

use std::collections::BTreeSet;

use bifrost::NodeId;
use nauthy::Service;
use swoosh::home::{Home, HomeWrite, ProcessId, ResidentPresence, ServeLock};
use swoosh::identity;
use swoosh::names::Name;
use swoosh::node_client::{ControlClient, NodeClient as _};
use swoosh::serve::control_codec::{ControlError, DisabledList, LocalServiceSnapshot};
use swoosh::serve::{Reachable, ServedTarget, ServingError, Started};
use swoosh::serve_toml::{ServeToml, ServeTomlError};
use tightbeam::tunnel::ServiceCatalog;

use crate::commands::through_serve::{self, Found};

/// The refusal of a share from the running serve when this home holds no key to sign it with.
pub(crate) const NO_KEY: &str =
    "this home has no key\n  It cannot share from the swoosh serve running here.";

/// Choose the resident read before acquisition; detail limits must not restrict membership.
#[derive(Debug, Clone, Copy)]
pub(super) enum ReadMode {
    Membership,
    Detail,
}

/// One answering resident, never independently acquired targets and membership.
#[derive(Debug)]
pub(super) enum ResidentObservation {
    /// The bound catalog, the names its gate refuses, and how peers reach it, from one status reply.
    Membership(Option<(ServiceCatalog, DisabledList, Reachable)>),
    Detail(Option<LocalServiceSnapshot>),
}

/// Configured entries come first, in their order; bound names the file does not hold and off marks with no
/// service follow. The selected resident observation supplies membership or exact startup targets.
#[derive(Debug)]
pub(super) struct ServiceState {
    /// Retains the distinction between an absent list and an explicitly emptied one, and its targets.
    pub started: Started,
    /// The file's off marks, not the daemon's refused set, which also contains removed names.
    pub off: BTreeSet<String>,
    /// Only the selected mode's observation is retained.
    pub resident: ResidentObservation,
}

impl ServiceState {
    /// Read through the trusted, bounded file opener and the same-UID socket client, never a transport.
    pub async fn read(home: &Home, mode: ReadMode) -> Result<Self, ReadError> {
        let file = ServeToml::read(home)?;
        // TOML decoding alone does not establish complete definition validity. Saved text is validated
        // as written: a relative path means the directory a `serve` starts in, never this reader's, so
        // the reader's cwd is never read and a removed one cannot block it.
        let started = Started::bare(&file)?;
        let client = match ControlClient::resolve(home) {
            Ok(client) => Some(client),
            Err(ControlError::NoResident) => None,
            Err(error) => return Err(ReadError::Daemon(error)),
        };
        let resident = match mode {
            ReadMode::Membership => ResidentObservation::Membership(match client {
                Some(client) => match client.status().await {
                    Ok(status) => Some((status.menu.catalog, status.menu.disabled, status.reach)),
                    Err(ControlError::NoResident) => none_here(home).await?,
                    Err(error) => return Err(ReadError::Daemon(error)),
                },
                None => none_here(home).await?,
            }),
            ReadMode::Detail => ResidentObservation::Detail(match client {
                Some(client) => match client.local_service_detail().await {
                    Ok(snapshot) => Some(snapshot),
                    Err(ControlError::NoResident) => none_here(home).await?,
                    Err(error) => return Err(ReadError::Daemon(error)),
                },
                None => none_here(home).await?,
            }),
        };
        Ok(Self {
            started,
            off: file.off,
            resident,
        })
    }

    /// Only typed NoResident permits a down presentation.
    pub fn resident_present(&self) -> bool {
        match &self.resident {
            ResidentObservation::Membership(value) => value.is_some(),
            ResidentObservation::Detail(value) => value.is_some(),
        }
    }

    /// How peers reach the resident, from the same status reply as its membership; `None` when no resident
    /// answered, or the read was for detail.
    pub fn reach(&self) -> Option<&Reachable> {
        match &self.resident {
            ResidentObservation::Membership(value) => value.as_ref().map(|(_, _, reach)| reach),
            ResidentObservation::Detail(_) => None,
        }
    }

    /// Membership comes solely from the selected exchange.
    pub fn contains_bound(&self, name: &str) -> bool {
        match &self.resident {
            ResidentObservation::Membership(value) => value
                .as_ref()
                .is_some_and(|(catalog, ..)| catalog.entries().any(|entry| entry.name == name)),
            ResidentObservation::Detail(value) => value
                .as_ref()
                .is_some_and(|snapshot| snapshot.contains(name)),
        }
    }

    /// The service names the resident bound, once each, in its order. Only a stored name passes, so an
    /// internal route (dotted) or text that is no name never prints. Empty when no resident answered.
    pub fn bound_names(&self) -> Vec<&str> {
        let observed: Vec<&str> = match &self.resident {
            ResidentObservation::Membership(value) => value
                .iter()
                .flat_map(|(catalog, ..)| catalog.entries())
                .map(|entry| entry.name.as_str())
                .collect(),
            ResidentObservation::Detail(value) => value
                .iter()
                .flat_map(|snapshot| snapshot.pairs())
                .map(|pair| pair.name().as_str())
                .collect(),
        };
        let mut names: Vec<&str> = Vec::with_capacity(observed.len());
        for name in observed {
            if Name::stored(name).is_ok() && !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// Whether the resident's gate refuses `name` now. Removal and an unreadable file cause this as well as
    /// an off mark, so it is never read as off. A gate that cannot read its file refuses everything it bound.
    pub fn refusing(&self, name: &str) -> bool {
        match &self.resident {
            ResidentObservation::Membership(value) => {
                value
                    .as_ref()
                    .is_some_and(|(_, disabled, _)| match disabled {
                        DisabledList::Known(names) => names.iter().any(|held| held == name),
                        DisabledList::Unknown(_) => true,
                    })
            }
            ResidentObservation::Detail(value) => value
                .as_ref()
                .and_then(|snapshot| snapshot.get(name))
                .is_some_and(|pair| pair.refused()),
        }
    }
}

/// No answer on the control socket is not no `serve`: [`through_serve::serve`] asks `serve.lock`, and only
/// a free one reads as none here. A `serve` that answers by then is read as none this time, as a reader
/// that came a moment earlier would have.
async fn none_here<T>(home: &Home) -> Result<Option<T>, ReadError> {
    match through_serve::serve(home).await {
        Ok(Found::Absent | Found::Answering { .. }) => Ok(None),
        Err(report) => Err(ReadError::Unreached(report)),
    }
}

/// One parsed target retained through classification, signing and ledger construction.
pub(super) struct ShareTarget {
    /// Target retained through classification, signing and ledger construction.
    pub target: ServedTarget,
    /// Observations retained for issuer checks and availability output.
    pub basis: ShareBasis,
}

/// Checked acquisition basis, not a runtime-state reservation.
pub(super) enum ShareBasis {
    /// Complete attributed live detail supplied the target.
    Live {
        /// The selected home's local control client.
        client: ControlClient,
        /// Checked listener PID observed with the detail.
        pid: ProcessId,
        /// Whether detail reported this service refusing new admissions.
        refused: bool,
    },
    /// Checked absence and a free serve lock permitted saved/default selection.
    Next {
        /// Whether saved policy marked this service off.
        off: bool,
    },
}

impl ShareTarget {
    /// Resolve one target for service-form sharing. Complete live service details are authoritative, even
    /// when saved services differ or cannot be parsed. A missing live service or failed live-detail read
    /// never falls back to saved services.
    ///
    /// Use valid saved services only when initial acquisition reports no resident and the selected home's
    /// serve-lock probe reports free. An absent saved list uses the defaults; an explicitly empty list stays
    /// empty. An unknown saved name does not construct a service. A disabled service retains its target;
    /// sharing does not enable it. A saved relative path is refused there: only a start anchors it.
    pub async fn read(home: &Home, service: &Service) -> eyre::Result<Self> {
        let initial = match ControlClient::resolve(home) {
            Ok(client) => client
                .local_service_detail_attributed()
                .await
                .map(|(snapshot, pid)| (client, snapshot, pid)),
            Err(error) => Err(error),
        };
        Self::from_initial(home, service, initial).await
    }

    /// Keep the initial exchange distinct: no later status or identity failure can select Next.
    pub(super) async fn from_initial(
        home: &Home,
        service: &Service,
        initial: Result<(ControlClient, LocalServiceSnapshot, ProcessId), ControlError>,
    ) -> eyre::Result<Self> {
        match initial {
            Ok((client, snapshot, pid)) => {
                let pair = snapshot
                    .get(service.as_str())
                    .ok_or_else(|| eyre::eyre!("swoosh serve here does not list that service"))?;
                Ok(Self {
                    target: pair.target().as_str().parse()?,
                    basis: ShareBasis::Live {
                        client,
                        pid,
                        refused: pair.refused(),
                    },
                })
            }
            Err(ControlError::NoResident) => {
                if home.resident_presence().await? != ResidentPresence::Free {
                    eyre::bail!("cannot confirm that no swoosh serve is running for this home");
                }
                let file = ServeToml::read(home)?;
                let started = Started::bare(&file)?;
                // A relative path has no directory until a start anchors it at its own cwd, so no link
                // can name what it will serve; refused before any key, link or ledger row exists.
                if started.is_relative(service.as_str()) {
                    eyre::bail!(
                        "saved service {service} has a relative path, so it has no directory until swoosh serve starts\n  Start serving, then share:\n    swoosh serve"
                    );
                }
                let entries = started.entries();
                let target = entries
                    .iter()
                    .find_map(|entry| {
                        let (name, target) = entry.split_once('=')?;
                        (name == service.as_str()).then_some(target)
                    })
                    .ok_or_else(|| eyre::eyre!("saved services do not list that service"))?;
                Ok(Self {
                    target: target.parse()?,
                    basis: ShareBasis::Next {
                        off: file.off.contains(service.as_str()),
                    },
                })
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Require live detail and status to report the same checked listener PID.
    ///
    /// Reading a plain stored identity may materialize secret bytes; this is not a secret-free check.
    pub async fn issuer(&self, home: &Home) -> eyre::Result<Option<NodeId>> {
        let ShareBasis::Live { client, pid, .. } = &self.basis else {
            return Ok(None);
        };
        let (status, observed) = client.status_attributed().await?;
        if observed != *pid {
            eyre::bail!("swoosh serve here changed while this ran");
        }
        let key = Self::stored_key(home)?.ok_or_else(|| eyre::eyre!(NO_KEY))?;
        Self::same_identity(key, status.node_id)?;
        Ok(Some(key))
    }

    /// Load without provisioning on the live path; only a valid next-start share permits first use. A key made
    /// is handed back beside it, for the caller to say before it checks the key with [`signs_as`](Self::signs_as).
    pub async fn secret(&self, home: &Home) -> eyre::Result<identity::Resolved> {
        Ok(match &self.basis {
            ShareBasis::Live { .. } => identity::Resolved {
                secret: identity::load(home)
                    .await?
                    .ok_or_else(|| eyre::eyre!(NO_KEY))?,
                made: None,
            },
            ShareBasis::Next { .. } => {
                identity::resolve(identity::Identity::Persisted, home).await?
            }
        })
    }

    /// Refuse a `secret` that is not the key the running node reported, where it reported one.
    pub fn signs_as(secret: &identity::Secret, issuer: Option<NodeId>) -> eyre::Result<()> {
        match issuer {
            Some(issuer) => Self::same_identity(secret.node_id(), issuer),
            None => Ok(()),
        }
    }

    /// Recheck the disk identity and recorded live PID under the home write lock before appending the record.
    /// These rechecks do not create an atomic snapshot across files and sockets.
    pub fn recheck(&self, _guard: &HomeWrite, home: &Home, issuer: NodeId) -> eyre::Result<()> {
        if Self::stored_key(home)? != Some(issuer) {
            eyre::bail!("this home's key changed or is missing, so the share was not finished");
        }
        if let ShareBasis::Live { pid, .. } = &self.basis
            && ServeLock::checked_pid(home)? != *pid
        {
            eyre::bail!("swoosh serve here changed while this ran");
        }
        Ok(())
    }

    fn stored_key(home: &Home) -> eyre::Result<Option<NodeId>> {
        let file = swoosh::key_file::KeyFile::machine(home);
        file.load()?
            .as_ref()
            .map(|stored| identity::key_of(&file, stored))
            .transpose()
            .map_err(Into::into)
    }

    fn same_identity(actual: NodeId, expected: NodeId) -> eyre::Result<()> {
        if actual != expected {
            eyre::bail!("the key of the swoosh serve running here is not this home's key");
        }
        Ok(())
    }
}

/// File refusal, semantic list refusal, and daemon failure must not become an absent resident.
#[derive(Debug, thiserror::Error)]
pub(super) enum ReadError {
    /// The local file could not be read or decoded.
    #[error(transparent)]
    File(#[from] ServeTomlError),
    /// Its entries are not one list a bare start can use.
    #[error(transparent)]
    List(#[from] ServingError),
    /// A resident path exists but could not be trusted or queried.
    #[error(transparent)]
    Daemon(ControlError),
    /// Nothing answered and `serve.lock` is held, or could not be read: the finder's line.
    #[error("{0}")]
    Unreached(eyre::Report),
}
