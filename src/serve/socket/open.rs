//! The Open request body and its two replies, Attached and OpenRefusal.
//!
//! Open asks the resident for one admitted stream to a peer. Its body is the only request body that
//! may exceed the frame ceiling, because a slip is a whole link. Every bound below is a structural
//! byte count checked before a byte is turned into a typed value, so a hostile body costs a bounded
//! scan and owns nothing until the whole grammar holds.

use core::fmt::{self, Write as _};
use core::net::SocketAddr;
use core::time::Duration;

use bifrost::{ConnInfo, NodeId, Path, Refusal, RefusalDetail, Relay};
use nauthy::{Link, Service};
use tokio::io;

use super::path::{BadRef, Observation, PathRef};
use super::{ControlError, MAX_FRAME, local_detail};
use crate::credential::LinkExt as _;
use crate::peers::{Hints, HintsError};

/// The largest body request 4 (Open) may declare. Every other request and every reply keeps
/// [`MAX_FRAME`]. Declaring more than the grammar can use buys nothing: the decoder requires exact
/// consumption, so the extra room is never padding.
pub const MAX_OPEN_REQUEST: usize = 16 * 1024;

/// At most this many dial hints ride one Open: the most one open may hand its dial.
const MAX_HINTS: usize = Hints::MAX;
/// A hint's text length. The longest `SocketAddr` text (a scoped IPv6 address with a port) is 58 bytes.
const MAX_HINT_LEN: usize = 64;
/// A service name's length, the same bound the service grammar holds.
const MAX_SERVICE_LEN: usize = 128;
/// A slip's text length: a whole link, whose token can run past 13,000 characters.
const MAX_SLIP_LEN: usize = 14_336;

/// The smallest Open body: a peer, no hints, a one-byte service, a lane, no slip, the observation byte.
const MIN_OPEN_BODY: usize = 32 + 1 + (1 + 1) + 1 + 1 + 1;
/// The largest Open body the grammar can spell, every field at its bound.
const MAX_OPEN_BODY: usize = 32
    + 1
    + MAX_HINTS * (1 + MAX_HINT_LEN)
    + (1 + MAX_SERVICE_LEN)
    + 1
    + 1
    + (2 + MAX_SLIP_LEN)
    + 1;

// The declared cap must hold the whole grammar, and the arithmetic is pinned to the published sizes so
// a moved bound is a compile error here rather than a silently wider body.
const _: () = assert!(MIN_OPEN_BODY == 38 && MAX_OPEN_BODY == 15_543);
const _: () = assert!(MAX_OPEN_BODY <= MAX_OPEN_REQUEST && MAX_FRAME < MAX_OPEN_REQUEST);

/// A relay URL's length inside a path report.
const MAX_RELAY_URL: usize = 1024;
/// A remote address's text length inside a path report.
const MAX_REMOTE: usize = 256;
/// The largest path report: class, the longest relay URL, a round trip, the longest remote address.
pub(super) const MAX_CONN_INFO: usize = 1 + (2 + MAX_RELAY_URL) + (1 + 8) + (1 + 2 + MAX_REMOTE);
/// The largest Attached body: reference presence, a path reference, a path report.
pub(super) const MAX_ATTACHED: usize = 1 + PathRef::LEN + MAX_CONN_INFO;
/// The largest OpenRefusal body: an outer class, a nested peer class, and the longest detail.
pub(super) const MAX_OPEN_REFUSAL: usize = 1 + 1 + 2 + RefusalDetail::MAX_LEN;
/// The largest Error body an Open reader accepts: a length and at most 256 reason bytes.
pub(super) const MAX_OPEN_ERROR: usize = 2 + 256;

const _: () = assert!(MAX_CONN_INFO == 1295 && MAX_ATTACHED == 1320 && MAX_OPEN_REFUSAL == 1028);
const _: () = assert!(MAX_ATTACHED <= MAX_FRAME && MAX_OPEN_REFUSAL <= MAX_FRAME);

/// The lane an Open rides at the resident, as the wire names it.
///
/// A wire form of its own rather than [`crate::peers::Lane`]: the wire carries Isolated, which is a
/// connection and never a held lane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenLane {
    /// The peer's held session for ordinary service use.
    Main,
    /// The peer's held fan-out session.
    Bulk,
    /// A connection of its own, never held.
    Isolated,
}

impl OpenLane {
    const fn byte(self) -> u8 {
        match self {
            Self::Main => 0,
            Self::Bulk => 1,
            Self::Isolated => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Main),
            1 => Some(Self::Bulk),
            2 => Some(Self::Isolated),
            _ => None,
        }
    }
}

/// Why an Open body was refused: which field broke the grammar, and never its bytes.
///
/// Payload-free on purpose: the body carries hints and a slip, and no diagnostic may echo either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MalformedOpen {
    /// The body ended inside a field.
    #[error("open request is truncated")]
    Truncated,
    /// The peer bytes are not a key bifrost can dial.
    #[error("open request machine is not a valid key")]
    Peer,
    /// More than 16 hints.
    #[error("open request has too many hints")]
    HintCount,
    /// A hint that can never be a peer's address: unspecified, multicast, limited broadcast or port 0.
    #[error("open request hint cannot be a machine's address")]
    HintUnusable,
    /// A hint's length is zero or over 64 bytes.
    #[error("open request hint length is out of bounds")]
    HintLength,
    /// A hint is not a socket address.
    #[error("open request hint is not a socket address")]
    Hint,
    /// The service's length is zero or over 128 bytes.
    #[error("open request service length is out of bounds")]
    ServiceLength,
    /// The service is not a service name.
    #[error("open request service is not a service name")]
    Service,
    /// The lane byte names no lane.
    #[error("open request lane is unknown")]
    Lane,
    /// The slip presence byte is neither 0 nor 1.
    #[error("open request slip presence is invalid")]
    SlipPresence,
    /// A present slip's length is zero or over 14336 bytes.
    #[error("open request slip length is out of bounds")]
    SlipLength,
    /// The slip is not a link.
    #[error("open request slip is not a link")]
    Slip,
    /// The slip addresses a node other than the peer, or none bifrost can dial.
    #[error("open request link does not address its machine")]
    SlipPeer,
    /// The observation byte is neither 0 nor 1.
    #[error("open request observation mode is unsupported")]
    Observation,
    /// Bytes follow the observation byte.
    #[error("open request has trailing bytes")]
    Trailing,
}

/// An Open request body: reach `peer`'s `service` on `lane`, presenting `slip` when there is one, and
/// asking for a reference to the connection when observed.
///
/// Built only through [`new`](Self::new) or [`decode`](Self::decode), so a value always encodes.
/// Hints keep their order and duplicates; they are addresses, never names to resolve, held as
/// [`Hints`] holds them. Not `Clone`:
/// one request owns its slip, and a copy would be a second credential body to account for.
///
/// Decoded bytes need not re-encode to the same bytes: a hint is parsed into an address and rendered
/// afresh, never kept as the text that arrived, so two spellings of one address encode as one.
pub struct OpenRequest {
    peer: NodeId,
    hints: Hints,
    service: Service,
    lane: OpenLane,
    slip: Option<Link>,
    observation: Observation,
}

impl OpenRequest {
    /// An unobserved Open for `service` at `peer`.
    ///
    /// # Errors
    ///
    /// [`MalformedOpen::SlipPeer`] for a slip that does not address `peer`, so a request the resident
    /// would refuse is never built. The hint count needs no check here: [`Hints`] holds at most 16. A
    /// slip's length needs none either: a parsed link's token is held to 13,200 bytes, so its text
    /// always fits the slip field.
    pub fn new(
        peer: NodeId,
        hints: Hints,
        service: Service,
        lane: OpenLane,
        slip: Option<Link>,
    ) -> Result<Self, MalformedOpen> {
        Self::slip_addresses(peer, slip.as_ref())?;
        Ok(Self {
            peer,
            hints,
            service,
            lane,
            slip,
            observation: Observation::Unobserved,
        })
    }

    /// The same Open, asking for a reference to the connection it attaches to.
    #[must_use]
    pub fn observed(self) -> Self {
        Self {
            observation: Observation::Observed,
            ..self
        }
    }

    /// Whether the Open asks for a reference to its connection.
    pub fn observation(&self) -> Observation {
        self.observation
    }

    /// The peer to reach.
    pub fn peer(&self) -> NodeId {
        self.peer
    }

    /// The dial hints, in the order the caller gave them.
    pub fn hints(&self) -> &Hints {
        &self.hints
    }

    /// The service to open.
    pub fn service(&self) -> &Service {
        &self.service
    }

    /// The lane to ride.
    pub fn lane(&self) -> OpenLane {
        self.lane
    }

    /// The link presented for this stream only, when the caller typed the peer as one.
    pub fn slip(&self) -> Option<&Link> {
        self.slip.as_ref()
    }

    /// The slip by value, ending the request: a handler that presents it needs no copy of the
    /// credential. Read the other fields first.
    pub fn into_slip(self) -> Option<Link> {
        self.slip
    }

    /// Refuse a slip that does not address `peer`. A slip is good only at the node it addresses, so
    /// one naming another node is refused where the request is built or read, before it can cause a
    /// credential lookup, a renewal, a hint or a dial.
    fn slip_addresses(peer: NodeId, slip: Option<&Link>) -> Result<(), MalformedOpen> {
        match slip.map(|slip| slip.dial_node()) {
            None => Ok(()),
            Some(Ok(node)) if node == peer => Ok(()),
            Some(_) => Err(MalformedOpen::SlipPeer),
        }
    }

    /// The body as it goes on the wire.
    ///
    /// # Errors
    ///
    /// [`MalformedOpen::HintLength`] if a hint renders past 64 bytes, which no socket address does.
    pub fn encode(&self) -> Result<Vec<u8>, MalformedOpen> {
        let mut out = Vec::with_capacity(MIN_OPEN_BODY);
        out.extend_from_slice(self.peer.key());
        // Both counts are held under 256 by construction: `Hints` bounds the hints, `Service` its length.
        let hints = self.hints.as_slice();
        out.push(u8::try_from(hints.len()).map_err(|_| MalformedOpen::HintCount)?);
        for hint in hints {
            let mut text = AddrText::default();
            write!(text, "{hint}").map_err(|_| MalformedOpen::HintLength)?;
            out.push(u8::try_from(text.len).map_err(|_| MalformedOpen::HintLength)?);
            out.extend_from_slice(text.as_bytes());
        }
        let service = self.service.as_str().as_bytes();
        out.push(u8::try_from(service.len()).map_err(|_| MalformedOpen::ServiceLength)?);
        out.extend_from_slice(service);
        out.push(self.lane.byte());
        match &self.slip {
            None => out.push(0),
            Some(slip) => {
                let slip = slip.as_str().as_bytes();
                let len = u16::try_from(slip.len()).map_err(|_| MalformedOpen::SlipLength)?;
                out.push(1);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(slip);
            }
        }
        out.push(self.observation.byte());
        Ok(out)
    }

    /// Parse a whole Open body.
    ///
    /// Every length, the observation byte and exact consumption are checked over borrowed bytes
    /// first; only a body whose whole grammar holds is turned into owned, typed fields.
    ///
    /// # Errors
    ///
    /// The [`MalformedOpen`] field that failed, never its bytes.
    pub fn decode(body: &[u8]) -> Result<Self, MalformedOpen> {
        let raw = RawOpen::scan(body)?;
        let peer = NodeId::try_new(bifrost::CryptoKind::Ed25519, raw.peer)
            .map_err(|_| MalformedOpen::Peer)?;
        let mut hints = Vec::with_capacity(raw.hint_count);
        for hint in &raw.hints[..raw.hint_count] {
            let hint: SocketAddr = core::str::from_utf8(hint)
                .ok()
                .and_then(|text| text.parse().ok())
                .ok_or(MalformedOpen::Hint)?;
            hints.push(hint);
        }
        let hints = Hints::new(hints).map_err(|error| match error {
            // The scan already held the count to the same bound.
            HintsError::TooMany => MalformedOpen::HintCount,
            HintsError::Unusable => MalformedOpen::HintUnusable,
        })?;
        let service = core::str::from_utf8(raw.service)
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or(MalformedOpen::Service)?;
        let slip = match raw.slip {
            None => None,
            Some(slip) => Some(
                core::str::from_utf8(slip)
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .ok_or(MalformedOpen::Slip)?,
            ),
        };
        Self::slip_addresses(peer, slip.as_ref())?;
        Ok(Self {
            peer,
            hints,
            service,
            lane: raw.lane,
            slip,
            observation: raw.observation,
        })
    }
}

impl PartialEq for OpenRequest {
    /// Field by field, a slip by its text, so comparing two requests prints and copies nothing.
    fn eq(&self, other: &Self) -> bool {
        self.peer == other.peer
            && self.hints == other.hints
            && self.service == other.service
            && self.lane == other.lane
            && self.slip.as_ref().map(Link::as_str) == other.slip.as_ref().map(Link::as_str)
            && self.observation == other.observation
    }
}

impl Eq for OpenRequest {}

impl fmt::Debug for OpenRequest {
    /// Names the peer, the service and the lane, and only counts what could identify the caller's
    /// reach: no hint address and no slip text is printed.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenRequest")
            .field("peer", &self.peer)
            .field("hints", &self.hints)
            .field("service", &self.service)
            .field("lane", &self.lane)
            .field("slip", &self.slip.as_ref().map(|_| Redacted))
            .field("observation", &self.observation)
            .finish()
    }
}

/// Stands in for a slip in [`OpenRequest`]'s `Debug`.
struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// An Open body whose structure holds, still borrowing the bytes it was read from.
struct RawOpen<'a> {
    peer: [u8; 32],
    hints: [&'a [u8]; MAX_HINTS],
    hint_count: usize,
    service: &'a [u8],
    lane: OpenLane,
    slip: Option<&'a [u8]>,
    observation: Observation,
}

impl<'a> RawOpen<'a> {
    fn scan(body: &'a [u8]) -> Result<Self, MalformedOpen> {
        let mut cursor = Cursor(body);
        let peer = cursor.array().ok_or(MalformedOpen::Truncated)?;
        let hint_count = usize::from(cursor.byte().ok_or(MalformedOpen::Truncated)?);
        if hint_count > MAX_HINTS {
            return Err(MalformedOpen::HintCount);
        }
        let mut hints = [&[][..]; MAX_HINTS];
        for hint in &mut hints[..hint_count] {
            let len = usize::from(cursor.byte().ok_or(MalformedOpen::Truncated)?);
            if !(1..=MAX_HINT_LEN).contains(&len) {
                return Err(MalformedOpen::HintLength);
            }
            *hint = cursor.take(len).ok_or(MalformedOpen::Truncated)?;
        }
        let len = usize::from(cursor.byte().ok_or(MalformedOpen::Truncated)?);
        if !(1..=MAX_SERVICE_LEN).contains(&len) {
            return Err(MalformedOpen::ServiceLength);
        }
        let service = cursor.take(len).ok_or(MalformedOpen::Truncated)?;
        let lane = OpenLane::from_byte(cursor.byte().ok_or(MalformedOpen::Truncated)?)
            .ok_or(MalformedOpen::Lane)?;
        let slip = match cursor.byte().ok_or(MalformedOpen::Truncated)? {
            0 => None,
            1 => {
                let len = usize::from(cursor.u16().ok_or(MalformedOpen::Truncated)?);
                if !(1..=MAX_SLIP_LEN).contains(&len) {
                    return Err(MalformedOpen::SlipLength);
                }
                Some(cursor.take(len).ok_or(MalformedOpen::Truncated)?)
            }
            _ => return Err(MalformedOpen::SlipPresence),
        };
        let observation = Observation::from_byte(cursor.byte().ok_or(MalformedOpen::Truncated)?)
            .ok_or(MalformedOpen::Observation)?;
        if !cursor.0.is_empty() {
            return Err(MalformedOpen::Trailing);
        }
        Ok(Self {
            peer,
            hints,
            hint_count,
            service,
            lane,
            slip,
            observation,
        })
    }
}

/// A socket address's rendered text, held inline: rendering a hint or a remote address for the wire
/// allocates nothing and cannot grow past the hint bound, the tighter of the two address fields.
struct AddrText {
    bytes: [u8; MAX_HINT_LEN],
    len: usize,
}

impl Default for AddrText {
    fn default() -> Self {
        Self {
            bytes: [0; MAX_HINT_LEN],
            len: 0,
        }
    }
}

impl AddrText {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl fmt::Write for AddrText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self
            .len
            .checked_add(text.len())
            .filter(|&end| end <= MAX_HINT_LEN)
            .ok_or(fmt::Error)?;
        self.bytes[self.len..end].copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Why the resident did not attach an Open, as the wire carries it.
///
/// [`Peer`](Self::Peer) is the far end's own decision; every other class is this machine's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenRefusal {
    /// The peer refused the stream.
    Peer(PeerRefusal),
    /// The peer answered with a refusal this build cannot read.
    PeerUnreadable(RefusalDetail),
    /// The peer could not be dialed, its deadline included.
    Unreachable(RefusalDetail),
    /// The stream open ran out of time on a connection that connected: its request may have left.
    Timeout,
    /// The session broke while the stream was opening.
    Broken(RefusalDetail),
    /// The resident or the peer's lane is at its cap.
    Busy,
    /// This home's standing has ended and could not be renewed.
    StandingEnded,
    /// The Open names this machine, or presents a link anyone may hold.
    NotHere,
}

/// A peer's refusal class, closed over the classes the wire names.
///
/// Its own type rather than [`Refusal`], which is non-exhaustive: an encoder over it needs no arm
/// for a class the wire cannot carry. A class this build cannot name never becomes one of these; it
/// reaches the wire as [`OpenRefusal::PeerUnreadable`] (see the `From<Refusal>` impl on
/// [`OpenRefusal`]), so a newer peer's class is never read as a ruling it did not make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerRefusal {
    /// The peer's gate did not admit this dial.
    NotAdmitted,
    /// The peer rejected the request shape.
    BadRequest(RefusalDetail),
    /// The peer could not serve the dial for a reason of its own.
    Unavailable(RefusalDetail),
}

impl From<PeerRefusal> for Refusal {
    /// The refusal the peer's own transport would have raised, so a caller through the resident
    /// matches the same [`bifrost::Error::Refused`] a direct dial gets.
    fn from(refusal: PeerRefusal) -> Self {
        match refusal {
            PeerRefusal::NotAdmitted => Self::NotAdmitted,
            PeerRefusal::BadRequest(detail) => Self::BadRequest { detail },
            PeerRefusal::Unavailable(detail) => Self::Unavailable { detail },
        }
    }
}

impl From<Refusal> for OpenRefusal {
    /// A peer's refusal as the wire carries it: each class this build knows to its own wire class,
    /// and any other to [`PeerUnreadable`](Self::PeerUnreadable), never
    /// [`NotAdmitted`](PeerRefusal::NotAdmitted), which would tell the caller a credential was judged
    /// when nothing this build can read said so.
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NotAdmitted => Self::Peer(PeerRefusal::NotAdmitted),
            Refusal::BadRequest { detail } => Self::Peer(PeerRefusal::BadRequest(detail)),
            Refusal::Unavailable { detail } => Self::Peer(PeerRefusal::Unavailable(detail)),
            // Fixed words: the class is one this build cannot name, so nothing of it is read out.
            _ => Self::PeerUnreadable(RefusalDetail::bounded(PEER_UNREADABLE)),
        }
    }
}

/// The detail a [`PeerUnreadable`](OpenRefusal::PeerUnreadable) refusal carries.
const PEER_UNREADABLE: &str = "the machine refused in a way this version cannot read";

impl OpenRefusal {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_OPEN_REFUSAL);
        match self {
            Self::Peer(refusal) => {
                out.push(0);
                match refusal {
                    PeerRefusal::NotAdmitted => out.push(0),
                    PeerRefusal::BadRequest(detail) => {
                        out.push(1);
                        push_detail(&mut out, detail);
                    }
                    PeerRefusal::Unavailable(detail) => {
                        out.push(2);
                        push_detail(&mut out, detail);
                    }
                }
            }
            Self::PeerUnreadable(detail) => {
                out.push(1);
                push_detail(&mut out, detail);
            }
            Self::Unreachable(detail) => {
                out.push(2);
                push_detail(&mut out, detail);
            }
            Self::Timeout => out.push(3),
            Self::Broken(detail) => {
                out.push(4);
                push_detail(&mut out, detail);
            }
            Self::Busy => out.push(5),
            Self::StandingEnded => out.push(6),
            Self::NotHere => out.push(7),
        }
        out
    }

    pub(super) fn decode(body: &[u8]) -> Result<Self, ControlError> {
        let mut cursor = Cursor(body);
        let class = cursor.byte().ok_or_else(truncated)?;
        let refusal = match class {
            0 => Self::Peer(match cursor.byte().ok_or_else(truncated)? {
                0 => PeerRefusal::NotAdmitted,
                1 => PeerRefusal::BadRequest(take_detail(&mut cursor)?),
                2 => PeerRefusal::Unavailable(take_detail(&mut cursor)?),
                _ => return Err(local_detail::protocol("unknown peer refusal class")),
            }),
            1 => Self::PeerUnreadable(take_detail(&mut cursor)?),
            2 => Self::Unreachable(take_detail(&mut cursor)?),
            3 => Self::Timeout,
            4 => Self::Broken(take_detail(&mut cursor)?),
            5 => Self::Busy,
            6 => Self::StandingEnded,
            7 => Self::NotHere,
            _ => return Err(local_detail::protocol("unknown open refusal class")),
        };
        finish(&cursor)?;
        Ok(refusal)
    }
}

// A detail is already held to `RefusalDetail::MAX_LEN`, so its length always fits the u16 field.
fn push_detail(out: &mut Vec<u8>, detail: &RefusalDetail) {
    let text = detail.as_str().as_bytes();
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text);
}

fn take_detail(cursor: &mut Cursor<'_>) -> Result<RefusalDetail, ControlError> {
    let len = usize::from(cursor.u16().ok_or_else(truncated)?);
    if len > RefusalDetail::MAX_LEN {
        return Err(local_detail::protocol(
            "open refusal detail exceeds 1024 bytes",
        ));
    }
    core::str::from_utf8(cursor.take(len).ok_or_else(truncated)?)
        .ok()
        .and_then(|text| RefusalDetail::try_from(text).ok())
        .ok_or_else(|| local_detail::protocol("open refusal detail is not UTF-8"))
}

/// Reply 6: the stream is attached, on the connection this report describes as it attached, with a
/// reference to that connection when the Open was observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// The reference Path samples the connection by, present exactly when the Open was observed.
    pub reference: Option<PathRef>,
    /// The connection's path report, read as the stream attached.
    pub info: ConnInfo,
}

impl From<ConnInfo> for Attached {
    /// An unobserved Open's reply: the report alone.
    fn from(info: ConnInfo) -> Self {
        Self {
            reference: None,
            info,
        }
    }
}

/// Encode an Attached body: the reference's presence and the reference, then the path report. Every
/// bound and conversion is checked here, before the caller writes a header.
pub(super) fn encode_attached(attached: &Attached) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(1 + 3);
    match attached.reference {
        None => out.push(0),
        Some(reference) => {
            out.push(1);
            reference.encode_into(&mut out);
        }
    }
    encode_conn_info(&mut out, &attached.info)?;
    Ok(out)
}

/// Write a path report at the end of `out`: class, the relay URL when relayed, then the round trip and
/// the remote address, each behind its own presence byte.
pub(super) fn encode_conn_info(out: &mut Vec<u8>, info: &ConnInfo) -> io::Result<()> {
    match &info.path {
        Path::Unknown => out.push(0),
        Path::Direct => out.push(1),
        Path::Relayed(relay) => {
            let url = relay.url().as_str().as_bytes();
            if url.is_empty() || url.len() > MAX_RELAY_URL {
                return Err(io::Error::other("relay url out of bounds"));
            }
            out.push(2);
            out.extend_from_slice(&(url.len() as u16).to_be_bytes());
            out.extend_from_slice(url);
        }
    }
    match info.rtt {
        None => out.push(0),
        Some(rtt) => {
            // Floor to whole microseconds; a round trip past u64 microseconds is refused, never
            // wrapped or saturated into a plausible number.
            let micros = u64::try_from(rtt.as_micros())
                .map_err(|_| io::Error::other("round trip out of range"))?;
            out.push(1);
            out.extend_from_slice(&micros.to_be_bytes());
        }
    }
    match info.remote {
        None => out.push(0),
        Some(remote) => {
            let mut text = AddrText::default();
            write!(text, "{remote}").map_err(|_| io::Error::other("remote address too long"))?;
            out.push(1);
            out.extend_from_slice(&(text.len as u16).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
    Ok(())
}

/// Decode an Attached body. Either presence decodes here; whether a reference was asked for is the
/// client's to check, since only it knows what it sent.
///
/// Decoded bytes need not re-encode to the same bytes: the relay URL and the remote address are
/// parsed into typed values, never kept as the text that arrived, and render in their canonical form.
pub(super) fn decode_attached(body: &[u8]) -> Result<Attached, ControlError> {
    let mut cursor = Cursor(body);
    let reference = match cursor.byte().ok_or_else(truncated)? {
        0 => None,
        1 => Some(PathRef::decode(&mut cursor).map_err(|bad| match bad {
            BadRef::Truncated => truncated(),
            BadRef::Zero => local_detail::protocol("attached path reference is zero"),
        })?),
        _ => {
            return Err(local_detail::protocol(
                "attached reference presence is invalid",
            ));
        }
    };
    let info = decode_conn_info(&mut cursor)?;
    finish(&cursor)?;
    Ok(Attached { reference, info })
}

/// Read a path report at `cursor`, advancing it past the report.
pub(super) fn decode_conn_info(cursor: &mut Cursor<'_>) -> Result<ConnInfo, ControlError> {
    let path = match cursor.byte().ok_or_else(truncated)? {
        0 => Path::Unknown,
        1 => Path::Direct,
        2 => {
            let len = usize::from(cursor.u16().ok_or_else(truncated)?);
            if !(1..=MAX_RELAY_URL).contains(&len) {
                return Err(local_detail::protocol(
                    "attached relay url length is out of bounds",
                ));
            }
            let url = core::str::from_utf8(cursor.take(len).ok_or_else(truncated)?)
                .ok()
                .and_then(|text| url::Url::parse(text).ok())
                .ok_or_else(|| local_detail::protocol("attached relay url is invalid"))?;
            Path::Relayed(Relay::from(url))
        }
        _ => return Err(local_detail::protocol("attached path class is unknown")),
    };
    let rtt = match cursor.byte().ok_or_else(truncated)? {
        0 => None,
        1 => Some(Duration::from_micros(u64::from_be_bytes(
            cursor.array().ok_or_else(truncated)?,
        ))),
        _ => {
            return Err(local_detail::protocol(
                "attached round trip presence is invalid",
            ));
        }
    };
    let remote = match cursor.byte().ok_or_else(truncated)? {
        0 => None,
        1 => {
            let len = usize::from(cursor.u16().ok_or_else(truncated)?);
            if !(1..=MAX_REMOTE).contains(&len) {
                return Err(local_detail::protocol(
                    "attached remote length is out of bounds",
                ));
            }
            Some(
                core::str::from_utf8(cursor.take(len).ok_or_else(truncated)?)
                    .ok()
                    .and_then(|text| text.parse().ok())
                    .ok_or_else(|| local_detail::protocol("attached remote is invalid"))?,
            )
        }
        _ => {
            return Err(local_detail::protocol(
                "attached remote presence is invalid",
            ));
        }
    };
    Ok(ConnInfo { path, rtt, remote })
}

fn truncated() -> ControlError {
    local_detail::protocol("open reply is truncated")
}

fn finish(cursor: &Cursor<'_>) -> Result<(), ControlError> {
    if !cursor.0.is_empty() {
        return Err(local_detail::protocol("open reply has trailing bytes"));
    }
    Ok(())
}

/// Reads fields off the front of a body. Every read is `None` past the end, and the caller names the
/// failure, so one cursor serves the request's typed errors and the replies' protocol errors.
pub(super) struct Cursor<'a>(pub(super) &'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (part, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(part)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(super) fn byte(&mut self) -> Option<u8> {
        let [byte] = self.array()?;
        Some(byte)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
}

#[cfg(test)]
#[path = "open_tests.rs"]
mod tests;
