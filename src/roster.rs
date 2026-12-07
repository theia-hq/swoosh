//! The update: the root's signed list of its live devices and its revocations, and its canonical encoding.
//!
//! Any device may serve an update, but only the root signs one, so a courier that relays the blob cannot
//! forge it. This module is the payload, its bounds, its codec and its verification; the one cutter is
//! [`Root`](crate::root::Root), and the envelope is nauthy's [`Signed`](nauthy::Signed). Each live device
//! carries its name, the end and length of its standing, the end of the invite that carried its key, the
//! ids of its live standings, and its newest standing (bare), so a device can pick up its own renewal from
//! any peer, and every copy of the root reads the same renewal rules. Each revoked device carries its key
//! and the name it had, so every machine can say which device a revoked key was. No last-seen is carried.
//!
//! Where the root is kept, the last update it signed is also its record: the next number, and every
//! device and revocation the next cut carries, are read forward from it.

use nauthy::{Link, Revocation, SignError, Signed, VerifyKey};

pub use crate::codec::{
    FormatError, Id, MAX_BADGE, MAX_IDS, MAX_MEMBERS, MAX_REVOCATION_ID, MAX_REVOKED,
    MAX_REVOKED_KEYS, RevokedDevice,
};
use crate::codec::{Put as _, Reader, bound, canonicalize, check_device, check_ids, unique_labels};
use crate::contacts::DeviceLabel;

mod artifact;
mod fold;

pub use artifact::ArtifactError;
pub(crate) use artifact::write;
#[cfg(test)]
pub(crate) use fold::SLOW;
pub use fold::{FoldError, Folded, fold, fold_fork};
pub(crate) use fold::{read_held, read_held_or_error};

/// The magic the update's payload opens with: `swoosh-` and the file it heads. A payload this key signs
/// under another magic is never read as an update.
pub(crate) const MAGIC: &[u8] = b"swoosh-roster";

/// The layout version, after [`MAGIC`].
const VERSION: u8 = 1;

/// The fixed header: [`MAGIC`], [`VERSION`], the `u64` epoch and the `u32` member count.
const HEADER_LEN: usize = MAGIC.len() + 1 + 8 + 4;

/// One id on the wire: its `u64` expiry, `u16` length and bytes, at the bound.
pub(crate) const MAX_ID_LEN: usize = 8 + 2 + MAX_REVOCATION_ID;

/// One member on the wire at every bound: node key, name, `until`, `duration`, `invite_until`, its ids, and
/// its standing.
pub(crate) const MAX_MEMBER_LEN: usize = VerifyKey::LEN
    + 2
    + DeviceLabel::MAX_LEN
    + 8
    + 8
    + 8
    + 1
    + MAX_IDS * MAX_ID_LEN
    + 2
    + MAX_BADGE;

/// One revoked device on the wire at its bound: its key and its name.
pub(crate) const MAX_REVOKED_DEVICE_LEN: usize = VerifyKey::LEN + 2 + DeviceLabel::MAX_LEN;

/// The detached ed25519 signature in the envelope a cut writes.
const SIGNATURE_LEN: usize = 64;

/// nauthy's signed envelope: the signer key and the signature ahead of the payload ([`Signed::encode`]).
/// Restated because nauthy keeps its signature length private; the exactness test cuts a maximal update
/// and holds this to the byte.
pub(crate) const ENVELOPE_LEN: usize = VerifyKey::LEN + SIGNATURE_LEN;

/// The largest update blob a reader admits, in bytes: the envelope around the biggest payload
/// [`RosterDoc::parse_canonical`] accepts. A fold reads no more. Computed from the bounds, never chosen:
///
/// ```text
///     ENVELOPE_LEN                               signer key + signature
///   + HEADER_LEN                                 MAGIC + VERSION + epoch + member count
///   + MAX_MEMBERS * MAX_MEMBER_LEN               every member at every bound
///   + 4 + MAX_REVOKED * MAX_ID_LEN               the revoked ids
///   + 4 + MAX_REVOKED_KEYS * MAX_REVOKED_DEVICE_LEN the revoked devices
///   = 96 + 26 + 4096 * 1444 + 4 + 16384 * 74 + 4 + 4096 * 97
///   = 7_524_482 bytes
/// ```
pub const MAX_ROSTER_BLOB: u64 = (ENVELOPE_LEN
    + HEADER_LEN
    + MAX_MEMBERS * MAX_MEMBER_LEN
    + 4
    + MAX_REVOKED * MAX_ID_LEN
    + 4
    + MAX_REVOKED_KEYS * MAX_REVOKED_DEVICE_LEN) as u64;

/// A monotonically-increasing version of an operator's roster, carrying the cutter's own
/// [`RosterVersion`](crate::contacts::RosterVersion) onto the wire: it advances when the MEMBER SET
/// changes, not when a doc is re-cut or re-served. It orders two snapshots a device might see from two
/// courier nodes: the higher epoch is newer. It is NOT a timestamp (no wall clock, so no pattern-of-life
/// leak) and NOT a per-member field (no last-seen): it versions the WHOLE doc.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Epoch(pub u64);

impl Epoch {
    /// The reserved zero: no update cut yet. It parses like any other epoch and is refused at the fold,
    /// so "not versioned" stays a distinct condition from "not newer".
    pub const UNVERSIONED: Self = Self(0);
}

/// One live device in an update.
#[derive(Debug, Clone)]
pub struct Member {
    /// The device's key: the key it is dialed at and its standing is bound to.
    pub node: VerifyKey,
    /// The device's name. A suggestion, not authority: a puller keeps its own names.
    pub label: DeviceLabel,
    /// When the device's standing ends, in unix seconds.
    pub until: u64,
    /// How long each renewal runs, in seconds; 0 means never renewed on its own.
    pub duration: u64,
    /// The end of the standing in the last invite that carried this device's key, 0 when its key was never
    /// handed out in an invite. A device whose key came in its invite never renews on its own.
    pub invite_until: u64,
    /// The ids of its live standings, at most [`MAX_IDS`], each carried only until it expires.
    pub ids: Vec<Id>,
    /// Its newest standing, bare.
    pub standing: Link,
}

impl PartialEq for Member {
    fn eq(&self, other: &Self) -> bool {
        self.node == other.node
            && self.label == other.label
            && self.until == other.until
            && self.duration == other.duration
            && self.invite_until == other.invite_until
            && self.ids == other.ids
            && self.standing.as_str() == other.standing.as_str()
    }
}

impl Eq for Member {}

impl Member {
    /// Whether the root handed this device its key, in an invite that carried one.
    pub fn seeded(&self) -> bool {
        self.invite_until != 0
    }
}

/// The update: the live devices, the revoked ids and the revoked devices at one epoch. Canonical at
/// construction (every list sorted, every bound held), so its bytes are a pure function of its content
/// and every doc that builds also parses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterDoc {
    epoch: Epoch,
    // invariant: every list sorted and unique, every bound held (upheld by `with_revocations`).
    members: Vec<Member>,
    revoked: Vec<Id>,
    revoked_devices: Vec<RevokedDevice>,
}

impl RosterDoc {
    /// An update listing `members` and no revocations.
    pub fn new(epoch: Epoch, members: Vec<Member>) -> Result<Self, FormatError> {
        Self::with_revocations(epoch, members, Vec::new(), Vec::new())
    }

    /// An update listing `members`, the revoked ids and the revoked devices. Sorts every list, and refuses
    /// a repeated key, a live device's repeated name, a repeated id and anything over its bound. Revoked
    /// devices may share a name: a name passes to a new device once the old one is revoked.
    pub fn with_revocations(
        epoch: Epoch,
        mut members: Vec<Member>,
        mut revoked: Vec<Id>,
        mut revoked_devices: Vec<RevokedDevice>,
    ) -> Result<Self, FormatError> {
        bound(members.len(), MAX_MEMBERS, "members")?;
        bound(revoked.len(), MAX_REVOKED, "revoked ids")?;
        bound(revoked_devices.len(), MAX_REVOKED_KEYS, "revoked devices")?;
        for member in &mut members {
            check_device(&mut member.ids, &member.standing)?;
        }
        members.sort_by(|a, b| a.node.bytes().cmp(b.node.bytes()));
        if let Some(pair) = members.windows(2).find(|pair| pair[0].node == pair[1].node) {
            return Err(FormatError::DuplicateNode(pair[0].node));
        }
        unique_labels(members.iter().map(|member| &member.label))?;
        check_ids(&mut revoked)?;
        canonicalize(&mut revoked_devices, |device| *device.node.bytes())?;
        Ok(Self {
            epoch,
            members,
            revoked,
            revoked_devices,
        })
    }

    /// The roster's epoch.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// The members, in canonical (node-sorted) order.
    pub fn members(&self) -> &[Member] {
        &self.members
    }

    /// The revoked ids, sorted.
    pub fn revoked(&self) -> &[Id] {
        &self.revoked
    }

    /// The revoked devices, sorted by key.
    pub fn revoked_devices(&self) -> &[RevokedDevice] {
        &self.revoked_devices
    }

    /// The revoked device keys, in key order.
    pub fn revoked_keys(&self) -> impl Iterator<Item = VerifyKey> + '_ {
        self.revoked_devices.iter().map(|device| device.node)
    }

    /// What this update brings to `revoked`, the file the gate reads: its revoked ids that have not ended by
    /// `now` (unix seconds), then its revoked keys. An ended id refuses nothing, so it is left out.
    pub(crate) fn revocations(&self, now: u64) -> impl Iterator<Item = Revocation> + '_ {
        let ids = self
            .revoked
            .iter()
            .filter(move |id| id.expires > now)
            .map(|id| Revocation::Id(id.id.clone()));
        ids.chain(self.revoked_keys().map(Revocation::Key))
    }

    /// Whether this update revokes the device `key`.
    pub fn is_revoked_key(&self, key: &VerifyKey) -> bool {
        self.revoked_devices
            .binary_search_by(|device| device.node.bytes().cmp(key.bytes()))
            .is_ok()
    }

    /// The exact bytes that get signed and verified, a pure function of the doc's content:
    ///
    /// ```text
    /// all ints big-endian
    ///   MAGIC            b"swoosh-roster"
    ///   VERSION          u8 (1)
    ///   epoch            u64
    ///   member_count     u32                     (<= MAX_MEMBERS)
    ///   per member, ascending by node:
    ///     node           [u8; 32]
    ///     label          u16 length, bytes       (<= DeviceLabel::MAX_LEN)
    ///     until          u64
    ///     duration       u64
    ///     invite_until   u64                     (0: its key never came in an invite)
    ///     id_count       u8                      (<= MAX_IDS)
    ///     per id, ascending by id:
    ///       expires      u64
    ///       id           u16 length, bytes       (<= MAX_REVOCATION_ID)
    ///     standing       u16 length, bare link   (<= MAX_BADGE)
    ///   revoked_count    u32                     (<= MAX_REVOKED), then each id as above
    ///   revoked_device_count u32                 (<= MAX_REVOKED_KEYS)
    ///   per revoked device, ascending by node:
    ///     node           [u8; 32]
    ///     label          u16 length, bytes       (<= DeviceLabel::MAX_LEN)
    /// ```
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(MAGIC);
        out.put_u8(VERSION);
        out.put_u64(self.epoch.0);
        out.put_u32(self.members.len());
        for member in &self.members {
            out.extend_from_slice(member.node.bytes());
            out.put_bytes16(member.label.as_str().as_bytes());
            out.put_u64(member.until);
            out.put_u64(member.duration);
            out.put_u64(member.invite_until);
            out.put_u8(member.ids.len() as u8);
            for id in &member.ids {
                out.put_id(id);
            }
            out.put_bytes16(member.standing.as_str().as_bytes());
        }
        out.put_ids32(&self.revoked);
        out.put_revoked32(&self.revoked_devices);
        out
    }

    /// Parse canonical bytes back into a doc: the inverse of [`canonical_bytes`](Self::canonical_bytes),
    /// bounds-checked before every allocation. Every list must already be strictly ascending (a permuted
    /// or repeated list is refused, not re-sorted) and every byte consumed, so the wire is one byte-string
    /// per doc.
    pub fn parse_canonical(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut reader = Reader::open(bytes, MAGIC, VERSION)?;
        let epoch = Epoch(reader.u64()?);
        let count = reader.count32(MAX_MEMBERS, "members")?;
        let mut members: Vec<Member> = Vec::with_capacity(count);
        for _ in 0..count {
            let node = reader.key()?;
            if members
                .last()
                .is_some_and(|previous| node.bytes() <= previous.node.bytes())
            {
                return Err(FormatError::NonCanonicalOrder);
            }
            members.push(Member {
                node,
                label: reader.label()?,
                until: reader.u64()?,
                duration: reader.u64()?,
                invite_until: reader.u64()?,
                ids: reader.device_ids()?,
                standing: reader.standing()?,
            });
        }
        unique_labels(members.iter().map(|member| &member.label))?;
        let revoked = reader.revoked()?;
        let revoked_devices = reader.revoked_devices()?;
        reader.finish()?;
        Ok(Self {
            epoch,
            members,
            revoked,
            revoked_devices,
        })
    }
}

/// Verify a wire blob against `signet` and parse the enclosed roster. The single VERIFY seam, so
/// verify-then-parse is one call and no caller can verify one blob but parse a different one: a forged or
/// foreign roster is refused HERE (`SignError`), before any member is read. Freshness (rejecting a stale
/// replay) is the caller's job on top of this, via the persisted epoch floor in
/// [`Contacts::hydrate`](crate::contacts::Contacts::hydrate).
pub fn verify(bytes: &[u8], signet: VerifyKey) -> Result<RosterDoc, RosterVerifyError> {
    // An empty read is its OWN condition, checked before the envelope decoder turns it into a signature
    // failure. A node that has cut nothing yet serves nothing, and telling its operator that their own
    // coordination node is serving an unverifiable blob sends them hunting a forgery that is not there.
    if bytes.is_empty() {
        return Err(RosterVerifyError::Empty);
    }
    let signed = Signed::decode(bytes)?;
    let payload = signed.verify(signet)?;
    Ok(RosterDoc::parse_canonical(payload)?)
}

/// The update this home holds from `root`, verified, or `None` when it holds none that `root` signed.
/// Reads local files only: this is what a device knows of its fellow devices as of its last sync.
pub fn held(home: &crate::home::Home, root: VerifyKey) -> Option<RosterDoc> {
    read_held(&home.devices(), root).map(|(doc, _bytes)| doc)
}

/// Why a served roster blob could not be trusted: it failed the SIGNATURE seam (foreign, forged, or not
/// whole at the envelope) or the PAYLOAD parse (not a roster, or a malformed member list).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RosterVerifyError {
    /// The node served NO bytes: it has cut no roster yet. Distinct from a signature failure, because
    /// the fix is on the serving side (make one membership edit) and nothing is wrong with the key.
    #[error("that machine has not made a list of your devices yet")]
    Empty,
    /// The list is signed by a key other than the root it is checked against. A list is only ever checked
    /// against this home's own root, so this is something to suspect, and must never read as a fault.
    #[error("the list of your devices is signed by a key that is not your root")]
    Foreign,
    /// The signature does not match the list under it: the case an attacker produces, so it is kept apart
    /// from a list that is not whole, which `damaged` would call a fault.
    #[error("the list of your devices does not match its signature")]
    BadSignature,
    /// The list is not whole: cut short before its signer and signature, or naming a signer that is no
    /// key (that key's refusal, the source). The same to the person: the bytes are not whole.
    #[error("the list of your devices is damaged")]
    Damaged(#[source] Option<nauthy::KeyError>),
    /// The verified payload was not a well-formed roster.
    #[error("the list of your devices is malformed")]
    Payload(#[from] FormatError),
}

/// The signature seam's refusal, by its cause, each its own variant so a reader never folds a foreign
/// signer into a fault.
impl From<SignError> for RosterVerifyError {
    fn from(error: SignError) -> Self {
        match error {
            SignError::ForeignSigner => Self::Foreign,
            SignError::BadSignature => Self::BadSignature,
            SignError::Truncated => Self::Damaged(None),
            SignError::Signer(key) => Self::Damaged(Some(key)),
        }
    }
}

#[cfg(test)]
#[path = "roster_tests.rs"]
mod roster_tests;
