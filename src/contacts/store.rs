//! Persistence for the [`Contacts`] address book: load from and save to a TOML file.
//!
//! The store is the boundary between the pure domain [`Contacts`] and the on-disk TOML. It maps between
//! the two explicitly: the wire form is a plain `petname -> { device -> key-string }` table (a [`NodeId`]
//! renders as its base32 string, which is exactly what a human sees and pastes), and the domain form is
//! the strictly-typed [`Contacts`]. Neither the domain types nor [`NodeId`] carry serde derives, so the
//! wire representation lives here and only here, converted at load and save.
//!
//! Your own devices, `me`, are not in the file: each open derives them from `<home>/devices`, verified
//! under `<home>/root.pub`, and a save writes everything but them.
//!
//! A person's table may also hold, under keys outside the name rule, where a learned root came from and
//! the root each device last showed. Every key in the file is bare: the `root:` a line prints is never
//! stored.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use bifrost::NodeIdParseError;
use tightbeam::identity::AsVerifyKey as _;

use super::{Binding, Contacts, DeviceLabel, ME, Petname, SavedRoot, Source};
use crate::escape::{Escaped, EscapedPath};
use crate::home::{Home, HomeWrite};
use crate::names::NameError;
use crate::roster::RosterDoc;

/// A contacts file at a known path, loaded into a mutable [`Contacts`] and saved back atomically.
///
/// Own the path once, then [`save`](Self::save) after each mutation. The store creates the parent config
/// dir on first save, mirroring how the identity key is provisioned lazily beside it. A writer holds
/// `home.lock` from the read to the save, so the read, the change and the save are one write that no fold
/// and no other editor interleaves with, and none of them loses an update.
#[derive(Debug)]
pub struct ContactsStore {
    path: PathBuf,
    contacts: Contacts,
    /// The list of your devices `me` was derived from, as verified at open.
    list: Option<RosterDoc>,
}

impl ContactsStore {
    /// Open `home`'s book, loading `<home>/contacts.toml` or starting empty if the file is absent, with `me`
    /// derived from the list of your devices the home holds.
    ///
    /// A missing file is the first-run case, not an error: an empty address book. A present-but-corrupt
    /// file IS an error, surfaced rather than silently discarding what the user saved. A list of devices
    /// that is missing, or that does not verify under the pin, leaves `me` empty.
    ///
    /// It takes no lock: a writer takes `home.lock` before it opens the book, and holds it to the save.
    pub async fn open(home: &Home) -> Result<Self, StoreError> {
        let path = home.contacts();
        let mut contacts = match crate::home::read_trust_file_async(&path).await {
            Ok(text) => Decode { path: &path }.contacts(&text)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Contacts::default(),
            Err(source) => return Err(StoreError::Read { path, source }),
        };
        let pin = crate::config::load_signet(home).await.ok().flatten();
        let devices = pin
            .and_then(|pin| pin.verify_key().ok())
            .and_then(|pin| crate::roster::held(home, pin));
        contacts.derive_me(devices.as_ref(), pin);
        Ok(Self {
            path,
            contacts,
            list: devices,
        })
    }

    /// The list of your devices this home holds, verified under its pin at open: what `me` was derived
    /// from, so a reader that also needs what it revokes reads the files once. `None` when there is none.
    pub fn list(&self) -> Option<&RosterDoc> {
        self.list.as_ref()
    }

    /// The loaded address book, to read.
    pub fn contacts(&self) -> &Contacts {
        &self.contacts
    }

    /// The loaded address book, to mutate. Persist with [`save`](Self::save) afterward.
    pub fn contacts_mut(&mut self) -> &mut Contacts {
        &mut self.contacts
    }

    /// Write the current contacts back to disk under `home.lock`, which the caller took before it opened
    /// the book, creating the config dir on first save.
    ///
    /// Writes through [`config::write_private_atomic`](crate::config::write_private_atomic): a temp unique
    /// to this write, owner-only (`0600`) and synced, renamed over the target. A crash mid-write never
    /// leaves a half-written book, and two writes never share a temp.
    ///
    /// # Errors
    ///
    /// The book could not be encoded or written.
    pub fn save(&self, home_lock: &HomeWrite) -> Result<(), StoreError> {
        let text = encode(&self.contacts)?;
        crate::config::write_private_atomic(home_lock, &self.path, text.as_bytes()).map_err(
            |error| StoreError::Write {
                path: self.path.clone(),
                source: error.into(),
            },
        )
    }
}

/// The per-person key carrying that person's SIGNET root. A person table's other keys are device labels;
/// [`decode`] dispatches on this key FIRST and [`encode`] writes it FIRST. The value is a key string, as a
/// device's is. The `_` puts it outside the name rule, so no device label can ever collide with it.
const SIGNET_KEY: &str = "signet_root";

/// The per-person key naming the device a learned root came from, present only for a learned root. Its value
/// is the device's label. Outside the name rule, as [`SIGNET_KEY`] is.
const LEARNED_KEY: &str = "signet_learned_from";

/// The per-person key holding, for each device that presented one, the root it last presented: a table of
/// device label to key string. Kept here only, never served or synced. Outside the name rule, as
/// [`SIGNET_KEY`] is.
const SEEN_KEY: &str = "seen_roots";

/// The on-disk shape: a top-level table whose keys are petnames, each mapping to a table of device label
/// to key string, plus the person's [`SIGNET_KEY`]. A separate wire type so no serde derive touches the
/// domain, and the string keys/values are exactly what a human reads and edits.
type Wire = BTreeMap<String, toml::Value>;

/// The contacts file being read: its path names every refusal of what it holds.
struct Decode<'a> {
    /// The file.
    path: &'a Path,
}

impl Decode<'_> {
    /// Parse a contacts TOML document into the strictly-typed domain, validating every name, key, and
    /// entry. A `me` there is replaced: [`ContactsStore::open`] derives `me` from the list of your devices.
    fn contacts(&self, text: &str) -> Result<Contacts, StoreError> {
        let wire: Wire = toml::from_str(text).map_err(|source| self.not_toml(text, source))?;
        let mut contacts = Contacts::default();
        for (key, value) in wire {
            let petname = self.name(&key, Petname::stored)?;
            let group = value.as_table().ok_or(StoreError::BadEntry)?;
            // The reserved keys hold the person's root, where it came from, and what each device last
            // showed, not devices; they are read apart so none reaches the device parser (which would
            // refuse it: `_` is outside the name rule).
            let mut seen = match group.get(SEEN_KEY) {
                Some(value) => self.seen(&key, value)?,
                None => BTreeMap::new(),
            };
            let learned = group
                .get(LEARNED_KEY)
                .map(|value| value.as_str().ok_or(StoreError::BadEntry))
                .transpose()?
                .map(|label| self.name(label, DeviceLabel::stored))
                .transpose()?;
            match (group.get(SIGNET_KEY), learned) {
                (Some(value), learned) => {
                    let source = learned.map_or(Source::Explicit, Source::Learned);
                    let root = SavedRoot {
                        node: self.key(format!("{key}/{SIGNET_KEY}"), value)?,
                        source,
                    };
                    contacts.set_signet_binding(petname.clone(), root);
                }
                // A mark with no root to mark is no state the book writes.
                (None, Some(_)) => return Err(StoreError::BadEntry),
                (None, None) => {}
            }
            for (label, value) in group {
                if [SIGNET_KEY, LEARNED_KEY, SEEN_KEY].contains(&label.as_str()) {
                    continue;
                }
                let device = self.name(label, DeviceLabel::stored)?;
                let binding = Binding {
                    node: self.key(format!("{key}/{label}"), value)?,
                    seen_root: seen.remove(&device),
                };
                contacts.insert_binding(petname.clone(), device, binding);
            }
            // A root seen by a device the book does not hold is no state the book writes.
            if !seen.is_empty() {
                return Err(StoreError::BadEntry);
            }
        }
        Ok(contacts)
    }

    /// The refusal of `text` as TOML, at the line toml's error points to, counted from 1. An error that
    /// points nowhere keeps the head that names no line.
    fn not_toml(&self, text: &str, source: toml::de::Error) -> StoreError {
        let Some(span) = source.span() else {
            return StoreError::Unparsed(source);
        };
        let before = text.as_bytes().get(..span.start).unwrap_or(text.as_bytes());
        let breaks = before.iter().filter(|&&byte| byte == b'\n').count();
        StoreError::Parse {
            path: self.path.to_owned(),
            line: u32::try_from(breaks).map_or(u32::MAX, |breaks| breaks.saturating_add(1)),
            source: Box::new(source),
        }
    }

    /// Parse `text`, a stored petname or device label, with `parse`; a refusal names the text.
    fn name<T>(
        &self,
        text: &str,
        parse: impl FnOnce(&str) -> Result<T, NameError>,
    ) -> Result<T, StoreError> {
        parse(text).map_err(|source| StoreError::Name {
            path: self.path.to_owned(),
            name: text.to_owned(),
            source,
        })
    }

    /// Parse one wire value, a key string, into its key; a refusal names `entry`, the value's place in
    /// the file (`alice/desk`).
    fn key(&self, entry: String, value: &toml::Value) -> Result<bifrost::NodeId, StoreError> {
        let key = value.as_str().ok_or(StoreError::BadEntry)?;
        key.parse().map_err(|source| StoreError::NodeId {
            path: self.path.to_owned(),
            entry,
            source,
        })
    }

    /// Parse person `petname`'s [`SEEN_KEY`] table: device label to the root it last showed.
    fn seen(
        &self,
        petname: &str,
        value: &toml::Value,
    ) -> Result<BTreeMap<DeviceLabel, bifrost::NodeId>, StoreError> {
        let table = value.as_table().ok_or(StoreError::BadEntry)?;
        table
            .iter()
            .map(|(label, value)| {
                let device = self.name(label, DeviceLabel::stored)?;
                let node = self.key(format!("{petname}/{SEEN_KEY}/{label}"), value)?;
                Ok((device, node))
            })
            .collect()
    }
}

/// Render the domain address book as a contacts TOML document, every person but `me`.
fn encode(contacts: &Contacts) -> Result<String, StoreError> {
    let mut wire = Wire::new();
    for petname in contacts.petnames().filter(|petname| petname.as_str() != ME) {
        let mut group: toml::value::Table = contacts
            .devices(petname)
            .into_iter()
            .flatten()
            .map(|(label, node)| (label.as_str().to_owned(), key_value(node)))
            .collect();
        // The signet persists under the reserved key inside the person's OWN table, so alice's whole record
        // (devices + signet) stays one `[alice]` block; a person with a signet but no devices still writes a
        // block, so a signet-only contact round-trips. The key can never collide with a device label (it is
        // not a name), so this insert never clobbers one.
        if let Some(root) = contacts.signet(petname) {
            group.insert(SIGNET_KEY.to_owned(), key_value(&root.node));
            if let Source::Learned(from) = &root.source {
                group.insert(
                    LEARNED_KEY.to_owned(),
                    toml::Value::String(from.as_str().to_owned()),
                );
            }
        }
        // Each root a device showed, by the device's label, as a bare key: the `root:` a line prints is
        // never stored.
        let seen: toml::value::Table = contacts
            .devices(petname)
            .into_iter()
            .flatten()
            .filter_map(|(label, _)| {
                contacts
                    .seen_root(petname, label)
                    .map(|root| (label.as_str().to_owned(), key_value(&root)))
            })
            .collect();
        if !seen.is_empty() {
            group.insert(SEEN_KEY.to_owned(), toml::Value::Table(seen));
        }
        // Skip a person with neither devices nor a signet: an empty table is nothing to persist.
        if group.is_empty() {
            continue;
        }
        wire.insert(petname.as_str().to_owned(), toml::Value::Table(group));
    }
    toml::to_string_pretty(&wire).map_err(StoreError::Encode)
}

/// A key's wire value: its string.
fn key_value(node: &bifrost::NodeId) -> toml::Value {
    toml::Value::String(node.to_string())
}

/// Why the contacts store could not be loaded or saved.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// `HOME` was unset, so the default contacts path could not be built.
    #[error("HOME is not set; cannot locate the contacts file")]
    NoHome,
    /// The contacts file could not be read.
    #[error("could not read {}", EscapedPath(path))]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The contacts file could not be written.
    #[error("could not write {}", EscapedPath(path))]
    Write {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: eyre::Report,
    },
    /// The contacts file was not valid TOML, at a line.
    #[error("{} line {line} is not valid TOML", EscapedPath(path))]
    Parse {
        /// The file.
        path: PathBuf,
        /// The line toml's error points to, from 1.
        line: u32,
        /// toml's own account, with its snippet of the file. Boxed, so the line and path beside it do not
        /// grow every error that carries this one.
        #[source]
        source: Box<toml::de::Error>,
    },
    /// The contacts file was not valid TOML, and toml's error points to no place in it.
    #[error("the contacts file is not valid TOML")]
    Unparsed(#[source] toml::de::Error),
    /// The contacts could not be serialized to TOML.
    #[error("could not encode the contacts file")]
    Encode(#[source] toml::ser::Error),
    /// A stored petname or device label was not a name.
    #[error("{} holds {}, which is not a name", EscapedPath(path), Escaped(name))]
    Name {
        /// The file.
        path: PathBuf,
        /// The text that is not a name.
        name: String,
        /// Why.
        #[source]
        source: NameError,
    },
    /// A stored identity string was not a valid node id.
    #[error("the key for {} in {} is not valid", Escaped(entry), EscapedPath(path))]
    NodeId {
        /// The file.
        path: PathBuf,
        /// The key's place in the file: the person, then the device (`alice/desk`).
        entry: String,
        /// Why.
        #[source]
        source: NodeIdParseError,
    },
    /// A person was not a table of keys, or a device or signet entry was not a key string.
    #[error("the contacts file holds a malformed contact entry")]
    BadEntry,
}
