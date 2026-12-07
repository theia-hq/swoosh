//! The engine a gated `serve` binds for each scheme it binds by type, named once, so the binder and
//! [`Scheme::never_public`](super::Scheme::never_public) read the same type: a binder that changes its
//! engine changes the answer with it. `tcp:`, `unix:` and `echo:` are not bound here: tightbeam picks their
//! engine from the target's text, so [`Forward`] and [`Echo`] name what it binds today, and only
//! a test that binds them the way `serve` does holds the name to the engine.

use tightbeam::open_policy::PublicUse;
use tightbeam::tunnel::{Handler, Serve};

/// `ping:` for the owner and whoever it shares with: owner limits, so it declares `Never`. A `ping:` named
/// in `--public` binds the metered engine instead; `never_public` still reads this one, so a link to anyone
/// for `ping:` is refused even then.
pub type OwnerPing = Serve<measure::server::Ping>;

/// `speed:` for the owner and whoever it shares with, as [`OwnerPing`] is for `ping:`.
pub type OwnerSpeed = Serve<measure::server::Speed>;

/// `sshd:`, the keyless shell.
#[cfg(feature = "ssh")]
pub type Shell = sshh::Sshd;

/// `recv:<dir>`, files pushed into a directory.
pub type Receive = transfer::Recv;

/// `proxy:` scoped to no origin: an open relay. No `serve` binds it (a proxy entry must name an origin), so
/// a link made for one reaches nothing; it is named so that even that answer is the engine's.
pub type OpenProxy = ::fetch::Fetch;

/// `proxy:<origin>`, requests made from this machine to the origins it names.
pub type ScopedProxy = ::fetch::ScopedFetch;

/// What tightbeam binds for `tcp:` and `unix:`.
pub type Forward = tightbeam::builtins::Forward;

/// What tightbeam binds for `echo:`.
pub type Echo = tightbeam::builtins::Echo;

/// Whether an engine may face an open gate, as its own type declares it (`type Exposure`). Its field is
/// private to this module, so the one way to make one is [`Declared::of`]: an answer that claims to be an
/// engine's cannot be written as a literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Declared {
    open_safe: bool,
}

impl Declared {
    /// What `H` declares: `<H::Exposure as PublicUse>::OPEN_SAFE`.
    pub const fn of<H: Handler>() -> Self {
        Self {
            open_safe: <H::Exposure as PublicUse>::OPEN_SAFE,
        }
    }

    /// Whether the engine may face anyone.
    pub const fn open_safe(self) -> bool {
        self.open_safe
    }
}
