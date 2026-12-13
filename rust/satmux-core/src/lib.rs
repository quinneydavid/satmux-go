//! satmux protocol core: frames, the v4/v5 carrier handshake and `satmux://` profiles.
//!
//! The byte formats match `satmux.py` (the reference client and relay); `tests/vectors/v4.json`
//! pins them for every implementation.

pub mod frame;
pub mod handshake;
pub mod profile;

pub use frame::{Frame, FrameError, FrameKind, HDR_LEN, MAX_CHUNK, MAX_PAYLOAD};
pub use profile::{Endpoint, OwnServer, Profile, ProfileError, RelayVpn};
