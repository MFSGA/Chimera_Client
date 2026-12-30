//! Moves UDP sends and 1-RTT packet protection off quinn's connection driver.
//!
//! quinn drives each connection from one task that builds, encrypts and sends
//! every packet, which caps a connection at one core. An offload socket
//! ([`sender`]) sends on a dedicated thread, and the crypto wrappers
//! ([`deferral`], [`crypto`]) leave 1-RTT encryption to that thread too, so
//! the driver only builds packets.
//!

mod crypto;
mod deferral;
mod sender;
#[cfg(feature = "tuic")]
pub mod wind;

pub use deferral::Deferral;
