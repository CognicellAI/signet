//! Portable, headless, A2A 1.0 deterministic Wallet Agent (`signet-core`, ADR-0007).
pub mod a2a;
pub mod custody;
mod decisions;
pub mod discovery;
pub mod identity;
#[cfg(unix)]
pub mod local_owner;
pub mod network;
pub mod owner;
pub mod owner_cli;
pub mod pdp;
pub mod policy;
pub mod providers;
pub mod runtime;
pub mod telemetry;
pub mod transfer;
pub mod vault;

pub mod http_auth;

mod manifests;
mod oauth;

pub mod packs;

#[cfg(feature = "import")]
pub mod verify;
