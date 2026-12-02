//! The tools' keeper: what opens the PIB's keys and secrets sealed by the OS
//! keychain. Every PIB a tool opens is opened with it.
//!
//! This library never builds one: a tool's `main` builds the OS keychain
//! (when built with its `os-keyring` feature) and hands it in with
//! [`install`] before anything opens a PIB. Until then there is none, and a
//! key kept in the keychain is refused `key-store-not-built` — so a test or
//! an embedder linking this library never reaches the user's keychain.

use std::sync::{Arc, OnceLock};

use ndn_security::SecretKeeper;

static PROCESS: OnceLock<Arc<dyn SecretKeeper>> = OnceLock::new();

/// Hand in the keeper every PIB of this process is opened with. Called once,
/// by the binary's `main`; a second call is refused (the first one stays).
pub fn install(keeper: Arc<dyn SecretKeeper>) -> Result<(), &'static str> {
    PROCESS
        .set(keeper)
        .map_err(|_| "the process keeper is already installed")
}

/// The keeper every PIB of this process is opened with: the one `main`
/// installed, or none.
pub fn process() -> Option<Arc<dyn SecretKeeper>> {
    PROCESS.get().cloned()
}
