//! The TUI's keeper: what opens the keys and namespace roots of the key
//! storage sealed by the OS keychain. Every PIB the TUI opens is opened with it.
//!
//! This library never builds one: the binary's `main` builds the OS keychain
//! (when built with `os-keyring`) and hands it in with [`install`] before
//! anything opens a PIB. Until then there is none, and a key kept in the
//! keychain is refused `key-store-not-built` — so a test linking this library
//! never reaches the user's keychain.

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
