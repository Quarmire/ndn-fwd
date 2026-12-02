//! The process's keeper: what opens the PIB's keys and secrets sealed by the
//! OS keychain, and an `os-keyring` namespace root. Every PIB this process
//! opens is opened with it.
//!
//! Only `main` builds it ([`install_os`], first thing): built with
//! `os-keyring`, the OS keychain ([`ndn_keychain::OsKeychain`]: Secret
//! Service, Keychain, Credential Manager); without it there is none, and a
//! key kept in the keychain is refused `key-store-not-built`. Nothing else
//! builds one, so the unit tests never reach the user's keychain: a test
//! that needs a keeper passes a `MemoryKeeper` where the PIB is opened.

use std::sync::{Arc, OnceLock};

use ndn_security::SecretKeeper;

static PROCESS: OnceLock<Arc<dyn SecretKeeper>> = OnceLock::new();

/// Install this build's OS keeper (if any). `main` calls it once, before
/// anything opens a PIB.
pub(crate) fn install_os() {
    #[cfg(feature = "os-keyring")]
    {
        let _ = PROCESS.set(Arc::new(ndn_keychain::OsKeychain::new()));
    }
}

/// The keeper every PIB of this process is opened with: the one `main`
/// installed, or none.
pub(crate) fn process() -> Option<Arc<dyn SecretKeeper>> {
    PROCESS.get().cloned()
}
