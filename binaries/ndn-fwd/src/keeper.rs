//! The process's keeper: what opens the PIB's keys and secrets sealed by the
//! OS keychain, and an `os-keyring` namespace root. Every PIB this process
//! opens is opened with it.
//!
//! Built with `os-keyring`, it is the OS keychain ([`ndn_keychain::OsKeychain`]:
//! Secret Service, Keychain, Credential Manager); without it there is none, and
//! a key kept in the keychain is refused `key-store-not-built`. The crate's own
//! unit tests never reach the user's keychain: there it is always `None`, and a
//! test that needs one passes a `MemoryKeeper` where the PIB is opened.

use std::sync::Arc;

use ndn_security::SecretKeeper;

/// The keeper every PIB of this process is opened with.
pub(crate) fn process() -> Option<Arc<dyn SecretKeeper>> {
    #[cfg(all(feature = "os-keyring", not(test)))]
    {
        Some(Arc::new(ndn_keychain::OsKeychain::new()))
    }
    #[cfg(any(not(feature = "os-keyring"), test))]
    {
        None
    }
}
