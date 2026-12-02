//! The TUI's keeper: what opens the keys and namespace roots of the key
//! storage sealed by the OS keychain. Every PIB the TUI opens is opened with it.
//!
//! Built with `os-keyring`, it is the OS keychain ([`ndn_keychain::OsKeychain`]:
//! Secret Service, Keychain, Credential Manager); without it there is none, and
//! a key kept in the keychain is refused `key-store-not-built`. Unit tests never
//! reach the user's keychain: there it is always `None`.

use std::sync::Arc;

use ndn_security::SecretKeeper;

/// The keeper every PIB of this process is opened with.
pub fn process() -> Option<Arc<dyn SecretKeeper>> {
    #[cfg(all(feature = "os-keyring", not(test)))]
    {
        Some(Arc::new(ndn_keychain::OsKeychain::new()))
    }
    #[cfg(any(not(feature = "os-keyring"), test))]
    {
        None
    }
}
