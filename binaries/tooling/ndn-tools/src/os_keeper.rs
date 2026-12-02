//! The one place a tool builds the OS keeper: its `main` calls [`install`]
//! before anything opens a PIB. Built without `os-keyring` there is none, and
//! a key kept in the keychain is refused `key-store-not-built`.

/// Install this build's OS keeper (if any) as the process keeper.
pub fn install() {
    #[cfg(feature = "os-keyring")]
    {
        // The first and only call: `main` runs it once.
        let _ =
            ndn_tools_core::keeper::install(std::sync::Arc::new(ndn_keychain::OsKeychain::new()));
    }
}
