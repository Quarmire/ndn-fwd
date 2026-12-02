//! The library never builds an OS keeper: only the binary's `main` does and
//! hands it in. A test linking the library reaches no keychain.

#[test]
fn the_library_alone_has_no_keeper() {
    assert!(ndn_tui::keeper::process().is_none());
}
