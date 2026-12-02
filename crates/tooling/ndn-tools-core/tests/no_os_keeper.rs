//! The library never builds an OS keeper: only a binary's `main` does and
//! hands it in. A test (or embedder) linking the library reaches no keychain.

#[test]
fn the_library_alone_has_no_keeper() {
    assert!(ndn_tools_core::keeper::process().is_none());
}
