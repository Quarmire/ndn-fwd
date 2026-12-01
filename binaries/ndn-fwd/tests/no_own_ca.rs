//! ndn-fwd runs its namespace CAs through `ndn_namespace::ca_host`; it does
//! not build a CA of its own. No source of the daemon constructs an
//! `NdncertCa` or a challenge handler, and only `schema_cmd` (the offline
//! schema tooling) opens a CA store directly.

use std::path::{Path, PathBuf};

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source dir reads") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn ndn_fwd_runs_no_ca_of_its_own() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_sources(&src, &mut files);
    assert!(!files.is_empty(), "no sources under {}", src.display());

    const CHALLENGES: [&str; 7] = [
        "NopChallenge::new",
        "PinChallenge::new",
        "EmailChallenge::new",
        "TokenChallenge::new",
        "DeviceApprovalChallenge::new",
        "PossessionChallenge::new",
        "YubikeyHotpChallenge::new",
    ];
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("source reads");
        let rel = file.strip_prefix(&src).unwrap().display().to_string();
        if text.contains("NdncertCa") {
            found.push(format!("{rel}: builds an NdncertCa"));
        }
        for c in CHALLENGES {
            if text.contains(c) {
                found.push(format!("{rel}: constructs a challenge handler ({c})"));
            }
        }
        if text.contains("FileCaStore::open") && rel != "schema_cmd.rs" {
            found.push(format!("{rel}: opens a CA store (FileCaStore::open)"));
        }
    }
    assert!(
        found.is_empty(),
        "run namespace CAs through ndn_namespace::ca_host (PreparedCa / CaHost) instead:\n{}",
        found.join("\n")
    );
}
