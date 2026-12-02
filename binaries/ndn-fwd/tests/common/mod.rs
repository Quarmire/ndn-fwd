//! A daemon spawned by a test never sees the developer's PIB or keychain:
//! `HOME` is a temp dir whose default PIB (`$HOME/.ndn/pib`) is made first
//! with `new_keys = "file"` recorded, and the session bus is out of reach
//! (no `DBUS_SESSION_BUS_ADDRESS`; `XDG_RUNTIME_DIR` is a fresh private dir,
//! so its default `bus` socket is not the login session's). On macOS the
//! login keychain is not reached through these variables; there the
//! isolated PIB with `file` recorded is what keeps it untouched.

use std::path::Path;
use std::process::Command;

/// `ndn-fwd -c <conf>` with its home under `dir`.
pub fn isolated_fwd(dir: &Path, conf: &Path) -> Command {
    let home = dir.join("home");
    let pib = home.join(".ndn").join("pib");
    std::fs::create_dir_all(pib.parent().expect("pib parent")).expect("make test HOME");
    if !pib.exists() {
        ndn_security::FilePib::create(&pib, None, ndn_security::KeyStore::File)
            .expect("test PIB with new_keys = file");
    }
    let runtime = dir.join("run");
    std::fs::create_dir_all(&runtime).expect("make test XDG_RUNTIME_DIR");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))
            .expect("XDG_RUNTIME_DIR only we can open");
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ndn-fwd"));
    cmd.arg("-c")
        .arg(conf)
        .env("HOME", &home)
        .env("XDG_RUNTIME_DIR", &runtime)
        .env_remove("DBUS_SESSION_BUS_ADDRESS");
    cmd
}
