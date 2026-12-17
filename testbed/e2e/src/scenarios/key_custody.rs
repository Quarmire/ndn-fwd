//! key-custody: device keys sealed by the OS keychain (SHAPES-R8 §3), on a
//! Secret Service of the scenario's own.
//!
//! The harness starts `dbus-run-session` with a bus listening at a socket in
//! the scenario's directory, running `gnome-keyring-daemon --foreground
//! --unlock --components=secrets` with a password on stdin: the login
//! collection is made, unlocked and the default. Every binary of the scenario is given
//! that bus (`Bins::env`); the user's keychain is never reached (the
//! namespace starts without the user's session bus).
//!
//! Topology: root (10.200.0.1, root device + CA) ← phone (.2) and tab (.3).
//! Each node's PIB keeps its keys in files as added; phone and root then
//! move them into the keychain (`ndn-fwd key protect --all`), restart, and
//! sign and issue with them: phone's Data validates at root, phone renews,
//! and tab is issued a certificate by the CA whose key the keychain seals.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::run::Op;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario};
use crate::world::{CaCfg, Enrolment, NodeCfg};

const NS: &str = "/kc";

fn n(s: &str) -> String {
    format!("{NS}{s}")
}

/// The plaintext private-key files a PIB key directory holds while the key
/// is kept in a file (ndn-security `pib.rs`).
const KEY_PLAIN: &[&str] = &["private.pkcs8.der", "private.key"];
/// The sealed private key of a key the keychain keeps.
const KEY_SEALED: &str = "private.sealed";

/// A session bus config: one listening socket at `bus`, everything allowed
/// (the only clients are this scenario's processes).
fn bus_config(bus: &Path) -> String {
    format!(
        "<!DOCTYPE busconfig PUBLIC \"-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN\"\n \
         \"http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd\">\n\
         <busconfig>\n  <type>session</type>\n  <listen>unix:path={}</listen>\n  \
         <auth>EXTERNAL</auth>\n  <policy context=\"default\">\n    \
         <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    \
         <allow eavesdrop=\"true\"/>\n    <allow own=\"*\"/>\n  </policy>\n</busconfig>\n",
        bus.display()
    )
}

/// A private directory (0700), made fresh.
fn private_dir(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {e}", p.display()))
}

/// Start the scenario's Secret Service; the bus address once a client can
/// use it (`ndn-fwd key store os-keyring` on a scratch PIB succeeds: the
/// keychain is reachable and its default collection unlocked).
fn start_secret_service(cx: &mut Cx<'_>) -> Result<String, String> {
    let dir = cx.w.dir.join("secret-service");
    let (home, runtime) = (dir.join("home"), dir.join("run"));
    for d in [&dir, &home, &runtime] {
        private_dir(d)?;
    }
    let bus = dir.join("bus");
    let config = dir.join("session.conf");
    fs::write(&config, bus_config(&bus)).map_err(|e| format!("{}: {e}", config.display()))?;
    let address = format!("unix:path={}", bus.display());
    let op = Op::new("dbus-run-session", PathBuf::from("dbus-run-session"))
        .arg(format!("--config-file={}", config.display()))
        .args([
            "--",
            "sh",
            "-c",
            "printf '%s' \"$E2E_KEYRING_PASSWORD\" | exec gnome-keyring-daemon --foreground \
             --unlock --components=secrets",
        ])
        .env("E2E_KEYRING_PASSWORD", "e2e login keyring")
        .env("HOME", home.display().to_string())
        .env("XDG_DATA_HOME", home.join("data").display().to_string())
        .env("XDG_RUNTIME_DIR", runtime.display().to_string());
    cx.note(&format!("$ {} &", op.display()));
    let proc = op
        .spawn_logged(&dir.join("secret-service.log"), "secret-service")
        .map_err(|e| {
            format!("{e}: key-custody needs dbus-run-session and gnome-keyring-daemon on PATH")
        })?;
    // Stopped with the scenario's producers (before its daemons).
    cx.w.producers.push(("secret-service".into(), proc));
    cx.w.bins.env = vec![("DBUS_SESSION_BUS_ADDRESS".into(), address.clone())];
    let probe = dir.join("probe-pib").display().to_string();
    // A start-up bound for an outside daemon, not a correctness timer: the
    // probe's success is the readiness signal. 20 s was missed once at the end
    // of a loaded full run while the scenario passed alone three times.
    wait_for(
        cx,
        "the private Secret Service answers, unlocked",
        Duration::from_secs(60),
        |cx| {
            let op = cx
                .tool("ndn-fwd")
                .args(["key", "store", "os-keyring", "--pib", &probe]);
            Ok(cx.exec(op).success())
        },
    )?;
    cx.evidence(&format!("Secret Service on {address}"));
    Ok(address)
}

/// Every key directory of `pib` holding a private key: (key dir, sealed).
fn private_keys(pib: &Path) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    for k in fs::read_dir(pib.join("keys"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let dir = k.path();
        let plain = KEY_PLAIN.iter().any(|f| dir.join(f).exists());
        let sealed = dir.join(KEY_SEALED).exists();
        if plain || sealed {
            out.push((dir, sealed && !plain));
        }
    }
    out
}

/// Each key's `(name, custody)` and the `keys_in_files` line, if any.
type Custody = (Vec<(String, String)>, Option<String>);

/// `ndn-fwd status` on `node`'s PIB: its [`Custody`].
fn custody(cx: &mut Cx<'_>, node: &str) -> StepResult<Custody> {
    let op = cx
        .tool("ndn-fwd")
        .args(["status", "--pib"])
        .arg(cx.w.node(node).pib().display().to_string());
    let out = cx.ok(op, "status")?;
    let keys = out
        .kv_all("key")
        .iter()
        .filter_map(|v| {
            let (name, rest) = v.split_once(" (")?;
            Some((name.to_owned(), rest.trim_end_matches(')').to_owned()))
        })
        .collect();
    Ok((keys, out.kv("keys_in_files")))
}

/// `key protect --all` on `node` (its daemon stopped): every key it held in
/// a file is sealed, no plaintext is left, and status shows each key in the
/// keychain and no keys in files.
fn protect_all(cx: &mut Cx<'_>, node: &str) -> StepResult<()> {
    let pib = cx.w.node(node).pib();
    let before = private_keys(&pib);
    if before.is_empty() || before.iter().any(|(_, sealed)| *sealed) {
        return Err(format!(
            "{node}: expected only file keys before protect, got {before:?}"
        ));
    }
    let (_, in_files) = custody(cx, node)?;
    if in_files.is_none() {
        return Err(format!("{node}: status does not show keys in files"));
    }
    let op = cx
        .tool("ndn-fwd")
        .args(["key", "protect", "--all", "--pib"])
        .arg(pib.display().to_string());
    cx.ok(op, "key protect --all")?;
    let after = private_keys(&pib);
    if after.len() != before.len() || after.iter().any(|(_, sealed)| !sealed) {
        return Err(format!(
            "{node}: after protect, keys {after:?} (before {before:?}): every key must be \
             sealed, no plaintext left"
        ));
    }
    let (keys, in_files) = custody(cx, node)?;
    if in_files.is_some() || keys.is_empty() || keys.iter().any(|(_, c)| c != "os-keyring") {
        return Err(format!(
            "{node}: status after protect: keys {keys:?}, keys_in_files {in_files:?}"
        ));
    }
    cx.evidence(&format!(
        "{node}: {} keys sealed by the keychain, no plaintext key file left",
        after.len()
    ));
    Ok(())
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    sc.world.add(
        "root",
        1,
        NodeCfg {
            links: vec![link("phone", 2), link("tab", 3)],
            routes: vec![route(n("/member/phone"), "phone")],
            ..Default::default()
        },
    );
    for (node, host) in [("phone", 2), ("tab", 3)] {
        sc.world.add(
            node,
            host,
            NodeCfg {
                links: vec![link("root", 1)],
                routes: vec![route(NS, "root")],
                ..Default::default()
            },
        );
    }

    sc.step(
        "a private Secret Service starts (dbus-run-session + gnome-keyring, unlocked)",
        |cx| start_secret_service(cx).map(|_| ()),
    )?;
    let root = sc.step(
        "init the root device (sealed-file root; device and CA keys in files)",
        |cx| init_root(cx, "root", NS, "desk", Enrolment::ByInvite),
    )?;
    sc.step("start the root device's daemon with its CA", |cx| {
        cx.w.node_mut("root").cfg.identity = Some(root.identity.clone());
        cx.w.node_mut("root").cfg.ca = Some(CaCfg {
            prefix: NS.into(),
            identity: n("/CA"),
            member_days: Some(1),
        });
        cx.start("root")
    })?;
    let invites = sc.step("make two member invites at the running CA", |cx| {
        mint(cx, "root", NS, &root.fp, 2, Some("2h"))
    })?;
    let phone_cert = sc.step("phone enrols with an invite (its key in a file)", |cx| {
        cx.start("phone")?;
        enroll(cx, "phone", &invites[0], "phone", false, Some(1))
    })?;
    sc.step(
        "phone and root stop and move every key into the keychain (key protect --all)",
        |cx| {
            cx.concept("key custody (OS keychain)");
            cx.stop("phone");
            cx.stop("root");
            protect_all(cx, "phone")?;
            protect_all(cx, "root")
        },
    )?;
    let doc = content(20_000, 7);
    sc.step(
        "both restart and open their keys through the keychain: phone's Data validates at root",
        |cx| {
            cx.start("root")?;
            cx.start("phone")?;
            cx.publish("phone", &n("/member/phone/doc"), &doc, None, None)?;
            cx.fetch_ok("root", &n("/member/phone/doc"), &doc)
        },
    )?;
    sc.step(
        "phone renews: the same sealed key, a new certificate issued by the sealed CA key",
        |cx| {
            let before = cx.certs("phone");
            let op = cx
                .tool("ndn-fwd")
                .arg("renew")
                .arg("-c")
                .arg(cx.w.node("phone").cfg_arg());
            cx.ok(op, "renew")?;
            let renewed = new_cert(cx, "phone", &before)?;
            let key = |c: &str| c.split("/NDNCERT/").next().unwrap_or("").to_owned();
            if renewed == phone_cert || key(&renewed) != key(&phone_cert) {
                return Err(format!(
                    "renew must keep the key and change the certificate: {phone_cert} -> {renewed}"
                ));
            }
            let pib = cx.w.node("phone").pib();
            if private_keys(&pib).iter().any(|(_, sealed)| !sealed) {
                return Err("phone: a plaintext key appeared at renew".into());
            }
            cx.evidence(&format!("renewed {renewed}"));
            Ok(())
        },
    )?;
    sc.step(
        "tab enrols: the CA, its key in the keychain, issues its certificate",
        |cx| {
            let root_pib = cx.w.node("root").pib();
            cx.start("tab")?;
            let cert = enroll(cx, "tab", &invites[1], "tab", false, Some(1))?;
            if !cert.starts_with(&n("/member/tab/KEY/")) {
                return Err(format!("unexpected certificate {cert}"));
            }
            let issuers = crate::world::cert_issuers(&cx.w.node("tab").pib());
            if !issuers.iter().any(|i| i.starts_with(&n("/CA/KEY/"))) {
                return Err(format!(
                    "tab's certificate is not issued by the CA: {issuers:?}"
                ));
            }
            // Issuing read the CA key through the keychain; no plaintext of
            // it appeared in the root's PIB.
            if private_keys(&root_pib).iter().any(|(_, sealed)| !sealed) {
                return Err("root: a plaintext key appeared while issuing".into());
            }
            cx.evidence(&format!("tab certified {cert} by the sealed CA key"));
            Ok(())
        },
    )?;
    Ok(())
}
