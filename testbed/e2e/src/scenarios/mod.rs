//! The scenarios, and the steps several of them share.

use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::run::Op;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{Enrolment, addr, now_unix, parse_utc};

mod address_change;
mod approval;
mod channels;
mod compromised;
mod data_host;
mod destroyed;
mod device_ending;
mod direct_paths;
mod dv;
mod folder;
mod follower;
mod invite;
mod joined;
mod kept;
mod key_custody;
mod lifecycle;
mod membership;
mod multi_prefix;
mod negatives;
mod notes;
mod on_demand;
mod pairing;
mod phone_links;
mod quic_links;
mod relays;
mod self_certifying;
mod shared;
mod stolen;
mod tui;

pub const ALL: &[&str] = &[
    "lifecycle",
    "lifecycle-push",
    "recovery-destroyed",
    "recovery-compromised",
    "negatives",
    "approval",
    "quic-links",
    "direct-paths",
    "phone-links",
    "pairing",
    "device-ending",
    "relays",
    "on-demand",
    "membership",
    "multi-prefix",
    "tui",
    "dv",
    "notes",
    "shared",
    "stolen",
    "folder",
    "invite",
    "self-certifying",
    "follower",
    "address-change",
    "channels",
    "joined",
    "kept",
    "kept-recovery",
    "kept-found",
    "kept-back",
    "kept-twice",
    "key-custody",
];

pub fn run(name: &str, sc: &mut Scenario) -> Result<(), Abort> {
    match name {
        "lifecycle" => lifecycle::run(sc, false),
        "lifecycle-push" => lifecycle::run(sc, true),
        "recovery-destroyed" => destroyed::run(sc),
        "recovery-compromised" => compromised::run(sc),
        "negatives" => negatives::run(sc),
        "approval" => approval::run(sc),
        "device-ending" => device_ending::run(sc),
        "quic-links" => quic_links::run(sc),
        "direct-paths" => direct_paths::run(sc),
        "phone-links" => phone_links::run(sc),
        "pairing" => pairing::run(sc),
        "relays" => relays::run(sc),
        "on-demand" => on_demand::run(sc),
        "membership" => membership::run(sc),
        "multi-prefix" => multi_prefix::run(sc),
        "tui" => tui::run(sc),
        "dv" => dv::run(sc),
        "notes" => notes::run(sc),
        "shared" => shared::run(sc),
        "stolen" => stolen::run(sc),
        "folder" => folder::run(sc),
        "invite" => invite::run(sc),
        "self-certifying" => self_certifying::run(sc),
        "follower" => follower::run(sc),
        "address-change" => address_change::run(sc),
        "channels" => channels::run(sc),
        "joined" => joined::run(sc),
        "kept" => kept::run(sc),
        "kept-recovery" => kept::run_recovery(sc),
        "kept-found" => kept::run_found(sc),
        "kept-back" => kept::run_back(sc),
        "kept-twice" => kept::run_twice(sc),
        "key-custody" => key_custody::run(sc),
        other => unreachable!("unknown scenario {other}"),
    }
}

pub const ROOT_PASS: &str = "e2e root passphrase: correct horse";
pub const NEW_ROOT_PASS: &str = "e2e replacement root passphrase";
pub const KIT_PASS: &str = "e2e kit passphrase: battery staple";
pub const KIT2_PASS: &str = "e2e second kit passphrase";
pub const WRONG_PASS: &str = "not the passphrase";

pub fn link(name: &str, host: u8) -> (String, Ipv4Addr) {
    (name.to_owned(), addr(host))
}

pub fn route(prefix: impl Into<String>, link: &str) -> (String, String) {
    (prefix.into(), link.to_owned())
}

/// Random bytes (the content a member publishes).
pub fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed
        ^ (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0));
    (0..len)
        .map(|_| {
            // xorshift64*
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8
        })
        .collect()
}

/// What `ndn-fwd init` (or `recover`) tells the operator about a root.
#[derive(Clone, Debug)]
pub struct RootInfo {
    pub fp: String,
    /// `anchor_uri_fp`: namespace + expected fingerprint (+ version).
    pub link_fp: String,
    /// `anchor_uri`: the whole trust context inline.
    pub link_inline: String,
    /// `[security] identity` to sign as.
    pub identity: String,
    pub ca_key: String,
}

/// The first whitespace-separated token of a `key = value` value.
pub fn first(v: Option<String>) -> Option<String> {
    v.and_then(|s| s.split_whitespace().next().map(str::to_owned))
}

pub fn root_info(out: &crate::run::Out) -> StepResult<RootInfo> {
    let need = |k: &str| first(out.kv(k)).ok_or_else(|| format!("no `{k}` in the output"));
    let identity = out
        .kv_all("identity")
        .first()
        .map(|s| s.trim_matches('"').to_owned())
        .ok_or("no [security] identity line in the output")?;
    Ok(RootInfo {
        fp: need("anchor_fp")?,
        link_fp: need("anchor_uri_fp")?,
        link_inline: need("anchor_uri")?,
        identity,
        ca_key: need("ca_key")?,
    })
}

/// `ndn-fwd init` with a sealed-file root on `node`'s PIB, the namespace
/// made with `enrolment`.
pub fn init_root(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    device: &str,
    enrolment: Enrolment,
) -> StepResult<RootInfo> {
    init_root_with(cx, node, ns, device, false, enrolment).map(|(info, _)| info)
}

/// `ndn-fwd init` with a sealed-file root on `node`'s PIB, the namespace
/// made with `enrolment` (which `node`'s CA tables then state too); with
/// `config`, `-c` names `node`'s config, written first from its current
/// settings (its `[ca]` link keys and `[[ca.relay]]` go into the trust
/// context), else a stated `enrolment` alone is passed by `-c`. The init
/// output too.
pub fn init_root_with(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    device: &str,
    config: bool,
    enrolment: Enrolment,
) -> StepResult<(RootInfo, crate::run::Out)> {
    init_root_in(cx, node, ns, device, config, enrolment, RootIn::SealedFile)
}

/// Where `init` keeps the namespace root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootIn {
    /// A SafeBag sealed by the passphrase: every root operation asks for it.
    SealedFile,
    /// Plaintext in the PIB (`--root-store file`): the root unlocks without a secret,
    /// as a root signing unattended (`end-keys --yes`) needs.
    File,
}

/// [`init_root`] with the root in plaintext in the PIB ([`RootIn::File`]).
pub fn init_root_unattended(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    device: &str,
    enrolment: Enrolment,
) -> StepResult<RootInfo> {
    init_root_in(cx, node, ns, device, false, enrolment, RootIn::File).map(|(info, _)| info)
}

/// [`init_root_with`], the root kept in `store`.
fn init_root_in(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    device: &str,
    config: bool,
    enrolment: Enrolment,
    store: RootIn,
) -> StepResult<(RootInfo, crate::run::Out)> {
    cx.w.node_mut(node).cfg.enrolment = enrolment;
    let pib = cx.w.node(node).pib();
    let mut op = cx
        .tool("ndn-fwd")
        .args(["init", "--namespace", ns, "--device", device, "--pib"])
        .arg(pib.display().to_string())
        .args([
            "--root-store",
            match store {
                RootIn::SealedFile => "sealed-file",
                RootIn::File => "file",
            },
        ])
        .env("NDN_ROOT_PASSPHRASE", ROOT_PASS);
    if config {
        let n = cx.w.node(node);
        std::fs::write(n.config(), n.render())
            .map_err(|e| format!("{}: {e}", n.config().display()))?;
        op = op.arg("-c").arg(n.cfg_arg());
    } else if enrolment != Enrolment::NewDefault {
        let path = cx.w.node(node).dir.join("init.toml");
        let stated = format!(
            "[[ca]]\nenabled = false\nprefix = \"{ns}\"\nidentity = \"{ns}/CA\"\n{}",
            enrolment.keys()
        );
        std::fs::write(&path, stated).map_err(|e| format!("{}: {e}", path.display()))?;
        op = op.arg("-c").arg(path.display().to_string());
    }
    let out = cx.ok(op, "init")?;
    cx.expect_version(node, ns, 1)?;
    let info = root_info(&out)?;
    if store == RootIn::File {
        return Ok((info, out));
    }
    // Each trusted prefix's root store sits in its own directory
    // (`<pib>/root/<hex of the prefix>/`), beside the others of the PIB.
    let ns_name: ndn_packet::Name = ns.parse().map_err(|e| format!("{ns}: {e:?}"))?;
    let sealed = ndn_cert::root_store_dir(&pib, &ns_name).join("root.safebag");
    if !sealed.exists() {
        return Err(format!(
            "init: no sealed root ({}) in the PIB",
            sealed.display()
        ));
    }
    // The root's private key is sealed, never a PIB key.
    let root_keys: Vec<String> = cx
        .certs(node)
        .into_iter()
        .filter(|c| c.starts_with(&format!("{ns}/KEY/")))
        .collect();
    if !root_keys.is_empty() {
        return Err(format!(
            "init: a root key sits in the PIB in plaintext: {root_keys:?}"
        ));
    }
    Ok((info, out))
}

/// An invite the CA made: its id (to withdraw it) and its link (to hand
/// on).
#[derive(Clone, Debug)]
pub struct Invite {
    pub id: String,
    pub link: String,
}

/// `ndn-fwd-tokens new` at the running CA of `ns` on `node`: member invites.
/// Each link must carry `fp`, the namespace's expected fingerprint.
pub fn mint(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    fp: &str,
    count: u32,
    ttl: Option<&str>,
) -> StepResult<Vec<Invite>> {
    mint_as(cx, node, ns, fp, "member", count, ttl)
}

/// `ndn-fwd-tokens new` at the running CA of `ns` on `node` (its daemon
/// makes and records them): invites for `role` (`member`, `node` or `guest`), each
/// link carrying `fp`.
pub fn mint_as(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    fp: &str,
    role: &str,
    count: u32,
    ttl: Option<&str>,
) -> StepResult<Vec<Invite>> {
    let mut op = cx
        .tool("ndn-fwd-tokens")
        .arg("-c")
        .arg(cx.w.node(node).cfg_arg())
        .args(["new", "--namespace", ns, "--role", role])
        .arg("--count")
        .arg(count.to_string());
    if let Some(t) = ttl {
        op = op.arg("--ttl").arg(t);
    }
    let out = cx.ok(op, "make invites")?;
    let ids = out.kv_all("id");
    let tokens: Vec<String> = out
        .kv_all("token")
        .iter()
        .filter_map(|v| v.split('"').nth(1).map(str::to_owned))
        .collect();
    let links = out.kv_all("invite");
    if ids.len() != count as usize
        || tokens.len() != count as usize
        || links.len() != count as usize
    {
        return Err(format!(
            "expected {count} invites, got ids {ids:?}, tokens {tokens:?}, links {links:?}"
        ));
    }
    // The link is read as an envelope: `InviteLink` also refuses an expired
    // token by the wall clock, and an invite made to expire in a second may
    // be expired by the time it is read here. Expiry is a step's own check.
    for (link, token) in links.iter().zip(&tokens) {
        let ndn_trust_envelope::TrustEnvelope::Invite {
            token: carried_token,
            anchor_fingerprint,
            ..
        } = ndn_trust_envelope::TrustEnvelope::from_uri(link)
            .map_err(|e| format!("unreadable invite link {link}: {e}"))?
        else {
            return Err(format!("{link} is not an invite link"));
        };
        if &carried_token != token {
            return Err(format!(
                "the link {link} carries another token than {token}"
            ));
        }
        let carried =
            anchor_fingerprint.map(|f| f.iter().map(|b| format!("{b:02x}")).collect::<String>());
        if carried.as_deref() != Some(fp) {
            return Err(format!(
                "the invite carries the fingerprint {carried:?}, not the root's {fp}"
            ));
        }
    }
    Ok(ids
        .into_iter()
        .zip(links)
        .map(|(id, link)| Invite { id, link })
        .collect())
}

/// `ndn-fwd-tokens list` at the running CA on `node`: each invite's id and
/// state (`outstanding`, `redeemed`, `withdrawn`, `expired`), pairing codes
/// among them. The listing carries no token (a line `token` fails the step).
pub fn invite_states(cx: &mut Cx<'_>, node: &str) -> StepResult<Vec<(String, String)>> {
    let op = cx
        .tool("ndn-fwd-tokens")
        .arg("-c")
        .arg(cx.w.node(node).cfg_arg())
        .arg("list");
    let out = cx.ok(op, "list invites")?;
    if !out.kv_all("token").is_empty() || !out.kv_all("invite").is_empty() {
        return Err(format!(
            "`ndn-fwd-tokens list` shows a token or link: {}",
            out.stdout
        ));
    }
    let ids = out.kv_all("id");
    let states = out.kv_all("state");
    if ids.len() != states.len() {
        return Err(format!("an invite without its state: {}", out.stdout));
    }
    Ok(ids.into_iter().zip(states).collect())
}

/// The state the CA on `node` lists the invite `id` in, waiting up to
/// `within` for it to read `want`.
pub fn wait_invite_state(
    cx: &mut Cx<'_>,
    node: &str,
    id: &str,
    want: &str,
    within: Duration,
) -> StepResult<()> {
    wait_for(
        cx,
        &format!("{node} lists the invite {id} {want}"),
        within,
        |cx| {
            let listed = invite_states(cx, node)?;
            match listed.iter().find(|(i, _)| i == id) {
                Some((_, state)) => Ok(state == want),
                None => Err(format!("{node} does not list the invite {id}: {listed:?}")),
            }
        },
    )?;
    cx.evidence(&format!("{node} lists the invite {id} {want}"));
    Ok(())
}

/// `ca/issued-list` of the CA of `ns` on `node`, over its management socket
/// (the verb the TUI's Members section reads): each key and its `state`
/// object (`{"state": "valid", "until": …}`, …), in the listing's order.
pub fn issued_states(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
) -> StepResult<Vec<(String, serde_json::Value)>> {
    let sock = cx.w.node(node).sock().display().to_string();
    let ca: ndn_packet::Name = ns.parse().map_err(|e| format!("{ns}: {e:?}"))?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let listings = rt.block_on(async move {
        let client = ndn_ipc::MgmtClient::connect(&sock)
            .await
            .map_err(|e| e.to_string())?;
        client
            .ca_issued_list(Some(&ca))
            .await
            .map_err(|e| format!("ca/issued-list refused: {e}"))
    })?;
    let mut out = Vec::new();
    for listing in listings {
        for entry in listing.certificates {
            let state = serde_json::to_value(&entry.state).map_err(|e| e.to_string())?;
            out.push((entry.key, state));
        }
    }
    Ok(out)
}

/// Wait up to `within` until the CA of `ns` on `node` lists a key under
/// `identity` (`<ns>/<role>/<device>`) in the state `want`; that key and its
/// state object.
pub fn wait_issued_state(
    cx: &mut Cx<'_>,
    node: &str,
    ns: &str,
    identity: &str,
    want: &str,
    within: Duration,
) -> StepResult<(String, serde_json::Value)> {
    let prefix = format!("{identity}/KEY/");
    let mut found = None;
    wait_for(
        cx,
        &format!("{node} lists {identity} {want}"),
        within,
        |cx| {
            found = issued_states(cx, node, ns)?
                .into_iter()
                .find(|(key, state)| key.starts_with(&prefix) && state["state"] == want);
            Ok(found.is_some())
        },
    )?;
    let (key, state) = found.ok_or("unreachable: the wait ended without a match")?;
    cx.evidence(&format!("{node} lists {key}: {state}"));
    Ok((key, state))
}

/// `ndn-fwd enroll <invite> --device <device>` on `node`; the new
/// certificate's name, checked to be in the PIB and issued for at most
/// `max_days`.
pub fn enroll(
    cx: &mut Cx<'_>,
    node: &str,
    invite: &Invite,
    device: &str,
    force: bool,
    max_days: Option<i64>,
) -> StepResult<String> {
    let before = cx.certs(node);
    let mut op = cx
        .tool("ndn-fwd")
        .arg("enroll")
        .arg(&invite.link)
        .args(["--device", device, "-c"])
        .arg(cx.w.node(node).cfg_arg());
    if force {
        op = op.arg("--force");
    }
    let out = cx.ok(op, "enroll")?;
    let new_cert = new_cert(cx, node, &before)?;
    if let Some(days) = max_days {
        check_lifetime(&out, days)?;
    }
    Ok(new_cert)
}

/// `node` becomes a `node` device of `ns` on the approval of the node
/// named `root` (the root device running `ns`'s CA).
pub fn enroll_by_approval(
    cx: &mut Cx<'_>,
    ns: &str,
    root_link: &str,
    node: &str,
) -> StepResult<()> {
    enroll_by_approval_at(cx, ns, root_link, "root", node)
}

/// `node` becomes a `node` device of `ns` on the approval of `root`, the
/// node running `ns`'s CA.
pub fn enroll_by_approval_at(
    cx: &mut Cx<'_>,
    ns: &str,
    root_link: &str,
    root: &str,
    node: &str,
) -> StepResult<()> {
    let cert = enroll_approved(cx, root_link, root, node, "node", node, false)?;
    if !cert.starts_with(&format!("{ns}/node/{node}/KEY/")) {
        return Err(format!(
            "{node} was certified {cert}, not as {ns}/node/{node}"
        ));
    }
    Ok(())
}

/// `ndn-fwd enroll <link> --role <role> --device <device> [--force]` on
/// `node`, approved on `ca` (the node running the namespace's CA) by the
/// code it shows; the new certificate's name, once `node` holds it.
pub fn enroll_approved(
    cx: &mut Cx<'_>,
    link: &str,
    ca: &str,
    node: &str,
    role: &str,
    device: &str,
    force: bool,
) -> StepResult<String> {
    let before = cx.certs(node);
    let mut op = cx
        .tool("ndn-fwd")
        .arg("enroll")
        .arg(link)
        .args(["--role", role, "--device", device, "-c"])
        .arg(cx.w.node(node).cfg_arg());
    if force {
        op = op.arg("--force");
    }
    let out = cx.ok(op, &format!("enroll --role {role}"))?;
    let code = out.kv("code").ok_or("no code in the enroll output")?;
    let approve = cx
        .tool("ndn-fwd")
        .args(["approvals", "approve"])
        .args(code.split_whitespace())
        .arg("-c")
        .arg(cx.w.node(ca).cfg_arg());
    cx.ok(approve, "approve")?;
    let identity = format!("/{role}/{device}/KEY/");
    let start = Instant::now();
    loop {
        if let Ok(cert) = new_cert(cx, node, &before)
            && cert.contains(&identity)
        {
            return Ok(cert);
        }
        if start.elapsed() > SHORT {
            return Err(format!(
                "{node} holds no {role}/{device} certificate {}s after the approval",
                SHORT.as_secs()
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// The certificate in `node`'s PIB that `before` did not list.
pub fn new_cert(cx: &Cx<'_>, node: &str, before: &[String]) -> StepResult<String> {
    let after = cx.certs(node);
    let fresh: Vec<&String> = after.iter().filter(|c| !before.contains(c)).collect();
    match fresh.as_slice() {
        [one] => Ok((*one).clone()),
        _ => Err(format!(
            "expected exactly one new certificate in {node}'s PIB; before {before:?}, after {after:?}"
        )),
    }
}

/// `valid_until` (e.g. `20270115T172028Z`) at most `days` from now.
pub fn check_lifetime(out: &crate::run::Out, days: i64) -> StepResult<()> {
    let v = first(out.kv("valid_until")).ok_or("no valid_until in the output")?;
    let iso = if v.contains('-') {
        v.clone()
    } else if v.len() == 16 {
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &v[0..4],
            &v[4..6],
            &v[6..8],
            &v[9..11],
            &v[11..13],
            &v[13..15]
        )
    } else {
        return Err(format!("unreadable valid_until {v}"));
    };
    let until = parse_utc(&iso).ok_or_else(|| format!("unreadable valid_until {v}"))?;
    let left = until - now_unix();
    if left <= 0 || left > days * 86400 + 300 {
        return Err(format!(
            "certificate valid until {v}: {left} s from now, expected at most {days} day(s)"
        ));
    }
    Ok(())
}

/// The 24 numbered words `recovery-kit create --format words` prints.
pub fn words(out: &crate::run::Out) -> StepResult<Vec<String>> {
    let w: Vec<String> = out
        .stdout
        .lines()
        .filter_map(|l| {
            let (n, word) = l.trim().split_once(". ")?;
            n.parse::<u32>().ok()?;
            let word = word.trim();
            word.chars()
                .all(|c| c.is_ascii_lowercase())
                .then(|| word.to_owned())
        })
        .collect();
    if w.len() == 24 {
        Ok(w)
    } else {
        Err(format!("expected 24 recovery words, found {}", w.len()))
    }
}

/// Fetch through each of `nodes`; every one must return `expect`.
pub fn fetch_all(cx: &mut Cx<'_>, nodes: &[&str], name: &str, expect: &[u8]) -> StepResult<()> {
    for n in nodes {
        cx.fetch_ok(n, name, expect)?;
    }
    Ok(())
}

/// Fetch `name` at `node` until it is delivered, within `within`: the link
/// or path it needs comes up (or becomes a full link) on its own.
pub fn fetch_within(
    cx: &mut Cx<'_>,
    node: &str,
    name: &str,
    expect: &[u8],
    within: Duration,
) -> StepResult<()> {
    let start = Instant::now();
    loop {
        match cx.fetch_ok(node, name, expect) {
            Ok(()) => {
                cx.note(&format!(
                    "{node} fetched {name} after {:.2}s",
                    start.elapsed().as_secs_f64()
                ));
                return Ok(());
            }
            Err(e) if start.elapsed() > within => {
                return Err(format!("after {}s: {e}", within.as_secs()));
            }
            Err(_) => thread::sleep(Duration::from_millis(250)),
        }
    }
}

/// Wait until `done`, polling; how long it took.
pub fn wait_for(
    cx: &mut Cx<'_>,
    what: &str,
    within: Duration,
    mut done: impl FnMut(&mut Cx<'_>) -> StepResult<bool>,
) -> StepResult<Duration> {
    let start = Instant::now();
    loop {
        if done(cx)? {
            let took = start.elapsed();
            cx.note(&format!("{what} after {:.2}s", took.as_secs_f64()));
            return Ok(took);
        }
        if start.elapsed() > within {
            return Err(format!("not within {}s: {what}", within.as_secs()));
        }
        thread::sleep(Duration::from_millis(200));
    }
}

pub const SHORT: Duration = Duration::from_secs(30);

/// UDP between two addresses dropped by nftables table `table` in the
/// harness's namespace; the table is deleted (the cut restored) on drop.
pub struct UdpCut {
    table: &'static str,
}

impl Drop for UdpCut {
    fn drop(&mut self) {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", self.table])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Drop UDP between `a` and `b`, both ways, as it leaves a socket in the
/// harness's namespace (on `lo` nothing is forwarded): the daemons bound to
/// those addresses stop hearing each other, every other pair still does.
pub fn cut_udp(
    cx: &mut Cx<'_>,
    table: &'static str,
    a: Ipv4Addr,
    b: Ipv4Addr,
) -> StepResult<UdpCut> {
    let ruleset = format!(
        "table inet {table} {{\n\
         \tchain output {{\n\
         \t\ttype filter hook output priority 0;\n\
         \t\tip saddr {a} ip daddr {b} meta l4proto udp drop;\n\
         \t\tip saddr {b} ip daddr {a} meta l4proto udp drop;\n\
         \t}}\n\
         }}\n"
    );
    let file = cx.w.dir.join(format!("{table}.nft"));
    fs::write(&file, ruleset).map_err(|e| format!("{}: {e}", file.display()))?;
    let op = Op::new("nft", PathBuf::from("nft"))
        .arg("-f")
        .arg(file.display().to_string());
    let out = cx.exec(op);
    if !out.success() {
        return Err(format!("nft -f {}: {}", file.display(), out.status_text()));
    }
    Ok(UdpCut { table })
}
