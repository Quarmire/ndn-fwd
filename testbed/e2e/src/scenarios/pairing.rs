//! pairing: a person pairs their phone with their namespace by a short code
//! (`ndn-rs/docs/specs/pairing.md`), the CA behind a NAT and reached through
//! the namespace's relay — `ndn-fwd pair` on both sides, the library's
//! `pair::ca` and `pair::join` beneath.
//!
//! Topology (the phone-links shape): an open community relay (10.200.0.2,
//! the root device of its own /pgr, listening for QUIC links); the laptop,
//! root device and CA of a self-certifying namespace `/user/<0xA1: SHA-256
//! of its root>` (`ndn-fwd init --self-certifying`, NS below), behind a
//! port-restricted cone NAT box (it dials, nothing reaches it unasked); the
//! phone (.4) and a tablet, daemons with empty PIBs that dial QUIC links. The
//! tablet runs in a network namespace of its own (a roamer of `nat.rs`, at
//! 10.1.1.2, never moved): once it listens for links on every address
//! (`0.0.0.0`), the QUIC port is its alone, not the relay's on the harness's
//! `lo`.
//! NS is made with a new namespace's default policy (every member
//! confirmed: an invite and the person's approval); `ndn-fwd schema update`
//! then signs v3 advertising the relay (`[[ca.relay]]`: its device name,
//! link key and endpoint). The relay holds NS's trust context (its genesis
//! from a link while its daemon is stopped, then v3 inline); no config holds
//! a route to NS or NS/CA.
//!
//! Proves: the relay routes NS/CA to the laptop because the laptop's link
//! hello proves the CA key (ndn-link §10, CA routes); a code made on the
//! laptop (`ndn-fwd pair`) carries the relay as its first contact, with no
//! `pair-lan-only` warning; the phone (`ndn-fwd pair <code>`) shows the same
//! six digits the laptop's `ndn-fwd approvals list` shows, and once the
//! person approves there it holds `NS/member/phone`; the code is listed
//! among the CA's invites (`ndn-fwd-tokens list`) `outstanding` while open
//! and `redeemed` once used, never with its token, and the laptop's
//! `ca/issued-list` then lists the phone's key `valid` until its signed
//! NotAfter; an ended code is refused with the reason the CA signed and
//! what to do (make a new code), never as a CA that did not answer: the
//! used code with `pair-used`, a withdrawn one with `pair-withdrawn`; a code
//! made for one minute is refused with `pair-expired` once its signed expiry
//! passed; an open code made before the CA's process restarts (same PIB)
//! still pairs the tablet afterwards.

use std::fs;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use super::data_host::{quic_faces_from, rib};
use super::direct_paths::{link_list, quic_faces};
use super::self_certifying::init_named;
use super::shared::FAST_LINKS;
use crate::nat::{Nat, NatKind};
use crate::run::Proc;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{CaCfg, NodeCfg, QUIC_PORT};

const RELAY_NS: &str = "/pgr";
const RELAY: u8 = 2;
const BOX: u8 = 1;
/// The tablet's roamer (`Nat::add_roamer`).
const TABLET: u8 = 1;

/// A code `ndn-fwd pair` made: its text, id, signed expiry and warnings.
pub(super) struct Made {
    pub(super) code: String,
    /// Its id among the CA's invites (`ndn-fwd-tokens list`/`withdraw`).
    pub(super) id: String,
    pub(super) contact: String,
    pub(super) until: u64,
    pub(super) warnings: Vec<String>,
}

/// `ndn-fwd pair [--role <role>] [--ttl <minutes>] [--device <device>]` on
/// `node`, the CA; the output must name the role (member unless given).
pub(super) fn make_code(
    cx: &mut Cx<'_>,
    node: &str,
    role: Option<&str>,
    ttl_minutes: Option<u64>,
    device: Option<&str>,
) -> StepResult<Made> {
    let mut op = cx.tool("ndn-fwd").arg("pair");
    if let Some(r) = role {
        op = op.args(["--role", r]);
    }
    if let Some(m) = ttl_minutes {
        op = op.args(["--ttl", &m.to_string()]);
    }
    if let Some(d) = device {
        op = op.args(["--device", d]);
    }
    let op = op.arg("-c").arg(cx.w.node(node).cfg_arg());
    let out = cx.ok(op, "pair (make a code)")?;
    let code = out.kv("code").ok_or("no code in `ndn-fwd pair`'s output")?;
    let contact = out
        .kv("contact")
        .ok_or("no contact in `ndn-fwd pair`'s output")?;
    let until = out
        .kv("until_secs")
        .and_then(|u| u.parse().ok())
        .ok_or("no until_secs in `ndn-fwd pair`'s output")?;
    let id = out.kv("id").ok_or("no id in `ndn-fwd pair`'s output")?;
    let want = role.unwrap_or("member");
    if out.kv("role").as_deref() != Some(want) {
        return Err(format!(
            "`ndn-fwd pair` made no {want} code: {}",
            out.stdout
        ));
    }
    cx.evidence(&format!(
        "{node} made the code {code:?} (id {id}, contact {contact}, until {until})"
    ));
    Ok(Made {
        code,
        id,
        contact,
        until,
        warnings: out.kv_all("warning"),
    })
}

/// `ndn-fwd pair <code>` on `node`, which must be refused: its `refused`
/// code, `next` step and the sentence.
pub(super) fn pair_refused(
    cx: &mut Cx<'_>,
    node: &str,
    code: &str,
) -> StepResult<(String, String, String)> {
    let op = cx
        .tool("ndn-fwd")
        .arg("pair")
        .arg(code)
        .arg("-c")
        .arg(cx.w.node(node).cfg_arg())
        .timeout(Duration::from_secs(120));
    let out = cx.refused(op, "pair <code>")?;
    let refused = out
        .kv("refused")
        .ok_or_else(|| format!("no refused line: {} {}", out.stdout, out.stderr))?;
    let next = out.kv("next").unwrap_or_default();
    let reason = out.kv("reason").unwrap_or_default();
    cx.evidence(&format!(
        "{node}: refused = {refused}, next = {next}: {reason}"
    ));
    Ok((refused, next, reason))
}

/// `ndn-fwd pair <code>` running on `node` until the person decides, its
/// output in a log.
pub(super) struct Joining {
    proc: Proc,
}

impl Joining {
    pub(super) fn start(cx: &mut Cx<'_>, node: &str, code: &str) -> StepResult<Self> {
        // Each pairing of `node` its own log: logs append, and a run must not read an earlier
        // run's six digits as its own.
        let log = (1..)
            .map(|n| cx.w.dir.join(format!("{node}-pair-{n}.log")))
            .find(|log| !log.exists())
            .expect("a free log name");
        let op = cx
            .tool("ndn-fwd")
            .arg("pair")
            .arg(code)
            .arg("-c")
            .arg(cx.w.node(node).cfg_arg());
        cx.input(format!("{node}: {}", op.display()));
        Ok(Self {
            proc: op.spawn_logged(&log, &format!("{node} pair"))?,
        })
    }

    fn output(&self) -> String {
        fs::read_to_string(&self.proc.log).unwrap_or_default()
    }

    /// The value of the first `key = value` line printed so far.
    fn kv(&self, key: &str) -> Option<String> {
        self.output()
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .find(|(k, _)| k.trim() == key)
            .map(|(_, v)| v.trim().to_owned())
    }

    /// The six digits it shows, once it shows them.
    pub(super) fn digits(&mut self, within: Duration) -> StepResult<String> {
        let start = Instant::now();
        loop {
            if let Some(code) = self.kv("code") {
                return Ok(code);
            }
            if !self.proc.alive() || start.elapsed() > within {
                return Err(format!(
                    "`ndn-fwd pair <code>` showed no code within {}s: {}",
                    within.as_secs(),
                    self.output()
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    /// Its exit, successful, within `within`.
    pub(super) fn finished(&mut self, within: Duration) -> StepResult<String> {
        let start = Instant::now();
        while self.proc.alive() {
            if start.elapsed() > within {
                return Err(format!(
                    "`ndn-fwd pair <code>` still waits {}s after the approval: {}",
                    within.as_secs(),
                    self.output()
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let ok = self.proc.child.wait().map(|s| s.success()).unwrap_or(false);
        if ok {
            Ok(self.output())
        } else {
            Err(format!("`ndn-fwd pair <code>` failed: {}", self.output()))
        }
    }

    /// The pairing ends refused within `within` (after a denial): its output.
    fn refused(&mut self, within: Duration) -> StepResult<String> {
        let start = Instant::now();
        while self.proc.alive() {
            if start.elapsed() > within {
                return Err(format!(
                    "`ndn-fwd pair <code>` still waits {}s after the denial: {}",
                    within.as_secs(),
                    self.output()
                ));
            }
            thread::sleep(Duration::from_millis(100));
        }
        let ok = self.proc.child.wait().map(|s| s.success()).unwrap_or(true);
        if ok {
            Err(format!(
                "`ndn-fwd pair <code>` succeeded after a denial: {}",
                self.output()
            ))
        } else {
            Ok(self.output())
        }
    }
}

/// The six digits as one word.
pub(super) fn digits_of(code: &str) -> String {
    code.split_whitespace().collect()
}

/// Wait until the relay routes `<ns>/CA` over its QUIC link from the laptop's box `public`.
fn ca_routed(cx: &mut Cx<'_>, ns: &str, public: Ipv4Addr) -> StepResult<()> {
    let ca = format!("{ns}/CA");
    wait_for(
        cx,
        &format!("the relay routes {ca} to the laptop's link"),
        SHORT,
        |cx| {
            let to_laptop = quic_faces_from(cx, "relay", public)?;
            Ok(rib(cx, "relay", &ca)?
                .iter()
                .any(|(face, _)| to_laptop.contains(face)))
        },
    )
    .map(|_| ())
}

/// The anchor link carrying version `version` of `ns`'s trust context
/// inline, as `node` (its root device) stored it, under the expected
/// fingerprint `fp` (hex) init printed.
fn inline_link(cx: &Cx<'_>, node: &str, ns: &str, fp: &str, version: u64) -> StepResult<String> {
    let name: ndn_packet::Name = ns.parse().map_err(|e| format!("{ns}: {e:?}"))?;
    let path = ndn_cert::context_version_path(&cx.w.node(node).pib(), &name, version);
    let wire = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    if fp.len() != 64 {
        return Err(format!("anchor_fp {fp} is not 32 bytes of hex"));
    }
    let mut fingerprint = [0u8; 32];
    for (i, b) in fingerprint.iter_mut().enumerate() {
        *b = u8::from_str_radix(&fp[2 * i..2 * i + 2], 16)
            .map_err(|e| format!("anchor_fp {fp}: {e}"))?;
    }
    Ok(ndn_trust_envelope::TrustEnvelope::Anchor {
        namespace: Some(ns.to_owned()),
        fingerprint: Some(fingerprint),
        version: Some(version),
        context_data: Some(wire.into()),
        context_content: None,
    }
    .to_uri())
}

/// An ended code's refusal: `want`, get-invite, the reason saying to make a
/// new code — never a first contact that did not answer.
fn ended_refusal(refused: &str, next: &str, reason: &str, want: &str) -> StepResult<()> {
    if refused != want
        || next != "get-invite"
        || !reason.contains("make a new code")
        || reason.contains("did not answer")
    {
        return Err(format!(
            "expected {want} / get-invite / make a new code, got {refused} / {next} / {reason}"
        ));
    }
    Ok(())
}

/// `node` pairs by `code`: it and the laptop show the same six digits, the
/// laptop's pending request shows the role asked (and, for a node that
/// listens, `endpoint` among the endpoints it says it takes links at; none
/// otherwise), the person approves on the laptop, and `node` holds
/// `<ns>/<role>/<node>`.
pub(super) fn pair_and_approve(
    cx: &mut Cx<'_>,
    node: &str,
    code: &str,
    ns: &str,
    role: &str,
    endpoint: Option<&str>,
) -> StepResult<()> {
    let before = cx.certs(node);
    let mut joining = Joining::start(cx, node, code)?;
    let shown = joining.digits(Duration::from_secs(90))?;
    cx.evidence(&format!("{node} shows {shown}"));
    let op = cx
        .tool("ndn-fwd")
        .args(["approvals", "list", "-c"])
        .arg(cx.w.node("laptop").cfg_arg());
    let listed = cx.ok(op, "approvals list")?;
    let pending: Vec<String> = listed
        .kv_all("code")
        .into_iter()
        .map(|c| digits_of(&c))
        .collect();
    if !pending.contains(&digits_of(&shown)) {
        return Err(format!(
            "the laptop lists {pending:?}, not {node}'s {shown}"
        ));
    }
    cx.evidence(&format!("laptop lists {shown}: the same six digits"));
    let asked = format!("{role} {node:?}");
    if !listed.kv_all("device").contains(&asked) {
        return Err(format!(
            "the laptop's pending request does not show {asked}: {}",
            listed.stdout
        ));
    }
    cx.evidence(&format!("laptop's request asks for {asked}"));
    let endpoints = listed.kv_all("endpoints");
    match endpoint {
        Some(at) => {
            let listed_at = endpoints.iter().any(|e| {
                let list = e.split('#').next().unwrap_or_default();
                list.split(',').any(|a| a.trim() == at)
            });
            if !listed_at || endpoints.iter().any(|e| e.contains("0.0.0.0")) {
                return Err(format!(
                    "the laptop's request does not list {node}'s endpoint {at} (or lists a \
                     wildcard): {endpoints:?}"
                ));
            }
            cx.evidence(&format!(
                "laptop's request lists {node} taking links at {at}"
            ));
        }
        None if !endpoints.is_empty() => {
            return Err(format!(
                "the laptop lists endpoints for a {role} request: {endpoints:?}"
            ));
        }
        None => {}
    }
    let approve = cx
        .tool("ndn-fwd")
        .args(["approvals", "approve"])
        .arg(digits_of(&shown))
        .arg("-c")
        .arg(cx.w.node("laptop").cfg_arg());
    cx.ok(approve, "approve")?;
    let out = joining.finished(Duration::from_secs(60))?;
    let member = format!("{ns}/{role}/{node}");
    let cert = new_cert(cx, node, &before)?;
    if !cert.starts_with(&format!("{member}/KEY/")) {
        return Err(format!("{node} holds {cert}, not a {member} certificate"));
    }
    if !out.contains(&member) {
        return Err(format!("`ndn-fwd pair` did not say {node} enrolled: {out}"));
    }
    cx.evidence(&format!("{node} holds {cert}"));
    // An admin or member gets the person encryption key in the SUCCESS it
    // pairs with (a node gets none).
    if matches!(role, "admin" | "member") {
        let (key, _) = cx.enc_listed("laptop", ns)?;
        if !cx.holds_enc(node, &key) {
            return Err(format!(
                "{node} paired as {role} but does not hold the encryption key {key} (holds {:?})",
                cx.enc_held(node)
            ));
        }
        cx.evidence(&format!("{node} holds the encryption key {key}"));
    }
    Ok(())
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    if let Some(why) = Nat::missing() {
        sc.skip(
            "build a NAT box (nested network namespaces with nftables)",
            &why,
        );
        return Ok(());
    }
    sc.step(
        "build NAT box 1 (port-restricted cone) for the laptop, and the tablet's own network \
         namespace",
        |cx| {
            let mut nat = Nat::new(cx.w.dir.join("nat"))?;
            let k = nat.add_box(NatKind::Cone)?;
            let b = nat.nat_box(k);
            cx.evidence(&format!(
                "box {k}: public {}, laptop {} on its LAN",
                b.public, b.device_ip
            ));
            let t = nat.add_roamer()?;
            cx.evidence(&format!("tablet at {}", nat.roamer(t).home));
            cx.w.nat = Some(nat);
            Ok(())
        },
    )?;
    let box_public: Ipv4Addr = sc.world.nat.as_ref().expect("NAT box").nat_box(BOX).public;

    let base = NodeCfg {
        refresh_secs: 600,
        ..Default::default()
    };
    sc.world.add(
        "relay",
        RELAY,
        NodeCfg {
            quic_listen: true,
            ..base.clone()
        },
    );
    sc.world.add_behind(
        "laptop",
        BOX,
        NodeCfg {
            quic_dial_only: true,
            ..base.clone()
        },
    );
    let joiner = NodeCfg {
        quic_dial_only: true,
        extra_toml: FAST_LINKS.into(),
        ..base.clone()
    };
    sc.world.add("phone", 4, joiner.clone());
    sc.world.add_roaming("tablet", TABLET, joiner);
    let ns = behind_relay(sc, box_public)?;
    pairings(sc, &ns, box_public)
}

/// A person's namespace, its root device and CA on `laptop` (whose links come from `box_public`), which every other
/// device reaches through the open relay `relay`, a node device of it that it advertises. The world holds both nodes,
/// neither started. The namespace.
pub(super) fn behind_relay(sc: &mut Scenario, box_public: Ipv4Addr) -> Result<String, Abort> {
    let relay_key = sc.step(
        &format!(
            "the relay: root device of {RELAY_NS}, an open community relay listening for QUIC links"
        ),
        |cx| {
            let relay_root = init_root(
                cx,
                "relay",
                RELAY_NS,
                "relay",
                crate::world::Enrolment::NewDefault,
            )?;
            let relay = cx.w.node_mut("relay");
            relay.cfg.identity = Some(relay_root.identity.clone());
            relay.cfg.extra_toml = format!(
                "[relays]\nnamespace = false\n\n[relay_service]\nserve = \"open\"\n\n{FAST_LINKS}"
            );
            cx.start("relay")?;
            let key = link_list(cx, "relay")?
                .key
                .ok_or_else(|| "the relay's link list shows no key".to_owned())?;
            Ok(key)
        },
    )?;
    // The relay as the trust context advertises it, stated in the CA's `[ca]`: the node device
    // of NS it becomes (a relay carries a namespace's enrollment links only as a device of it,
    // ndn-link §8.1), its link key and its endpoint.
    let advertised = |ns: &str| {
        format!(
            "[[ca.relay]]\ndevice = \"{ns}/node/relay\"\nkey = \"{relay_key}\"\nendpoint = \"{}:{QUIC_PORT}\"\n",
            addr(RELAY)
        )
    };
    let named = sc.step(
        "the laptop creates a self-certifying namespace NS (init --self-certifying: /user/<0xA1: \
         SHA-256 of its new root key>) with the new default policy; `ndn-fwd schema update` \
         signs v3 advertising the relay ([[ca.relay]]: the node device name it will hold, its \
         link key and endpoint)",
        |cx| {
            cx.concept("self-certifying namespace /user/<hash>");
            let named = init_named(cx, "laptop", "laptop")?;
            let ns = named.ns.clone();
            cx.w.node_mut("laptop").cfg.extra_toml =
                format!("[ca]\nprefix = \"{ns}\"\n\n{}", advertised(&ns));
            let laptop = cx.w.node("laptop");
            fs::write(laptop.config(), laptop.render())
                .map_err(|e| format!("{}: {e}", laptop.config().display()))?;
            let op = cx
                .tool("ndn-fwd")
                .args(["schema", "update", "--namespace", &ns, "-c"])
                .arg(cx.w.node("laptop").cfg_arg())
                .env("NDN_ROOT_PASSPHRASE", ROOT_PASS);
            let out = cx.ok(op, "schema update (advertise the relay)")?;
            cx.expect_version("laptop", &ns, 3)?;
            if !out.stdout.contains(&format!("{ns}/node/relay")) {
                return Err(format!(
                    "schema update did not advertise the relay: {}",
                    out.stdout
                ));
            }
            Ok(named)
        },
    )?;
    let ns = named.ns.clone();
    let root = named.root.clone();
    let n = |s: &str| format!("{ns}{s}");
    let advertised = advertised(&ns);
    // A self-certifying namespace a node does not hold is adopted only from its genesis: with a
    // network, by name (version 1 fetched); the relay has no route to NS (none is to be
    // configured), so it takes the genesis from a link with its daemon stopped — checked against
    // the name alone — and then v3 inline, chained from the version 1 it holds.
    sc.step(
        &format!(
            "the relay adopts {ns}: its genesis (v1 inline, daemon stopped: checked against the \
             name), then v3 inline from it"
        ),
        |cx| {
            let genesis = inline_link(cx, "laptop", &ns, &root.fp, 1)?;
            let newest = inline_link(cx, "laptop", &ns, &root.fp, 3)?;
            cx.stop("relay");
            let op = cx
                .tool("ndn-fwd")
                .arg("adopt")
                .arg(&genesis)
                .arg("-c")
                .arg(cx.w.node("relay").cfg_arg());
            let out = cx.ok(op, "adopt the genesis (offline)")?;
            if !out.stdout.contains("version              = 1") {
                return Err(format!("the offline adopt did not take v1: {}", out.stdout));
            }
            cx.start("relay")?;
            let op = cx
                .tool("ndn-fwd")
                .arg("adopt")
                .arg(&newest)
                .arg("-c")
                .arg(cx.w.node("relay").cfg_arg());
            cx.ok(op, "adopt v3")?;
            cx.expect_version("relay", &ns, 3)
        },
    )?;
    sc.step(
        "start the laptop's daemon with its CA; it links to the relay its namespace advertises",
        |cx| {
            let laptop = cx.w.node_mut("laptop");
            laptop.cfg.identity = Some(root.identity.clone());
            laptop.cfg.extra_toml = format!("{FAST_LINKS}\n{advertised}");
            laptop.cfg.ca = Some(CaCfg {
                prefix: ns.clone(),
                identity: n("/CA"),
                member_days: None,
            });
            cx.start("laptop")?;
            wait_for(cx, "the relay links to the laptop", SHORT, |cx| {
                Ok(quic_faces(cx, "relay")?
                    .iter()
                    .any(|(r, _)| *r.ip() == box_public))
            })?;
            Ok(())
        },
    )?;

    // pair_over_relay
    sc.step(
        &format!(
            "pair_over_relay: the relay routes {} toward the laptop (its hello proves the CA key), \
             with no route anyone configured",
            n("/CA")
        ),
        |cx| {
            cx.concept("CA route by proof of the CA key");
            ca_routed(cx, &ns, box_public)?;
            let routes = rib(cx, "relay", &n("/CA"))?;
            cx.evidence(&format!("relay rib {}: {routes:?}", n("/CA")));
            // The CA route carries the namespace itself toward the laptop, behind every
            // real path (ndn-link §10, review D1), with no route anyone configured.
            let to_laptop = quic_faces_from(cx, "relay", box_public)?;
            let routes = rib(cx, "relay", &ns)?;
            cx.evidence(&format!("relay rib {ns}: {routes:?}"));
            if !routes.iter().any(|(face, _)| to_laptop.contains(face)) {
                return Err(format!(
                    "relay does not route {ns} toward the laptop beside its CA route"
                ));
            }
            Ok(())
        },
    )?;
    // A relay carries a joiner's enrollment link for a namespace only when it holds a device
    // certificate there whose role the link policy lets relay (ndn-link §8.1): the relay becomes
    // NS's node device (a membership beside its /pgr link key), enrolling over the CA route the
    // laptop's proof gave it. The new default policy asks an invite and an admin's approval.
    sc.step(
        &format!(
            "the relay becomes a node device of {ns} over that route (an invite and the laptop's \
             approval), so it may carry {ns}'s enrollment links"
        ),
        |cx| {
            let invite = mint_as(cx, "laptop", &ns, &root.fp, "node", 1, Some("1h"))?
                .pop()
                .ok_or("ndn-fwd-tokens made no invite")?;
            let before = cx.certs("relay");
            let op = cx
                .tool("ndn-fwd")
                .arg("enroll")
                .arg(&invite.link)
                .args(["--role", "node", "--device", "relay", "-c"])
                .arg(cx.w.node("relay").cfg_arg());
            let out = cx.ok(op, "enroll --role node")?;
            let code = out.kv("code").ok_or("no code in the enroll output")?;
            let approve = cx
                .tool("ndn-fwd")
                .args(["approvals", "approve"])
                .args(code.split_whitespace())
                .arg("-c")
                .arg(cx.w.node("laptop").cfg_arg());
            cx.ok(approve, "approve the relay")?;
            let device = n("/node/relay");
            wait_for(
                cx,
                &format!("the relay holds a {device} certificate"),
                SHORT,
                |cx| {
                    Ok(new_cert(cx, "relay", &before)
                        .is_ok_and(|c| c.starts_with(&format!("{device}/KEY/"))))
                },
            )?;
            // Its trusted prefixes changed, so it links to the laptop again to show them: the CA
            // route returns with the new link.
            ca_routed(cx, &ns, box_public)?;
            let routes = rib(cx, "relay", &n("/CA"))?;
            cx.evidence(&format!(
                "relay rib {} after it linked again: {routes:?}",
                n("/CA")
            ));
            Ok(())
        },
    )?;
    Ok(ns)
}

/// The pairings themselves, in the namespace `ns`.
fn pairings(sc: &mut Scenario, ns: &str, box_public: Ipv4Addr) -> Result<(), Abort> {
    let n = |s: &str| format!("{ns}{s}");
    let made = sc.step(
        "the laptop makes a pairing code (`ndn-fwd pair --device phone`): its first contact is the relay, no warning",
        |cx| {
            cx.concept("pairing code");
            let made = make_code(cx, "laptop", None, None, Some("phone"))?;
            let relay_at = format!("{}:{QUIC_PORT}", addr(RELAY));
            if made.contact != relay_at {
                return Err(format!("the code's contact is {}, not the relay {relay_at}", made.contact));
            }
            // A self-certifying namespace is typed as `/user/161=*`: the words carry its digest.
            let ca = "/user/161=*/CA";
            if !made.code.starts_with(&format!("{ca} {relay_at} ")) {
                return Err(format!("the code is not `{ca} <relay> <words>`: {:?}", made.code));
            }
            if !made.warnings.is_empty() {
                return Err(format!("a code with a relay warns: {:?}", made.warnings));
            }
            Ok(made)
        },
    )?;
    sc.step(
        "the laptop lists the code open: `ndn-fwd-tokens list` shows its id outstanding, no token",
        |cx| wait_invite_state(cx, "laptop", &made.id, "outstanding", SHORT),
    )?;
    sc.step(
        "start the phone and the tablet: empty PIBs, nothing held",
        |cx| {
            cx.start("phone")?;
            cx.start("tablet")
        },
    )?;

    // pair_then_approve
    sc.step(
        "pair_then_approve: the phone pairs by the code; it and the laptop show the same six digits; \
         the person approves on the laptop and the phone holds NS/member/phone",
        |cx| {
            cx.concept("pairing: token then approval");
            pair_and_approve(cx, "phone", &made.code, ns, "member", None)
        },
    )?;
    sc.step(
        "the laptop lists the code used (redeemed) and its ca/issued-list lists the phone's key \
         valid until its signed NotAfter",
        |cx| {
            cx.concept("devices list");
            wait_invite_state(cx, "laptop", &made.id, "redeemed", SHORT)?;
            let (key, state) =
                wait_issued_state(cx, "laptop", ns, &n("/member/phone"), "valid", SHORT)?;
            let until = state["until"].as_u64().unwrap_or(0);
            if until <= crate::world::now_unix() as u64 * 1000 {
                return Err(format!(
                    "{key} is listed valid until {until}, already past: {state}"
                ));
            }
            Ok(())
        },
    )?;

    // an_ended_code_is_refused_with_its_reason
    sc.step(
        "an_ended_code_is_refused_with_its_reason (used): the tablet is refused the used code with \
         pair-used and make a new code, not as a first contact that did not answer",
        |cx| {
            let (refused, next, reason) = pair_refused(cx, "tablet", &made.code)?;
            ended_refusal(&refused, &next, &reason, "pair-used")
        },
    )?;
    sc.step(
        "an_ended_code_is_refused_with_its_reason (withdrawn): the laptop makes a code for the \
         tablet and withdraws it (`ndn-fwd-tokens withdraw <id>`); the tablet is refused it with \
         pair-withdrawn and make a new code, not as a first contact that did not answer",
        |cx| {
            let made = make_code(cx, "laptop", None, None, Some("tablet"))?;
            wait_invite_state(cx, "laptop", &made.id, "outstanding", SHORT)?;
            let op = cx
                .tool("ndn-fwd-tokens")
                .arg("-c")
                .arg(cx.w.node("laptop").cfg_arg())
                .args(["withdraw", &made.id]);
            cx.ok(op, "withdraw the code")?;
            wait_invite_state(cx, "laptop", &made.id, "withdrawn", SHORT)?;
            let (refused, next, reason) = pair_refused(cx, "tablet", &made.code)?;
            ended_refusal(&refused, &next, &reason, "pair-withdrawn")
        },
    )?;

    // expired_code
    let short = sc.step(
        "expired_code: the laptop makes a code for one minute",
        |cx| make_code(cx, "laptop", None, Some(1), Some("tablet")),
    )?;
    sc.step(
        "expired_code: once its signed expiry passed, the tablet is refused it with pair-expired",
        |cx| {
            let wait = short.until.saturating_sub(crate::world::now_unix() as u64) + 2;
            cx.note(&format!("waiting {wait}s past the code's expiry"));
            thread::sleep(Duration::from_secs(wait));
            let (refused, next, _) = pair_refused(cx, "tablet", &short.code)?;
            if refused != "pair-expired" || next != "get-invite" {
                return Err(format!(
                    "expected pair-expired / get-invite, got {refused} / {next}"
                ));
            }
            let certs = cx.certs("tablet");
            if certs.iter().any(|c| c.starts_with(ns)) {
                return Err(format!("the tablet holds {certs:?} after refused codes"));
            }
            Ok(())
        },
    )?;

    // a_denied_device_hears_why
    let denied = sc.step(
        "a_denied_device_hears_why: the laptop makes a code for the tablet",
        |cx| make_code(cx, "laptop", None, None, Some("tablet")),
    )?;
    sc.step(
        "a_denied_device_hears_why: the tablet pairs by the code; the person denies it on the \
         laptop with a reason, and the tablet's `pair` ends request-denied with that reason \
         and no certificate",
        |cx| {
            const REASON: &str = "not one of ours";
            let mut joining = Joining::start(cx, "tablet", &denied.code)?;
            let shown = joining.digits(Duration::from_secs(90))?;
            cx.evidence(&format!("tablet shows {shown}"));
            let deny = cx
                .tool("ndn-fwd")
                .args(["approvals", "deny"])
                .arg(digits_of(&shown))
                .arg("--reason")
                .arg(REASON)
                .arg("-c")
                .arg(cx.w.node("laptop").cfg_arg());
            cx.ok(deny, "deny")?;
            let out = joining.refused(Duration::from_secs(60))?;
            if !out.contains("request-denied") || !out.contains(REASON) {
                return Err(format!(
                    "`ndn-fwd pair` did not say request-denied with the reason: {out}"
                ));
            }
            cx.evidence(&format!("tablet: {}", out.trim()));
            let certs = cx.certs("tablet");
            if certs.iter().any(|c| c.starts_with(ns)) {
                return Err(format!("the tablet holds {certs:?} after a denial"));
            }
            Ok(())
        },
    )?;

    // an_open_code_survives_a_ca_restart, by a node code: a pairing code may make an always-on
    // node (R32), still token then approval, the approval showing the node role.
    let open = sc.step(
        "an_open_code_survives_a_ca_restart: the laptop makes a node code for the tablet \
         (`ndn-fwd pair --role node`)",
        |cx| make_code(cx, "laptop", Some("node"), None, Some("tablet")),
    )?;
    sc.step(
        "an_open_code_survives_a_ca_restart: the laptop's daemon (its CA) stops and starts again \
         on the same PIB; it links to the relay again and still lists the code outstanding",
        |cx| {
            cx.stop("laptop");
            cx.start("laptop")?;
            ca_routed(cx, ns, box_public)?;
            wait_invite_state(cx, "laptop", &open.id, "outstanding", SHORT)
        },
    )?;
    sc.step(
        "a_node_says_where_it_takes_links: the tablet's daemon restarts listening for QUIC links \
         on every address (0.0.0.0)",
        |cx| {
            cx.stop("tablet");
            let tablet = cx.w.node_mut("tablet");
            tablet.cfg.quic_dial_only = false;
            tablet.cfg.quic_listen_any = true;
            cx.start("tablet")
        },
    )?;
    sc.step(
        "an_open_code_survives_a_ca_restart: the tablet pairs through the relay by the node code \
         made before the restart; the laptop's request shows node and the endpoints the tablet \
         takes links at (its address on the QUIC port, never 0.0.0.0), the person approves and \
         the tablet holds NS/node/tablet",
        |cx| {
            let at = format!("{}:{QUIC_PORT}", cx.w.node("tablet").ip);
            pair_and_approve(cx, "tablet", &open.code, ns, "node", Some(&at))
        },
    )?;
    Ok(())
}
