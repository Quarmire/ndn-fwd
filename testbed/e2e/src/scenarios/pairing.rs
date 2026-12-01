//! pairing: a person pairs their phone with their namespace by a short code
//! (`ndn-rs/docs/specs/pairing.md`), the CA behind a NAT and reached through
//! the namespace's relay — `ndn-fwd pair` on both sides, the library's
//! `pair::ca` and `pair::join` beneath.
//!
//! Topology (the phone-links shape): an open community relay (10.200.0.2,
//! the root device of its own /pgr, listening for QUIC links); the laptop,
//! root device and CA of /pg, behind a port-restricted cone NAT box (it
//! dials, nothing reaches it unasked); the phone (.4) and a tablet (.5),
//! daemons with empty PIBs that dial QUIC links. /pg is made with a new
//! namespace's default policy (every member confirmed: an invite and the
//! person's approval) and advertises the relay (`[[ca.relay]]`: its device
//! name, link key and endpoint). The relay holds /pg's trust context; no
//! config holds a route to /pg or /pg/CA.
//!
//! Proves: the relay routes /pg/CA to the laptop because the laptop's link
//! hello proves the CA key (ndn-link §10, CA routes); a code made on the
//! laptop (`ndn-fwd pair`) carries the relay as its first contact, with no
//! `pair-lan-only` warning; the phone (`ndn-fwd pair <code>`) shows the same
//! six digits the laptop's `ndn-fwd approvals list` shows, and once the
//! person approves there it holds `/pg/member/phone`; the code is listed
//! among the CA's invites (`ndn-fwd-tokens list`) `outstanding` while open
//! and `redeemed` once used, never with its token, and the laptop's
//! `ca/issued-list` then lists the phone's key `valid` until its signed
//! NotAfter; the used code is
//! refused on the tablet with `pair-used` and what to do (get a new code);
//! a code made for one minute is refused with `pair-expired` once its
//! signed expiry passed.

use std::fs;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use super::data_host::{quic_faces_from, rib};
use super::direct_paths::{link_list, quic_faces};
use super::shared::FAST_LINKS;
use crate::nat::{Nat, NatKind};
use crate::run::Proc;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{CaCfg, NodeCfg, QUIC_PORT};

const NS: &str = "/pg";
const RELAY_NS: &str = "/pgr";
const RELAY: u8 = 2;
const BOX: u8 = 1;

fn n(s: &str) -> String {
    format!("{NS}{s}")
}

/// A code `ndn-fwd pair` made: its text, id, signed expiry and warnings.
pub(super) struct Made {
    pub(super) code: String,
    /// Its id among the CA's invites (`ndn-fwd-tokens list`/`withdraw`).
    pub(super) id: String,
    pub(super) contact: String,
    pub(super) until: u64,
    pub(super) warnings: Vec<String>,
}

/// `ndn-fwd pair [--ttl <minutes>] [--device <device>]` on `node`, the CA.
pub(super) fn make_code(
    cx: &mut Cx<'_>,
    node: &str,
    ttl_minutes: Option<u64>,
    device: Option<&str>,
) -> StepResult<Made> {
    let mut op = cx.tool("ndn-fwd").arg("pair");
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
        let log = cx.w.dir.join(format!("{node}-pair.log"));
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
}

/// The six digits as one word.
pub(super) fn digits_of(code: &str) -> String {
    code.split_whitespace().collect()
}

/// Wait until the relay routes `/pg/CA` over its QUIC link from the laptop's box `public`.
fn ca_routed(cx: &mut Cx<'_>, public: Ipv4Addr) -> StepResult<()> {
    wait_for(
        cx,
        &format!("the relay routes {} to the laptop's link", n("/CA")),
        SHORT,
        |cx| {
            let to_laptop = quic_faces_from(cx, "relay", public)?;
            Ok(rib(cx, "relay", &n("/CA"))?
                .iter()
                .any(|(face, _)| to_laptop.contains(face)))
        },
    )
    .map(|_| ())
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
        "build NAT box 1 (port-restricted cone) for the laptop",
        |cx| {
            let mut nat = Nat::new(cx.w.dir.join("nat"))?;
            let k = nat.add_box(NatKind::Cone)?;
            let b = nat.nat_box(k);
            cx.evidence(&format!(
                "box {k}: public {}, laptop {} on its LAN",
                b.public, b.device_ip
            ));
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
    sc.world.add("tablet", 5, joiner);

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
    // of /pg it becomes (a relay carries a namespace's enrollment links only as a device of it,
    // ndn-link §8.1), its link key and its endpoint.
    let advertised = format!(
        "[[ca.relay]]\ndevice = \"{}\"\nkey = \"{relay_key}\"\nendpoint = \"{}:{QUIC_PORT}\"\n",
        n("/node/relay"),
        addr(RELAY)
    );
    let root = sc.step(
        &format!(
            "the laptop creates {NS} with the new default policy, advertising the relay \
             ([[ca.relay]]: the node device name it will hold, its link key and endpoint)"
        ),
        |cx| {
            cx.w.node_mut("laptop").cfg.extra_toml =
                format!("[ca]\nprefix = \"{NS}\"\n\n{advertised}");
            let (root, _) = init_root_with(
                cx,
                "laptop",
                NS,
                "laptop",
                true,
                crate::world::Enrolment::NewDefault,
            )?;
            Ok(root)
        },
    )?;
    sc.step(
        &format!("the relay adopts {NS}'s anchor (inline link)"),
        |cx| {
            let op = cx
                .tool("ndn-fwd")
                .arg("adopt")
                .arg(&root.link_inline)
                .arg("-c")
                .arg(cx.w.node("relay").cfg_arg());
            cx.ok(op, "adopt")?;
            cx.expect_version("relay", NS, 1)
        },
    )?;
    sc.step(
        "start the laptop's daemon with its CA; it links to the relay its namespace advertises",
        |cx| {
            let laptop = cx.w.node_mut("laptop");
            laptop.cfg.identity = Some(root.identity.clone());
            laptop.cfg.extra_toml = format!("{FAST_LINKS}\n{advertised}");
            laptop.cfg.ca = Some(CaCfg {
                prefix: NS.into(),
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
            ca_routed(cx, box_public)?;
            let routes = rib(cx, "relay", &n("/CA"))?;
            cx.evidence(&format!("relay rib {}: {routes:?}", n("/CA")));
            for (node, prefix) in [("relay", NS)] {
                if !rib(cx, node, prefix)?.is_empty() {
                    return Err(format!(
                        "{node} routes {prefix} itself: no route was to be configured"
                    ));
                }
            }
            Ok(())
        },
    )?;
    // A relay carries a joiner's enrollment link for a namespace only when it holds a device
    // certificate there whose role the link policy lets relay (ndn-link §8.1): the relay becomes
    // /pg's node device (a membership beside its /pgr link key), enrolling over the CA route the
    // laptop's proof gave it. The new default policy asks an invite and an admin's approval.
    sc.step(
        &format!(
            "the relay becomes a node device of {NS} over that route (an invite and the laptop's \
             approval), so it may carry {NS}'s enrollment links"
        ),
        |cx| {
            let invite = mint_as(cx, "laptop", NS, &root.fp, "node", 1, Some("1h"))?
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
            ca_routed(cx, box_public)?;
            let routes = rib(cx, "relay", &n("/CA"))?;
            cx.evidence(&format!(
                "relay rib {} after it linked again: {routes:?}",
                n("/CA")
            ));
            if !rib(cx, "relay", NS)?.is_empty() {
                return Err(format!(
                    "the relay routes {NS} itself: no route was to be configured"
                ));
            }
            Ok(())
        },
    )?;
    let made = sc.step(
        "the laptop makes a pairing code (`ndn-fwd pair --device phone`): its first contact is the relay, no warning",
        |cx| {
            cx.concept("pairing code");
            let made = make_code(cx, "laptop", None, Some("phone"))?;
            let relay_at = format!("{}:{QUIC_PORT}", addr(RELAY));
            if made.contact != relay_at {
                return Err(format!("the code's contact is {}, not the relay {relay_at}", made.contact));
            }
            if !made.code.starts_with(&format!("{} {relay_at} ", n("/CA"))) {
                return Err(format!("the code is not `{} <relay> <words>`: {:?}", n("/CA"), made.code));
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
         the person approves on the laptop and the phone holds /pg/member/phone",
        |cx| {
            cx.concept("pairing: token then approval");
            let before = cx.certs("phone");
            let mut joining = Joining::start(cx, "phone", &made.code)?;
            let shown = joining.digits(Duration::from_secs(90))?;
            cx.evidence(&format!("phone shows {shown}"));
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
                    "the laptop lists {pending:?}, not the phone's {shown}"
                ));
            }
            cx.evidence(&format!("laptop lists {}: the same six digits", shown));
            let approve = cx
                .tool("ndn-fwd")
                .args(["approvals", "approve"])
                .arg(digits_of(&shown))
                .arg("-c")
                .arg(cx.w.node("laptop").cfg_arg());
            cx.ok(approve, "approve")?;
            let out = joining.finished(Duration::from_secs(60))?;
            let cert = new_cert(cx, "phone", &before)?;
            if !cert.starts_with(&n("/member/phone/KEY/")) {
                return Err(format!("the phone holds {cert}, not a {} certificate", n("/member/phone")));
            }
            if !out.contains(&n("/member/phone")) {
                return Err(format!("`ndn-fwd pair` did not say the phone enrolled: {out}"));
            }
            cx.evidence(&format!("phone holds {cert}"));
            Ok(())
        },
    )?;
    sc.step(
        "the laptop lists the code used (redeemed) and its ca/issued-list lists the phone's key \
         valid until its signed NotAfter",
        |cx| {
            cx.concept("devices list");
            wait_invite_state(cx, "laptop", &made.id, "redeemed", SHORT)?;
            let (key, state) =
                wait_issued_state(cx, "laptop", NS, &n("/member/phone"), "valid", SHORT)?;
            let until = state["until"].as_u64().unwrap_or(0);
            if until <= crate::world::now_unix() as u64 * 1000 {
                return Err(format!(
                    "{key} is listed valid until {until}, already past: {state}"
                ));
            }
            Ok(())
        },
    )?;

    // a_used_code_is_refused_with_what_to_do
    sc.step(
        "a_used_code_is_refused_with_what_to_do: the tablet is refused the used code with pair-used and get a new code",
        |cx| {
            let (refused, next, reason) = pair_refused(cx, "tablet", &made.code)?;
            if refused != "pair-used" || next != "get-invite" || !reason.contains("make a new code") {
                return Err(format!("expected pair-used / get-invite / make a new code, got {refused} / {next} / {reason}"));
            }
            Ok(())
        },
    )?;

    // expired_code
    let short = sc.step(
        "expired_code: the laptop makes a code for one minute",
        |cx| make_code(cx, "laptop", Some(1), Some("tablet")),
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
            if certs.iter().any(|c| c.starts_with(NS)) {
                return Err(format!("the tablet holds {certs:?} after refused codes"));
            }
            Ok(())
        },
    )?;
    Ok(())
}
