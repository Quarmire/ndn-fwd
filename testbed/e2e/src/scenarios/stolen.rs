//! stolen: a device's key is stolen; the owner reports the loss, ends the
//! key with a revocation cut bounded by when the device was lost,
//! re-admits the honest note the cut left out, and nothing the thief wrote
//! stays anywhere — the data layer (`ndn_heap::Node`) and the root flow
//! on real daemons (data-layer slice 5, "keys over time").
//!
//! Topology, on the harness's `lo`: laptop (10.200.0.1, the root device of
//! /st as /st/admin/laptop, with its CA, listening for QUIC links), tab (.2,
//! a member listening for QUIC links, naming the laptop as its peer), phone
//! (.3, a member dialling the laptop and the tab) and thief (.4). tab and
//! phone enroll by invite over a UDP face that routes `/st` to the laptop
//! (the only `[[route]]` any config holds; it also carries their trust
//! context refreshes, every second); every device's links notice a lost
//! peer within seconds. Each device hosts its data layer with `ndn-heap`
//! (see [`super::data_host`]); the phone's keeps its entries in a store
//! directory too (`--store`), as a phone keeps its data on its disk.
//!
//! The notes space is sealed (the default: readers are the owner alone). Once
//! the owner marks the phone's key suspected the laptop signs a new epoch and
//! grants its key to no suspected key (heap spec §9.8): an honest device
//! writes in the new epoch once it holds the key (a `put` answers "not ready"
//! until then, and the harness puts again), so the scenario has the laptop
//! write a note in it and waits until the tab reads that note (it holds the
//! new epoch's key); the tab then writes a memo the laptop reads. The mark is
//! the laptop's alone: the tab, which holds the new key and does not know the
//! mark, can still grant it to the thief's host until the revocation reaches
//! the tab (heap spec §9.9), so the thief can write after the report, and
//! after the revocation, as far as the tab has not heard of it. The tab's
//! memo is also the entry of the tab's key the laptop needs for the cut of
//! another key, below.
//!
//! The thief: the phone leaves its owner's hands (a repair shop; the time
//! the owner later gives as when it was lost) and its storage is imaged —
//! its PIB (the phone's key and certificate) and its data store, copied
//! into the thief's daemon and host. The thief's path to the namespace is
//! the one that copy gives it: QUIC links dialled as the phone, with the
//! phone's key and certificate, which every device of the namespace admits
//! until the key is revoked. It dials the tab and the laptop; the tab
//! listens where the thief's network reaches it, the laptop only while it
//! is open at a café (closed at home otherwise), and the phone is on a
//! flight. Its host runs a week behind (`--clock-offset-ms`, which changes only
//! the times a device reads, never what any device accepts); it continues the
//! phone's log from the image (the seqs after the phone's last one).
//!
//! Proves: the phone's notes reach every device; apart, the phone writes a
//! note nobody sees, and the thief's notes reach the tab, which takes them
//! (the key is not revoked yet). Opened at the café, the laptop — the root
//! device — takes them too, over the thief's link: after the time the phone
//! was lost. The owner reports the loss there (`ndn-heap` `suspect <phone key>
//! <when it was lost>`): the laptop signs a new epoch of the sealed space, the
//! tab reads a note the laptop writes in it and writes a memo the laptop reads
//! (honest devices still write); the laptop takes nothing new of the key from
//! then on (a later thief note is refused there as suspected: its watch tells
//! of it; the tab takes it) and keeps what it held. The owner takes the cut from
//! what the laptop first verified before the loss (`cut <phone key> <file>
//! --held-before <when it was lost> --tips`): one tip of the phone's log, its
//! last note the laptop held before the loss, no ranges and no manifest, the
//! cut file carrying that tip in the cut TLV; the thief's notes the laptop took
//! after the loss left out and listed by full name (the same cut in the
//! manifest form, bounded by the suspected-since time, is taken too: runs that
//! cover the phone's notes and none of the thief's or the offline note). A cut
//! of a key neither suspected nor bounded is refused; so are revocations with
//! a cut of another key, with a cut file made without a bound, without an
//! answer to "When did you lose it?" (`--lost`), or with a loss time before
//! the cut's bound — each signs nothing. Back home, the owner revokes the
//! phone with its cut (`ndn-fwd revoke /st/member/phone --cut <file> --lost
//! <when>`), which lists the left-out entries; the laptop, following its
//! daemon's trust stream, withdraws the thief's notes it took. The thief
//! writes once more after the revocation; the tab, which has not heard of
//! the revocation yet, takes that too. Once the laptop is back and the tab
//! holds the new version, the tab withdraws every thief note (each reported
//! to its watch as withdrawn by the cut of the phone's key, none left as the
//! value) while the phone's notes stay at every honest device, and the
//! thief, no longer linked, reaches no one with a further write. The phone,
//! back, adopts the revocation and reports its own offline note as refused,
//! with its full name and digest; it enrolls again (a new key) and the owner
//! re-admits that exact entry (`ndn-fwd readmit <phone key> <full name>`; a
//! name without its digest is refused): every daemon delivers that exact
//! entry by its full name (the phone's host serves it; the laptop's and the
//! tab's daemons validate it, signed by the revoked key, as in the cut now),
//! and it appears at the laptop and the tab, while no honest device reads
//! any thief note as its value and the thief's notes the cut left out stay
//! refused.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use ndn_cert::CutFile;
use ndn_namespace::root::revoke::format_when;
use serde_json::Value;

use super::data_host::{
    CONVERGE, Host, Put, carries_group, delivered, name, quic_face_to, rib, stored, unanswered,
};
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{CaCfg, NodeCfg, PeerCfg, addr};

const NS: &str = "/st";
/// The notes space, in the person's namespace (heap spec §2), and the
/// register path every device writes in it.
const SPACE: &str = "/st/32=data/notes";
const TRIP: &str = "trip";
/// The path of the tab's own memo, which no thief note touches.
const MEMO: &str = "memo";
/// The path of the note the laptop writes in the new epoch.
const OWNER_NOTE: &str = "owner";
/// The laptop's device name: `ndn-fwd init --device laptop` on /st.
const LAPTOP: &str = "/st/admin/laptop";
const TAB: &str = "/st/member/tab";
const PHONE: &str = "/st/member/phone";
/// The namespace's sync group (ndn-rs `heap.md` §2.5).
const GROUP: &str = "/st/32=sync";
/// How far behind the thief's clock runs.
const WEEK_MS: i64 = 7 * 24 * 60 * 60 * 1000;
/// The implicit SHA-256 digest component's TLV-TYPE.
const IMPLICIT_SHA256: u64 = 0x01;

/// The nftables tables that keep the owner's devices apart.
const CUT_LAPTOP_TAB: &str = "ndn_e2e_stolen_laptop_tab";
const CUT_LAPTOP_PHONE: &str = "ndn_e2e_stolen_laptop_phone";
const CUT_TAB_PHONE: &str = "ndn_e2e_stolen_tab_phone";
const CUT_LAPTOP_THIEF: &str = "ndn_e2e_stolen_laptop_thief";

const LAPTOP_HOST: u8 = 1;
const TAB_HOST: u8 = 2;
const PHONE_HOST: u8 = 3;
const THIEF_HOST: u8 = 4;

/// Link timing that notices a lost link within seconds.
const FAST_LINKS: &str = "[links]\nkeep_alive_secs = 2\nidle_timeout_secs = 6\n";

/// What the phone wrote offline, what the thief writes, and what the honest
/// devices wrote.
const OFFLINE_TEXT: &str = "written on the plane";
const HONEST_TEXTS: [&str; 4] = ["day 1", "flight at nine", "trip", OFFLINE_TEXT];
const THIEF_TEXTS: [&str; 5] = [
    "thief: wire the deposit",
    "thief: new bank details",
    "thief: written after the loss was reported",
    "thief: written after the revocation",
    "thief: written once unlinked",
];

/// `node` routes `device` (a device name) over its QUIC link with the
/// daemon at `host`'s address: that face and the route's origin.
fn routes_over_link(
    cx: &mut Cx<'_>,
    node: &str,
    device: &str,
    host: u8,
) -> StepResult<Option<String>> {
    let Some(face) = quic_face_to(cx, node, host)? else {
        return Ok(None);
    };
    Ok(rib(cx, node, device)?
        .into_iter()
        .find(|(f, _)| *f == face)
        .map(|(f, origin)| format!("{node}: {device} → face {f} ({origin}) to {}", addr(host))))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn peer(device: &str, host: u8) -> PeerCfg {
    PeerCfg {
        device: Some(device.into()),
        endpoint: Some(addr(host)),
        ..Default::default()
    }
}

/// `host` reads neither thief entry `v` nor any thief text as its value of
/// `TRIP`: an error when it does, else what it reads (an honest entry).
fn never_value(cx: &mut Cx<'_>, host: &mut Host, v: &Put) -> StepResult<String> {
    match host.item(cx, SPACE, TRIP)? {
        Some(item) if v.is(&item["id"]) || THIEF_TEXTS.iter().any(|t| item["text"] == *t) => {
            Err(format!(
                "{} reads {item} at {TRIP}; expected no thief entry ({}) to be its value",
                host.node, v.name
            ))
        }
        Some(item) => Ok(format!("reads the honest {}", item["text"])),
        None => Ok("reads nothing".into()),
    }
}

/// The full names (each ending in an implicit digest) `host` reports as
/// refused by the revocation of `key`.
fn refused_names(cx: &mut Cx<'_>, host: &mut Host, key: &str) -> StepResult<Vec<String>> {
    let ok = host.ok(cx, &format!("refused {key}"))?;
    Ok(ok["names"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

/// Whether `full` is version `v`'s name followed by a 32-octet implicit
/// SHA-256 digest component.
fn is_full_name_of(full: &str, v: &Put) -> StepResult<bool> {
    let full = name(full)?;
    let Some((last, prefix)) = full.components().split_last() else {
        return Ok(false);
    };
    Ok(last.typ == IMPLICIT_SHA256
        && last.value.len() == 32
        && prefix == name(&v.name)?.components())
}

/// Whether the cut's answer (`ranges`: `[{prefix, runs: [[first, last]]}]`)
/// accepts `seq` of the phone's entries in `SPACE`.
fn cut_covers(cut: &Value, seq: u64) -> StepResult<bool> {
    let prefix = name(&format!("{PHONE}/32=log{SPACE}"))?;
    let mut covered = false;
    for r in cut["ranges"].as_array().into_iter().flatten() {
        if name(r["prefix"].as_str().unwrap_or_default())? != prefix {
            continue;
        }
        covered |= r["runs"].as_array().into_iter().flatten().any(|run| {
            matches!((run[0].as_u64(), run[1].as_u64()), (Some(a), Some(b)) if (a..=b).contains(&seq))
        });
    }
    Ok(covered)
}

/// A tip of the cut's answer (`tips`: `[{prefix, seq, digest}]`).
struct CutTip {
    seq: u64,
    digest: String,
}

/// The tip of the log `prefix` in the cut's answer, if it names one.
fn cut_tip(cut: &Value, prefix: &ndn_packet::Name) -> StepResult<Option<CutTip>> {
    for t in cut["tips"].as_array().into_iter().flatten() {
        if name(t["prefix"].as_str().unwrap_or_default())? == *prefix {
            return Ok(Some(CutTip {
                seq: t["seq"].as_u64().unwrap_or_default(),
                digest: t["digest"].as_str().unwrap_or_default().to_owned(),
            }));
        }
    }
    Ok(None)
}

/// `host` withdraws each of `notes` (written with `key`, outside its cut):
/// its watch reports each withdrawn by the cut of the device of `key` (the cut
/// names the device; its entries are all of that device's log), none is its value of
/// `TRIP` any more, and it reports each refused by its full name with digest.
fn withdraws(cx: &mut Cx<'_>, host: &mut Host, notes: &[&Put], key: &str) -> StepResult<()> {
    for v in notes {
        let w = host.watched_until(cx, &format!("{} withdrawn", v.name), CONVERGE, |w| {
            let d = &w["change"]["withdrawn"];
            v.is(&d["id"])
                && name(d["cut_of"].as_str().unwrap_or_default()).ok() == name(&v.device).ok()
        })?;
        cx.evidence(&format!("{} watch: {}", host.node, w["change"]));
        let node = host.node.clone();
        if host.holds(cx, SPACE, TRIP, v)? {
            return Err(format!(
                "{node} still reads {} as its value after withdrawing it",
                v.name
            ));
        }
    }
    let refused = refused_names(cx, host, key)?;
    for v in notes {
        let mut listed = false;
        for f in &refused {
            listed |= is_full_name_of(f, v)?;
        }
        if !listed {
            return Err(format!(
                "{}'s refused names {refused:?} lack {} with its digest; expected every note \
                 the cut withdrew",
                host.node, v.name
            ));
        }
    }
    cx.evidence(&format!("{} refused: {refused:?}", host.node));
    Ok(())
}

/// Copy `from` (a directory) to `to` as it is, modes kept: what imaging a
/// device's storage copies.
fn copy_tree(cx: &mut Cx<'_>, from: &Path, to: &Path) -> StepResult<()> {
    match std::fs::remove_dir_all(to) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {e}", to.display()));
        }
        _ => {}
    }
    let op = Op::new("cp", PathBuf::from("cp")).args([
        "-a".to_owned(),
        from.display().to_string(),
        to.display().to_string(),
    ]);
    let out = cx.exec(op);
    if !out.success() {
        return Err(format!(
            "copy {} to {}: expected success, got {}",
            from.display(),
            to.display(),
            out.status_text()
        ));
    }
    Ok(())
}

/// `ndn-fwd <args> -c <laptop config>` with the root passphrase.
fn root_op(cx: &Cx<'_>, args: &[&str]) -> Op {
    cx.tool("ndn-fwd")
        .args(args.iter().copied())
        .arg("-c")
        .arg(cx.w.node("laptop").cfg_arg())
        .env("NDN_ROOT_PASSPHRASE", ROOT_PASS)
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    let member = |peers: Vec<PeerCfg>, listen: bool| NodeCfg {
        links: vec![link("laptop", LAPTOP_HOST)],
        routes: vec![route(NS, "laptop")],
        peers,
        quic_listen: listen,
        quic_dial_only: !listen,
        refresh_secs: 1,
        extra_toml: FAST_LINKS.into(),
        ..Default::default()
    };
    sc.world.add(
        "laptop",
        LAPTOP_HOST,
        NodeCfg {
            quic_listen: true,
            refresh_secs: 1,
            extra_toml: FAST_LINKS.into(),
            ..Default::default()
        },
    );
    sc.world.add(
        "tab",
        TAB_HOST,
        member(vec![peer(LAPTOP, LAPTOP_HOST)], true),
    );
    sc.world.add(
        "phone",
        PHONE_HOST,
        member(vec![peer(LAPTOP, LAPTOP_HOST), peer(TAB, TAB_HOST)], false),
    );
    // The thief's daemon: the phone's PIB once imaged, dialling the devices
    // of the namespace it may reach.
    sc.world.add(
        "thief",
        THIEF_HOST,
        NodeCfg {
            peers: vec![peer(TAB, TAB_HOST), peer(LAPTOP, LAPTOP_HOST)],
            quic_dial_only: true,
            refresh_secs: 1,
            extra_toml: FAST_LINKS.into(),
            ..Default::default()
        },
    );

    let root = sc.step("init the laptop as the root device of /st", |cx| {
        let root = init_root(
            cx,
            "laptop",
            NS,
            "laptop",
            crate::world::Enrolment::ByInvite,
        )?;
        if root.identity != LAPTOP {
            return Err(format!(
                "the laptop is {}, expected {LAPTOP} (the members' peer entries)",
                root.identity
            ));
        }
        Ok(root)
    })?;
    sc.step("start the laptop's daemon with its CA", |cx| {
        cx.w.node_mut("laptop").cfg.identity = Some(root.identity.clone());
        cx.w.node_mut("laptop").cfg.ca = Some(CaCfg {
            prefix: NS.into(),
            identity: format!("{NS}/CA"),
            member_days: None,
        });
        cx.start("laptop")
    })?;
    let invites = sc.step("make two member invites at the laptop's CA", |cx| {
        mint(cx, "laptop", NS, &root.fp, 2, Some("1h"))
    })?;
    sc.step(
        "start the tab's and the phone's daemons; each enrolls by invite over its UDP face",
        |cx| {
            for (node, device, invite) in [("tab", TAB, &invites[0]), ("phone", PHONE, &invites[1])]
            {
                cx.start(node)?;
                let short = device.rsplit('/').next().unwrap_or(device);
                let c = enroll(cx, node, invite, short, false, None)?;
                if !c.starts_with(&format!("{device}/KEY/")) {
                    return Err(format!(
                        "{node} was certified as {c}, expected a certificate of {device}"
                    ));
                }
                cx.evidence(&format!("{node} enrolled: {c}"));
            }
            Ok(())
        },
    )?;
    sc.step(
        "the devices link over QUIC and carry /st/32=sync over each link",
        |cx| {
            for (node, peer) in [
                ("laptop", TAB),
                ("laptop", PHONE),
                ("tab", PHONE),
                ("phone", LAPTOP),
            ] {
                let mut found = None;
                wait_for(
                    cx,
                    &format!("{node} carries {GROUP} over its link to {peer}"),
                    SHORT,
                    |cx| {
                        found = carries_group(cx, node, peer, GROUP)?;
                        Ok(found.is_some())
                    },
                )?;
                cx.evidence(&format!("{node} → {peer}: {}", found.unwrap_or_default()));
            }
            Ok(())
        },
    )?;

    let phone_store = sc.world.node("phone").dir.join("data-store");
    let (mut laptop, mut tab, mut phone) = sc.step(
        "start the data layer on each device; the phone's keeps its entries on its disk too",
        |cx| {
            cx.concept("data layer host (ndn-heap)");
            let laptop_dir = cx.w.node("laptop").dir.join("data-store");
            let laptop = Host::start_with(
                cx,
                "laptop",
                &root.identity,
                &["--store".to_owned(), laptop_dir.display().to_string()],
            )?;
            let tab = Host::start(cx, "tab", TAB)?;
            let phone = Host::start_with(
                cx,
                "phone",
                PHONE,
                &["--store".to_owned(), phone_store.display().to_string()],
            )?;
            if !phone.writer.starts_with(&format!("{PHONE}/KEY/")) {
                return Err(format!(
                    "the phone writes as {}, expected a key of {PHONE}",
                    phone.writer
                ));
            }
            if [&laptop.writer, &tab.writer].contains(&&phone.writer) || laptop.writer == tab.writer
            {
                return Err("two devices write with one key; expected one key each".into());
            }
            cx.evidence(&format!("the phone writes as {}", phone.writer));
            Ok((laptop, tab, phone))
        },
    )?;
    let phone_key = phone.writer.clone();

    let day1 = sc.step(
        "the laptop creates the notes space (sealed: its readers are the owner alone) and \
         writes \"day 1\"; every device watches it",
        |cx| {
            laptop.ok(cx, &format!("create {SPACE}"))?;
            let day1 = laptop.put(cx, SPACE, TRIP, "day 1")?;
            laptop.ok(cx, &format!("watch {SPACE}"))?;
            tab.watch_when_ready(cx, SPACE)?;
            phone.watch_when_ready(cx, SPACE)?;
            Ok(day1)
        },
    )?;
    let (n1, n2) = sc.step(
        "the phone writes two notes and the tab one memo (at its own path); the laptop and the \
         tab hold the phone's notes, the laptop the memo",
        |cx| {
            wait_for(cx, "the phone holds day 1", SHORT, |cx| {
                phone.holds(cx, SPACE, TRIP, &day1)
            })?;
            let n1 = phone.put(cx, SPACE, TRIP, "flight at nine")?;
            let n2 = phone.put(cx, SPACE, TRIP, "trip")?;
            for host in [&mut laptop, &mut tab] {
                wait_for(
                    cx,
                    &format!("{} holds the phone's two notes", host.node),
                    CONVERGE,
                    |cx| host.holds(cx, SPACE, TRIP, &n2),
                )?;
                cx.evidence(&format!(
                    "{} reads {}, which supersedes {}: it holds both",
                    host.node, n2.name, n1.name
                ));
            }
            // The laptop's cut of the tab's key (a later step) needs an entry
            // of it: the tab writes one memo.
            let memo = tab.put(cx, SPACE, MEMO, "tab: bring the charger")?;
            wait_for(cx, "the laptop holds the tab's memo", CONVERGE, |cx| {
                laptop.holds(cx, SPACE, MEMO, &memo)
            })?;
            Ok((n1, n2))
        },
    )?;

    if !crate::works(Command::new("nft").arg("--version")) {
        sc.skip(
            "take the devices apart, steal the phone's key, revoke with a cut, re-admit",
            "nft (nftables) not on PATH; run inside `nix-shell -p util-linux iproute2 nftables`",
        );
        return Ok(());
    }
    let (laptop_tab, laptop_phone, tab_phone, laptop_thief) = sc.step(
        "apart: the laptop is closed at home and the phone is on a flight (nftables drops UDP \
         between each two of laptop, tab and phone, and between the laptop and the thief)",
        |cx| {
            let a = cut_udp(cx, CUT_LAPTOP_TAB, addr(LAPTOP_HOST), addr(TAB_HOST))?;
            let b = cut_udp(cx, CUT_LAPTOP_PHONE, addr(LAPTOP_HOST), addr(PHONE_HOST))?;
            let c = cut_udp(cx, CUT_TAB_PHONE, addr(TAB_HOST), addr(PHONE_HOST))?;
            let d = cut_udp(cx, CUT_LAPTOP_THIEF, addr(LAPTOP_HOST), addr(THIEF_HOST))?;
            cx.evidence(
                "laptop, tab and phone hear none of each other; the thief's network does not \
                 reach the laptop",
            );
            Ok((a, b, c, d))
        },
    )?;
    let lost_ms = sc.step(
        "the phone leaves its owner's hands (the time the owner later gives as when it was \
         lost); its storage is imaged: its PIB (key and certificate) and its data store, \
         copied into the thief's daemon and host",
        |cx| {
            let lost_ms = now_ms();
            let (phone_pib, thief_pib, thief_dir) = {
                let w = &cx.w;
                (
                    w.node("phone").pib(),
                    w.node("thief").pib(),
                    w.node("thief").dir.clone(),
                )
            };
            copy_tree(cx, &phone_pib, &thief_pib)?;
            copy_tree(cx, &phone_store, &thief_dir.join("data-store"))?;
            let keys = cx.w.keys("thief");
            if !keys.contains(&phone_key) {
                return Err(format!(
                    "the thief's PIB holds {keys:?}, expected the phone's key {phone_key}"
                ));
            }
            cx.evidence(&format!(
                "lost at {lost_ms} ms ({}); the thief's PIB holds the phone's key {phone_key}",
                format_when(lost_ms)
            ));
            Ok(lost_ms)
        },
    )?;
    let n3 = sc.step(
        "on the flight, the phone writes a note that nobody sees",
        |cx| {
            let n3 = phone.put(cx, SPACE, TRIP, OFFLINE_TEXT)?;
            unanswered(cx, "laptop", &n3.name)?;
            unanswered(cx, "tab", &n3.name)?;
            cx.evidence(&format!(
                "{} reaches neither the laptop nor the tab",
                n3.name
            ));
            Ok(n3)
        },
    )?;

    let mut thief = sc.step(
        "the thief starts the image: its daemon dials the tab and the laptop as the phone (only \
         the tab is reachable), its host runs a week behind",
        |cx| {
            cx.start("thief")?;
            let thief_store = cx.w.node("thief").dir.join("data-store");
            let thief = Host::start_with(
                cx,
                "thief",
                PHONE,
                &[
                    "--store".to_owned(),
                    thief_store.display().to_string(),
                    "--clock-offset-ms".to_owned(),
                    (-WEEK_MS).to_string(),
                ],
            )?;
            if thief.writer != phone_key {
                return Err(format!(
                    "the thief writes as {}, expected the phone's key {phone_key}",
                    thief.writer
                ));
            }
            let mut found = None;
            wait_for(
                cx,
                &format!(
                    "the tab routes {PHONE} over a QUIC link with the thief's daemon ({})",
                    addr(THIEF_HOST)
                ),
                CONVERGE,
                |cx| {
                    found = routes_over_link(cx, "tab", PHONE, THIEF_HOST)?;
                    Ok(found.is_some())
                },
            )?;
            cx.evidence(&format!(
                "the tab admits the thief's link as {PHONE}: {}",
                found.unwrap_or_default()
            ));
            Ok(thief)
        },
    )?;
    let (t1, t2) = sc.step(
        "the thief writes two notes as the phone, continuing its log from the image; the tab \
         takes them (the key is not revoked yet), the laptop hears nothing",
        |cx| {
            let t1 = thief.put(cx, SPACE, TRIP, THIEF_TEXTS[0])?;
            let t2 = thief.put(cx, SPACE, TRIP, THIEF_TEXTS[1])?;
            if t1.seq <= n2.seq {
                return Err(format!(
                    "the thief wrote seq {}, expected it past the phone's seq {} (the log \
                     continues from the image)",
                    t1.seq, n2.seq
                ));
            }
            // The thief's second note supersedes its first, so the tab reads
            // the second as its value only holding both.
            wait_for(
                cx,
                &format!("the tab reads {} as the thief wrote it", t2.name),
                CONVERGE,
                |cx| tab.holds(cx, SPACE, TRIP, &t2),
            )?;
            cx.evidence(&format!(
                "the tab took {} and {}: its value is the second, which supersedes the first \
                 (the thief's clock a week behind changes nothing it accepts)",
                t1.name, t2.name
            ));
            unanswered(cx, "laptop", &t2.name)?;
            cx.evidence("the laptop gets none of the thief's notes");
            Ok((t1, t2))
        },
    )?;

    sc.step(
        "the laptop opens at a café the thief's network and the tab's reach: the thief's link, \
         as the phone, reaches it, and the laptop takes the thief's two notes (the key is \
         neither revoked nor suspected yet), after the time the phone was lost",
        |cx| {
            drop(laptop_thief);
            drop(laptop_tab);
            let mut found = None;
            wait_for(
                cx,
                &format!(
                    "the laptop routes {PHONE} over a QUIC link with the thief's daemon ({})",
                    addr(THIEF_HOST)
                ),
                CONVERGE,
                |cx| {
                    found = routes_over_link(cx, "laptop", PHONE, THIEF_HOST)?;
                    Ok(found.is_some())
                },
            )?;
            cx.evidence(&format!(
                "the laptop admits the thief's link as {PHONE}: {}",
                found.unwrap_or_default()
            ));
            wait_for(
                cx,
                &format!("the laptop reads {} as the thief wrote it", t2.name),
                CONVERGE,
                |cx| laptop.holds(cx, SPACE, TRIP, &t2),
            )?;
            // The newest note is applied as soon as it is taken, its
            // predecessor asked for after it (heap spec §7.3): the owner
            // suspects the key only once the laptop holds both, or the
            // predecessor would be refused as suspected and never held.
            let laptop_store = cx.w.node("laptop").dir.join("data-store");
            let first = name(&t1.name)?;
            wait_for(
                cx,
                &format!("the laptop holds {} as well", t1.name),
                CONVERGE,
                |_| Ok(stored(&laptop_store)?.iter().any(|(n, _)| *n == first)),
            )?;
            cx.evidence(&format!(
                "the laptop took {} and {}, after the loss at {lost_ms} ms",
                t1.name, t2.name
            ));
            Ok(())
        },
    )?;
    sc.step(
        "the owner reports the phone lost, on the laptop: it marks the phone's key suspected \
         since the time it was lost",
        |cx| {
            cx.concept("suspected key (a device reported lost)");
            let ok = laptop.ok(cx, &format!("suspect {phone_key} {lost_ms}"))?;
            if ok["since_ms"] != lost_ms {
                return Err(format!(
                    "the laptop marks the phone's key suspected since {} ms, expected {lost_ms} \
                     ms (when it was lost)",
                    ok["since_ms"]
                ));
            }
            cx.evidence(&format!(
                "the laptop suspects {phone_key} since {lost_ms} ms"
            ));
            Ok(())
        },
    )?;
    sc.step(
        "the report makes the laptop sign a new epoch (a suspected key is granted no epoch key, \
         heap spec §9.8): the laptop writes a note in it, the tab reads it (it holds the new \
         epoch's key) and writes a memo in the new epoch the laptop reads",
        |cx| {
            cx.concept("epoch of a sealed space");
            let note = laptop.put(cx, SPACE, OWNER_NOTE, "laptop: home by six")?;
            wait_for(
                cx,
                &format!("the tab reads {}, sealed in the new epoch", note.name),
                CONVERGE,
                |cx| tab.holds(cx, SPACE, OWNER_NOTE, &note),
            )?;
            let memo = tab.put(cx, SPACE, MEMO, "tab: charger found")?;
            wait_for(
                cx,
                &format!("the laptop reads {}", memo.name),
                CONVERGE,
                |cx| laptop.holds(cx, SPACE, MEMO, &memo),
            )?;
            cx.evidence(&format!(
                "after the report the laptop's {} and the tab's {} are read by the other",
                note.name, memo.name
            ));
            Ok(())
        },
    )?;
    let ts = sc.step(
        "after the report, the thief writes again: the tab takes it; the laptop takes nothing \
         new of the suspected key (its watch tells it refused, suspected) and keeps what it \
         took before",
        |cx| {
            let ts = thief.put(cx, SPACE, TRIP, THIEF_TEXTS[2])?;
            wait_for(
                cx,
                &format!("the tab reads {} as the thief wrote it", ts.name),
                CONVERGE,
                |cx| tab.holds(cx, SPACE, TRIP, &ts),
            )?;
            let w = laptop.watched_until(
                cx,
                "the laptop refuses the suspected key's note",
                CONVERGE,
                |w| {
                    let alert = &w["change"]["alert"];
                    alert["kind"] == "refused" && ts.is(&alert["id"])
                },
            )?;
            let why = w["change"]["alert"]["why"].as_str().unwrap_or_default();
            if !why.to_lowercase().contains("suspect") {
                return Err(format!(
                    "the laptop refuses {} with {}; expected a refusal naming the suspected key \
                     {phone_key}",
                    ts.name, w["change"]
                ));
            }
            cx.evidence(&format!(
                "laptop watch: {} refused, suspected ({why}; next {})",
                ts.name, w["change"]["alert"]["next"]
            ));
            if !laptop.holds(cx, SPACE, TRIP, &t2)? {
                return Err(format!(
                    "the laptop no longer reads {} as it took it; expected what it held before \
                     the report to stay until the revocation decides",
                    t2.name
                ));
            }
            Ok(ts)
        },
    )?;

    let cut_file = sc.world.node("laptop").dir.join("phone.cut");
    let left_out = sc.step(
        "on the laptop, the owner takes the cut of the phone's key as one tip per space, bounded \
         by when it was lost: the tip is the phone's last note the laptop held before the loss \
         (no ranges, no manifest); the thief's notes the laptop took after the loss left out \
         and listed by full name; nothing the laptop never held",
        |cx| {
            cx.concept("revocation cut");
            let phone_log = name(&format!("{PHONE}/32=log{SPACE}"))?;
            // The laptop holds the thief's second note (its value) before the
            // first it chains to: the owner takes the cut once both are held,
            // each left out as the laptop first verified it after the loss.
            let mut cut = Value::Null;
            wait_for(
                cx,
                "the laptop's cut lists both thief notes",
                CONVERGE,
                |cx| {
                    cut = laptop.ok(
                        cx,
                        &format!(
                            "cut {phone_key} {} --held-before {lost_ms} --tips",
                            cut_file.display()
                        ),
                    )?;
                    let listed: Vec<&str> = cut["left_out"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let mut both = true;
                    for v in [&t1, &t2] {
                        let mut found = false;
                        for f in &listed {
                            found |= is_full_name_of(f, v)?;
                        }
                        both &= found;
                    }
                    Ok(both)
                },
            )?;
            if name(cut["key"].as_str().unwrap_or_default())? != name(&phone_key)? {
                return Err(format!(
                    "the cut is of {}, expected {phone_key}",
                    cut["key"]
                ));
            }
            if cut["held_before_ms"] != lost_ms || cut["held_before_from"] != "given" {
                return Err(format!(
                    "the cut is bounded at {} ms ({}), expected {lost_ms} ms as given \
                     (--held-before, the time the phone was lost)",
                    cut["held_before_ms"], cut["held_before_from"]
                ));
            }
            if !cut["ranges"].as_array().is_some_and(Vec::is_empty)
                || !cut["manifest"].is_null()
                || cut["manifest_packets"] != 0
            {
                return Err(format!(
                    "the cut {cut} lists ranges or a manifest; expected the tips form: tips \
                     alone, no ranges, no manifest"
                ));
            }
            let tip = cut_tip(&cut, &phone_log)?.ok_or_else(|| {
                format!(
                    "the cut {cut} names no tip of {phone_log}; expected one tip of the phone's \
                     log in the notes space"
                )
            })?;
            if cut["tips"].as_array().map(Vec::len) != Some(1) {
                return Err(format!(
                    "the cut {cut} names more than the one tip of {phone_log}; expected one tip \
                     per space and the phone wrote in one"
                ));
            }
            // The tip is the phone's last note held before the loss; every
            // note past it (the offline note, the thief's) is outside.
            if tip.seq != n2.seq || tip.digest != n2.digest {
                return Err(format!(
                    "the cut's tip is seq {} with digest {:?}, expected seq {} with the \
                     signed-region digest {:?} of {}",
                    tip.seq, tip.digest, n2.seq, n2.digest, n2.name
                ));
            }
            for v in [&n1, &n2] {
                if v.seq > tip.seq {
                    return Err(format!(
                        "the cut's tip seq {} leaves out the phone's {}; expected it at or \
                         below the tip (held before the loss)",
                        tip.seq, v.name
                    ));
                }
            }
            for v in [&n3, &t1, &t2, &ts] {
                if v.seq <= tip.seq {
                    return Err(format!(
                        "the cut's tip seq {} accepts seq {} ({}), which the laptop never held \
                         or first held after the loss; expected it above the tip",
                        tip.seq, v.seq, v.name
                    ));
                }
            }
            let left_out: Vec<String> = cut["left_out"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect();
            for v in [&t1, &t2] {
                let mut listed = false;
                for f in &left_out {
                    listed |= is_full_name_of(f, v)?;
                }
                if !listed {
                    return Err(format!(
                        "the cut's left-out list {left_out:?} lacks {} with its digest; expected \
                         every thief note the laptop took after the loss",
                        v.name
                    ));
                }
            }
            for v in [&n1, &n2] {
                for f in &left_out {
                    if is_full_name_of(f, v)? {
                        return Err(format!(
                            "the cut leaves out the phone's {} ({f}); expected it in the cut \
                             (held before the loss, on the tip's chain)",
                            v.name
                        ));
                    }
                }
            }
            let wire = std::fs::read(&cut_file)
                .map_err(|e| format!("{}: {e}; expected the cut file", cut_file.display()))?;
            let file = CutFile::decode(&wire).map_err(|e| {
                format!(
                    "{} is no cut file ({e}); expected the cut with its bound",
                    cut_file.display()
                )
            })?;
            let mut in_file: Vec<String> = file.left_out.iter().map(ToString::to_string).collect();
            let mut answered = left_out.clone();
            in_file.sort();
            answered.sort();
            if file.held_before != Some(lost_ms) || in_file != answered {
                return Err(format!(
                    "{} holds the bound {:?} and left out {in_file:?}; expected the bound \
                     {lost_ms} ms and the names the answer lists, {answered:?}",
                    cut_file.display(),
                    file.held_before
                ));
            }
            let carried = file.cut.tip_for(&phone_log).map(|t| t.seq);
            if carried != Some(tip.seq)
                || !file.cut.ranges().is_empty()
                || file.cut.manifest().is_some()
                || !file.manifest.is_empty()
            {
                return Err(format!(
                    "{} carries the tip {carried:?} with {} range(s) and {} manifest packet(s); \
                     expected the cut TLV with the tip of seq {} alone, no ranges and no \
                     manifest",
                    cut_file.display(),
                    file.cut.ranges().len(),
                    file.manifest.len(),
                    tip.seq
                ));
            }
            cx.evidence(&format!("cut tips: {}", cut["tips"]));
            cx.evidence(&format!("left out: {left_out:?}"));
            Ok(left_out)
        },
    )?;
    sc.step(
        "the same cut in the manifest form (the bound defaults to the time the key is suspected \
         since): runs that cover the phone's notes and none of the thief's or the offline note, \
         a manifest of what it keeps, no tips, the same entries left out",
        |cx| {
            let file = cx.w.node("laptop").dir.join("phone-manifest.cut");
            let cut = laptop.ok(cx, &format!("cut {phone_key} {}", file.display()))?;
            if cut["held_before_ms"] != lost_ms || cut["held_before_from"] != "suspected" {
                return Err(format!(
                    "the manifest cut is bounded at {} ms ({}), expected {lost_ms} ms as \
                     suspected (the time the phone's key is suspected since)",
                    cut["held_before_ms"], cut["held_before_from"]
                ));
            }
            if !cut["tips"].as_array().is_some_and(Vec::is_empty)
                || cut["manifest"].is_null()
                || cut["manifest_packets"].as_u64().unwrap_or_default() == 0
            {
                return Err(format!(
                    "the cut {cut} names tips or no manifest; expected the manifest form: \
                     ranges with a manifest, no tips"
                ));
            }
            for v in [&n1, &n2] {
                if !cut_covers(&cut, v.seq)? {
                    return Err(format!(
                        "the cut {cut} leaves out the phone's {}; expected it accepted (held \
                         before the loss)",
                        v.name
                    ));
                }
            }
            for v in [&n3, &t1, &t2, &ts] {
                if cut_covers(&cut, v.seq)? {
                    return Err(format!(
                        "the cut {cut} accepts seq {} ({}), which the laptop never held or \
                         first held after the loss; expected it outside",
                        v.seq, v.name
                    ));
                }
            }
            let mut manifest_left: Vec<String> = cut["left_out"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect();
            let mut tips_left = left_out.clone();
            manifest_left.sort();
            tips_left.sort();
            if manifest_left != tips_left {
                return Err(format!(
                    "the manifest cut leaves out {manifest_left:?}, the tips cut {tips_left:?}; \
                     expected the same entries (every note past the phone's last before the loss)"
                ));
            }
            cx.evidence(&format!("manifest cut: {}", cut["ranges"]));
            Ok(())
        },
    )?;
    sc.step(
        "a cut of a key that is neither suspected nor bounded (the tab's) is refused — say when \
         the device was lost — and writes no file",
        |cx| {
            let file = cx.w.node("tab").dir.join("unbounded.cut");
            match laptop.call(cx, &format!("cut {} {}", tab.writer, file.display()))? {
                Ok(ok) => {
                    return Err(format!(
                        "the laptop wrote a cut with no bound: {ok}; expected a refusal (say \
                         when the device was lost)"
                    ));
                }
                Err(e) if e["next"] == "fix-request" => {
                    cx.evidence(&format!("refused: {}", e["message"]));
                }
                Err(e) => {
                    return Err(format!(
                        "the laptop refused the unbounded cut with {e}; expected next \
                         fix-request (say when the device was lost)"
                    ));
                }
            }
            if file.exists() {
                return Err(format!(
                    "{} was written; expected no file for a refused cut",
                    file.display()
                ));
            }
            Ok(())
        },
    )?;
    let v0 = sc.world.held_version("laptop", NS).unwrap_or(0);
    let lost = format_when(lost_ms);
    sc.step(
        "a revocation of the phone with a cut of another key (the tab's) is refused and signs \
         nothing",
        |cx| {
            let other = cx.w.node("tab").dir.join("tab.cut");
            laptop.ok(
                cx,
                &format!(
                    "cut {} {} --held-before {lost_ms}",
                    tab.writer,
                    other.display()
                ),
            )?;
            let other = other.display().to_string();
            let op = root_op(cx, &["revoke", PHONE, "--cut", &other, "--lost", &lost]);
            cx.refused(op, "revoke the phone with the tab's cut")?;
            cx.expect_version("laptop", NS, v0)
        },
    )?;
    sc.step(
        "a revocation with a cut file made without a bound is refused and signs nothing: the \
         bare RevocationCut (as cuts were written before they were bounded), and the cut file \
         with its bound taken out",
        |cx| {
            let wire = std::fs::read(&cut_file)
                .map_err(|e| format!("{}: {e}; expected the cut file", cut_file.display()))?;
            let mut file = CutFile::decode(&wire)
                .map_err(|e| format!("{} is no cut file: {e}", cut_file.display()))?;
            let dir = cx.w.node("laptop").dir.clone();
            let bare = dir.join("phone-bare.cut");
            std::fs::write(&bare, file.cut.encode())
                .map_err(|e| format!("{}: {e}", bare.display()))?;
            file.held_before = None;
            file.upto.clear();
            let unbounded = dir.join("phone-unbounded.cut");
            std::fs::write(&unbounded, file.encode())
                .map_err(|e| format!("{}: {e}", unbounded.display()))?;
            for (path, what) in [
                (&bare, "the bare RevocationCut"),
                (&unbounded, "the cut file without its bound"),
            ] {
                let path = path.display().to_string();
                let op = root_op(cx, &["revoke", PHONE, "--cut", &path, "--lost", &lost]);
                cx.refused(op, &format!("revoke the phone with {what}"))?;
            }
            cx.expect_version("laptop", NS, v0)
        },
    )?;
    sc.step(
        "the revocation asks when the phone was lost: without an answer (no --lost, and no \
         terminal to ask on) it is refused, and with a loss time before the cut's bound it is \
         refused; neither signs anything",
        |cx| {
            let file = cut_file.display().to_string();
            let op = root_op(cx, &["revoke", PHONE, "--cut", &file]);
            cx.refused(op, "revoke with a cut, not saying when the phone was lost")?;
            let early = format_when(lost_ms.saturating_sub(60_000));
            let op = root_op(cx, &["revoke", PHONE, "--cut", &file, "--lost", &early]);
            cx.refused(
                op,
                "revoke with a cut bounded after the time given as when the phone was lost",
            )?;
            cx.expect_version("laptop", NS, v0)
        },
    )?;
    let (_laptop_thief, laptop_tab) = sc.step(
        "the owner closes the laptop and goes home: neither the thief's network nor the tab's \
         reaches it, so the tab hears nothing of the revocation to come",
        |cx| {
            let thief = cut_udp(cx, CUT_LAPTOP_THIEF, addr(LAPTOP_HOST), addr(THIEF_HOST))?;
            let tab = cut_udp(cx, CUT_LAPTOP_TAB, addr(LAPTOP_HOST), addr(TAB_HOST))?;
            cx.evidence("nftables drops UDP between the laptop and the thief, and the tab, again");
            Ok((thief, tab))
        },
    )?;
    let rotated = sc.step(
        "the owner revokes the phone with its cut, saying when it was lost: a new trust-context \
         version that rotates the person encryption key; the revocation lists the entries the \
         cut left out, and the root's devices list shows the phone's key revoked, lost at the \
         time given (signed in the cut)",
        |cx| {
            let (before, _) = cx.enc_listed("laptop", NS)?;
            let file = cut_file.display().to_string();
            let op = root_op(cx, &["revoke", PHONE, "--cut", &file, "--lost", &lost]);
            let out = cx.ok(op, "revoke the phone with its cut")?;
            if !out.stdout.contains("encryption key rotated; ") {
                return Err(format!(
                    "the revocation did not say the encryption key rotated: {}",
                    out.stdout
                ));
            }
            let (after, _) = cx.enc_listed("laptop", NS)?;
            if after == before {
                return Err(format!(
                    "v{} still lists the encryption key {before}; a revoking version rotates it",
                    v0 + 1
                ));
            }
            cx.evidence(&format!(
                "v{} rotates the encryption key {before} -> {after}",
                v0 + 1
            ));
            cx.expect_version("laptop", NS, v0 + 1)?;
            let listed: Vec<&str> = out
                .stdout
                .lines()
                .filter_map(|l| {
                    let (k, v) = l.split_once('=')?;
                    (k.trim() == "left_out").then_some(v.trim())
                })
                .collect();
            for n in &left_out {
                if !listed.iter().any(|l| name(l).ok() == name(n).ok()) {
                    return Err(format!(
                        "the revocation lists {listed:?} as left out, lacking {n}; expected \
                         every entry the cut left out (to re-admit one by one once checked)"
                    ));
                }
            }
            cx.evidence(&format!("the revocation lists left out: {listed:?}"));
            let phone = phone_key.to_string();
            let mut state = serde_json::Value::Null;
            wait_for(
                cx,
                &format!("the laptop lists {phone} revoked, lost at {lost}"),
                CONVERGE,
                |cx| {
                    state = super::issued_states(cx, "laptop", NS)?
                        .into_iter()
                        .find(|(k, _)| name(k).ok() == name(&phone).ok())
                        .map(|(_, s)| s)
                        .unwrap_or_default();
                    Ok(state["state"] == "revoked")
                },
            )?;
            if state["by"]["lost_at"].as_u64() != Some(lost_ms) {
                return Err(format!(
                    "the laptop lists {phone} as {state}; expected revoked with lost_at \
                     {lost_ms} ({lost}), the loss time signed into its cut"
                ));
            }
            cx.evidence(&format!("the laptop lists {phone}: {state}"));
            Ok(after)
        },
    )?;
    sc.step(
        "the laptop, following its daemon's trust stream, adopts the revocation and withdraws \
         the thief's notes it took: each reported to its watch as withdrawn by the cut of the \
         phone's key, none left as its value, and listed refused by full name",
        |cx| withdraws(cx, &mut laptop, &[&t1, &t2], &phone_key),
    )?;
    let t3 = sc.step(
        "after the revocation, the thief writes a note; the tab, which has not heard of the \
         revocation, takes it",
        |cx| {
            let t3 = thief.put(cx, SPACE, TRIP, THIEF_TEXTS[3])?;
            wait_for(
                cx,
                &format!("the tab reads {} as the thief wrote it", t3.name),
                CONVERGE,
                |cx| tab.holds(cx, SPACE, TRIP, &t3),
            )?;
            cx.evidence(&format!(
                "the tab took {}, before it heard of the revocation",
                t3.name
            ));
            Ok(t3)
        },
    )?;

    sc.step(
        "the laptop is back: the tab adopts the revocation and opens the new encryption key's \
         grant",
        |cx| {
            drop(laptop_tab);
            cx.wait_version("tab", NS, v0 + 1, CONVERGE)?;
            cx.wait_enc_held("tab", &rotated, CONVERGE)?;
            cx.evidence(&format!("the tab holds the new encryption key {rotated}"));
            Ok(())
        },
    )?;
    sc.step(
        "the tab withdraws every thief note, each reported to its watch as withdrawn by the \
         cut of the phone's key and none left as its value",
        |cx| withdraws(cx, &mut tab, &[&t1, &t2, &ts, &t3], &phone_key),
    )?;
    sc.step(
        "the phone's notes stay at the laptop and the tab; neither reads a thief note",
        |cx| {
            for host in [&mut laptop, &mut tab] {
                // The phone's notes up to seq `n2` and nothing of its key past
                // them: the value is the phone's second note, one of the
                // honest texts (nothing the thief signed after the cut is it).
                let item = host
                    .item(cx, SPACE, TRIP)?
                    .ok_or_else(|| format!("{} holds no value of the notes", host.node))?;
                if !n2.is(&item["id"]) || n3.is(&item["id"]) {
                    return Err(format!(
                        "{} reads {item}; expected the phone's notes up to seq {} and nothing \
                         of its key past them",
                        host.node, n2.seq
                    ));
                }
                if !HONEST_TEXTS.iter().any(|t| item["text"] == *t) {
                    return Err(format!(
                        "{}'s notes read {item}, not one of the honest texts {HONEST_TEXTS:?}",
                        host.node
                    ));
                }
                for v in [&t1, &t2, &ts, &t3] {
                    let how = never_value(cx, host, v)?;
                    cx.evidence(&format!("{} {} for {}", host.node, how, v.name));
                }
                cx.evidence(&format!("{}: value {item}", host.node));
            }
            Ok(())
        },
    )?;
    let t4 = sc.step(
        "the tab no longer routes the phone's name to the thief (its key is revoked); the \
         thief writes again: no honest device gets it",
        |cx| {
            wait_for(
                cx,
                &format!(
                    "the tab routes {PHONE} over no link with the thief's daemon ({})",
                    addr(THIEF_HOST)
                ),
                CONVERGE,
                |cx| Ok(routes_over_link(cx, "tab", PHONE, THIEF_HOST)?.is_none()),
            )?;
            cx.evidence(&format!("the tab routes {PHONE} to no link with the thief"));
            let t4 = thief.put(cx, SPACE, TRIP, THIEF_TEXTS[4])?;
            for host in [&mut laptop, &mut tab] {
                let how = never_value(cx, host, &t4)?;
                cx.evidence(&format!("{} {} for {}", host.node, how, t4.name));
            }
            Ok(t4)
        },
    )?;

    let n3_full = sc.step(
        "the phone is back: it adopts the revocation and reports its offline note refused, \
         with its full name and digest; its earlier notes stay",
        |cx| {
            drop(laptop_phone);
            drop(tab_phone);
            cx.wait_version("phone", NS, v0 + 1, CONVERGE)?;
            let mut full = None;
            wait_for(
                cx,
                &format!("the phone reports {} refused by the cut", n3.name),
                CONVERGE,
                |cx| {
                    for f in refused_names(cx, &mut phone, &phone_key)? {
                        if is_full_name_of(&f, &n3)? {
                            full = Some(f);
                        }
                    }
                    Ok(full.is_some())
                },
            )?;
            if !phone.holds(cx, SPACE, TRIP, &n2)? {
                return Err(format!(
                    "the phone no longer reads {} as its value after refusing its offline note",
                    n2.name
                ));
            }
            let full = full.unwrap_or_default();
            cx.evidence(&format!("the phone's offline note: {full}"));
            // The tab holds the new key already (above): no grant of it is
            // sealed to the phone's revoked key.
            if cx.holds_enc("phone", &rotated) {
                return Err(format!(
                    "the revoked phone holds the new encryption key {rotated}"
                ));
            }
            cx.evidence(&format!("the phone opens no grant of {rotated}"));
            Ok(full)
        },
    )?;
    sc.step(
        "the owner enrolls the phone again (a new key): it links to the laptop and the tab",
        |cx| {
            let invite = mint(cx, "laptop", NS, &root.fp, 1, Some("1h"))?;
            let c = enroll(cx, "phone", &invite[0], "phone", true, None)?;
            if c.starts_with(&format!("{phone_key}/")) || !c.starts_with(&format!("{PHONE}/KEY/")) {
                return Err(format!(
                    "the phone was certified as {c}; expected a new key of {PHONE}, not \
                     {phone_key}"
                ));
            }
            cx.evidence(&format!("the phone's new certificate: {c}"));
            for node in ["laptop", "tab"] {
                let mut found = None;
                wait_for(
                    cx,
                    &format!(
                        "{node} routes {PHONE} over a QUIC link with the phone's daemon ({})",
                        addr(PHONE_HOST)
                    ),
                    CONVERGE,
                    |cx| {
                        found = routes_over_link(cx, node, PHONE, PHONE_HOST)?;
                        Ok(found.is_some())
                    },
                )?;
                cx.evidence(&format!("{node} → {PHONE}: {}", found.unwrap_or_default()));
            }
            Ok(())
        },
    )?;
    sc.step(
        "a re-admission without the version's digest is refused and signs nothing",
        |cx| {
            let op = root_op(cx, &["readmit", phone_key.as_str(), n3.name.as_str()]);
            cx.refused(op, "readmit a name without its digest")?;
            cx.expect_version("laptop", NS, v0 + 1)
        },
    )?;
    sc.step(
        "the owner re-admits the offline note by its full name: a new trust-context version",
        |cx| {
            let op = root_op(cx, &["readmit", phone_key.as_str(), n3_full.as_str()]);
            cx.ok(op, "readmit the phone's offline note")?;
            cx.expect_version("laptop", NS, v0 + 2)?;
            cx.wait_version("tab", NS, v0 + 2, CONVERGE).map(|_| ())
        },
    )?;
    sc.step(
        "the re-admitted version is delivered by its full name: the phone serves it, and the \
         laptop's and the tab's daemons, validating it, forward it (in the cut now)",
        |cx| {
            for node in ["phone", "laptop", "tab"] {
                let mut got = Err(String::new());
                wait_for(
                    cx,
                    &format!("{node}'s daemon delivers {n3_full}"),
                    CONVERGE,
                    |cx| {
                        got = delivered(cx, node, &n3_full);
                        Ok(got.is_ok())
                    },
                )
                .map_err(|e| {
                    let last = got.as_ref().err().cloned().unwrap_or_default();
                    format!("{e}; the last fetch: {last}")
                })?;
                let key = got
                    .unwrap_or_default()
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("key:").map(|k| k.trim().to_owned()))
                    .unwrap_or_default();
                if key != phone_key {
                    return Err(format!(
                        "{n3_full} at {node} is signed by {key:?}, expected the revoked key \
                         {phone_key} (re-admitted exactly)"
                    ));
                }
                cx.evidence(&format!("{node} delivers {n3_full}, signed by {key}"));
            }
            Ok(())
        },
    )?;
    sc.step(
        "the phone's notes at and below the tip stay accepted by every device: each daemon, \
         validating them under the cut of tips, delivers the first note (below the tip, by \
         name) and the tip itself, signed by the revoked key",
        |cx| {
            for node in ["phone", "laptop", "tab"] {
                for v in [&n1, &n2] {
                    let mut got = Err(String::new());
                    wait_for(
                        cx,
                        &format!("{node}'s daemon delivers {}", v.name),
                        CONVERGE,
                        |cx| {
                            got = delivered(cx, node, &v.name);
                            Ok(got.is_ok())
                        },
                    )
                    .map_err(|e| {
                        let last = got.as_ref().err().cloned().unwrap_or_default();
                        format!("{e}; the last fetch: {last}")
                    })?;
                    let key = got
                        .unwrap_or_default()
                        .lines()
                        .find_map(|l| l.trim().strip_prefix("key:").map(|k| k.trim().to_owned()))
                        .unwrap_or_default();
                    if key != phone_key {
                        return Err(format!(
                            "{} at {node} is signed by {key:?}, expected the revoked key \
                             {phone_key} (accepted by the tip of its cut)",
                            v.name
                        ));
                    }
                    cx.evidence(&format!("{node} delivers {}, signed by {key}", v.name));
                }
            }
            Ok(())
        },
    )?;
    sc.step(
        "the offline note appears at the laptop and the tab; the thief's notes stay out",
        |cx| {
            for host in [&mut laptop, &mut tab] {
                wait_for(
                    cx,
                    &format!("{} holds {} with text {OFFLINE_TEXT:?}", host.node, n3.name),
                    CONVERGE,
                    |cx| host.holds(cx, SPACE, TRIP, &n3),
                )?;
                let item = host
                    .item(cx, SPACE, TRIP)?
                    .ok_or_else(|| format!("{} lost its value", host.node))?;
                if item["text"] != OFFLINE_TEXT {
                    return Err(format!(
                        "{} reads {} as {item}, expected the phone's text {OFFLINE_TEXT:?}",
                        host.node, n3.name
                    ));
                }
                cx.evidence(&format!("{}: value {item}", host.node));
                for v in [&t1, &t2, &ts, &t3, &t4] {
                    let how = never_value(cx, host, v)?;
                    cx.evidence(&format!("{} {} for {}", host.node, how, v.name));
                }
                let refused = refused_names(cx, host, &phone_key)?;
                if refused.contains(&n3_full) {
                    return Err(format!(
                        "{} still reports {n3_full} refused; expected it re-admitted",
                        host.node
                    ));
                }
                for n in &left_out {
                    if !refused.iter().any(|r| name(r).ok() == name(n).ok()) {
                        return Err(format!(
                            "{} no longer reports {n} refused ({refused:?}); expected the \
                             thief's notes the cut left out to stay refused (never re-admitted)",
                            host.node
                        ));
                    }
                }
            }
            let delivered = tab.watched_until(
                cx,
                &format!("the tab's watch delivers {}", n3.name),
                CONVERGE,
                |w| n3.is(&w["change"]["put"]["id"]) && w["change"]["put"]["text"] == OFFLINE_TEXT,
            )?;
            cx.evidence(&format!(
                "tab watch delivered {}",
                delivered["change"]["put"]["id"]
            ));
            Ok(())
        },
    )?;
    Ok(())
}
