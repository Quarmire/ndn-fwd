//! recovery-compromised: someone else holds the old root device, which keeps
//! running. A replacement recovers with a file kit and cuts the old root, its
//! CA and every kit not kept out of the namespace.
//!
//! Topology: root (.1, the old root, then the attacker's; listening for
//! QUIC) ← relay (.2, becomes the root device) ← phone (.3); witness (.4)
//! links only to the old root, so the old root is the only source it can
//! refresh from; joiner (.5) links to the relay, with no route of the
//! namespace.
//!
//! The namespace is made with the default policy (members confirmed by an
//! admin's approval after an invite), so the root device can make pairing
//! codes. A code it made before the recovery carries its own address (no
//! relay is advertised); used after the recovery, it reaches the
//! still-running old root, which never fetched the recovered version, and
//! the joiner enrols there on the old root's approval: the residual of
//! pairing.md §9. The new root's namespace refuses what that certificate
//! signs (the recovered version revokes the old CA).

use std::time::Duration;

use crate::run::snapshot;
use crate::scenarios::*;
use crate::step::{Abort, Scenario};
use crate::world::{CaCfg, NodeCfg, QUIC_PORT};

const NS: &str = "/rc";

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    let n = |s: &str| format!("{NS}{s}");
    sc.world.add(
        "root",
        1,
        NodeCfg {
            quic_listen: true,
            ..Default::default()
        },
    );
    sc.world.add(
        "relay",
        2,
        NodeCfg {
            links: vec![link("root", 1), link("phone", 3), link("joiner", 5)],
            routes: vec![
                route(NS, "root"),
                route(n("/member/phone"), "phone"),
                route(n("/member/tablet"), "joiner"),
            ],
            refresh_secs: 1,
            ..Default::default()
        },
    );
    sc.world.add(
        "phone",
        3,
        NodeCfg {
            links: vec![link("relay", 2)],
            routes: vec![route(NS, "relay")],
            refresh_secs: 1,
            ..Default::default()
        },
    );
    sc.world.add(
        "witness",
        4,
        NodeCfg {
            links: vec![link("root", 1)],
            routes: vec![route(NS, "root")],
            refresh_secs: 0,
            ..Default::default()
        },
    );
    sc.world.add(
        "joiner",
        5,
        NodeCfg {
            links: vec![link("relay", 2)],
            refresh_secs: 0,
            quic_dial_only: true,
            ..Default::default()
        },
    );

    let root = sc.step("init the root device", |cx| {
        init_root(cx, "root", NS, "desk", crate::world::Enrolment::NewDefault)
    })?;
    sc.step(
        "start the root device (CA) and the relay; relay adopts by fingerprint link",
        |cx| {
            cx.w.node_mut("root").cfg.identity = Some(root.identity.clone());
            cx.w.node_mut("root").cfg.ca = Some(CaCfg {
                prefix: NS.into(),
                identity: n("/CA"),
                member_days: None,
            });
            cx.start("root")?;
            cx.start("relay")?;
            let op = cx
                .tool("ndn-fwd")
                .arg("adopt")
                .arg(&root.link_fp)
                .arg("-c")
                .arg(cx.w.node("relay").cfg_arg());
            cx.ok(op, "adopt")?;
            cx.expect_version("relay", NS, 1)
        },
    )?;
    let invites = sc.step("make a member invite at the running CA", |cx| {
        mint(cx, "root", NS, &root.fp, 1, Some("2h"))
    })?;
    let old_cert = sc.step(
        "phone enrolls with the invite through the relay; the root approves it",
        |cx| {
            cx.start("phone")?;
            enroll_approved(
                cx,
                &invites[0].link,
                "root",
                "phone",
                "member",
                "phone",
                false,
            )
        },
    )?;
    let doc1 = content(10_000, 21);
    sc.step("phone publishes; the relay validates it", |cx| {
        cx.publish("phone", &n("/member/phone/doc1"), &doc1, None, None)?;
        cx.fetch_ok("relay", &n("/member/phone/doc1"), &doc1)
    })?;

    let kit_a = sc.world.dir.join("rc-kept.kit");
    let kit_b = sc.world.dir.join("rc-not-kept.kit");
    let mut kit_b_key = String::new();
    for (i, (kit, pass)) in [(&kit_a, KIT_PASS), (&kit_b, KIT2_PASS)]
        .into_iter()
        .enumerate()
    {
        let key = sc.step(&format!("create file recovery kit {} of 2", i + 1), |cx| {
            let op = cx
                .tool("ndn-fwd")
                .args(["recovery-kit", "create", "--format", "file", "--out"])
                .arg(kit.display().to_string())
                .arg("-c")
                .arg(cx.w.node("root").cfg_arg())
                .env("NDN_ROOT_PASSPHRASE", ROOT_PASS)
                .env("NDN_KIT_PASSPHRASE", pass);
            let out = cx.ok(op, "recovery-kit create file")?;
            cx.expect_version("root", NS, 2 + i as u64)?;
            first(out.kv("recovery_key")).ok_or_else(|| "no recovery_key in the output".to_owned())
        })?;
        kit_b_key = key;
    }
    sc.step(
        "relay and phone adopt the kits' version by periodic refresh",
        |cx| {
            cx.wait_version("relay", NS, 3, SHORT)?;
            cx.wait_version("phone", NS, 3, SHORT).map(|_| ())
        },
    )?;
    let old_code = sc.step(
        "the root makes a pairing code: no relay is advertised, so its contact is the root's \
         own QUIC address and it warns pair-lan-only",
        |cx| {
            let made = super::pairing::make_code(cx, "root", None, Some(60), Some("tablet"))?;
            let own = format!("{}:{QUIC_PORT}", addr(1));
            if made.contact != own {
                return Err(format!(
                    "the code's contact is {}, not the root's {own}",
                    made.contact
                ));
            }
            if !made.warnings.iter().any(|w| w.starts_with("pair-lan-only")) {
                return Err(format!("no pair-lan-only warning: {:?}", made.warnings));
            }
            Ok(made.code)
        },
    )?;

    let old_enc = sc.step("the old root lists the person encryption key", |cx| {
        cx.enc_listed("root", NS).map(|(key, _)| key)
    })?;
    let (new_root, new_enc) = sc.step(
        "the relay recovers with kit 1: --old-root compromised (the old root still answers); \
         the recovery version rotates the encryption key and revokes the old one",
        |cx| {
            cx.concept("root device compromised (keeps running)");
            let op = cx
                .tool("ndn-fwd")
                .arg("recover")
                .arg("--kit")
                .arg(kit_a.display().to_string())
                .args([
                    "--old-root",
                    "compromised",
                    "--namespace",
                    NS,
                    "--root-store",
                    "sealed-file",
                    "--device",
                    "relay",
                    "-c",
                ])
                .arg(cx.w.node("relay").cfg_arg())
                .env("NDN_KIT_PASSPHRASE", KIT_PASS)
                .env("NDN_ROOT_PASSPHRASE", NEW_ROOT_PASS)
                .timeout(Duration::from_secs(180));
            let out = cx.ok(op, "recover")?;
            cx.expect_version("relay", NS, 5)?;
            if cx
                .w
                .node_mut("root")
                .daemon
                .as_mut()
                .is_none_or(|d| !d.alive())
            {
                return Err("the old root's daemon is not running".into());
            }
            if !out.stdout.contains("encryption key rotated; ") {
                return Err(format!(
                    "the recovery did not say the encryption key rotated: {}",
                    out.stdout
                ));
            }
            let (new_enc, _) = cx.enc_listed("relay", NS)?;
            if new_enc == old_enc {
                return Err(format!(
                    "the recovered version still lists the old root's encryption key {old_enc}"
                ));
            }
            cx.evidence(&format!("v5 rotates {old_enc} -> {new_enc}"));
            Ok((root_info(&out)?, new_enc))
        },
    )?;
    sc.step(
        "restart the relay as the root device with the printed [security]/[ca] lines",
        |cx| {
            cx.stop("relay");
            let relay = cx.w.node_mut("relay");
            relay.cfg.identity = Some(new_root.identity.clone());
            relay.cfg.ca = Some(CaCfg {
                prefix: NS.into(),
                identity: n("/CA"),
                member_days: None,
            });
            cx.start("relay")
        },
    )?;
    let new_invites = sc.step(
        "make an invite at the new root's CA: it carries the new root's fingerprint",
        |cx| mint(cx, "relay", NS, &new_root.fp, 1, Some("2h")),
    )?;
    sc.step(
        "phone adopts the recovered version by periodic refresh; the recovery revoked the old CA \
         its certificate chains through, so it is granted no new encryption key until it enrolls \
         again (personal-namespace.md §7); the old root does not hold the new key",
        |cx| {
            cx.wait_version("phone", NS, 5, SHORT)?;
            if cx.holds_enc("root", &new_enc) {
                return Err(format!(
                    "the old root holds the new encryption key {new_enc}"
                ));
            }
            cx.evidence(&format!("the old root does not hold {new_enc}"));
            Ok(())
        },
    )?;
    let doc2 = content(6_000, 22);
    sc.step(
        "the member's Data under its old certificate is refused at the relay",
        |cx| {
            cx.publish("phone", &n("/member/phone/doc2"), &doc2, None, None)?;
            // The recovered version revokes the old CA that certified it.
            cx.fetch_refused("relay", &n("/member/phone/doc2"), "revoked")
        },
    )?;
    sc.step(
        "the code made before the recovery reaches the still-running old root, which never \
         fetched the recovered version: the joiner enrols there on the old root's approval and \
         holds the old root's v3 (the residual of pairing.md §9)",
        |cx| {
            cx.concept("pairing code made before a recovery");
            cx.start("joiner")?;
            let before = cx.certs("joiner");
            let mut joining = super::pairing::Joining::start(cx, "joiner", &old_code)?;
            let shown = joining.digits(Duration::from_secs(90))?;
            let approve = cx
                .tool("ndn-fwd")
                .args(["approvals", "approve"])
                .arg(super::pairing::digits_of(&shown))
                .arg("-c")
                .arg(cx.w.node("root").cfg_arg());
            cx.ok(approve, "the old root approves")?;
            joining.finished(Duration::from_secs(60))?;
            let cert = new_cert(cx, "joiner", &before)?;
            if !cert.starts_with(&n("/member/tablet/KEY/")) {
                return Err(format!(
                    "the joiner holds {cert}, not a {} certificate",
                    n("/member/tablet")
                ));
            }
            cx.evidence(&format!("joiner holds {cert}"));
            cx.expect_version("joiner", NS, 3)
        },
    )?;
    let doc_joiner = content(5_000, 24);
    sc.step(
        "the new root's namespace refuses that certificate: the joiner's Data is refused at the \
         relay (the recovered version revokes the old CA that issued it)",
        |cx| {
            cx.publish("joiner", &n("/member/tablet/doc"), &doc_joiner, None, None)?;
            cx.fetch_refused("relay", &n("/member/tablet/doc"), "revoked")
        },
    )?;
    sc.step(
        "phone enrolls again with the new invite (--force), approved at the new root, and opens \
         the new encryption key's grant",
        |cx| {
            let c = enroll_approved(
                cx,
                &new_invites[0].link,
                "relay",
                "phone",
                "member",
                "phone",
                true,
            )?;
            let key = |c: &str| c.split("/NDNCERT/").next().unwrap_or("").to_owned();
            if key(&c) == key(&old_cert) {
                return Err(format!("re-enrollment certified the old key: {c}"));
            }
            cx.wait_enc_held("phone", &new_enc, SHORT)?;
            cx.evidence(&format!("the phone holds {new_enc}"));
            Ok(())
        },
    )?;
    let doc3 = content(6_000, 23);
    sc.step(
        "Data under the new certificate validates at the relay",
        |cx| {
            cx.w.stop_producers("phone");
            cx.publish("phone", &n("/member/phone/doc3"), &doc3, None, None)?;
            cx.fetch_ok("relay", &n("/member/phone/doc3"), &doc3)
        },
    )?;
    sc.step(
        "the kit not kept was revoked; the kit used still checks out",
        |cx| {
            cx.input(format!("kit not kept: {kit_b_key}"));
            let cfg = cx.w.node("relay").cfg_arg();
            let op = cx
                .tool("ndn-fwd")
                .args(["recovery-kit", "check"])
                .arg(kit_b.display().to_string())
                .args(["--namespace", NS, "-c"])
                .arg(&cfg)
                .env("NDN_KIT_PASSPHRASE", KIT2_PASS);
            cx.refused(op, "check the kit not kept")?;
            let op = cx
                .tool("ndn-fwd")
                .args(["recovery-kit", "check"])
                .arg(kit_a.display().to_string())
                .args(["--namespace", NS, "-c"])
                .arg(&cfg)
                .env("NDN_KIT_PASSPHRASE", KIT_PASS);
            cx.ok(op, "check the kit used").map(|_| ())
        },
    )?;
    sc.step(
        "a witness linked only to the old root adopts the recovered version inline",
        |cx| {
            cx.start("witness")?;
            let op = cx
                .tool("ndn-fwd")
                .arg("adopt")
                .arg(&new_root.link_inline)
                .arg("-c")
                .arg(cx.w.node("witness").cfg_arg());
            cx.ok(op, "adopt")?;
            cx.expect_version("witness", NS, 5)
        },
    )?;
    sc.step(
        "the old root signs three more versions (as its holder can)",
        |cx| {
            cx.concept("attacker holds the old root");
            for i in 0..3 {
                old_root_signs(cx, i)?;
            }
            cx.expect_version("root", NS, 6)
        },
    )?;
    sc.step("holders refuse the old root's versions", |cx| {
        let pib = cx.w.node("witness").pib();
        let before = snapshot(&pib.join("contexts"));
        let op = cx
            .tool("ndn-fwd")
            .args(["context", "refresh", NS, "-c"])
            .arg(cx.w.node("witness").cfg_arg());
        // The refresh reports a refusal; what counts is the state it leaves.
        let _ = cx.op(op);
        if snapshot(&pib.join("contexts")) != before {
            return Err("the witness's held contexts changed".into());
        }
        cx.expect_version("witness", NS, 5)?;
        cx.expect_version("phone", NS, 5)?;
        cx.expect_version("relay", NS, 5)
    })?;
    Ok(())
}

/// One `recovery-kit create` on the old root device (the attacker's
/// signatures: each is a version signed by the old root).
fn old_root_signs(cx: &mut crate::step::Cx<'_>, i: u32) -> crate::step::StepResult<()> {
    let out = cx.w.dir.join(format!("attacker-{i}.kit"));
    let op = cx
        .tool("ndn-fwd")
        .args(["recovery-kit", "create", "--format", "file", "--out"])
        .arg(out.display().to_string())
        .arg("-c")
        .arg(cx.w.node("root").cfg_arg())
        .env("NDN_ROOT_PASSPHRASE", ROOT_PASS)
        .env("NDN_KIT_PASSPHRASE", KIT_PASS);
    cx.ok(op, "old root signs a version").map(|_| ())
}
