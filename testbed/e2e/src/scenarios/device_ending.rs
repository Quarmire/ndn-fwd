//! device-ending: a member's certificate lapses, the root device lists its
//! key to end, `ndn-fwd end-keys` ends it, and the root lists it revoked —
//! the devices list (`ca/issued-list`, `IssuedEntry.state`) and `end-keys`
//! reading one derivation (`ndn-rs/docs/specs/personal-namespace.md` §7
//! step 3, mgmt-trust.md "Issued certificates").
//!
//! Topology: one root device of /de with its CA (member and guest by invite
//! alone), its root kept where it unlocks without a secret (`--root-store
//! file`), as `end-keys --yes` from a timer needs. The member is a key the harness holds, enrolled at the CA over the
//! daemon's face socket by NDNCERT with an invite token, asking a 40-second
//! validity (the CA grants the shorter of what is asked and its policy; no
//! CLI asks a lifetime under a day, so this one enrolment is a fixture, as
//! `approval`'s old-schema version is).
//!
//! Proves, every state read from the CA's signed record and the held trust
//! context, never from a timer of the harness: the root lists the member's
//! key `valid` (or `renewing`) until its signed NotAfter; once that passed
//! it lists it `key-to-end` with that NotAfter as `lapsed_at` (every role is
//! in DataRequiresCut in a namespace `init` made); the data-layer host on
//! the root writes the key's cut bounded at the listing's `held_before`;
//! `ndn-fwd end-keys --cut <file> --yes` signs one new version; and the root
//! then lists the key `revoked` by that version.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_app::Consumer;
use ndn_packet::{Data, Name};
use ndn_security::{Ed25519Signer, Signer};

use super::data_host::Host;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{CaCfg, Enrolment, NodeCfg, now_unix};

const NS: &str = "/de";
/// The validity the member's enrolment asks, in seconds.
const MEMBER_SECS: u64 = 40;

fn n(s: &str) -> String {
    format!("{NS}{s}")
}

/// NDNCERT over a consumer of the daemon's face socket.
struct Daemon(Consumer);

impl ndn_cert::CaExchange for Daemon {
    async fn express(&mut self, interest: Bytes) -> Result<Data, ndn_cert::CertError> {
        self.0
            .fetch_wire(interest, Duration::from_secs(10))
            .await
            .map_err(|e| ndn_cert::CertError::Transport(e.to_string()))
    }
}

/// Enrol the key `key` (Ed25519 of `seed`) at the CA of `node` with the
/// invite token `token`, asking `secs` of validity: the issued certificate's
/// name.
fn enrol_short(
    cx: &mut Cx<'_>,
    node: &str,
    key: &str,
    seed: &[u8; 32],
    token: &str,
    secs: u64,
) -> StepResult<String> {
    let sock = cx.w.node(node).sock();
    let key: Name = key.parse().map_err(|e| format!("{key}: {e:?}"))?;
    let ca: Name = NS.parse().map_err(|e| format!("{NS}: {e:?}"))?;
    let token = token.to_owned();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let consumer = Consumer::connect(&sock)
            .await
            .map_err(|e| format!("connect to {}: {e}", sock.display()))?;
        let mut exchange = Daemon(consumer);
        let signer: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(seed, key));
        let mut params = serde_json::Map::new();
        params.insert(
            ndn_cert::approval::TOKEN_PARAM.into(),
            serde_json::Value::String(token),
        );
        ndn_cert::client::enroll(&mut exchange, &ca, signer, secs, "token", |round| {
            let params = params.clone();
            async move { Ok((round.round == 0).then_some(params)) }
        })
        .await
        .map(|name| name.to_string())
        .map_err(|e| format!("the CA did not certify the member key: {e}"))
    })
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    sc.world.add("root", 1, NodeCfg::default());
    let root = sc.step(
        &format!("init the root device of {NS} (member by invite alone; the root unlocks without a secret)"),
        |cx| init_root_unattended(cx, "root", NS, "desk", Enrolment::ByInvite),
    )?;
    sc.step("start the root device's daemon with its CA", |cx| {
        let node = cx.w.node_mut("root");
        node.cfg.identity = Some(root.identity.clone());
        node.cfg.ca = Some(CaCfg {
            prefix: NS.into(),
            identity: n("/CA"),
            member_days: None,
        });
        cx.start("root")
    })?;
    let member = n("/member/tab");
    let key = format!("{member}/KEY/e2e");
    sc.step(
        &format!(
            "fixture: a member invite, then the key {key} enrols with it asking {MEMBER_SECS}s \
             of validity; the root lists the key valid until its signed NotAfter"
        ),
        |cx| {
            cx.concept("devices list");
            let invite = mint(cx, "root", NS, &root.fp, 1, Some("1h"))?
                .pop()
                .ok_or("ndn-fwd-tokens made no invite")?;
            let token = ndn_cert::InviteLink::from_uri(&invite.link)
                .map_err(|e| format!("unreadable invite link {}: {e}", invite.link))?
                .token;
            cx.note(
                "fixture (ndn-cert's NDNCERT client, not a CLI): no CLI asks a lifetime under a \
                 day",
            );
            let cert = enrol_short(cx, "root", &key, &[0x0e; 32], &token, MEMBER_SECS)?;
            cx.evidence(&format!("the CA issued {cert}"));
            let mut state = serde_json::Value::Null;
            wait_for(cx, &format!("root lists {key} current"), SHORT, |cx| {
                state = issued_states(cx, "root", NS)?
                    .into_iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, s)| s)
                    .unwrap_or_default();
                Ok(state["state"] == "valid" || state["state"] == "renewing")
            })?;
            let until = state["until"].as_u64().unwrap_or(0);
            let now_ms = now_unix() as u64 * 1000;
            if until <= now_ms || until > now_ms + (MEMBER_SECS + 5) * 1000 {
                return Err(format!(
                    "{key} is listed current until {until}, not within its {MEMBER_SECS}s: {state}"
                ));
            }
            cx.evidence(&format!("root lists {key}: {state}"));
            Ok(())
        },
    )?;
    let held_before = sc.step(
        &format!(
            "once its signed NotAfter passed, the root lists {key} key-to-end (lapsed_at, \
             held_before)"
        ),
        |cx| {
            let (_, state) = wait_issued_state(
                cx,
                "root",
                NS,
                &member,
                "key-to-end",
                Duration::from_secs(MEMBER_SECS + 30),
            )?;
            let lapsed_at = state["lapsed_at"].as_u64().ok_or("no lapsed_at")?;
            let held_before = state["held_before"].as_u64().ok_or("no held_before")?;
            if held_before > lapsed_at + 1 {
                return Err(format!(
                    "the cut bound {held_before} is after the signed NotAfter {lapsed_at}"
                ));
            }
            Ok(held_before)
        },
    )?;
    let v0 = sc.world.held_version("root", NS).unwrap_or(0);
    sc.step(
        &format!(
            "the data-layer host on the root writes the key's cut bounded at held_before; \
             `ndn-fwd end-keys --cut <file> --yes` signs one new version (v{}), which rotates \
             the person encryption key",
            v0 + 1
        ),
        |cx| {
            let (before, _) = cx.enc_listed("root", NS)?;
            let file = cx.w.dir.join("tab.cut");
            let mut host = Host::start(cx, "root", &root.identity)?;
            host.ok(
                cx,
                &format!("cut {key} {} --held-before {held_before}", file.display()),
            )?;
            drop(host);
            let op = cx
                .tool("ndn-fwd")
                .arg("end-keys")
                .arg("--cut")
                .arg(file.display().to_string())
                .args(["--namespace", NS, "--yes", "-c"])
                .arg(cx.w.node("root").cfg_arg())
                .env("NDN_ROOT_PASSPHRASE", ROOT_PASS);
            let out = cx.ok(op, "end-keys")?;
            cx.expect_version("root", NS, v0 + 1)?;
            if !out.stdout.contains("encryption key rotated; ") {
                return Err(format!(
                    "end-keys did not say the encryption key rotated: {}",
                    out.stdout
                ));
            }
            let (after, _) = cx.enc_listed("root", NS)?;
            if after == before {
                return Err(format!(
                    "v{} still lists the encryption key {before}; ending a member's key \
                     rotates it",
                    v0 + 1
                ));
            }
            cx.evidence(&format!("v{} rotates {before} -> {after}", v0 + 1));
            Ok(())
        },
    )?;
    sc.step(
        &format!("the root lists {key} revoked by v{}", v0 + 1),
        |cx| {
            let (_, state) = wait_issued_state(cx, "root", NS, &member, "revoked", SHORT)?;
            if state["by"]["kind"] != "version" || state["by"]["version"] != v0 + 1 {
                return Err(format!(
                    "{key} is revoked by {}, not v{}",
                    state["by"],
                    v0 + 1
                ));
            }
            Ok(())
        },
    )?;
    Ok(())
}
