//! joined: collections of the new data core shared by short codes (`ndn-join`, join.md), on real
//! processes over real QUIC links, with no route anyone set.
//!
//! Three `join-device` processes (`src/bin/join_device.rs`), each a forwarder that validates, its
//! links and its person's collections, in a network namespace of its own; and a community relay, a
//! real `ndn-fwd` daemon (`serve = "open"`), which holds no trust context of theirs. Alice's
//! namespace /ja advertises the relay; Bob's and Carol's are named by their keys. Nobody adopts
//! anybody: whom a device trusts it learned by a code, or from the copies of those it shares a
//! collection with.
//!
//! Proves:
//! 1. Bob joins by a code that names Alice's address. He has no relay, and links with nobody but
//!    her. He writes and she reads it, she writes and he reads it.
//! 2. Carol joins by a code that names the relay, whose links with Alice and with her are all
//!    there is between them. Bob and Carol, who were let in separately and can't reach each other,
//!    read each other through Alice.
//! 3. Alice's and Bob's devices are killed and start again, with no code: they find each other,
//!    and each reads what the other writes then.
//! 4. Alice lets Bob go. His device says so by itself, and Carol goes on.

use serde_json::Value;

use super::channels::Dev;
use super::data_host::CONVERGE;
use super::direct_paths::link_list;
use super::self_certifying::init_named;
use super::shared::FAST_LINKS;
use crate::nat::Nat;
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{Enrolment, NodeCfg, QUIC_PORT, addr};

const ALICE: &str = "/ja";
const RELAY: &str = "/jr";
const RELAY_HOST: u8 = 3;

/// `dev` reads `text` of `writer`'s in `collection`, within [`CONVERGE`].
fn reads(
    cx: &mut Cx<'_>,
    dev: &mut Dev,
    collection: &str,
    writer: &str,
    text: &str,
) -> StepResult<()> {
    let what = format!("{} reads {text:?} of {writer}", dev.node);
    wait_for(cx, &what, CONVERGE, |cx| {
        let read = dev.ok(cx, &format!("read {collection}"))?;
        let values = read["values"].as_array();
        Ok(values
            .into_iter()
            .flatten()
            .any(|v| v["writer"] == writer && v["text"] == text))
    })?;
    cx.evidence(&what);
    Ok(())
}

/// `from` writes `text` and each of `to` reads it.
fn shares(
    cx: &mut Cx<'_>,
    from: &mut Dev,
    writer: &str,
    collection: &str,
    text: &str,
    to: &mut [&mut Dev],
) -> StepResult<()> {
    from.ok_when_ready(cx, &format!("write {collection} {text}"))?;
    for dev in to {
        reads(cx, dev, collection, writer, text)?;
    }
    Ok(())
}

/// The devices `dev` is linked with.
fn linked(cx: &mut Cx<'_>, dev: &mut Dev) -> StepResult<Vec<String>> {
    let report = dev.ok(cx, "links")?;
    let links = report["links"].as_array().into_iter().flatten();
    Ok(links
        .filter(|l| l["linked"] == true)
        .map(|l| l["device"].as_str().unwrap_or("?").to_owned())
        .collect())
}

fn names(state: &Value, of: &str, person: &str) -> bool {
    state[of]
        .as_array()
        .is_some_and(|all| all.iter().any(|x| x == person))
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    if let Some(why) = Nat::missing() {
        sc.skip("build a network namespace for each device", &why);
        return Ok(());
    }
    sc.step(
        "build a network namespace for each of Alice's, Bob's and Carol's devices",
        |cx| {
            let mut nat = Nat::new(cx.w.dir.join("nat"))?;
            for _ in 0..3 {
                nat.add_roamer()?;
            }
            cx.w.nat = Some(nat);
            Ok(())
        },
    )?;
    for (node, k) in [("alice", 1), ("bob", 2), ("carol", 3)] {
        sc.world.add_roaming(node, k, NodeCfg::default());
    }
    sc.world.add(
        "relay",
        RELAY_HOST,
        NodeCfg {
            quic_listen: true,
            ..Default::default()
        },
    );

    let (relay_device, relay_key) = sc.step(
        "the relay, the root device of /jr, starts as an open community relay",
        |cx| {
            cx.concept("open community relay");
            let root = init_root(cx, "relay", RELAY, "relay", Enrolment::NewDefault)?;
            let relay = cx.w.node_mut("relay");
            relay.cfg.identity = Some(root.identity.clone());
            relay.cfg.extra_toml = format!(
                "[relays]\nnamespace = false\n\n[relay_service]\nserve = \"open\"\n\n{FAST_LINKS}"
            );
            cx.start("relay")?;
            let key = link_list(cx, "relay")?.key;
            let key = key.ok_or("the relay's link list shows no key")?;
            Ok((root.identity, key))
        },
    )?;
    let endpoint = format!("{}:{QUIC_PORT}", addr(RELAY_HOST));

    let (alice_device, bob_root, carol_root) = sc.step(
        "Alice creates /ja, whose trust context advertises the relay; Bob and Carol create \
         namespaces named by their keys, which advertise none",
        |cx| {
            cx.concept("a named person and two self-certifying ones");
            cx.w.node_mut("alice").cfg.extra_toml = format!(
                "[ca]\nprefix = \"{ALICE}\"\n\n[[ca.relay]]\ndevice = \"{relay_device}\"\nkey = \
                 \"{relay_key}\"\nendpoint = \"{endpoint}\"\n"
            );
            let config = Enrolment::NewDefault;
            let (alice, _) = init_root_with(cx, "alice", ALICE, "laptop", true, config)?;
            let bob = init_named(cx, "bob", "phone")?;
            let carol = init_named(cx, "carol", "tablet")?;
            Ok((alice.identity, bob, carol))
        },
    )?;
    let (bob_device, carol_device) = (bob_root.root.identity, carol_root.root.identity);
    let (bob_ns, carol_ns) = (bob_root.ns, carol_root.ns);

    let start = |cx: &mut Cx<'_>, node: &str, device: &str, port: u16, relay: bool| {
        let mut args = vec![
            "--dir".to_owned(),
            cx.w.node(node).dir.display().to_string(),
        ];
        if port != 0 {
            args.push("--listen".to_owned());
        }
        if relay {
            for (flag, value) in [
                ("--relay-key", &relay_key),
                ("--relay-device", &relay_device),
                ("--relay-endpoint", &endpoint),
            ] {
                args.extend([flag.to_owned(), value.clone()]);
            }
        }
        Dev::start_tool(cx, "join-device", node, device, port, &args)
    };

    let (mut alice, mut bob, mut carol) = sc.step(
        "their devices start: Alice listens and uses the relay her namespace advertises, Carol \
         uses it because she says so, and Bob has none; no device is given a route",
        |cx| {
            let alice = start(cx, "alice", &alice_device, QUIC_PORT, false)?;
            let bob = start(cx, "bob", &bob_device, 0, false)?;
            let carol = start(cx, "carol", &carol_device, 0, true)?;
            let mut both = [alice, carol];
            for dev in &mut both {
                let what = format!("{} is linked with the relay", dev.node);
                wait_for(cx, &what, SHORT, |cx| {
                    Ok(linked(cx, dev)?.contains(&relay_device))
                })?;
            }
            let [alice, carol] = both;
            Ok((alice, bob, carol))
        },
    )?;

    let trip = sc.step(
        "Alice creates a sealed collection for herself alone and writes in it",
        |cx| {
            let made = alice.ok(cx, "create trip")?;
            let trip = made["collection"].as_str().unwrap_or_default().to_owned();
            alice.ok_when_ready(cx, &format!("write {trip} packing list"))?;
            Ok(trip)
        },
    )?;

    sc.step(
        "Bob joins by a code that names Alice's address, reads what was there, and both read what \
         the other writes; he is linked with her alone",
        |cx| {
            cx.concept("joining a collection by a short code");
            let code = alice.ok_when_ready(cx, &format!("code {trip}"))?;
            let code = code["code"].as_str().unwrap_or_default().to_owned();
            if code.contains(&relay_device) {
                return Err(format!("Alice's code names the relay: {code}"));
            }
            let joined = bob.ok_when_ready(cx, &format!("join {code}"))?;
            if joined["collection"] != trip.as_str() || joined["inviter"] != ALICE {
                return Err(format!("Bob joined {joined}, not {trip} of {ALICE}"));
            }
            shares(
                cx,
                &mut bob,
                &bob_ns,
                &trip,
                "hotel booked",
                &mut [&mut alice],
            )?;
            reads(cx, &mut bob, &trip, ALICE, "packing list")?;
            shares(cx, &mut alice, ALICE, &trip, "tickets too", &mut [&mut bob])?;
            let with = linked(cx, &mut bob)?;
            if with != [alice_device.clone()] {
                return Err(format!("Bob is linked with {with:?}, not with Alice alone"));
            }
            Ok(())
        },
    )?;

    sc.step(
        "Carol joins by a code that names the relay; she and Bob, who can't reach each other, \
         read each other through Alice",
        |cx| {
            cx.concept("a relay's name as the first contact");
            let code = alice.ok_when_ready(cx, &format!("code {trip} relay"))?;
            let code = code["code"].as_str().unwrap_or_default().to_owned();
            if !code.contains(&relay_device) {
                return Err(format!("Alice's code doesn't name the relay: {code}"));
            }
            carol.ok_when_ready(cx, &format!("join {code}"))?;
            reads(cx, &mut carol, &trip, &bob_ns, "hotel booked")?;
            let text = "Carol is in";
            shares(
                cx,
                &mut carol,
                &carol_ns,
                &trip,
                text,
                &mut [&mut alice, &mut bob],
            )?;
            let text = "welcome Carol";
            shares(cx, &mut bob, &bob_ns, &trip, text, &mut [&mut carol])?;
            for (dev, other) in [(&mut bob, &carol_device), (&mut carol, &bob_device)] {
                let with = linked(cx, dev)?;
                if with.contains(other) {
                    return Err(format!("{} is linked with {other}", dev.node));
                }
            }
            Ok(())
        },
    )?;

    let (mut alice, mut bob) = sc.step(
        "Alice's and Bob's devices are killed and start again: with no code they link again and \
         read what each writes then",
        |cx| {
            cx.concept("a restart keeps who shares what");
            for node in ["alice", "bob"] {
                cx.w.stop_producers(node);
            }
            let mut alice = start(cx, "alice", &alice_device, QUIC_PORT, false)?;
            let mut bob = start(cx, "bob", &bob_device, 0, false)?;
            shares(cx, &mut alice, ALICE, &trip, "back again", &mut [&mut bob])?;
            shares(cx, &mut bob, &bob_ns, &trip, "me too", &mut [&mut alice])?;
            reads(cx, &mut carol, &trip, &bob_ns, "me too")?;
            Ok((alice, bob))
        },
    )?;

    sc.step(
        "Alice lets Bob go: his device says so, he can write no more, and Carol and Alice go on",
        |cx| {
            cx.concept("letting somebody go");
            alice.ok_when_ready(cx, &format!("let-go {trip} {bob_ns}"))?;
            wait_for(cx, "Bob's device says he is let go", CONVERGE, |cx| {
                let state = bob.ok(cx, &format!("state {trip}"))?;
                Ok(names(&state, "removed", &bob_ns) && !names(&state, "writers", &bob_ns))
            })?;
            let late = bob.call_within(cx, &format!("write {trip} one more"), SHORT)?;
            if late.is_ok() {
                return Err("Bob, let go, writes on".to_owned());
            }
            let text = "without Bob";
            shares(cx, &mut carol, &carol_ns, &trip, text, &mut [&mut alice])?;
            shares(cx, &mut alice, ALICE, &trip, "as I see", &mut [&mut carol])
        },
    )
}
