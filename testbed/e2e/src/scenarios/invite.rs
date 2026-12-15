//! invite: a stranger joins a space by a code alone — the introduction
//! exchange (`ndn-invite`, invite spec) on real daemons, reached through a
//! relay with no route anyone set.
//!
//! Topology as in [`super::shared`]: alice (/ia) and bob (/ib), each the
//! root device of their namespace, linked through an open community relay
//! (/ir) their trust contexts advertise; no config holds a route, a UDP
//! link, a `[[peer]]` or a `[[relay]]`. Unlike there, they are strangers:
//! neither adopts the other's trust context, so neither daemon routes
//! anything of the other's namespace. Each daemon routes the relay's own
//! device name over its relay link, and each forwarder's producer region
//! is its own device names (ndn-link spec §15.5 "Reaching a device not
//! followed yet"). Each person's device hosts its data layer with
//! `ndn-heap` (see [`super::data_host`]).
//!
//! The gestures: alice creates her space `/ia/32=data/trip` for herself
//! alone and offers it (`offer`: writer, an hour, three wrong tries); bob's
//! device is given the code's link and nothing else (`join`). His device
//! fetches the offer and asks alice's device with a ForwardingHint naming
//! the relay the code carries: bob's daemon sends it to the relay, the
//! relay (the hint is its own name) strips it and forwards by name over
//! alice's link. Alice's device checks the ask, adopts bob's anchor
//! through her daemon and adds /ib to the space as writer; bob's device
//! checks the answer and adopts alice's anchor through his. Each daemon
//! then routes the other's namespace over its relay link at once (no
//! relink). The host carries the introduction prefixes of the inviter in
//! transit from the first contact until the join ends, since bob's daemon
//! holds no trust of alice's device yet.
//!
//! Proves: bob joins with the code alone and the answer names the space,
//! writer, and /ia; each daemon now holds the other's trust context and
//! routes the other's namespace over the relay link, with no route, peer
//! or relay in any config; bob writes into the space and alice reads it;
//! alice writes and bob reads it. Alice's host lists the offer (`offers`)
//! `open` with its signed until and tries left before the join and `used`
//! by bob's key after it, never with the code; bob's `joining` is empty
//! once his device is admitted and listed.
//!
//! Then the short code. Alice creates a second space `/ia/32=data/trip2`
//! and offers it: the offer carries a `short` code, one line of at most
//! 3×98 characters made of her device name, a contact (the community relay
//! /ir her context advertises) and 20 or 36 BIP39 words. Bob's device,
//! already a writer of her first space, joins the second by those tokens
//! alone: no ForwardingHint set by hand and no route anyone set (the
//! relay's name in the code is the hint of the first fetches). The same
//! code with one word changed is refused by his host with the checksum
//! message and nothing is joined.
//!
//! Proves, for the short code: the offer's `short` is one line of at most
//! 294 characters, `<device> <relay> <20 or 36 words>`; bob joins by it
//! alone and the answer names the second space, writer and /ia; bob writes
//! into it and alice reads it, alice writes and bob reads it; a code with
//! one word changed is refused with the message that names a mistyped word,
//! address or device name, and bob holds nothing of the space.
//!
//! Then a self-certifying stranger (invite spec §9.3 step 2, §8.2 step 5).
//! Carol (10.200.0.4) makes a namespace named from her new root key (`init
//! --self-certifying`: `/user/<0xA1: …>`, at version 2 after its genesis)
//! and links to the community relay by a `[[relay]]` of her own; no config
//! holds a route. Alice's daemon holds nothing of carol's namespace and has
//! no route toward it, so it could not fetch it by name. Alice offers a
//! third space `/ia/32=data/trip3`; carol's device joins with the link
//! alone. Before, carol's namespace gains a long history: 15 ordinary
//! versions (v3…v17, one more CA endpoint each) signed by her genesis root,
//! handed to her daemon (a fixture). Carol's ask carries her shortest
//! lineage (version 1 alone, invite spec §12 `anchor`), and alice's host
//! adopts carol's namespace from it with no network, through her daemon
//! (`security/context-adopt` with `ContextLineage`).
//!
//! Proves, for the self-certifying stranger: carol joins with the code
//! alone and the answer names the third space, writer and /ia; alice's
//! daemon holds carol's namespace at version 17 (and carol's holds /ia);
//! carol writes into the space and alice reads it; no config but carol's
//! `[[relay]]` holds a route, a link, a peer or a relay.

use super::data_host::{CONVERGE, Host, name, quic_face_to, rib};
use super::direct_paths::link_list;
use super::self_certifying::init_named;
use super::shared::{FAST_LINKS, NO_DIRECT, People, RELAY, strangers_through_relay};
use crate::scenarios::*;
use crate::step::{Abort, Cx, Scenario, StepResult};
use crate::world::{NodeCfg, QUIC_PORT, addr, now_unix};
use bip39::Language;
use ndn_pair_code::{ShortCode, ShortError};
use serde_json::Value;

const NAMESPACES: People = People {
    a: "/ia",
    b: "/ib",
    relay: "/ir",
};
/// Alice's space, and a path in it.
const SPACE: &str = "/ia/32=data/trip";
const NOTES: &str = "notes";
/// Alice's second space, shared by a short code.
const SPACE2: &str = "/ia/32=data/trip2";
/// The most columns a short code may take (three lines of 98).
const SHORT_COLUMNS: usize = 3 * 98;
/// The community relay's device name, as its trust context advertises it
/// (the root device of /ir): the contact of alice's short code.
const RELAY_DEVICE: &str = "/ir/admin/relay";
/// How long the offer stands, in ms.
const OFFER_FOR_MS: i64 = 3_600_000;

/// `node` routes `other` over its link face to the relay: the face and
/// the route's origin.
fn routes_over_relay(cx: &mut Cx<'_>, node: &str, other: &str) -> StepResult<Option<String>> {
    let Some(face) = quic_face_to(cx, node, RELAY)? else {
        return Ok(None);
    };
    Ok(rib(cx, node, other)?
        .into_iter()
        .find(|(f, _)| *f == face)
        .map(|(_, origin)| format!("{node}: {other} → face {face} (the relay link, {origin})")))
}

/// A verb's error that says to ask again unchanged (no path answered).
fn retry(e: &Value) -> bool {
    e["retry"] == true
}

pub fn run(sc: &mut Scenario) -> Result<(), Abort> {
    let (alice_root, bob_root) = strangers_through_relay(sc, NAMESPACES)?;

    let (mut alice, mut bob) = sc.step(
        "start the data layer on alice's and bob's devices (ndn-heap, each signing with its \
         root device's key)",
        |cx| {
            cx.concept("data layer host (ndn-heap)");
            let alice = Host::start(cx, "alice", &alice_root.identity)?;
            let bob = Host::start(cx, "bob", &bob_root.identity)?;
            cx.evidence(&format!(
                "alice writes as {}, bob as {}",
                alice.writer, bob.writer
            ));
            Ok((alice, bob))
        },
    )?;

    let first = sc.step(
        "alice creates the space /ia/32=data/trip for herself alone and writes its notes \
         \"packing list\"",
        |cx| {
            alice.ok(cx, &format!("create {SPACE}"))?;
            let first = alice.put(cx, SPACE, NOTES, "packing list")?;
            cx.evidence(&format!("alice created {SPACE}, owner alone"));
            Ok(first)
        },
    )?;

    let (link, offer) = sc.step(
        "alice offers the space: writer, for an hour, three wrong tries; she gets a code (a \
         link of one QR and the same as words)",
        |cx| {
            cx.concept("introduction code");
            let until = (now_unix() * 1000 + OFFER_FOR_MS).to_string();
            let ok = alice.ok(
                cx,
                &format!("offer {SPACE} role=writer until={until} tries=3"),
            )?;
            let link = ok["link"].as_str().unwrap_or_default().to_owned();
            let words = ok["words"].as_str().unwrap_or_default();
            let offer = ok["offer"].as_str().unwrap_or_default();
            if !link.starts_with("ndn-trust://intro/") {
                return Err(format!("alice's offer printed no intro link: {ok}"));
            }
            if !name(offer)?.has_prefix(&name(&alice_root.identity)?)
                || !words.starts_with(offer)
                || words[offer.len()..].split_whitespace().count() != 24
            {
                return Err(format!(
                    "alice's code is not her log's offer and 24 words: {ok}"
                ));
            }
            cx.evidence(&format!(
                "alice's offer {offer}: link {} characters, words {words:?}",
                link.len()
            ));
            Ok((link, offer.to_owned()))
        },
    )?;

    sc.step(
        "alice's host lists the offer open (`offers`): its signed until, the wrong tries of all \
         askers left before it closes (the policy's cap, none counted yet), no code, link or words",
        |cx| {
            cx.concept("offers listing");
            let listed = alice.ok(cx, "offers")?;
            let entry = offer_entry(&listed, &offer)?;
            let cap = ndn_invite::IntroPolicy::new().wrong_tries_max;
            if entry["state"] != "open" || entry["tries_left"] != cap || !entry["until"].is_u64() {
                return Err(format!(
                    "alice's offer is not listed open with all {cap} tries left: {entry}"
                ));
            }
            no_code_in(&listed)?;
            cx.evidence(&format!("alice lists {entry}"));
            Ok(())
        },
    )?;

    sc.step(
        "bob's device joins with the code's link alone: the answer names the space, writer and \
         /ia; each daemon now holds the other's trust context and routes the other's namespace \
         over its relay link, with no route, peer or relay set anywhere",
        |cx| {
            cx.concept("joining a space by a code");
            let mut joined = Value::Null;
            wait_for(cx, "bob's join is answered", CONVERGE, |cx| {
                match bob.call(cx, &format!("join {link}"))? {
                    Ok(ok) => {
                        joined = ok;
                        Ok(true)
                    }
                    Err(e) if retry(&e) => Ok(false),
                    Err(e) => Err(format!(
                        "bob's join was refused: {} (next: {}) {e}",
                        e["message"], e["next_step"]
                    )),
                }
            })?;
            if name(joined["space"].as_str().unwrap_or_default())? != name(SPACE)?
                || joined["role"] != "writer"
                || joined["inviter"] != NAMESPACES.a
            {
                return Err(format!("bob joined {joined}, not {SPACE} as writer of /ia"));
            }
            cx.evidence(&format!("bob joined: {joined}"));
            for (node, other) in [("bob", NAMESPACES.a), ("alice", NAMESPACES.b)] {
                let v = cx
                    .version(node, other)
                    .ok_or_else(|| format!("{node}'s daemon holds no trust context of {other}"))?;
                cx.evidence(&format!("{node}'s daemon holds {other} v{v}"));
                let mut found = None;
                wait_for(
                    cx,
                    &format!("{node} routes {other} over its relay link"),
                    SHORT,
                    |cx| {
                        found = routes_over_relay(cx, node, other)?;
                        Ok(found.is_some())
                    },
                )?;
                cx.evidence(&found.unwrap_or_default());
            }
            for node in ["alice", "bob", "relay"] {
                let n = cx.w.node(node);
                let config = n.render();
                if !n.cfg.routes.is_empty()
                    || !n.cfg.links.is_empty()
                    || config.contains("[[route]]")
                    || config.contains("routes =")
                    || config.contains("[[peer]]")
                    || config.contains("[[relay]]")
                {
                    return Err(format!(
                        "{node}'s config holds a route, a UDP link, a peer or a relay:\n{config}"
                    ));
                }
            }
            cx.evidence(
                "no config holds a [[route]], `routes`, a UDP link, a [[peer]] or a [[relay]]",
            );
            Ok(())
        },
    )?;

    sc.step(
        "alice's host lists the offer used by bob's key; bob's host lists no join pending \
         (`joining`) once the space lists him",
        |cx| {
            cx.concept("joins pending");
            let mut entry = Value::Null;
            wait_for(cx, "alice lists her offer used", SHORT, |cx| {
                let listed = alice.ok(cx, "offers")?;
                no_code_in(&listed)?;
                entry = offer_entry(&listed, &offer)?;
                Ok(entry["state"] == "used")
            })?;
            let by = entry["by"].as_str().unwrap_or_default();
            if !name(by)?.has_prefix(&name(NAMESPACES.b)?) {
                return Err(format!(
                    "alice's offer is used by {by}, not a key of /ib: {entry}"
                ));
            }
            cx.evidence(&format!("alice lists {entry}"));
            let mut pending = Value::Null;
            wait_for(cx, "bob lists no join pending", CONVERGE, |cx| {
                pending = bob.ok(cx, "joining")?;
                Ok(pending["joining"].as_array().is_some_and(Vec::is_empty))
            })?;
            cx.evidence(&format!("bob's joining: {pending}"));
            Ok(())
        },
    )?;

    sc.step(
        "bob writes into the space: notes \"hotel booked\", over alice's first; alice reads it",
        |cx| {
            wait_for(cx, "bob holds alice's first notes", CONVERGE, |cx| {
                bob.holds(cx, SPACE, NOTES, &first)
            })?;
            let bobs = bob.put(cx, SPACE, NOTES, "hotel booked")?;
            wait_for(cx, "alice holds bob's notes", CONVERGE, |cx| {
                Ok(alice
                    .item(cx, SPACE, NOTES)?
                    .is_some_and(|item| bobs.is(&item["id"]) && item["text"] == "hotel booked"))
            })?;
            cx.evidence("alice's notes are bob's entry: \"hotel booked\"");
            Ok(())
        },
    )?;

    sc.step(
        "alice writes the notes \"packing list v2\"; bob reads it",
        |cx| {
            let second = alice.put(cx, SPACE, NOTES, "packing list v2")?;
            wait_for(cx, "bob holds alice's v2", CONVERGE, |cx| {
                Ok(bob.item(cx, SPACE, NOTES)?.is_some_and(|item| {
                    second.is(&item["id"]) && item["text"] == "packing list v2"
                }))
            })?;
            cx.evidence("bob's notes are alice's v2: \"packing list v2\"");
            Ok(())
        },
    )?;
    short_code(sc, &mut alice, &mut bob, &alice_root.identity)?;
    self_certifying_stranger(sc, &mut alice)
}

/// The entry of `offers`'s answer for the offer named `offer`.
fn offer_entry(listed: &Value, offer: &str) -> StepResult<Value> {
    let want = name(offer)?;
    for entry in listed["offers"].as_array().into_iter().flatten() {
        if name(entry["offer"].as_str().unwrap_or_default())? == want {
            return Ok(entry.clone());
        }
    }
    Err(format!(
        "the host does not list the offer {offer}: {listed}"
    ))
}

/// `offers`'s answer carries no code, link or words, at any depth.
fn no_code_in(listed: &Value) -> StepResult<()> {
    fn secret(v: &Value) -> Option<&str> {
        match v {
            Value::Object(map) => map.iter().find_map(|(k, v)| {
                matches!(k.as_str(), "code" | "link" | "words" | "short" | "secret")
                    .then_some(k.as_str())
                    .or_else(|| secret(v))
            }),
            Value::Array(items) => items.iter().find_map(secret),
            Value::String(s) if s.starts_with("ndn-trust://") => Some("a link"),
            _ => None,
        }
    }
    match secret(listed) {
        Some(field) => Err(format!("the offers listing carries {field}: {listed}")),
        None => Ok(()),
    }
}

/// The same exchange by the short code: alice offers a second space, the
/// code is one short line (device, her community relay, words); bob's
/// device, already a writer of her first space, joins by the code alone,
/// with no hint and no route anyone set; a code with one word changed is
/// refused by his host, and nothing is adopted or joined.
fn short_code(
    sc: &mut Scenario,
    alice: &mut Host,
    bob: &mut Host,
    alice_device: &str,
) -> Result<(), Abort> {
    let first = sc.step(
        "alice creates a second space /ia/32=data/trip2 for herself alone and writes its \
         notes \"packing list\"",
        |cx| {
            alice.ok(cx, &format!("create {SPACE2}"))?;
            let first = alice.put(cx, SPACE2, NOTES, "packing list")?;
            cx.evidence(&format!("alice created {SPACE2}, owner alone"));
            Ok(first)
        },
    )?;

    let short = sc.step(
        "alice offers the second space: the offer carries a short code, one line of at most \
         3×98 characters: her device, the relay of her context as first contact, 20 or 36 words",
        |cx| {
            cx.concept("short introduction code");
            let until = (now_unix() * 1000 + OFFER_FOR_MS).to_string();
            let ok = alice.ok(
                cx,
                &format!("offer {SPACE2} role=writer until={until} tries=3"),
            )?;
            let Some(short) = ok["short"].as_str() else {
                return Err(format!(
                    "alice's offer carries no short code (why: {}): {ok}",
                    ok["short_why"]
                ));
            };
            if ok["share"] != short {
                return Err(format!("alice's share is not the short code: {ok}"));
            }
            if short.contains(['\n', '\r']) || short.chars().count() > SHORT_COLUMNS {
                return Err(format!(
                    "the short code is not one line of at most {SHORT_COLUMNS} characters ({}): \
                     {short:?}",
                    short.chars().count()
                ));
            }
            let tokens: Vec<&str> = short.split_whitespace().collect();
            let words = tokens.len().saturating_sub(2);
            if tokens.len() < 3
                || name(tokens[0])? != name(alice_device)?
                || name(tokens[1])? != name(RELAY_DEVICE)?
                || tokens[2..]
                    .iter()
                    .any(|w| !w.chars().all(|c| c.is_ascii_lowercase()))
                || (words != 20 && words != 36)
            {
                return Err(format!(
                    "the short code is not `<device> <relay> <20 or 36 words>`: {short:?}"
                ));
            }
            cx.evidence(&format!(
                "alice's short code ({} characters, device {}, contact {}, {words} words): \
                 {short:?}",
                short.chars().count(),
                tokens[0],
                tokens[1],
            ));
            Ok(short.to_owned())
        },
    )?;

    sc.step(
        "a short code with one word changed is refused by bob's host with the checksum message; \
         nothing is joined",
        |cx| {
            let tokens: Vec<&str> = short.split_whitespace().collect();
            // The code reads as it was made.
            ShortCode::parse(&short, false)
                .map_err(|e| format!("the offered short code does not parse: {e}"))?;
            // Change the first word to the first word of the list, in list order,
            // that makes the code fail with the checksum error (a changed word
            // passes the 12-bit checksum once in 4096 times: not left to chance).
            let mut typo = tokens.clone();
            let changed = Language::English
                .word_list()
                .iter()
                .find(|w| {
                    **w != tokens[2] && {
                        typo[2] = **w;
                        matches!(
                            ShortCode::parse(&typo.join(" "), false),
                            Err(ShortError::Checksum)
                        )
                    }
                })
                .ok_or("no word of the list makes the code fail its checksum")?;
            typo[2] = *changed;
            let typo = typo.join(" ");
            let refused = match bob.call(cx, &format!("join {typo}"))? {
                Ok(ok) => return Err(format!("bob joined with a mistyped code {typo:?}: {ok}")),
                Err(e) => e,
            };
            let message = refused["message"].as_str().unwrap_or_default();
            if !message.contains("mistyped") || refused["retry"] == true {
                return Err(format!(
                    "bob's refusal does not name a mistyped word, address or device name: \
                     {refused}"
                ));
            }
            cx.evidence(&format!(
                "bob's host refused the mistyped code (word {:?} changed): {message}",
                tokens[2]
            ));
            match bob.item(cx, SPACE2, NOTES)? {
                Some(item) => Err(format!("bob holds {SPACE2} after a refused code: {item}")),
                None => {
                    cx.evidence(&format!(
                        "bob holds nothing of {SPACE2} after the refusal: no value at {NOTES}"
                    ));
                    Ok(())
                }
            }
        },
    )?;

    sc.step(
        "the short code given to `ndn-fwd pair` on bob's device is refused before anything is \
         dialled: it names alice's device, not a namespace's CA (pair-not-a-pairing-code)",
        |cx| {
            let (refused, next, reason) = super::pairing::pair_refused(cx, "bob", &short)?;
            if refused != "pair-not-a-pairing-code" || next != "fix-request" {
                return Err(format!(
                    "expected pair-not-a-pairing-code / fix-request, got {refused} / {next}: \
                     {reason}"
                ));
            }
            Ok(())
        },
    )?;

    sc.step(
        "bob's device, a writer of the first space, joins the second by the short code alone: \
         no ForwardingHint set by hand, no route anyone set; the answer names the space, \
         writer and /ia",
        |cx| {
            cx.concept("joining a space by a short code");
            let mut joined = Value::Null;
            wait_for(
                cx,
                "bob's join by the short code is answered",
                CONVERGE,
                |cx| match bob.call(cx, &format!("join {short}"))? {
                    Ok(ok) => {
                        joined = ok;
                        Ok(true)
                    }
                    Err(e) if retry(&e) => Ok(false),
                    Err(e) => Err(format!(
                        "bob's join by the short code was refused: {} (next: {}) {e}",
                        e["message"], e["next_step"]
                    )),
                },
            )?;
            if name(joined["space"].as_str().unwrap_or_default())? != name(SPACE2)?
                || joined["role"] != "writer"
                || joined["inviter"] != NAMESPACES.a
            {
                return Err(format!(
                    "bob joined {joined}, not {SPACE2} as writer of /ia"
                ));
            }
            cx.evidence(&format!("bob joined by the short code: {joined}"));
            for node in ["alice", "bob", "relay"] {
                let n = cx.w.node(node);
                let config = n.render();
                if !n.cfg.routes.is_empty()
                    || !n.cfg.links.is_empty()
                    || config.contains("[[route]]")
                    || config.contains("[[peer]]")
                    || config.contains("[[relay]]")
                {
                    return Err(format!(
                        "{node}'s config holds a route, a UDP link, a peer or a relay"
                    ));
                }
            }
            cx.evidence("no config holds a route, a link, a peer or a relay; no hint set by hand");
            Ok(())
        },
    )?;

    sc.step(
        "bob writes into the second space: notes \"hotel booked\" (over her first); alice \
         reads it",
        |cx| {
            wait_for(cx, "bob holds alice's first trip2 notes", CONVERGE, |cx| {
                bob.holds(cx, SPACE2, NOTES, &first)
            })?;
            let bobs = bob.put(cx, SPACE2, NOTES, "hotel booked")?;
            wait_for(cx, "alice holds bob's notes of trip2", CONVERGE, |cx| {
                Ok(alice
                    .item(cx, SPACE2, NOTES)?
                    .is_some_and(|item| bobs.is(&item["id"]) && item["text"] == "hotel booked"))
            })?;
            cx.evidence("alice's trip2 notes are bob's entry: \"hotel booked\"");
            Ok(())
        },
    )?;

    sc.step(
        "alice writes the second space's notes \"packing list v2\"; bob reads it",
        |cx| {
            let second = alice.put(cx, SPACE2, NOTES, "packing list v2")?;
            wait_for(cx, "bob holds alice's trip2 v2", CONVERGE, |cx| {
                Ok(bob.item(cx, SPACE2, NOTES)?.is_some_and(|item| {
                    second.is(&item["id"]) && item["text"] == "packing list v2"
                }))
            })?;
            cx.evidence("bob's trip2 notes are alice's v2: \"packing list v2\"");
            Ok(())
        },
    )?;
    Ok(())
}

/// Alice's third space, offered to a self-certifying stranger.
const SPACE3: &str = "/ia/32=data/trip3";
/// Carol's daemon's host.
const CAROL: u8 = 4;

/// A self-certifying stranger joins through the relay, and nobody has a
/// route toward her namespace: alice's daemon adopts it from the lineage
/// her ask carries (invite spec §9.3 step 2), not by name.
fn self_certifying_stranger(sc: &mut Scenario, alice: &mut Host) -> Result<(), Abort> {
    sc.world.add(
        "carol",
        CAROL,
        NodeCfg {
            quic_dial_only: true,
            ..Default::default()
        },
    );
    let carol_ns = sc.step(
        "carol creates a namespace named from her new root key (init --self-certifying: \
         /user/<0xA1: …>, v2 after its genesis), links to the community relay by a [[relay]] of \
         her own and starts; alice's daemon holds nothing of carol's namespace and no config \
         routes it",
        |cx| {
            cx.concept("a self-certifying stranger");
            let carol = init_named(cx, "carol", "tablet")?;
            let relay_key = link_list(cx, "relay")?
                .key
                .ok_or_else(|| "the relay's link list shows no key".to_owned())?;
            let c = cx.w.node_mut("carol");
            c.cfg.identity = Some(carol.root.identity.clone());
            // The relay is outside every namespace carol holds: her entry names
            // its device beside its key, so her link to it routes that name and
            // an Interest whose hint names the relay goes over it (ndn-link.md §10).
            c.cfg.extra_toml = format!(
                "{NO_DIRECT}\n{FAST_LINKS}\n[[relay]]\nkey = \"{relay_key}\"\ndevice = \
                 \"{RELAY_DEVICE}\"\nendpoint = \"{}:{QUIC_PORT}\"\n",
                addr(RELAY)
            );
            cx.start("carol")?;
            if let Some(v) = cx.version("alice", &carol.ns) {
                return Err(format!("alice holds {} v{v}: not a stranger", carol.ns));
            }
            if let Some(v) = cx.version("carol", NAMESPACES.a) {
                return Err(format!("carol holds {} v{v}: not a stranger", NAMESPACES.a));
            }
            if routes_over_relay(cx, "alice", &carol.ns)?.is_some() {
                return Err(format!("alice routes {} before carol joins", carol.ns));
            }
            cx.evidence(&format!(
                "carol is {}; alice holds nothing of it and routes none of it",
                carol.ns
            ));
            Ok(carol)
        },
    )?;

    sc.step(
        "carol's namespace gains a long history: 15 ordinary versions (v3…v17) signed by her \
         genesis root, each handed to her daemon",
        |cx| {
            cx.concept("a self-certifying stranger with a long history");
            let version = sign_ordinary_versions(cx, "carol", &carol_ns.ns, CAROL_HISTORY - 2)?;
            if version != CAROL_HISTORY {
                return Err(format!(
                    "carol's namespace is at v{version}, not v{CAROL_HISTORY}"
                ));
            }
            cx.expect_version("carol", &carol_ns.ns, CAROL_HISTORY)?;
            cx.evidence(&format!(
                "carol's daemon holds {} v{CAROL_HISTORY}",
                carol_ns.ns
            ));
            Ok(())
        },
    )?;

    let mut carol = sc.step(
        "start the data layer on carol's device (ndn-heap, signing with her root device's key)",
        |cx| Host::start(cx, "carol", &carol_ns.root.identity),
    )?;

    let link = sc.step(
        "alice creates a third space /ia/32=data/trip3 for herself alone and offers it: writer, \
         for an hour, three wrong tries",
        |cx| {
            alice.ok(cx, &format!("create {SPACE3}"))?;
            let until = (now_unix() * 1000 + OFFER_FOR_MS).to_string();
            let ok = alice.ok(
                cx,
                &format!("offer {SPACE3} role=writer until={until} tries=3"),
            )?;
            let link = ok["link"].as_str().unwrap_or_default().to_owned();
            if !link.starts_with("ndn-trust://intro/") {
                return Err(format!("alice's offer printed no intro link: {ok}"));
            }
            cx.evidence(&format!("alice's offer of {SPACE3}: {}", ok["offer"]));
            Ok(link)
        },
    )?;

    sc.step(
        "carol's device joins with the code's link alone: alice's daemon, with no route toward \
         carol's namespace, adopts it from the lineage carol's ask carries; the answer names the \
         third space, writer and /ia, and each daemon holds the other's trust context",
        |cx| {
            cx.concept("a self-certifying stranger adopted from the ask's lineage");
            let mut joined = Value::Null;
            wait_for(cx, "carol's join is answered", CONVERGE, |cx| {
                match carol.call(cx, &format!("join {link}"))? {
                    Ok(ok) => {
                        joined = ok;
                        Ok(true)
                    }
                    Err(e) if retry(&e) => Ok(false),
                    Err(e) => Err(format!(
                        "carol's join was refused: {} (next: {}) {e}",
                        e["message"], e["next_step"]
                    )),
                }
            })?;
            if name(joined["space"].as_str().unwrap_or_default())? != name(SPACE3)?
                || joined["role"] != "writer"
                || joined["inviter"] != NAMESPACES.a
            {
                return Err(format!(
                    "carol joined {joined}, not {SPACE3} as writer of /ia"
                ));
            }
            cx.evidence(&format!("carol joined: {joined}"));
            cx.expect_version("alice", &carol_ns.ns, CAROL_HISTORY)?;
            cx.evidence(&format!(
                "alice's daemon holds {} v{CAROL_HISTORY}",
                carol_ns.ns
            ));
            let v = cx.version("carol", NAMESPACES.a).ok_or_else(|| {
                format!("carol's daemon holds no trust context of {}", NAMESPACES.a)
            })?;
            cx.evidence(&format!("carol's daemon holds {} v{v}", NAMESPACES.a));
            for node in ["alice", "relay", "carol"] {
                let n = cx.w.node(node);
                let config = n.render();
                if !n.cfg.routes.is_empty()
                    || !n.cfg.links.is_empty()
                    || config.contains("[[route]]")
                    || config.contains("routes =")
                    || config.contains("[[peer]]")
                    || (node != "carol" && config.contains("[[relay]]"))
                {
                    return Err(format!(
                        "{node}'s config holds a route, a UDP link, a peer or a relay:\n{config}"
                    ));
                }
            }
            cx.evidence("no config holds a route, a UDP link or a peer; only carol's a [[relay]]");
            Ok(())
        },
    )?;

    sc.step(
        "carol writes into the third space: notes \"from carol\"; alice reads it",
        |cx| {
            let carols = carol.put(cx, SPACE3, NOTES, "from carol")?;
            wait_for(cx, "alice holds carol's notes", CONVERGE, |cx| {
                Ok(alice
                    .item(cx, SPACE3, NOTES)?
                    .is_some_and(|item| carols.is(&item["id"]) && item["text"] == "from carol"))
            })?;
            cx.evidence("alice's notes of the third space are carol's entry: \"from carol\"");
            Ok(())
        },
    )?;
    Ok(())
}

/// The version carol's namespace reaches before she joins: past the 16
/// versions a whole lineage could carry.
const CAROL_HISTORY: u64 = 17;

/// The fixture of a long history (ndn-cert, not a CLI). On `node`'s PIB,
/// sign `count` ordinary versions of the held context of `ns` (one more CA
/// endpoint each) with its root store's passphrase, and hand each to its
/// daemon (`security/context-update`), as `ndn-fwd revoke` hands its
/// versions over. Returns the newest version.
fn sign_ordinary_versions(cx: &mut Cx<'_>, node: &str, ns: &str, count: u64) -> StepResult<u64> {
    use ndn_cert::{RootSecret, RootStore, read_stored_context};
    use ndn_security::{FilePib, SignedTrustContext};
    let err = |e: &dyn std::fmt::Display| e.to_string();
    let (pib_dir, sock) = {
        let n = cx.w.node(node);
        (n.pib(), n.sock().display().to_string())
    };
    cx.note(&format!(
        "fixture (ndn-cert, not a CLI): sign {count} ordinary versions of {ns} and hand each to \
         {node}'s daemon with security/context-update"
    ));
    let ns = name(ns)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| err(&e))?;
    rt.block_on(async move {
        // The testbed's PIBs keep their keys in files: no keeper.
        let pib = FilePib::open(&pib_dir, None).map_err(|e| err(&e))?;
        let store = RootStore::open(&pib)
            .map_err(|e| err(&e))?
            .ok_or("the PIB holds no root store")?;
        let secret = RootSecret::new(ROOT_PASS.as_bytes().to_vec());
        let root = store.signer(Some(&secret)).await.map_err(|e| err(&e))?;
        let client = ndn_ipc::MgmtClient::connect(&sock)
            .await
            .map_err(|e| err(&e))?;
        let mut version = 0;
        for _ in 0..count {
            let (held, data) = read_stored_context(&pib_dir, &ns)
                .map_err(|e| err(&e))?
                .ok_or("the PIB holds no trust context")?;
            version = held.version() + 1;
            let content = data
                .content()
                .ok_or("the held trust context has no content")?;
            let next = SignedTrustContext::decode_content(content, version)
                .map_err(|e| err(&e))?
                .with_ca_endpoint(ns.clone().append("CA").append(format!("v{version}")));
            let signed = next
                .sign_into_data_async(root.as_ref())
                .await
                .map_err(|e| err(&e))?;
            let resp = client
                .security_context_update(signed.raw().clone(), std::time::Duration::from_secs(30))
                .await
                .map_err(|e| err(&e))?;
            if !resp.is_ok() {
                return Err(format!(
                    "the daemon did not take v{version} ({}): {}",
                    resp.status_code, resp.status_text
                ));
            }
        }
        Ok(version)
    })
}
