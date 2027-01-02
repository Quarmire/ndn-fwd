//! Trust-context-scoped local shared-medium discovery.
//!
//! "Trust contexts replace Wi-Fi SSIDs": whenever this forwarder holds a
//! `SignedTrustContext` for a namespace `<ns>` (non-root, non-host-scoped) and
//! has one or more non-local shared-medium faces (`LinkType::MultiAccess` or
//! `LinkType::AdHoc` — e.g. auto-multicast UDP/Ethernet, Wi-Fi Aware, BLE,
//! NDR), this reconciler installs a fallback RIB route:
//!
//! - prefix: `<ns>`
//! - origin: `origin::AUTOCONF` (66) — never collides with static, app, or
//!   `32=PA` routes
//! - cost: [`LAN_DISCOVERY_COST`] (4096) — higher than `PREFIX_ANN_ROUTE_COST`
//!   (2048) and `JOINED_ROUTE_COST` (1010), and below `HELD_ROUTE_COST` (10_000),
//!   so direct/learned/joined paths win unicast traffic while sync
//!   (`32=sync` / `ROUTE_FANOUT`) fans out across shared media too
//! - flags: `route_flags::CHILD_INHERIT`
//!
//! Fail-closed invariants:
//! - Untrusted namespaces (not held in `keyring`) get zero routes.
//! - Catch-all root `/` and host-scoped (`/localhost`, `/localhop`) prefixes
//!   are never bound.
//! - `PointToPoint` faces (QUIC/TCP/UDP unicast) and `FaceScope::Local` (app)
//!   faces are never auto-bound here.
//! - `TrustEvent::ContextForgotten`, face teardown, and daemon shutdown
//!   immediately withdraw every route this task installed.

use std::collections::BTreeSet;
use std::sync::Arc;

use ndn_engine::{ForwarderEngine, RibRoute};
use ndn_mgmt::TrustEvent;
use ndn_mgmt_wire::control_parameters::{origin, route_flags};
use ndn_packet::Name;
use ndn_security::Keyring;
use ndn_transport::{FaceId, FaceScope, LinkType};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

/// Fallback cost for trust-context-scoped shared-medium routes — above
/// `PREFIX_ANN_ROUTE_COST` (2048) and `JOINED_ROUTE_COST` (1010), and below
/// `HELD_ROUTE_COST` (10_000).
pub(crate) const LAN_DISCOVERY_COST: u32 = 4096;

/// Start the trust-context-scoped LAN / shared-medium route reconciler.
/// Runs even on verify-only nodes (no signing identity required).
/// When `allowlist` is non-empty, only contexts matching an entry are bound.
pub(crate) fn spawn(
    engine: &ForwarderEngine,
    keyring: Arc<Keyring>,
    mut trust_events: broadcast::Receiver<TrustEvent>,
    allowlist: &[Name],
    cancel: CancellationToken,
) {
    let engine = engine.clone();
    let allowlist = allowlist.to_vec();
    let mut face_changes = engine.faces().subscribe_changes();
    tokio::spawn(async move {
        let mut active = BTreeSet::new();
        reconcile(&engine, &keyring, &allowlist, &mut active);

        loop {
            tokio::select! {
                () = cancel.cancelled() => {
                    clear_all(&engine, &mut active);
                    return;
                }
                changed = face_changes.changed() => {
                    if changed.is_err() {
                        clear_all(&engine, &mut active);
                        return;
                    }
                }
                ev = trust_events.recv() => match ev {
                    Ok(TrustEvent::ContextUpdated { .. } | TrustEvent::ContextForgotten { .. })
                    | Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Closed) => {
                        clear_all(&engine, &mut active);
                        return;
                    }
                },
            }
            reconcile(&engine, &keyring, &allowlist, &mut active);
        }
    });
}

fn shared_medium_faces(engine: &ForwarderEngine) -> Vec<FaceId> {
    let faces = engine.faces();
    let mut out = Vec::new();
    for id in faces.face_ids() {
        if let Some(face) = faces.get(id)
            && face.scope() == FaceScope::NonLocal
            && matches!(face.link_type(), LinkType::MultiAccess | LinkType::AdHoc)
        {
            out.push(id);
        }
    }
    out
}

/// Reconcile `origin::AUTOCONF` routes against `keyring.contexts() × shared_medium_faces`.
/// When `allowlist` is non-empty, only contexts whose namespace matches an entry are bound.
pub(crate) fn reconcile(
    engine: &ForwarderEngine,
    keyring: &Keyring,
    allowlist: &[Name],
    active: &mut BTreeSet<(Name, u64)>,
) {
    let shared_faces = shared_medium_faces(engine);
    let mut desired = BTreeSet::new();

    if !shared_faces.is_empty() {
        for ctx in keyring.contexts() {
            let ns = ctx.namespace();
            if ns.is_empty() || ns.is_host_scoped() {
                continue;
            }
            if !allowlist.is_empty() && !allowlist.contains(ns) {
                continue;
            }
            for &face_id in &shared_faces {
                desired.insert((ns.clone(), face_id.0));
            }
        }
    }

    let mut touched = BTreeSet::new();
    for (ns, raw_id) in active.difference(&desired) {
        let face_id = FaceId(*raw_id);
        engine.rib().remove(ns, face_id, origin::AUTOCONF);
        touched.insert(ns.clone());
        tracing::debug!(
            target: "fwd.rib",
            prefix = %ns,
            face = %face_id,
            "lan_discovery: withdrew trust-scoped shared-medium route"
        );
    }

    for (ns, raw_id) in desired.difference(active) {
        let face_id = FaceId(*raw_id);
        engine.rib().add(
            ns,
            RibRoute {
                face_id,
                origin: origin::AUTOCONF,
                cost: LAN_DISCOVERY_COST,
                flags: route_flags::CHILD_INHERIT,
                expires_at: None,
            },
        );
        touched.insert(ns.clone());
        tracing::debug!(
            target: "fwd.rib",
            prefix = %ns,
            face = %face_id,
            cost = LAN_DISCOVERY_COST,
            "lan_discovery: installed trust-scoped shared-medium route"
        );
    }

    let fib = engine.fib();
    for ns in &touched {
        engine.rib().apply_to_fib(ns, &fib);
    }

    *active = desired;
}

fn clear_all(engine: &ForwarderEngine, active: &mut BTreeSet<(Name, u64)>) {
    let mut touched = BTreeSet::new();
    for (ns, raw_id) in std::mem::take(active) {
        engine.rib().remove(&ns, FaceId(raw_id), origin::AUTOCONF);
        touched.insert(ns);
    }
    let fib = engine.fib();
    for ns in &touched {
        engine.rib().apply_to_fib(ns, &fib);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_engine::EngineBuilder;
    use ndn_security::{Keyring, SignedTrustContext};
    use ndn_transport::{FaceError, FaceKind, FacePersistency, FaceScope, LinkType, Transport};
    use std::str::FromStr;

    struct DummyFace {
        id: FaceId,
        kind: FaceKind,
        scope: FaceScope,
        link_type: LinkType,
    }

    impl Transport for DummyFace {
        fn id(&self) -> FaceId {
            self.id
        }
        fn kind(&self) -> FaceKind {
            self.kind
        }
        fn scope(&self) -> FaceScope {
            self.scope
        }
        fn link_type(&self) -> LinkType {
            self.link_type
        }
        fn send_bytes(
            &self,
            _data: Bytes,
        ) -> impl std::future::Future<Output = Result<(), FaceError>> + Send {
            std::future::ready(Ok(()))
        }
        fn recv_bytes(&self) -> impl std::future::Future<Output = Result<Bytes, FaceError>> + Send {
            std::future::pending()
        }
    }

    fn make_context(ns_str: &str) -> Arc<SignedTrustContext> {
        Arc::new(SignedTrustContext::hierarchical(
            Name::from_str(ns_str).unwrap(),
        ))
    }

    #[tokio::test]
    async fn binds_held_contexts_only_to_nonlocal_shared_medium_faces_and_cleans_up() {
        let (engine, handle) = EngineBuilder::new(ndn_engine::EngineConfig::default())
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let cancel = CancellationToken::new();

        // Add one MultiAccess face, one AdHoc face, one PointToPoint face, and one Local face.
        let mcast_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: mcast_id,
                kind: FaceKind::Udp,
                scope: FaceScope::NonLocal,
                link_type: LinkType::MultiAccess,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );
        let adhoc_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: adhoc_id,
                kind: FaceKind::WifiAware,
                scope: FaceScope::NonLocal,
                link_type: LinkType::AdHoc,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );
        let p2p_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: p2p_id,
                kind: FaceKind::Quic,
                scope: FaceScope::NonLocal,
                link_type: LinkType::PointToPoint,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );
        let local_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: local_id,
                kind: FaceKind::App,
                scope: FaceScope::Local,
                link_type: LinkType::MultiAccess,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );

        let mut active = BTreeSet::new();

        // 1. No held trust contexts -> zero routes installed.
        reconcile(&engine, &keyring, &[], &mut active);
        assert!(active.is_empty());
        assert!(
            engine
                .fib()
                .get(&Name::from_str("/alice").unwrap())
                .is_none()
        );

        // 2. Adopt `/alice` -> installed on mcast + adhoc ONLY (never p2p or local), cost 4096.
        let alice_ctx = make_context("/alice");
        keyring.adopt(alice_ctx).unwrap();
        reconcile(&engine, &keyring, &[], &mut active);

        let alice = Name::from_str("/alice").unwrap();
        let fib_entry = engine
            .fib()
            .get(&alice)
            .expect("/alice FIB route installed");
        let face_ids: Vec<FaceId> = fib_entry.nexthops.iter().map(|n| n.face_id).collect();
        assert!(face_ids.contains(&mcast_id));
        assert!(face_ids.contains(&adhoc_id));
        assert!(
            !face_ids.contains(&p2p_id),
            "PointToPoint must not be auto-bound"
        );
        assert!(
            !face_ids.contains(&local_id),
            "Local face must not be auto-bound"
        );
        assert!(
            fib_entry
                .nexthops
                .iter()
                .all(|n| n.cost == LAN_DISCOVERY_COST)
        );

        // 3. Learned 32=PA route (PREFIX_ANN_ROUTE_COST = 2048) and joined route
        //    (JOINED_ROUTE_COST = 1010) both beat LAN_DISCOVERY_COST (4096), while
        //    LAN_DISCOVERY_COST stays below HELD_ROUTE_COST (10_000).
        const PREFIX_ANN_ROUTE_COST: u32 = 2048;
        const JOINED_ROUTE_COST: u32 = 1010;
        const HELD_ROUTE_COST: u32 = 10_000;
        const {
            assert!(LAN_DISCOVERY_COST > PREFIX_ANN_ROUTE_COST);
            assert!(LAN_DISCOVERY_COST > JOINED_ROUTE_COST);
            assert!(LAN_DISCOVERY_COST < HELD_ROUTE_COST);
        }

        engine.rib().add(
            &alice,
            RibRoute {
                face_id: p2p_id,
                origin: origin::PREFIX_ANN,
                cost: PREFIX_ANN_ROUTE_COST,
                flags: route_flags::CHILD_INHERIT,
                expires_at: None,
            },
        );
        engine.rib().apply_to_fib(&alice, &engine.fib());
        let after_pa = engine.fib().get(&alice).unwrap();
        assert_eq!(after_pa.nexthops[0].face_id, p2p_id);
        assert_eq!(after_pa.nexthops[0].cost, PREFIX_ANN_ROUTE_COST);

        // 4. Forgetting `/alice` withdraws AUTOCONF routes without touching PREFIX_ANN route.
        keyring.forget(&alice);
        reconcile(&engine, &keyring, &[], &mut active);
        assert!(active.is_empty());
        let after_forget = engine.fib().get(&alice).unwrap();
        assert_eq!(after_forget.nexthops.len(), 1);
        assert_eq!(after_forget.nexthops[0].face_id, p2p_id);

        cancel.cancel();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn ignores_root_and_host_scoped_contexts_and_reacts_to_face_hotplug() {
        let (engine, handle) = EngineBuilder::new(ndn_engine::EngineConfig::default())
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let cancel = CancellationToken::new();

        // Adopt `/localhost/demo` (host-scoped) and `/office` (global).
        keyring.adopt(make_context("/localhost/demo")).unwrap();
        keyring.adopt(make_context("/office")).unwrap();

        let face_rx = engine.faces().subscribe_changes();
        let mut active = BTreeSet::new();
        reconcile(&engine, &keyring, &[], &mut active);
        assert!(active.is_empty(), "no shared-medium faces yet");

        // Hotplug a new multicast face -> FaceTable::subscribe_changes wakes.
        let mcast_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: mcast_id,
                kind: FaceKind::Udp,
                scope: FaceScope::NonLocal,
                link_type: LinkType::MultiAccess,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );
        assert!(face_rx.has_changed().unwrap());

        reconcile(&engine, &keyring, &[], &mut active);
        assert!(
            engine
                .fib()
                .get(&Name::from_str("/office").unwrap())
                .is_some()
        );
        assert!(
            engine
                .fib()
                .get(&Name::from_str("/localhost/demo").unwrap())
                .is_none(),
            "host-scoped context must never be bound to NonLocal multicast face"
        );

        // Removing the face clears active routes cleanly.
        engine.remove_face(mcast_id);
        reconcile(&engine, &keyring, &[], &mut active);
        assert!(active.is_empty());

        cancel.cancel();
        handle.shutdown().await;
    }

    #[tokio::test]
    async fn allowlist_restricts_bound_namespaces() {
        let (engine, handle) = EngineBuilder::new(ndn_engine::EngineConfig::default())
            .build()
            .await
            .unwrap();
        let keyring = Arc::new(Keyring::new());
        let cancel = CancellationToken::new();

        let office = Name::from_str("/office").unwrap();
        let home = Name::from_str("/home").unwrap();
        keyring.adopt(make_context("/office")).unwrap();
        keyring.adopt(make_context("/home")).unwrap();

        let mcast_id = engine.faces().alloc_id();
        engine.add_face_with_persistency(
            DummyFace {
                id: mcast_id,
                kind: FaceKind::Udp,
                scope: FaceScope::NonLocal,
                link_type: LinkType::MultiAccess,
            },
            cancel.child_token(),
            FacePersistency::Permanent,
        );

        let allowlist = [office.clone()];
        let mut active = BTreeSet::new();
        reconcile(&engine, &keyring, &allowlist, &mut active);

        assert!(engine.fib().get(&office).is_some());
        assert!(
            engine.fib().get(&home).is_none(),
            "unlisted namespace must not be bound when allowlist is non-empty"
        );

        cancel.cancel();
        handle.shutdown().await;
    }
}
