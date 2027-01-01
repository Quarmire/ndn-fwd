//! Automatic `PrefixAnnouncement` (`32=PA`) signing driven by held trust
//! contexts, local signing identities, and RIB readvertise events.
//!
//! When any local app or local-scope static route registers a prefix (via
//! `rib/register` or `boot::install_routes` → `Rib::readvertise_announce`),
//! this task checks whether a held `SignedTrustContext` covers the prefix and
//! authorizes one of this node's enrolled signing identities (via
//! `SignedTrustContext::authorizes_hop`, supporting both native rules and
//! cert-v2 LVS schemas). If so, it signs a `ContentType::PrefixAnn` Data packet
//! with both `ExpirationPeriod` and an absolute `ValidityPeriod` (TLV 0xFD) and
//! a monotonic Unix-ms version, then installs it on
//! `ForwarderEngine::set_prefix_announcement`.
//!
//! Fail-closed invariants:
//! - Host-scoped (`/localhost`, `/localhop`) and root (`/`) prefixes are never
//!   announced.
//! - Prefixes with no held `SignedTrustContext` (`keyring.held_for == None`)
//!   are never announced (no ambient/ephemeral signing).
//! - Verify-only nodes sign nothing; unauthorized roles (e.g. `Role::Guest` or
//!   `Role::Service` registering `/<ns>`) are rejected before signing.
//! - Trust context updates/forgets (`TrustEvent::{ContextUpdated, ContextForgotten}`)
//!   and identity changes trigger immediate re-reconciliation.
//! - Withdrawing the last local route removes the PA from the engine.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ndn_engine::{ForwarderEngine, ReadvertisedPrefixes};
use ndn_mgmt::TrustEvent;
use ndn_mgmt_wire::control_parameters::origin;
use ndn_packet::{Name, PrefixAnnouncement};
use ndn_security::{Keyring, SecurityManager, SignWith, SigningIdentity};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::active_identity::ActiveIdentity;

/// Lifetime embedded in signed `PrefixAnnouncement` `ExpirationPeriod` and
/// `ValidityPeriod` (1 hour).
pub(crate) const PA_LIFETIME: Duration = Duration::from_secs(3600);
/// Re-sign active PAs well before expiration so neighbors keep fresh routes.
const PA_REFRESH_INTERVAL: Duration = Duration::from_secs(1800);

fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(1, |d| {
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
    })
}

/// Start the automatic `PrefixAnnouncement` signer task on `engine`.
pub(crate) fn spawn(
    engine: &ForwarderEngine,
    identity: Arc<ActiveIdentity>,
    keyring: Arc<Keyring>,
    mut trust_events: broadcast::Receiver<TrustEvent>,
    cancel: CancellationToken,
) {
    let readvertised = Arc::new(ReadvertisedPrefixes::new());
    engine
        .rib()
        .set_readvertise_destination(origin::PREFIX_ANN, Arc::clone(&readvertised) as _);

    let engine = engine.clone();
    let mut id_changes = identity.changes();
    tokio::spawn(async move {
        let mut active = BTreeSet::new();
        let mut version: u64 = now_unix_ms();
        let mut refresh = tokio::time::interval(PA_REFRESH_INTERVAL);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        refresh.tick().await;

        sync_prefixes(
            &engine,
            identity.security(),
            &keyring,
            &readvertised.snapshot(),
            &mut active,
            &mut version,
            false,
        )
        .await;

        loop {
            let force_resign = tokio::select! {
                () = cancel.cancelled() => {
                    engine.rib().clear_readvertise_destination(origin::PREFIX_ANN);
                    for p in &active {
                        engine.remove_prefix_announcement(p);
                    }
                    return;
                }
                () = readvertised.changed() => false,
                changed = id_changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    true
                }
                ev = trust_events.recv() => match ev {
                    Ok(TrustEvent::ContextUpdated { .. } | TrustEvent::ContextForgotten { .. })
                    | Err(broadcast::error::RecvError::Lagged(_)) => true,
                    Ok(_) => continue,
                    Err(broadcast::error::RecvError::Closed) => return,
                },
                _ = refresh.tick() => true,
            };
            sync_prefixes(
                &engine,
                identity.security(),
                &keyring,
                &readvertised.snapshot(),
                &mut active,
                &mut version,
                force_resign,
            )
            .await;
        }
    });
}

/// Select an enrolled signing identity in `ctx`'s namespace that `ctx`
/// authorizes to sign `pa_name` (checking `ctx.authorizes_hop` with the
/// resolved cert-v2 name when cached, so both native and LVS-only schemas
/// work). Tries `security.signing_identity_for(prefix)` first, then falls back
/// across other enrolled identities in the same namespace (handling hosts that
/// hold both a `Service` and a `Node`/`Admin` identity under one namespace).
fn pick_authorized_signer(
    security: &SecurityManager,
    ctx: &ndn_security::SignedTrustContext,
    prefix: &Name,
    pa_name: &Name,
) -> Option<SigningIdentity> {
    let is_authorized = |cand: &SigningIdentity| -> bool {
        let cert_name = security
            .cert_cache()
            .get(&Arc::new(cand.key.clone()))
            .map(|c| (*c.name).clone());
        ctx.authorizes_hop(pa_name, &cand.key, cert_name.as_ref())
    };

    if let Ok(primary) = security.signing_identity_for(prefix)
        && is_authorized(&primary)
    {
        return Some(primary);
    }

    let ns = ctx.namespace();
    let mut candidates: Vec<SigningIdentity> = security
        .signing_identities()
        .into_iter()
        .filter(|si| si.identity.has_prefix(ns))
        .collect();
    // Prefer an identity covering `prefix` (longest match first).
    candidates.sort_by_key(|si| {
        let covers = prefix.has_prefix(&si.identity);
        (!covers, std::cmp::Reverse(si.identity.len()))
    });
    candidates.into_iter().find(is_authorized)
}

/// Reconcile `engine`'s local `PrefixAnnouncementTable` against `desired`
/// locally-originated prefixes, signing only those governed by a held trust
/// context and authorized for an enrolled signing identity.
pub(crate) async fn sync_prefixes(
    engine: &ForwarderEngine,
    security: &SecurityManager,
    keyring: &Keyring,
    desired: &[Name],
    active: &mut BTreeSet<Name>,
    version: &mut u64,
    force_resign: bool,
) {
    let mut next_active = BTreeSet::new();

    for prefix in desired {
        if prefix.is_empty() || prefix.is_host_scoped() {
            continue;
        }
        // Fail closed: never sign PAs for prefixes outside held trust contexts.
        let Some(ctx) = keyring.held_for(prefix) else {
            continue;
        };
        let now_ms = now_unix_ms();
        let next_v = (*version).max(now_ms);
        let pa_name = PrefixAnnouncement::name_for(prefix, next_v);
        let Some(chosen) = pick_authorized_signer(security, &ctx, prefix, &pa_name) else {
            tracing::debug!(
                target: "security",
                prefix = %prefix,
                "pa_announce: no enrolled signing identity authorized by held trust context"
            );
            continue;
        };
        if !force_resign && active.contains(prefix) {
            next_active.insert(prefix.clone());
            continue;
        }
        *version = next_v.saturating_add(1);
        let now_secs = now_ms / 1000;
        let not_after_secs = now_secs.saturating_add(PA_LIFETIME.as_secs());
        match PrefixAnnouncement::data_builder_with_validity(
            prefix,
            next_v,
            PA_LIFETIME,
            now_secs,
            not_after_secs,
        )
        .sign_with(chosen.signer.as_ref())
        .await
        {
            Ok(pa_wire) => {
                if let Err(e) = engine.set_prefix_announcement(pa_wire) {
                    tracing::warn!(
                        target: "fwd.fib",
                        prefix = %prefix,
                        error = %e,
                        "pa_announce: failed to install signed PrefixAnnouncement"
                    );
                } else {
                    tracing::debug!(
                        target: "fwd.fib",
                        prefix = %prefix,
                        signer = %chosen.key,
                        version = next_v,
                        "pa_announce: installed signed PrefixAnnouncement"
                    );
                    next_active.insert(prefix.clone());
                }
            }
            Err(e) => {
                tracing::warn!(
                    target: "security",
                    prefix = %prefix,
                    error = %e,
                    "pa_announce: failed to sign PrefixAnnouncement"
                );
            }
        }
    }

    for gone in active.difference(&next_active) {
        engine.remove_prefix_announcement(gone);
    }
    *active = next_active;
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ndn_cert::roles::{Role, device_identity, namespace_schema};
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_packet::SignatureType;
    use ndn_security::{Certificate, Ed25519Signer, SchemaBlob, SignedTrustContext};
    use std::str::FromStr;

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn register_with_cert(security: &SecurityManager, ns: &Name, role: Role, dev: &str) {
        let dev_id = device_identity(ns, role, dev).unwrap();
        let key_name = dev_id.clone().append("KEY").append("k1");
        let signer = Arc::new(Ed25519Signer::generate(key_name.clone()).unwrap());
        let cert_name = ndn_security::cert_name::cert_name(&key_name, "NDNCERT", 1);
        security.cert_cache().insert(Certificate {
            name: Arc::new(cert_name),
            public_key: Bytes::copy_from_slice(&signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        });
        security.register_identity_signer(key_name, signer);
    }

    async fn setup_node(
        roles: &[(Role, &str)],
        lvs_only: bool,
    ) -> (
        ForwarderEngine,
        ndn_engine::ShutdownHandle,
        Arc<SecurityManager>,
        Arc<Keyring>,
    ) {
        let ns = n("/home/bob");
        let schema = namespace_schema(&ns).unwrap();
        let ctx = if lvs_only {
            SignedTrustContext::hierarchical(ns.clone())
                .with_schema_blob(SchemaBlob::lvs(schema.lvs_binary))
                .unwrap()
                .schema_authoritative()
        } else {
            SignedTrustContext::hierarchical(ns.clone())
                .with_schema_blobs(schema.blobs())
                .unwrap()
                .schema_authoritative()
        };
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();

        let security = Arc::new(SecurityManager::with_keyring(Arc::clone(&keyring)));
        for &(role, dev) in roles {
            register_with_cert(&security, &ns, role, dev);
        }

        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .expect("engine");
        (engine, shutdown, security, keyring)
    }

    #[tokio::test]
    async fn node_role_announces_namespace_root_and_own_subtree_only() {
        let (engine, shutdown, security, keyring) = setup_node(&[(Role::Node, "gw1")], false).await;
        let mut active = BTreeSet::new();
        let mut ver = now_unix_ms();
        let desired = vec![
            n("/home/bob"),
            n("/home/bob/node/gw1/status"),
            n("/home/bob/shared/notes"),
            n("/unheld/other"),
            n("/localhost/nfd"),
        ];

        sync_prefixes(
            &engine,
            &security,
            &keyring,
            &desired,
            &mut active,
            &mut ver,
            false,
        )
        .await;

        let installed: BTreeSet<Name> = engine.prefix_announcements().into_iter().collect();
        assert!(
            installed.contains(&n("/home/bob")),
            "Node may announce /home/bob"
        );
        assert!(
            installed.contains(&n("/home/bob/node/gw1/status")),
            "Node may announce its own subtree"
        );
        assert!(
            !installed.contains(&n("/home/bob/shared/notes")),
            "Node must NOT announce /shared (unauthorized by schema)"
        );
        assert!(
            !installed.contains(&n("/unheld/other")),
            "Unheld namespaces must fail closed"
        );
        assert!(
            !installed.contains(&n("/localhost/nfd")),
            "Host-scoped prefixes must never be announced"
        );

        // Withdrawal clears the PA from the engine.
        sync_prefixes(
            &engine,
            &security,
            &keyring,
            &[],
            &mut active,
            &mut ver,
            false,
        )
        .await;
        assert!(engine.prefix_announcements().is_empty());
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn service_role_cannot_announce_namespace_root_only_own_subtree() {
        let (engine, shutdown, security, keyring) =
            setup_node(&[(Role::Service, "temp1")], false).await;
        let mut active = BTreeSet::new();
        let mut ver = now_unix_ms();
        let desired = vec![n("/home/bob"), n("/home/bob/service/temp1")];

        sync_prefixes(
            &engine,
            &security,
            &keyring,
            &desired,
            &mut active,
            &mut ver,
            false,
        )
        .await;

        let installed: BTreeSet<Name> = engine.prefix_announcements().into_iter().collect();
        assert!(
            !installed.contains(&n("/home/bob")),
            "Role::Service must NOT announce namespace root"
        );
        assert!(
            installed.contains(&n("/home/bob/service/temp1")),
            "Role::Service may announce its own device prefix"
        );
        shutdown.shutdown().await;
    }

    #[tokio::test]
    async fn multi_identity_and_lvs_only_schema_select_authorized_node_key() {
        // Service registered FIRST, Node SECOND, under an LVS-only cert-v2 schema:
        // `pick_authorized_signer` must fall back from Service to Node via `authorizes_hop`.
        let (engine, shutdown, security, keyring) =
            setup_node(&[(Role::Service, "temp1"), (Role::Node, "gw1")], true).await;
        let mut active = BTreeSet::new();
        let mut ver = now_unix_ms();
        sync_prefixes(
            &engine,
            &security,
            &keyring,
            &[n("/home/bob")],
            &mut active,
            &mut ver,
            false,
        )
        .await;
        assert!(
            engine.prefix_announcements().contains(&n("/home/bob")),
            "multi-identity LVS-only node must find authorized Node signer for /home/bob"
        );
        shutdown.shutdown().await;
    }
}
