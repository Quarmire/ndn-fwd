//! Automatic `PrefixAnnouncement` (`32=PA`) signing driven by held trust
//! contexts, local signing identities, and RIB readvertise events.
//!
//! When any local app or static route registers a prefix (via `rib/register` →
//! `Rib::readvertise_announce`), this task checks whether the node holds an
//! enrolled signing identity authorized by the held `SignedTrustContext` to
//! sign `/<prefix>/32=PA/v=<N>`. If so, it signs the announcement and installs
//! it into `ForwarderEngine::set_prefix_announcement` so outbound `NonLocal`
//! Data carries it automatically for verified self-learning on shared media.
//!
//! Fail-closed invariants:
//! - Host-scoped (`/localhost`, `/localhop`) and root (`/`) prefixes are never
//!   announced.
//! - Verify-only nodes (following a trust context without an enrolled signing
//!   identity) sign nothing.
//! - Unauthorized roles (e.g. a `Role::Guest` or `Role::Service` registering
//!   the namespace root `/<ns>`) are rejected by `ctx.authorizes(...)` before
//!   signing.
//! - Withdrawing the last local route removes the PA from the engine.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ndn_engine::{ForwarderEngine, ReadvertisedPrefixes};
use ndn_mgmt_wire::control_parameters::origin;
use ndn_packet::{Name, PrefixAnnouncement};
use ndn_security::{Keyring, SecurityManager, SignWith};
use tokio_util::sync::CancellationToken;

use crate::active_identity::ActiveIdentity;

/// Lifetime embedded in signed `PrefixAnnouncement` `ExpirationPeriod` (1 hour).
pub(crate) const PA_LIFETIME: Duration = Duration::from_secs(3600);
/// Re-sign active PAs well before expiration so neighbors keep fresh routes.
const PA_REFRESH_INTERVAL: Duration = Duration::from_secs(1800);

/// Start the automatic `PrefixAnnouncement` signer task on `engine`.
pub(crate) fn spawn(
    engine: &ForwarderEngine,
    identity: Arc<ActiveIdentity>,
    keyring: Arc<Keyring>,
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
        let mut version: u64 = 1;
        let mut refresh = tokio::time::interval(PA_REFRESH_INTERVAL);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick so we run once cleanly below.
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

/// Reconcile `engine`'s local `PrefixAnnouncementTable` against `desired`
/// locally-originated prefixes, signing only those covered by an enrolled
/// signing identity and authorized by any held trust context.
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
        let Ok(chosen) = security.signing_identity_for(prefix) else {
            continue;
        };
        let pa_name = PrefixAnnouncement::name_for(prefix, *version);
        if let Some(ctx) = keyring.held_for(prefix)
            && !ctx.authorizes(&pa_name, &chosen.key)
        {
            tracing::debug!(
                target: "security",
                prefix = %prefix,
                signer = %chosen.key,
                "pa_announce: held trust context does not authorize PrefixAnnouncement for this role"
            );
            continue;
        }
        if !force_resign && active.contains(prefix) {
            next_active.insert(prefix.clone());
            continue;
        }
        let v = *version;
        *version = version.saturating_add(1);
        match PrefixAnnouncement::data_builder(prefix, v, PA_LIFETIME)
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
                        version = v,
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
    use ndn_cert::roles::{Role, device_identity, namespace_schema};
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_security::{Ed25519Signer, SignedTrustContext};
    use std::str::FromStr;

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    async fn setup_node(
        role: Role,
        dev: &str,
    ) -> (
        ForwarderEngine,
        ndn_engine::ShutdownHandle,
        Arc<SecurityManager>,
        Arc<Keyring>,
    ) {
        let ns = n("/home/bob");
        let schema = namespace_schema(&ns).unwrap();
        let ctx = SignedTrustContext::hierarchical(ns.clone())
            .with_schema_blobs(schema.blobs())
            .unwrap()
            .schema_authoritative();
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();

        let security = Arc::new(SecurityManager::with_keyring(Arc::clone(&keyring)));
        let dev_id = device_identity(&ns, role, dev).unwrap();
        let key_name = dev_id.clone().append("KEY").append("k1");
        let signer = Arc::new(Ed25519Signer::generate(key_name.clone()).unwrap());
        security.register_identity_signer(key_name, signer);

        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .expect("engine");
        (engine, shutdown, security, keyring)
    }

    #[tokio::test]
    async fn node_role_announces_namespace_root_and_own_subtree_only() {
        let (engine, shutdown, security, keyring) = setup_node(Role::Node, "gw1").await;
        let mut active = BTreeSet::new();
        let mut ver = 1;
        let desired = vec![
            n("/home/bob"),
            n("/home/bob/node/gw1/status"),
            n("/home/bob/shared/notes"),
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
        let (engine, shutdown, security, keyring) = setup_node(Role::Service, "temp1").await;
        let mut active = BTreeSet::new();
        let mut ver = 1;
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
}
