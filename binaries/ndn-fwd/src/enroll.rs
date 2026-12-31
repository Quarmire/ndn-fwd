//! The running daemon's side of `ndn-fwd enroll`: the `security/enroll` and
//! `security/enroll-status` management verbs, and the status watch that
//! finishes an enrollment the moment an admin approves it —
//! [`ndn_namespace::enroll`] and [`ndn_namespace::approval_wait`] over the
//! daemon's PIB ([`crate::pib_vault::PibVault`]).
//!
//! The key `/<ns>/<role>/<device>/KEY/<id>` is generated in the daemon's
//! PIB (the private key never leaves it); the certificate is stored beside
//! it (and the issuer certificates of its chain under `<pib>/issuers`). The
//! identity is **added** to those the daemon signs as: Data under the
//! namespace is signed with the new key from the next packet on, it is
//! loaded at every start, and the daemon's other identities stay as they
//! were. The node identity (management responses, discovery records, links)
//! does not change — except for the daemon's first identity, enrolled while
//! it ran on its ephemeral startup key: that one becomes the PIB's default
//! identity and the node identity at once (unless `[security] identity`
//! names another; the config file is never edited). Requests for an
//! admin's approval are recorded under `<pib>/requests/`.

use std::sync::Arc;

use ndn_cert::OutgoingRequest;
use ndn_mgmt::{EnrollOutcome, EnrollRequest, TrustRefusal};
use ndn_namespace::KeyVault;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::context_adopt::TrustAdmin;

pub(crate) async fn enroll(
    admin: &TrustAdmin,
    request: EnrollRequest,
) -> Result<EnrollOutcome, TrustRefusal> {
    ndn_namespace::enroll::enroll(&admin.ns, admin.vault.as_ref(), request).await
}

/// `security/enroll-status`: this node's requests for an admin's approval,
/// oldest first.
pub(crate) fn enroll_status(admin: &TrustAdmin) -> Result<Vec<OutgoingRequest>, TrustRefusal> {
    ndn_namespace::enroll::enroll_status(&admin.ns, admin.vault.as_ref())
}

/// Finish this node's requests for an admin's approval, until `cancel`, on
/// `tasks` ([`ndn_namespace::approval_wait::spawn_status_watch`]).
pub(crate) fn spawn_status_watch(
    admin: Arc<TrustAdmin>,
    cancel: CancellationToken,
    tasks: &TaskTracker,
) {
    let vault: Arc<dyn KeyVault> = admin.vault.clone();
    ndn_namespace::approval_wait::spawn_status_watch(Arc::clone(&admin.ns), vault, cancel, tasks);
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::time::Duration;

    use ndn_cert::OutgoingState;
    use ndn_config::{CaTomlConfig, ChallengeConfig};
    use ndn_engine::{EngineBuilder, EngineConfig, ShutdownHandle};
    use ndn_mgmt::RefreshState;
    use ndn_mgmt_wire::control_response::status;
    use ndn_namespace::enroll::certified_in;
    use ndn_packet::Name;
    use ndn_security::{Ed25519Signer, FilePib, Keyring, SecurityManager, Signer};
    use ndn_trust_envelope::TrustEnvelope;

    use super::*;
    use crate::active_identity::ActiveIdentity;
    use crate::context_adopt::TrustAdminParts;

    pub(crate) struct Node {
        pub(crate) admin: TrustAdmin,
        pub(crate) startup_key: Name,
        pub(crate) fingerprint: [u8; 32],
        /// The signed trust context the node holds.
        pub(crate) context_data: ndn_packet::Data,
        /// The root device's CA, on the same engine.
        pub(crate) ca: Arc<ndn_cert::CaState>,
        /// The root device's CA's approval records (its local operator
        /// decides through them).
        pub(crate) approvals: ndn_cert::ApprovalStore,
        /// The root device's trust-context publisher, on the same engine: it
        /// answers the node's refreshes.
        pub(crate) root_contexts: ndn_namespace::publish::PublishedContexts,
        pub(crate) shutdown: ShutdownHandle,
        /// Every trust event the node and the root device's CA told of.
        pub(crate) events: Arc<Recorded>,
        /// The invites the root device's CA made for the test, by the label
        /// the test names them with (`member-m1`, `guest-g1`, …: the role,
        /// then a tag); [`request`] hands the CA the real token.
        pub(crate) invites: std::collections::HashMap<String, String>,
    }

    /// A trust-event sink that keeps what it is told.
    #[derive(Default)]
    pub(crate) struct Recorded(std::sync::Mutex<Vec<ndn_mgmt::TrustEvent>>);

    impl ndn_mgmt::EventSink<ndn_mgmt::TrustEvent> for Recorded {
        fn publish(&self, event: ndn_mgmt::TrustEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl Recorded {
        /// What it was told since the last call.
        pub(crate) fn take(&self) -> Vec<ndn_mgmt::TrustEvent> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    /// `ns` initialized in `pib` with members enrolled by invite alone
    /// ([`ndn_cert::ApprovalPolicy::default`]: approval roles admin and node,
    /// no invite required), for tests about something other than the
    /// enrolment policy.
    pub(crate) async fn init_by_invite(pib: &FilePib, ns: &Name) -> ndn_cert::PersistedNamespace {
        ndn_cert::init_namespace_in_pib_with(
            pib,
            ns,
            "desk",
            false,
            &ndn_cert::NewRootStore::File,
            &ndn_cert::NamespacePolicies {
                approval: ndn_cert::ApprovalPolicy::default(),
                ..Default::default()
            },
        )
        .await
        .unwrap()
    }

    /// One engine carrying the root device's CA (PIB `root_dev`, one invite per
    /// label in `tokens`, made through the CA's invites) and
    /// trust-context publisher, and the enrolling node's trust-admin backend (PIB
    /// `device`, holding the root device's trust context already, signing with an
    /// ephemeral key); members enroll by invite alone ([`init_by_invite`]).
    pub(crate) async fn node(root_dev: &Path, device: &Path, tokens: &[&str]) -> Node {
        let ns: Name = "/home/bob".parse().unwrap();
        let pib = FilePib::create(root_dev, None, ndn_security::KeyStore::File).unwrap();
        // The device keeps its keys in files: unit tests have no keeper.
        FilePib::create(device, None, ndn_security::KeyStore::File).unwrap();
        let persisted = init_by_invite(&pib, &ns).await;
        let cfg = CaTomlConfig {
            enabled: true,
            prefix: "/home/bob".into(),
            identity: "/home/bob/CA".into(),
            challenges: vec![ChallengeConfig {
                kind: "token".into(),
                pin: None,
                max_tries: None,
                ttl_secs: None,
                smtp: None,
            }],
            // Above the 90 days a device once asked for: the CA's setting,
            // not the request, decides the lifetime.
            cert_validity_days: ndn_config::CertValidityDays::uniform(200),
            ..CaTomlConfig::default()
        };
        let ca = crate::ca::prepare_all(std::slice::from_ref(&cfg), root_dev)
            .await
            .unwrap()
            .remove(0);
        // Each label names an invite of its role, made as `ca/invite-create`
        // makes it.
        let invites = tokens
            .iter()
            .map(|label| {
                let role = label.split('-').next().unwrap_or("member");
                let request = ndn_cert::InviteRequest {
                    role: role.into(),
                    ..Default::default()
                };
                let made = ca.invites().create(&request, "uid 1000 (alice)").unwrap();
                (label.to_string(), made.token)
            })
            .collect();
        let (context_face, publisher) = crate::context_publisher::prepare(root_dev);
        let security = Arc::new(SecurityManager::new());
        let builder = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::clone(&security))
            .face(context_face);
        let (engine, shutdown) = builder.build().await.unwrap();
        let host = ca
            .start(&engine, tokio_util::sync::CancellationToken::new())
            .unwrap();
        let (ca, approvals) = (
            Arc::clone(host.state()),
            host.approvals()
                .cloned()
                .expect("a namespace CA offers device-approval"),
        );
        let root_contexts = publisher.spawn(
            &engine,
            CancellationToken::new(),
            &tokio_util::task::TaskTracker::new(),
        );
        let events = Arc::new(Recorded::default());
        approvals.set_observer(ndn_mgmt::events::approval_observer(events.clone()));

        let keyring = Arc::new(Keyring::new());
        let fingerprint = ndn_cert::anchor_fingerprint(&persisted.init.anchor);
        ndn_cert::adopt_with_tofu(&keyring, &persisted.init.context_data, &ns, &fingerprint)
            .unwrap();
        let startup: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[1; 32],
            "/ndn-fwd/test/KEY/e".parse().unwrap(),
        ));
        let admin = TrustAdmin::new(TrustAdminParts {
            engine,
            keyring,
            pib_root: device.to_path_buf(),
            publisher: None,
            signing: Some(Arc::new(ActiveIdentity::new(
                security,
                startup.clone(),
                ndn_cert::NodeIdentitySource::Ephemeral,
            ))),
            own_certs: None,
            configured_identity: None,
            cas: Vec::new(),
            context_sync: None,
        });
        // The node's own events, recorded beside its CA's (as the daemon
        // forwards them to its trust stream).
        let mut told = admin.ns.events();
        let recorded = Arc::clone(&events);
        tokio::spawn(async move {
            use tokio::sync::broadcast::error::RecvError;
            loop {
                match told.recv().await {
                    Ok(event) => ndn_mgmt::EventSink::publish(recorded.as_ref(), event),
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return,
                }
            }
        });
        Node {
            startup_key: startup.key_name().clone(),
            admin,
            fingerprint,
            context_data: ndn_packet::Data::decode(persisted.init.context_data.raw().clone())
                .unwrap(),
            ca,
            approvals,
            root_contexts,
            shutdown,
            events,
            invites,
        }
    }

    pub(crate) fn request(
        node: &Node,
        role: &str,
        token: &str,
        device: &str,
        force: bool,
    ) -> EnrollRequest {
        // A label of an invite the CA made, else a token as given.
        let token = node.invites.get(token).map_or(token, String::as_str);
        EnrollRequest {
            link_uri: TrustEnvelope::Invite {
                ca_prefix: "/home/bob".into(),
                identity_namespace: format!("/home/bob/{role}"),
                token: token.into(),
                ttl_secs: None,
                anchor_fingerprint: Some(node.fingerprint),
                device: None,
            }
            .to_uri(),
            identity: format!("/home/bob/{role}/{device}").parse().unwrap(),
            force,
        }
    }

    /// Who hears that an approved request enrolled can enroll again at once,
    /// also while the node still asks for the namespace's newest trust
    /// context, to judge its other certificates, and nobody answers it.
    #[tokio::test(start_paused = true)]
    async fn an_enrollment_told_of_no_longer_keeps_the_next_one_waiting() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-m1"]).await;
        let first = request(&node, "member", "member-m1", "laptop", false);
        enroll(&node.admin, first).await.expect("enrolls");
        let (unanswered, _open) = ndn_face::local::InProcFace::new(ndn_transport::FaceId(900), 64);
        let engine = node.admin.ns.engine();
        engine.add_face(unanswered, CancellationToken::new());
        let contexts = ndn_cert::rdr_prefix(&"/home/bob".parse().unwrap());
        engine.fib().remove_prefix(&contexts);
        engine
            .fib()
            .add_nexthop(&contexts, ndn_transport::FaceId(900), 0);

        let mut events = node.admin.ns.events();
        let approval =
            |role: &str, name: &str| approval_request(node.fingerprint, role, name, true);
        let (tablet, relay) = (approval("admin", "tablet"), approval("node", "relay"));
        let admin = Arc::new(node.admin);
        let cancel = CancellationToken::new();
        spawn_status_watch(Arc::clone(&admin), cancel.clone(), &TaskTracker::new());

        let EnrollOutcome::Pending(pending) =
            enroll(&admin, tablet).await.expect("the request is made")
        else {
            panic!("an admin certificate waits for an admin's approval")
        };
        node.approvals
            .decide_locally(&pending.request, ndn_cert::Decision::Approve, "alice")
            .unwrap();
        enrolled_told(&mut events).await;
        enroll(&admin, relay).await.expect("not busy");
        cancel.cancel();
        node.shutdown.shutdown().await;
    }

    /// Wait until the node tells of an enrollment.
    async fn enrolled_told(events: &mut tokio::sync::broadcast::Receiver<ndn_mgmt::TrustEvent>) {
        use ndn_cert::report::MembershipChange::Enrolled;
        let told = async {
            loop {
                if let ndn_mgmt::TrustEvent::MembershipChanged(m) = events.recv().await.unwrap()
                    && m.change == Enrolled
                {
                    return;
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(30), told)
            .await
            .expect("the enrollment is told of");
    }

    /// Of two adoptions of one namespace, the one finishing last never
    /// stores (or publishes) an older version than the keyring holds.
    #[tokio::test]
    async fn an_older_adoption_never_overwrites_the_held_version() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-x"]).await;
        let ns: Name = "/home/bob".parse().unwrap();
        let held = node.admin.ns.keyring().contexts().pop().unwrap();
        let older = ndn_cert::LinkAdoption {
            context: Arc::clone(&held),
            data: ndn_packet::Data::decode(node.context_data.raw().clone()).unwrap(),
            fetched: false,
            earlier: Vec::new(),
            offline_genesis: false,
        };
        // Another command adopted a newer version meanwhile.
        node.admin
            .ns
            .keyring()
            .adopt_update(Arc::new(
                ndn_security::SignedTrustContext::hierarchical(ns.clone())
                    .with_version(held.version() + 1),
            ))
            .unwrap();
        let refused = ndn_namespace::keep::keep_adopted(&node.admin.ns, &older, &node.fingerprint);
        assert!(
            refused
                .unwrap_err()
                .is(ndn_namespace::code::CONTEXT_SUPERSEDED)
        );
        assert!(!ndn_cert::context_file_path(device.path(), &ns).exists());
        node.shutdown.shutdown().await;
    }

    /// The daemon's `security/context-adopt` never replaces the anchors of a
    /// namespace the node holds: another root of `/home/bob`, named by an
    /// anchor link carrying its own fingerprint and its version 1000 inline,
    /// is refused, and the node's keyring and store keep what it held.
    #[tokio::test]
    async fn another_root_of_a_held_namespace_is_never_adopted() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &[]).await;
        let ns: Name = "/home/bob".parse().unwrap();
        let held = node.admin.ns.keyring().contexts().pop().unwrap();
        let mallory = SecurityManager::new();
        let other = ndn_cert::init_namespace(&mallory, &ns).unwrap();
        let v1000 =
            ndn_security::SignedTrustContext::decode_content(&other.context.encode_content(), 1000)
                .unwrap()
                .sign_into_data(mallory.get_signer_sync(&other.anchor_key).unwrap().as_ref())
                .unwrap();
        let link = TrustEnvelope::Anchor {
            namespace: Some(ns.to_string()),
            fingerprint: Some(ndn_cert::anchor_fingerprint(&other.anchor)),
            version: Some(1000),
            context_data: Some(v1000.raw().clone()),
            context_content: None,
        }
        .to_uri();

        let res = ndn_mgmt::TrustAdminMgmtBackend::adopt(&node.admin, link, None).await;
        assert!(
            Arc::ptr_eq(&node.admin.ns.keyring().contexts().pop().unwrap(), &held),
            "another root's /home/bob replaced the held one: {res:?}"
        );
        let stored = ndn_cert::read_stored_context(device.path(), &ns).unwrap();
        assert!(
            stored.is_none_or(|(ctx, _)| ctx.version() == held.version()),
            "another root's /home/bob was stored"
        );
        assert!(
            res.unwrap_err().is(ndn_namespace::code::CONTEXT_REFUSED),
            "refused as a context this node does not take"
        );
        node.shutdown.shutdown().await;
    }

    /// What the node's state is: PIB keys, default identity, signing key.
    fn state(node: &Node) -> (Vec<Name>, Option<Name>, Name) {
        let pib =
            FilePib::create(&node.admin.pib_root, None, ndn_security::KeyStore::File).unwrap();
        let (signing, _) = node.admin.signing.as_ref().unwrap().current();
        (
            pib.list_keys().unwrap(),
            pib.get_default_identity().unwrap(),
            signing,
        )
    }

    /// A successful enrollment generates the key in the node's PIB (it
    /// signs there; nothing in the answer carries it), stores the issued
    /// certificate, selects the identity and switches the node's signer.
    #[tokio::test]
    async fn enrolled_key_stays_in_the_pib_and_is_selected() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-m1"]).await;
        assert_eq!(state(&node), (vec![], None, node.startup_key.clone()));

        let EnrollOutcome::Enrolled(info) = enroll(
            &node.admin,
            request(&node, "member", "member-m1", "laptop", false),
        )
        .await
        .expect("enrolls") else {
            panic!("an invite enrolls at once")
        };
        let key: Name = info.key.parse().unwrap();
        let identity: Name = "/home/bob/member/laptop".parse().unwrap();
        assert!(key.has_prefix(&identity));
        assert_eq!(info.issuer, "/home/bob/CA/KEY/ca");
        let cert: Name = info.certificate.parse().unwrap();
        assert_eq!(
            cert.components()[..cert.len() - 1],
            key.clone().append("NDNCERT").components()[..],
            "the certificate is named <key>/NDNCERT/<version>"
        );
        assert!(cert.components().last().unwrap().as_version().is_some());
        assert!(info.signing_now);
        assert_eq!(
            info.validity_secs / 86_400,
            200,
            "the CA's cert_validity_days decides"
        );

        let pib = FilePib::open(device.path(), crate::keeper::process()).unwrap();
        assert_eq!(
            state(&node),
            (vec![key.clone()], Some(identity), key.clone())
        );
        assert!(pib.get_issued_cert(&key).unwrap().is_some());
        let secret = pib.export_pkcs8(&key).unwrap();
        let answer = serde_json::to_string(&EnrollOutcome::Enrolled(info)).unwrap();
        let hex_secret: String = secret.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!answer.contains(&hex_secret));
        node.shutdown.shutdown().await;
    }

    /// Every refused enrollment — a spent token, a token rewritten into
    /// another role, a second enrollment without `force`, a forced one under
    /// the device name the node already holds — leaves the PIB, its default
    /// identity and the node's signer exactly as they were.
    #[tokio::test]
    async fn refused_enrollment_leaves_the_previous_identity_selected() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(
            root_dev.path(),
            device.path(),
            &["member-m1", "member-m2", "guest-g1"],
        )
        .await;
        enroll(
            &node.admin,
            request(&node, "member", "member-m1", "laptop", false),
        )
        .await
        .expect("first enrollment");
        let before = state(&node);

        let spent = enroll(
            &node.admin,
            request(&node, "member", "member-m1", "phone", true),
        )
        .await;
        assert_eq!(spent.unwrap_err().status_code, status::UNAUTHORIZED);
        assert_eq!(state(&node), before);

        let forged = enroll(
            &node.admin,
            request(&node, "member", "guest-g1", "tab", true),
        )
        .await;
        assert_eq!(forged.unwrap_err().status_code, status::BAD_PARAMS);
        assert_eq!(state(&node), before);

        let again = enroll(
            &node.admin,
            request(&node, "member", "member-m2", "tab", false),
        )
        .await;
        assert!(
            again
                .unwrap_err()
                .is(ndn_namespace::code::ALREADY_CERTIFIED)
        );
        assert_eq!(state(&node), before);

        let wrong_device = enroll(
            &node.admin,
            request(&node, "member", "member-m2", "KEY", true),
        )
        .await;
        assert!(
            wrong_device
                .unwrap_err()
                .is(ndn_namespace::code::IDENTITY_INVALID)
        );
        assert_eq!(state(&node), before);

        // The CA keeps the device name to the key it certified.
        let same_name = enroll(
            &node.admin,
            request(&node, "member", "member-m2", "laptop", true),
        )
        .await;
        assert!(
            same_name
                .unwrap_err()
                .is(ndn_namespace::code::DEVICE_NAME_TAKEN)
        );
        assert_eq!(state(&node), before);

        // With `force` the same (unspent) token enrolls a second key under
        // another name; the first stays.
        let EnrollOutcome::Enrolled(info) = enroll(
            &node.admin,
            request(&node, "member", "member-m2", "tab", true),
        )
        .await
        .expect("forced enrollment") else {
            panic!("an invite enrolls at once")
        };
        assert_eq!(info.still_valid.len(), 1);
        assert_eq!(state(&node).0.len(), 2);
        node.shutdown.shutdown().await;
    }

    /// A certificate whose chain the held trust context revokes — its CA
    /// key, or the root above it (a recovery after a compromise) — is not
    /// a held, valid certificate: it validates nowhere.
    #[tokio::test]
    async fn a_certificate_under_a_revoked_issuer_is_not_held() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-m1"]).await;
        let EnrollOutcome::Enrolled(info) = enroll(
            &node.admin,
            request(&node, "member", "member-m1", "laptop", false),
        )
        .await
        .expect("enrolls") else {
            panic!("an invite enrolls at once")
        };
        let ns: Name = "/home/bob".parse().unwrap();
        let held = certified_in(&node.admin.ns, node.admin.vault.as_ref(), &ns);
        assert_eq!(held.len(), 1);
        assert_eq!(
            held[0].revoked, None,
            "nothing revokes a fresh certificate's chain"
        );

        let version = node.admin.ns.keyring().version_of(&ns).unwrap();
        for (bump, revoked) in [
            ndn_cert::namespace::ca_key_name(&ns),
            ndn_cert::namespace::root_key_name(&ns),
        ]
        .into_iter()
        .enumerate()
        {
            node.admin
                .ns
                .keyring()
                .adopt_update(Arc::new(
                    ndn_security::SignedTrustContext::hierarchical(ns.clone())
                        .with_version(version + 1 + bump as u64)
                        .with_revocation(revoked.clone()),
                ))
                .unwrap();
            let held = certified_in(&node.admin.ns, node.admin.vault.as_ref(), &ns);
            assert_eq!(held[0].key.to_string(), info.key);
            assert_eq!(
                held[0].revoked.as_ref(),
                Some(&revoked),
                "revoking {revoked}"
            );
        }
        node.shutdown.shutdown().await;
    }

    /// Enrollment judges the certificates the node holds against the
    /// namespace's newest trust context, not the stale one it holds: when a
    /// version the node has not fetched yet revokes its key, that key is
    /// listed as unusable (never "still valid") and does not block enrolling
    /// another — and the node holds the newer version afterwards.
    #[tokio::test]
    async fn held_certificates_are_judged_against_the_newest_context() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-m1", "member-m2"]).await;
        let ns: Name = "/home/bob".parse().unwrap();
        let EnrollOutcome::Enrolled(first) = enroll(
            &node.admin,
            request(&node, "member", "member-m1", "laptop", false),
        )
        .await
        .expect("first enrollment") else {
            panic!("an invite enrolls at once")
        };
        let laptop: Name = first.key.parse().unwrap();
        let held = node.admin.ns.keyring().version_of(&ns).unwrap();

        // The root device revokes the laptop's key in a new version; the
        // node has not fetched it.
        let root = ndn_cert::RootStore::open(
            &FilePib::open(root_dev.path(), crate::keeper::process()).unwrap(),
        )
        .unwrap()
        .unwrap()
        .signer(None)
        .await
        .unwrap();
        let bump = ndn_cert::bump_context_revoking(
            root.as_ref(),
            &node.context_data,
            std::slice::from_ref(&laptop),
            &[],
            None,
        )
        .await
        .unwrap()
        .unwrap();
        node.root_contexts.publish(&bump.context, &bump.data);
        assert_eq!(node.admin.ns.keyring().version_of(&ns), Some(held));
        // The first enrollment's check left the publisher's metadata (v1) in
        // the shared engine's Content Store; publishing v2 purges it, so the
        // next check is answered by the publisher at once.

        let EnrollOutcome::Enrolled(second) = enroll(
            &node.admin,
            request(&node, "member", "member-m2", "tab", false),
        )
        .await
        .expect("the only certificate held is revoked by the newest version") else {
            panic!("an invite enrolls at once")
        };
        assert!(second.still_valid.is_empty(), "{:?}", second.still_valid);
        assert_eq!(second.unusable.len(), 1, "{:?}", second.unusable);
        assert!(second.unusable[0].starts_with(&first.key));
        let check = second.context_check.expect("the held context was checked");
        assert_eq!(check.state, RefreshState::Updated, "{:?}", check.detail);
        assert_eq!(
            node.admin.ns.keyring().version_of(&ns),
            Some(bump.context.version())
        );
        node.shutdown.shutdown().await;
    }

    /// `security/enroll` of `/home/bob/<role>/<device>` with the namespace's
    /// anchor link (its root's expected fingerprint `fingerprint`).
    fn approval_request(
        fingerprint: [u8; 32],
        role: &str,
        device: &str,
        force: bool,
    ) -> EnrollRequest {
        EnrollRequest {
            link_uri: TrustEnvelope::Anchor {
                namespace: Some("/home/bob".into()),
                fingerprint: Some(fingerprint),
                version: None,
                context_data: None,
                context_content: None,
            }
            .to_uri(),
            identity: format!("/home/bob/{role}/{device}").parse().unwrap(),
            force,
        }
    }

    /// The record of `request` once it left `pending`, which must happen
    /// within `within` — far shorter than a status Interest's lifetime, so
    /// only the held Interest's answer can have brought the decision.
    async fn resolved(admin: &TrustAdmin, request: &str, within: Duration) -> OutgoingRequest {
        assert!(within * 5 < ndn_cert::approval::STATUS_LIFETIME);
        tokio::time::timeout(within, async {
            loop {
                let records = enroll_status(admin).unwrap();
                let record = records
                    .into_iter()
                    .find(|r| r.request_id == request)
                    .unwrap();
                if record.state != OutgoingState::Pending {
                    return record;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the decision reaches the waiting requester at once")
    }

    /// Enrollment on an admin's approval: `pending` with the code the CA
    /// shows (asking again answers the same request, no second key). The
    /// daemon waits on the CA with a held status Interest, resumed from its
    /// records after a restart; the moment the CA host's operator approves,
    /// the certificate is installed with no further request. A request made
    /// while the daemon runs is waited on at once; denied, it is recorded
    /// with its reason and its key deleted.
    #[tokio::test]
    async fn a_decision_reaches_the_waiting_requester_at_once_across_its_restart() {
        let settle = Duration::from_millis(500);
        let at_once = Duration::from_secs(3);
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &[]).await;
        let EnrollOutcome::Pending(pending) = enroll(
            &node.admin,
            approval_request(node.fingerprint, "admin", "tablet", false),
        )
        .await
        .expect("the request is made") else {
            panic!("an admin certificate waits for an admin's approval")
        };
        let at_ca = node.approvals.pending();
        assert_eq!(at_ca.len(), 1);
        assert_eq!(
            (&at_ca[0].request_id, &at_ca[0].code),
            (&pending.request, &pending.code)
        );
        let EnrollOutcome::Pending(again) = enroll(
            &node.admin,
            approval_request(node.fingerprint, "admin", "tablet", false),
        )
        .await
        .expect("asking again") else {
            panic!("still pending")
        };
        assert_eq!(
            (again.request, again.key),
            (pending.request.clone(), pending.key.clone())
        );
        assert_eq!(state(&node).0.len(), 1, "one key for one request");

        let crate::enroll::tests::Node {
            admin,
            approvals,
            fingerprint,
            shutdown,
            ..
        } = node;
        let admin = Arc::new(admin);
        // The daemon that made the request stops while its status Interest
        // is held; the next start resumes from `<pib>/requests/`.
        let before_restart = CancellationToken::new();
        spawn_status_watch(
            Arc::clone(&admin),
            before_restart.clone(),
            &TaskTracker::new(),
        );
        tokio::time::sleep(settle).await;
        before_restart.cancel();
        let cancel = CancellationToken::new();
        spawn_status_watch(Arc::clone(&admin), cancel.clone(), &TaskTracker::new());
        tokio::time::sleep(settle).await;
        approvals
            .decide_locally(
                &pending.code,
                ndn_cert::Decision::Approve,
                "uid 1000 (alice)",
            )
            .unwrap();
        let OutgoingState::Issued { certificate } =
            resolved(&admin, &pending.request, at_once).await.state
        else {
            panic!("approved: issued")
        };
        let key: Name = pending.key.parse().unwrap();
        let pib = FilePib::open(device.path(), crate::keeper::process()).unwrap();
        assert!(certificate.starts_with(&pending.key));
        assert!(pib.get_issued_cert(&key).unwrap().is_some());
        assert_eq!(
            pib.get_default_identity().unwrap(),
            Some("/home/bob/admin/tablet".parse().unwrap())
        );

        let EnrollOutcome::Pending(relay) =
            enroll(&admin, approval_request(fingerprint, "node", "relay", true))
                .await
                .expect("the request is made")
        else {
            panic!("a node certificate waits for an admin's approval")
        };
        tokio::time::sleep(settle).await;
        approvals
            .decide_locally(
                &relay.request,
                ndn_cert::Decision::Deny {
                    reason: "not my relay".into(),
                },
                "uid 1000 (alice)",
            )
            .unwrap();
        let OutgoingState::Denied { reason } =
            resolved(&admin, &relay.request, at_once).await.state
        else {
            panic!("denied")
        };
        assert_eq!(reason.code, ndn_namespace::detail_code::REQUEST_ENDED);
        // The admin's reason reaches the device.
        assert!(
            reason
                .param("error")
                .is_some_and(|e| e.contains("not my relay")),
            "{reason:?}"
        );
        let relay_key: Name = relay.key.parse().unwrap();
        assert!(
            !pib.list_keys().unwrap().contains(&relay_key),
            "the denied key is deleted"
        );
        cancel.cancel();
        shutdown.shutdown().await;
    }

    /// The status watch runs on the host's tracker, and a cancel finishes
    /// or abandons an approved request's issuance as a whole: once the
    /// tracker is drained, each record is either still pending with no
    /// certificate kept, or issued with its certificate kept. A watch
    /// started again finishes every one that is still pending.
    #[tokio::test]
    async fn a_cancelled_status_watch_drains_on_the_tracker_and_leaves_no_half_issued_request() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &[]).await;
        let crate::enroll::tests::Node {
            admin,
            approvals,
            fingerprint,
            shutdown,
            ..
        } = node;
        let admin = Arc::new(admin);
        let mut requests = Vec::new();
        for (i, after) in [0u64, 5, 20, 50, 100, 200].into_iter().enumerate() {
            let EnrollOutcome::Pending(pending) = enroll(
                &admin,
                approval_request(fingerprint, "node", &format!("relay{i}"), true),
            )
            .await
            .expect("the request is made") else {
                panic!("a node certificate waits for an admin's approval")
            };
            approvals
                .decide_locally(
                    &pending.code,
                    ndn_cert::Decision::Approve,
                    "uid 1000 (alice)",
                )
                .unwrap();
            let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
            spawn_status_watch(Arc::clone(&admin), cancel.clone(), &tasks);
            tokio::time::sleep(Duration::from_millis(after)).await;
            cancel.cancel();
            tasks.close();
            tokio::time::timeout(Duration::from_secs(20), tasks.wait())
                .await
                .expect("every task of the status watch ends on the tracker after the cancel");
            requests.push(pending);
            let pib = FilePib::open(device.path(), crate::keeper::process()).unwrap();
            for r in &requests {
                let record = enroll_status(&admin)
                    .unwrap()
                    .into_iter()
                    .find(|kept| kept.request_id == r.request)
                    .unwrap();
                let kept = pib
                    .get_issued_cert(&r.key.parse::<Name>().unwrap())
                    .unwrap()
                    .is_some();
                match record.state {
                    OutgoingState::Pending => assert!(
                        !kept,
                        "{}: a certificate is kept for a request still pending",
                        r.request
                    ),
                    OutgoingState::Issued { .. } => assert!(kept, "{}", r.request),
                    other => panic!("{}: approved, yet {other:?}", r.request),
                }
            }
        }
        let (cancel, tasks) = (CancellationToken::new(), TaskTracker::new());
        spawn_status_watch(Arc::clone(&admin), cancel.clone(), &tasks);
        for r in &requests {
            let OutgoingState::Issued { .. } = resolved(&admin, &r.request, Duration::from_secs(3))
                .await
                .state
            else {
                panic!("{}: approved: issued", r.request)
            };
        }
        cancel.cancel();
        tasks.close();
        tasks.wait().await;
        shutdown.shutdown().await;
    }

    /// `security/enroll` with an invite of `ns` (anchor `fingerprint`) for
    /// `<ns>/member/<device>`.
    fn invite_in(ns: &Name, fingerprint: [u8; 32], token: &str, device: &str) -> EnrollRequest {
        EnrollRequest {
            link_uri: TrustEnvelope::Invite {
                ca_prefix: ns.to_string(),
                identity_namespace: format!("{ns}/member"),
                token: token.into(),
                ttl_secs: None,
                anchor_fingerprint: Some(fingerprint),
                device: None,
            }
            .to_uri(),
            identity: format!("{ns}/member/{device}").parse().unwrap(),
            force: false,
        }
    }

    /// A device member of /home/bob (A) that enrolls in /work/acme (C) adds
    /// C beside A: A's Data keeps A's key, C's gets C's, the node identity
    /// stays A's. Each certificate renews at its own namespace's CA, and an
    /// admin's approval landing later in C changes nothing about A (node
    /// signer, A's key, A's certificate, the PIB's default identity).
    #[tokio::test]
    async fn two_namespaces_enroll_renew_and_approve_independently() {
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (a, c): (Name, Name) = ("/home/bob".parse().unwrap(), "/work/acme".parse().unwrap());
        let root_pib =
            FilePib::create(root_dev.path(), None, ndn_security::KeyStore::File).unwrap();
        FilePib::create(device.path(), None, ndn_security::KeyStore::File).unwrap();
        let mut fingerprints = Vec::new();
        // The keyring of the engine's key store, as the daemon wires them.
        let security = Arc::new(SecurityManager::new());
        let keyring = Arc::clone(security.keyring());
        for ns in [&a, &c] {
            let persisted = init_by_invite(&root_pib, ns).await;
            let fp = ndn_cert::anchor_fingerprint(&persisted.init.anchor);
            ndn_cert::adopt_with_tofu(&keyring, &persisted.init.context_data, ns, &fp).unwrap();
            fingerprints.push(fp);
        }
        let cas: Vec<CaTomlConfig> = [&a, &c]
            .into_iter()
            .map(|ns| CaTomlConfig {
                enabled: true,
                prefix: ns.to_string(),
                identity: format!("{ns}/CA"),
                ..CaTomlConfig::default()
            })
            .collect();
        let prepared = crate::ca::prepare_all(&cas, root_dev.path()).await.unwrap();
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::clone(&security))
            .build()
            .await
            .unwrap();
        let mut approvals = Vec::new();
        // A member invite of each CA, made as `ca/invite-create` makes it.
        let mut tokens = Vec::new();
        for ca in prepared {
            let request = ndn_cert::InviteRequest {
                role: "member".into(),
                ..Default::default()
            };
            tokens.push(ca.invites().create(&request, "").unwrap().token);
            let host = ca
                .start(&engine, tokio_util::sync::CancellationToken::new())
                .unwrap();
            approvals.push(host.approvals().cloned().unwrap());
        }
        let startup: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[1; 32],
            "/ndn-fwd/test/KEY/e".parse().unwrap(),
        ));
        // As the daemon starts: the ephemeral key is in the engine's store.
        security.register_signer(startup.key_name().clone(), Arc::clone(&startup));
        let identity = Arc::new(ActiveIdentity::new(
            Arc::clone(&security),
            startup,
            ndn_cert::NodeIdentitySource::Ephemeral,
        ));
        let admin = Arc::new(TrustAdmin::new(TrustAdminParts {
            engine,
            keyring,
            pib_root: device.path().to_path_buf(),
            publisher: None,
            signing: Some(Arc::clone(&identity)),
            own_certs: None,
            configured_identity: None,
            cas: Vec::new(),
            context_sync: None,
        }));
        let mut changes = identity.changes();

        let EnrollOutcome::Enrolled(in_a) =
            enroll(&admin, invite_in(&a, fingerprints[0], &tokens[0], "laptop"))
                .await
                .unwrap()
        else {
            panic!("an invite enrolls at once")
        };
        assert!(
            in_a.node_identity,
            "the first identity becomes the node identity"
        );
        let a_key: Name = in_a.key.parse().unwrap();
        assert_eq!(identity.current().0, a_key);
        let signing: Vec<Name> = identity
            .signing_identities()
            .into_iter()
            .map(|s| s.identity)
            .collect();
        assert_eq!(
            signing,
            vec!["/home/bob/member/laptop".parse::<Name>().unwrap()],
            "the ephemeral startup key no longer signs"
        );

        let EnrollOutcome::Enrolled(in_c) =
            enroll(&admin, invite_in(&c, fingerprints[1], &tokens[1], "laptop"))
                .await
                .unwrap()
        else {
            panic!("an invite enrolls at once")
        };
        assert!(in_c.signing_now && !in_c.node_identity);
        let c_key: Name = in_c.key.parse().unwrap();
        assert!(
            changes.has_changed().unwrap(),
            "links learn of the new identity"
        );
        changes.mark_unchanged();
        let key_for = |name: &str| {
            security
                .signer_for(&name.parse().unwrap())
                .unwrap()
                .key_name()
                .clone()
        };
        assert_eq!(identity.current().0, a_key, "the node identity stays A's");
        assert_eq!(key_for("/home/bob/shared/notes"), a_key);
        assert_eq!(key_for("/work/acme/shared/notes"), c_key);
        let relations: Vec<_> =
            ndn_namespace::membership::memberships(&admin.ns, admin.vault.as_ref())
                .into_iter()
                .map(|m| (m.namespace, m.relation, m.node_identity))
                .collect();
        assert_eq!(
            relations,
            vec![
                (
                    "/home/bob".into(),
                    ndn_mgmt::MembershipRelation::Member,
                    true
                ),
                (
                    "/work/acme".into(),
                    ndn_mgmt::MembershipRelation::Member,
                    false
                ),
            ]
        );

        // Each certificate renews at its own namespace's CA.
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let renewed = crate::renewal::renew_now(&admin).await.unwrap();
        let mut states: Vec<(String, ndn_mgmt::RenewalState)> =
            renewed.into_iter().map(|r| (r.key, r.state)).collect();
        states.sort_by(|x, y| x.0.cmp(&y.0));
        assert_eq!(
            states,
            vec![
                (a_key.to_string(), ndn_mgmt::RenewalState::Renewed),
                (c_key.to_string(), ndn_mgmt::RenewalState::Renewed),
            ]
        );

        // An admin's approval in C lands later; A is untouched.
        let pib = FilePib::open(device.path(), crate::keeper::process()).unwrap();
        let a_cert = pib.get_issued_cert(&a_key).unwrap();
        let EnrollOutcome::Pending(pending) = enroll(
            &admin,
            EnrollRequest {
                link_uri: TrustEnvelope::Anchor {
                    namespace: Some(c.to_string()),
                    fingerprint: Some(fingerprints[1]),
                    version: None,
                    context_data: None,
                    context_content: None,
                }
                .to_uri(),
                identity: "/work/acme/admin/laptop".parse().unwrap(),
                force: true,
            },
        )
        .await
        .unwrap() else {
            panic!("an admin certificate waits for an admin's approval")
        };
        let cancel = CancellationToken::new();
        spawn_status_watch(Arc::clone(&admin), cancel.clone(), &TaskTracker::new());
        tokio::time::sleep(Duration::from_millis(500)).await;
        approvals[1]
            .decide_locally(
                &pending.code,
                ndn_cert::Decision::Approve,
                "uid 1000 (alice)",
            )
            .unwrap();
        let OutgoingState::Issued { .. } =
            resolved(&admin, &pending.request, Duration::from_secs(3))
                .await
                .state
        else {
            panic!("approved: issued")
        };
        assert_eq!(identity.current().0, a_key, "the node signer is unchanged");
        assert_eq!(
            key_for("/home/bob/shared/notes"),
            a_key,
            "A's key is unchanged"
        );
        assert_eq!(
            pib.get_issued_cert(&a_key).unwrap(),
            a_cert,
            "A's certificate is unchanged"
        );
        assert_eq!(
            pib.get_default_identity().unwrap(),
            Some("/home/bob/member/laptop".parse().unwrap())
        );
        cancel.cancel();
        shutdown.shutdown().await;
    }

    /// Each trust change is told once, as it happens — by the CA (a request
    /// opened, decided) and by the node (enrolled, renewed, a request ended)
    /// — with identifiers and states only: never the verification code, the
    /// invite token, the requester's device, a denial's reason or who
    /// decided.
    #[tokio::test]
    async fn trust_events_tell_each_change_by_identifier_and_state_only() {
        use ndn_cert::report::{Decision, EnrollmentEnd, MembershipChange};
        use ndn_mgmt::TrustEvent;
        let at_once = Duration::from_secs(3);
        let (root_dev, device) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let node = node(root_dev.path(), device.path(), &["member-m1"]).await;
        // What was told since the last call, once the node's events reached
        // the record.
        let take = || async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            node.events.take()
        };
        // A membership change's kind, key and request.
        let membership = |event: &TrustEvent| match event {
            TrustEvent::MembershipChanged(m) if m.namespace == "/home/bob" => {
                Some((m.change, m.key.clone(), m.request.clone()))
            }
            _ => None,
        };
        let mut told = Vec::new();

        let EnrollOutcome::Enrolled(member) = enroll(
            &node.admin,
            request(&node, "member", "member-m1", "laptop", false),
        )
        .await
        .expect("enrolls") else {
            panic!("an invite enrolls at once")
        };
        let events = take().await;
        assert_eq!(
            events.iter().map(membership).collect::<Vec<_>>(),
            [Some((
                MembershipChange::Enrolled,
                Some(member.key.clone()),
                None
            ))],
            "{events:?}"
        );
        told.extend(events);

        crate::renewal::renew_now(&node.admin)
            .await
            .expect("renews");
        let events = take().await;
        assert_eq!(
            events.iter().map(membership).collect::<Vec<_>>(),
            [Some((
                MembershipChange::Renewed,
                Some(member.key.clone()),
                None
            ))],
            "{events:?}"
        );
        told.extend(events);

        let admin = Arc::new(node.admin);
        let cancel = CancellationToken::new();
        spawn_status_watch(Arc::clone(&admin), cancel.clone(), &TaskTracker::new());
        let mut codes = Vec::new();
        for (role, name, decision) in [
            ("admin", "tablet", ndn_cert::Decision::Approve),
            (
                "node",
                "relay",
                ndn_cert::Decision::Deny {
                    reason: "not my relay".into(),
                },
            ),
        ] {
            let EnrollOutcome::Pending(pending) =
                enroll(&admin, approval_request(node.fingerprint, role, name, true))
                    .await
                    .expect("the request is made")
            else {
                panic!("{role} waits for an admin's approval")
            };
            codes.push(pending.code.clone());
            let approve = decision == ndn_cert::Decision::Approve;
            node.approvals
                .decide_locally(&pending.request, decision, "uid 1000 (alice)")
                .unwrap();
            resolved(&admin, &pending.request, at_once).await;
            let events = take().await;
            let identity = format!("/home/bob/{role}/{name}");
            assert_eq!(
                events[..2],
                [
                    TrustEvent::ApprovalRequested {
                        ca: "/home/bob".into(),
                        request: pending.request.clone(),
                        role: Some(role.into()),
                    },
                    TrustEvent::ApprovalDecided {
                        ca: "/home/bob".into(),
                        request: pending.request.clone(),
                        decision: if approve {
                            Decision::Approved
                        } else {
                            Decision::Denied
                        },
                    },
                ],
                "{events:?}"
            );
            if approve {
                match &events[2..] {
                    [TrustEvent::MembershipChanged(m)] => assert_eq!(
                        (
                            m.namespace.as_str(),
                            m.change,
                            m.key.as_ref().is_some_and(|k| k.starts_with(&identity)),
                            m.request.as_deref()
                        ),
                        (
                            "/home/bob",
                            MembershipChange::Enrolled,
                            true,
                            Some(pending.request.as_str())
                        )
                    ),
                    other => panic!("{other:?}"),
                }
            } else {
                assert_eq!(
                    events[2..],
                    [TrustEvent::EnrollmentEnded {
                        namespace: "/home/bob".into(),
                        identity,
                        request: pending.request.clone(),
                        state: EnrollmentEnd::Denied,
                    }],
                    "{events:?}"
                );
            }
            told.extend(events);
        }

        for event in &told {
            let json = serde_json::to_string(event).unwrap();
            let mut never = vec![
                "member-m1".to_owned(),
                "not my relay".into(),
                "alice".into(),
            ];
            for code in &codes {
                never.push(code.clone());
                never.push(code.replace(' ', ""));
            }
            if matches!(
                event,
                TrustEvent::ApprovalRequested { .. } | TrustEvent::ApprovalDecided { .. }
            ) {
                never.extend(["tablet".into(), "relay".into(), "KEY".into()]);
            }
            for secret in &never {
                assert!(!json.contains(secret.as_str()), "{json} carries {secret:?}");
            }
        }
        cancel.cancel();
        node.shutdown.shutdown().await;
    }
}
