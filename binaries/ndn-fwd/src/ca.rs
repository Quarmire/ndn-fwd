//! Embedded NDNCERT CAs (`[ca]`, or one `[[ca]]` table per CA), run through
//! [`ndn_namespace::ca_host`]. Each serves `/<prefix>/CA/{INFO,NEW,
//! CHALLENGE/<id>}` and cert-fetch for the certs it issued through its own
//! in-process face; a device that is the root of several trusted prefixes
//! runs the CA of each.
//!
//! By default a CA signs with the identity `identity` of its entry loaded
//! from the node's PIB: the `/<ns>/CA` key plus its certificate
//! `ca-cert.data` (issued by the namespace root) in the CA's directory
//! ([`ndn_cert::ca_dir_of`]: `<pib_path>/ca/<hex of the namespace URI>/`, or
//! `<pib_path>/ca/` for the CA a PIB from before several CAs holds), both
//! written by `ndn-fwd init --namespace <ns>`. Issued certs therefore chain
//! to the same root across restarts, and the issued certs, revocations and
//! invites (with a hash of their token, never the token) persist in that
//! directory ([`ndn_cert::FileCaStore`]), so an invite made before a restart is still
//! redeemable after it and one redeemed stays spent. `ephemeral = true`
//! mints a throwaway self-signed key at every start instead (demo only,
//! warned; nothing persists).
//!
//! A PIB-backed CA identity `/<ns>/CA` serves the namespace `/<ns>`:
//! issuance follows the role layout ([`ndn_cert::RolePolicy`]) — device keys
//! `/<ns>/<role>/<device>/KEY/…` only; the roles the namespace's trust
//! context certifies on an admin's approval (its enrollment hint; a new
//! namespace's: `admin`, `node` and `member`, each also needing an invite;
//! [`ndn_cert::ApprovalPolicy`]) need one, invites alone admit the others
//! (guests). Every CA offers the `token` challenge over its invites
//! ([`ndn_cert::CaInvites`]): a trust administrator makes them at runtime through the
//! management verbs `ca/invite-create|list|withdraw` (`ndn-fwd-tokens`), each
//! scoped to `/<ns>/<role>`, so it cannot certify any other role. Each role's
//! certificates last its `[ca] cert_validity_days`, and a device holding a
//! current certificate of a role in `[ca] renewable_roles` renews it without
//! an invite (the CA's built-in `renewal` challenge; [`ndn_cert::renewal`]) —
//! also a certificate an earlier CA of the same identity issued (the CA of a
//! root device replaced through a recovery kit) when it chains to the
//! namespace root under the node's trust contexts; the CA then serves that
//! earlier CA's certificate.
//!
//! Enrollment by an admin's approval ([`ndn_cert::approval`]): the
//! `device-approval` challenge — offered by a namespace CA whether listed or
//! not — keeps one durable record per requesting key in an
//! [`ndn_cert::ApprovalStore`] persisted under `approvals/` of the CA's directory, so a pending
//! request survives a restart of the CA. The same store backs the mgmt `ca
//! list-approvals / approve / deny` verbs (the CA host's local operator) and
//! `/<prefix>/CA/APPROVAL` + `/<prefix>/CA/PENDING` (an admin device's signed
//! decisions, validated under the node's trust contexts). The policy is the
//! one the namespace's trust context advertises: `[ca] approval_roles` /
//! `approval_requires_invite`, when set, must agree with it, or the CA
//! refuses to start.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use ndn_cert::EmailSender;
use ndn_config::CaTomlConfig;
use ndn_namespace::ca_host::PreparedCa;
use ndn_namespace::{PibContextStore, TrustRefusal};
use ndn_security::Validator;

/// Prepare every enabled CA of `cas`, in config order, from the PIB at
/// `pib_root` (`[security] pib_path`), checked against the trust contexts
/// stored there. An error names the CA it is about.
pub(crate) async fn prepare_all(cas: &[CaTomlConfig], pib_root: &Path) -> Result<Vec<PreparedCa>> {
    let contexts = PibContextStore::new(pib_root);
    let mut prepared = Vec::new();
    for cfg in cas.iter().filter(|c| c.enabled) {
        let about = || format!("the CA {} ({})", cfg.identity, cfg.prefix);
        let host = cfg
            .host_config(pib_root, &make_email_sender)
            .map_err(|r| refused(&r))
            .with_context(about)?;
        prepared.push(
            PreparedCa::prepare(
                host,
                Arc::new(contexts.clone()),
                None,
                crate::keeper::process(),
            )
            .await
            .map_err(|r| refused(&r))
            .with_context(about)?,
        );
    }
    Ok(prepared)
}

/// A CA's refusal to prepare or start, in this daemon's words.
pub(crate) fn refused(refusal: &TrustRefusal) -> anyhow::Error {
    anyhow::anyhow!(crate::context_adopt::render_refusal(refusal))
}

/// Add the CA's trust anchor (namespace root, or the ephemeral CA's self-signed
/// cert) as a `/localhop` trust anchor and, for in-process operation, share
/// the CA's `Arc<CertCache>` with the validator so newly-issued certs are
/// visible without a fetch over NDN. When `existing` is `Some`, its cache is
/// preserved; the anchor and the CA cert (the chain's middle link) are added.
pub(crate) fn install_localhop_anchor(
    prepared: &PreparedCa,
    existing: Option<Arc<Validator>>,
) -> Result<Arc<Validator>> {
    let validator = match existing {
        Some(v) => {
            if let Some(ca_cert) = prepared.certificate() {
                v.cert_cache().insert(ca_cert);
            }
            v
        }
        None => Arc::new(Validator::with_chain(
            ndn_security::TrustSchema::accept_all(),
            prepared.cert_cache(),
            Arc::new(dashmap::DashMap::new()),
            None,
            10,
        )),
    };
    let anchor = prepared.anchor();
    if !validator.add_trust_anchor(anchor.clone()) {
        bail!("[ca] anchor {} is expired or not yet valid", anchor.name);
    }
    tracing::info!(
        target: "ca",
        anchor = %anchor.name,
        "installed CA trust anchor as /localhop trust anchor"
    );
    Ok(validator)
}

/// Pick the EmailSender for the `email` challenge. With `log_only`, no `host`,
/// or the `smtp` feature disabled, falls back to [`ndn_identity::LoggingEmailSender`]
/// (the code is logged, not delivered). With a real relay configured and the
/// `smtp` feature on, returns the SMTP sender.
fn make_email_sender(smtp: Option<&ndn_config::SmtpConfig>) -> Arc<dyn EmailSender> {
    let wants_real = smtp.is_some_and(|s| !s.log_only && !s.host.is_empty());
    if !wants_real {
        return Arc::new(ndn_identity::LoggingEmailSender);
    }
    #[cfg(feature = "smtp")]
    {
        Arc::new(crate::smtp_email::SmtpEmailSender::new(
            smtp.expect("checked"),
        ))
    }
    #[cfg(not(feature = "smtp"))]
    {
        tracing::warn!(
            target: "ca",
            "email challenge configured with a real SMTP relay but the `smtp` feature is off; \
             logging codes instead. Rebuild ndn-fwd with --features smtp to deliver email.",
        );
        Arc::new(ndn_identity::LoggingEmailSender)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ndn_cert::ApprovalStore;
    use ndn_cert::approval::DEVICE_APPROVAL;
    use ndn_engine::{EngineBuilder, EngineConfig};
    use ndn_face::local::InProcFace;
    use ndn_identity::NdncertClient;
    use ndn_mgmt::ApprovalMgmtBackend;
    use ndn_security::{Ed25519Signer, FilePib, SecurityManager, Signer};
    use ndn_transport::FaceId;
    use tokio_util::sync::CancellationToken;

    use super::*;

    /// Decide the first pending request (for a name under
    /// `/home/bob/admin/tablet`) by its verification code through the mgmt
    /// backend the forwarder registers, as the CA host's local operator; the
    /// record names them.
    fn resolve_via_mgmt(store: ApprovalStore, approve: bool) -> tokio::task::JoinHandle<()> {
        let mgmt: Arc<dyn ApprovalMgmtBackend> = Arc::new(store);
        tokio::spawn(async move {
            loop {
                let rows = mgmt.list().await.expect("the CA lists its requests");
                if let Some(req) = rows.rows.into_iter().find(|r| r.state == "pending") {
                    assert!(req.key_name.starts_with("/home/bob/admin/tablet/"));
                    let decision = if approve {
                        ndn_cert::Decision::Approve
                    } else {
                        ndn_cert::Decision::Deny {
                            reason: "not my device".into(),
                        }
                    };
                    let row = mgmt
                        .decide(req.code.clone(), decision, "uid 1000 (alice)".into())
                        .await
                        .expect("a pending request is decided");
                    assert_eq!(
                        row.approver,
                        "the CA host's local operator uid 1000 (alice)"
                    );
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    }

    /// Run the `/home/bob` CA of a PIB provisioned as `ndn-fwd init` does,
    /// prepared and started as `main` does, request an admin certificate for
    /// `/home/bob/admin/tablet` by `device-approval` over its NDN face and
    /// decide it through the mgmt backend. Returns the enrollment's outcome
    /// and the CA's approval store.
    async fn admin_request_decided_via_mgmt(
        approve: bool,
    ) -> (
        std::result::Result<ndn_packet::Data, ndn_cert::CertError>,
        ApprovalStore,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let pib = FilePib::create(dir.path(), None, ndn_security::KeyStore::File).unwrap();
        let ns: ndn_packet::Name = "/home/bob".parse().unwrap();
        // An admin asks without an invite: the policy from before members
        // were confirmed (approval needs no invite).
        crate::enroll::tests::init_by_invite(&pib, &ns).await;
        let cfg = CaTomlConfig {
            enabled: true,
            prefix: "/home/bob".into(),
            identity: "/home/bob/CA".into(),
            ..CaTomlConfig::default()
        };
        let prepared = prepare_all(std::slice::from_ref(&cfg), dir.path())
            .await
            .expect("CA prepares")
            .remove(0);
        let (client_face, client_handle) = InProcFace::new(FaceId(10), 64);
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .security_profile(ndn_security::SecurityProfile::Disabled)
            .security(Arc::new(SecurityManager::new()))
            .face(client_face)
            .build()
            .await
            .expect("engine builds");
        let host = prepared
            .start(&engine, CancellationToken::new())
            .expect("CA starts");
        let store = host
            .approvals()
            .cloned()
            .expect("a namespace CA offers device-approval");
        let approver = resolve_via_mgmt(store.clone(), approve);

        let mut client = NdncertClient::new(
            ndn_app::Consumer::from_handle(client_handle),
            host.prefix().clone(),
        );
        let signer: Arc<dyn Signer> = Arc::new(Ed25519Signer::from_seed(
            &[7; 32],
            "/home/bob/admin/tablet/KEY/k1".parse().unwrap(),
        ));
        let result = async {
            let cert_name = ndn_cert::client::enroll(
                &mut client,
                &ns,
                signer,
                86_400,
                DEVICE_APPROVAL,
                |r| async move {
                    if r.round > 0 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    Ok((r.round < 250).then(serde_json::Map::new))
                },
            )
            .await?;
            ndn_cert::client::fetch_issued_cert(&mut client, &cert_name).await
        }
        .await;
        approver.await.unwrap();
        host.stop().await;
        drop(client);
        drop(engine);
        shutdown.shutdown().await;
        (result, store)
    }

    #[tokio::test]
    async fn device_approval_approved_via_mgmt_completes_enrollment() {
        let (result, store) = admin_request_decided_via_mgmt(true).await;
        let issued = result.expect("approved request enrolls");
        assert!(
            issued
                .name
                .to_string()
                .starts_with("/home/bob/admin/tablet")
        );
        assert!(store.pending().is_empty());
        assert_eq!(store.records()[0].state.as_str(), "approved");
    }

    #[tokio::test]
    async fn device_approval_denied_via_mgmt_fails_enrollment() {
        let (result, store) = admin_request_decided_via_mgmt(false).await;
        assert!(
            result.is_err(),
            "denied request must not enroll: {result:?}"
        );
        assert_eq!(store.records()[0].state.as_str(), "denied");
    }
}
