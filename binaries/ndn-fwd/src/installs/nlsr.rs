//! NLSR install adapter. [`prepare`] runs the async pre-build (UDP
//! neighbour binds) and returns an installer that allocates Hello / Sync
//! / LSA `InProcFace` pairs, builds the runtime `NlsrProtocol`, and
//! queues the three Producer `serve` tasks plus their FIB writes.

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ndn_engine::{EngineBuilder, InstallableProtocol, PostBuildQueue, RoutingProtocol};
use ndn_face::local::InProcFace;
use ndn_packet::Name;
use ndn_routing::NlsrSecurity;
use ndn_routing::nlsr::{RouterKey, Verifier, may_certify};
use ndn_security::cert_name::key_name_of;
use ndn_security::{Certificate, FilePib, Keyring};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use crate::parse_name;

pub struct NlsrInstaller {
    cfg: ndn_routing::NlsrConfig,
    own_router: Name,
    security: Security,
    /// One pre-bound UDP face per neighbour; transports are already
    /// staged on the builder.
    neighbour_face_ids: Vec<(Name, FaceId)>,
}

impl NlsrInstaller {
    /// The certificates to serve so that neighbours can verify this router.
    pub fn certificates(&self) -> Vec<Bytes> {
        self.security.certificates.clone()
    }
}

/// Opens one UDP face per configured neighbour and stages it on the
/// builder. Returns `None` if NLSR is disabled; an error if the network or
/// router name is malformed, or if NLSR is to verify what it receives
/// (`permissive_validation = false`) and the PIB at `pib_path` lacks the key
/// or the anchor for it. A neighbour or advertised prefix with a malformed
/// name is skipped with an error log. `keyring` holds the anchors the
/// forwarder itself validates Data against.
pub async fn prepare(
    fwd_config: &ndn_config::ForwarderConfig,
    pib_path: &Path,
    keyring: &Keyring,
    builder: &mut EngineBuilder,
) -> anyhow::Result<Option<NlsrInstaller>> {
    if !fwd_config.routing.nlsr.enabled {
        return Ok(None);
    }
    let nlsr_toml = &fwd_config.routing.nlsr;
    let network = parse_name(&nlsr_toml.network)
        .map_err(|e| e.context("[routing.nlsr].network is not a valid NDN name"))?;
    let own_router = parse_name(&nlsr_toml.router)
        .map_err(|e| e.context("[routing.nlsr].router is not a valid NDN name"))?;
    let lsa_prefix = ndn_routing::NlsrConfig::default_lsa_prefix(&network);
    let sync_prefix = ndn_routing::NlsrConfig::default_sync_prefix(&network);
    // Neighbours whose name is malformed are dropped from both the NLSR
    // adjacency config and the UDP face setup below.
    let named_neighbors: Vec<(Name, &ndn_config::NlsrNeighborConfig)> = nlsr_toml
        .neighbors
        .iter()
        .filter_map(|n| match parse_name(&n.name) {
            Ok(name) => Some((name, n)),
            Err(e) => {
                tracing::error!(target: "routing.nlsr", neighbor = %n.name, error = %e, "NLSR: skipping neighbour with invalid name");
                None
            }
        })
        .collect();
    let neighbors = named_neighbors
        .iter()
        .map(|(name, n)| ndn_routing::NeighborConfig {
            name: name.clone(),
            face_uri: n.face_uri.clone(),
            link_cost: n.link_cost,
        })
        .collect();
    let name_prefixes: Vec<Name> = nlsr_toml
        .name_prefixes
        .iter()
        .filter_map(|s| match parse_name(s) {
            Ok(name) => Some(name),
            Err(e) => {
                tracing::error!(target: "routing.nlsr", prefix = %s, error = %e, "NLSR: not advertising invalid name prefix");
                None
            }
        })
        .collect();
    let cfg = ndn_routing::NlsrConfig {
        own_router: own_router.clone(),
        network,
        lsa_prefix,
        sync_prefix,
        neighbors,
        name_prefixes,
        lsa_refresh_secs: nlsr_toml.lsa_refresh_secs,
        adj_lsa_build_interval_secs: nlsr_toml.adj_lsa_build_interval_secs,
        routing_calc_interval_secs: nlsr_toml.routing_calc_interval_secs,
        hello_interval_secs: nlsr_toml.hello_interval_secs,
        hello_retries: nlsr_toml.hello_retries,
        hello_timeout_secs: nlsr_toml.hello_timeout_secs,
        sync_interest_lifetime_ms: nlsr_toml.sync_interest_lifetime_ms,
        max_faces_per_prefix: nlsr_toml.max_faces_per_prefix,
    };

    let security = load_security(fwd_config, &own_router, pib_path, keyring).await?;

    let mut neighbour_face_ids: Vec<(Name, FaceId)> = Vec::new();
    for (neighbour_name, n) in named_neighbors {
        let uri = &n.face_uri;
        let addr_str = uri
            .strip_prefix("udp4://")
            .or_else(|| uri.strip_prefix("udp://"))
            .unwrap_or(uri);
        let peer: std::net::SocketAddr = match addr_str.parse() {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(target: "routing.nlsr", uri=%uri, error=%e, "NLSR: skipping neighbour with unparseable URI");
                continue;
            }
        };
        let local = super::neighbour_bind(&fwd_config.faces, peer);
        let face_id = builder.alloc_face_id();
        match ndn_face::net::UdpFace::bind(local, peer, face_id).await {
            Ok(face) => {
                builder.add_face(face);
                neighbour_face_ids.push((neighbour_name.clone(), face_id));
                tracing::info!(
                    target: "routing.nlsr",
                    neighbor = %neighbour_name,
                    remote = %peer,
                    neighbor_face = face_id.0,
                    "NLSR neighbour UDP face created",
                );
            }
            Err(e) => {
                tracing::warn!(target: "routing.nlsr", remote=%peer, error=%e, "NLSR: failed to open neighbour UDP face");
            }
        }
    }

    Ok(Some(NlsrInstaller {
        cfg,
        own_router,
        security,
        neighbour_face_ids,
    }))
}

/// What `[routing.nlsr]` makes of the PIB at `pib_path`.
struct Security {
    nlsr: Arc<NlsrSecurity>,
    /// The certificates a neighbour needs to verify this router: its NLSR
    /// key's and what the PIB holds above it.
    certificates: Vec<Bytes>,
}

/// The router's key and the anchors, from the PIB the node uses. An error,
/// which keeps the daemon from starting, when verification is on and either
/// is missing: NLSR would refuse every neighbour, or every neighbour it.
async fn load_security(
    config: &ndn_config::ForwarderConfig,
    router: &Name,
    pib_path: &Path,
    keyring: &Keyring,
) -> anyhow::Result<Security> {
    let refuse = |why: anyhow::Error| {
        anyhow::anyhow!(
            "NLSR is to verify the hellos and LSAs it receives, and cannot: {why:#}. The PIB at \
             {pib} must hold an ECDSA P-256 key of the router {router} with a certificate (make \
             one with `ndn-sec --pib {pib} keygen --type ecdsa {router}`, have it certified, and \
             `ndn-sec --pib {pib} install <certificate>`) and the network's trust anchor \
             (`ndn-sec --pib {pib} install --anchor <certificate>`). To run NLSR without \
             verifying anything, so that anyone who can reach this router can change its \
             routes, set [routing.nlsr] permissive_validation = true",
            pib = pib_path.display(),
        )
    };
    let pib = FilePib::open(pib_path, crate::keeper::process());
    let key = match &pib {
        Ok(pib) => router_key(pib, router).await,
        Err(e) => Err(anyhow::anyhow!("the PIB does not open: {e}")),
    };
    let mut certificates = match &pib {
        Ok(pib) => crate::own_certs::stored_certificates(pib),
        Err(_) => Vec::new(),
    };
    let nlsr = if config.routing.nlsr.permissive_validation {
        let key = key
            .inspect_err(|e| {
                tracing::warn!(
                    target: "routing.nlsr",
                    "NLSR sends unsigned hellos and LSAs, which a router that verifies refuses: {e:#}"
                );
            })
            .ok()
            .map(|(key, _)| key);
        NlsrSecurity::Unverified { key }
    } else {
        let (key, certificate) = key.map_err(refuse)?;
        let anchors: Vec<Certificate> = pib
            .and_then(|pib| pib.trust_anchors())
            .map_err(|e| refuse(e.into()))?
            .into_iter()
            // The router's own key as an anchor verifies no other router.
            .filter(|a| !is_key_of(&a.key_name(), router))
            .collect();
        if let Some(why) = broken_chain(&certificates, &certificate, &anchors) {
            tracing::warn!(
                target: "routing.nlsr",
                "NLSR: other routers may refuse this one: {why}"
            );
        }
        let sec = &config.security;
        if sec.validator_enabled
            && matches!(sec.profile.as_str(), "default" | "")
            && !anchors.iter().any(|a| keyring.is_anchor(&a.name))
        {
            tracing::warn!(
                target: "routing.nlsr",
                "NLSR: this forwarder validates Data itself ([security] profile = \"default\") \
                 against anchors that are none of NLSR's, so no hello or LSA will reach NLSR: \
                 the PIB's anchors are the forwarder's too once [security] identity names an \
                 identity of it, such as {router}"
            );
        }
        let verifier = Verifier::new(anchors).map_err(|e| {
            refuse(anyhow::Error::from(e).context("the PIB holds no usable anchor"))
        })?;
        NlsrSecurity::Verified { key, verifier }
    };
    certificates.extend(nlsr.certificate());
    Ok(Security {
        nlsr: Arc::new(nlsr),
        certificates,
    })
}

/// This start's NLSR key, certified by the router's, and the certificate of
/// the router's key that vouches for it: the newest valid one somebody else
/// issued, else the self-signed one (for a router that is itself an anchor).
async fn router_key(pib: &FilePib, router: &Name) -> anyhow::Result<(RouterKey, Certificate)> {
    let key = pib
        .default_key(router)?
        .ok_or_else(|| anyhow::anyhow!("no key of {router} is in the PIB"))?;
    let certificate = pib
        .valid_cert_wires(&key)?
        .into_iter()
        .filter_map(|wire| Certificate::decode(&ndn_packet::Data::decode(wire).ok()?).ok())
        .max_by_key(|c| {
            let issued = c.issuer.as_deref().is_some_and(|i| key_name_of(i) != key);
            (issued, c.valid_from, Arc::clone(&c.name))
        })
        .ok_or_else(|| anyhow::anyhow!("the key {key} has no certificate valid now"))?;
    let signer = pib.get_signer(&key)?;
    let issued = RouterKey::issue(router, signer, &certificate).await?;
    Ok((issued, certificate))
}

fn is_key_of(key: &Name, identity: &Name) -> bool {
    key.len() == identity.len() + 2 && key.has_prefix(identity)
}

/// Why a router that trusts `anchors` would refuse this one, whose key has
/// `certificate`, going by the certificates it serves, if it would. Another
/// router may still serve what is missing here, or hold other anchors.
fn broken_chain(
    served: &[Bytes],
    certificate: &Certificate,
    anchors: &[Certificate],
) -> Option<String> {
    let served: Vec<Certificate> = served
        .iter()
        .filter_map(|wire| Certificate::decode(&ndn_packet::Data::decode(wire.clone()).ok()?).ok())
        .collect();
    let mut cert = certificate;
    for _ in 0..=served.len() {
        let issuer = cert.issuer.as_deref()?;
        let issuer_key = key_name_of(issuer);
        if issuer_key == cert.key_name() {
            return Some(format!("{} is self-signed", cert.name));
        }
        if !may_certify(&cert.name, issuer) {
            return Some(format!(
                "by NLSR's rules {issuer} may not certify {} (a `%C1.Router` is certified by a \
                 `%C1.Operator` of its site, anything else by a name above it)",
                cert.name
            ));
        }
        if anchors.iter().any(|a| a.key_name() == issuer_key) {
            return None;
        }
        let Some(next) = served.iter().find(|c| c.key_name() == issuer_key) else {
            return Some(format!(
                "the certificate of {issuer_key}, which certified {}, is neither an anchor nor in \
                 the PIB (`ndn-sec install <certificate>`)",
                cert.name
            ));
        };
        cert = next;
    }
    Some("its certificates certify each other in a circle".to_owned())
}

impl InstallableProtocol for NlsrInstaller {
    fn install(self: Arc<Self>, builder: &mut EngineBuilder, post_build: &mut PostBuildQueue) {
        // Consumer faces whose Interests carry an NDNLPv2 NextHopFaceId
        // (Hello, PSync, and LSA and certificate fetches pin each Interest to
        // a neighbour face). The forwarder honours NextHopFaceId only from
        // faces that opted into LocalFields (the FaceUpdateCommand contract
        // NLSR-over-NFD relies on); enable it post-build on exactly these
        // local consumer faces.
        let mut local_fields_face_ids = Vec::new();
        let mut hello_neighbor_handles = Vec::with_capacity(self.neighbour_face_ids.len());
        for (neighbour_name, _) in &self.neighbour_face_ids {
            let hello_consumer_id = builder.alloc_face_id();
            let (hf, hh) = InProcFace::new(hello_consumer_id, 64);
            builder.add_face(hf);
            local_fields_face_ids.push(hello_consumer_id);
            hello_neighbor_handles.push((neighbour_name.clone(), hh));
            tracing::info!(
                target: "routing.nlsr",
                neighbor = %neighbour_name,
                hello_face = hello_consumer_id.0,
                "NLSR Hello consumer face allocated",
            );
        }

        let sync_consumer_id = builder.alloc_face_id();
        let (sync_face, sync_handle) = InProcFace::new(sync_consumer_id, 256);
        builder.add_face(sync_face);
        local_fields_face_ids.push(sync_consumer_id);

        let fetch_consumer_id = builder.alloc_face_id();
        let (fetch_face, fetch_handle) = InProcFace::new(fetch_consumer_id, 256);
        builder.add_face(fetch_face);
        local_fields_face_ids.push(fetch_consumer_id);

        let hello_producer_id = builder.alloc_face_id();
        let (hp_face, hello_producer_handle) = InProcFace::new(hello_producer_id, 64);
        builder.add_face(hp_face);

        let sync_producer_id = builder.alloc_face_id();
        let (sp_face, sync_producer_handle) = InProcFace::new(sync_producer_id, 256);
        builder.add_face(sp_face);

        let lsa_producer_id = builder.alloc_face_id();
        let (lp_face, lsa_producer_handle) = InProcFace::new(lsa_producer_id, 256);
        builder.add_face(lp_face);

        // A forwarder that validates Data refuses LSAs and signed sync
        // state, whose names are not under their signers', unless told how
        // they are signed.
        for rule in self.cfg.schema_rules() {
            builder.add_schema_rule(rule);
        }

        let io = ndn_routing::nlsr::NlsrIo {
            neighbor_face_ids: self.neighbour_face_ids.clone(),
            hello_neighbor_handles,
            sync_handle,
            fetch_handle,
        };
        let nlsr = ndn_routing::NlsrProtocol::with_io(
            self.cfg.clone(),
            Arc::clone(&self.security.nlsr),
            io,
        );

        builder
            .register_routing_protocol(Arc::clone(&nlsr) as Arc<dyn ndn_engine::RoutingProtocol>);
        tracing::info!(target: "routing.nlsr", router = %self.own_router, "NLSR routing protocol enabled");

        // Status bridge at `/localhost/nlsr/status` reuses the ndnd-shape
        // `Status` TLV so `ndnd dvc status` parses either NLSR or DV.
        // NLSR counters map: `nLsdbEntries` → `n_rib_entries`,
        // `nRoutingEntries` → `n_fib_entries`, `nNeighbors` →
        // `n_neighbors`.
        let nlsr_for_status = Arc::clone(&nlsr);
        let status_prefix: Name = "/localhost/nlsr/status".parse().expect("static prefix");
        ndn_mgmt::mount_routing_status(builder, post_build, status_prefix, move || {
            build_nlsr_status_tlv(&nlsr_for_status)
        });

        let hello_fib_prefix = self
            .own_router
            .clone()
            .append(b"nlsr" as &[u8])
            .append(b"INFO" as &[u8]);
        let sync_fib_prefix = self.cfg.sync_prefix.clone();
        let lsa_fib_prefix = self.cfg.lsa_prefix.clone();

        post_build.add_fib_entry(hello_fib_prefix.clone(), hello_producer_id, 0);
        post_build.add_fib_entry(sync_fib_prefix.clone(), sync_producer_id, 0);
        post_build.add_fib_entry(lsa_fib_prefix.clone(), lsa_producer_id, 0);

        // Opt the NextHopFaceId-emitting consumer faces into LocalFields so the
        // forwarder honours their pinned Interests (see comment at face alloc).
        post_build.defer(move |engine, _cancel| {
            for face_id in local_fields_face_ids {
                engine.set_local_fields(face_id, true);
            }
        });

        let nlsr_for_hello = Arc::clone(&nlsr);
        let nlsr_for_sync = Arc::clone(&nlsr);
        let nlsr_for_lsa = Arc::clone(&nlsr);

        post_build.defer(move |_engine, cancel| {
            spawn_hello_producer(nlsr_for_hello, hello_producer_handle, cancel.clone());
            spawn_sync_producer(nlsr_for_sync, sync_producer_handle, cancel.clone());
            spawn_lsa_producer(nlsr_for_lsa, lsa_producer_handle, cancel.clone());
            tracing::info!(
                target: "routing.nlsr",
                hello = %hello_fib_prefix,
                sync = %sync_fib_prefix,
                lsa = %lsa_fib_prefix,
                "NLSR: Producer FIB entries installed and producers running",
            );
        });
    }
}

fn spawn_hello_producer(
    nlsr: Arc<ndn_routing::NlsrProtocol>,
    handle: ndn_face::local::InProcHandle,
    cancel: CancellationToken,
) {
    let hello_proto = nlsr.hello_protocol();
    tokio::spawn(async move {
        use ndn_app::Producer;
        let conn = Arc::new(ndn_app::InProcConnection::new(handle)) as Arc<dyn ndn_app::Connection>;
        let producer = Producer::new(conn, Name::root());
        let serve_fut = producer.serve(|interest, responder| {
            let hello = hello_proto.clone();
            async move {
                if let Some(wire) = hello.handle_incoming_interest(&interest.name) {
                    let _ = responder.respond_bytes(wire).await;
                }
            }
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = serve_fut => {}
        }
    });
}

fn spawn_sync_producer(
    nlsr: Arc<ndn_routing::NlsrProtocol>,
    handle: ndn_face::local::InProcHandle,
    cancel: CancellationToken,
) {
    let sync_in_tx = nlsr.sync_inbound_sender();
    tokio::spawn(async move {
        use ndn_app::Producer;
        let conn = Arc::new(ndn_app::InProcConnection::new(handle)) as Arc<dyn ndn_app::Connection>;
        let producer = Producer::new(conn, Name::root());
        let serve_fut = producer.serve(move |interest, responder| {
            let tx = sync_in_tx.clone();
            async move {
                let wire = interest.raw().clone();
                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<bytes::Bytes>();
                if tx
                    .send(ndn_sync::PSyncInbound {
                        bytes: wire,
                        reply: Some(reply_tx),
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                // Cap below PSync's 1s Interest lifetime so callbacks
                // don't pile up for Interests the peer has already
                // abandoned.
                if let Ok(Ok(data_wire)) =
                    tokio::time::timeout(std::time::Duration::from_millis(900), reply_rx).await
                {
                    let _ = responder.respond_bytes(data_wire).await;
                }
            }
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = serve_fut => {}
        }
    });
}

fn spawn_lsa_producer(
    nlsr: Arc<ndn_routing::NlsrProtocol>,
    handle: ndn_face::local::InProcHandle,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        use ndn_app::Producer;
        let conn = Arc::new(ndn_app::InProcConnection::new(handle)) as Arc<dyn ndn_app::Connection>;
        let producer = Producer::new(conn, Name::root());
        let serve_fut = producer.serve(move |interest, responder| {
            let nlsr = Arc::clone(&nlsr);
            let wire = interest.raw().clone();
            async move {
                if let Some(data_wire) = nlsr.handle_lsa_interest(wire) {
                    let _ = responder.respond_bytes(data_wire).await;
                }
            }
        });
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {}
            _ = serve_fut => {}
        }
    });
}

/// Encode NLSR status as the ndnd-shape DV `Status` TLV so `dvc status`
/// parses either protocol.
fn build_nlsr_status_tlv(nlsr: &ndn_routing::NlsrProtocol) -> bytes::Bytes {
    use ndn_routing::protocols::dv::tlv::Status;
    let snapshot = nlsr.status();
    let network = snapshot.network.clone().unwrap_or_else(Name::root);
    let router = snapshot.router.clone().unwrap_or_else(Name::root);
    let s = Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        network_name: network,
        router_name: router,
        n_rib_entries: snapshot.counters.get("nLsdbEntries").copied().unwrap_or(0),
        n_neighbors: snapshot.counters.get("nNeighbors").copied().unwrap_or(0),
        n_fib_entries: snapshot
            .counters
            .get("nRoutingEntries")
            .copied()
            .unwrap_or(0),
    };
    s.encode_content()
}
