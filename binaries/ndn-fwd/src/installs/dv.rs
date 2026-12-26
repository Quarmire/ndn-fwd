//! ndn-dv install adapter. [`prepare`] runs the async pre-build (keys and
//! schema, UDP neighbour binds) and returns an installer that
//! registers `DvProtocol` on the routing and discovery slots and queues
//! its neighbour seeds. DV installs every route it needs itself: Pfx Sync
//! Interests go to each neighbour face directly, and Prefix Data is fetched
//! over the per-router routes it computes.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use ndn_config::config::{DvTrustTomlConfig, DvTrustedKey};
use ndn_engine::{EngineBuilder, InstallableProtocol, PostBuildQueue, RoutingProtocol};
use ndn_face::local::InProcFace;
use ndn_packet::{Data, Name};
use ndn_routing::protocols::dv::signing::{
    DvTrust, TrustedKey, dv_identity, is_public_key, router_of_key, unsignable,
};
use ndn_security::cert_name::key_name_of;
use ndn_security::{Certificate, FilePib, LvsModel, Signer};
use ndn_transport::FaceId;

use crate::parse_name;

pub struct DvInstaller {
    dv: Arc<ndn_routing::protocols::dv::DvProtocol>,
    fetch_face: FaceId,
    neighbour_seeds: Vec<(Name, FaceId)>,
}

/// Returns `None` if DV is disabled; an error if the network or router name
/// is malformed, or if `[routing.dv.trust]` names no mode or lacks anything
/// the mode needs. A neighbour with a malformed name is skipped with an
/// error log. DV signs with the PIB's key of `<router>/32=DV`, as the
/// reference does, whatever the node identity.
pub async fn prepare(
    fwd_config: &ndn_config::ForwarderConfig,
    pib_path: &Path,
    builder: &mut EngineBuilder,
) -> anyhow::Result<Option<DvInstaller>> {
    if !fwd_config.routing.dv.enabled {
        return Ok(None);
    }
    let dv_toml = &fwd_config.routing.dv;
    let dv_network = parse_name(&dv_toml.network)
        .map_err(|e| e.context("[routing.dv].network is not a valid NDN name"))?;
    let dv_router = parse_name(&dv_toml.router)
        .map_err(|e| e.context("[routing.dv].router is not a valid NDN name"))?;
    let trust = load_trust(&dv_toml.trust, &dv_network, &dv_router, pib_path)?;
    let dv_boot = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut dv_cfg =
        ndn_routing::protocols::dv::DvConfig::new(dv_network.clone(), dv_router.clone(), dv_boot);
    dv_cfg.adv_sync_interval = Duration::from_secs(dv_toml.adv_sync_secs);
    dv_cfg.pfx_sync_interval = Duration::from_secs(dv_toml.pfx_sync_secs);
    dv_cfg.router_dead_interval = Duration::from_secs(dv_toml.router_dead_secs);

    let fetch_id = builder.alloc_face_id();
    let produce_id = builder.alloc_face_id();
    let (fetch_face, fetch_handle) = InProcFace::new(fetch_id, 256);
    let (produce_face, produce_handle) = InProcFace::new(produce_id, 256);
    builder.add_face(fetch_face);
    builder.add_face(produce_face);

    let mut neighbour_seeds: Vec<(Name, FaceId)> = Vec::new();
    for n in &dv_toml.neighbors {
        let neighbour_name = match parse_name(&n.name) {
            Ok(name) => name,
            Err(e) => {
                tracing::error!(target: "routing.dv", neighbor = %n.name, error = %e, "DV: skipping neighbour with invalid name");
                continue;
            }
        };
        let uri = &n.face_uri;
        let addr_str = uri
            .strip_prefix("udp4://")
            .or_else(|| uri.strip_prefix("udp://"))
            .unwrap_or(uri);
        let peer: std::net::SocketAddr = match addr_str.parse() {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(target: "routing.dv", uri=%uri, error=%e, "DV: skipping neighbour with unparseable URI");
                continue;
            }
        };
        let local = super::neighbour_bind(&fwd_config.faces, peer);
        let face_id = builder.alloc_face_id();
        match ndn_face::net::UdpFace::bind(local, peer, face_id).await {
            Ok(face) => {
                builder.add_face(face);
                neighbour_seeds.push((neighbour_name.clone(), face_id));
                tracing::info!(
                    target: "routing.dv",
                    peer = %neighbour_name,
                    remote = %peer,
                    face = face_id.0,
                    "DV neighbour UDP face created",
                );
            }
            Err(e) => {
                tracing::warn!(target: "routing.dv", remote=%peer, error=%e, "DV: failed to open UDP face for neighbour");
            }
        }
    }

    let dv = ndn_routing::protocols::dv::DvProtocol::with_io(
        dv_cfg,
        fetch_handle,
        produce_handle,
        produce_id,
        trust.into(),
    );
    tracing::info!(
        target: "routing.dv",
        router = %dv_router,
        boot = dv_boot,
        neighbours = dv_toml.neighbors.len(),
        "ndn-dv routing protocol enabled",
    );

    Ok(Some(DvInstaller {
        dv,
        fetch_face: fetch_id,
        neighbour_seeds,
    }))
}

/// The choice `[routing.dv.trust] mode` leaves to the operator.
const MODES: &str = "Say whom DV believes: with mode = \"static\" each router by the keys listed \
                     for it ([[routing.dv.trust.trusted_key]]), with mode = \"lvs\" by what an \
                     LVS schema lets those keys sign, with mode = \"insecure\" anyone who can \
                     reach this router, who can then change its routes";

/// What `[routing.dv.trust]` makes of the files it names and the PIB at
/// `pib_path`. An error, which keeps the daemon from starting, names all that
/// is missing: DV would refuse every neighbour, every neighbour it, or it
/// would take anybody's word.
fn load_trust(
    toml: &DvTrustTomlConfig,
    network: &Name,
    router: &Name,
    pib_path: &Path,
) -> anyhow::Result<DvTrust> {
    let pib = FilePib::open(pib_path, crate::keeper::process())
        .map_err(|e| format!("the PIB at {} does not open: {e}", pib_path.display()));
    let own = pib.as_ref().map_err(Clone::clone).and_then(|pib| {
        own_key(pib, router).map_err(|why| {
            format!(
                "this router's signing key: {why} (make one with `ndn-sec --pib {} keygen \
                 {router}/32=DV`)",
                pib_path.display()
            )
        })
    });
    // For routers that verify by certificates, as the reference's do.
    let certificates = pib
        .as_ref()
        .map(crate::own_certs::stored_certificates)
        .unwrap_or_default();

    let mode = match toml.mode.as_deref() {
        Some(mode @ ("static" | "lvs")) => mode,
        Some("insecure") => {
            tracing::warn!(
                target: "routing.dv",
                "DV verifies nothing ([routing.dv.trust] mode = \"insecure\"): anyone who can \
                 reach this router can change its routes"
            );
            let signer = own
                .inspect_err(|why| {
                    tracing::warn!(
                        target: "routing.dv",
                        "DV sends unsigned messages, which a router that verifies refuses: {why}"
                    );
                })
                .ok()
                .map(|own| own.signer);
            return Ok(DvTrust::insecure(signer).serving(certificates));
        }
        Some(other) => anyhow::bail!(
            "[routing.dv.trust] mode = {other:?} is none of \"static\", \"lvs\" and \
             \"insecure\". {MODES}"
        ),
        None => anyhow::bail!("[routing.dv.trust] mode is not set. {MODES}"),
    };

    let mut lacking = Vec::new();
    let mut keys = Vec::new();
    // A router's own key verifies no other: one list may serve them all.
    let own_identity = dv_identity(router);
    let mut listed = false;
    for key in &toml.trusted_keys {
        match trusted_key(key, mode == "static") {
            Ok(key) if key_name_of(&key.name).has_prefix(&own_identity) => {}
            Ok(key) => keys.push(key),
            Err(why) => {
                listed = true;
                lacking.push(format!("the trusted key {}: {why}", key.name));
            }
        }
    }
    if keys.is_empty() && !listed {
        lacking.push(format!(
            "no trusted key of another router is listed: on each router, `ndn-sec --pib <its \
             PIB> certdump <its name>/32=DV -o <file>`; here, for each of them, \
             [[routing.dv.trust.trusted_key]] with name = \"<its name>/32=DV/KEY/<key-id>\" and \
             public_key_file = \"<file>\" (for example router {router}'s key is named \
             {router}/32=DV/KEY/<key-id>)"
        ));
    }
    let schema = (mode == "lvs").then(|| schema(toml.schema_file.as_deref()));
    if let Some(Err(why)) = &schema {
        lacking.push(why.clone());
    }
    match (&own, &schema) {
        (Err(why), _) => lacking.push(why.clone()),
        (Ok(own), Some(Ok(schema))) => {
            if let Some(name) = unsignable(schema, network, router, &own.names) {
                lacking.push(format!(
                    "the schema does not let this router's key {} sign {name}: every other \
                     router would refuse it",
                    own.names[0]
                ));
            }
        }
        _ => {}
    }
    let (Ok(own), [], Ok(schema)) = (own, &lacking[..], schema.transpose()) else {
        anyhow::bail!(
            "DV is to verify what it receives ([routing.dv.trust] mode = {mode:?}), and \
             cannot:\n  - {}\nTo run DV without verifying anything, so that anyone who can reach \
             this router can change its routes, set [routing.dv.trust] mode = \"insecure\"",
            lacking.join("\n  - ")
        );
    };
    tracing::info!(
        target: "routing.dv",
        mode, key = %own.names[0], trusted_keys = keys.len(),
        "DV verifies what it receives"
    );
    Ok(DvTrust::verified(own.signer, keys, schema).serving(certificates))
}

/// The key this router signs with.
struct OwnKey {
    signer: Arc<dyn Signer>,
    /// The key's name, then its certificates'.
    names: Vec<Name>,
}

fn own_key(pib: &FilePib, router: &Name) -> Result<OwnKey, String> {
    let key = pib
        .default_key(&dv_identity(router))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no key of {router}/32=DV is in the PIB"))?;
    let signer = pib.get_signer(&key).map_err(|e| e.to_string())?;
    let certs = pib.certs(&key).map_err(|e| e.to_string())?;
    let mut names = vec![key];
    names.extend(certs.iter().map(|c| (*c.name).clone()));
    Ok(OwnKey { signer, names })
}

/// The key `toml` lists. `for_router`: its name must say which router it
/// speaks for.
fn trusted_key(toml: &DvTrustedKey, for_router: bool) -> Result<TrustedKey, String> {
    let name = parse_name(&toml.name).map_err(|e| e.to_string())?;
    if for_router && router_of_key(&name).is_none() {
        return Err(
            "its name does not say for which router it speaks: a router's DV key is named \
             <router>/32=DV/KEY/<key-id>"
                .to_owned(),
        );
    }
    let path = &toml.public_key_file;
    let content = std::fs::read(path).map_err(|e| format!("{path} cannot be read: {e}"))?;
    let public_key = public_key(&content, &name).map_err(|why| format!("{path} {why}"))?;
    Ok(TrustedKey { name, public_key })
}

/// The public key a trusted key's file holds, bare or in a certificate of
/// the key `name`.
fn public_key(content: &[u8], name: &Name) -> Result<Bytes, String> {
    if is_public_key(content) {
        return Ok(Bytes::copy_from_slice(content));
    }
    let text: Vec<u8> = content
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let wire = base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap_or_else(|_| content.to_vec());
    let certificate = Data::decode(Bytes::from(wire))
        .ok()
        .and_then(|data| Certificate::decode(&data).ok())
        .filter(|cert| is_public_key(&cert.public_key))
        .ok_or(
            "holds no public key: it must be a certificate (`ndn-sec certdump <identity> -o \
             <file>`), a raw Ed25519 key (32 bytes) or a DER SubjectPublicKeyInfo",
        )?;
    if certificate.key_name() != key_name_of(name) {
        return Err(format!(
            "is the certificate {} of another key",
            certificate.name
        ));
    }
    Ok(certificate.public_key)
}

fn schema(path: Option<&str>) -> Result<LvsModel, String> {
    let path = path.ok_or(
        "[routing.dv.trust] schema_file is not set: name the LVS schema (binary) that says what \
         each trusted key may sign; the reference's is ndnd's dv/config/schema.tlv",
    )?;
    let binary = std::fs::read(path).map_err(|e| format!("schema_file {path}: {e}"))?;
    let schema = LvsModel::decode(&binary)
        .map_err(|e| format!("schema_file {path} is no LVS schema: {e}"))?;
    if schema.uses_user_functions() {
        return Err(format!(
            "schema_file {path} calls user functions, which DV does not have: write its rules \
             without them"
        ));
    }
    Ok(schema)
}

impl InstallableProtocol for DvInstaller {
    fn install(self: Arc<Self>, builder: &mut EngineBuilder, post_build: &mut PostBuildQueue) {
        builder
            .register_discovery(Arc::clone(&self.dv) as Arc<dyn ndn_discovery::DiscoveryProtocol>);
        builder.register_routing_protocol(
            Arc::clone(&self.dv) as Arc<dyn ndn_engine::RoutingProtocol>
        );

        for (peer, face_id) in &self.neighbour_seeds {
            post_build.seed_neighbor(peer.clone(), *face_id);
        }

        let (dv, fetch_face) = (Arc::clone(&self.dv), self.fetch_face);
        post_build.defer(move |engine, _cancel| dv.prepare(engine, fetch_face));

        // Status bridge at `/localhost/nlsr/status` wire-compatible with
        // ndnd's `dvc status`: Interest at that name, reply Content is
        // the binary `Status` TLV.
        let dv_for_status = Arc::clone(&self.dv);
        let status_prefix: Name = "/localhost/nlsr/status".parse().expect("static prefix");
        ndn_mgmt::mount_routing_status(builder, post_build, status_prefix, move || {
            build_dv_status_tlv(&dv_for_status)
        });
    }
}

/// Encode DV status as the ndnd-shape `Status` TLV (matches
/// `ndnd/dv/tlv/definitions.go`).
fn build_dv_status_tlv(dv: &ndn_routing::protocols::dv::DvProtocol) -> bytes::Bytes {
    use ndn_routing::protocols::dv::tlv::Status;
    let snapshot = dv.status();
    let network = snapshot.network.clone().unwrap_or_else(Name::root);
    let router = snapshot.router.clone().unwrap_or_else(Name::root);
    let s = Status {
        version: env!("CARGO_PKG_VERSION").to_string(),
        network_name: network,
        router_name: router,
        n_rib_entries: snapshot.counters.get("nRibEntries").copied().unwrap_or(0),
        n_neighbors: snapshot.counters.get("nNeighbors").copied().unwrap_or(0),
        n_fib_entries: snapshot.counters.get("nFibEntries").copied().unwrap_or(0),
    };
    s.encode_content()
}

#[cfg(test)]
mod tests {
    use ndn_packet::encode::DataBuilder;
    use ndn_security::cert_name::new_key_name;
    use ndn_security::{KeyStore, SecurityManager, SignWith as _, spki};

    use super::*;

    /// The rules of the reference's `dv/config/schema.trust`.
    const SCHEMA: &str = r#"
        #router: /"net"/<router>/"32=DV"/"KEY"/_/_/_
        #advertisement: /"localhop"/"net"/<router>/"32=DV"/"32=ADV"/_ <= #router
        #prefixes: /"net"/"32=DV"/"32=PFS"/"net"/<router>/_/_ <= #router
    "#;

    fn name(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// A PIB with the DV key of `/net/<id>`, that key's signer and its
    /// certificate.
    fn router(dir: &Path, id: &str) -> (std::path::PathBuf, Arc<dyn Signer>, Certificate) {
        let path = dir.join(id);
        let pib = FilePib::create(path.clone(), None, KeyStore::File).unwrap();
        let key = new_key_name(&name(&format!("/net/{id}/32=DV"))).unwrap();
        let signer = pib.generate_ed25519(&key).unwrap();
        let public = spki::wrap_ed25519(&signer.public_key_bytes());
        let mgr = SecurityManager::new();
        mgr.install_signer(signer);
        let cert = mgr.issue_self_signed(&key, public, 3_600_000).unwrap();
        pib.store_cert(&key, &cert).unwrap();
        (path, pib.get_signer(&key).unwrap(), cert)
    }

    /// `cert` as `ndn-sec certdump -o` writes it, listed under its own name.
    fn listed(dir: &Path, id: &str, cert: &Certificate) -> DvTrustedKey {
        let file = dir.join(format!("{id}.cert"));
        let text =
            base64::engine::general_purpose::STANDARD.encode(cert.data_wire().unwrap()) + "\n";
        std::fs::write(&file, text).unwrap();
        DvTrustedKey {
            name: cert.name.to_string(),
            public_key_file: file.display().to_string(),
        }
    }

    /// Whether `trust` takes an advertisement of `/net/<of>` from `signer`.
    fn takes(trust: &DvTrust, of: &str, signer: &Arc<dyn Signer>) -> bool {
        let named = name(&format!("/localhop/net/{of}/32=DV/32=ADV/t=1/v=1/seg=0"));
        let wire = DataBuilder::new(named, b"").sign_with_sync(signer.as_ref());
        let data = Data::decode(wire.unwrap()).unwrap();
        trust.check(&data, &name(&format!("/net/{of}"))).is_ok()
    }

    #[test]
    fn a_key_file_may_be_a_certificate_of_that_key_only() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, b) = router(dir.path(), "b");
        let (_, _, c) = router(dir.path(), "c");
        let mut toml = listed(dir.path(), "b", &b);
        assert_eq!(trusted_key(&toml, true).unwrap().public_key, b.public_key);
        toml.name = c.key_name().to_string();
        let why = trusted_key(&toml, true).unwrap_err();
        assert!(why.contains("of another key"), "{why}");
    }

    /// The reference's rules bind the key's router to the Data's.
    #[test]
    fn lvs_takes_what_the_schema_lets_each_key_sign() {
        let dir = tempfile::tempdir().unwrap();
        let (pib, own, _) = router(dir.path(), "a");
        let (_, b, b_cert) = router(dir.path(), "b");
        let (_, c, c_cert) = router(dir.path(), "c");
        let schema = dir.path().join("schema.tlv");
        let mut toml = DvTrustTomlConfig {
            mode: Some("lvs".to_owned()),
            trusted_keys: vec![
                listed(dir.path(), "b", &b_cert),
                listed(dir.path(), "c", &c_cert),
            ],
            schema_file: Some(schema.display().to_string()),
        };
        let load = |toml: &DvTrustTomlConfig, source: &str| {
            let binary = ndn_security::compile_lvs_to_binary(source).unwrap();
            std::fs::write(&schema, binary).unwrap();
            load_trust(toml, &name("/net"), &name("/net/a"), &pib)
        };
        let trust = load(&toml, SCHEMA).unwrap();
        assert!(takes(&trust, "b", &b) && takes(&trust, "c", &c));
        assert!(!takes(&trust, "b", &c), "c's key spoke for b");
        assert!(!takes(&trust, "b", &own), "an unlisted key spoke for b");

        // One that lets no router sign its Prefix Data would cut this one off.
        let (without, _) = SCHEMA.split_once("#prefixes").unwrap();
        let why = load(&toml, without).err().unwrap().to_string();
        assert!(why.contains("does not let this router's key"), "{why}");

        toml.trusted_keys.clear();
        let why = load(&toml, SCHEMA).err().unwrap().to_string();
        assert!(why.contains("no trusted key"), "{why}");
    }
}
