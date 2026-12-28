//! Extension-transport face provisioners for `faces/create`.
//!
//! `ndn-mgmt` is face-agnostic for the extension transports: it builds the
//! standard ones (UDP/TCP/Ethernet) itself but delegates WebTransport
//! (`wts://`), BLE and shared memory (`shm://`, [`ndn_ipc_shm::ShmFaces`]) to
//! provisioners the forwarder registers via
//! [`MgmtHandles::face_provisioners`](ndn_mgmt::MgmtHandles). Each is gated
//! by the same feature that links its face crate. `quic://` is refused with
//! the `[[peer]]` config to write instead: a QUIC link is configured by the
//! device it links to (see `links`).

use std::sync::Arc;

use ndn_mgmt::FaceProvisioner;
#[cfg(any(feature = "quic", feature = "webtransport", feature = "bluetooth"))]
use ndn_mgmt::{ProvisionError, ProvisionRequest, ProvisionedFace};

/// The most shared-memory faces at once: with 64 about 3 GiB are shared at most.
#[cfg(feature = "spsc-shm")]
const SHM_FACES_MAX: usize = 64;

/// The provisioners this build links, one per enabled extension transport.
#[allow(unused_mut, clippy::vec_init_then_push)] // pushes are cfg-gated per feature
pub fn face_provisioners() -> Vec<Arc<dyn FaceProvisioner>> {
    let mut v: Vec<Arc<dyn FaceProvisioner>> = Vec::new();
    #[cfg(feature = "quic")]
    v.push(Arc::new(QuicProvisioner));
    #[cfg(feature = "webtransport")]
    v.push(Arc::new(WebTransportProvisioner));
    #[cfg(feature = "spsc-shm")]
    v.push(ndn_ipc_shm::ShmFaces::new(SHM_FACES_MAX));
    #[cfg(feature = "bluetooth")]
    v.push(Arc::new(BleProvisioner));
    v
}

/// `ble://<name-or-address>[?framing=ndnts|ndnlpv2][&adapter=hci0]` — dial a BLE
/// peripheral as a GATT central. The peripheral (GATT server) is a listener
/// (`[listeners.ble]`), not created here. BLE moved to the `ndn-face-bluetooth`
/// extension crate.
#[cfg(feature = "bluetooth")]
struct BleProvisioner;

#[cfg(feature = "bluetooth")]
#[async_trait::async_trait]
impl FaceProvisioner for BleProvisioner {
    fn handles(&self, uri: &str) -> bool {
        uri.starts_with("ble://")
    }

    async fn provision(
        &self,
        req: ProvisionRequest<'_>,
    ) -> Result<ProvisionedFace, ProvisionError> {
        use ndn_face_bluetooth::BleCentralFace;
        use ndn_transport::{FacePersistency, Transport};
        use tokio_util::sync::CancellationToken;

        let rest = req.uri.strip_prefix("ble://").unwrap_or(req.uri);
        let (target, query) = match rest.split_once('?') {
            Some((t, q)) => (t, Some(q)),
            None => (rest, None),
        };
        let framing = query.and_then(parse_ble_framing);
        let adapter = query.and_then(|q| parse_ble_query(q, "adapter"));

        let face_id = req.engine.faces().alloc_id();
        match BleCentralFace::connect(face_id, target, framing, adapter.as_deref()).await {
            Ok(face) => {
                let remote_uri = face
                    .remote_uri()
                    .unwrap_or_else(|| format!("ble://{target}"));
                req.engine.add_face_with_persistency(
                    face,
                    CancellationToken::new(),
                    FacePersistency::Persistent,
                );
                Ok(ProvisionedFace {
                    face_id,
                    remote_uri: remote_uri.clone(),
                    local_uri: Some(remote_uri),
                    persistency: FacePersistency::Persistent,
                })
            }
            Err(e) => Err(ProvisionError::Server(format!("BLE central failed: {e}"))),
        }
    }
}

/// Parse `framing=ndnts|ndnlpv2` out of a `ble://` URI query string.
#[cfg(feature = "bluetooth")]
fn parse_ble_framing(query: &str) -> Option<ndn_face_bluetooth::BleFraming> {
    let v = parse_ble_query(query, "framing")?;
    match v.to_ascii_lowercase().as_str() {
        "ndnts" => Some(ndn_face_bluetooth::BleFraming::Ndnts),
        "ndnlpv2" => Some(ndn_face_bluetooth::BleFraming::Ndnlpv2),
        _ => None,
    }
}

/// Extract `key=value` from a `&`-separated query string.
#[cfg(feature = "bluetooth")]
fn parse_ble_query(query: &str, key: &str) -> Option<String> {
    query
        .split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{key}=")))
        .map(str::to_owned)
}

/// `quic://…` — refused with what to do instead: a QUIC link is identified
/// by the other device's key, admitted from the trust data on both sides,
/// and kept up across restarts, so it is configured as a `[[peer]]`, not
/// created by address.
#[cfg(feature = "quic")]
struct QuicProvisioner;

#[cfg(feature = "quic")]
#[async_trait::async_trait]
impl FaceProvisioner for QuicProvisioner {
    fn handles(&self, uri: &str) -> bool {
        uri.starts_with("quic://")
    }

    async fn provision(
        &self,
        req: ProvisionRequest<'_>,
    ) -> Result<ProvisionedFace, ProvisionError> {
        let endpoint = req.uri.strip_prefix("quic://").unwrap_or(req.uri);
        Err(ProvisionError::BadParams(format!(
            "a QUIC link names the device it links to, not only an address: add \
             [[peer]] device = \"/<namespace>/<role>/<device>\" (or key = \"<its fingerprint>\") \
             with endpoint = \"{endpoint}\" to this daemon's config and restart it"
        )))
    }
}

/// `wts://host:port[?cert=<sha256hex>]` — `?cert=` pins a self-signed peer's
/// leaf; absence falls back to WebPKI.
#[cfg(feature = "webtransport")]
struct WebTransportProvisioner;

#[cfg(feature = "webtransport")]
#[async_trait::async_trait]
impl FaceProvisioner for WebTransportProvisioner {
    fn handles(&self, uri: &str) -> bool {
        uri.starts_with("wts://")
    }

    async fn provision(
        &self,
        req: ProvisionRequest<'_>,
    ) -> Result<ProvisionedFace, ProvisionError> {
        use ndn_face_webtransport::WebTransportFace;
        use ndn_transport::{ClientTls, FacePersistency, Transport};
        use tokio_util::sync::CancellationToken;

        let rest = req.uri.strip_prefix("wts://").unwrap_or(req.uri);
        let (authority, query) = match rest.split_once('?') {
            Some((a, q)) => (a, Some(q)),
            None => (rest, None),
        };
        let cert_hex = query.and_then(|q| {
            q.split('&')
                .find_map(|kv| kv.strip_prefix("cert="))
                .map(str::to_owned)
        });
        let tls = match cert_hex {
            Some(hex) => match ndn_config::parse_cert_sha256_hex(&hex) {
                Some(h) => ClientTls::CertHashes(vec![h]),
                None => {
                    return Err(ProvisionError::BadParams(format!(
                        "invalid cert hash (need 64 hex chars): {hex}"
                    )));
                }
            },
            None => ClientTls::WebPki,
        };

        let face_id = req.engine.faces().alloc_id();
        let url = format!("https://{authority}");
        match WebTransportFace::connect(face_id, &url, tls).await {
            Ok(face) => {
                let local_uri = face.local_uri();
                req.engine.add_face_with_persistency(
                    face,
                    CancellationToken::new(),
                    FacePersistency::Persistent,
                );
                Ok(ProvisionedFace {
                    face_id,
                    remote_uri: format!("wts://{authority}"),
                    local_uri,
                    persistency: FacePersistency::Persistent,
                })
            }
            Err(e) => Err(ProvisionError::Server(format!(
                "WebTransport face creation failed: {e}"
            ))),
        }
    }
}
