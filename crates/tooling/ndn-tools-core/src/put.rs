//! Publish a chunked object as named Data segments. Segments are served under
//! `/<prefix>/v=<µs-timestamp>/<seg>` using VersionNameComponent (TLV 0x36)
//! and SegmentNameComponent (TLV 0x32), matching ndnputchunks naming.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use bytes::Bytes;
use tokio::sync::mpsc;

use ndn_app::KeyChain;
use ndn_ipc::ForwarderClient;
use ndn_ipc::chunked::{ChunkedProducer, NDN_DEFAULT_SEGMENT_SIZE};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Interest, Name, NameComponent};
use ndn_security::Signer;

use crate::common::{ConnectConfig, ToolEvent};

#[derive(Debug, Clone)]
pub struct PutParams {
    pub conn: ConnectConfig,
    /// Base name. Segments are served under `/<name>/v=<ts>/<seg>`.
    pub name: String,
    pub data: Bytes,
    pub chunk_size: usize,
    pub sign: bool,
    pub hmac: bool,
    /// Sign with a key from a PIB (e.g. the identity `ndn-fwd enroll`
    /// certified) instead of an ephemeral one; takes precedence over `sign`
    /// and `hmac`.
    pub sign_with: Option<PibKey>,
    /// Data freshness period in milliseconds (0 = omit).
    pub freshness_ms: u64,
    /// 0 = serve until cancelled or disconnected.
    pub timeout_secs: u64,
    pub quiet: bool,
}

/// A signing key held in a PIB directory, opened with the process's keeper
/// (a key sealed by the OS keychain opens through it).
#[derive(Clone)]
pub struct PibKey {
    pub pib: std::path::PathBuf,
    /// The identity whose default key signs; `None`: the identity the Data
    /// name chooses — this device's identity in the trusted prefix covering
    /// it ([`ndn_security::SecurityManager::signer_for`]).
    pub identity: Option<String>,
    pub keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
}

impl std::fmt::Debug for PibKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PibKey")
            .field("pib", &self.pib)
            .field("identity", &self.identity)
            .field("keeper", &self.keeper.is_some())
            .finish()
    }
}

impl PibKey {
    /// The signer of Data under `name`: the identity's default key, or —
    /// without `--identity` — the key the name chooses among the PIB's
    /// identities with a currently valid certificate (never a trusted
    /// prefix's root or CA key, never another prefix's key). Refused with
    /// which prefix and what to do when none may sign it.
    pub fn signer_for(&self, name: &Name) -> Result<Arc<dyn Signer>> {
        let pib = ndn_security::FilePib::open(&self.pib, self.keeper.clone())
            .map_err(|e| anyhow::anyhow!("open PIB {}: {e}", self.pib.display()))?;
        let Some(id) = &self.identity else {
            let mgr = ndn_security::SecurityManager::new();
            mgr.load_pib_identities(&pib)
                .map_err(|e| anyhow::anyhow!("PIB {}: {e}", self.pib.display()))?;
            // The trusted prefixes the PIB holds tell their root and CA keys
            // from their device identities.
            ndn_cert::load_persisted_contexts(&self.pib, mgr.keyring())
                .map_err(|e| anyhow::anyhow!("PIB {}: {e}", self.pib.display()))?;
            return mgr.signer_for(name).map_err(|e| {
                anyhow::anyhow!("{e}; or pass --identity <identity> to sign with its key")
            });
        };
        let identity: Name = id
            .parse()
            .map_err(|e| anyhow::anyhow!("identity {id:?}: {e}"))?;
        let key = match pib
            .default_key(&identity)
            .map_err(|e| anyhow::anyhow!("{e}"))?
        {
            Some(key) => key,
            None => pib
                .identity_keys(&identity)
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .pop()
                .ok_or_else(|| anyhow::anyhow!("the PIB holds no key for {identity}"))?,
        };
        pib.get_signer(&key)
            .map_err(|e| anyhow::anyhow!("key {key}: {e}"))
    }
}

impl PutParams {
    pub fn chunk_size_or_default(mut self) -> Self {
        if self.chunk_size == 0 {
            self.chunk_size = NDN_DEFAULT_SEGMENT_SIZE;
        }
        self
    }
}

/// Registers the base name, derives a versioned prefix, and responds to every
/// Interest until cancelled, disconnected, or the timeout elapses.
pub async fn run_producer(params: PutParams, tx: mpsc::Sender<ToolEvent>) -> Result<()> {
    let name: Name = params.name.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
    let total_bytes = params.data.len();
    let chunk_size = if params.chunk_size == 0 {
        NDN_DEFAULT_SEGMENT_SIZE
    } else {
        params.chunk_size
    };
    let producer = Arc::new(ChunkedProducer::new(name.clone(), params.data, chunk_size));
    let seg_count = producer.segment_count();
    let last_seg = seg_count.saturating_sub(1);

    let ts_us = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0);
    let served_prefix = name.clone().append_component(NameComponent::version(ts_us));

    // The signer first: a name no key of this device may sign is refused
    // before the prefix is ever announced.
    let signer: Option<Arc<dyn Signer>> = if let Some(pib_key) = &params.sign_with {
        let s = pib_key.signer_for(&name)?;
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-put: signing with {} ({:?}) from the PIB {}",
                s.key_name(),
                s.sig_type(),
                pib_key.pib.display()
            )))
            .await;
        Some(s)
    } else if params.sign {
        let keychain = KeyChain::ephemeral(name.to_string().as_str())?;
        let s = keychain.signer()?;
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-put: signing with {} ({:?})",
                s.key_name(),
                s.sig_type()
            )))
            .await;
        Some(s)
    } else if params.hmac {
        let key_name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"ndn-put")),
            NameComponent::generic(Bytes::from_static(b"hmac-key")),
        ]);
        Some(Arc::new(ndn_security::HmacSha256Signer::new(
            b"ndn-put-bench-key",
            key_name,
        )))
    } else {
        None
    };

    // Size the SHM ring for the largest emitted Data; the SHM face adds
    // signature and name overhead. Derive from chunk_size when the caller
    // doesn't override so large segments don't silently overflow the
    // default slot.
    let mtu_hint = params.conn.mtu.or(Some(chunk_size));
    let client = if params.conn.use_shm {
        ndn_ipc_shm::install();
        ForwarderClient::connect_with_mtu(&params.conn.face_socket, mtu_hint).await?
    } else {
        ForwarderClient::connect_unix_only(&params.conn.face_socket).await?
    };
    client.register_prefix(&name).await?;

    let transport = if client.is_shm() { "SHM" } else { "Unix" };
    let _ = tx.send(ToolEvent::info(format!(
        "ndn-put: registered {name}  [{transport}]  (ndn-cxx mode, serving under {served_prefix})"
    ))).await;
    let _ = tx
        .send(ToolEvent::info(format!(
            "ndn-put: {total_bytes} bytes → {seg_count} segment(s) of {chunk_size} B"
        )))
        .await;

    let freshness = (params.freshness_ms > 0).then(|| Duration::from_millis(params.freshness_ms));

    let _ = tx
        .send(ToolEvent::info(
            "ndn-put: waiting for Interests... (Ctrl-C to stop)",
        ))
        .await;

    let start = Instant::now();
    let deadline =
        (params.timeout_secs > 0).then(|| start + Duration::from_secs(params.timeout_secs));

    let mut served: u64 = 0;
    let mut unknown: u64 = 0;

    loop {
        if tx.is_closed() {
            break;
        }

        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            let _ = tx
                .send(ToolEvent::info("ndn-put: timeout reached, shutting down"))
                .await;
            break;
        }

        let raw = match client.recv().await {
            Some(b) => b,
            None => {
                let _ = tx
                    .send(ToolEvent::info(format!(
                        "ndn-put: connection closed after {served} Interests served"
                    )))
                    .await;
                break;
            }
        };

        let interest = match Interest::decode(raw) {
            Ok(i) => i,
            Err(_) => continue,
        };

        let last_is_seg = interest
            .name
            .components()
            .last()
            .and_then(|c| c.as_segment());

        let seg_idx: usize = match last_is_seg {
            Some(i) if (i as usize) < seg_count => i as usize,
            Some(_) => {
                unknown += 1;
                if !params.quiet {
                    let _ = tx
                        .send(ToolEvent::info(format!(
                            "ndn-put: segment out of range: {}",
                            interest.name
                        )))
                        .await;
                }
                continue;
            }
            None => 0, // CanBePrefix discovery Interest: respond with seg 0.
        };

        let seg_bytes = match producer.segment(seg_idx) {
            Some(b) => b,
            None => continue,
        };

        // Explicit-segment Interests reuse the Interest name as-is. CanBePrefix
        // discovery Interests get a synthesized name under the versioned
        // prefix so NDNts `get-segmented --ver=cbp` finds the version at
        // `name[-2]` (before the segment).
        let data_name = if last_is_seg.is_some() {
            (*interest.name).clone()
        } else {
            served_prefix.clone().append_segment(seg_idx as u64)
        };
        let data_name_str = data_name.to_string();

        let mut builder =
            DataBuilder::new(data_name, seg_bytes).final_block_id_typed_seg(last_seg as u64);
        if let Some(f) = freshness {
            builder = builder.freshness(f);
        }

        let data_wire = if let Some(ref signer) = signer {
            let sig_type = signer.sig_type();
            let key_name = signer.key_name().clone();
            builder.sign_sync(sig_type, Some(&key_name), |region| {
                signer.sign_sync(region).expect("signing failed")
            })
        } else {
            builder.sign_digest_sha256()
        };

        if let Err(e) = client.send(data_wire).await {
            let _ = tx
                .send(ToolEvent::error(format!("ndn-put: send error: {e}")))
                .await;
            break;
        }
        served += 1;
        if !params.quiet {
            let _ = tx
                .send(ToolEvent::info(format!(
                    "ndn-put: served segment {seg_idx}/{last_seg}  {}",
                    data_name_str
                )))
                .await;
        }
    }

    let elapsed = start.elapsed();
    let _ = tx.send(ToolEvent::summary(String::new())).await;
    let _ = tx.send(ToolEvent::summary("--- ndn-put summary ---")).await;
    let _ = tx
        .send(ToolEvent::summary(format!(
            "  uptime:   {:.1}s",
            elapsed.as_secs_f64()
        )))
        .await;
    let _ = tx
        .send(ToolEvent::summary(format!("  served:   {served}")))
        .await;
    if unknown > 0 {
        let _ = tx
            .send(ToolEvent::summary(format!("  unknown:  {unknown}")))
            .await;
    }

    Ok(())
}
