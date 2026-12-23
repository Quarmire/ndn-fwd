//! Single and segmented fetch. Segmented fetch sends the discovery Interest
//! with CanBePrefix, learns the versioned prefix from the first response, and
//! fetches remaining segments using SegmentNameComponent (TLV 0x32), per
//! ndnputchunks naming.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tokio::sync::mpsc;

use ndn_ipc::ForwarderClient;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::lp::is_lp_packet;
use ndn_packet::{Data, Interest, LpPacket, Name};

use crate::common::{ConnectConfig, ToolData, ToolEvent};

#[derive(Debug, Clone)]
pub struct PeekParams {
    pub conn: ConnectConfig,
    /// Name to fetch (or versioned prefix for segmented mode).
    pub name: String,
    pub lifetime_ms: u64,
    /// Output path. `None` emits content as a `ToolEvent` text line.
    pub output: Option<String>,
    /// Segmented pipeline depth. `None` selects single-packet fetch.
    pub pipeline: Option<usize>,
    pub hex: bool,
    pub meta_only: bool,
    pub verbose: bool,
    pub can_be_prefix: bool,
}

async fn fetch_one(
    client: &ForwarderClient,
    name: &Name,
    lifetime: Duration,
    can_be_prefix: bool,
) -> Result<Data> {
    let mut b = InterestBuilder::new(name.clone()).lifetime(lifetime);
    if can_be_prefix {
        b = b.can_be_prefix();
    }
    client.send(b.build()).await?;
    let timeout = lifetime + Duration::from_millis(500);
    let raw = tokio::time::timeout(timeout, client.recv())
        .await
        .map_err(|_| anyhow::anyhow!("timeout waiting for {name}"))?
        .ok_or_else(|| anyhow::anyhow!("connection closed"))?;
    decode_reply(raw)
}

/// The forwarder refused the Data that answered the Interest
/// (`NackReason::Refused`, sent to local faces only): the Data exists but
/// failed validation for `refusal`. Carried as the `anyhow` error of
/// [`run_peek`] so a caller can tell it from a miss (`downcast_ref`).
#[derive(Debug)]
pub struct Refused {
    pub refusal: ndn_packet::Refusal,
    pub name: Option<Name>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused: {}", self.refusal.as_str())?;
        match &self.name {
            Some(name) => write!(f, " for {name}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Refused {}

/// Decode a forwarder reply. A bare Data decodes directly; an NDNLPv2
/// LpPacket is unwrapped via `LpPacket::decode`: a refusal Nack becomes a
/// [`Refused`] error, any other Nack an error naming the reason and the
/// nacked Interest, an unfragmented payload is decoded as Data. Malformed
/// input is an error, never a panic.
fn decode_reply(raw: Bytes) -> Result<Data> {
    if !is_lp_packet(&raw) {
        return Data::decode(raw).map_err(|e| anyhow::anyhow!("decode: {e}"));
    }
    let lp = LpPacket::decode(raw).map_err(|e| anyhow::anyhow!("decode LpPacket: {e}"))?;
    let fragment = lp
        .fragment
        .ok_or_else(|| anyhow::anyhow!("decode: LpPacket carries no fragment"))?;
    if let Some(header) = lp.nack {
        if let Some(refusal) = header.reason.and_then(|r| r.refusal()) {
            let name = Interest::decode(fragment)
                .ok()
                .map(|i| Name::clone(&i.name));
            return Err(Refused { refusal, name }.into());
        }
        let reason = header
            .reason
            .map_or_else(|| "unspecified".to_string(), |r| format!("{r:?}"));
        return match Interest::decode(fragment) {
            Ok(interest) => Err(anyhow::anyhow!("nack: {reason} for {}", interest.name)),
            Err(e) => Err(anyhow::anyhow!(
                "nack: {reason} (nacked Interest malformed: {e})"
            )),
        };
    }
    if lp.frag_count.is_some_and(|c| c > 1) {
        anyhow::bail!("decode: fragmented LpPacket reply is not supported");
    }
    Data::decode(fragment).map_err(|e| anyhow::anyhow!("decode: {e}"))
}

async fn fetch_segmented(
    client: &ForwarderClient,
    prefix: &Name,
    pipeline: usize,
    lifetime: Duration,
    verbose: bool,
    tx: &mpsc::Sender<ToolEvent>,
) -> Result<Bytes> {
    let wire = InterestBuilder::new(prefix.clone())
        .lifetime(lifetime)
        .can_be_prefix()
        .build();
    client.send(wire).await?;

    let timeout = lifetime + Duration::from_millis(500);
    let raw = tokio::time::timeout(timeout, client.recv())
        .await
        .map_err(|_| anyhow::anyhow!("timeout: no response from {prefix}"))?
        .ok_or_else(|| anyhow::anyhow!("connection closed"))?;
    let first = decode_reply(raw)?;

    if verbose {
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-peek: discovered name: {}",
                first.name
            )))
            .await;
    }

    let comps = first.name.components();
    let versioned_prefix = if comps.last().map(|c| c.typ) == Some(ndn_packet::tlv_type::SEGMENT) {
        Name::from_components(comps[..comps.len() - 1].iter().cloned())
    } else {
        return Ok(first.content().cloned().unwrap_or_else(Bytes::new));
    };

    let seg0_idx = comps.last().and_then(|c| c.as_segment()).unwrap_or(0) as usize;

    let total_segs: usize = first
        .meta_info()
        .and_then(|mi| mi.final_block_id.as_ref())
        .and_then(|fb| decode_final_block_id_segment(fb))
        .map(|last| last.saturating_add(1))
        .unwrap_or(1);

    if verbose {
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-peek: versioned prefix: {versioned_prefix}  total segments: {total_segs}"
            )))
            .await;
        let _ = tx
            .send(
                ToolEvent::info(format!("ndn-peek: {total_segs} segment(s) to fetch")).with_data(
                    ToolData::FetchProgress {
                        received: 1,
                        total: total_segs,
                    },
                ),
            )
            .await;
    }

    let seg0_content = first.content().cloned().unwrap_or_else(Bytes::new);
    if total_segs == 1 {
        return Ok(seg0_content);
    }

    let make_interest = |seg: usize| {
        let name = versioned_prefix.clone().append_segment(seg as u64);
        InterestBuilder::new(name).lifetime(lifetime).build()
    };

    anyhow::ensure!(
        seg0_idx < total_segs,
        "{} is segment {seg0_idx} of an object whose last is {}: its publisher contradicts itself",
        first.name,
        total_segs - 1
    );
    // Grown with what arrives: `total_segs` is only the publisher's word.
    let mut segments = BTreeMap::from([(seg0_idx, seg0_content)]);
    let mut in_flight: HashMap<u64, (usize, Instant)> = HashMap::new();
    let mut next_seg: usize = if seg0_idx == 0 { 1 } else { 0 };
    let mut received: usize = 1;
    let mut seq: u64 = 0;

    loop {
        // Steady-state refill (one Data in → one Interest out) is the hot
        // path; using `send_batch` for a single Interest costs a Vec alloc
        // that measurably regresses small-segment fetches. Batch only when
        // 2+ slots are open.
        {
            let mut batch: Vec<(usize, Bytes)> = Vec::new();
            while in_flight.len() + batch.len() < pipeline && next_seg < total_segs {
                if next_seg == seg0_idx {
                    next_seg += 1;
                    continue;
                }
                batch.push((next_seg, make_interest(next_seg)));
                next_seg += 1;
            }
            let now = Instant::now();
            if batch.len() > 1 {
                let wires: Vec<Bytes> = batch.iter().map(|(_, w)| w.clone()).collect();
                client.send_batch(&wires).await?;
            } else if batch.len() == 1 {
                client.send(batch[0].1.clone()).await?;
            }
            for (seg, _) in batch {
                in_flight.insert(seq, (seg, now));
                seq += 1;
            }
        }
        if received == total_segs {
            break;
        }

        let drain = lifetime + Duration::from_millis(500);
        match tokio::time::timeout(drain, client.recv()).await {
            Ok(Some(raw)) => {
                if let Ok(data) = decode_reply(raw) {
                    let seg_idx = data
                        .name
                        .components()
                        .last()
                        .and_then(|c| c.as_segment())
                        .map(|s| s as usize);
                    if let Some(idx) =
                        seg_idx.filter(|i| *i < total_segs && !segments.contains_key(i))
                    {
                        segments.insert(idx, data.content().cloned().unwrap_or_else(Bytes::new));
                        received += 1;
                        if verbose {
                            let _ = tx
                                .send(
                                    ToolEvent::info(format!(
                                        "ndn-peek: {received}/{total_segs} segments"
                                    ))
                                    .with_data(
                                        ToolData::FetchProgress {
                                            received,
                                            total: total_segs,
                                        },
                                    ),
                                )
                                .await;
                        }
                        in_flight.retain(|_, (s, _)| *s != idx);
                    }
                }
            }
            Ok(None) => anyhow::bail!("connection closed during segmented fetch"),
            Err(_) => {
                let stale: Vec<(usize, u64)> = in_flight
                    .iter()
                    .filter(|(_, (_, t0))| t0.elapsed() >= lifetime)
                    .map(|(&sq, &(idx, _))| (idx, sq))
                    .collect();
                if !stale.is_empty() {
                    let now = Instant::now();
                    let wires: Vec<Bytes> =
                        stale.iter().map(|&(idx, _)| make_interest(idx)).collect();
                    for (_, old_seq) in &stale {
                        in_flight.remove(old_seq);
                    }
                    client.send_batch(&wires).await?;
                    for (idx, _) in stale {
                        in_flight.insert(seq, (idx, now));
                        seq += 1;
                    }
                }
            }
        }
    }

    reassemble(segments, total_segs)
}

/// Decode FinalBlockId as a SegmentNameComponent (TLV 0x32).
fn decode_final_block_id_segment(fb: &[u8]) -> Option<usize> {
    if fb.len() < 2 {
        return None;
    }
    if fb[0] != 0x32 {
        return None;
    }
    let len = fb[1] as usize;
    if fb.len() < 2 + len {
        return None;
    }
    let value = &fb[2..2 + len];
    let mut n = 0usize;
    for &b in value {
        n = n.checked_shl(8)?.checked_add(b as usize)?;
    }
    Some(n)
}

/// The segments in order, once all `total` are held.
fn reassemble(segments: BTreeMap<usize, Bytes>, total: usize) -> Result<Bytes> {
    anyhow::ensure!(
        segments.len() == total,
        "incomplete transfer: missing segment(s)"
    );
    let mut out = BytesMut::with_capacity(segments.values().map(Bytes::len).sum());
    for seg in segments.values() {
        out.extend_from_slice(seg);
    }
    Ok(out.freeze())
}

pub async fn run_peek(params: PeekParams, tx: mpsc::Sender<ToolEvent>) -> Result<()> {
    let name = params
        .name
        .parse::<Name>()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let lifetime = Duration::from_millis(params.lifetime_ms);
    let client = if params.conn.use_shm {
        ndn_ipc_shm::install();
        ForwarderClient::connect_with_mtu(&params.conn.face_socket, params.conn.mtu).await?
    } else {
        ForwarderClient::connect_unix_only(&params.conn.face_socket).await?
    };

    let transport = if client.is_shm() { "SHM" } else { "Unix" };
    let _ = tx
        .send(ToolEvent::info(format!(
            "ndn-peek: fetching {name}  [{transport}]  lifetime={}ms",
            params.lifetime_ms
        )))
        .await;

    if let Some(pipeline) = params.pipeline {
        let pipeline = pipeline.max(1);
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-peek: segmented pipeline={pipeline}  mode=ndn-cxx"
            )))
            .await;
        let t0 = Instant::now();
        let assembled =
            fetch_segmented(&client, &name, pipeline, lifetime, params.verbose, &tx).await?;
        let elapsed = t0.elapsed();
        let rate = if elapsed.as_secs_f64() > 0.0 {
            assembled.len() as f64 / elapsed.as_secs_f64() / 1024.0
        } else {
            0.0
        };
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-peek: {} bytes in {:.2}s ({:.1} KB/s)",
                assembled.len(),
                elapsed.as_secs_f64(),
                rate
            )))
            .await;
        emit_content(&assembled, &name, &params, &tx).await?;
    } else {
        let data = fetch_one(&client, &name, lifetime, params.can_be_prefix).await?;
        if params.meta_only {
            emit_meta(&data, &tx).await;
        } else {
            let content = data.content().map(|b| b.as_ref()).unwrap_or(&[]);
            emit_content(content, &data.name, &params, &tx).await?;
        }
    }

    Ok(())
}

async fn emit_content(
    data: &[u8],
    name: &Name,
    params: &PeekParams,
    tx: &mpsc::Sender<ToolEvent>,
) -> Result<()> {
    let saved_to;
    if let Some(ref path) = params.output {
        tokio::fs::write(path, data).await?;
        let _ = tx
            .send(ToolEvent::info(format!(
                "ndn-peek: saved {} bytes to {path}",
                data.len()
            )))
            .await;
        saved_to = Some(path.clone());
    } else if params.hex {
        let hex: String = data.iter().map(|b| format!("{b:02x}")).collect();
        let _ = tx.send(ToolEvent::info(hex)).await;
        saved_to = None;
    } else {
        match std::str::from_utf8(data) {
            Ok(s) => {
                let _ = tx.send(ToolEvent::info(s.trim_end())).await;
            }
            Err(_) => {
                let _ = tx
                    .send(ToolEvent::warn(format!(
                        "ndn-peek: binary content ({} bytes); use output path or hex mode",
                        data.len()
                    )))
                    .await;
            }
        }
        saved_to = None;
    }

    let _ = tx
        .send(
            ToolEvent::info(String::new()).with_data(ToolData::PeekResult {
                name: name.to_string(),
                bytes_received: data.len() as u64,
                saved_to,
            }),
        )
        .await;

    Ok(())
}

async fn emit_meta(data: &Data, tx: &mpsc::Sender<ToolEvent>) {
    let _ = tx
        .send(ToolEvent::info(format!("  name:     {}", data.name)))
        .await;
    if let Some(mi) = data.meta_info() {
        if let Some(fp) = mi.freshness_period {
            let _ = tx
                .send(ToolEvent::info(format!(
                    "  freshness: {}ms",
                    fp.as_millis()
                )))
                .await;
        }
        if let Some(ref fb) = mi.final_block_id {
            let last = decode_final_block_id_segment(fb);
            let _ = tx
                .send(ToolEvent::info(format!("  final-block-id: {last:?}")))
                .await;
        }
    }
    let content_len = data.content().map(|b| b.len()).unwrap_or(0);
    let _ = tx
        .send(ToolEvent::info(format!("  content:  {content_len} bytes")))
        .await;
    if let Some(si) = data.sig_info() {
        let _ = tx
            .send(ToolEvent::info(format!("  sig-type: {:?}", si.sig_type)))
            .await;
        if let Some(ref kl) = si.key_locator {
            let _ = tx.send(ToolEvent::info(format!("  key:      {kl}"))).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_packet::NackReason;
    use ndn_packet::encode::encode_interest;
    use ndn_packet::lp::encode_lp_nack;

    /// An LP-wrapped Nack is reported by reason and name, not as a decode
    /// error; a malformed LpPacket is an error, never a panic.
    #[test]
    fn lp_nack_reports_reason_and_malformed_lp_errors() {
        let name: Name = "/home/nobody/x".parse().unwrap();
        let wire = encode_lp_nack(NackReason::NoRoute, &encode_interest(&name, None));
        let msg = decode_reply(wire).unwrap_err().to_string();
        assert_eq!(msg, "nack: NoRoute for /home/nobody/x");

        let err = decode_reply(Bytes::from_static(&[0x64, 0x05, 0x50, 0xff])).unwrap_err();
        assert!(err.to_string().starts_with("decode LpPacket:"), "{err}");
    }

    /// A refusal Nack is a typed [`Refused`] carrying the stable token, so
    /// the binary can exit with its dedicated code.
    #[test]
    fn refusal_nack_is_a_typed_refusal() {
        let name: Name = "/home/bob/doc".parse().unwrap();
        let reason = NackReason::Refused(ndn_packet::Refusal::Revoked);
        let wire = encode_lp_nack(reason, &encode_interest(&name, None));
        let err = decode_reply(wire).unwrap_err();
        let refused = err.downcast_ref::<Refused>().expect("typed refusal");
        assert_eq!(refused.refusal, ndn_packet::Refusal::Revoked);
        assert_eq!(err.to_string(), "refused: revoked for /home/bob/doc");
    }

    /// How many segments there are is the publisher's word: a count nothing
    /// could hold costs no memory, only the segments that never come. A first
    /// segment past the last one declared is refused.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_declared_segment_count_reserves_no_memory() {
        use ndn_packet::encode::DataBuilder;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let name: Name = "/peer/huge".parse().unwrap();
        for (first, last, why) in [
            (0, 1u64 << 50, "connection closed"),
            (7, 2, "segment 7 of an object whose last is 2"),
        ] {
            let socket =
                std::env::temp_dir().join(format!("ndn-peek-{}-{first}.sock", std::process::id()));
            let listener = tokio::net::UnixListener::bind(&socket).unwrap();
            let answer =
                DataBuilder::new(name.clone().append_version(1).append_segment(first), b"x")
                    .final_block_id_typed_seg(last)
                    .build();
            let publisher = tokio::spawn(async move {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut asked = [0u8; 1024];
                assert!(conn.read(&mut asked).await.unwrap() > 0);
                conn.write_all(&answer).await.unwrap();
                // The other segments are asked for and never come.
                let _ =
                    tokio::time::timeout(Duration::from_millis(200), conn.read(&mut asked)).await;
            });
            let client = ForwarderClient::connect_unix_only(&socket).await.unwrap();
            let (tx, _rx) = mpsc::channel(8);
            let lifetime = Duration::from_secs(1);
            let got = fetch_segmented(&client, &name, 4, lifetime, false, &tx).await;
            let err = got.unwrap_err().to_string();
            assert!(err.contains(why), "{err}");
            publisher.await.unwrap();
            std::fs::remove_file(&socket).unwrap();
        }
    }
}
