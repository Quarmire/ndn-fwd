//! `side/ring-attach`: this forwarder reads a **ring pair** as a face (SHAPES-RING §5).
//!
//! A ring is two lanes of shared memory under one name (a lossy datagram lane and a reliable
//! stream lane) that another process writes: a heap node's carrier of the channel it sends. The
//! command names the ring and carries its two secrets; this module attaches to the ring as its
//! one **relay** reader ([`RingFace::attach_relay`]: the mutual proof of the ring's secret and
//! its relay secret, the owner's own user only) and adds the face to the engine. The
//! management verb binds the face to the route id and answers the face's id; the engine then
//! reads both lanes of the face as it reads a link's (`run_side_stream_lane` for the stream lane,
//! the ordinary face reader for the datagrams) and hands each frame to the sinks of the route
//! the registrant's session Data installs. The forwarder never holds a channel key and is told
//! none.
//!
//! The ring is Linux-only (an eventfd no reader reads, sealed `memfd`s): on any other target, or
//! in a build without the `spsc-shm` feature, no attacher is registered and `ring-attach`
//! answers `501`.
//!
//! **Descriptors.** A ring costs this process about three descriptors (the lanes and the
//! eventfd), and the open-file limit is the process's whole. A ring is refused (`429`, saying
//! what to do) when it would take the process past three quarters of its soft `RLIMIT_NOFILE`,
//! so that sockets and files keep their headroom.

use async_trait::async_trait;
use bytes::Bytes;
use ndn_engine::ForwarderEngine;
use ndn_face_shm::{RingError, RingFace};
use ndn_mgmt::{RingAttach, RingAttachRefused, RingAttacher};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

/// Descriptors one ring takes in this process (its two lanes' memfds and the room eventfd).
const FDS_PER_RING: u64 = 3;

/// The forwarder's [`RingAttacher`], over [`RingFace::attach_relay`].
#[derive(Default)]
pub struct RingFaces {
    /// The soft `RLIMIT_NOFILE` to judge by; `None`: this process's own, read when asked.
    nofile: Option<u64>,
}

impl RingFaces {
    /// Judge by `limit` and not by the process's own (a test's way to run short of descriptors).
    #[cfg(test)]
    fn with_nofile(limit: u64) -> Self {
        Self {
            nofile: Some(limit),
        }
    }
}

/// This process's soft open-file limit, as the kernel reports it (`/proc/self/limits`): `None`
/// when it is unlimited or cannot be read (nothing to judge by).
fn soft_nofile() -> Option<u64> {
    std::fs::read_to_string("/proc/self/limits")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// How many descriptors this process holds now.
fn open_fds() -> Option<u64> {
    Some(std::fs::read_dir("/proc/self/fd").ok()?.count() as u64)
}

/// Whether one more ring's descriptors fit under three quarters of `limit` with `open` held.
fn fds_allow(open: u64, limit: u64) -> bool {
    open.saturating_add(FDS_PER_RING) <= limit - limit / 4
}

/// What an attach that failed says, in the status it is answered with, **by what failed**: the
/// owner's own words (the `Declined` text) are carried to the asker sanitised by the verb and are
/// never read for meaning here.
fn refused(error: RingError) -> RingAttachRefused {
    let text = error.to_string();
    match error {
        RingError::NotHere(_) => RingAttachRefused::NotHere(text),
        RingError::RelaySlotTaken => RingAttachRefused::SlotTaken(text),
        RingError::Refused | RingError::Declined(_) => RingAttachRefused::Declined(text),
        _ => RingAttachRefused::Failed(text),
    }
}

#[async_trait]
impl RingAttacher for RingFaces {
    async fn attach(
        &self,
        engine: &ForwarderEngine,
        request: &RingAttach<'_>,
    ) -> Result<FaceId, RingAttachRefused> {
        if let (Some(limit), Some(open)) = (self.nofile.or_else(soft_nofile), open_fds())
            && !fds_allow(open, limit)
        {
            return Err(RingAttachRefused::Full(format!(
                "this forwarder holds {open} of its {limit} open files and a ring costs about \
                 {FDS_PER_RING} more: detach rings it no longer needs (`side/ring-detach`), or \
                 raise the open-file limit (RLIMIT_NOFILE, `ulimit -n`) and restart it"
            )));
        }
        // `RingName` is the ring's Name in NDN TLV form (what `Name::encode_to_tlv` gives).
        let ring = ndn_packet::Name::decode_from_tlv(Bytes::copy_from_slice(request.ring))
            .map_err(|e| {
                RingAttachRefused::Malformed(format!(
                    "`RingName` is not an NDN Name in TLV form ({e}): send the ring's name as \
                     `Name::encode_to_tlv` writes it"
                ))
            })?;
        let id = engine.faces().alloc_id();
        let face = RingFace::attach_relay(id, &ring, &*request.secret, &*request.relay_secret)
            .await
            .map_err(refused)?;
        engine.add_face(face, CancellationToken::new());
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_engine::{EngineBuilder, EngineConfig};
    use zeroize::Zeroizing;

    #[test]
    fn a_ring_fits_under_three_quarters_of_the_open_file_limit() {
        // 1,024 files: 768 may be held, so a ring is refused at 766 open (766 + 3 > 768).
        assert!(fds_allow(765, 1_024));
        assert!(!fds_allow(766, 1_024));
        assert!(!fds_allow(1_024, 1_024));
        assert!(!fds_allow(u64::MAX, 1_024));
        assert!(fds_allow(0, 4));
        assert!(!fds_allow(1, 4));
    }

    #[test]
    fn this_process_reports_its_open_files_and_its_limit() {
        assert!(open_fds().is_some_and(|n| n > 0));
        assert!(soft_nofile().is_some_and(|n| n > 0));
    }

    /// A forwarder that would run out of descriptors refuses the ring, saying what to do, before
    /// it touches the ring (the ring named here is served by nobody).
    #[tokio::test]
    async fn a_ring_is_refused_when_it_would_take_the_process_past_its_file_limit() {
        let (engine, shutdown) = EngineBuilder::new(EngineConfig::default())
            .build()
            .await
            .unwrap();
        let ring: ndn_packet::Name = "/ndn-ring/nobody".parse().unwrap();
        let wire = ring.encode_to_tlv();
        let request = RingAttach {
            ring: &wire,
            secret: Zeroizing::new([1; 32]),
            relay_secret: Zeroizing::new([2; 32]),
        };
        // One descriptor of allowance: this process holds more than that.
        let short = RingFaces::with_nofile(1).attach(&engine, &request).await;
        match short {
            Err(RingAttachRefused::Full(text)) => {
                assert!(text.contains("RLIMIT_NOFILE"), "{text}");
                assert!(text.contains("side/ring-detach"), "{text}");
            }
            other => panic!("expected the ring refused for want of descriptors: {other:?}"),
        }
        // With room it goes on to the ring, which nobody serves: NotHere, not Full.
        let roomy = RingFaces::with_nofile(1 << 40)
            .attach(&engine, &request)
            .await;
        assert!(
            matches!(roomy, Err(RingAttachRefused::NotHere(_))),
            "{roomy:?}"
        );
        shutdown.shutdown().await;
    }

    /// An error is mapped by what it is: the owner's `Declined` words are carried, never read
    /// for meaning (a relay-slot text and any other are the same variant here).
    #[test]
    fn errors_are_mapped_by_variant_and_never_by_the_owners_text() {
        for why in [
            "the ring's relay slot is taken by another forwarder",
            "anything",
        ] {
            assert!(matches!(
                refused(RingError::Declined(why.into())),
                RingAttachRefused::Declined(_)
            ));
        }
        assert!(matches!(
            refused(RingError::Refused),
            RingAttachRefused::Declined(_)
        ));
        assert!(matches!(
            refused(RingError::NotHere("/x".into())),
            RingAttachRefused::NotHere(_)
        ));
    }
}
