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

use async_trait::async_trait;
use bytes::Bytes;
use ndn_engine::ForwarderEngine;
use ndn_face_shm::{RingError, RingFace};
use ndn_mgmt::{RingAttach, RingAttachRefused, RingAttacher};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

/// The forwarder's [`RingAttacher`], over [`RingFace::attach_relay`].
pub struct RingFaces;

/// What an attach that failed says, in the status it is answered with.
fn refused(error: RingError) -> RingAttachRefused {
    let text = error.to_string();
    match error {
        RingError::NotHere(_) => RingAttachRefused::NotHere(text),
        RingError::Refused => RingAttachRefused::Declined(text),
        // The ring's owner says why it declined; a taken relay slot is its own answer.
        RingError::Declined(why) if why.contains("relay slot is taken") => {
            RingAttachRefused::SlotTaken(text)
        }
        RingError::Declined(_) => RingAttachRefused::Declined(text),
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
        // `RingName` is the ring's Name in NDN TLV form (what `Name::encode_to_tlv` gives).
        let ring = ndn_packet::Name::decode_from_tlv(Bytes::copy_from_slice(request.ring))
            .map_err(|e| {
                RingAttachRefused::Malformed(format!(
                    "`RingName` is not an NDN Name in TLV form ({e}): send the ring's name as \
                     `Name::encode_to_tlv` writes it"
                ))
            })?;
        let id = engine.faces().alloc_id();
        let face = RingFace::attach_relay(id, &ring, &request.secret, &request.relay_secret)
            .await
            .map_err(refused)?;
        engine.add_face(face, CancellationToken::new());
        Ok(id)
    }
}
